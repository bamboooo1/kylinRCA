#include "analysis_window.h"
#include "bpf_probe.h"
#include "bpf_counter.h"
#include "cpu/collector.h"
#include "daemon_analysis.h"
#include "io/config.h"
#include "io/report.h"
#include "lock/collector.h"
#include "bpf_abi/lock.h"

#include <bpf/bpf.h>
#include <linux/futex.h>

#include <cerrno>
#include <charconv>
#include <chrono>
#include <csignal>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace {

volatile std::sig_atomic_t stopped = 0;

// 信号只设标志，由轮询线程断开连接并排空事件。
void request_stop(int) { stopped = 1; }

struct CaptureTotals {
    uint64_t received = 0;
    uint64_t rejected = 0;
    uint64_t reads = 0;
    uint64_t writes = 0;
    uint64_t bytes = 0;
};

struct Options {
    std::string module;
    std::string object;
    std::string device;
    bool replay_lock = false;
    unsigned pid = 0;
    unsigned seconds = 10;
    unsigned max_print = 20;
};

unsigned number(std::string_view text)
{
    unsigned value;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value);
    if (result.ec != std::errc{} || result.ptr != text.data() + text.size())
        throw std::runtime_error("Expected unsigned integer");
    return value;
}

// 专项脚本传入测试设备、持续时间和显示条数。设备条件用正式配置解析器校验。
Options parse_options(int argc, char** argv)
{
    Options options;
    if (argc < 2)
        throw std::runtime_error("Expected probe module");
    options.module = argv[1];
    if (options.module == "io")
        options.object = KYLINRCA_IO_BPF_OBJECT;
    else if (options.module == "cpu")
        options.object = KYLINRCA_CPU_BPF_OBJECT;
    else if (options.module == "lock")
        options.object = KYLINRCA_LOCK_BPF_OBJECT;
    else
        throw std::runtime_error("Expected probe module io, cpu or lock");
    for (int i = 2; i < argc; ++i) {
        const std::string_view key(argv[i]);
        if (key == "--replay-lock" && options.module == "lock" && !options.replay_lock) {
            options.replay_lock = true;
            continue;
        }
        if (++i == argc)
            throw std::runtime_error("Missing option value");
        const std::string value(argv[i]);
        if (key == "--seconds")
            options.seconds = number(value);
        else if (key == "--max-print")
            options.max_print = number(value);
        else if (key == "--pid" && options.module != "io") {
            options.pid = number(value);
            if (!options.pid)
                throw std::runtime_error("--pid must be positive");
        }
        else if (key == "--device" && options.module == "io") {
            std::istringstream input("device=" + value);
            options.device = IoConfig::parse(input).device;
            if (options.device.empty())
                throw std::runtime_error("Expected MAJOR:MINOR");
        } else if (key == "--object") {
            options.object = value;
        } else {
            throw std::runtime_error("Unknown option");
        }
    }
    if (!options.seconds || options.seconds > 3600)
        throw std::runtime_error("--seconds must be 1..3600");
    if (options.module == "lock" && !options.pid)
        throw std::runtime_error("Lock capture requires --pid");
    return options;
}

// 从正式接收队列读取已校验事件。专项额外检查块层没有进程归属，以及操作和时间字段。
void collect_io(const QueuedEvent& message, const Options& options, CaptureTotals& totals)
{
    const auto* event = std::get_if<kylinrca_io_event>(&message);
    if (!event || event->header.pid || event->header.tid || event->operation > IO_OP_OTHER ||
        event->duration_ns > event->header.timestamp_ns) {
        ++totals.rejected;
        return;
    }
    ++totals.received;
    totals.reads += event->operation == IO_OP_READ;
    totals.writes += event->operation == IO_OP_WRITE;
    totals.bytes += event->bytes;
    if (totals.received <= options.max_print)
        std::cout << "[IO] device=" << event->dev_major << ':' << event->dev_minor
                  << " op=" << event->operation << " bytes=" << event->bytes
                  << " sector=" << event->sector << " duration_ns=" << event->duration_ns
                  << " status=" << event->status << " pid=" << event->header.pid
                  << " tid=" << event->header.tid << '\n';
}

// 整体校验原始 ABI 字段。只记录目标进程的两类事件计数和具体 TID，避免无关热点淹没测试进程。
void collect_cpu(const QueuedEvent& message, const Options& options, CaptureTotals& totals)
{
    const auto* event = std::get_if<cpu_event>(&message);
    if (!event || !event->header.pid || !event->header.tid || event->reserved ||
        !event->header.timestamp_ns ||
        (event->kind == CPU_EVENT_ONCPU_TIME &&
         (event->on_cpu_time_ns > event->header.timestamp_ns || event->runqueue_delay_ns)) ||
        (event->kind == CPU_EVENT_RUNQUEUE_DELAY &&
         (event->runqueue_delay_ns > event->header.timestamp_ns || event->on_cpu_time_ns)) ||
        (event->kind != CPU_EVENT_ONCPU_TIME && event->kind != CPU_EVENT_RUNQUEUE_DELAY)) {
        ++totals.rejected;
        return;
    }
    if (options.pid && event->header.pid != options.pid)
        return;
    ++totals.received;
    if (totals.received <= options.max_print)
        std::cout << "[CPU] pid=" << event->header.pid << " tid=" << event->header.tid
                  << " kind=" << event->kind << " timestamp_ns=" << event->header.timestamp_ns
                  << " oncpu_ns=" << event->on_cpu_time_ns
                  << " runqueue_ns=" << event->runqueue_delay_ns << '\n';
}

// 采集停止后读取全量内核计数，保留内核拒绝、丢失和时间错误的各自口径。
bool print_cpu_stats(bpf_object* object)
{
    constexpr const char* names[] = {"wakeup_update_fail", "wakeup_miss", "oncpu_update_fail",
        "oncpu_miss", "requeue_update_fail", "ringbuf_drop", "delete_fail",
        "bad_runqueue_timestamp", "bad_oncpu_timestamp"};
    static_assert(std::size(names) == CPU_STAT_MAX);
    std::array<uint64_t, CPU_STAT_MAX> stats{};
    if (!read_cpu_probe_stats(object, stats))
        return false;
    for (std::size_t i = 0; i < stats.size(); ++i)
        std::cout << "[CPU PROBE] " << names[i] << '=' << stats[i] << '\n';
    return true;
}

// 向脚本打印每条目标 futex 等待。可选的回放队列保存相同事件，供正式 worker 结算。
void collect_lock(const QueuedEvent& message, CaptureTotals& totals, EventQueue* replay)
{
    const auto* event = std::get_if<kylinrca_lock_event>(&message);
    if (!event || !event->header.pid || !event->header.tid || event->reserved ||
        ((event->futex_op & FUTEX_CMD_MASK) != FUTEX_WAIT &&
         (event->futex_op & FUTEX_CMD_MASK) != FUTEX_WAIT_BITSET)) {
        ++totals.rejected;
        return;
    }
    ++totals.received;
    if (replay)
        replay->push(*event);
    std::cout << "[LOCK] timestamp_ns=" << event->header.timestamp_ns
              << " pid=" << event->header.pid << " tid=" << event->header.tid
              << " lock_addr=0x" << std::hex << event->lock_addr << std::dec
              << " futex_op=" << event->futex_op << " duration_ns=" << event->duration_ns
              << " ret=" << event->ret << '\n';
}

// Lock 的原始验收需要完整内核统计，正式分析器只读取已完成的等待事件。
bool print_lock_stats(bpf_object* object, const CaptureTotals& totals)
{
    constexpr const char* names[] = {"futex_enter", "wait_enter", "wait_exit", "start_update_fail",
        "start_miss", "delete_fail", "ringbuf_drop", "bad_timestamp", "thread_exit_cleanup"};
    static_assert(std::size(names) == LOCK_STAT_MAX);
    const int fd = bpf_object__find_map_fd_by_name(object, "lock_stats");
    const int cpus = libbpf_num_possible_cpus();
    if (fd < 0 || cpus <= 0)
        return false;
    std::vector<uint64_t> values(cpus);
    for (uint32_t key = 0; key < LOCK_STAT_MAX; ++key) {
        const auto count = read_per_cpu_counter(fd, key, values);
        if (!count)
            return false;
        std::cout << "[LOCK PROBE] " << names[key] << '=' << *count << '\n';
    }
    std::cout << "[LOCK PROBE] received=" << totals.received << " rejected=" << totals.rejected << '\n';
    return true;
}

} // 命名空间结束

// 专项入口只负责取得原始事件和探针计数，窗口及异常由统一分析路径验证。
int main(int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << "Usage: kylinrca_probe_capture (io [--device MAJOR:MINOR] | cpu [--pid PID] | lock --pid PID [--replay-lock]) [--seconds N]"
                     " [--max-print N] [--object PATH]\n";
        return 0;
    }
    Options options;
    try {
        options = parse_options(argc, argv);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 2;
    }
    const auto build = check_probe_build(options.object);
    if (build.status == CapabilityStatus::NotBuilt) {
        std::cerr << build.reason << '\n';
        return 1;
    }
    const auto result = KernelCapabilities{}.check(options.module);
    if (result.status != CapabilityStatus::Prechecked) {
        std::cerr << result.reason << " error=" << result.error << '\n';
        return 1;
    }

    std::signal(SIGINT, request_stop);
    std::signal(SIGTERM, request_stop);
    EventQueue queue(0); // 原始专项由同一线程先接收再排空，保留全部原始记录。
    BpfProbe probe;
    RingBufferConsumer consumer(queue);
    kylinrca::Logger log;
    const bool io = options.module == "io";
    const bool lock = options.module == "lock";
    const auto configure = [&](bpf_object* object) {
        if (io)
            return configure_io_probe(object, options.device);
        if (lock)
            return configure_lock_probe(object, options.pid);
        return configure_cpu_namespace(object);
    };
    const uint64_t started_ns = cpu_monotonic_ns();
    if (!probe.start(options.module.c_str(), options.object.c_str(), configure, consumer, log))
        return 1;

    constexpr uint64_t second_ns = 1'000'000'000;
    AnalysisWindow replay_window(started_ns, second_ns);
    EventQueue replay(0); // 离线回放在采集结束后才启动分析。
    if (lock)
        std::cout << "[LOCK PROBE] ready target_pid=" << options.pid << std::endl;
    else
        std::cout << "READY module=" << options.module << std::endl;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(options.seconds);
    CaptureTotals totals;
    const auto collect = [&] {
        while (auto message = queue.try_pop()) {
            if (io)
                collect_io(*message, options, totals);
            else if (lock)
                collect_lock(*message, totals, options.replay_lock ? &replay : nullptr);
            else
                collect_cpu(*message, options, totals);
        }
    };
    bool success = true;
    while (!stopped && std::chrono::steady_clock::now() < deadline) {
        const int error = consumer.poll(100);
        if (error < 0 && error != -EINTR) {
            success = false;
            break;
        }
        collect();
        const uint64_t now_ns = options.replay_lock ? cpu_monotonic_ns() : 0;
        if (replay_window.take_due(now_ns))
            replay.push(AnalysisTick{now_ns, std::nullopt, std::nullopt});
    }
    probe.detach();
    if (consumer.drain() < 0)
        success = false;
    collect();
    totals.rejected += consumer.rejected();
    if (io) {
        // 原始专项同时核对固定请求表容量与本轮溢出用例所依赖的 RingBuffer 大小。
        auto* starts = bpf_object__find_map_by_name(probe.object(), "io_starts");
        auto* events = bpf_object__find_map_by_name(probe.object(), "events");
        if (!starts || !events || bpf_map__type(starts) != BPF_MAP_TYPE_HASH ||
            bpf_map__max_entries(starts) != 16384 || bpf_map__type(events) != BPF_MAP_TYPE_RINGBUF ||
            bpf_map__max_entries(events) != 256 * 1024) {
            std::cerr << "Unexpected I/O request map or ring capacity\n";
            return 1;
        }
        IoProbeHealth health;
        if (!read_io_probe_health(probe.object(), health))
            return 1;
        IoCounters io_counts;
        io_counts.received = totals.received;
        io_counts.invalid = totals.rejected;
        io_counts.reads = totals.reads;
        io_counts.writes = totals.writes;
        io_counts.bytes = totals.bytes;
        write_io_health(std::cout, {true, io_counts, std::nullopt, health});
        std::cout << '\n';
    } else if (lock) {
        if (!print_lock_stats(probe.object(), totals))
            return 1;
        if (options.replay_lock) {
            // 原始记录及实际的 tick 顺序来自同一次采集。复用正式分析、快照和报告检查每个窗口。
            replay.push(AnalysisTick{cpu_monotonic_ns(), std::nullopt, std::nullopt, true});
            replay.close();
            DaemonAnalysisSettings settings;
            settings.common.enable_syscall = settings.common.enable_cpu = settings.common.enable_io = false;
            settings.common.enable_lock = true;
            settings.common.enable_memory = false;
            settings.common.window_ms = 1000;
            SnapshotStore snapshots(initial_daemon_snapshot(settings, started_ns));
            analyze_events(replay, settings, started_ns, snapshots, std::cout);
        }
    } else if (!print_cpu_stats(probe.object())) {
        return 1;
    }
    return success && !totals.rejected ? 0 : 1;
}
