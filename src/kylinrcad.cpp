#include "analysis_window.h"
#include "bpf_probe.h"
#include "config_manager.h"
#include "daemon_analysis.h"
#include "unix_socket_server.h"
#include "cpu/collector.h"
#include "cpu/config.h"
#include "lock/config.h"
#include "io/config.h"
#include "io/collector.h"
#include "lock/analyzer.h"
#include "lock/collector.h"
#include "memory/config.h"
#include "memory/collector.h"
#include "resource_sampler.h"
#include "ring_buffer_consumer.h"
#include "syscall/collector.h"
#include "syscall/config.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <climits>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <poll.h>
#include <sys/stat.h>
#include <unistd.h>
#include <filesystem>
#include <iostream>
#include <iterator>
#include <string_view>
#include <string>
#include <stdexcept>
#include <streambuf>
#include <system_error>
#include <thread>
#include <utility>

namespace {

using kylinrca::AppConfig;
using kylinrca::Logger;
using kylinrca::LogLevel;

// systemd 对配置错误不自动重试，修复配置后由管理员重新启动。
constexpr int config_error = 2;
std::atomic<bool> stop_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free);

// 收到中断或终止信号时只设置停止标志；实际解除挂载、排空队列和回收线程由主线程完成。
void request_stop(int)
{
    stop_requested.store(true, std::memory_order_relaxed);
}

// 在线程启动前为 stderr 管道单独打开非阻塞写端。直接用 F_SETFL 修改继承的描述符，
// 会连带改变父进程或重定向到同一管道的 stdout。管道不可用时放弃日志，保留报告和清理流程。
void prepare_log_pipe()
{
    struct stat status{};
    if (fstat(STDERR_FILENO, &status) != 0 || !S_ISFIFO(status.st_mode))
        return;

    const int fd = open("/proc/self/fd/2", O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 || dup2(fd, STDERR_FILENO) < 0)
        std::cerr.setstate(std::ios::badbit);
    if (fd >= 0)
        close(fd);
}

// 仅用于直接把 daemon 标准输出接到管道的场景。整条链路只有 worker 写报告，
// 每次等待可写后至多写 PIPE_BUF 字节，避免大报告卡在一次阻塞写中。
class ReportPipe final : public std::streambuf {
public:
    // 合并报告的前缀、正文和换行，小报告只需等待一次管道可写。
    ReportPipe() { setp(buffer_, buffer_ + sizeof(buffer_)); }

private:
    char buffer_[PIPE_BUF];
    using Clock = std::chrono::steady_clock;
    Clock::time_point deadline_ = Clock::time_point::max();

    // 正常运行允许读端暂停。停机后所有积压报告共享一次等待预算，给线程回收留出时间。
    // 读端关闭或超过预算时刷新失败，由分析线程已有的报告错误路径通知主线程。
    int sync() override
    {
        auto data = pbase();
        while (data != pptr()) {
            if (stop_requested.load(std::memory_order_relaxed)) {
                if (deadline_ == Clock::time_point::max())
                    deadline_ = Clock::now() + std::chrono::seconds(12);
                if (Clock::now() >= deadline_)
                    return -1;
            }
            pollfd output{STDOUT_FILENO, POLLOUT, 0};
            const int ready = poll(&output, 1, 100);
            if (!ready || (ready < 0 && errno == EINTR)) continue;
            if (ready < 0 || !(output.revents & POLLOUT)) return -1;
            const auto count = write(STDOUT_FILENO, data, pptr() - data);
            if (count < 0 && (errno == EINTR || errno == EAGAIN)) continue;
            if (count <= 0) return -1;
            data += count;
        }
        setp(buffer_, buffer_ + sizeof(buffer_));
        return 0;
    }

    // 大报告分块写入，只有上一块成功后才接收下一个字符。
    int_type overflow(int_type ch) override
    {
        if (traits_type::eq_int_type(ch, traits_type::eof())) return traits_type::not_eof(ch);
        if (sync() != 0) return traits_type::eof();
        return sputc(traits_type::to_char_type(ch));
    }
};

// 主线程在封窗前和解除挂载后同步接收事件。接收器返回负值时记录错误并返回 false，
// 调用方仍须关闭队列并等待 worker 处理此前已入队的数据。
bool drain_events(RingBufferConsumer& consumer, Logger& log)
{
    const int count = consumer.drain();
    if (count >= 0)
        return true;
    log.log(LogLevel::Error, "daemon", "Ring buffer drain failed: " + std::to_string(count));
    return false;
}

// 服务启动和每次输出前核对 systemd 打开的 stdout 与配置路径，防止误轮转其他文件。
// 按整行长度提前切换，单行超过目标时单独保存。失败抛出异常，交给 daemon 记录并停止。
void prepare_diagnoses(std::size_t bytes)
{
    constexpr std::size_t limit = 8 * 1024 * 1024;
    const std::string path = std::getenv("KYLINRCA_DIAGNOSES_PATH");
    struct stat current{}, named{};
    const int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || !(flags & O_APPEND) || fstat(STDOUT_FILENO, &current) ||
        !S_ISREG(current.st_mode) || lstat(path.c_str(), &named) ||
        named.st_dev != current.st_dev || named.st_ino != current.st_ino)
        throw std::runtime_error("Expected append stdout at " + path);
    if (!bytes || !current.st_size || current.st_size + bytes <= limit)
        return;

    // 只有分析线程写 stdout，每条报告都已刷新。先移动旧归档，保留最近七份。
    for (int i = 7; i >= 1; --i) {
        const auto from = i == 1 ? path : path + "." + std::to_string(i - 1);
        const auto to = path + "." + std::to_string(i);
        if (rename(from.c_str(), to.c_str()) && (i == 1 || errno != ENOENT))
            throw std::system_error(errno, std::generic_category(), "rotate " + from);
    }

    // rename 后 fd 1 仍指向归档，必须重新绑定。创建失败时尝试恢复原路径，不截断已有记录。
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0) {
        const int error = errno;
        if (error != EEXIST && link((path + ".1").c_str(), path.c_str()) == 0)
            unlink((path + ".1").c_str());
        throw std::system_error(error, std::generic_category(), "create " + path);
    }
    const bool failed = fchmod(fd, current.st_mode & 0640) || dup2(fd, STDOUT_FILENO) < 0;
    const int error = errno;
    close(fd);
    if (failed)
        throw std::system_error(error, std::generic_category(), "redirect " + path);
}

// 启动前将请求转换为本次运行的实际开关，记录跳过原因并准备就绪摘要。
// 预检通过返回 0，配置组合错误返回 2，内核错误或无可用模块返回 1。只有启动全部成功后才打印摘要。
int select_modules(AppConfig& config, DegradedModules& degraded, std::string& ready, Logger& runtime_log)
{
    // 只修改本次启动的配置副本。挂载、各采样时钟、worker 和查询共用同一套实际开关。
    struct RequestedProbe {
        const char* name;
        bool& enabled;
        const char* path;
    };
    const RequestedProbe probes[] = {
        {"syscall", config.enable_syscall, KYLINRCA_SYSCALL_BPF_OBJECT},
        {"cpu", config.enable_cpu, KYLINRCA_CPU_BPF_OBJECT},
        {"lock", config.enable_lock, KYLINRCA_LOCK_BPF_OBJECT},
        {"io", config.enable_io, KYLINRCA_IO_BPF_OBJECT}
    };
    const auto any_enabled = [&] {
        return config.enable_memory || std::any_of(std::begin(probes), std::end(probes),
                                                    [](const auto& probe) { return probe.enabled; });
    };
    if (!any_enabled()) {
        runtime_log.log(LogLevel::Error, "daemon", "Enable at least one of Syscall, CPU, Lock, I/O or Memory");
        return config_error;
    }

    // 仅接受预检明确判定的能力缺失。对象打开、加载或部分挂载失败仍走原有析构退出路径。
    const auto accept = [&](const RequestedProbe& probe, const ModuleCapability& result) {
        if (result.status == CapabilityStatus::Prechecked) return true;
        const bool omitted = result.status == CapabilityStatus::NotBuilt;
        const auto detail = result.reason + " stage=" + result.stage + " error=" + std::to_string(result.error);
        if (!config.allow_module_fallback || (!omitted && result.status != CapabilityStatus::Unsupported)) {
            runtime_log.log(LogLevel::Error, probe.name,
                            omitted ? result.reason + "; set enable_" + probe.name + "=false" : detail);
            return false;
        }
        probe.enabled = false;
        degraded.emplace(probe.name, result);
        runtime_log.log(LogLevel::Warn, probe.name, "requested=true enabled=false degraded: " + detail);
        return true;
    };
    // 先检查构建组合，再共享运行内核 BTF，挂载前释放类型信息。
    for (const auto& probe : probes)
        if (probe.enabled && !accept(probe, check_probe_build(probe.path)))
            return config_error;
    {
        KernelCapabilities kernel;
        if (config.enable_memory) {
            // 单项 procfs 不可读时保留其他有效读数。整个 procfs 缺失时不能宣称 Memory 可用。
            const auto memory = kernel.check("memory");
            if (memory.status != CapabilityStatus::Prechecked) {
                const bool fatal = memory.status == CapabilityStatus::Unsupported;
                runtime_log.log(fatal ? LogLevel::Error : LogLevel::Warn, "memory", memory.reason +
                                " stage=" + memory.stage + " error=" + std::to_string(memory.error));
                if (fatal) return 1;
            }
        }
        for (const auto& probe : probes)
            if (probe.enabled && !accept(probe, kernel.check(probe.name)))
                return 1;
    }
    if (!any_enabled()) {
        runtime_log.log(LogLevel::Error, "daemon", "No usable modules after capability fallback");
        return 1;
    }

    for (const auto& probe : probes) {
        const bool skipped = degraded.count(probe.name);
        ready += std::string(" ") + probe.name + (probe.enabled ? "=enabled" : skipped ? "=degraded" : "=off");
    }
    ready += config.enable_memory ? " memory=enabled" : " memory=off";
    return 0;
}

// main 将探针目录及各模块配置交给主线程。目录为空时沿用构建路径，模块组合无效返回 2，运行故障返回 1。
// 公共窗口、CPU 和 Memory 各有期限，到期后复用队列通知 worker。正常停机返回 0。
// 停止时结束 Socket 接待、回收资源线程、断开探针并消费尾部；最终消息结算尾窗，随后关闭队列并等待分析线程退出。
int run(const std::filesystem::path& bpf_dir, AppConfig config, const CpuConfig& cpu_config,
        const LockConfig& lock_config, const IoConfig& io_config, const MemoryConfig& memory_config,
        const SyscallConfig& syscall_config)
{
    Logger runtime_log(config.log_level);
    struct stat output{};
    const bool is_pipe = fstat(STDOUT_FILENO, &output) == 0 && S_ISFIFO(output.st_mode);
    ReportPipe pipe_buffer;
    std::ostream pipe_reports(&pipe_buffer);
    std::ostream& reports = is_pipe ? pipe_reports : std::cout;
    const auto prepare = std::getenv("KYLINRCA_DIAGNOSES_PATH") ? prepare_diagnoses : nullptr;
    if (prepare) {
        try {
            prepare(0);
        } catch (const std::exception& error) {
            runtime_log.log(LogLevel::Error, "diagnoses", error.what());
            return config_error;
        }
    }
    runtime_log.log(LogLevel::Debug, "config",
                    std::string("profile=") + (config.embedded ? "embedded" : "full") +
                    " window_ms=" + std::to_string(config.window_ms) +
                    " sample_interval_ms=" + std::to_string(memory_config.sample_interval_ms) +
                    " event_queue_capacity=" + std::to_string(config.event_queue_capacity) +
                    " resource_interval_ms=" + std::to_string(config.resource_interval_ms));
    DegradedModules degraded;
    std::string ready = "Ready";
    if (const int error = select_modules(config, degraded, ready, runtime_log))
        return error;

    // RingBuffer 回调和定时采样都在主线程投递，队列的生命周期覆盖接收器和 worker。
    EventQueue queue(config.event_queue_capacity);

    // 按模块持有对象与连接。启动失败时先销毁下方的接收器，再释放各探针。
    BpfProbe syscall_probe;
    BpfProbe cpu_probe;
    BpfProbe lock_probe;
    BpfProbe io_probe;

    RingBufferConsumer consumer(queue); // 统一接收四个 BPF 对象的事件，再把副本送入公共队列。

    const uint64_t started_ns = cpu_monotonic_ns();

    // run 只为启用的探针解析路径。安装版只取构建路径中的文件名，打开失败时不回退到开发目录。
    const auto probe_path = [&](const std::filesystem::path& built) {
        return bpf_dir.empty() ? built : bpf_dir / built.filename();
    };
    // 起点和累计表按并发对象数预算。CPU 环不变，Syscall 接收低频环让出的空间；
    // 只有低频 Lock 和 I/O 缩小环，显式 Lock 条目配置继续优先于预设。
    const unsigned entries = config.embedded ? 4096 : 16384;
    const unsigned light_ring = (config.embedded ? 128 : 256) * 1024;
    if ((config.enable_syscall &&
         !syscall_probe.start("syscall", probe_path(KYLINRCA_SYSCALL_BPF_OBJECT).c_str(),
                              configure_syscall_namespace, consumer, runtime_log,
                              {{"start_map", entries}, {"events", syscall_ring_bytes(config.embedded)}})) ||
        (config.enable_cpu &&
         !cpu_probe.start("cpu", probe_path(KYLINRCA_CPU_BPF_OBJECT).c_str(),
                          configure_cpu_namespace, consumer, runtime_log,
                          {{"runnable_ts_map", entries}, {"runtime_map", entries}, {"task_ids", entries}})) ||
        (config.enable_lock &&
         !lock_probe.start("lock", probe_path(KYLINRCA_LOCK_BPF_OBJECT).c_str(),
                           [&](bpf_object* object) { return configure_lock_probe(object, lock_config.target_pid); },
                           consumer, runtime_log, {{"start_map", lock_config.capacity(config.embedded)},
                                                   {"events", light_ring}})) ||
        // I/O 启动时传入设备配置函数，完成 events 接收登记和全部请求生命周期探针挂载。
        (config.enable_io &&
         !io_probe.start("io", probe_path(KYLINRCA_IO_BPF_OBJECT).c_str(),
                         [&](bpf_object* object) { return configure_io_probe(object, io_config.device); },
                         consumer, runtime_log, {{"io_starts", entries}, {"events", light_ring}})))
        return 1;

    CpuUsageSampler cpu_sampler;
    if (config.enable_cpu && !cpu_sampler.start(cpu_probe.object())) {
        runtime_log.log(LogLevel::Error, "cpu", "Cannot establish /proc and BPF snapshot baseline");
        return 1;
    }

    // 三个期限都从同一时刻按固定周期计算。这里仅决定唤醒时间，归窗由 worker 负责。
    const auto cpu_interval_ms = cpu_config.sample_interval_ms.value_or(config.window_ms);
    AnalysisWindow window(started_ns, config.window_ns());
    AnalysisWindow cpu_clock(started_ns, uint64_t{cpu_interval_ms} * 1'000'000);
    AnalysisWindow memory_clock(started_ns, uint64_t{memory_config.sample_interval_ms} * 1'000'000);
    ProcMemorySampler memory_sampler;
    DaemonAnalysisSettings analysis_settings{config, cpu_config.analyzer, lock_config.analyzer,
                                             io_config.analyzer, memory_config, syscall_config.analyzer,
                                             cpu_interval_ms, std::move(degraded)};
    SnapshotStore snapshots(initial_daemon_snapshot(analysis_settings, started_ns));
    UnixSocketServer query_server(config.socket_path, snapshots);
    try {
        query_server.start();
    } catch (const std::exception& error) {
        runtime_log.log(LogLevel::Error, "socket", error.what());
        return 1;
    }
    ResourceSampler resources(config, snapshots, queue, runtime_log);
    try {
        resources.start();
    } catch (const std::exception& error) {
        runtime_log.log(LogLevel::Error, "resource", error.what());
        return 1;
    }
    // worker 写入失败时关闭队列，唤醒等待普通 tick 槽位的主线程。失败状态只在 join 后读取。
    bool worker_failed = false;
    const auto analyze = [&] {
        try {
            analyze_events(queue, analysis_settings, started_ns, snapshots, reports, prepare);
        } catch (const std::exception& error) {
            // 输出失败后不再有消费者，关闭队列并通知主线程停止采集。
            worker_failed = true;
            stop_requested.store(true, std::memory_order_relaxed);
            queue.close();
            runtime_log.log(LogLevel::Error, "analysis", error.what());
        }
    };
    // 创建 worker 失败时先析构资源采样器和接待服务，再释放它们借用的快照、队列与日志。
    std::thread worker;
    try {
        worker = std::thread(analyze);
    } catch (const std::system_error& error) {
        runtime_log.log(LogLevel::Error, "worker", error.what());
        return 1;
    }
    runtime_log.log(LogLevel::Info, "daemon", ready);

    int result = 0;

    while (!stop_requested.load(std::memory_order_relaxed)) {
        // 最多等待 100ms（设计目的是保证主线程能够及时检查停止标志），取启用模块及公共窗口中最早的期限。
        const auto next = std::min({window.end_ns(), config.enable_cpu ? cpu_clock.end_ns() : UINT64_MAX,
                                    config.enable_memory ? memory_clock.end_ns() : UINT64_MAX});
        const auto before_poll = cpu_monotonic_ns();
        const auto wait_ms = next > before_poll ? (next - before_poll + 999'999) / 1'000'000 : 0;
        const int error = consumer.poll(static_cast<int>(std::min<uint64_t>(wait_ms, 100)));
        if (error < 0 && error != -EINTR) {
            runtime_log.log(LogLevel::Error, "daemon", "Ring buffer poll failed");
            result = 1;
            break;
        }
        if (stop_requested.load(std::memory_order_relaxed))
            break;
        const auto now = cpu_monotonic_ns();
        if (now < next)
            continue;

        // 本轮唤醒决定要处理的期限。错过多个采样点时只读一次，读数仍带自己的真实时间。
        AnalysisTick tick{};
        tick.timestamp_ns = now;
        const auto window_due = window.take_due(now);
        if (config.enable_memory) tick.memory_due_ns = memory_clock.take_due(now);
        if (config.enable_cpu) tick.cpu_due_ns = cpu_clock.take_due(now);
        if (tick.memory_due_ns)
            tick.memory = memory_sampler.sample(cpu_monotonic_ns(), stop_requested);
        if (stop_requested.load(std::memory_order_relaxed))
            break;
        if (tick.cpu_due_ns && !cpu_sampler.sample(tick.cpu))
            runtime_log.log(LogLevel::Warn, "cpu", "Cannot read CPU snapshot");
        if (window_due && config.enable_io) {
            // 探针健康计数与已经采到的 I/O 事件独立；读取失败时报告缺失，保留事件窗口。
            tick.io.emplace();
            if (!read_io_probe_health(io_probe.object(), *tick.io)) {
                runtime_log.log(LogLevel::Warn, "io", "Cannot read probe health maps");
                tick.io.reset();
            }
        }
        // CPU 差分和公共结算都需要先收到采样期间已可读的事件。
        if ((window_due || tick.cpu_due_ns) && !drain_events(consumer, runtime_log)) {
            result = 1;
            break;
        }
        if (!queue.push(std::move(tick), &stop_requested))
            break;
    }

    // 信号和采集故障共用这条退出路径。停止快照读取者后再处理最后一批事件。
    stop_requested.store(true, std::memory_order_relaxed);
    runtime_log.log(LogLevel::Info, "daemon", "Stopping");
    query_server.stop();
    resources.stop();
    // 先停止四类探针继续产生事件，再接收缓冲区尾部，保证已经产生的数据仍能进入分析队列。
    syscall_probe.detach();
    cpu_probe.detach();
    lock_probe.detach();
    io_probe.detach();
    if (!drain_events(consumer, runtime_log))
        result = 1;
    // 最后一条消息只带截止时刻和最终 I/O 健康计数。worker 补齐整窗后结算尾窗，不补采样。
    AnalysisTick final_tick{};
    final_tick.timestamp_ns = cpu_monotonic_ns();
    final_tick.final = true;
    if (config.enable_io) {
        final_tick.io.emplace();
        if (!read_io_probe_health(io_probe.object(), *final_tick.io)) {
            runtime_log.log(LogLevel::Error, "io", "Cannot read final probe health maps");
            result = 1;
            final_tick.io.reset();
        }
    }
    queue.push(std::move(final_tick));
    // 主线程是唯一生产者，至此不再轮询或投递。关闭唤醒等待者，保留队中所有消息。
    queue.close();
    worker.join();
    const auto totals = queue.stats();
    if (totals.dropped)
        runtime_log.log(LogLevel::Warn, "queue", "Dropped events: " + std::to_string(totals.dropped));
    return worker_failed ? 1 : result;
}

} // 本文件辅助对象和函数命名空间结束

// 程序入口：分别加载公共配置和模块规则，检查全部成功后才进入采集。
// 模块文件可独立省略或任意顺序传入；重复选项、非法参数和错误文件均明确失败。
int main(int argc, char** argv)
{
    // 日志和报告的读端都可能断开。日志尽力写出，报告失败仍由 worker 报错退出。
    std::signal(SIGPIPE, SIG_IGN);
    prepare_log_pipe();
    const std::string_view usage =
        "Usage: kylinrcad [--bpf-dir DIR] [--config PATH] [--cpu-config PATH] [--lock-config PATH]"
        " [--io-config PATH] [--memory-config PATH] [--syscall-config PATH]\n";
    std::filesystem::path bpf_dir;
    AppConfig config;
    CpuConfig cpu_config;
    LockConfig lock_config;
    IoConfig io_config;
    MemoryConfig memory_config;
    SyscallConfig syscall_config;
    bool app_seen = false, cpu_seen = false, lock_seen = false, io_seen = false, memory_seen = false;
    bool syscall_seen = false;
    try {
        for (int i = 1; i < argc; ++i) {
            const std::string_view option(argv[i]);
            if (option == "--help" && argc == 2) {
                std::cout << usage;
                return 0;
            }
            if (i + 1 >= argc) throw std::runtime_error("missing option value");
            if (option == "--bpf-dir" && bpf_dir.empty()) {
                bpf_dir = argv[++i];
                if (!bpf_dir.is_absolute())
                    throw std::runtime_error("--bpf-dir requires an absolute directory");
            } else if (option == "--config" && !app_seen) {
                config = kylinrca::ConfigManager::load(argv[++i]);
                app_seen = true;
            } else if (option == "--cpu-config" && !cpu_seen) {
                cpu_config = CpuConfig::load(argv[++i]);
                cpu_seen = true;
            } else if (option == "--lock-config" && !lock_seen) {
                lock_config = LockConfig::load(argv[++i]);
                lock_seen = true;
            } else if (option == "--io-config" && !io_seen) {
                io_config = IoConfig::load(argv[++i]);
                io_seen = true;
            } else if (option == "--memory-config" && !memory_seen) {
                memory_config = MemoryConfig::load(argv[++i]);
                memory_seen = true;
            } else if (option == "--syscall-config" && !syscall_seen) {
                syscall_config = SyscallConfig::load(argv[++i]);
                syscall_seen = true;
            } else {
                throw std::runtime_error("unknown or duplicate option: " + std::string(option));
            }
        }
    } catch (const std::exception& error) {
        Logger{}.log(LogLevel::Error, "config", error.what());
        std::cerr << usage;
        return config_error;
    }
    std::signal(SIGINT, request_stop);
    std::signal(SIGTERM, request_stop);
    return run(bpf_dir, config, cpu_config, lock_config, io_config, memory_config, syscall_config);
}
