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
#include "ring_buffer_consumer.h"
#include "syscall/collector.h"
#include "syscall/config.h"
#include "tracer_bpf_config.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <functional>
#include <csignal>
#include <iostream>
#include <memory>
#include <string_view>
#include <string>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

namespace {

using kylinrca::AppConfig;
using kylinrca::Logger;
using kylinrca::LogLevel;
using namespace std::chrono_literals;

std::atomic<bool> stop_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free);

// 收到中断或终止信号时只设置停止标志；实际解除挂载、排空队列和回收线程由主线程完成。
void request_stop(int)
{
    stop_requested.store(true, std::memory_order_relaxed);
}

// 统一管理每个模块的 BPF 对象与挂载连接，复用“打开、加载、配置、登记接收、挂载”的启动流程。
struct Probe {
    /*智能指针*/
    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object{nullptr, bpf_object__close};
    using Link = std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>;
    std::vector<Link> links;

    // 主线程按模块开关调用：加载 path 指向的对象，调用模块配置函数，登记事件缓冲区并挂载探针。
    // name 用于定位模块日志；任一步失败返回 false，由调用方结束启动，已持有资源随对象释放。
    bool start(const char* name, const char* path, const std::function<bool(bpf_object*)>& configure,
               RingBufferConsumer& consumer, Logger& runtime_log)
    {
        // 定义了一个叫 fail 的小函数。以后哪里启动失败，就把错误消息交给它。它会写一条日志，再返回 false。
        const auto fail = [&](const char* message) {
            runtime_log.log(LogLevel::Error, name, message);
            return false;
        };
        // 按 path 打开并解析 .bpf.o 文件，`nullptr` 表示使用默认选项。`object.reset(...)` 把返回的指针交给智能指针 object 管理。
        object.reset(bpf_object__open_file(path, nullptr));
        if (!object)
            return fail("Cannot open BPF object");
        if (bpf_object__load(object.get()) != 0) // 将bpf对象指针加载到内核
            return fail("Cannot load BPF object");
        // Syscall、CPU、Lock 使用通用采集进程配置；I/O 只有自己的设备配置表，不能写不存在的通用表。
        if ((std::string_view(name) != "io" && !configure_tracer_pid(object.get())) ||
            !configure(object.get()))
            return fail("Cannot configure BPF maps");
        if (!consumer.add(object.get()))
            return fail("Cannot add BPF ring buffer");

        // 反向遍历本项目的程序定义，让 Syscall、Lock 的结束处理先于开始处理挂载。
        for (auto* program = bpf_object__prev_program(object.get(), nullptr);
             program; program = bpf_object__prev_program(object.get(), program)) {
            Link link(bpf_program__attach(program), bpf_link__destroy);
            if (!link)
                return fail("Cannot attach BPF program");
            links.push_back(std::move(link));
        }
        runtime_log.log(LogLevel::Info, name, "BPF probe attached");
        return true;
    }

    // 主线程退出时调用：逐一销毁挂载连接，停止继续采集；保留 BPF 对象和表，供读取最终计数。
    void detach()
    {
        while (!links.empty())
            links.pop_back();
    }
};

// daemon 主线程按配置启动采集和分析线程。公共窗口与 Memory 各有期限，到期后复用队列通知 worker。
// 停止时结束 Socket 接待、断开探针并消费尾部；最终消息结算尾窗，随后关闭队列并等待分析线程退出。
int run(const AppConfig& config, const CpuConfig& cpu_config,
        const LockConfig& lock_config, const IoConfig& io_config, const MemoryConfig& memory_config,
        const SyscallConfig& syscall_config)
{
    //logger.h里的class Logger定义了类型，说明了每个Logger 对象有哪些成员和方法。
    //Logger::Logger(LogLevel minimum) : minimum_(minimum) {} 实现了构造函数。
    //创建 runtime_log 时会执行它，把传进来的 config.log_level 存到这个对象自己的 minimum_ 里。
    Logger runtime_log(config.log_level);
    if (!config.enable_syscall && !config.enable_cpu && !config.enable_lock &&
        !config.enable_io && !config.enable_memory) {
        runtime_log.log(LogLevel::Error, "daemon", "Enable at least one of Syscall, CPU, Lock, I/O or Memory");
        return 1;
    }

    // 若配置要求当前构建未提供的探针，在挂载前报错，避免静默降级。
    if (config.enable_lock && KYLINRCA_LOCK_BPF_OBJECT[0] == '\0') {
        runtime_log.log(LogLevel::Error, "lock", "Probe omitted by core-only build; set enable_lock=false");
        return 1;
    }
    if (config.enable_io && KYLINRCA_IO_BPF_OBJECT[0] == '\0') {
        runtime_log.log(LogLevel::Error, "io", "Probe omitted by core-only build; set enable_io=false");
        return 1;
    }

    EventQueue queue;//把主线程收到的数据交给分析线程

    //分别持有对应的 BPF 对象和挂载连接
    Probe syscall_probe;
    Probe cpu_probe;
    Probe lock_probe;
    Probe io_probe;

    RingBufferConsumer consumer(queue); // 统一接收四个 BPF 对象的事件，再把副本送入公共队列。

    // 在任何模块开始挂载前确认 I/O 所需的内核参数形式；不兼容就明确退出，不猜测结构和参数。
    if (config.enable_io && !io_probe_compatible()) {
        runtime_log.log(LogLevel::Error, "io", "Kernel BTF unavailable or unsupported block raw tracepoint signature");
        return 1;
    }
    const uint64_t started_ns = cpu_monotonic_ns();

    /*KYLINRCA_SYSCALL_BPF_OBJECT 是 CMake 在编译时传给 C++ 的宏，
    所以你在 kylinrcad.cpp 前面找不到它的声明。
    它展开后就是 syscall.bpf.o 的文件路径。
    start() 把这个路径接收到参数 path 里，再调用 bpf_object__open_file(path, nullptr) 
    打开文件。这一步才得到那份 bpf_object。*/
    if ((config.enable_syscall &&
         !syscall_probe.start("syscall", KYLINRCA_SYSCALL_BPF_OBJECT,
                              configure_syscall_namespace, consumer, runtime_log)) ||
        (config.enable_cpu &&
         !cpu_probe.start("cpu", KYLINRCA_CPU_BPF_OBJECT,
                          configure_cpu_namespace, consumer, runtime_log)) ||
        (config.enable_lock &&
         !lock_probe.start("lock", KYLINRCA_LOCK_BPF_OBJECT,
                           [](bpf_object* object) { return configure_lock_probe(object, 0); },
                           consumer, runtime_log)) ||
        // I/O 启动时传入设备配置函数，完成 events 接收登记和全部请求生命周期探针挂载。
        (config.enable_io &&
         !io_probe.start("io", KYLINRCA_IO_BPF_OBJECT,
                         [&](bpf_object* object) { return configure_io_probe(object, io_config.device); },
                         consumer, runtime_log)))
        return 1;

    CpuUsageSampler sampler;
    if (config.enable_cpu && !sampler.start(cpu_probe.object.get())) {
        runtime_log.log(LogLevel::Error, "cpu", "Cannot establish /proc and BPF snapshot baseline");
        return 1;
    }

    const auto window = std::chrono::milliseconds(config.window_ms);
    const auto memory_interval = std::chrono::milliseconds(memory_config.sample_interval_ms);
    const auto sampling_started = std::chrono::steady_clock::now();
    auto next_tick = sampling_started + window;
    auto next_memory_sample = config.enable_memory ? sampling_started + memory_interval
                                                   : std::chrono::steady_clock::time_point::max();
    ProcMemorySampler memory_sampler;
    DaemonAnalysisSettings analysis_settings{config, cpu_config.analyzer, lock_config.analyzer,
                                             io_config.analyzer, memory_config, syscall_config.analyzer};
    SnapshotStore snapshots(initial_daemon_snapshot(analysis_settings, started_ns));
    UnixSocketServer query_server(config.socket_path, snapshots);
    try {
        query_server.start();
    } catch (const std::exception& error) {
        runtime_log.log(LogLevel::Error, "socket", error.what());
        return 1;
    }
    // 主线程只负责采集和定时消息，分析线程独占 Analyzer，接待线程只读取统一快照。
    std::thread worker([&] { analyze_events(queue, analysis_settings, started_ns, snapshots, std::cout); });
    runtime_log.log(LogLevel::Info, "daemon", "Ready");

    int result = 0;

    for (;;) {
        // 最多等待 100ms；两个期限取更早的一个，使 Memory 间隔可短于公共窗口。
        const auto wait = std::min(next_tick, next_memory_sample) - std::chrono::steady_clock::now();
        const auto poll_timeout = std::clamp(std::chrono::ceil<std::chrono::milliseconds>(wait), 0ms, 100ms);
        const int error = consumer.poll(static_cast<int>(poll_timeout.count()));
        if (error < 0 && error != -EINTR) {
            runtime_log.log(LogLevel::Error, "daemon", "Ring buffer poll failed");
            result = 1;
            break;
        }
        if (stop_requested.load(std::memory_order_relaxed))
            break;
        const auto now = std::chrono::steady_clock::now();
        if (now < next_tick && now < next_memory_sample)
            continue;

        AnalysisTick tick{};
        if (now >= next_memory_sample) {
            tick.memory = memory_sampler.sample(cpu_monotonic_ns(), stop_requested);
            // 延迟后只采一次真实读数；用实际时间做差，不补造已经错过的窗口。
            next_memory_sample = now + memory_interval;
        }
        if (stop_requested.load(std::memory_order_relaxed))
            break;
        tick.advance_window = std::chrono::steady_clock::now() >= next_tick;
        if (tick.advance_window && config.enable_cpu && !sampler.sample(tick.cpu))
            runtime_log.log(LogLevel::Warn, "cpu", "Cannot read CPU snapshot");
        if (tick.advance_window && config.enable_io) {
            // 探针健康计数与已经采到的 I/O 事件独立；读取失败时报告缺失，保留事件窗口。
            tick.io.emplace();
            if (!read_io_probe_health(io_probe.object.get(), *tick.io)) {
                runtime_log.log(LogLevel::Warn, "io", "Cannot read probe health maps");
                tick.io.reset();
            }
        }
        tick.timestamp_ns = cpu_monotonic_ns();
        if (tick.advance_window) {
            // 推进公共窗口前先放入已可读的事件；仅采样 Memory 时直接发布，保留其他模块的窗口。
            consumer.drain();
            next_tick = std::chrono::steady_clock::now() + window;
        }
        queue.push(std::move(tick));
    }

    query_server.stop();
    // 先停止四类探针继续产生事件，再接收缓冲区尾部，保证已经产生的数据仍能进入分析队列。
    syscall_probe.detach();
    cpu_probe.detach();
    lock_probe.detach();
    io_probe.detach();
    consumer.drain();
    // 尾部事件处理后结算 Lock 和 I/O 尾窗。退出不补采 Memory，也不算作一次恢复样本。
    AnalysisTick final_tick{};
    final_tick.timestamp_ns = cpu_monotonic_ns();
    final_tick.final = true;
    if (config.enable_io) {
        final_tick.io.emplace();
        if (!read_io_probe_health(io_probe.object.get(), *final_tick.io)) {
            runtime_log.log(LogLevel::Error, "io", "Cannot read final probe health maps");
            result = 1;
            final_tick.io.reset();
        }
    }
    queue.push(std::move(final_tick));
    // 关闭只表示后续不再生产消息，不清空队列；等待分析线程排空并输出最终结果。
    queue.close();
    worker.join();
    return result;
}

} // 本文件辅助对象和函数命名空间结束

// 程序入口：分别加载公共配置和模块规则，检查全部成功后才进入采集。
// 模块文件可独立省略或任意顺序传入；重复选项、非法参数和错误文件均明确失败。
int main(int argc, char** argv)
{
    const std::string_view usage =
        "Usage: kylinrcad [--config PATH] [--cpu-config PATH] [--lock-config PATH]"
        " [--io-config PATH] [--memory-config PATH] [--syscall-config PATH]\n";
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
            if (option == "--config" && !app_seen) {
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
        return 1;
    }
    std::signal(SIGINT, request_stop);
    std::signal(SIGTERM, request_stop);
    return run(config, cpu_config, lock_config, io_config, memory_config, syscall_config);
}
