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
#include "ring_buffer_consumer.h"
#include "syscall/collector.h"
#include "syscall/config.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <filesystem>
#include <iostream>
#include <string_view>
#include <string>
#include <stdexcept>
#include <system_error>
#include <thread>
#include <utility>

namespace {

using kylinrca::AppConfig;
using kylinrca::Logger;
using kylinrca::LogLevel;
using namespace std::chrono_literals;

// systemd 对配置错误不自动重试，修复配置后由管理员重新启动。
constexpr int config_error = 2;
std::atomic<bool> stop_requested{false};
static_assert(std::atomic<bool>::is_always_lock_free);

// 收到中断或终止信号时只设置停止标志；实际解除挂载、排空队列和回收线程由主线程完成。
void request_stop(int)
{
    stop_requested.store(true, std::memory_order_relaxed);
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

// main 将探针目录及各模块配置交给主线程。目录为空时沿用构建路径，模块组合无效返回 2，运行故障返回 1。
// 公共窗口与 Memory 各有期限，到期后复用队列通知 worker。正常停机返回 0。
// 停止时结束 Socket 接待、断开探针并消费尾部；最终消息结算尾窗，随后关闭队列并等待分析线程退出。
int run(const std::filesystem::path& bpf_dir, const AppConfig& config, const CpuConfig& cpu_config,
        const LockConfig& lock_config, const IoConfig& io_config, const MemoryConfig& memory_config,
        const SyscallConfig& syscall_config)
{
    Logger runtime_log(config.log_level);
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
                    " resource_interval_ms=" + std::to_string(config.resource_interval_ms));
    if (!config.enable_syscall && !config.enable_cpu && !config.enable_lock &&
        !config.enable_io && !config.enable_memory) {
        runtime_log.log(LogLevel::Error, "daemon", "Enable at least one of Syscall, CPU, Lock, I/O or Memory");
        return config_error;
    }

    // 若配置要求当前构建未提供的探针，在挂载前报错，避免静默降级。
    if (config.enable_lock && KYLINRCA_LOCK_BPF_OBJECT[0] == '\0') {
        runtime_log.log(LogLevel::Error, "lock", "Probe omitted by core-only build; set enable_lock=false");
        return config_error;
    }
    if (config.enable_io && KYLINRCA_IO_BPF_OBJECT[0] == '\0') {
        runtime_log.log(LogLevel::Error, "io", "Probe omitted by core-only build; set enable_io=false");
        return config_error;
    }

    EventQueue queue;//把主线程收到的数据交给分析线程

    //分别持有对应的 BPF 对象和挂载连接
    BpfProbe syscall_probe;
    BpfProbe cpu_probe;
    BpfProbe lock_probe;
    BpfProbe io_probe;

    RingBufferConsumer consumer(queue); // 统一接收四个 BPF 对象的事件，再把副本送入公共队列。

    // 在任何模块开始挂载前确认 I/O 所需的内核参数形式；不兼容就明确退出，不猜测结构和参数。
    if (config.enable_io && !io_probe_compatible()) {
        runtime_log.log(LogLevel::Error, "io", "Kernel BTF unavailable or unsupported block raw tracepoint signature");
        return 1;
    }
    const uint64_t started_ns = cpu_monotonic_ns();

    // run 只为启用的探针解析路径。安装版只取构建路径中的文件名，打开失败时不回退到开发目录。
    const auto probe_path = [&](const std::filesystem::path& built) {
        return bpf_dir.empty() ? built : bpf_dir / built.filename();
    };
    if ((config.enable_syscall &&
         !syscall_probe.start("syscall", probe_path(KYLINRCA_SYSCALL_BPF_OBJECT).c_str(),
                              configure_syscall_namespace, consumer, runtime_log)) ||
        (config.enable_cpu &&
         !cpu_probe.start("cpu", probe_path(KYLINRCA_CPU_BPF_OBJECT).c_str(),
                          configure_cpu_namespace, consumer, runtime_log)) ||
        (config.enable_lock &&
         !lock_probe.start("lock", probe_path(KYLINRCA_LOCK_BPF_OBJECT).c_str(),
                           [&](bpf_object* object) { return configure_lock_probe(object, lock_config.target_pid); },
                           consumer, runtime_log, {"start_map", lock_config.capacity(config.embedded)})) ||
        // I/O 启动时传入设备配置函数，完成 events 接收登记和全部请求生命周期探针挂载。
        (config.enable_io &&
         !io_probe.start("io", probe_path(KYLINRCA_IO_BPF_OBJECT).c_str(),
                         [&](bpf_object* object) { return configure_io_probe(object, io_config.device); },
                         consumer, runtime_log)))
        return 1;

    CpuUsageSampler sampler;
    if (config.enable_cpu && !sampler.start(cpu_probe.object())) {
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
    bool worker_failed = false;
    std::thread worker([&] {
        try {
            analyze_events(queue, analysis_settings, started_ns, snapshots, std::cout, prepare);
        } catch (const std::exception& error) {
            // 输出失败后不再有消费者，关闭队列并通知主线程停止采集。
            worker_failed = true;
            stop_requested.store(true, std::memory_order_relaxed);
            queue.close();
            runtime_log.log(LogLevel::Error, "analysis", error.what());
        }
    });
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
            if (!read_io_probe_health(io_probe.object(), *tick.io)) {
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
        if (!read_io_probe_health(io_probe.object(), *final_tick.io)) {
            runtime_log.log(LogLevel::Error, "io", "Cannot read final probe health maps");
            result = 1;
            final_tick.io.reset();
        }
    }
    queue.push(std::move(final_tick));
    // 关闭只表示后续不再生产消息，不清空队列；等待分析线程排空并输出最终结果。
    queue.close();
    worker.join();
    return worker_failed ? 1 : result;
}

} // 本文件辅助对象和函数命名空间结束

// 程序入口：分别加载公共配置和模块规则，检查全部成功后才进入采集。
// 模块文件可独立省略或任意顺序传入；重复选项、非法参数和错误文件均明确失败。
int main(int argc, char** argv)
{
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
