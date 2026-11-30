#include "memory_analyzer.h"
#include "proc_memory_sampler.h"

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <unistd.h>

namespace {

using State = MemoryReadingState;
constexpr uint64_t second_ns = 1'000'000'000;

// 断言失败带上场景名，发布构建开启 NDEBUG 时也会报错。
void require(bool condition, const char* what)
{
    if (!condition)
        throw std::runtime_error(what);
}

// 构造相邻系统样本，默认无进程读数，用于验证系统规则与 RSS 是否独立。
MemorySample system_sample(uint64_t timestamp_ns, uint64_t available_kib,
                           uint64_t reclaimed_pages, uint64_t oom_kills = 10)
{
    return {timestamp_ns, {State::valid, 10'000}, {State::valid, available_kib},
            {State::valid, reclaimed_pages}, {State::valid, oom_kills}, {}};
}

// 按时间推进同一个分析器，验证基线、真实零值、无效读数、告警滞回与恢复。
void check_analysis()
{
    MemoryAnalyzer memory(true, {});
    const auto& snapshot = memory.snapshot();
    const auto& evidence = snapshot.evidence;
    const auto& pressure = snapshot.diagnoses[0];
    const auto& reclaim = snapshot.diagnoses[1];
    const auto& oom = snapshot.diagnoses[2];
    require(snapshot.state == MemorySamplingState::waiting_for_sample, "启动时等待样本");
    memory.process(system_sample(second_ns, 4000, 100));
    require(snapshot.state == MemorySamplingState::waiting_for_sample &&
            evidence.direct_reclaim_scanned_pages_delta.state == State::no_baseline &&
            evidence.oom_kills_delta.state == State::no_baseline &&
            !pressure && !reclaim && !oom, "首次累计读数只建立基线");
    memory.process(system_sample(2 * second_ns, 4000, 100));
    require(snapshot.state == MemorySamplingState::ok &&
            evidence.direct_reclaim_scanned_pages_delta.state == State::valid &&
            evidence.direct_reclaim_scanned_pages_delta.value == 0 &&
            evidence.oom_kills_delta.state == State::valid && evidence.oom_kills_delta.value == 0,
            "零差值有效");
    memory.process(system_sample(2 * second_ns + second_ns / 2, 1000, 1300));
    require(evidence.direct_reclaim_scanned_pages_delta.value == 1200 &&
            evidence.direct_reclaim_scanned_pages_per_sec == 2400 && !pressure && !reclaim,
            "用实际半秒计算页速率，单个异常窗口不够确认");
    memory.process(system_sample(3 * second_ns, 0, 2500));
    require(pressure && pressure->high_confidence && reclaim && !oom &&
            pressure->window_start_ns == 2 * second_ns + second_ns / 2 &&
            pressure->window_end_ns == 3 * second_ns && evidence.mem_available_percent == 0 &&
            snapshot.processes.state == ProcessScanState::unavailable, "无 RSS 仍可确认系统告警");
    memory.process(system_sample(4 * second_ns, 300, 4900));
    require(oom && !oom->high_confidence, "连续极低可用率和直接回收可确认 OOM 风险");
    memory.process(system_sample(5 * second_ns, 4000, 4900, 11));
    require(oom && oom->high_confidence && oom->evidence.oom_kills_delta.value == 1,
            "OOM kill 立即确认");
    require(pressure && reclaim && pressure->window_end_ns == 4 * second_ns, "恢复观察保留原触发窗口");
    memory.process(system_sample(6 * second_ns, 1200, 5300, 11));
    require(pressure && reclaim && oom, "落在阈值之间打断连续恢复");
    memory.process(system_sample(7 * second_ns, 1500, 5556, 11));
    require(pressure && reclaim && oom, "一个恢复样本后继续告警");
    memory.process(system_sample(8 * second_ns, 1500, 5556, 11));
    require(!pressure && !reclaim && !oom, "连续两个恢复样本后撤下告警");

    memory.process(system_sample(9 * second_ns, 800, 8000, 11));
    memory.process(system_sample(10 * second_ns, 800, 11'000, 11));
    require(pressure && reclaim, "恢复后应可再次触发");
    memory.process(system_sample(11 * second_ns, 800, 7, 1));
    require(snapshot.state == MemorySamplingState::unavailable &&
            evidence.direct_reclaim_scanned_pages_delta.state == State::counter_reset &&
            evidence.oom_kills_delta.state == State::counter_reset && pressure && !reclaim,
            "计数回退撤下回收告警，可用余量的告警仍由有效读数判断");
    memory.process(system_sample(12 * second_ns, 800, 7, 1));
    require(snapshot.state == MemorySamplingState::ok && evidence.direct_reclaim_scanned_pages_delta.value == 0,
            "回退后的下一轮用新基线");
    auto missing = system_sample(13 * second_ns, 800, 17, 1);
    missing.mem_available_kib = {State::invalid};
    missing.direct_reclaim_scanned_pages = {State::missing};
    memory.process(missing);
    require(snapshot.state == MemorySamplingState::unavailable && !pressure && !reclaim &&
            evidence.direct_reclaim_scanned_pages_delta.state == State::missing,
            "无效读数撤下受影响的当前告警并公开中断原因");
    memory.process(system_sample(14 * second_ns, 800, 42'000, 1));
    require(snapshot.state == MemorySamplingState::waiting_for_sample &&
            evidence.direct_reclaim_scanned_pages_delta.state == State::no_baseline && !pressure && !reclaim,
            "缺字段后重建基线，不跨缺口做差或延续确认次数");
    memory.process(system_sample(15 * second_ns, 800, 42'000, 2));
    require(pressure && oom && snapshot.state == MemorySamplingState::ok, "基线重建后重新确认");
}

// 使用临时 procfs 样板覆盖状态分流；退出时清理本用例创建的文件和目录。
void check_sampling()
{
    char temporary[] = "/tmp/kylinrca-memory-test-XXXXXX";
    require(mkdtemp(temporary) != nullptr, "创建临时 procfs");
    const std::filesystem::path root(temporary);
    struct Cleanup {
        std::filesystem::path root;
        ~Cleanup()
        {
            std::error_code error;
            std::filesystem::remove_all(root, error);
        }
    } cleanup{root};
    std::ofstream(root / "meminfo") << "MemTotal: 10000 kB\nMemAvailable:\t0 kB\n";
    std::ofstream(root / "vmstat") << "pgscan_direct_throttle 18\npgscan_direct 42\noom_kill invalid\n";
    for (const char* pid : {"1", "2", "3", "4", "5", "6", "7"})
        std::filesystem::create_directory(root / pid);
    std::ofstream(root / "1/status") << "State:\tS (sleeping)\nVmRSS:\t0 kB\n";
    std::ofstream(root / "2/status") << "State:\tZ (zombie)\n";
    std::ofstream(root / "3/status") << "State:\tI (idle)\n";
    std::ofstream(root / "4/status") << "VmRSS:\t10 MB\n";
    std::filesystem::create_directory(root / "6/status");
    std::ofstream(root / "7/status") << "VmRSS:\t12 kB\n";
    std::filesystem::permissions(root / "7/status", std::filesystem::perms::none);
    const bool status_readable = access((root / "7/status").c_str(), R_OK) == 0;
    ProcMemorySampler sampler(root);
    const std::atomic<bool> stopping{false};
    const auto sample = sampler.sample(second_ns, stopping);
    require(sample.timestamp_ns == second_ns && sample.mem_total_kib.value == 10'000 &&
            sample.mem_available_kib.state == State::valid && sample.mem_available_kib.value == 0 &&
            sample.direct_reclaim_scanned_pages.value == 42 && sample.oom_kills.state == State::invalid,
            "解析系统读数，区分相似字段、零值和错误数字");
    const auto& processes = sample.processes;
    require(processes.state == ProcessScanState::complete &&
            processes.rss.size() == (status_readable ? 2U : 1U) &&
            processes.exited == 2 && processes.missing_rss == 1 &&
            processes.invalid_rss == 1 && processes.read_failed == 1 &&
            processes.permission_denied == (status_readable ? 0U : 1U), "区分各类进程读取结果");
    std::filesystem::remove(root / "vmstat");
    std::ofstream(root / "meminfo") << "MemTotal: 10000 kB\n";
    const std::atomic<bool> stop_now{true};
    const auto incomplete = sampler.sample(2 * second_ns, stop_now);
    require(incomplete.mem_available_kib.state == State::missing &&
            incomplete.oom_kills.state == State::read_failed &&
            incomplete.processes.state == ProcessScanState::partial && incomplete.processes.rss.empty(),
            "文件打不开、字段缺失和停止时的部分扫描有独立状态");
}

// 通过真实模块解析入口检查示例和关键边界，防止配置接受无效阈值或间隔。
void check_config(const char* example)
{
    require(MemoryConfig::load(example).sample_interval_ms == 1000, "可解析 Memory 示例");
    std::istringstream valid("sample_interval_ms=300\navailable_trigger_percent=7.8\n");
    const auto config = MemoryConfig::parse(valid);
    require(config.sample_interval_ms == 300 && config.available_trigger_percent == 7.8, "可覆盖配置");
    for (const auto* text : {"sample_interval_ms=99", "available_recovery_percent=10",
                             "oom_available_percent=10", "direct_reclaim_recovery_pages_per_sec=2048",
                             "trigger_samples=0", "recovery_samples=1\nrecovery_samples=2"}) {
        bool failed = false;
        std::istringstream invalid(text);
        try {
            MemoryConfig::parse(invalid);
        } catch (const std::runtime_error&) {
            failed = true;
        }
        require(failed, text);
    }
}

} // 命名空间结束

// CTest 提供示例路径，逐项运行采样、分析和规则解析用例，失败打印场景并退出。
int main(int argc, char** argv)
{
    if (argc != 2)
        return 1;
    try {
        check_sampling();
        check_analysis();
        check_config(argv[1]);
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
