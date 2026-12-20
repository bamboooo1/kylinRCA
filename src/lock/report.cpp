#include "lock/report.h"
#include "lock/analyzer.h"
#include "diagnosis_reporter.h"

#include <algorithm>
#include <sstream>
#include <tuple>
#include <utility>

namespace {

// 地址使用十六进制字符串，使 JSON 调用方能保留完整的 64 位地址。
std::string lock_address(uint64_t address)
{
    std::ostringstream out;
    out << "0x" << std::hex << address;
    return out.str();
}

// 当前窗明细和触发窗证据使用同一组等待指标。
std::vector<DiagnosisField> lock_fields(const LockStats& stats)
{
    return {{"event_count", stats.event_count}, {"wait_count", stats.wait_count},
            {"waiting_threads", uint64_t{stats.waiting_tids.size()}},
            {"avg_wait_ns", stats.average_wait_ns()}, {"max_wait_ns", stats.max_wait_ns},
            {"total_wait_ns", stats.total_wait_ns}, {"short_wait_count", stats.short_wait_count},
            {"eagain_count", stats.eagain_count}, {"timeout_count", stats.timeout_count},
            {"interrupted_count", stats.interrupted_count}, {"other_error_count", stats.other_error_count},
            {"waiting_tids", std::vector<uint32_t>(stats.waiting_tids.begin(), stats.waiting_tids.end())}};
}

} // 命名空间结束

void write_lock_stats(std::ostream& out, const LockAnalyzer& analyzer, uint64_t window_ns)
{
    const auto& config = analyzer.config();
    out << "{\"wait_metric\":\"completed_futex_wait_ns\""
        << ",\"window_start_ns\":" << analyzer.window_start_ns()
        << ",\"window_end_ns\":" << analyzer.window_end_ns()
        << ",\"received_events\":" << analyzer.received_events()
        << ",\"rejected_events\":" << analyzer.rejected_events()
        << ",\"late_events\":" << analyzer.late_events()
        << ",\"thresholds\":{\"window_ns\":" << window_ns
        << ",\"minimum_wait_ns\":" << config.minimum_wait_ns
        << ",\"average_wait_threshold_ns\":" << config.average_wait_threshold_ns
        << ",\"max_wait_threshold_ns\":" << config.max_wait_threshold_ns
        << ",\"minimum_waiting_threads\":" << config.minimum_waiting_threads
        << ",\"recovery_windows\":" << config.recovery_windows << "},\"processes\":[";

    bool first_process = true;
    for (const auto& [pid, locks] : analyzer.stats()) {
        if (!first_process)
            out << ", ";
        first_process = false;
        out << "{\"pid\": " << pid << ", \"locks\": [";
        bool first_lock = true;
        for (const auto& [address, stat] : locks) {
            if (!first_lock)
                out << ", ";
            first_lock = false;
            out << "{\"lock_addr\":";
            write_json_string(out, lock_address(address));
            write_fields_json(out, lock_fields(stat), true);
            out << '}';
        }
        out << "]}";
    }
    out << "]}";
}

// 已确认的竞争锁用进程和地址共同定位；恢复观察期间沿用分析器保存的触发窗口。
void append_lock_diagnoses(std::vector<Diagnosis>& diagnoses, const LockAnalyzer& analysis)
{
    const auto& result = analysis.diagnosis();
    if (result.state != LockDiagnosisState::Contention)
        return;
    auto evidence = lock_fields(result.evidence);
    evidence.push_back({"recovery_windows", uint64_t{result.recovery_windows}});
    diagnoses.push_back({"LOCK_CONTENTION", DiagnosisTargetKind::lock,
                         {{"pid", uint64_t{result.pid}}, {"lock_addr", lock_address(result.lock_addr)}},
                         result.window_start_ns, result.window_end_ns, DiagnosisConfidence::high,
                         std::move(evidence)});
}

void write_lock_top(std::ostream& output, const LockAnalyzer& analysis, std::size_t limit)
{
    struct LockHotspot {
        uint32_t pid;
        uint64_t address;
        const LockStats* metrics;
    };
    std::vector<LockHotspot> hotspots;
    for (const auto& [pid, lock_metrics] : analysis.stats())
        for (const auto& [address, metrics] : lock_metrics)
            if (metrics.wait_count)
                hotspots.push_back({pid, address, &metrics});

    // 累计等待越久越靠前。同值时按 PID 和地址排序，保持查询结果稳定。
    std::sort(hotspots.begin(), hotspots.end(), [](const auto& left, const auto& right) {
        if (left.metrics->total_wait_ns != right.metrics->total_wait_ns)
            return left.metrics->total_wait_ns > right.metrics->total_wait_ns;
        return std::tie(left.pid, left.address) < std::tie(right.pid, right.address);
    });
    output << '[';
    for (std::size_t index = 0; index < std::min(limit, hotspots.size()); ++index) {
        const auto& entry = hotspots[index];
        if (index)
            output << ',';
        output << "{\"pid\":" << entry.pid << ",\"lock_addr\":";
        write_json_string(output, lock_address(entry.address));
        output << ",\"wait_count\":" << entry.metrics->wait_count
               << ",\"total_wait_ns\":" << entry.metrics->total_wait_ns
               << ",\"max_wait_ns\":" << entry.metrics->max_wait_ns
               << ",\"waiting_threads\":" << entry.metrics->waiting_tids.size() << '}';
    }
    output << ']';
}
