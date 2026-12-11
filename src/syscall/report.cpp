#include "syscall/report.h"
#include "syscall/config.h"

#include <algorithm>
#include <ostream>
#include <tuple>

void write_syscall_stats(std::ostream& out, const SyscallAnalyzer& analyzer)
{
    out << '[';
    bool first_process = true;
    for (const auto& [pid, syscall_map] : analyzer.stats()) {
        if (!first_process)
            out << ',';
        first_process = false;
        out << "{\"pid\":" << pid << ",\"syscalls\":[";
        bool first_call = true;
        for (const auto& [id, stat] : syscall_map) {
            if (!first_call)
                out << ',';
            first_call = false;
            out << "{\"id\":" << id << ",\"name\":\"" << SyscallAnalyzer::syscall_name(id)
                << "\",\"count\":" << stat.count
                << ",\"avg_duration_ns\":" << (stat.count ? stat.total_duration_ns / stat.count : 0)
                << ",\"max_duration_ns\":" << stat.max_duration_ns
                << ",\"error_count\":" << stat.error_count << '}';
        }
        out << "]}";
    }
    out << ']';
}

void write_syscall_top(std::ostream& output, const SyscallAnalyzer& syscall_window, std::size_t limit)
{
    struct SyscallHotspot {
        uint32_t pid;
        int64_t syscall_id;
        SyscallStats metrics;
    };
    std::vector<SyscallHotspot> hotspots;
    for (const auto& [pid, syscall_metrics] : syscall_window.stats())
        for (const auto& [syscall_id, metrics] : syscall_metrics)
            hotspots.push_back({pid, syscall_id, metrics});

    // 累计耗时相同时按 PID 和调用编号排序，使同一窗口的热点顺序稳定。
    std::sort(hotspots.begin(), hotspots.end(), [](const auto& left, const auto& right) {
        if (left.metrics.total_duration_ns != right.metrics.total_duration_ns)
            return left.metrics.total_duration_ns > right.metrics.total_duration_ns;
        return std::tie(left.pid, left.syscall_id) < std::tie(right.pid, right.syscall_id);
    });
    output << '[';
    for (std::size_t index = 0; index < std::min(limit, hotspots.size()); ++index) {
        const auto& entry = hotspots[index];
        if (index)
            output << ',';
        output << "{\"pid\":" << entry.pid << ",\"syscall_id\":" << entry.syscall_id
               << ",\"name\":\"" << SyscallAnalyzer::syscall_name(entry.syscall_id)
               << "\",\"count\":" << entry.metrics.count
               << ",\"total_duration_ns\":" << entry.metrics.total_duration_ns
               << ",\"max_duration_ns\":" << entry.metrics.max_duration_ns
               << ",\"error_count\":" << entry.metrics.error_count << '}';
    }
    output << ']';
}

std::optional<Diagnosis> make_syscall_diagnosis(const std::optional<SyscallErrorBurst>& burst,
                                               const SyscallAnalyzerConfig& config,
                                               uint64_t start_ns, uint64_t end_ns)
{
    if (!burst)
        return std::nullopt;
    Diagnosis diagnosis{"SYSCALL_ERROR_BURST", DiagnosisTargetKind::unknown, {},
                        start_ns, end_ns, DiagnosisConfidence::low,
                        {{"syscall_id", burst->syscall_id},
                         {"syscall_name", std::string(SyscallAnalyzer::syscall_name(burst->syscall_id))},
                         {"sample_count", burst->stats.count}, {"error_count", burst->stats.error_count},
                         {"error_rate_percent", burst->error_rate_percent}, {"min_samples", config.min_samples},
                         {"error_rate_threshold_percent", config.error_rate_threshold_percent}}};
    if (burst->pid) {
        diagnosis.target_kind = DiagnosisTargetKind::process;
        diagnosis.target_identity.push_back({"pid", uint64_t{burst->pid}});
        diagnosis.confidence = DiagnosisConfidence::medium;
    }
    return diagnosis;
}
