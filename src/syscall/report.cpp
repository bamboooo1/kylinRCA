#include "syscall/report.h"
#include "syscall/config.h"

#include <algorithm>
#include <sstream>
#include <tuple>

std::string report_syscalls(const SyscallAnalyzer& analyzer)
{
    std::ostringstream out; // C++ 标准库中的“字符串输出流”，用于像使用 std::cout 一样，逐段拼接字符串。

    out << "{\n";
    out << "  \"type\": \"syscall_summary\",\n";
    out << "  \"processes\": [\n"; // 这些内容不会显示到终端，而是暂存在 output 内部。最后通过：return output.str();取得普通的 std::string：

    const auto& all_stats = analyzer.stats();

    bool first_process = true;  // 确保第一个process前不输出逗号

    for (const auto& [pid, syscall_map] : all_stats) {

        if (!first_process) {
            out << ",\n";
        }

        first_process = false;

        out << "    {\n";
        out << "      \"pid\": " << pid << ",\n";
        out << "      \"syscalls\": [\n";

        bool first_syscall = true;

        for (const auto& [syscall_id, stat] : syscall_map) {

            if (!first_syscall) {
                out << ",\n";
            }

            first_syscall = false;

            uint64_t avg_duration_ns =
                stat.count == 0
                    ? 0
                    : stat.total_duration_ns / stat.count;

            out << "        {\n";
            out << "          \"id\": "
                << syscall_id << ",\n";

            out << "          \"name\": \""
                << SyscallAnalyzer::syscall_name(syscall_id)
                << "\",\n";

            out << "          \"count\": "
                << stat.count << ",\n";

            out << "          \"avg_duration_ns\": "
                << avg_duration_ns << ",\n";

            out << "          \"max_duration_ns\": "
                << stat.max_duration_ns << ",\n";

            out << "          \"error_count\": "
                << stat.error_count << "\n";

            out << "        }";
        }

        out << "\n";
        out << "      ]\n";
        out << "    }";
    }

    out << "\n";
    out << "  ]\n";
    out << "}\n";

    return out.str();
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
