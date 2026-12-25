#include "syscall/report.h"
#include "syscall/config.h"

#include <algorithm>
#include <charconv>
#include <vector>
#include <ostream>
#include <tuple>

namespace {

// 字段最多为 64 位整数，十进制连同负号至多 20 字节。直接转入栈缓冲，不分配临时字符串。
template<class T>
void append_number(std::string& out, T value)
{
    char digits[24];
    const auto converted = std::to_chars(digits, digits + sizeof(digits), value);
    out.append(digits, converted.ptr);
}

} // 命名空间结束

// 只预估容量，不限制输出。PID 清理后按当前规模重新预估，不保留历史峰值或第二份累计表。
void append_syscall_stats(std::string& out, const SyscallAnalyzer& analyzer)
{
    std::size_t calls = 0;
    for (const auto& process : analyzer.stats())
        calls += process.second.size();
    out.reserve(out.size() + 32 * analyzer.process_count() + 112 * calls + 1024);
    out += '[';
    bool first_process = true;
    for (const auto& [pid, syscall_map] : analyzer.stats()) {
        if (!first_process) out += ',';
        first_process = false;
        out += "{\"pid\":";
        append_number(out, pid);
        out += ",\"syscalls\":[";
        bool first_call = true;
        for (const auto& [id, stat] : syscall_map) {
            if (!first_call) out += ',';
            first_call = false;
            out += "{\"id\":";
            append_number(out, id);
            out += ",\"name\":\"";
            out += SyscallAnalyzer::syscall_name(id);
            out += "\",\"count\":";
            append_number(out, stat.count);
            out += ",\"avg_duration_ns\":";
            append_number(out, stat.count ? stat.total_duration_ns / stat.count : 0);
            out += ",\"max_duration_ns\":";
            append_number(out, stat.max_duration_ns);
            out += ",\"error_count\":";
            append_number(out, stat.error_count);
            out += '}';
        }
        out += "]}";
    }
    out += ']';
}

void write_syscall_top(std::ostream& output, const SyscallAnalyzer& syscall_window, std::size_t limit)
{
    struct SyscallHotspot {
        uint32_t pid;
        int64_t syscall_id;
        SyscallStats metrics;
    };
    // 最差的一项放在堆顶，遍历全窗只保留前 limit 项。相同耗时仍按 PID 和调用编号排序。
    const auto better = [](const auto& left, const auto& right) {
        if (left.metrics.total_duration_ns != right.metrics.total_duration_ns)
            return left.metrics.total_duration_ns > right.metrics.total_duration_ns;
        return std::tie(left.pid, left.syscall_id) < std::tie(right.pid, right.syscall_id);
    };
    std::vector<SyscallHotspot> hotspots;
    for (const auto& [pid, syscall_metrics] : syscall_window.stats()) {
        for (const auto& [syscall_id, metrics] : syscall_metrics) {
            SyscallHotspot entry{pid, syscall_id, metrics};
            if (hotspots.size() == limit) {
                if (!limit || !better(entry, hotspots.front())) continue;
                std::pop_heap(hotspots.begin(), hotspots.end(), better);
                hotspots.pop_back();
            }
            hotspots.push_back(entry);
            std::push_heap(hotspots.begin(), hotspots.end(), better);
        }
    }
    std::sort_heap(hotspots.begin(), hotspots.end(), better);
    output << '[';
    for (std::size_t index = 0; index < hotspots.size(); ++index) {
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
