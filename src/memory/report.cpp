#include "memory/report.h"
#include "memory/analyzer.h"

#include <algorithm>
#include <iomanip>
#include <limits>
#include <ostream>
#include <string_view>
#include <utility>

namespace {

// 将分析状态映射到 status 使用的稳定枚举值。
std::string_view sampling_name(MemorySamplingState state)
{
    switch (state) {
    case MemorySamplingState::disabled: return "disabled";
    case MemorySamplingState::waiting_for_sample: return "waiting_for_sample";
    case MemorySamplingState::ok: return "ok";
    case MemorySamplingState::unavailable: return "unavailable";
    }
    return "unavailable";
}

// 将采样、基线和差值状态映射到 JSON；调用方只为 valid 写入数值。
std::string_view reading_name(MemoryReadingState state)
{
    switch (state) {
    case MemoryReadingState::valid: return "valid";
    case MemoryReadingState::missing: return "missing";
    case MemoryReadingState::invalid: return "invalid";
    case MemoryReadingState::read_failed: return "read_failed";
    case MemoryReadingState::permission_denied: return "permission_denied";
    case MemoryReadingState::process_exited: return "process_exited";
    case MemoryReadingState::no_baseline: return "no_baseline";
    case MemoryReadingState::counter_reset: return "counter_reset";
    }
    return "invalid";
}

// 返回本轮 PID 目录的覆盖状态；各文件的失败原因由独立计数展示。
std::string_view scan_name(ProcessScanState state)
{
    switch (state) {
    case ProcessScanState::complete: return "complete";
    case ProcessScanState::partial: return "partial";
    case ProcessScanState::unavailable: return "unavailable";
    }
    return "unavailable";
}

// 无效值使用 null，保留 state 以区分字段缺失、没有基线、读取故障和计数回退。
void write_reading(std::ostream& output, MemoryReading reading)
{
    output << "{\"state\":\"" << reading_name(reading.state) << "\",\"value\":";
    if (reading.state == MemoryReadingState::valid)
        output << reading.value;
    else
        output << "null";
    output << '}';
}

// 将 Memory 规则枚举转换成阶段一已经发布的异常类型。
std::string_view memory_diagnosis_type(MemoryDiagnosisType type)
{
    switch (type) {
    case MemoryDiagnosisType::pressure: return "MEMORY_PRESSURE";
    case MemoryDiagnosisType::reclaim_pressure: return "MEMORY_RECLAIM_PRESSURE";
    case MemoryDiagnosisType::oom_risk: return "MEMORY_OOM_RISK";
    }
    return "UNKNOWN";
}

} // 命名空间结束

void write_memory_status(std::ostream& output, const MemorySnapshot& memory)
{
    output << std::setprecision(std::numeric_limits<double>::max_digits10)
           << "{\"state\":\"" << sampling_name(memory.state)
           << "\",\"sample_interval_ms\":" << memory.sample_interval_ms << ",\"sample\":";
    if (!memory.window_end_ns) {
        output << "null}";
        return;
    }
    const auto& evidence = memory.evidence;
    output << "{\"start_ns\":" << memory.window_start_ns << ",\"end_ns\":" << memory.window_end_ns
           << ",\"mem_total_kib\":";
    write_reading(output, memory.mem_total_kib);
    output << ",\"mem_available_kib\":";
    write_reading(output, memory.mem_available_kib);
    output << ",\"mem_available_percent\":";
    if (evidence.mem_available_percent)
        output << *evidence.mem_available_percent;
    else
        output << "null";
    output << ",\"direct_reclaim_scanned_pages_delta\":";
    write_reading(output, evidence.direct_reclaim_scanned_pages_delta);
    output << ",\"direct_reclaim_scanned_pages_per_sec\":";
    if (evidence.direct_reclaim_scanned_pages_per_sec)
        output << *evidence.direct_reclaim_scanned_pages_per_sec;
    else
        output << "null";
    output << ",\"oom_kills_delta\":";
    write_reading(output, evidence.oom_kills_delta);
    const auto& processes = memory.processes;
    output << ",\"process_scan\":{\"state\":\"" << scan_name(processes.state)
           << "\",\"valid\":" << processes.rss.size()
           << ",\"exited\":" << processes.exited << ",\"permission_denied\":" << processes.permission_denied
           << ",\"missing_rss\":" << processes.missing_rss << ",\"invalid_rss\":" << processes.invalid_rss
           << ",\"read_failed\":" << processes.read_failed << "}}}";
}

void write_memory_top(std::ostream& output, const MemorySnapshot& memory, std::size_t limit,
                      uint64_t start_ns, uint64_t end_ns)
{
    if (memory.processes.state == ProcessScanState::unavailable) {
        output << "null";
        return;
    }
    const auto& rss = memory.processes.rss;
    std::vector<ProcessRss> hotspots(std::min(limit, rss.size()));
    std::partial_sort_copy(rss.begin(), rss.end(), hotspots.begin(), hotspots.end(),
                           [](const auto& left, const auto& right) {
        if (left.rss_kib != right.rss_kib)
            return left.rss_kib > right.rss_kib;
        return left.pid < right.pid;
    });
    output << "{\"window_start_ns\":" << start_ns
           << ",\"window_end_ns\":" << end_ns
           << ",\"sample_start_ns\":" << memory.window_start_ns
           << ",\"sample_end_ns\":" << memory.window_end_ns
           << ",\"sort_by\":\"rss_kib_desc\",\"process_scan\":\"" << scan_name(memory.processes.state)
           << "\",\"items\":[";
    for (std::size_t index = 0; index < hotspots.size(); ++index) {
        if (index)
            output << ',';
        const auto& item = hotspots[index];
        output << "{\"pid\":" << item.pid << ",\"rss_kib\":" << item.rss_kib << '}';
    }
    output << "]}";
}

// 复用 Memory 已确认的告警及其有效字段；系统压力责任对象为 system。
void append_memory_diagnoses(std::vector<Diagnosis>& diagnoses, const MemorySnapshot& memory)
{
    for (const auto& result : memory.diagnoses) {
        if (!result)
            continue;
        Diagnosis diagnosis{memory_diagnosis_type(result->type), DiagnosisTargetKind::system, {},
                            result->window_start_ns, result->window_end_ns,
                            result->high_confidence ? DiagnosisConfidence::high : DiagnosisConfidence::medium, {}};
        const auto& evidence = result->evidence;
        if (evidence.mem_available_percent)
            diagnosis.evidence.push_back({"mem_available_percent", *evidence.mem_available_percent});
        if (evidence.direct_reclaim_scanned_pages_delta.state == MemoryReadingState::valid)
            diagnosis.evidence.push_back({"direct_reclaim_scanned_pages_delta", evidence.direct_reclaim_scanned_pages_delta.value});
        if (evidence.direct_reclaim_scanned_pages_per_sec)
            diagnosis.evidence.push_back({"direct_reclaim_scanned_pages_per_sec", *evidence.direct_reclaim_scanned_pages_per_sec});
        if (evidence.oom_kills_delta.state == MemoryReadingState::valid)
            diagnosis.evidence.push_back({"oom_kills_delta", evidence.oom_kills_delta.value});
        diagnoses.push_back(std::move(diagnosis));
    }
}

void write_memory_stats(std::ostream& out, const MemorySnapshot& memory, uint64_t start_ns, uint64_t end_ns)
{
    const auto& window = memory.window;
    if (!window.samples) {
        out << "null";
        return;
    }
    out << std::setprecision(std::numeric_limits<double>::max_digits10)
        << "{\"window_start_ns\":" << start_ns << ",\"window_end_ns\":" << end_ns
        << ",\"sample_count\":" << window.samples << ",\"sample_start_ns\":" << window.sample_start_ns
        << ",\"sample_end_ns\":" << memory.window_end_ns << ",\"min_available_percent\":";
    if (window.min_available_percent)
        out << *window.min_available_percent << ",\"min_available_ns\":" << window.min_available_ns;
    else
        out << "null,\"min_available_ns\":null";
    out << ",\"reclaim_duration_ns\":" << window.reclaim_duration_ns
        << ",\"direct_reclaim_scanned_pages_delta\":";
    if (window.reclaim_duration_ns)
        out << window.reclaim_pages << ",\"direct_reclaim_scanned_pages_per_sec\":"
            << 1e9 * window.reclaim_pages / window.reclaim_duration_ns;
    else
        out << "null,\"direct_reclaim_scanned_pages_per_sec\":null";
    out << ",\"oom_intervals\":" << window.oom_intervals << ",\"oom_kills_delta\":";
    if (window.oom_intervals)
        out << window.oom_kills;
    else
        out << "null";
    out << '}';
}
