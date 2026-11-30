#include "memory_snapshot_json.h"

#include <algorithm>
#include <iomanip>
#include <limits>
#include <ostream>
#include <string_view>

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

// 将 Memory 规则类型映射到 report 使用的异常类型。
std::string_view diagnosis_name(MemoryDiagnosisType type)
{
    switch (type) {
    case MemoryDiagnosisType::pressure: return "MEMORY_PRESSURE";
    case MemoryDiagnosisType::reclaim_pressure: return "MEMORY_RECLAIM_PRESSURE";
    case MemoryDiagnosisType::oom_risk: return "MEMORY_OOM_RISK";
    }
    return {};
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

void write_memory_top(std::ostream& output, const MemorySnapshot& memory, std::size_t limit)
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
    output << "{\"window_start_ns\":" << memory.window_start_ns
           << ",\"window_end_ns\":" << memory.window_end_ns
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

void write_memory_diagnoses(std::ostream& output, const MemorySnapshot& memory)
{
    output << std::setprecision(std::numeric_limits<double>::max_digits10) << '[';
    bool first_diagnosis = true;
    for (const auto& diagnosis : memory.diagnoses) {
        if (!diagnosis)
            continue;
        if (!first_diagnosis)
            output << ',';
        first_diagnosis = false;
        output << "{\"type\":\"" << diagnosis_name(diagnosis->type) << "\",\"target\":{\"kind\":\"system\"}"
               << ",\"window\":{\"start_ns\":" << diagnosis->window_start_ns
               << ",\"end_ns\":" << diagnosis->window_end_ns << "},\"confidence\":\""
               << (diagnosis->high_confidence ? "high" : "medium") << "\",\"evidence\":{";
        bool first_metric = true;
        const auto write_metric = [&](std::string_view name, auto value) {
            if (!first_metric)
                output << ',';
            first_metric = false;
            output << '"' << name << "\":" << value;
        };
        const auto& evidence = diagnosis->evidence;
        if (evidence.mem_available_percent)
            write_metric("mem_available_percent", *evidence.mem_available_percent);
        if (evidence.direct_reclaim_scanned_pages_delta.state == MemoryReadingState::valid)
            write_metric("direct_reclaim_scanned_pages_delta", evidence.direct_reclaim_scanned_pages_delta.value);
        if (evidence.direct_reclaim_scanned_pages_per_sec)
            write_metric("direct_reclaim_scanned_pages_per_sec", *evidence.direct_reclaim_scanned_pages_per_sec);
        if (evidence.oom_kills_delta.state == MemoryReadingState::valid)
            write_metric("oom_kills_delta", evidence.oom_kills_delta.value);
        output << "}}";
    }
    output << ']';
}
