#include "cpu/report.h"
#include "cpu/analyzer.h"
#include "cpu/collector.h"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <limits>
#include <sstream>
#include <tuple>
#include <utility>

// 输出当前 CPU 窗口诊断及可选的实际阈值；旧调用方可省略配置参数。
// 只读取输入，不采样，也不更改异常或恢复状态。
std::string report_cpu(const CpuDiagnosis& d, uint64_t window_start_ns,
                       uint64_t window_end_ns, uint64_t received_events,
                       const CpuAnalyzerConfig* config)
{
    std::ostringstream out;
    out << "{\"type\":\"cpu_summary\",\"window_start_ns\":" << window_start_ns
        << ",\"window_end_ns\":" << window_end_ns
        << ",\"received_events\":" << received_events;
    if (config) {
        // 保留足够有效位数，使配置中的小数阈值能够从 JSON 精确回读。
        out << std::setprecision(std::numeric_limits<double>::max_digits10);
        out << ",\"thresholds\":{\"high_usage_threshold_percent\":" << config->high_usage_threshold_percent
            << ",\"recovery_threshold_percent\":" << config->recovery_threshold_percent
            << ",\"runqueue_delay_threshold_ns\":" << config->runqueue_delay_threshold_ns
            << ",\"alert_consecutive_samples\":" << config->alert_consecutive_samples
            << ",\"recovery_consecutive_samples\":" << config->recovery_consecutive_samples << '}';
    }
    out << ",\"diagnosis\":{\"type\":\"" << cpu_diagnosis_state_name(d.state) << '"'
        << ",\"system_usage_percent\":" << d.system_usage_percent
        << ",\"culprit_pid\":" << d.culprit_pid
        << ",\"culprit_tid\":" << d.culprit_tid
        << ",\"culprit_process_usage_percent\":" << d.culprit_process_usage_percent
        << ",\"culprit_thread_usage_percent\":" << d.culprit_thread_usage_percent
        << ",\"culprit_oncpu_time_ns\":" << d.culprit_oncpu_time_ns
        << ",\"runtime_valid\":" << std::boolalpha << d.culprit_runtime_valid
        << ",\"runtime_window_ns\":" << d.culprit_runtime_window_ns
        << ",\"runtime_uncertainty_ns\":" << d.culprit_runtime_uncertainty_ns
        << ",\"culprit_runqueue_delay_ns\":" << d.culprit_runqueue_delay_ns
        << ",\"victim_pid\":" << d.victim_pid
        << ",\"victim_tid\":" << d.victim_tid
        << ",\"victim_max_runqueue_delay_ns\":" << d.victim_max_runqueue_delay_ns
        << ",\"average_runqueue_delay_ns\":" << d.average_runqueue_delay_ns
        << ",\"max_runqueue_delay_ns\":" << d.max_runqueue_delay_ns
        << ",\"consecutive_samples\":" << d.consecutive_samples << "}}\n";
    return out.str();
}

// 将已确认的 CPU 告警放入报告；责任线程来自 CPU 使用率，排队受害线程另作为证据保留。
void append_cpu_diagnoses(std::vector<Diagnosis>& diagnoses, const CpuAnalyzer& analysis)
{
    const auto* trigger = analysis.active_evidence();
    if (!trigger)
        return;
    const auto& sample = trigger->sample;
    Diagnosis diagnosis{cpu_diagnosis_state_name(analysis.diagnosis().state),
                        DiagnosisTargetKind::unknown, {},
                        trigger->window_start_ns, trigger->window_end_ns, DiagnosisConfidence::low,
                        {{"system_usage_percent", sample.system_usage_percent},
                         {"runtime_valid", sample.culprit_runtime_valid},
                         {"scheduling_evidence_valid", trigger->scheduling_evidence_valid}}};
    if (sample.culprit_pid) {
        diagnosis.target_kind = DiagnosisTargetKind::process;
        diagnosis.target_identity.push_back({"pid", uint64_t{sample.culprit_pid}});
        diagnosis.confidence = DiagnosisConfidence::medium;
        diagnosis.evidence.push_back({"culprit_process_usage_percent", sample.culprit_process_usage_percent});
        if (sample.culprit_tid) {
            diagnosis.target_kind = DiagnosisTargetKind::thread;
            diagnosis.target_identity.push_back({"tid", uint64_t{sample.culprit_tid}});
            diagnosis.evidence.push_back({"culprit_thread_usage_percent", sample.culprit_thread_usage_percent});
        }
        if (sample.culprit_runtime_valid) {
            diagnosis.confidence = DiagnosisConfidence::high;
            diagnosis.evidence.push_back({"culprit_oncpu_time_ns", sample.culprit_oncpu_time_ns});
            diagnosis.evidence.push_back({"runtime_window_ns", sample.culprit_runtime_window_ns});
            diagnosis.evidence.push_back({"runtime_uncertainty_ns", sample.culprit_runtime_uncertainty_ns});
        }
    }
    if (trigger->scheduling_evidence_valid) {
        diagnosis.evidence.push_back({"average_runqueue_delay_ns", sample.average_runqueue_delay_ns});
        diagnosis.evidence.push_back({"max_runqueue_delay_ns", sample.max_runqueue_delay_ns});
        if (sample.victim_tid) {
            diagnosis.evidence.push_back({"victim_pid", uint64_t{sample.victim_pid}});
            diagnosis.evidence.push_back({"victim_tid", uint64_t{sample.victim_tid}});
            diagnosis.evidence.push_back({"victim_max_runqueue_delay_ns", sample.victim_max_runqueue_delay_ns});
        }
    }
    diagnoses.push_back(std::move(diagnosis));
}

void write_cpu_top(std::ostream& output, const CpuUsageObservation& cpu_window, std::size_t limit)
{
    output << std::setprecision(std::numeric_limits<double>::max_digits10);
    struct CpuHotspot {
        uint32_t pid;
        const CpuThreadUsageObservation* metrics;
    };
    std::vector<CpuHotspot> hotspots;
    for (const auto& process_usage : cpu_window.processes)
        for (const auto& thread_usage : process_usage.threads)
            if (std::isfinite(thread_usage.usage_percent) && thread_usage.usage_percent >= 0)
                hotspots.push_back({process_usage.pid, &thread_usage});
    // 跨进程比较线程，使用率相同则按 PID 和 TID 排序，使热点顺序稳定。
    std::sort(hotspots.begin(), hotspots.end(), [](const auto& left, const auto& right) {
        if (left.metrics->usage_percent != right.metrics->usage_percent)
            return left.metrics->usage_percent > right.metrics->usage_percent;
        return std::tie(left.pid, left.metrics->tid) < std::tie(right.pid, right.metrics->tid);
    });
    output << '[';
    for (std::size_t index = 0; index < std::min(limit, hotspots.size()); ++index) {
        const auto& entry = hotspots[index];
        const auto& metrics = *entry.metrics;
        if (index)
            output << ',';
        output << "{\"pid\":" << entry.pid << ",\"tid\":" << metrics.tid
               << ",\"usage_percent\":" << metrics.usage_percent
               << ",\"runtime_valid\":" << std::boolalpha << metrics.runtime_valid
               << ",\"runtime_ns\":" << metrics.runtime_ns
               << ",\"runtime_window_ns\":" << metrics.runtime_window_ns
               << ",\"runtime_uncertainty_ns\":" << metrics.runtime_uncertainty_ns << '}';
    }
    output << ']';
}
