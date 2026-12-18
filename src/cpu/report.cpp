#include "cpu/report.h"
#include "cpu/analyzer.h"
#include "cpu/collector.h"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <limits>
#include <ostream>
#include <tuple>
#include <utility>

// 快照输出本窗有效统计和实际阈值。告警证据由已确认的触发窗口单独提供。
void write_cpu_stats(std::ostream& out, const CpuWindow& window, const CpuAnalyzer& analysis,
                     uint64_t start_ns, uint64_t end_ns)
{
    const auto& config = analysis.config();
    const auto& stats = window.waits;
    out << std::setprecision(std::numeric_limits<double>::max_digits10)
        << "{\"window_start_ns\":" << start_ns
        << ",\"window_end_ns\":" << end_ns
        << ",\"sample_start_ns\":" << window.sample_start_ns
        << ",\"sample_end_ns\":" << window.sample_end_ns
        << ",\"valid_duration_ns\":" << window.duration_ns
        << ",\"sample_count\":" << window.samples
        << ",\"failed_samples\":" << window.failed_samples
        << ",\"system_usage_percent\":" << window.system_usage_percent;
    if (window.scheduling_evidence_valid)
        out << ",\"average_runqueue_delay_ns\":" << stats.average_runqueue_delay_ns()
            << ",\"max_runqueue_delay_ns\":" << stats.max_runqueue_delay_ns
            << ",\"runqueue_count\":" << stats.runqueue_count;
    if (window.scheduling_evidence_valid && stats.tid)
        out << ",\"victim_pid\":" << stats.pid << ",\"victim_tid\":" << stats.tid;
    out << ",\"thresholds\":{\"high_usage_threshold_percent\":" << config.high_usage_threshold_percent
        << ",\"recovery_threshold_percent\":" << config.recovery_threshold_percent
        << ",\"runqueue_delay_threshold_ns\":" << config.runqueue_delay_threshold_ns
        << ",\"alert_consecutive_samples\":" << config.alert_consecutive_samples
        << ",\"recovery_consecutive_samples\":" << config.recovery_consecutive_samples << "}}";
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
        if (sample.culprit_tid)
            diagnosis.evidence.push_back({"culprit_runqueue_delay_ns", sample.culprit_runqueue_delay_ns});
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

void write_cpu_top(std::ostream& output, const CpuWindow& cpu_window, std::size_t limit)
{
    output << std::setprecision(std::numeric_limits<double>::max_digits10);
    struct CpuHotspot {
        uint32_t pid;
        const CpuThreadUsageObservation* metrics;
    };
    std::vector<CpuHotspot> hotspots;
    for (const auto& [identity, thread] : cpu_window.threads)
        if (std::isfinite(thread.usage_percent) && thread.usage_percent >= 0)
            hotspots.push_back({identity.first, &thread});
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
