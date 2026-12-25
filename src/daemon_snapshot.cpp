#include "daemon_snapshot.h"
#include "cpu/collector.h"
#include "cpu/report.h"
#include "diagnosis_reporter.h"
#include "io/report.h"
#include "lock/report.h"
#include "memory/report.h"
#include "syscall/report.h"

#include <sstream>
#include <utility>
#include <vector>
#include <unistd.h>

namespace {

constexpr std::size_t hotspot_limit = 10;

// 把模块开关、首次结算和缺失读数映射为状态；完整的空窗口仍算可用。
const char* sampling_name(bool enabled, bool ready, bool unavailable = false)
{
    if (!enabled)
        return "disabled";
    if (unavailable)
        return "unavailable";
    return ready ? "ok" : "waiting_for_sample";
}

// status 和逐窗报告都保留暂存容量、发布时的深度和运行期峰值、丢弃总数。
void write_pending_events(std::ostream& out, const PendingEvents& pending)
{
    out << "{\"capacity\":" << pending.capacity << ",\"depth\":" << pending.depth
        << ",\"peak\":" << pending.peak << ",\"capacity_drops\":" << pending.capacity_drops << '}';
}

// 实际启用项加上主动降级项就是原始请求。保留旧 modules 的布尔值和五个键。
void write_modules(std::ostream& out, const kylinrca::AppConfig& settings, const DegradedModules& degraded)
{
    const auto flags = [&](bool requested) {
        const auto enabled = [&](const char* name, bool active) {
            return active || (requested && degraded.count(name));
        };
        out << "{\"syscall\":" << enabled("syscall", settings.enable_syscall)
            << ",\"cpu\":" << enabled("cpu", settings.enable_cpu)
            << ",\"lock\":" << enabled("lock", settings.enable_lock)
            << ",\"io\":" << enabled("io", settings.enable_io)
            << ",\"memory\":" << settings.enable_memory << '}';
    };
    out << ",\"modules\":";
    flags(false);
    out << ",\"requested_modules\":";
    flags(true);
    out << ",\"allow_module_fallback\":" << settings.allow_module_fallback << ",\"degraded_modules\":{";
    bool first = true;
    for (const auto& [name, result] : degraded) {
        if (!first) out << ',';
        first = false;
        write_json_string(out, name);
        out << ":{\"status\":\"" << (result.status == CapabilityStatus::NotBuilt ? "not_built" : "unsupported")
            << "\",\"stage\":";
        write_json_string(out, result.stage);
        out << ",\"error\":" << result.error << ",\"reason\":";
        write_json_string(out, result.reason);
        out << '}';
    }
    out << '}';
}

// 汇总窗口是否可用及部分证据的有效性，查询者可以区分空闲、等待和采样中断。
std::string make_status_json(const kylinrca::AppConfig& settings,
                             const AnalysisProgress& progress, const CpuWindow& cpu,
                             const LockAnalyzer& lock, const IoSnapshot& io, const MemorySnapshot& memory,
                             const std::string& io_health, const DegradedModules& degraded)
{
    std::ostringstream output;
    output << std::boolalpha
           << "{\"state\":\"running\",\"pid\":" << getpid()
           << ",\"snapshot_id\":" << progress.snapshot_id
           << ",\"started_ns\":" << progress.started_ns
           << ",\"updated_ns\":" << progress.window_end_ns
           << ",\"queue_dropped\":" << progress.queue_dropped
           << ",\"completed_windows\":" << progress.completed_windows
           << ",\"window_start_ns\":" << progress.window_start_ns
           << ",\"window_end_ns\":" << progress.window_end_ns
           << ",\"late_syscalls\":" << progress.late_syscalls
           << ",\"pending_events\":";
    write_pending_events(output, progress.pending);
    output << ",\"cpu_sample_interval_ms\":" << progress.cpu_interval_ms
           << ",\"window_ms\":" << settings.window_ms;
    write_modules(output, settings, degraded);
    output << ",\"processed_events\":{\"syscall\":" << progress.syscall_events
           << ",\"cpu\":" << progress.cpu_events
           << ",\"lock\":" << progress.lock_events
           << ",\"io\":" << progress.io_events << "},\"sampling\":{"
           << "\"syscall\":\"" << sampling_name(settings.enable_syscall, progress.completed_windows != 0)
           << "\",\"cpu\":\"" << sampling_name(settings.enable_cpu, cpu.samples != 0,
                                                 cpu.failed_samples != 0)
           << "\",\"lock\":\"" << sampling_name(settings.enable_lock, lock.window_end_ns() != 0)
           << "\",\"io\":\"" << sampling_name(settings.enable_io, bool(io.report), io.report && !io.probe)
           << "\"},\"cpu_scheduling_evidence_valid\":";
    if (settings.enable_cpu && cpu.samples)
        output << cpu.scheduling_evidence_valid;
    else
        output << "null";
    output << ",\"io\":" << io_health << ",\"memory\":";
    write_memory_status(output, memory);
    output << '}';
    return output.str();
}

// 构建快照时收集各模块已确认的告警，两种格式共用返回的结果。
std::vector<Diagnosis> collect_diagnoses(const std::optional<Diagnosis>& syscall,
                                        const CpuAnalyzer* cpu, const LockAnalyzer& lock,
                                        const IoSnapshot& io, const MemorySnapshot& memory)
{
    std::vector<Diagnosis> diagnoses;
    if (syscall)
        diagnoses.push_back(*syscall);
    if (cpu) append_cpu_diagnoses(diagnoses, *cpu);
    append_lock_diagnoses(diagnoses, lock);
    if (io.report)
        append_io_diagnoses(diagnoses, *io.report);
    append_memory_diagnoses(diagnoses, memory);
    return diagnoses;
}

} // 本文件快照辅助函数命名空间结束

/*创建 SnapshotStore 对象时，用传入的 initial_snapshot 创建一份只读快照，
    并把管理它的共享指针保存到内部成员变量 current_snapshot_ 中。*/
SnapshotStore::SnapshotStore(DaemonSnapshot initial_snapshot)
{
    publish(std::move(initial_snapshot));
}

std::shared_ptr<const DaemonSnapshot> SnapshotStore::publish(DaemonSnapshot next_snapshot)
{
    const auto published = std::make_shared<DaemonSnapshot>(std::move(next_snapshot));
    std::shared_ptr<const DaemonSnapshot> previous;
    {
        std::lock_guard<std::mutex> guard(mutex_);
        published->progress.published_ns = cpu_monotonic_ns();
        previous = std::exchange(current_snapshot_, published);
    }
    // 在锁外释放旧快照；已有查询持有共享指针时，旧快照会继续保留。
    return published;
}

std::shared_ptr<const DaemonSnapshot> SnapshotStore::read() const
{
    std::lock_guard<std::mutex> guard(mutex_);
    return current_snapshot_;
}

DaemonSnapshot make_daemon_snapshot(const kylinrca::AppConfig& settings,
                                  const AnalysisProgress& progress,
                                  const SyscallAnalyzer& syscall_totals,
                                  const SyscallAnalyzer& syscall_window,
                                  const CpuWindow& cpu_window,
                                  const CpuAnalyzer& cpu_analysis,
                                  const LockAnalyzer& lock_analysis,
                                  const IoSnapshot& io_state,
                                  const MemorySnapshot& memory,
                                  const std::optional<Diagnosis>& syscall_diagnosis,
                                  const DegradedModules& degraded)
{
    // 先从分析器读取同一次发布的诊断。JSON 在发布前生成，Markdown 查询仍读取这个值。
    DiagnosisReport diagnosis_report{progress.snapshot_id, progress.window_end_ns, progress.final,
                                     collect_diagnoses(syscall_diagnosis, settings.enable_cpu ? &cpu_analysis : nullptr,
                                                       lock_analysis, io_state, memory), progress.window_diagnoses};
    std::ostringstream hotspots;
    hotspots << "{\"snapshot_id\":" << progress.snapshot_id
             << ",\"updated_ns\":" << progress.window_end_ns << ",\"limit\":" << hotspot_limit;
    hotspots << ",\"syscall\":";
    if (settings.enable_syscall && progress.completed_windows) {
        hotspots << "{\"window_start_ns\":" << progress.window_start_ns
             << ",\"window_end_ns\":" << progress.window_end_ns
             << ",\"sort_by\":\"total_duration_ns_desc\",\"items\":";
        write_syscall_top(hotspots, syscall_window, hotspot_limit);
        hotspots << '}';
    } else {
        hotspots << "null";
    }
    hotspots << ",\"cpu\":";
    if (settings.enable_cpu && cpu_window.samples) {
        hotspots << "{\"window_start_ns\":" << progress.window_start_ns
             << ",\"window_end_ns\":" << progress.window_end_ns
             << ",\"sample_start_ns\":" << cpu_window.sample_start_ns
             << ",\"sample_end_ns\":" << cpu_window.sample_end_ns
             << ",\"sort_by\":\"usage_percent_desc\",\"items\":";
        write_cpu_top(hotspots, cpu_window, hotspot_limit);
        hotspots << '}';
    } else {
        hotspots << "null";
    }
    hotspots << ",\"lock\":";
    if (settings.enable_lock && lock_analysis.window_end_ns()) {
        hotspots << "{\"window_start_ns\":" << lock_analysis.window_start_ns()
             << ",\"window_end_ns\":" << lock_analysis.window_end_ns()
             << ",\"sort_by\":\"total_wait_ns_desc\",\"items\":";
        write_lock_top(hotspots, lock_analysis, hotspot_limit);
        hotspots << '}';
    } else {
        hotspots << "null";
    }
    hotspots << ",\"io\":";
    if (io_state.enabled && io_state.report) {
        const auto& io_report = *io_state.report;
        hotspots << "{\"window_start_ns\":" << io_report.window_start_ns
                 << ",\"window_end_ns\":" << io_report.window_end_ns
                 << ",\"window_complete\":" << std::boolalpha << io_report.window_complete
                 << ",\"sort_by\":\"p95_duration_ns_desc\",\"items\":";
        write_io_top(hotspots, io_report, hotspot_limit);
        hotspots << '}';
    } else {
        hotspots << "null";
    }
    hotspots << ",\"memory\":";
    write_memory_top(hotspots, memory, hotspot_limit, progress.window_start_ns, progress.window_end_ns);
    hotspots << '}';

    std::ostringstream health;
    write_io_health(health, io_state);
    const auto io_health = health.str();

    std::string report_json;
    std::ostringstream reports;
    reports << std::boolalpha << "{\"snapshot_id\":" << diagnosis_report.snapshot_id
            << ",\"queue_dropped\":" << progress.queue_dropped
            << ",\"updated_ns\":" << diagnosis_report.updated_ns << ",\"final\":" << diagnosis_report.final
            << ",\"window_start_ns\":" << progress.window_start_ns
            << ",\"window_end_ns\":" << progress.window_end_ns
            << ",\"window_complete\":" << progress.complete
            << ",\"completed_windows\":" << progress.completed_windows
            << ",\"pending_events\":";
    write_pending_events(reports, progress.pending);
    reports << ",\"syscall\":";
    if (settings.enable_syscall) {
        reports << "{\"since_ns\":" << progress.started_ns << ",\"until_ns\":"
                << progress.window_end_ns << ",\"processes\":";
        // 累计表通常占报告的大部分。只用流格式化前后两段，避免 C++17 的 str() 复制整张表。
        report_json = reports.str();
        reports.str({});
        append_syscall_stats(report_json, syscall_totals);
        reports << '}';
    } else {
        reports << "null";
    }
    reports << ",\"cpu\":";
    if (settings.enable_cpu && cpu_window.samples)
        write_cpu_stats(reports, cpu_window, cpu_analysis, progress.window_start_ns, progress.window_end_ns);
    else
        reports << "null";
    reports << ",\"lock\":";
    if (settings.enable_lock && lock_analysis.window_end_ns())
        write_lock_stats(reports, lock_analysis, settings.window_ns());
    else
        reports << "null";
    reports << ",\"io\":";
    if (io_state.report)
        write_io_stats(reports, *io_state.report);
    else
        reports << "null";
    reports << ",\"memory\":";
    write_memory_stats(reports, memory, progress.window_start_ns, progress.window_end_ns);
    // 退出时 Socket 即将关闭，最终 NDJSON 留下同批累计计数供核对。
    if (progress.final)
        reports << ",\"io_health\":" << io_health;
    reports << ",\"diagnoses\":";
    write_diagnoses_json(reports, diagnosis_report.diagnoses);
    reports << ",\"window_diagnoses\":";
    write_diagnoses_json(reports, diagnosis_report.window_diagnoses);
    reports << '}';

    report_json += reports.str();
    return {make_status_json(settings, progress, cpu_window, lock_analysis, io_state, memory, io_health, degraded),
            hotspots.str(), std::move(report_json), std::move(diagnosis_report), progress};
}
