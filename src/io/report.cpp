#include "io/report.h"

#include <algorithm>
#include <ostream>
#include <tuple>

namespace {

// status 输出采集健康时写入探针计数，保留事件丢失和请求生命周期字段。
void write_io_probe_health(std::ostream& out, const IoProbeHealth& h)
{
    const char* names[] = {"issue", "complete", "partial", "requeue", "unmatched",
        "map_update_fail", "map_delete_fail", "ringbuf_drop", "bad_timestamp",
        "read_fail", "emitted", "reissue"};
    const char* life[] = {"requeued_completed", "completed_requeues", "max_requeues",
        "unexpected_reissue", "release_cleanup"};
    out << "{\"pending\":" << h.pending;
    for (std::size_t i = 0; i < h.stats.size(); ++i)
        out << ",\"" << names[i] << "\":" << h.stats[i];
    for (std::size_t i = 0; i < h.lifecycle.size(); ++i)
        out << ",\"" << life[i] << "\":" << h.lifecycle[i];
    out << '}';
}

} // 命名空间结束

void write_io_stats(std::ostream& o, const IoReport& r)
{
    o << "{\"window_start_ns\":" << r.window_start_ns
      << ",\"window_end_ns\":" << r.window_end_ns
      << ",\"latency_threshold_ns\":" << r.latency_threshold_ns
      << ",\"min_samples\":" << r.min_samples
      << ",\"alert_consecutive_windows\":" << r.alert_consecutive_windows
      << ",\"recovery_consecutive_windows\":" << r.recovery_consecutive_windows
      << ",\"window_complete\":" << (r.window_complete ? "true" : "false")
      << ",\"invalid_events\":" << r.invalid_events
      << ",\"late_events\":" << r.late_events
      << ",\"capacity_drops\":" << r.capacity_drops << ",\"devices\":[";
    bool first = true;
    for (const auto& s : r.devices) {
        if (!first) o << ',';
        first = false;
        o << "{\"device\":\"" << s.major << ':' << s.minor
          << "\",\"dev_major\":" << s.major << ",\"dev_minor\":" << s.minor
          << ",\"sample_count\":" << s.count << ",\"bytes\":" << s.bytes
          << ",\"reads\":" << s.reads << ",\"writes\":" << s.writes
          << ",\"error_count\":" << s.errors
          << ",\"avg_duration_ns\":" << s.avg_duration_ns
          << ",\"p95_duration_ns\":" << s.p95_duration_ns
          << ",\"p99_duration_ns\":" << s.p99_duration_ns
          << ",\"window_abnormal\":" << (s.window_abnormal ? "true" : "false");
        // 待确认的次数随设备统计输出，告警确认后的次数随 Diagnosis 输出，空窗也能看到恢复进度。
        if (!s.io_latency)
            o << ",\"abnormal_windows\":" << s.abnormal_windows;
        o << '}';
    }
    o << "]}";
}

// 为每个持续告警的设备写入原始触发证据；恢复进度随持续告警发布，分位数仍取原证据窗。
void append_io_diagnoses(std::vector<Diagnosis>& diagnoses, const IoReport& report)
{
    for (const auto& result : report.diagnoses) {
        const auto& evidence = result.evidence;
        const bool incomplete = evidence.invalid_events || evidence.late_events || evidence.capacity_drops;
        diagnoses.push_back({"IO_LATENCY", DiagnosisTargetKind::device,
                             {{"dev_major", uint64_t{result.major}}, {"dev_minor", uint64_t{result.minor}}},
                             evidence.window_start_ns, evidence.window_end_ns,
                             incomplete ? DiagnosisConfidence::medium : DiagnosisConfidence::high,
                             {{"sample_count", evidence.sample_count}, {"p95_duration_ns", evidence.p95_duration_ns},
                              {"p99_duration_ns", evidence.p99_duration_ns},
                              {"invalid_events", evidence.invalid_events}, {"late_events", evidence.late_events},
                              {"capacity_drops", evidence.capacity_drops},
                              {"abnormal_windows", uint64_t{result.abnormal_windows}},
                              {"recovery_windows", uint64_t{result.recovery_windows}}}});
    }
}

IoSnapshot make_io_snapshot(bool enabled, const IoAnalyzer& analysis,
                            const std::optional<IoProbeHealth>& health)
{
    IoSnapshot state;
    state.enabled = enabled;
    if (enabled) {
        state.counters = analysis.counters();
        state.report = analysis.report();
        state.probe = health;
    }
    return state;
}

void write_io_health(std::ostream& out, const IoSnapshot& snapshot)
{
    if (!snapshot.enabled) {
        out << "null";
        return;
    }
    out << "{\"received\":" << snapshot.counters.received << ",\"invalid\":" << snapshot.counters.invalid
        << ",\"late_events\":" << snapshot.counters.late << ",\"capacity_drops\":" << snapshot.counters.capacity_drops
        << ",\"reads\":" << snapshot.counters.reads << ",\"writes\":" << snapshot.counters.writes
        << ",\"bytes\":" << snapshot.counters.bytes << ",\"probe\":";
    if (snapshot.probe)
        write_io_probe_health(out, *snapshot.probe);
    else
        out << "null";
    out << '}';
}

void write_io_top(std::ostream& output, const IoReport& report, std::size_t limit)
{
    std::vector<const IoStats*> hotspots;
    for (const auto& device_stats : report.devices)
        if (device_stats.count)
            hotspots.push_back(&device_stats);
    // 优先列出尾部延迟较高的设备，P95 相同时用主次设备号固定顺序。
    std::sort(hotspots.begin(), hotspots.end(), [](const auto* left, const auto* right) {
        if (left->p95_duration_ns != right->p95_duration_ns)
            return left->p95_duration_ns > right->p95_duration_ns;
        return std::tie(left->major, left->minor) < std::tie(right->major, right->minor);
    });
    output << '[';
    for (std::size_t index = 0; index < std::min(limit, hotspots.size()); ++index) {
        const auto& device_stats = *hotspots[index];
        if (index)
            output << ',';
        output << "{\"device\":\"" << device_stats.major << ':' << device_stats.minor
               << "\",\"dev_major\":" << device_stats.major << ",\"dev_minor\":" << device_stats.minor
               << ",\"sample_count\":" << device_stats.count << ",\"bytes\":" << device_stats.bytes
               << ",\"avg_duration_ns\":" << device_stats.avg_duration_ns
               << ",\"p95_duration_ns\":" << device_stats.p95_duration_ns
               << ",\"p99_duration_ns\":" << device_stats.p99_duration_ns
               << ",\"error_count\":" << device_stats.errors << '}';
    }
    output << ']';
}
