#include "io/report.h"

#include <algorithm>
#include <sstream>
#include <tuple>

namespace {

// 构造 I/O 明细时序列化已采集的探针计数，保留事件丢失和请求生命周期字段。
std::string io_probe_health_json(const IoProbeHealth& h)
{
    const char* names[] = {"issue", "complete", "partial", "requeue", "unmatched",
        "map_update_fail", "map_delete_fail", "ringbuf_drop", "bad_timestamp",
        "read_fail", "emitted", "reissue"};
    const char* life[] = {"requeued_completed", "completed_requeues", "max_requeues",
        "unexpected_reissue", "release_cleanup"};
    std::ostringstream out;
    out << "{\"type\":\"io_probe_stats\",\"pending\":" << h.pending;
    for (std::size_t i = 0; i < h.stats.size(); ++i)
        out << ",\"" << names[i] << "\":" << h.stats[i];
    for (std::size_t i = 0; i < h.lifecycle.size(); ++i)
        out << ",\"" << life[i] << "\":" << h.lifecycle[i];
    out << '}';
    return out.str();
}

} // 命名空间结束

std::string report_io(const IoReport& r)
{
    std::ostringstream o;
    o << "{\"type\":\"io_summary\",\"window_start_ns\":" << r.window_start_ns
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
          << ",\"window_abnormal\":" << (s.window_abnormal ? "true" : "false")
          << ",\"abnormal_windows\":" << s.abnormal_windows
          << ",\"recovery_windows\":" << s.recovery_windows
          << ",\"diagnosis\":\"" << (s.io_latency ? "IO_LATENCY" : "NORMAL") << "\"}";
    }
    o << "],\"diagnoses\":[";
    first = true;
    for (const auto& d : r.diagnoses) {
        if (!first) o << ',';
        first = false;
        o << "{\"device\":\"" << d.major << ':' << d.minor
          << "\",\"diagnosis\":\"IO_LATENCY\",\"abnormal_windows\":" << d.abnormal_windows
          << ",\"recovery_windows\":" << d.recovery_windows << '}';
    }
    o << "]}";
    return o.str();
}

// 为每个持续告警的设备写入原始触发证据；空窗中的恢复计数和探针健康仍通过 I/O 明细查询。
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
                              {"capacity_drops", evidence.capacity_drops}}});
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

std::string io_snapshot_json(const IoSnapshot& snapshot)
{
    std::ostringstream out;
    out << "{\"type\":\"io_status\",\"enabled\":" << (snapshot.enabled ? "true" : "false")
        << ",\"received\":" << snapshot.counters.received << ",\"invalid\":" << snapshot.counters.invalid
        << ",\"late_events\":" << snapshot.counters.late << ",\"capacity_drops\":" << snapshot.counters.capacity_drops
        << ",\"reads\":" << snapshot.counters.reads << ",\"writes\":" << snapshot.counters.writes
        << ",\"bytes\":" << snapshot.counters.bytes
        << ",\"probe\":" << (snapshot.probe ? io_probe_health_json(*snapshot.probe) : "null")
        << ",\"report\":" << (snapshot.report ? report_io(*snapshot.report) : "null") << '}';
    return out.str();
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
