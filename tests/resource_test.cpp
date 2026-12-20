#include "resource_sampler.h"

#include <stdexcept>
#include <string_view>

namespace {
// 对照数值或失败原因，确保无效样本不会误报为有效零值。
void check(ResourceRate result, double value, std::string_view reason = {})
{
    if (result.value != value || (result.reason ? result.reason : "") != reason)
        throw std::runtime_error("unexpected resource metric");
}
}

// 用固定的进程时钟和快照时钟分别验证两条差分路径，涵盖丢样、重启和计数回退。
int main()
{
    using resource::cpu_rate;
    using resource::event_rate;
    ThreadCpuStatSample a;
    a.pid = a.tid = 42;
    a.sampled_at_ns = 1000000000;
    a.utime = 50;
    auto b = a;
    b.sampled_at_ns += 2000000000;
    b.utime += 200;
    b.stime += 50;
    check(cpu_rate(a, std::nullopt, 100), 0, "read_failed");
    check(cpu_rate(std::nullopt, a, 100), 0, "no_baseline");
    check(cpu_rate(a, b, 100), 125);
    check(cpu_rate(a, a, 100), 0, "invalid_time");
    b.utime = 49;
    check(cpu_rate(a, b, 100), 0, "counter_reset");
    ++b.starttime_ticks;
    check(cpu_rate(a, b, 100), 0, "new_process");

    QueueStats first;
    first.sampled_ns = 1000000000;
    auto next = first;
    check(resource::queue_rate(nullptr, next, &QueueStats::enqueued), 0, "no_baseline");
    check(resource::queue_rate(&first, next, &QueueStats::enqueued), 0, "invalid_time");
    next.sampled_ns += 2000000000;
    next.enqueued = 100;
    next.dequeued = 40;
    check(resource::queue_rate(&first, next, &QueueStats::enqueued), 50);
    check(resource::queue_rate(&first, next, &QueueStats::dequeued), 20);

    AnalysisProgress before;
    before.io_events = 10;
    auto after = before;
    const auto field = &AnalysisProgress::io_events;
    check(event_rate(nullptr, after, field), 0, "no_baseline");
    check(event_rate(&before, after, field), 0, "repeated_snapshot");
    ++after.snapshot_id;
    check(event_rate(&before, after, field), 0, "invalid_time");
    after.window_end_ns = 500000000;
    check(event_rate(&before, after, field), 0);
    after.io_events += 10;
    check(event_rate(&before, after, field), 20);
    after.io_events = 1;
    check(event_rate(&before, after, field), 0, "counter_reset");
    ++after.started_ns;
    check(event_rate(&before, after, field), 0, "new_process");
}
