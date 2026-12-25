// 离线回放通过真实入口队列、分析线程及快照组装路径。标准输出保留完整报告，标准错误单列开销。
#include "daemon_analysis.h"

#include <chrono>
#include <ctime>
#include <iostream>
#include <string>
#include <sys/resource.h>
#include <thread>

// queue 反复更新少量对象，churn 每个窗口换一批 PID。每窗至多入队一个容量，
// 等待发布后再送下一窗，保证前后两版处理相同事件，不以丢弃换取吞吐量。
int main(int argc, char** argv)
{
    if (argc != 2 || (std::string(argv[1]) != "queue" && std::string(argv[1]) != "churn"))
        return 2;
    const bool churn = std::string(argv[1]) == "churn";
    const unsigned windows = churn ? 32 : 128;
    constexpr unsigned count = 4096;
    constexpr uint64_t second = 1'000'000'000;
    DaemonAnalysisSettings settings;
    EventQueue queue(count);
    SnapshotStore store(initial_daemon_snapshot(settings, second));
    const auto wall = std::chrono::steady_clock::now();
    const auto cpu = std::clock();
    std::thread worker([&] { analyze_events(queue, settings, second, store, std::cout); });
    for (unsigned w = 0; w < windows; ++w) {
        const auto start = (w + 1) * second;
        for (unsigned i = 0; i < count; ++i) {
            const uint32_t pid = 10000 + (churn ? (w * count + i) / 8 : i % 32);
            syscall_event call{};
            call.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_SYSCALL, sizeof(call), start + i, pid, pid};
            call.syscall_id = i % 8;
            call.duration_ns = i + 1;
            call.ret = i % 3 ? 0 : -1;
            queue.push_record(&call, sizeof(call));
        }
        queue.push(AnalysisTick{start + second, {}, {}, w + 1 == windows});
        while (store.read()->progress.completed_windows <= w)
            std::this_thread::sleep_for(std::chrono::microseconds(50));
    }
    queue.close();
    worker.join();
    const double cpu_ms = 1000.0 * (std::clock() - cpu) / CLOCKS_PER_SEC;
    const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - wall).count();
    rusage usage{};
    getrusage(RUSAGE_SELF, &usage);
    const auto stats = queue.stats();
    const auto last = store.read();
    const auto& progress = last->progress;
    std::cerr << "{\"cpu_ms\":" << cpu_ms << ",\"rss_peak_kib\":" << usage.ru_maxrss
              << ",\"events_per_sec\":" << progress.syscall_events / elapsed
              << ",\"queue_peak\":" << stats.peak_depth << ",\"dropped\":" << stats.dropped
              << ",\"pending_dropped\":" << progress.pending.capacity_drops
              << ",\"message_bytes\":" << sizeof(QueuedEvent)
              << ",\"report_bytes\":" << last->report_json.size() << "}\n";
    return !progress.final || progress.syscall_events != windows * count || stats.depth ||
           stats.dropped || stats.dequeued != stats.enqueued || progress.pending.capacity_drops;
}
