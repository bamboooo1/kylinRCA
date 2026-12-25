#include "daemon_analysis.h"
#include "analysis_window.h"
#include "cpu/report.h"
#include "memory/report.h"
#include "syscall/report.h"

#include <algorithm>
#include <chrono>
#if defined(__GLIBC__)
#include <malloc.h>
#endif
#include <map>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace std::chrono_literals;

namespace {

// 三类完成事件共用窗口归属。Syscall 头保存进入时间，另外两类头已是完成时间。
using Completion = std::variant<syscall_event, kylinrca_lock_event, kylinrca_io_event>;

uint64_t completed_at(const syscall_event& event)
{
    return event.header.timestamp_ns + event.duration_ns;
}

uint64_t completed_at(const kylinrca_lock_event& event) { return event.header.timestamp_ns; }
uint64_t completed_at(const kylinrca_io_event& event) { return event.header.timestamp_ns; }

} // 命名空间结束

DaemonSnapshot initial_daemon_snapshot(const DaemonAnalysisSettings& settings, uint64_t started_ns)
{
    AnalysisProgress progress;
    progress.started_ns = started_ns;
    progress.cpu_interval_ms = settings.cpu_interval_ms ? settings.cpu_interval_ms : settings.common.window_ms;
    progress.window_start_ns = started_ns;
    progress.window_end_ns = started_ns;
    IoSnapshot io_state;
    io_state.enabled = settings.common.enable_io;
    return make_daemon_snapshot(settings.common, progress, SyscallAnalyzer{}, SyscallAnalyzer{},
                                CpuWindow{}, CpuAnalyzer(settings.cpu),
                                LockAnalyzer(settings.lock), io_state,
                                MemoryAnalyzer(settings.common.enable_memory, settings.memory).snapshot(),
                                std::nullopt, settings.degraded);
}

void analyze_events(EventQueue& queue, const DaemonAnalysisSettings& settings,
                    uint64_t started_ns, SnapshotStore& snapshots, std::ostream& reports,
                    void (*prepare_report)(std::size_t))
{
    const auto& common = settings.common;
    SyscallAnalyzer syscall_totals;
    SyscallAnalyzer syscall_window;
    std::optional<Diagnosis> syscall_diagnosis;
    CpuAnalyzer cpu_analysis(settings.cpu);
    AnalysisWindow window(started_ns, common.window_ns());
    LockAnalyzer lock_analysis(settings.lock, started_ns);
    IoAnalyzer io_analysis(started_ns, settings.io);
    MemoryAnalyzer memory_analysis(common.enable_memory, settings.memory);
    CpuWindow cpu_window;
    AnalysisProgress progress;
    progress.started_ns = started_ns;
    progress.cpu_interval_ms = settings.cpu_interval_ms ? settings.cpu_interval_ms : settings.common.window_ms;
    bool reclaim_after_publish = false;
    auto next_syscall_cleanup = std::chrono::steady_clock::now() + 60s;

    // 只有越过当前边界的事件才暂存。不同探针可以乱序送达，不能凭单条事件提前封窗。
    std::map<uint64_t, std::vector<Completion>> pending;
    uint64_t latest_completion_ns = 0;
    const auto consume = [&](const Completion& event) {
        if (const auto* call = std::get_if<syscall_event>(&event)) {
            syscall_totals.process(*call);
            if (completed_at(*call) < window.start_ns())
                ++progress.late_syscalls;
            else
                syscall_window.process(*call);
            ++progress.syscall_events;
        } else if (const auto* wait = std::get_if<kylinrca_lock_event>(&event)) {
            lock_analysis.process(*wait);
            ++progress.lock_events;
        } else {
            io_analysis.process(std::get<kylinrca_io_event>(event));
            ++progress.io_events;
        }
    };
    const auto route = [&](const auto& event) {
        const auto completion = completed_at(event);
        const auto offset = window.elapsed(completion);
        if (!offset) {
            consume(event);
        } else {
            // 满载时只丢弃新到的跨窗事件，不能阻塞 worker 等待排在后面的 tick。
            auto& stats = progress.pending;
            if (stats.depth == stats.capacity) {
                ++stats.capacity_drops;
                return;
            }
            pending[progress.completed_windows + offset].emplace_back(event);
            ++stats.depth;
            stats.peak = std::max(stats.peak, stats.depth);
        }
        latest_completion_ns = std::max(latest_completion_ns, completion);
    };

    // 只记录这次真正触发的证据，排除跨窗滞回期间沿用的旧告警。每种类型保留一份，
    // 已观察到 OOM kill 的直接证据优先于此前的风险推断。
    const auto remember = [&](std::vector<Diagnosis>& observed, uint64_t timestamp) {
        auto& history = progress.window_diagnoses;
        for (auto& diagnosis : observed) {
            if (diagnosis.window_end_ns != timestamp) continue;
            const auto previous = std::find_if(history.begin(), history.end(), [&](const Diagnosis& old) {
                return old.type == diagnosis.type;
            });
            if (previous == history.end())
                history.push_back(std::move(diagnosis));
            else if (diagnosis.confidence > previous->confidence)
                *previous = std::move(diagnosis);
        }
    };

    // 一份采样只消费一次。先处理本窗到期的真实样本，跳过错过的采样点。
    const auto sample = [&](AnalysisTick& tick, uint64_t cutoff) {
        if (tick.memory && tick.memory_due_ns <= cutoff) {
            memory_analysis.process(std::move(*tick.memory));
            std::vector<Diagnosis> observed;
            append_memory_diagnoses(observed, memory_analysis.snapshot());
            remember(observed, memory_analysis.snapshot().window_end_ns);
            tick.memory.reset();
        }
        if (tick.cpu_due_ns && tick.cpu_due_ns <= cutoff) {
            const bool valid_interval = tick.cpu && tick.cpu->timestamp_ns > tick.cpu->window_start_ns;
            // 初始化可能晚于首窗结束。差分与本窗没有重叠时不更新诊断，也不消耗采样期限。
            // 封窗后会用同一条 tick 再检查新窗，已经过期的差分不会回写旧窗。
            if (valid_interval && (tick.cpu->window_start_ns >= window.end_ns() ||
                                   tick.cpu->timestamp_ns <= window.start_ns()))
                return;
            if (valid_interval && cpu_analysis.process_usage(*tick.cpu)) {
                cpu_window.add(*tick.cpu, cpu_analysis.diagnosis());
                std::vector<Diagnosis> observed;
                append_cpu_diagnoses(observed, cpu_analysis);
                remember(observed, tick.cpu->timestamp_ns);
                cpu_analysis.cleanup_exited_threads(60s);
            } else {
                ++cpu_window.failed_samples;
                cpu_analysis.invalidate_usage();
            }
            tick.cpu_due_ns = 0;
        }
    };

    // 每个完整窗口恰好调用一次。停机尾窗仅结算剩余数据，不产生新 Syscall 告警。
    const auto publish = [&](uint64_t end, bool complete, bool final,
                             const std::optional<IoProbeHealth>& health) {
        progress.window_start_ns = window.start_ns();
        progress.window_end_ns = end;
        progress.final = final;
        progress.complete = complete;

        // 只有完整窗口才增加窗口计数并更新 Syscall 诊断。
        if (complete) {
            ++progress.completed_windows;
            if (common.enable_syscall)
                syscall_diagnosis = make_syscall_diagnosis(
                    syscall_window.error_burst(settings.syscall),
                    settings.syscall, window.start_ns(), end);
        }

        // 按统一窗口边界结算 Lock 和 I/O，尾窗保留各模块原有的处理规则。
        if (end > window.start_ns()) {
            if (common.enable_lock)
                lock_analysis.finish_window(end, complete);
            if (common.enable_io)
                io_analysis.finish_window(end, complete);
        }

        // 生成并发布统一快照，确保 Socket 查询和诊断输出使用同一份分析结果。
        ++progress.snapshot_id;
        const auto published = snapshots.publish(make_daemon_snapshot(
            common, progress, syscall_totals, syscall_window,
            cpu_window, cpu_analysis, lock_analysis,
            make_io_snapshot(common.enable_io, io_analysis, health),
            memory_analysis.finish_window(), syscall_diagnosis, settings.degraded));

        // 写入前计算完整 NDJSON 记录的字节数，避免轮转时拆分单条诊断报告。
        constexpr char prefix[] = "{\"type\":\"daemon_report\",\"data\":";
        constexpr char suffix[] = "}\n";

        // 服务模式下检查诊断文件大小，必要时完成归档并重新绑定标准输出。
        if (prepare_report)
            prepare_report(sizeof(prefix) - 1 +
                           published->report_json.size() +
                           sizeof(suffix) - 1);

        // 写入完整报告并立即刷新输出缓冲区。
        reports << prefix << published->report_json << suffix << std::flush;

        // 直接重定向 stdout 也可能写满磁盘。两种模式都交给主线程停止采集并报告失败。
        if (!reports)
            throw std::runtime_error(prepare_report ? "Cannot write diagnoses.ndjson" : "Cannot write daemon reports");

        // 当前窗口发布完成，清理窗口级统计，为下一窗口做准备。
        syscall_window = {};
        cpu_window = {};
        progress.window_diagnoses.clear();
    };

    // worker 仍逐条按 FIFO 分发，封窗和发布完全在队列锁外执行。
    const auto dispatch = [&](QueuedEvent& message) {
        if (const auto* call = std::get_if<syscall_event>(&message)) {
            route(*call);
        } else if (const auto* schedule = std::get_if<cpu_event>(&message)) {
            // 调度证据按 CPU 两次真实读数的时间差关联，保留采样区间外尚未消费的事件。
            cpu_analysis.process(*schedule);
            ++progress.cpu_events;
        } else if (const auto* wait = std::get_if<kylinrca_lock_event>(&message)) {
            route(*wait);
        } else if (const auto* io = std::get_if<kylinrca_io_event>(&message)) {
            route(*io);
        } else {
            auto& tick = *std::get<TickPtr>(message);
            if (tick.cpu && !tick.cpu_due_ns) tick.cpu_due_ns = tick.cpu->timestamp_ns;
            if (tick.memory && !tick.memory_due_ns) tick.memory_due_ns = tick.memory->timestamp_ns;
            progress.queue_dropped = tick.queue_dropped;
            const auto now = std::chrono::steady_clock::now();
            if (common.enable_syscall && now >= next_syscall_cleanup) {
                if (syscall_totals.cleanup_exited_processes(60s) != 0)
                    reclaim_after_publish = true;
                next_syscall_cleanup = now + 60s;
            }
            // 停机时探针已卸载且缓冲区已排空。若最后一次完成与截止点同刻，
            // 尾窗右端向后移 1ns 才能按左闭右开规则收下它。整窗数量仍按原始时间计算。
            const bool include_cutoff = tick.final && latest_completion_ns == tick.timestamp_ns;
            const auto final_end = tick.timestamp_ns + (include_cutoff ? 1 : 0);
            // 补算期间不向更早的窗口填入最新的 I/O 健康计数或重复采样。
            const auto count = window.elapsed(tick.timestamp_ns);
            for (uint64_t i = 0; i < count; ++i) {
                const auto end = window.end_ns();
                const bool last = i + 1 == count;
                // 延迟跨窗时按本次唤醒归入最后到期的窗口或仍开放的尾部，绝不回填早期窗口。
                if (last && (count == 1 || end == tick.timestamp_ns))
                    sample(tick, end);
                const bool at_exit = tick.final && end == final_end;
                publish(end, true, at_exit, last && (!tick.final || at_exit) ? tick.io : std::nullopt);
                window.advance();
                auto bucket = pending.extract(progress.completed_windows);
                if (!bucket.empty()) {
                    progress.pending.depth -= bucket.mapped().size();
                    for (const auto& event : bucket.mapped()) consume(event);
                }
            }
            // 清理 PID 的 tick 可能尚未封窗。等新快照替换旧报告后，再归还堆中的整页空闲内存。
            // 每次清理最多尝试一次，跳过停机尾窗，避免延长退出时间。
            if (reclaim_after_publish && count && !tick.final) {
#if defined(__GLIBC__)
                malloc_trim(0);
#endif
                reclaim_after_publish = false;
            }
            sample(tick, tick.timestamp_ns);
            if (tick.final && !progress.final)
                publish(final_end, false, true, tick.io);
        }
    };

    std::vector<QueuedEvent> batch;
    while (queue.wait_batch(batch))
        for (auto& message : batch)
            dispatch(message);
}
