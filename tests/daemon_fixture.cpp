#include "analysis_window.h"
#include "daemon_analysis.h"
#include "unix_socket_server.h"

#include <atomic>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <linux/futex.h>
#include <sys/syscall.h>

namespace {

constexpr uint64_t second_ns = 1'000'000'000;

// 测试失败统一抛异常，独立于编译器的 NDEBUG 设置，供 Python/CTest 判定非零退出。
void require(bool condition)
{
    if (!condition)
        throw std::runtime_error("daemon 队列、窗口或快照断言失败");
}

// 生成合法的设备 7:0 写入完成事件；调用方可调整字段验证迟到、无效或热点排序。
kylinrca_io_event make_io_event(uint64_t timestamp_ns)
{
    kylinrca_io_event completion{};
    completion.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_IO, sizeof(completion), timestamp_ns, 0, 0};
    completion.duration_ns = 10;
    completion.bytes = 4096;
    completion.dev_major = 7;
    completion.operation = IO_OP_WRITE;
    return completion;
}

// 合并原 EventQueue 与 I/O daemon 的重复用例：校验四类型分发、副本所有权、关闭排空和空队列唤醒。
void check_queue()
{
    EventQueue queue;
    syscall_event syscall{};
    syscall.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_SYSCALL, sizeof(syscall), 1, 42, 43};
    cpu_event schedule{};
    schedule.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_CPU, sizeof(schedule), 2, 42, 43};
    kylinrca_lock_event lock_wait{};
    lock_wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(lock_wait), 3, 42, 43};
    auto completion = make_io_event(4);
    require(!queue.push_record(nullptr, sizeof(completion)));
    require(!queue.push_record(&schedule, sizeof(schedule.header) - 1));
    schedule.header.type = EVENT_TYPE_UNKNOWN;
    require(!queue.push_record(&schedule, sizeof(schedule)));
    schedule.header.type = EVENT_TYPE_CPU;
    schedule.header.size = sizeof(schedule.header);
    require(!queue.push_record(&schedule, sizeof(schedule.header)));
    schedule.header.size = sizeof(schedule);
    schedule.header.version++;
    require(!queue.push_record(&schedule, sizeof(schedule)));
    schedule.header.version = KYLINRCA_EVENT_VERSION;
    require(!queue.push_record(&schedule, sizeof(schedule) - 1));

    std::vector<QueuedEvent> messages, batch;
    std::thread worker([&] {
        while (queue.wait_batch(batch))
            for (auto& message : batch) messages.push_back(std::move(message));
    });
    const bool accepted = queue.push_record(&syscall, sizeof(syscall)) &&
        queue.push_record(&schedule, sizeof(schedule)) &&
        queue.push_record(&lock_wait, sizeof(lock_wait)) &&
        queue.push_record(&completion, sizeof(completion));
    syscall.header.tid = 0;
    completion.bytes = 0;
    queue.push(AnalysisTick{5, std::nullopt, std::nullopt, false});
    queue.close();
    worker.join();
    require(accepted && messages.size() == 5);
    for (std::size_t index = 0; index < messages.size(); ++index)
        require(messages[index].index() == index);
    require(std::get<syscall_event>(messages[0]).header.tid == 43);
    require(std::get<kylinrca_io_event>(messages[3]).bytes == 4096);
    require(std::get<TickPtr>(messages[4])->timestamp_ns == 5);
    require(!queue.wait_batch(batch));

    EventQueue idle_queue;
    bool woke_without_message = false;
    std::thread waiting([&] { woke_without_message = !idle_queue.wait_batch(batch); });
    idle_queue.close();
    waiting.join();
    require(woke_without_message);
}

// 用两条普通事件填满队列，检查满额后的拒收、旧消息顺序和各 tick 对应的丢弃计数。
void check_queue_overload()
{
    EventQueue queue(2);
    const auto io = make_io_event(second_ns + 1);
    require(queue.push_record(&io, sizeof(io)));
    require(queue.push(AnalysisTick{2 * second_ns, {}, {}}));
    require(queue.push(make_io_event(2 * second_ns + 1)));
    require(!queue.push_record(&io, sizeof(io)));
    require(!queue.push_record(nullptr, sizeof(io)));
    require(queue.push(AnalysisTick{3 * second_ns, {}, {}, true}));
    const auto full = queue.stats();
    require(full.depth == 4 && full.peak_depth == 4 && full.ticks == 2);
    require(full.enqueued == 2 && full.dequeued == 0 && full.dropped == 1);
    queue.close();
    require(!queue.push(io));
    std::vector<QueuedEvent> batch;
    require(queue.wait_batch(batch) && batch.size() == 2);
    require(std::get<kylinrca_io_event>(batch[0]).header.timestamp_ns == second_ns + 1);
    require(std::get<TickPtr>(batch[1])->queue_dropped == 0);
    require(queue.stats().depth == 2 && queue.stats().ticks == 1);
    require(queue.wait_batch(batch) && batch.size() == 2);
    require(std::get<kylinrca_io_event>(batch[0]).header.timestamp_ns == 2 * second_ns + 1);
    const auto& last = *std::get<TickPtr>(batch[1]);
    require(last.final && last.queue_dropped == 1);
    require(!queue.wait_batch(batch));
    const auto empty = queue.stats();
    require(!empty.depth && !empty.ticks && empty.dequeued == 2 && empty.peak_depth == 4);

    // 一批装不下时只移出上限条目，剩下的普通事件和尾窗仍保持原始顺序。
    EventQueue burst(EventQueue::batch_limit + 1);
    for (unsigned i = 0; i <= EventQueue::batch_limit; ++i)
        require(burst.push(make_io_event(second_ns + i)));
    require(burst.push(AnalysisTick{2 * second_ns, {}, {}, true}));
    burst.close();
    require(burst.wait_batch(batch) && batch.size() == EventQueue::batch_limit);
    for (unsigned i = 0; i < batch.size(); ++i)
        require(std::get<kylinrca_io_event>(batch[i]).header.timestamp_ns == second_ns + i);
    require(burst.stats().depth == 2 && burst.stats().dequeued == EventQueue::batch_limit);
    require(burst.wait_batch(batch) && batch.size() == 2 && std::get<TickPtr>(batch.back())->final);
    require(!burst.wait_batch(batch));

    // 用九条普通 tick 覆盖生产者等待、消费者归还槽位以及关闭后排空。
    EventQueue ticks(1);
    for (unsigned i = 1; i <= 8; ++i)
        require(ticks.push(AnalysisTick{i, {}, {}}));
    std::thread producer([&] {
        ticks.push(AnalysisTick{9, {}, {}});
        ticks.close();
    });
    std::vector<uint64_t> times;
    while (ticks.wait_batch(batch)) {
        require(batch.size() == 1);
        times.push_back(std::get<TickPtr>(batch.front())->timestamp_ns);
    }
    producer.join();
    require(times.size() == 9 && ticks.stats().peak_depth == 8);
    for (unsigned i = 0; i < times.size(); ++i) require(times[i] == i + 1);

    // 普通 tick 的八个槽全部占用时，唯一尾窗仍可入队，正式分析循环负责排空和发布。
    EventQueue backlog(1);
    require(backlog.push(io));
    for (int i = 0; i < 10000; ++i) require(!backlog.push(io));
    for (unsigned i = 2; i <= 9; ++i)
        require(backlog.push(AnalysisTick{i * second_ns, {}, {}}));
    require(backlog.push(AnalysisTick{10 * second_ns, {}, {}, true}));
    require(backlog.stats().peak_depth == 10);
    backlog.close();
    DaemonAnalysisSettings settings;
    SnapshotStore snapshots(initial_daemon_snapshot(settings, second_ns));
    std::ostringstream reports;
    analyze_events(backlog, settings, second_ns, snapshots, reports);
    const auto result = snapshots.read();
    // 从第 1 秒到第 10 秒恰好九个整窗，最终 tick 结算第九窗，不再追加空尾窗。
    require(result->progress.completed_windows == 9 && result->progress.complete &&
            result->progress.snapshot_id == 9 && result->progress.io_events == 1);
    require(result->progress.final && result->progress.queue_dropped == 10000);
    require(result->status_json.find("\"queue_dropped\":10000") != std::string::npos);
    require(result->report_json.find("\"queue_dropped\":10000") != std::string::npos);
    const auto text = reports.str();
    const auto final = text.find("\"final\":true");
    require(final != std::string::npos && text.find("\"final\":true", final + 1) == std::string::npos);
    require(!backlog.stats().depth);
}

// 连续注入五类达标数据，再按场景推进正常窗或丢失 CPU/I/O 采样，验证告警生命周期。
void queue_unified_case(EventQueue& queue, const std::string& phase, const IoProbeHealth& health)
{
    using State = MemoryReadingState;
    const uint64_t last_second = phase == "unified_recovered" ? 7 :
        (phase == "unified_recovery" || phase == "unified_unavailable") ? 5 : 4;
    for (uint64_t end = 2; end <= last_second; ++end) {
        const bool load = end <= 4;
        const uint64_t start_ns = (end - 1) * second_ns;
        if (load) {
            syscall_event call{};
            call.header.pid = 500;
            call.header.timestamp_ns = start_ns + 1;
            call.syscall_id = SYS_close;
            call.ret = -1;
            for (int index = 0; index < 10; ++index) {
                // 正常启动时可能有少量错误，这一轮构造恰好 80% 的失败率。
                if (index == 8)
                    call.ret = 0;
                queue.push(call);
            }
            cpu_event delay{};
            delay.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_CPU, sizeof(delay), start_ns + 1, 301, 302};
            delay.kind = CPU_EVENT_RUNQUEUE_DELAY;
            delay.runqueue_delay_ns = 20'000'000;
            queue.push(delay);
            for (uint32_t tid : {401, 402}) {
                kylinrca_lock_event wait{};
                wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(wait), start_ns + 1, 400, tid};
                wait.lock_addr = 0x2000123456789abc;
                wait.duration_ns = 60'000'000;
                wait.futex_op = FUTEX_WAIT;
                queue.push(wait);
            }
            queue.push(make_io_event(start_ns + 1));
        }

        const auto end_ns = end * second_ns;
        const bool unavailable = phase == "unified_unavailable" && end == last_second;
        AnalysisTick tick{};
        tick.timestamp_ns = end_ns;
        tick.cpu_due_ns = end_ns;
        if (!unavailable) {
            tick.io = health;
            auto& cpu = tick.cpu.emplace();
            cpu.window_start_ns = start_ns;
            cpu.timestamp_ns = end_ns;
            cpu.system_usage_percent = load ? 90 : 5;
            cpu.has_runtime_snapshots = true;
            cpu.scheduling_evidence_valid = phase != "unified_unknown";
            if (phase != "unified_unknown") {
                // 恢复期故意换成另一个进程，报告必须继续使用原来的责任线程。
                const uint32_t pid = load ? 200 : 600;
                cpu.processes = {{pid, "cpu", 90, {{pid + 1, "thread", 90, true, 900'000'000, second_ns, 50}}}};
            }
        }
        tick.memory = MemorySample{end_ns, {State::valid, 10'000}, {State::valid, load ? 780U : 5000U},
                                   {State::valid, 0}, {State::valid, 0}, {}};
        queue.push(std::move(tick));
    }
}

// 接在首个恢复窗之后，向尚未启动 worker 的队列投递四类事件和唯一终止消息。
// 尾部调用全部失败，I/O 均低于延迟阈值，便于检查尾窗是否误触发或推进恢复。
void queue_shutdown_backlog(EventQueue& queue, const IoProbeHealth& health)
{
    for (uint64_t index = 0; index < 1024; ++index) {
        const auto time = 5 * second_ns + index;
        syscall_event call{};
        call.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_SYSCALL, sizeof(call), time, 700, 701};
        call.syscall_id = SYS_close;
        call.ret = -1;
        cpu_event delay{};
        delay.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_CPU, sizeof(delay), time, 700, 701};
        delay.kind = CPU_EVENT_RUNQUEUE_DELAY;
        delay.runqueue_delay_ns = 100;
        kylinrca_lock_event wait{};
        wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(wait), time, 700, 701};
        wait.futex_op = FUTEX_WAIT;
        wait.lock_addr = 0x1000;
        wait.duration_ns = 100;
        auto io = make_io_event(time);
        io.duration_ns = 1;
        require(queue.push_record(&call, sizeof(call)));
        require(queue.push_record(&delay, sizeof(delay)));
        require(queue.push_record(&wait, sizeof(wait)));
        require(queue.push_record(&io, sizeof(io)));
    }
    queue.push(AnalysisTick{5 * second_ns + 500'000'000, std::nullopt, health, true});
}

// 在一个 5 秒公共窗内安排 5 份 CPU 差分和 10 次 Memory 采样。
// 前半段出现高占用和 OOM，后半段已恢复。不同的系统 tick 增量用于检验加权。
void queue_multisample(EventQueue& queue, DaemonAnalysisSettings& settings)
{
    using State = MemoryReadingState;
    settings.common.window_ms = 5000;
    settings.common.enable_memory = true;
    settings.cpu_interval_ms = 1000;
    settings.cpu.alert_consecutive_samples = 2;
    settings.cpu.recovery_consecutive_samples = 2;
    settings.memory.sample_interval_ms = 500;
    for (uint64_t index = 1; index <= 10; ++index) {
        AnalysisTick tick{};
        tick.timestamp_ns = second_ns + index * 500'000'000;
        const bool low = index <= 3;
        tick.memory = MemorySample{tick.timestamp_ns, {State::valid, 1000}, {State::valid, low ? 20U : 500U},
                                   {State::valid, index < 3 ? index * 2400 : 7200},
                                   {State::valid, index < 2 ? 0U : 2U}, {}};
        if (index % 2 == 0) {
            auto& cpu = tick.cpu.emplace();
            cpu.window_start_ns = tick.timestamp_ns - second_ns;
            cpu.timestamp_ns = tick.timestamp_ns;
            cpu.system_ticks = index <= 4 ? 200 : 100;
            cpu.system_usage_percent = index <= 4 ? 90 : 20;
            cpu.processes = {{100, "cpu", 70, {{101, "hot", cpu.system_usage_percent, true,
                                                index <= 4 ? 900'000'000ULL : 200'000'000ULL, second_ns, 1}}}};
            cpu_event delay{};
            delay.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_CPU, sizeof(delay), tick.timestamp_ns, 301, 302};
            delay.kind = CPU_EVENT_RUNQUEUE_DELAY;
            delay.runqueue_delay_ns = index == 2 ? 8'000'000 : 3'000'000;
            queue.push(delay);
        }
        queue.push(std::move(tick));
    }
}

// 起点为 1 秒，16 秒后一次唤醒，三个完整窗口和一个尾窗各含一次调用。
// 边界事件的开始时间在上一窗，完成时间决定归属。迟到事件仅影响生命周期统计。
void queue_delayed(EventQueue& queue, DaemonAnalysisSettings& settings, bool exact)
{
    using State = MemoryReadingState;
    settings.common.window_ms = 5000;
    settings.common.enable_memory = true;
    for (uint32_t number : {2, 0, 1, 3}) {
        if (exact && number == 3) continue;
        syscall_event call{};
        call.header.pid = 100 + number;
        call.syscall_id = SYS_write;
        call.duration_ns = 20;
        call.header.timestamp_ns = (1 + 5 * number) * second_ns - call.duration_ns;
        queue.push(call);
    }
    AnalysisTick tick{};
    tick.timestamp_ns = (exact ? 16 : 17) * second_ns;
    tick.final = exact;
    auto& cpu = tick.cpu.emplace();
    cpu.window_start_ns = second_ns;
    cpu.timestamp_ns = tick.timestamp_ns;
    cpu.system_usage_percent = 70;
    tick.memory = MemorySample{tick.timestamp_ns, {State::valid, 10'000}, {State::valid, 5000},
                               {State::valid, 10}, {State::valid, 0}, {}};
    queue.push(std::move(tick));
    if (exact) return;
    syscall_event late{};
    late.header.pid = 999;
    late.header.timestamp_ns = second_ns + 1;
    late.syscall_id = SYS_read;
    queue.push(late);
    queue.push(AnalysisTick{17 * second_ns, std::nullopt, std::nullopt, false});
    queue.push(AnalysisTick{17 * second_ns + 1, std::nullopt, std::nullopt, true});
}

// 在截止点前 1ns 和截止点各完成一次调用，后者同时有 Lock 和 I/O 完成。
// 分别覆盖整窗边界停机、普通尾窗停机，检查相同时间戳只结算一次。
void queue_cutoff(EventQueue& queue, bool exact)
{
    const auto cutoff = exact ? 2 * second_ns : second_ns + 500'000'000;
    syscall_event call{};
    call.header.pid = 123;
    call.syscall_id = SYS_write;
    call.duration_ns = 10;
    call.header.timestamp_ns = cutoff - call.duration_ns - 1;
    queue.push(call);
    ++call.header.timestamp_ns;
    queue.push(call);
    kylinrca_lock_event wait{};
    wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(wait), cutoff, 123, 124};
    wait.lock_addr = 0xabc;
    wait.duration_ns = 2'000'000;
    wait.futex_op = FUTEX_WAIT;
    queue.push(wait);
    queue.push(make_io_event(cutoff));
    queue.push(AnalysisTick{cutoff, std::nullopt, IoProbeHealth{}, true});
}

// 先触发两类告警，再跨过空窗。最后分别模拟停机、读取失败或两次有效恢复。
void queue_sampling_gap(EventQueue& queue, DaemonAnalysisSettings& settings, const std::string& phase)
{
    using State = MemoryReadingState;
    settings.common.enable_memory = true;
    settings.cpu_interval_ms = settings.memory.sample_interval_ms = 2000;
    settings.cpu.alert_consecutive_samples = settings.memory.trigger_samples = 1;
    settings.cpu.recovery_consecutive_samples = settings.memory.recovery_samples = 2;
    for (uint64_t end = 3; end <= 7; end += 2) {
        AnalysisTick tick{};
        tick.timestamp_ns = tick.cpu_due_ns = end * second_ns;
        tick.memory = MemorySample{tick.timestamp_ns, {State::valid, 1000}, {State::valid, end == 3 ? 50U : 500U},
                                   {State::valid, 0}, {State::valid, 0}, {}};
        if (phase == "gap_failure" && end == 5) {
            tick.memory->mem_available_kib = {State::read_failed};
            queue.push(std::move(tick));
            return;
        }
        auto& cpu = tick.cpu.emplace();
        cpu.window_start_ns = (end - 2) * second_ns;
        cpu.timestamp_ns = tick.timestamp_ns;
        cpu.system_usage_percent = end == 3 ? 95 : 5;
        queue.push(std::move(tick));
        if (end == 7) return;
        queue.push(AnalysisTick{(end + 1) * second_ns, std::nullopt, std::nullopt, false});
        if (phase == "gap_final") {
            queue.push(AnalysisTick{4 * second_ns + 1, std::nullopt, std::nullopt, true});
            return;
        }
    }
}

// 把两个未来窗口合计填满。满载时仍接收当前窗事件，推进一窗释放空间后又能暂存。
void queue_pending_limit(EventQueue& queue)
{
    syscall_event call{};
    call.header.pid = 123;
    call.syscall_id = SYS_write;
    for (std::size_t i = 0; i < PendingEvents::capacity; ++i) {
        call.header.timestamp_ns = (2 + i % 2) * second_ns;
        queue.push(call);
    }
    queue.push(make_io_event(4 * second_ns));
    call.header.timestamp_ns = second_ns + 1;
    queue.push(call);
    queue.push(AnalysisTick{2 * second_ns, std::nullopt, std::nullopt, false});
    queue.push(make_io_event(3 * second_ns));
    queue.push(AnalysisTick{4 * second_ns, std::nullopt, IoProbeHealth{}, true});
}

// 回放 WSL 的 200ms 窗口。探针初始化可能到首窗截止后才建立基线，采样期限仍按启动时刻计算。
void queue_cpu_startup(EventQueue& queue, DaemonAnalysisSettings& settings, uint64_t baseline_ns)
{
    settings.common.window_ms = 200;
    settings.common.enable_syscall = settings.common.enable_lock = settings.common.enable_io = false;
    settings.cpu.high_usage_threshold_percent = 1;
    settings.cpu.recovery_threshold_percent = 0.5;
    settings.cpu.alert_consecutive_samples = 1;
    const auto push_sample = [&](uint64_t due, uint64_t start, uint64_t end, double usage) {
        AnalysisTick tick{};
        tick.cpu_due_ns = second_ns + due;
        tick.timestamp_ns = tick.cpu_due_ns + 20'000'000;
        auto& cpu = tick.cpu.emplace();
        cpu.window_start_ns = second_ns + start;
        cpu.timestamp_ns = second_ns + end;
        cpu.system_usage_percent = usage;
        queue.push(std::move(tick));
    };
    push_sample(200'000'000, baseline_ns, 261'201'888, 48.65);
    push_sample(400'000'000, 261'201'888, 428'048'440, 38.02);
}

// 生成指定场景的快照和可选报告流，Socket 用例和 stdout 用例使用相同的真实 worker。
DaemonSnapshot make_fixture_snapshot(const std::string& phase, std::string* report_stream = nullptr)
{
    DaemonAnalysisSettings settings;
    settings.io.latency_threshold_ns = 5;
    settings.io.min_samples = 1;
    settings.cpu.high_usage_threshold_percent = 80.5;
    const bool memory_phase = phase.rfind("memory_", 0) == 0;
    const bool unified_phase = phase.rfind("unified_", 0) == 0;
    settings.common.enable_memory = memory_phase || unified_phase;
    EventQueue queue(0); // 先生成完整场景再启动 worker，离线回放无需等待槽位。
    IoProbeHealth health;
    health.pending = 2;
    if (phase == "disabled") {
        settings.common.enable_syscall = false;
        settings.common.enable_cpu = false;
        settings.common.enable_lock = false;
        settings.common.enable_io = false;
    }
    if (phase == "cpu_late_start" || phase == "cpu_boundary_start" || phase == "cpu_partial_start") {
        const auto baseline = phase == "cpu_late_start" ? 214'718'171 :
                              phase == "cpu_boundary_start" ? 200'000'000 : 199'999'999;
        queue_cpu_startup(queue, settings, baseline);
    } else if (phase == "cutoff_exact" || phase == "cutoff_tail") {
        queue_cutoff(queue, phase == "cutoff_exact");
    } else if (phase == "gap_final" || phase == "gap_failure" || phase == "gap_recovery") {
        queue_sampling_gap(queue, settings, phase);
    } else if (phase == "pending_limit") {
        queue_pending_limit(queue);
    } else if (phase == "multisample") {
        queue_multisample(queue, settings);
    } else if (phase == "delayed" || phase == "exact_exit") {
        queue_delayed(queue, settings, phase == "exact_exit");
    } else if (unified_phase) {
        settings.syscall.min_samples = 10;
        settings.cpu.alert_consecutive_samples = 2;
        settings.cpu.recovery_consecutive_samples = 2;
        if (phase == "unified_backlog") {
            queue_unified_case(queue, "unified_recovery", health);
            queue_shutdown_backlog(queue, health);
        } else {
            queue_unified_case(queue, phase, health);
        }
    } else if (phase == "busy" || memory_phase) {
        syscall_event historical_call{};
        historical_call.header.pid = 9999;
        historical_call.syscall_id = SYS_write;
        historical_call.duration_ns = second_ns;
        queue.push(historical_call);
        queue.push(AnalysisTick{2 * second_ns, std::nullopt, health, false});
        for (uint32_t pid = 100; pid < 113; ++pid) {
            syscall_event completed_call{};
            completed_call.header.pid = pid;
            completed_call.header.timestamp_ns = 2 * second_ns;
            completed_call.syscall_id = SYS_read;
            completed_call.duration_ns = (pid - 99) * 1'000'000;
            queue.push(completed_call);
        }
        for (uint32_t pid : {300, 301}) {
            for (uint32_t offset : {1, 2}) {
                kylinrca_lock_event lock_wait{};
                lock_wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(lock_wait),
                                    2 * second_ns + 100'000'000, pid, pid + offset};
                lock_wait.lock_addr = pid == 300 ? 0xaaa : 0xbbb;
                lock_wait.duration_ns = pid == 300 ? 60'000'000 : 30'000'000;
                lock_wait.futex_op = FUTEX_WAIT;
                queue.push(lock_wait);
            }
        }
        auto first_io = make_io_event(2 * second_ns + 100'000'000);
        queue.push(first_io);
        first_io.dev_minor = 1;
        first_io.duration_ns = 30;
        queue.push(first_io);
        CpuUsageObservation usage;
        usage.window_start_ns = 2 * second_ns;
        usage.timestamp_ns = 3 * second_ns;
        usage.system_usage_percent = 90;
        usage.has_runtime_snapshots = true;
        CpuProcessUsageObservation first_process;
        first_process.pid = 200;
        first_process.process_usage_percent = 100;
        first_process.threads = {{201, "hot", 87.5, true, 875'000'000, second_ns, 1000},
                                 {202, "cool", 12.5, false, 0, 0, 0}};
        CpuProcessUsageObservation second_process;
        second_process.pid = 210;
        second_process.process_usage_percent = 87.5;
        second_process.threads = {{211, "tie", 87.5, true, 875'000'000, second_ns, 2000}};
        usage.processes = {second_process, first_process};
        if (memory_phase) {
            syscall_event pending_call{};
            pending_call.header.pid = 99999;
            pending_call.syscall_id = SYS_write;
            pending_call.header.timestamp_ns = 3 * second_ns + 1;
            pending_call.duration_ns = second_ns;
            queue.push(pending_call);
            // 连续采样不发布快照，到期后五个模块的热点一起切换。
            for (uint64_t index = 1; index <= 2; ++index) {
                using State = MemoryReadingState;
                AnalysisTick tick{};
                tick.timestamp_ns = 2 * second_ns + index * 250'000'000;
                MemorySample sample{tick.timestamp_ns, {State::valid, 10'000}, {State::valid, 780},
                                    {State::valid, 2400 * index}, {State::valid, 0}, {}};
                if (phase == "memory_unavailable" && index == 2)
                    sample.mem_available_kib = {State::read_failed};
                sample.processes.state = ProcessScanState::complete;
                sample.processes.rss = {{120, 2048}, {110, 2048}, {130, 0}};
                tick.memory = std::move(sample);
                queue.push(std::move(tick));
                if (phase == "memory_baseline")
                    break;
            }
        }
        if (phase != "memory_before_boundary")
            queue.push(AnalysisTick{3 * second_ns, usage, health, false});
    } else if (phase == "tick_first_window" || phase == "tick_second_window" ||
               phase == "tick_catch_up") {
        // 模拟三轮记录先到，定时消息稍后才入队。完成时间恰好在边界的记录进入下一窗。
        for (uint32_t window = 0; window < 3; ++window) {
            kylinrca_lock_event lock_wait{};
            const uint64_t lock_timestamp = window == 0 ? second_ns + 100'000'000
                                                        : (window + 1) * second_ns;
            lock_wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(lock_wait),
                                lock_timestamp, 300, 301};
            lock_wait.lock_addr = 0xaaa + window;
            lock_wait.duration_ns = 50'000'000;
            lock_wait.futex_op = FUTEX_WAIT;
            queue.push(lock_wait);
            syscall_event call{};
            call.header.pid = 300 + window;
            call.header.timestamp_ns = (window + 1) * second_ns - 10;
            call.duration_ns = 10;
            call.syscall_id = SYS_read;
            queue.push(call);

            auto completion = make_io_event((window + 1) * second_ns);
            completion.dev_minor = window;
            queue.push(completion);
        }
        if (phase != "tick_catch_up")
            queue.push(AnalysisTick{2 * second_ns, std::nullopt, health, false});
        if (phase != "tick_first_window")
            queue.push(AnalysisTick{3 * second_ns, std::nullopt, health, false});
    } else if (phase == "io_rank") {
        queue.push(AnalysisTick{2 * second_ns, std::nullopt, health, false});
        for (uint32_t minor = 0; minor < 13; ++minor) {
            auto completion = make_io_event(2 * second_ns + 100'000'000);
            completion.dev_minor = minor;
            completion.duration_ns = (minor % 3 + 1) * 10;
            queue.push(completion);
        }
        queue.push(AnalysisTick{3 * second_ns, std::nullopt, health, false});
    } else if (phase == "lock_tail") {
        settings.common.enable_io = false;
        kylinrca_lock_event lock_wait{};
        lock_wait.header = {KYLINRCA_EVENT_VERSION, EVENT_TYPE_LOCK, sizeof(lock_wait),
                            second_ns + 100'000'000, 300, 301};
        lock_wait.lock_addr = 0xaaa;
        lock_wait.duration_ns = 50'000'000;
        lock_wait.futex_op = FUTEX_WAIT;
        queue.push(lock_wait);
        queue.push(AnalysisTick{second_ns + 300'000'000, std::nullopt, std::nullopt, true});
    } else if (phase == "idle") {
        for (uint64_t end = 2; end <= 4; ++end) {
            CpuUsageObservation usage;
            usage.window_start_ns = (end - 1) * second_ns;
            usage.timestamp_ns = end * second_ns;
            queue.push(AnalysisTick{end * second_ns, usage, health, false});
        }
    } else if (phase == "missing_cpu_sample") {
        queue.push(AnalysisTick{2 * second_ns, std::nullopt, health, false});
    } else if (phase == "io_alert" || phase == "io_recovery") {
        for (uint64_t end = 2; end <= 4; ++end) {
            queue.push(make_io_event((end - 1) * second_ns + 100'000'000));
            queue.push(AnalysisTick{end * second_ns, std::nullopt, health, false});
        }
        if (phase == "io_recovery")
            queue.push(AnalysisTick{7 * second_ns, std::nullopt, health, false});
    } else if (phase == "io_tail") {
        queue.push(make_io_event(second_ns + 100'000'000));
        queue.push(AnalysisTick{second_ns + 300'000'000, std::nullopt, health, true});
    }
    queue.close();
    SnapshotStore snapshots(initial_daemon_snapshot(settings, second_ns));
    std::ostringstream reports;
    std::thread worker([&] { analyze_events(queue, settings, second_ns, snapshots, reports); });
    worker.join();
    if (report_stream)
        *report_stream = reports.str();
    return *snapshots.read();
}

// 保留同事的 I/O 窗口边界、迟到、拒收、连续告警、空窗恢复、尾窗和快照并发检查。
void check_io_windows()
{
    SnapshotStore snapshots(DaemonSnapshot{});
    IoAnalyzerConfig io_settings;
    io_settings.latency_threshold_ns = 5; io_settings.min_samples = 1;
    AnalysisWindow window(100, 100);
    IoAnalyzer io_analysis(100, io_settings);
    std::vector<IoReport> collected_reports;
    // 独立回放使用公共时间边界，分析器只保留最新结果。
    const auto collect = [&] {
        snapshots.publish(make_daemon_snapshot(kylinrca::AppConfig{}, AnalysisProgress{},
                                               SyscallAnalyzer{}, SyscallAnalyzer{}, CpuWindow{},
                                               CpuAnalyzer{}, LockAnalyzer{},
                                               make_io_snapshot(true, io_analysis, IoProbeHealth{}),
                                               MemorySnapshot{}, std::nullopt));
    };
    // 以指定时间触发公共窗口补算，收集每窗结果供后续逐份核对。
    const auto advance = [&](uint64_t now) {
        while (window.elapsed(now)) {
            collected_reports.push_back(io_analysis.finish_window(window.end_ns()));
            window.advance();
            collect();
        }
    };
    EventQueue queue;
    auto completion = make_io_event(199);
    require(queue.push_record(&completion, sizeof(completion)));
    completion.bytes = 0; // 修改原始事件后，队列中的字节数仍应保持不变，以验证队列保存独立副本。
    auto item = queue.try_pop();
    require(item && std::get<kylinrca_io_event>(*item).bytes == 4096);
    io_analysis.process(std::get<kylinrca_io_event>(*item));
    collect();
    advance(200);
    io_analysis.process(make_io_event(200)); // 左端点属于新窗。
    advance(300);
    advance(200); // 时间回退不能重复结算。
    io_analysis.process(make_io_event(300));
    advance(400);
    require(collected_reports.size() == 3 && collected_reports[2].diagnoses.size() == 1);
    auto late = make_io_event(250);
    io_analysis.process(late);
    collect();
    advance(700); // 连续推进三个空窗口，验证原有持续告警按规则恢复。
    collect();
    require(collected_reports.size() == 6 && collected_reports.back().diagnoses.empty());
    require(collected_reports[3].late_events == 1);
    auto invalid = make_io_event(999999999);
    invalid.header.pid = 123;
    io_analysis.process(invalid);
    collect();
    require(collected_reports.size() == 6); // 字段不合法的事件即使带有很大的时间戳，也不能推进窗口。
    io_analysis.process(make_io_event(750));
    collect();
    io_analysis.finish_window(760, false); // 不足整窗的尾部只输出数据，不增加异常或恢复次数。
    collect();
    // 同一截止时间重复退出不得重复生成报告；累计字节保留迟到事件，窗口样本不回写。
    bool rejected = false;
    try { io_analysis.finish_window(760, false); }
    catch (const std::invalid_argument&) { rejected = true; }
    require(rejected && collected_reports.size() == 6);
    auto captured_snapshot = snapshots.read();
    const auto& counters = io_analysis.counters();
    require(counters.bytes == 5 * 4096 && counters.writes == 5);
    require(counters.received == 5 && counters.late == 1 && counters.invalid == 1);
    const auto& tail = io_analysis.report();
    require(tail && !tail->window_complete);
    require(tail->devices[0].abnormal_windows == 0);
    require(tail->invalid_events == 1 && tail->devices[0].bytes == 4096);
    const auto captured_json = captured_snapshot->report_json;
    require(captured_json.find("\"window_end_ns\":760") != std::string::npos);
    require(captured_json.find("\"bytes\":4096") != std::string::npos);
    // 同时重复发布和读取快照，确认读到的报告始终完整，并且读写互斥正常。
    std::atomic<bool> done{false};
    std::thread reader([&] { while (!done.load()) {
        const auto observed_snapshot = snapshots.read();
        if (observed_snapshot->report_json != captured_json) std::abort();
    }});
    for (int i=0; i<1000; ++i) collect();
    done = true; reader.join();
    // 分发前拒绝空地址、错误协议版本和长度不符的记录。
    require(!queue.push_record(nullptr, sizeof(completion)));
    completion = make_io_event(800); completion.header.version++;
    require(!queue.push_record(&completion, sizeof(completion)));
    completion = make_io_event(800); completion.header.size--;
    require(!queue.push_record(&completion, sizeof(completion)));
    completion = make_io_event(800);
    require(!queue.push_record(&completion, sizeof(completion)-1));
    io_analysis.finish_window(780, false);
    collect();
    require(snapshots.read()->report_json != captured_json && captured_snapshot->report_json == captured_json);

}

} // 测试辅助代码命名空间结束

// CTest 可运行组件检查或读取合成报告流；传入 Socket 路径时提供可切换场景的查询服务。
int main(int argc, char** argv)
{
    if (argc != 2 && !(argc == 3 && std::string(argv[1]) == "--report-stream"))
        return 1;
    try {
        if (std::string(argv[1]) == "--self-test") {
            check_queue();
            check_queue_overload();
            check_io_windows();
            const auto tail = make_fixture_snapshot("io_tail");
            require(tail.report_json.find("\"window_complete\":false") != std::string::npos);
            require(tail.status_json.find("\"io\":{\"received\":1,") != std::string::npos);
            require(tail.status_json.find("\"probe\":{\"pending\":2,") != std::string::npos);
            std::cout << "daemon 队列、窗口、尾窗和统一快照检查通过\n";
            return 0;
        }
        if (std::string(argv[1]) == "--report-stream") {
            std::string reports;
            make_fixture_snapshot(argc == 3 ? argv[2] : "io_tail", &reports);
            std::cout << reports;
            return 0;
        }
        SnapshotStore snapshots(make_fixture_snapshot("initial"));
        UnixSocketServer query_server(argv[1], snapshots);
        query_server.start();
        std::cout << "ready\n" << std::flush;
        std::string phase;
        while (std::getline(std::cin, phase) && phase != "stop") {
            const auto previous_snapshot = snapshots.read();
            const std::string previous_report = previous_snapshot->report_json;
            auto next_snapshot = make_fixture_snapshot(phase);
            if (phase == "large")
                next_snapshot.report_json = "{\"payload\":\"" + std::string(8 * 1024 * 1024, 'x') + "\"}";
            if (phase == "formatted")
                next_snapshot.report_json = "{\n\"payload\":\"a\\nb\"\n}\n";
            snapshots.publish(std::move(next_snapshot));
            require(previous_snapshot->report_json == previous_report);
            std::cout << "published\n" << std::flush;
        }
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
