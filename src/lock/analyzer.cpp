#include "lock/analyzer.h"

#include <linux/futex.h>

#include <algorithm>
#include <cerrno>
#include <stdexcept>
#include <utility>

// 独立工具也可以直接传入规则，因此构造时仍检查阈值关系和最少线程数。
LockAnalyzer::LockAnalyzer(LockAnalyzerConfig config, uint64_t start_ns)
    : config_(config), current_start_ns_(start_ns)
{
    if (!config_.minimum_wait_ns ||
        config_.average_wait_threshold_ns < config_.minimum_wait_ns ||
        config_.max_wait_threshold_ns < config_.average_wait_threshold_ns ||
        config_.minimum_waiting_threads < 2 || !config_.recovery_windows)
        throw std::invalid_argument("Invalid lock analyzer configuration");
}

/*process() 把一条条记录归到对应对象。先校验事件，再按 PID 和地址更新当前窗口；
    不同进程中的相同虚拟地址分别统计。
    struct kylinrca_lock_event {
        struct kylinrca_event_header header; //	事件类型、时间戳、PID/TID 等公共信息
        __u64 lock_addr; //    锁地址，用户态传入的 futex 地址
        __u64 duration_ns; //    从调用开始到返回的耗时，单位纳秒
        __s64 ret;      //    futex 调用返回值，内核层返回的原始值
        __u32 futex_op; //	等待操作及其标志
        __u32 reserved;  // 	预留字段，发送时置零
    };*/
bool LockAnalyzer::process(const kylinrca_lock_event& event)
{
    const uint32_t command = event.futex_op & FUTEX_CMD_MASK;
    if (event.header.version != KYLINRCA_EVENT_VERSION ||
        event.header.type != EVENT_TYPE_LOCK || event.header.size != sizeof(event) ||
        !event.header.pid || !event.header.tid || !event.lock_addr || event.reserved ||
        !event.header.timestamp_ns || event.duration_ns > event.header.timestamp_ns || //检查等待时长是否超过结束时间戳，避免接受不合理的数据。
        event.ret > 0 || (command != FUTEX_WAIT && command != FUTEX_WAIT_BITSET)) {
        ++rejected_events_;
        return false;
    }
    // 已经输出的窗口不回写，避免旧事件重新触发告警。
    if (event.header.timestamp_ns < current_start_ns_) {
        ++late_events_;
        return false;
    }
    latest_event_ns_ = std::max(latest_event_ns_, uint64_t{event.header.timestamp_ns});
    ++received_events_;

    LockStats& stat = window_stats_[event.header.pid][event.lock_addr];
    ++stat.event_count;
    // 超时、信号中断等单独保留；即使 ret 为 0，也只表示等待返回，不代表已获得锁。
    if (event.ret == -EAGAIN) { //EAGAIN：Linux 错误码，表示当前条件不满足，需要重新尝试。
        ++stat.eagain_count;
    } else if (event.ret == -ETIMEDOUT) {
        ++stat.timeout_count;
    } else if (event.ret == -EINTR) {
        ++stat.interrupted_count;
    } else if (event.ret != 0) {
        ++stat.other_error_count;
    } else if (event.duration_ns < config_.minimum_wait_ns) {
        ++stat.short_wait_count;
    } else { //对于成功返回、耗时至少为默认 1 ms 的事件，执行：增加等待次数、累加耗时、更新最大值、记录等待线程。
        ++stat.wait_count;
        stat.total_wait_ns += event.duration_ns;
        stat.max_wait_ns = std::max(stat.max_wait_ns, uint64_t{event.duration_ns});
        stat.waiting_tids.insert(event.header.tid);
    }
    return true;
}

// 外层已按完成时间归窗。尾窗有样本时仍评估竞争，空尾窗不能提前解除告警。
bool LockAnalyzer::finish_window(uint64_t end_ns, bool complete)
{
    if (end_ns <= current_start_ns_ || end_ns <= latest_event_ns_)
        return false;
    report_start_ns_ = current_start_ns_;
    report_end_ns_ = end_ns;
    current_start_ns_ = end_ns;
    stats_ = std::move(window_stats_); //把当前窗口的统计数据移动到 stats_，以便调用方获取最近一次结算结果。
    window_stats_.clear();

    const LockStats* primary = nullptr;
    uint32_t primary_pid = 0;
    uint64_t primary_addr = 0;
    for (const auto& [pid, locks] : stats_) { //第一层 for：遍历所有进程。
        for (const auto& [address, stat] : locks) { //第二层 for：遍历该进程中的所有 futex 地址。
            if (stat.waiting_tids.size() < config_.minimum_waiting_threads ||
                stat.average_wait_ns() < config_.average_wait_threshold_ns ||
                stat.max_wait_ns < config_.max_wait_threshold_ns)
                continue; //continue：当前锁没有达到异常条件，就跳过它，继续检查下一个锁对象
            
            if (!primary || stat.total_wait_ns > primary->total_wait_ns) { //若当前窗口有多个锁对象，从中选择累计等待耗时最大的对象：
                primary = &stat;
                primary_pid = pid;
                primary_addr = address;
            }
        }
    }
    if (!primary) { //循环结束后，如果没有找到任何满足异常条件的锁对象，说明当前窗口没有发生锁竞争异常。
        if (complete || !stats_.empty()) recover();
        return true;
    }

    diagnosis_.state = LockDiagnosisState::Contention;
    diagnosis_.pid = primary_pid;
    diagnosis_.lock_addr = primary_addr;
    diagnosis_.evidence = *primary;
    diagnosis_.window_start_ns = report_start_ns_;
    diagnosis_.window_end_ns = report_end_ns_;
    diagnosis_.recovery_windows = 0;
    return true;
}

// 每次结算至多确认一次恢复，跨越的完整空窗由公共层逐一送达。
void LockAnalyzer::recover()
{
    if (diagnosis_.state == LockDiagnosisState::Contention &&
        ++diagnosis_.recovery_windows >= config_.recovery_windows)
        diagnosis_ = {};
}

/*重新开始一次采集；保留配置，清空窗口、诊断和接收计数。*/
void LockAnalyzer::reset(uint64_t start_ns)
{
    window_stats_.clear();
    stats_.clear();
    diagnosis_ = {};
    current_start_ns_ = start_ns;
    latest_event_ns_ = 0;
    report_start_ns_ = 0;
    report_end_ns_ = 0;
    received_events_ = 0;
    rejected_events_ = 0;
    late_events_ = 0;
}
