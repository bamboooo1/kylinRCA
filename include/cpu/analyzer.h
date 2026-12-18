#ifndef KYLINRCA_CPU_ANALYZER_H
#define KYLINRCA_CPU_ANALYZER_H

#include "cpu/config.h"
#include "cpu/collector.h"
#include <map>
#include "event.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <deque>


struct CpuStats {
    /*
     * 事件所属的真实进程 PID（TGID）和线程 TID。
     */
    uint32_t pid = 0;
    uint32_t tid = 0;

    uint64_t runqueue_count = 0;
    uint64_t total_runqueue_delay_ns = 0;
    uint64_t max_runqueue_delay_ns = 0;

    uint64_t oncpu_count = 0;
    uint64_t total_oncpu_time_ns = 0;
    uint64_t max_oncpu_time_ns = 0;

    /*
     * 返回平均 runqueue delay。
     * 没有收到相应事件时返回 0，避免除以 0。
     */
    uint64_t average_runqueue_delay_ns() const
    {
        if (runqueue_count == 0)
            return 0;

        return total_runqueue_delay_ns /
               runqueue_count;
    }

    /*
     * 返回平均 on-CPU time。
     * 这里表示一次调度时间片的平均运行时间，
     * 不是进程 CPU 使用率。
     */
    uint64_t average_oncpu_time_ns() const
    {
        if (oncpu_count == 0)
            return 0;

        return total_oncpu_time_ns /
               oncpu_count;
    }
};

/*
 * CPU RCA 当前支持的诊断状态。
 */
enum class CpuDiagnosisState {
    Normal,
    HighUsage,
    RunqueuePressure
};


const char* cpu_diagnosis_state_name(CpuDiagnosisState state);

/*
 * 对外输出的 CPU 诊断结果。
 *
 * 保存当前状态和判断证据，供 CPU 报告层输出明细与统一诊断。
 */
struct CpuDiagnosis {
    CpuDiagnosisState state =
        CpuDiagnosisState::Normal;

    int pid = 0;

    double system_usage_percent = 0.0;
    double process_usage_percent = 0.0;

    /*
     * 高 CPU 的责任进程和责任线程。
     *
     * 责任线程按 /proc 线程 CPU 使用率选择，不能按最大 runqueue
     * delay 选择，因为等待时间最长的线程通常是受害线程。
     */
    uint32_t culprit_pid = 0;
    std::string culprit_process_comm;
    double culprit_process_usage_percent = 0.0;

    uint32_t culprit_tid = 0;
    std::string culprit_thread_comm;
    double culprit_thread_usage_percent = 0.0;

    /*
     * 责任线程在当前 BPF 窗口中的调度证据。
     */
    uint64_t culprit_oncpu_time_ns = 0;
    bool culprit_runtime_valid = false;
    uint64_t culprit_runtime_window_ns = 0;
    uint64_t culprit_runtime_uncertainty_ns = 0;
    uint64_t culprit_runqueue_delay_ns = 0;

    /*
     * runqueue 延迟最大的受害线程。它与责任线程可能不是同一个线程。
     */
    uint32_t victim_pid = 0;
    uint32_t victim_tid = 0;
    uint64_t victim_max_runqueue_delay_ns = 0;

    uint64_t runqueue_count = 0;
    uint64_t total_runqueue_delay_ns = 0;
    uint64_t average_runqueue_delay_ns = 0;
    uint64_t max_runqueue_delay_ns = 0;

    /*
     * 当前已经连续观察到多少个异常或恢复样本。
     */
    std::size_t consecutive_samples = 0;
};

// 只汇总本公共窗口的有效差分。诊断的连续计数仍由 CpuAnalyzer 每个真实样本更新一次。
struct CpuWindow {
    uint64_t samples = 0;
    uint64_t failed_samples = 0;
    uint64_t sample_start_ns = 0;
    uint64_t sample_end_ns = 0;
    uint64_t duration_ns = 0;
    uint64_t weight = 0;
    double system_usage_percent = 0;
    bool scheduling_evidence_valid = true;
    CpuStats waits;
    std::map<std::pair<uint32_t, uint32_t>, CpuThreadUsageObservation> threads;

    // 在单次分析成功后调用。按系统总 tick 和各线程实际时长加权，等待时间按事件数汇总。
    void add(const CpuUsageObservation& sample, const CpuDiagnosis& result);
};

struct CpuDiagnosisEvidence {
    CpuDiagnosis sample;
    uint64_t window_start_ns;
    uint64_t window_end_ns;
    bool scheduling_evidence_valid;
};

class CpuAnalyzer {
public:
    // worker 构造分析器时传入 CPU 规则，独立分析入口可以采用默认值。
    explicit CpuAnalyzer(CpuAnalyzerConfig config = {});

    /*
     * 接收 cpu.bpf.c 产生的调度事件。
     */
    void process(const cpu_event& event);

    /*
     * 接收使用率和采样窗口，关联调度证据并更新 RCA 状态；输入无效时返回 false，状态不变。
     */
    bool process_usage(const CpuUsageObservation& observation);

    // worker 在 CPU 已到采样期限却无有效差分时调用，撤下告警并中断连续确认，保留累计调度统计。
    void invalidate_usage();

    const std::unordered_map<uint32_t, CpuStats>& stats() const;

    /*
     * 查询指定 TID 的调度统计。
     */
    const CpuStats* find(uint32_t tid) const;

    std::size_t thread_count() const;

    /*
     * 返回当前 CPU 诊断结果。
     */
    const CpuDiagnosis& diagnosis() const;

    // 当前告警最近一次满足异常门槛的证据。恢复观察用它保留原窗口及责任对象。
    const CpuDiagnosisEvidence* active_evidence() const;

    // 读取实际采用的诊断规则，供报告注明阈值；只读访问不允许查询方修改分析状态。
    const CpuAnalyzerConfig& config() const { return config_; }

    /*
     * 清空调度统计和 RCA 状态。
     */
    void reset();

    /*
     * 清理已经退出，并且超过 retention 时间没有新事件的线程。
     *
     * 返回本次删除的线程数量。
     */
    std::size_t cleanup_exited_threads(std::chrono::seconds retention);

private:
    /*
     * 根据当前 stats_ 计算整个窗口的平均和最大 runqueue delay。
     */
    void update_runqueue_evidence();

    /*
     * 从 /proc 线程使用率中选择责任线程，再关联当前 BPF 窗口证据。
     */
    void update_responsibility_evidence(
        const CpuUsageObservation& observation);

    CpuAnalyzerConfig config_;

    /*
     * 从程序启动后一直累计，用于最终 Summary。
     */
    std::unordered_map<uint32_t, CpuStats> stats_;

    /*
     * 两次 CPU 使用率采样之间的调度统计，
     * 用于本轮 RCA 判断。
     */
    std::unordered_map<uint32_t, CpuStats> window_stats_;
    /* 按事件时间归窗；延迟到达的旧事件不能污染新窗口。 */
    std::deque<cpu_event> pending_events_;

    /*
     * 记录每个 TID 最后一次收到 CPU 调度事件的用户态时间。
     */
    std::unordered_map<uint32_t, std::chrono::steady_clock::time_point> last_seen_;

    CpuDiagnosis diagnosis_;
    std::optional<CpuDiagnosisEvidence> high_usage_evidence_;
    std::optional<CpuDiagnosisEvidence> pressure_evidence_;

    // 高占用和压力分别累计，压力类型变化不能重置持续高占用。
    bool high_usage_active_ = false;
    bool pressure_active_ = false;
    std::size_t abnormal_sample_count_ = 0;
    std::size_t recovery_sample_count_ = 0;
    std::size_t pressure_sample_count_ = 0;
    std::size_t pressure_recovery_count_ = 0;
};

#endif
