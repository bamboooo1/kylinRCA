#ifndef KYLINRCA_IO_ANALYZER_H
#define KYLINRCA_IO_ANALYZER_H
#include "event.h"
#include "io/config.h"
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

//保存一个设备在一个窗口内的统计结果
struct IoStats {
    uint32_t major = 0, minor = 0;
    uint64_t count = 0, bytes = 0, reads = 0, writes = 0, errors = 0;
    uint64_t avg_duration_ns = 0, p95_duration_ns = 0, p99_duration_ns = 0;
    bool window_abnormal = false; //仅表示本窗口的样本数和 P95 达到门槛
    bool io_latency = false; //经过连续窗口确认后的持续诊断状态
    std::size_t abnormal_windows = 0, recovery_windows = 0;
};

// 持续告警独立输出：设备在空窗口中没有样本，也可能仍在等待恢复确认。
struct IoDiagnosisEvidence {
    uint64_t window_start_ns = 0, window_end_ns = 0;
    uint64_t sample_count = 0, p95_duration_ns = 0, p99_duration_ns = 0;
    uint64_t invalid_events = 0, late_events = 0, capacity_drops = 0;
};

struct IoDiagnosis {
    uint32_t major = 0, minor = 0;
    bool io_latency = false;
    std::size_t abnormal_windows = 0, recovery_windows = 0;
    IoDiagnosisEvidence evidence;
};

//保存所有设备在一个窗口内的统计结果
struct IoReport {
    uint64_t window_start_ns = 0, window_end_ns = 0;
    //使用了什么阈值和最低样本数
    uint64_t latency_threshold_ns = 0, min_samples = 0;
    //协议字段等检查不通过的事件数；属于已经关闭窗口的迟到事件数；超出分析器容量而被拒收的事件数
    uint64_t invalid_events = 0, late_events = 0, capacity_drops = 0;
    std::vector<IoStats> devices;
    std::vector<IoDiagnosis> diagnoses; //只包含仍处于 IO_LATENCY 的设备
    std::size_t alert_consecutive_windows = 3, recovery_consecutive_windows = 3;
    bool window_complete = true;
};
// 区分拒收原因，供调用方检查单条事件，也分别累计到窗口报告和运行计数。
enum class IoProcessResult { Accepted, Invalid, Late, CapacityDropped };

// 从启动起的接收和拒收累计计数，与每窗口清空的设备统计分开保存。
struct IoCounters {
    uint64_t received = 0, invalid = 0, late = 0, capacity_drops = 0;
    uint64_t reads = 0, writes = 0, bytes = 0;
};

// 由调用方所属的分析线程独占，负责设备聚合、连续告警、空窗口恢复和退出尾窗。
// 不访问 BPF、不输出 JSON，也不持有共享快照；这些工作由 daemon 或独立采集入口完成。
class IoAnalyzer {
public:
    // 设置首窗起点和模块规则，拒绝零阈值或零容量；初始时还没有结算报告。
    explicit IoAnalyzer(uint64_t start_ns, IoAnalyzerConfig config = {});
    // 接收一条完成事件，由公共层先分窗，按设备聚合；返回是否成功进入统计。
    bool process(const kylinrca_io_event& event);
    // 与 process 执行相同处理，但区分无效、迟到和超容量。
    IoProcessResult process_detailed(const kylinrca_io_event& event);
    // 读取最近结算报告和从启动起的累计计数，供 daemon 构造共享状态副本。
    const std::optional<IoReport>& report() const { return report_; }
    const IoCounters& counters() const { return counters_; }
    // 公共层传入本窗结束时间，清空设备桶并保留最近一份报告。尾窗不推进告警或恢复。
    // end_ns 必须晚于当前起点；调用方应先消费属于该截止时间的事件，迟到记录不回写旧窗口。
    const IoReport& finish_window(uint64_t end_ns, bool complete = true);
private:
    // 保存一个设备当前窗口的样本、总耗时和基本计数，结算时计算平均值与分位数。
    struct Bucket {
        IoStats stats;
        long double total_ns = 0;
        std::vector<uint64_t> durations;
    };
    uint64_t start_;
    IoAnalyzerConfig config_;
    std::map<uint64_t, Bucket> buckets_; // 当前窗口样本；每次结算后清空。
    std::map<uint64_t, IoDiagnosis> states_; // 跨窗口连续异常和恢复状态；与当前样本分开保留。
    uint64_t invalid_ = 0, late_ = 0, dropped_ = 0;
    std::size_t samples_ = 0;
    IoCounters counters_; // 运行累计值不随窗口清空，包含合法接收但因迟到或容量不足拒收的记录。
    std::optional<IoReport> report_;
};
#endif
