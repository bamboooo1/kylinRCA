#ifndef KYLINRCA_MEMORY_ANALYZER_H
#define KYLINRCA_MEMORY_ANALYZER_H

#include "memory/collector.h"
#include "memory/config.h"

#include <array>
#include <optional>

enum class MemorySamplingState { disabled, waiting_for_sample, ok, unavailable };
enum class MemoryDiagnosisType { pressure, reclaim_pressure, oom_risk };

struct MemoryEvidence {
    std::optional<double> mem_available_percent;
    MemoryReading direct_reclaim_scanned_pages_delta;
    std::optional<double> direct_reclaim_scanned_pages_per_sec;
    MemoryReading oom_kills_delta;
};

struct MemoryDiagnosis {
    MemoryDiagnosisType type;
    uint64_t window_start_ns;
    uint64_t window_end_ns;
    bool high_confidence;
    MemoryEvidence evidence;
};

// worker 的最新结果，快照生成时从这里读取状态、RSS 和告警证据。
struct MemorySnapshot {
    MemorySamplingState state = MemorySamplingState::disabled;
    uint32_t sample_interval_ms = 0;
    uint64_t window_start_ns = 0;
    uint64_t window_end_ns = 0;
    MemoryReading mem_total_kib;
    MemoryReading mem_available_kib;
    MemoryEvidence evidence;
    ProcessMemorySample processes;
    std::array<std::optional<MemoryDiagnosis>, 3> diagnoses;
};

class MemoryAnalyzer {
public:
    // 启动时由 daemon/worker 建立空结果；启用后进入等样本状态，基线由首个样本建立。
    MemoryAnalyzer(bool enabled, MemoryConfig config);

    // worker 每收到一个 Memory 样本结算一次。取相邻累计值的差，根据规则更新告警和快照；
    // 无效数据中断受影响规则的连续确认，RSS 的读数结果独立于系统级判断。
    void process(MemorySample sample);

    const MemorySnapshot& snapshot() const { return snapshot_; }

private:
    enum class Decision { unknown, hold, trigger, recover };
    struct ConsecutiveSamples {
        uint32_t trigger = 0;
        uint32_t recovery = 0;
    };

    // 用同一轮证据更新指定规则。恢复确认期间保留最近一次满足触发条件的窗口和证据。
    void update(MemoryDiagnosisType type, Decision decision, bool high_confidence = false,
                bool immediate = false);

    MemoryConfig config_;
    MemorySnapshot snapshot_;
    std::optional<uint64_t> previous_reclaim_pages_;
    std::optional<uint64_t> previous_oom_kills_;
    std::array<ConsecutiveSamples, 3> streaks_{};
};

#endif
