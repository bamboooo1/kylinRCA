#ifndef KYLINRCA_DIAGNOSIS_H
#define KYLINRCA_DIAGNOSIS_H

#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

enum class DiagnosisConfidence { low, medium, high };
enum class DiagnosisTargetKind { unknown, system, process, thread, device, lock };

using DiagnosisValue = std::variant<uint64_t, int64_t, double, bool, std::string, std::vector<uint32_t>>;

struct DiagnosisField {
    std::string_view name;
    DiagnosisValue value;
};

// 由 worker 保存已确认的告警。窗口对应证据采集区间，恢复确认期间可以早于当前快照。
struct Diagnosis {
    std::string_view type;
    DiagnosisTargetKind target_kind;
    std::vector<DiagnosisField> target_identity;
    uint64_t window_start_ns;
    uint64_t window_end_ns;
    DiagnosisConfidence confidence;
    std::vector<DiagnosisField> evidence;
};

// 同一批次的分析结果由 JSON 和 Markdown 共用，序号可区分同一 tick 内发布的多个快照。
struct DiagnosisReport {
    uint64_t snapshot_id = 0;
    uint64_t updated_ns = 0;
    bool final = false;
    std::vector<Diagnosis> diagnoses;
    // 本窗真实采样中确认的告警，包含在窗口结束前已恢复或证据中断的类型。
    std::vector<Diagnosis> window_diagnoses{};
};

#endif
