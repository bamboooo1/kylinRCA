#include "memory/analyzer.h"

#include <utility>

namespace {

// 只对相邻的有效值做差。缺失时清掉旧基线，回退时以当前值重建基线并标记本窗不可用。
MemoryReading counter_delta(MemoryReading current, std::optional<uint64_t>& baseline)
{
    if (current.state != MemoryReadingState::valid) {
        baseline.reset();
        return current;
    }
    const auto previous = std::exchange(baseline, current.value);
    if (!previous)
        return {MemoryReadingState::no_baseline};
    if (current.value < *previous)
        return {MemoryReadingState::counter_reset};
    return {MemoryReadingState::valid, current.value - *previous};
}

// 采样状态汇总两条计数和可用率；仍可用的单项证据可以独立更新相应规则。
MemorySamplingState sampling_state(const MemoryEvidence& evidence)
{
    const auto usable = [](MemoryReading delta) {
        return delta.state == MemoryReadingState::valid ||
               delta.state == MemoryReadingState::no_baseline;
    };
    if (!evidence.mem_available_percent || !usable(evidence.direct_reclaim_scanned_pages_delta) ||
        !usable(evidence.oom_kills_delta))
        return MemorySamplingState::unavailable;
    if (evidence.direct_reclaim_scanned_pages_delta.state == MemoryReadingState::no_baseline ||
        evidence.oom_kills_delta.state == MemoryReadingState::no_baseline)
        return MemorySamplingState::waiting_for_sample;
    return MemorySamplingState::ok;
}

} // 命名空间结束

MemoryAnalyzer::MemoryAnalyzer(bool enabled, MemoryConfig config) : config_(config)
{
    if (enabled)
        snapshot_.state = MemorySamplingState::waiting_for_sample;
    snapshot_.sample_interval_ms = config_.sample_interval_ms;
}

void MemoryAnalyzer::process(MemorySample sample)
{
    if (snapshot_.state == MemorySamplingState::disabled)
        return;

    const auto previous_sample_ns = snapshot_.window_end_ns;
    if (sample.timestamp_ns <= previous_sample_ns) {
        // 无法得到正向区间时，本轮读数不能参与计算，也不能成为下轮的基线。
        const MemoryReading invalid{MemoryReadingState::invalid};
        sample = {previous_sample_ns, invalid, invalid, invalid, invalid, {}};
    }
    snapshot_.window_start_ns = previous_sample_ns ? previous_sample_ns : sample.timestamp_ns;
    snapshot_.window_end_ns = sample.timestamp_ns;
    snapshot_.mem_total_kib = sample.mem_total_kib;
    snapshot_.mem_available_kib = sample.mem_available_kib;
    snapshot_.processes = std::move(sample.processes);
    auto& evidence = snapshot_.evidence;
    evidence = {};
    auto& total = snapshot_.mem_total_kib;
    auto& available_kib = snapshot_.mem_available_kib;
    if (total.state == MemoryReadingState::valid && !total.value)
        total.state = MemoryReadingState::invalid;
    if (total.state == MemoryReadingState::valid && available_kib.state == MemoryReadingState::valid) {
        if (available_kib.value <= total.value)
            evidence.mem_available_percent = 100.0 * available_kib.value / total.value;
        else
            available_kib.state = MemoryReadingState::invalid;
    }

    evidence.direct_reclaim_scanned_pages_delta =
        counter_delta(sample.direct_reclaim_scanned_pages, previous_reclaim_pages_);
    evidence.oom_kills_delta = counter_delta(sample.oom_kills, previous_oom_kills_);
    if (evidence.direct_reclaim_scanned_pages_delta.state == MemoryReadingState::valid)
        evidence.direct_reclaim_scanned_pages_per_sec =
            1e9 * evidence.direct_reclaim_scanned_pages_delta.value / (sample.timestamp_ns - previous_sample_ns);
    snapshot_.state = sampling_state(evidence);

    const auto available = evidence.mem_available_percent;
    const auto reclaim = evidence.direct_reclaim_scanned_pages_per_sec;
    auto& window = snapshot_.window;
    if (!window.samples)
        window.sample_start_ns = snapshot_.window_start_ns;
    ++window.samples;
    if (available && (!window.min_available_percent || *available < *window.min_available_percent)) {
        window.min_available_percent = available;
        window.min_available_ns = sample.timestamp_ns;
    }
    if (reclaim) {
        window.reclaim_pages += evidence.direct_reclaim_scanned_pages_delta.value;
        window.reclaim_duration_ns += sample.timestamp_ns - previous_sample_ns;
    }
    if (evidence.oom_kills_delta.state == MemoryReadingState::valid) {
        window.oom_kills += evidence.oom_kills_delta.value;
        ++window.oom_intervals;
    }

    const bool low_memory = available && *available <= config_.available_trigger_percent;
    const bool memory_recovered = available && *available >= config_.available_recovery_percent;
    const bool high_reclaim = reclaim && *reclaim >= config_.direct_reclaim_trigger_pages_per_sec;
    const bool reclaim_recovered = reclaim && *reclaim <= config_.direct_reclaim_recovery_pages_per_sec;

    // 两条规则都用滞回区间，只有触及对应边界才累计触发或恢复。
    const auto decide = [](bool valid, bool trigger, bool recover) {
        if (!valid)
            return Decision::unknown;
        if (trigger)
            return Decision::trigger;
        return recover ? Decision::recover : Decision::hold;
    };
    update(MemoryDiagnosisType::pressure, decide(bool(available), low_memory, memory_recovered),
           high_reclaim);
    update(MemoryDiagnosisType::reclaim_pressure, decide(bool(reclaim), high_reclaim, reclaim_recovered),
           true);

    // 已发生的 OOM kill 直接确认。只有可用率极低并伴随直接回收时，才根据间接证据预警。
    const auto kills = evidence.oom_kills_delta;
    const bool observed_oom = kills.state == MemoryReadingState::valid && kills.value > 0;
    const bool inferred_oom = available && *available <= config_.oom_available_percent && high_reclaim;
    if (observed_oom || inferred_oom)
        update(MemoryDiagnosisType::oom_risk, Decision::trigger, observed_oom, observed_oom);
    else if (!available || !reclaim || kills.state != MemoryReadingState::valid)
        update(MemoryDiagnosisType::oom_risk, Decision::unknown);
    else
        update(MemoryDiagnosisType::oom_risk,
               memory_recovered && reclaim_recovered ? Decision::recover : Decision::hold);
}

void MemoryAnalyzer::update(MemoryDiagnosisType type, Decision decision, bool high_confidence,
                            bool immediate)
{
    const auto index = static_cast<std::size_t>(type);
    auto& streak = streaks_[index];
    auto& diagnosis = snapshot_.diagnoses[index];
    switch (decision) {
    case Decision::unknown:
        // 撤下当前证据并清空连续计数；status 仍保留中断原因，供查询者区分中断和恢复。
        diagnosis.reset();
        streak = {};
        break;
    case Decision::hold:
        streak = {};
        break;
    case Decision::trigger:
        streak.recovery = 0;
        if (diagnosis || immediate || ++streak.trigger >= config_.trigger_samples) {
            diagnosis = MemoryDiagnosis{type, snapshot_.window_start_ns, snapshot_.window_end_ns,
                                        high_confidence, snapshot_.evidence};
            streak.trigger = 0;
        }
        break;
    case Decision::recover:
        streak.trigger = 0;
        if (diagnosis && ++streak.recovery >= config_.recovery_samples) {
            diagnosis.reset();
            streak.recovery = 0;
        }
        break;
    }
}

MemorySnapshot MemoryAnalyzer::finish_window()
{
    if (!snapshot_.window.samples) {
        MemorySnapshot empty;
        empty.sample_interval_ms = config_.sample_interval_ms;
        // 未到采样期限不会改变告警状态。只沿用触发证据，不把旧读数当作本窗样本。
        empty.diagnoses = snapshot_.diagnoses;
        if (snapshot_.state != MemorySamplingState::disabled)
            empty.state = MemorySamplingState::waiting_for_sample;
        return empty;
    }
    auto result = snapshot_;
    snapshot_.window = {};
    return result;
}
