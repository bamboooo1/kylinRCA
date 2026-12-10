#ifndef KYLINRCA_IO_REPORT_H
#define KYLINRCA_IO_REPORT_H

#include "diagnosis.h"
#include "io/analyzer.h"
#include "io/collector.h"

#include <cstddef>
#include <iosfwd>
#include <optional>

// 按值保存最近的 I/O 结果，供统一快照发布和查询。
struct IoSnapshot {
    bool enabled = false;
    IoCounters counters;
    std::optional<IoReport> report; // 首次窗口结算前为空。
    std::optional<IoProbeHealth> probe; // 主线程未取得有效健康读数时为空。
};

// 供快照和独立采集工具输出一个已结算的 I/O 窗口，保留设备指标、待确认次数和窗口拒收计数。
void write_io_stats(std::ostream& output, const IoReport& report);

// 将 I/O 已结算报告中的持续告警逐设备追加，使用各设备原触发窗口。
void append_io_diagnoses(std::vector<Diagnosis>& diagnoses, const IoReport& report);

// worker 收集累计值、最近窗口和探针健康读数；禁用模块时返回默认的空快照。
IoSnapshot make_io_snapshot(bool enabled, const IoAnalyzer& analysis,
                            const std::optional<IoProbeHealth>& health);

// 供 status 和退出报告写入累计计数及探针健康；禁用或探针读数缺失时在相应位置写 null。
void write_io_health(std::ostream& output, const IoSnapshot& snapshot);

// 快照生成 top 响应时调用，将最近窗口中有样本的设备写为 JSON 数组，最多输出 limit 项。
void write_io_top(std::ostream& output, const IoReport& report, std::size_t limit);

#endif
