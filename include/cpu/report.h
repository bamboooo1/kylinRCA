#ifndef KYLINRCA_CPU_REPORT_H
#define KYLINRCA_CPU_REPORT_H

#include "diagnosis.h"

#include <cstddef>
#include <iosfwd>

class CpuAnalyzer;
struct CpuWindow;

// 将最近 CPU 窗口的有效统计及实际阈值写入模块明细。
void write_cpu_stats(std::ostream& output, const CpuWindow& window, const CpuAnalyzer& analysis,
                     uint64_t start_ns, uint64_t end_ns);

// 从 CPU 分析器取当前告警及触发窗证据；没有已确认告警时不追加。
void append_cpu_diagnoses(std::vector<Diagnosis>& diagnoses, const CpuAnalyzer& analysis);

// 快照生成 top 响应时调用，将窗口中使用率有效的线程写为 JSON 数组，最多输出 limit 项。
void write_cpu_top(std::ostream& output, const CpuWindow& cpu_window, std::size_t limit);

#endif
