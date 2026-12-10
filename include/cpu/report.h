#ifndef KYLINRCA_CPU_REPORT_H
#define KYLINRCA_CPU_REPORT_H

#include "diagnosis.h"

#include <cstddef>
#include <iosfwd>

class CpuAnalyzer;
struct CpuAnalyzerConfig;
struct CpuDiagnosis;
struct CpuUsageObservation;

// 供 daemon 和测试输出最近 CPU 窗口的统计；提供规则时同时输出实际阈值。
std::string report_cpu(const CpuDiagnosis& diagnosis, uint64_t window_start_ns,
                       uint64_t window_end_ns, uint64_t received_events,
                       const CpuAnalyzerConfig* config = nullptr);

// 从 CPU 分析器取当前告警及触发窗证据；没有已确认告警时不追加。
void append_cpu_diagnoses(std::vector<Diagnosis>& diagnoses, const CpuAnalyzer& analysis);

// 快照生成 top 响应时调用，将窗口中使用率有效的线程写为 JSON 数组，最多输出 limit 项。
void write_cpu_top(std::ostream& output, const CpuUsageObservation& cpu_window, std::size_t limit);

#endif
