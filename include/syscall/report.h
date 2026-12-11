#ifndef KYLINRCA_SYSCALL_REPORT_H
#define KYLINRCA_SYSCALL_REPORT_H

#include "diagnosis.h"
#include "syscall/analyzer.h"

#include <cstddef>
#include <iosfwd>
#include <optional>

// 供 daemon 和独立采集工具输出分析器累计的 PID 和调用统计。
void write_syscall_stats(std::ostream& output, const SyscallAnalyzer& analyzer);

// daemon 生成 top 时调用，将最近结算窗口中累计耗时最长的最多 limit 项写为 JSON 数组。
void write_syscall_top(std::ostream& output, const SyscallAnalyzer& syscall_window, std::size_t limit);

// 公共窗口结算后把 Syscall 分析结果转成统一结构，空结果表示该窗口无告警。
std::optional<Diagnosis> make_syscall_diagnosis(const std::optional<SyscallErrorBurst>& burst,
                                               const SyscallAnalyzerConfig& config,
                                               uint64_t start_ns, uint64_t end_ns);

#endif
