#ifndef KYLINRCA_LOCK_REPORT_H
#define KYLINRCA_LOCK_REPORT_H

#include "diagnosis.h"

#include <cstddef>
#include <iosfwd>

class LockAnalyzer;

// 供 daemon 和独立采集工具输出最近 Lock 窗口、等待统计和当前诊断。
std::string report_locks(const LockAnalyzer& analyzer);

// 从 Lock 分析器取当前竞争对象和触发窗证据；已恢复时不追加。
void append_lock_diagnoses(std::vector<Diagnosis>& diagnoses, const LockAnalyzer& analysis);

// daemon 生成 top 时调用，从最近结算窗口选出最多 limit 条明显等待记录，写为 JSON 数组。
void write_lock_top(std::ostream& output, const LockAnalyzer& analysis, std::size_t limit);

#endif
