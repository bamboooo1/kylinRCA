#ifndef KYLINRCA_LOCK_REPORT_H
#define KYLINRCA_LOCK_REPORT_H

#include "diagnosis.h"

#include <cstddef>
#include <iosfwd>

class LockAnalyzer;

// 将最近 Lock 窗口的逐锁统计写入报告。window_ns 来自公共配置，尾窗也展示完整周期。
void write_lock_stats(std::ostream& output, const LockAnalyzer& analyzer, uint64_t window_ns);

// 从 Lock 分析器取当前竞争对象和触发窗证据；已恢复时不追加。
void append_lock_diagnoses(std::vector<Diagnosis>& diagnoses, const LockAnalyzer& analysis);

// daemon 生成 top 时调用，从最近结算窗口选出最多 limit 条明显等待记录，写为 JSON 数组。
void write_lock_top(std::ostream& output, const LockAnalyzer& analysis, std::size_t limit);

#endif
