#ifndef KYLINRCA_MEMORY_REPORT_H
#define KYLINRCA_MEMORY_REPORT_H

#include "diagnosis.h"

#include <cstddef>
#include <iosfwd>

struct MemorySnapshot;

// 同一轮快照序列化时写入 status.memory，保留各读数的状态和有效值。
void write_memory_status(std::ostream& output, const MemorySnapshot& memory);
// 将本窗多次采样的极值、累计量及有效时长写入报告。无任何读数时返回 JSON null。
void write_memory_stats(std::ostream& output, const MemorySnapshot& memory, uint64_t start_ns, uint64_t end_ns);
// 写入 top.memory，对本轮可用 RSS 做降序排名；目录扫描不可用时写 null。
void write_memory_top(std::ostream& output, const MemorySnapshot& memory, std::size_t limit,
                      uint64_t start_ns, uint64_t end_ns);

// 从 Memory 快照追加已确认的系统告警，证据只包含可用读数。
void append_memory_diagnoses(std::vector<Diagnosis>& diagnoses, const MemorySnapshot& memory);

#endif
