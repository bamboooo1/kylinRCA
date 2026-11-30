#ifndef KYLINRCA_MEMORY_SNAPSHOT_JSON_H
#define KYLINRCA_MEMORY_SNAPSHOT_JSON_H

#include "memory_analyzer.h"

#include <cstddef>
#include <iosfwd>

// 同一轮快照序列化时写入 status.memory，保留各读数的状态和有效值。
void write_memory_status(std::ostream& output, const MemorySnapshot& memory);
// 写入 top.memory，对本轮可用 RSS 做降序排名；目录扫描不可用时写 null。
void write_memory_top(std::ostream& output, const MemorySnapshot& memory, std::size_t limit);
// 写入 report.diagnoses：只输出当前已确认的 Memory 告警及其触发证据。
void write_memory_diagnoses(std::ostream& output, const MemorySnapshot& memory);

#endif
