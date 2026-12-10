#ifndef KYLINRCA_MEMORY_SAMPLE_H
#define KYLINRCA_MEMORY_SAMPLE_H

#include <cstdint>
#include <vector>

enum class MemoryReadingState {
    valid, missing, invalid, read_failed, permission_denied, process_exited, no_baseline, counter_reset
};

struct MemoryReading {
    MemoryReadingState state = MemoryReadingState::missing;
    uint64_t value = 0;
};

struct ProcessRss {
    uint32_t pid;
    uint64_t rss_kib;
};

enum class ProcessScanState { complete, partial, unavailable };

struct ProcessMemorySample {
    ProcessScanState state = ProcessScanState::unavailable;
    std::vector<ProcessRss> rss;
    uint32_t exited = 0;
    uint32_t permission_denied = 0;
    uint32_t missing_rss = 0;
    uint32_t invalid_rss = 0;
    uint32_t read_failed = 0;
};

// 主线程从 procfs 取得的原始样本，由队列转交 worker。累计值仍是内核读数。
struct MemorySample {
    uint64_t timestamp_ns = 0;
    MemoryReading mem_total_kib;
    MemoryReading mem_available_kib;
    MemoryReading direct_reclaim_scanned_pages;
    MemoryReading oom_kills;
    ProcessMemorySample processes;
};

#endif
