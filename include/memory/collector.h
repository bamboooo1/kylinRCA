#ifndef KYLINRCA_MEMORY_COLLECTOR_H
#define KYLINRCA_MEMORY_COLLECTOR_H

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <vector>

// 采集器标记原始读数，分析器用 no_baseline 和 counter_reset 标记无法得到的计数差值。
enum class MemoryReadingState {
    valid, missing, invalid, read_failed, permission_denied, process_exited, no_baseline, counter_reset
};

struct MemoryReading {
    MemoryReadingState state = MemoryReadingState::missing;
    uint64_t value = 0;
};

// Memory 扫描和资源线程共用 status 解析。传入线程数指针时继续读取 Threads，缺失字段单独标记。
MemoryReading read_process_rss(const std::filesystem::path& path, MemoryReading* threads = nullptr);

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

// 主线程将 procfs 的原始样本放入 AnalysisTick，由队列交给 worker 计算相邻累计值的差。
struct MemorySample {
    uint64_t timestamp_ns = 0;
    MemoryReading mem_total_kib;
    MemoryReading mem_available_kib;
    MemoryReading direct_reclaim_scanned_pages;
    MemoryReading oom_kills;
    ProcessMemorySample processes;
};

class ProcMemorySampler {
public:
    // 主线程默认读 /proc；测试可传固定目录复现缺字段和进程消失。
    explicit ProcMemorySampler(std::filesystem::path proc_root = "/proc");

    // 到达采样期限时由主线程调用，先读系统值，再限时扫描进程，返回带读数状态的样本。
    // timestamp_ns 是本轮系统读数开始时的单调时钟时间；收到停止通知时提前结束 PID 扫描。
    MemorySample sample(uint64_t timestamp_ns, const std::atomic<bool>& stop_requested);

private:
    std::filesystem::path proc_root_;
    // 扫描超出单轮预算时保留游标，下轮继续；每份样本只包含本轮读到的 RSS。
    std::filesystem::directory_iterator next_process_;
};

#endif
