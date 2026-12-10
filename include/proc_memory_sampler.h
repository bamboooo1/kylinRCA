#ifndef KYLINRCA_PROC_MEMORY_SAMPLER_H
#define KYLINRCA_PROC_MEMORY_SAMPLER_H

#include "memory_sample.h"

#include <atomic>
#include <filesystem>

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
