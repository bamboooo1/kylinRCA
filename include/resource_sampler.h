#pragma once

#include "daemon_snapshot.h"
#include "event_queue.h"
#include "cpu/collector.h"
#include <condition_variable>
#include <thread>
#include <optional>

// 差分无效时只输出原因，避免把缺少观测误报为零负载。
struct ResourceRate {
    double value = 0;
    const char* reason = nullptr;
};

namespace resource {
// 资源线程和回归测试传入相邻进程读数，缺样时断开基线，成功时按每核 100% 计算。
ResourceRate cpu_rate(const std::optional<ThreadCpuStatSample>& previous,
                      const std::optional<ThreadCpuStatSample>& current, long ticks);
// 资源采样和测试用相邻队列读数计算吞吐量，时钟异常或无历史基线时返回原因。
ResourceRate queue_rate(const QueueStats* previous, const QueueStats& current,
                        uint64_t QueueStats::*counter);
// 以快照对应的 tick 时间差计算模块消费速率，重复快照没有新观测。
ResourceRate event_rate(const AnalysisProgress* previous, const AnalysisProgress& current,
                        uint64_t AnalysisProgress::*counter);
}

class ResourceSampler {
public:
    // 主线程提供配置、快照、队列和日志，对象都要存活到 stop 返回。
    ResourceSampler(const kylinrca::AppConfig& config, const SnapshotStore& snapshots,
                    const EventQueue& queue, kylinrca::Logger& log);
    // 主线程启动失败或提前返回时也要回收资源线程。
    ~ResourceSampler();
    // 主线程在 Socket 就绪后调用；关闭监控时跳过，文件或线程创建失败时抛异常。
    void start();
    // 主线程停止接待后唤醒并等待线程退出，释放输出文件；可以重复调用。
    void stop();

private:
    // 线程立即采首样，随后可中断地等待各期截止时间，写入失败时记录错误并结束。
    void run();
    const kylinrca::AppConfig& config_;
    const SnapshotStore& snapshots_;
    const EventQueue& queue_;
    kylinrca::Logger& log_;
    int fd_ = -1;
    std::thread thread_;
    std::mutex mutex_;
    std::condition_variable wake_;
    bool stopping_ = false;
};
