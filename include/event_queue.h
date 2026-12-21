#ifndef KYLINRCA_EVENT_QUEUE_H
#define KYLINRCA_EVENT_QUEUE_H

#include "cpu/collector.h"
#include "event.h"
#include "io/collector.h"
#include "memory/collector.h"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <optional>
#include <queue>
#include <variant>

// 主线程生成的定时消息：携带截止时间和可选采样，通知分析线程推进窗口；不属于内核事件。
struct AnalysisTick {
    uint64_t timestamp_ns;
    std::optional<CpuUsageObservation> cpu; // 独立采样时携带有效的 CPU 使用率和调度证据。
    std::optional<IoProbeHealth> io; // 最近读取的 I/O 内核健康计数，关闭模块时为空。
    bool final = false; // 退出前的最后一条定时消息，要求 Lock 和 I/O 结算尾窗。
    std::optional<MemorySample> memory = std::nullopt; // 没到 Memory 采样期限时为空；读数失败时仍携带样本状态。
    // 同时到期时优先结算刚结束的窗口。CPU 差分还须与该窗口有实际重叠。
    // CPU 采集失败时仍传入非零期限，区别于本次未到采样时间。
    uint64_t cpu_due_ns = 0;
    uint64_t memory_due_ns = 0;
    uint64_t queue_dropped = 0; // 入队时固定累计丢失量，避免把未来丢失归到旧报告。
};

//一条队列消息在某一时刻保存其中一种类型，并记录自己当前属于哪种类型。
using QueuedEvent = std::variant<syscall_event, cpu_event, kylinrca_lock_event, kylinrca_io_event, AnalysisTick>;

// 深度和峰值含定时消息，吞吐量只统计合法的四类事件。
struct QueueStats {
    uint64_t sampled_ns = 0;
    uint64_t enqueued = 0;
    uint64_t dequeued = 0;
    uint64_t dropped = 0;
    std::size_t depth = 0;
    std::size_t peak_depth = 0;
    std::size_t ticks = 0;
};

class EventQueue {
public:
    // daemon 限制普通事件条数；仅离线采集和回放使用 0，避免等待尚未启动的消费者。
    explicit EventQueue(std::size_t capacity = 16384) : capacity_(capacity) {}
    // 资源线程在同一把锁下取得计数、队列深度和单调时间，返回后在锁外计算速率。
    QueueStats stats() const;
    // 接收线程校验内核记录并复制；协议错误、队列满或关闭时返回 false，仅满额计入 dropped。
    bool push_record(const void* data, std::size_t size);
    // 普通事件满额或队列关闭时返回 false。daemon 投递普通 tick 时传入停止标志，
    // 等待槽位期间收到停止请求可取消尚未入队的 tick。唯一 final tick 不等普通槽位。
    bool push(QueuedEvent event, const std::atomic<bool>* stop_requested = nullptr);
    // 立即尝试取出队首消息；没有消息就返回空，不等待。
    std::optional<QueuedEvent> try_pop();
    // 分析线程等待并取出队首消息；只有队列关闭且已排空时才返回空并结束处理循环。
    std::optional<QueuedEvent> wait_pop();
    // 主线程投递完所有尾部消息后关闭队列并唤醒分析线程；保留已入队消息，供其处理完再退出。
    void close();

private:
    // 在调用方已持有队列锁时移出队首消息；本函数自身不加锁、不等待。
    std::optional<QueuedEvent> pop_front();

    std::queue<QueuedEvent> queue_;
    const std::size_t capacity_;
    static constexpr std::size_t tick_limit = 8;
    QueueStats stats_;
    mutable std::mutex mutex_;
    std::condition_variable tick_space_;
    std::condition_variable condition_;
    bool closed_ = false;
};

#endif
