#include "event_queue.h"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <utility>

namespace {

// 按已识别的事件类型检查完整长度，复制原始字节并入队，避免分析线程引用已被复用的内核缓冲区。
template<typename T>
bool copy_record(EventQueue& queue, const void* data, std::size_t size)
{
    if (size != sizeof(T))
        return false;

    T event;
    std::memcpy(&event, data, sizeof(event));
    return queue.push(event);
}

} // 本文件辅助函数命名空间结束

// 公共事件入口：拒绝空地址、残缺头部、错误版本、未知类型和长度不符的记录，合法记录按类型复制。
bool EventQueue::push_record(const void* data, std::size_t size)
{
    if (!data || size < sizeof(kylinrca_event_header))
        return false;

    kylinrca_event_header header;
    std::memcpy(&header, data, sizeof(header));
    if (header.version != KYLINRCA_EVENT_VERSION || header.size != size)
        return false;

    switch (header.type) {
    case EVENT_TYPE_SYSCALL: return copy_record<syscall_event>(*this, data, size);
    case EVENT_TYPE_CPU: return copy_record<cpu_event>(*this, data, size);
    case EVENT_TYPE_LOCK: return copy_record<kylinrca_lock_event>(*this, data, size);
    case EVENT_TYPE_IO: return copy_record<kylinrca_io_event>(*this, data, size);
    default: return false;
    }
}

// 资源线程按实际取数时刻做差，避免排队中的 tick 影响吞吐量时间轴。
QueueStats EventQueue::stats() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto result = stats_;
    result.sampled_ns = cpu_monotonic_ns();
    result.depth = queue_.size();
    return result;
}

// 主线程按到达顺序入队。保留已接收的事件，防止淘汰旧记录破坏先前 tick 的统计边界。
bool EventQueue::push(QueuedEvent event, const std::atomic<bool>* stop_requested)
{
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (closed_) return false;
        const bool is_tick = std::holds_alternative<AnalysisTick>(event);
        if (is_tick) {
            auto& tick = std::get<AnalysisTick>(event);
            // tick 可能携带整份采样数据，单独限制在途数量。最后一条无需等待即可收尾。
            while (capacity_ && !tick.final && stats_.ticks >= tick_limit) {
                // 信号处理函数不能通知条件变量。满载时沿用主循环的停止检查间隔。
                if (stop_requested && stop_requested->load(std::memory_order_relaxed))
                    return false;
                tick_space_.wait_for(lock, std::chrono::milliseconds(100));
                if (closed_) return false;
            }
            tick.queue_dropped = stats_.dropped;
        } else if (capacity_ && queue_.size() - stats_.ticks >= capacity_) {
            ++stats_.dropped;
            return false;
        }
        queue_.push(std::move(event));
        if (is_tick) ++stats_.ticks;
        else ++stats_.enqueued;
        stats_.peak_depth = std::max(stats_.peak_depth, queue_.size());
    }
    condition_.notify_one();
    return true;
}

// 由已持锁的取出函数调用：移走最早入队的消息；没有消息时返回空。
std::optional<QueuedEvent> EventQueue::pop_front()
{
    if (queue_.empty())
        return std::nullopt;
    QueuedEvent event = std::move(queue_.front());
    queue_.pop();
    if (std::holds_alternative<AnalysisTick>(event)) {
        --stats_.ticks;
        tick_space_.notify_one();
    } else {
        ++stats_.dequeued;
    }
    return event;
}

// 非阻塞取出入口：获取锁后尝试取一条，适合测试或不需要等待的调用方。
std::optional<QueuedEvent> EventQueue::try_pop()
{
    std::lock_guard<std::mutex> lock(mutex_);
    return pop_front();
}

// 分析线程的阻塞入口：等待时释放队列锁，唤醒后检查“已有消息或已经关闭”，再尝试取出。
std::optional<QueuedEvent> EventQueue::wait_pop()
{
    std::unique_lock<std::mutex> lock(mutex_);
    condition_.wait(lock, [this] { return closed_ || !queue_.empty(); });
    return pop_front();
}

// 生产方完成最后一次入队后调用：标记关闭并通知等待者，不清空仍待分析的消息。
void EventQueue::close()
{
    {
        std::lock_guard<std::mutex> lock(mutex_);
        closed_ = true;
    }
    tick_space_.notify_all();
    condition_.notify_one();
}
