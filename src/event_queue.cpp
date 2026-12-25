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

// 定时采样的分配在队列锁外完成，生命周期随消息移交给 worker。
bool EventQueue::push(AnalysisTick tick, const std::atomic<bool>* stop_requested)
{
    return enqueue(std::make_unique<AnalysisTick>(std::move(tick)), stop_requested);
}

// 普通记录无需单独分配，直接移动到队尾。
bool EventQueue::push(QueuedEvent event)
{
    return enqueue(std::move(event), nullptr);
}

// 主线程按到达顺序入队。保留已接收的事件，防止淘汰旧记录破坏先前 tick 的统计边界。
bool EventQueue::enqueue(QueuedEvent event, const std::atomic<bool>* stop_requested)
{
    bool wake;
    {
        std::unique_lock<std::mutex> lock(mutex_);
        if (closed_) return false;
        const bool is_tick = std::holds_alternative<TickPtr>(event);
        if (is_tick) {
            auto& tick = std::get<TickPtr>(event);
            if (!tick) return false;
            // tick 可能携带整份采样数据，单独限制在途数量。最后一条无需等待即可收尾。
            while (capacity_ && !tick->final && stats_.ticks >= tick_limit) {
                // 信号处理函数不能通知条件变量。满载时沿用主循环的停止检查间隔。
                if (stop_requested && stop_requested->load(std::memory_order_relaxed))
                    return false;
                tick_space_.wait_for(lock, std::chrono::milliseconds(100));
                if (closed_) return false;
            }
            tick->queue_dropped = stats_.dropped;
        } else if (capacity_ && queue_.size() - stats_.ticks >= capacity_) {
            ++stats_.dropped;
            return false;
        }
        wake = queue_.empty();
        queue_.push(std::move(event));
        if (is_tick) ++stats_.ticks;
        else ++stats_.enqueued;
        stats_.peak_depth = std::max(stats_.peak_depth, queue_.size());
    }
    // 只有一个消费者，非空队列已有待处理数据，无需逐条通知。
    if (wake) condition_.notify_one();
    return true;
}

// 在队列锁内移走最早入队的消息，取到 tick 时归还一个定时槽位。
QueuedEvent EventQueue::pop_front()
{
    QueuedEvent event = std::move(queue_.front());
    queue_.pop();
    if (std::holds_alternative<TickPtr>(event)) {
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
    if (queue_.empty()) return std::nullopt;
    return pop_front();
}

// 不等待凑满一批。采样对象的释放和批次分配都在锁外，遇到任一 tick 即结束本批。
bool EventQueue::wait_batch(std::vector<QueuedEvent>& batch)
{
    batch.clear();
    batch.reserve(batch_limit);
    std::unique_lock<std::mutex> lock(mutex_);
    condition_.wait(lock, [this] { return closed_ || !queue_.empty(); });
    while (!queue_.empty() && batch.size() < batch_limit) {
        batch.push_back(pop_front());
        if (std::holds_alternative<TickPtr>(batch.back())) break;
    }
    return !batch.empty();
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
