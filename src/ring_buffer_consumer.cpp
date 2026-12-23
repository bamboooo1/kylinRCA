#include "ring_buffer_consumer.h"

#include <cerrno>
#include <poll.h>

// 探针启动时登记 events 表，首个对象创建接收器，后续对象复用。返回负错误码供启动方定位失败。
int RingBufferConsumer::add(bpf_object* object)
{
    const int fd = bpf_object__find_map_fd_by_name(object, "events");
    if (fd < 0)
        return fd;

    if (ring_)
        return ring_buffer__add(ring_.get(), fd, handle_event, this);
    auto* ring = ring_buffer__new(fd, handle_event, this, nullptr);
    if (const int error = libbpf_get_error(ring))
        return error;
    ring_.reset(ring);
    return 0;
}

// 主线程等待并收取内核事件。没有探针时仅等待定时采样或信号，避免对空 ring 调用 libbpf。
int RingBufferConsumer::poll(int timeout_ms)
{
    if (ring_)
        return ring_buffer__poll(ring_.get(), timeout_ms);
    return ::poll(nullptr, 0, timeout_ms) < 0 ? -errno : 0;
}

// 主动消费已经可读的事件，使窗口推进或退出前尽量先处理已有记录；本函数不等待新事件。
int RingBufferConsumer::drain()
{
    // 回调即使拒收格式不合法的事件也返回零，避免单条坏记录中断整次接收。
    return ring_ ? ring_buffer__consume(ring_.get()) : 0;
}

// 将当前数据交给队列校验和复制。协议错误和队列满都计为拒收，返回零继续处理下一条。
int RingBufferConsumer::handle_event(void* context, void* data, size_t size)
{
    auto& consumer = *static_cast<RingBufferConsumer*>(context);
    if (!consumer.queue_.push_record(data, size))
        ++consumer.rejected_;
    return 0;
}
