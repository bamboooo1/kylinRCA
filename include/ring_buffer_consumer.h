#ifndef KYLINRCA_RING_BUFFER_CONSUMER_H
#define KYLINRCA_RING_BUFFER_CONSUMER_H

#include "event_queue.h"

#include <bpf/libbpf.h>
#include <memory>

class RingBufferConsumer {
public:
    // 保存公共队列引用；收到原始事件后将其复制到该队列，供分析线程处理。
    explicit RingBufferConsumer(EventQueue& queue) : queue_(queue) {}

    // 找到一个已加载 BPF 对象的 events 表，将其加入统一接收器；成功返回零，失败保留负错误码。
    int add(bpf_object* object);
    // 主线程按给定毫秒数等待并消费内核事件；无探针时只等待，失败返回负错误码。
    int poll(int timeout_ms);
    // 在定时消息入队前或停止探针后消费现有事件，不等待；返回处理条数或负错误码。
    int drain();
    // 原始事件验收在轮询线程上读取因协议错误或队列满而拒收的累计条数，队列单独统计容量丢失。
    uint64_t rejected() const { return rejected_; }

private:
    // 由 libbpf 在接收线程中调用，将原始记录交给公共队列检查并复制。
    static int handle_event(void* context, void* data, size_t size);

    EventQueue& queue_;
    uint64_t rejected_ = 0;
    std::unique_ptr<ring_buffer, decltype(&ring_buffer__free)> ring_{nullptr, ring_buffer__free};
};

#endif
