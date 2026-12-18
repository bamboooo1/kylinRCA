#ifndef KYLINRCA_BPF_PROBE_H
#define KYLINRCA_BPF_PROBE_H

#include "logger.h"
#include "ring_buffer_consumer.h"

#include <functional>
#include <memory>
#include <vector>

// daemon 和原始事件专项共用加载和挂载顺序。断开连接后仍可通过对象读取最终计数。
class BpfProbe {
public:
    struct MapCapacity {
        const char* name;
        unsigned int entries;
    };

    // 主线程可指定一张变长表，在加载前设置条目数，加载后向内核核实容量。
    // 通过验证后才调用模块的 configure 写入专用 Map，再登记 events 并挂载。
    // 任一步失败均返回 false，调用方停止启动，对象负责释放已持有资源。
    bool start(const char* name, const char* path, const std::function<bool(bpf_object*)>& configure,
               RingBufferConsumer& consumer, kylinrca::Logger& log, MapCapacity capacity = {nullptr, 0});
    // 停止产生新事件。调用方随后排空 consumer，并在析构前读取计数。
    void detach();
    // 供模块采样或读取健康数据。句柄与 BpfProbe 生命周期一致。
    bpf_object* object() const { return object_.get(); }

private:
    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object_{nullptr, bpf_object__close};
    using Link = std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>;
    std::vector<Link> links_;
};

#endif
