#ifndef KYLINRCA_BPF_PROBE_H
#define KYLINRCA_BPF_PROBE_H

#include "logger.h"
#include "kernel_capability.h"
#include "ring_buffer_consumer.h"

#include <functional>
#include <initializer_list>
#include <memory>
#include <vector>

// daemon 和原始事件专项共用加载和挂载顺序。断开连接后仍可通过对象读取最终计数。
class BpfProbe {
public:
    struct MapCapacity {
        const char* name;
        unsigned int entries;
    };

    // daemon 与原始事件专项在内核预检后传入模块名、对象路径和共享接收器。
    // 主线程传入本模块的容量列表。加载前设置 Hash 条目数或 RingBuffer 字节数，加载后逐张回读。
    // 通过验证后才调用模块的 configure 写入专用 Map，再登记 events 并挂载。
    // 任一步失败均返回 false，调用方停止启动，对象负责释放已持有资源。
    bool start(const char* name, const char* path, const std::function<bool(bpf_object*)>& configure,
               RingBufferConsumer& consumer, kylinrca::Logger& log, std::initializer_list<MapCapacity> capacities = {});
    // 启动方在 start 后读取实际失败阶段或全部程序挂载成功的结果。
    const ModuleCapability& result() const { return result_; }
    // 停止产生新事件。调用方随后排空 consumer，并在析构前读取计数。
    void detach();
    // 供模块采样或读取健康数据。句柄与 BpfProbe 生命周期一致。
    bpf_object* object() const { return object_.get(); }

private:
    ModuleCapability result_;
    std::unique_ptr<bpf_object, decltype(&bpf_object__close)> object_{nullptr, bpf_object__close};
    using Link = std::unique_ptr<bpf_link, decltype(&bpf_link__destroy)>;
    std::vector<Link> links_;
};

#endif
