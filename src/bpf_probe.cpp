#include "bpf_probe.h"
#include "tracer_bpf_config.h"

#include <bpf/bpf.h>
#include <cerrno>
#include <string>
#include <string_view>
#include <unistd.h>

// daemon 和原始事件专项传入模块名、对象路径及配置回调。依次打开、加载、配置和挂载，
// 任一步失败都记录实际使用的文件并返回 false，已取得的资源随探针对象释放。
bool BpfProbe::start(const char* name, const char* path, const std::function<bool(bpf_object*)>& configure,
                     RingBufferConsumer& consumer, kylinrca::Logger& runtime_log,
                     std::initializer_list<MapCapacity> capacities)
{
    using Status = CapabilityStatus;
    const auto fail = [&](Status status, const char* stage, int error, const std::string& message) {
        // 校验器拒绝也可能返回 EACCES，加载阶段保留原始失败，避免据此推断内核能力。
        if (error == -EPERM || (error == -EACCES && status != Status::LoadFailed))
            status = Status::PermissionDenied;
        result_ = {status, stage, error, message + ": " + path};
        runtime_log.log(kylinrca::LogLevel::Error, name, result_.reason + " stage=" + stage +
                        " error=" + std::to_string(error));
        return false;
    };
    auto* opened = bpf_object__open_file(path, nullptr);
    if (const int error = libbpf_get_error(opened))
        return fail(Status::ObjectError, "open", error, "Cannot open BPF object");
    object_.reset(opened);
    for (const auto& capacity : capacities) {
        const auto request = std::string(capacity.name) + " requested=" + std::to_string(capacity.entries);
        auto* map = bpf_object__find_map_by_name(object(), capacity.name);
        if (!map)
            return fail(Status::ObjectError, "map_lookup", -ENOENT, "Cannot find " + request);
        // libbpf 可能自动上调不合法的环大小，不能将这种取整当作配置生效。
        const auto n = capacity.entries;
        if (!n || (bpf_map__type(map) == BPF_MAP_TYPE_RINGBUF &&
                   ((n & (n - 1)) || n % getpagesize())))
            return fail(Status::ObjectError, "map_resize", -EINVAL, "Invalid capacity " + request);
        if (const int error = bpf_map__set_max_entries(map, capacity.entries))
            return fail(Status::Unknown, "map_resize", error, "Cannot set " + request);
    }
    if (const int error = bpf_object__load(object()))
        return fail(Status::LoadFailed, "load", error, "Cannot load BPF object");
    for (const auto& capacity : capacities) {
        const auto request = std::string(capacity.name) + " requested=" + std::to_string(capacity.entries);
        auto* map = bpf_object__find_map_by_name(object(), capacity.name);
        // libbpf 对象仍保存请求值，必须通过加载后的 FD 获取内核实际创建的条目数。
        bpf_map_info info{};
        __u32 size = sizeof(info);
        if (const int error = bpf_obj_get_info_by_fd(bpf_map__fd(map), &info, &size))
            return fail(Status::Unknown, "map_info", error, "Cannot query " + request);
        const auto result = request + " actual=" + std::to_string(info.max_entries);
        if (info.max_entries != capacity.entries)
            return fail(Status::Unknown, "map_info", 0, "Capacity mismatch " + result);
        runtime_log.log(kylinrca::LogLevel::Info, name, result);
    }
    // Syscall、CPU、Lock 使用通用采集进程配置；I/O 只有自己的设备配置表，不能写不存在的通用表。
    errno = 0;
    if ((std::string_view(name) != "io" && !configure_tracer_pid(object())) ||
        !configure(object()))
        return fail(Status::Unknown, "configure", -errno, "Cannot configure BPF maps");
    if (const int error = consumer.add(object()))
        return fail(Status::Unknown, "ring_buffer", error, "Cannot add BPF ring buffer");

    // 反向遍历本项目的程序定义，让 Syscall、Lock 的结束处理先于开始处理挂载。
    for (auto* program = bpf_object__prev_program(object(), nullptr);
         program; program = bpf_object__prev_program(object(), program)) {
        auto* attached = bpf_program__attach(program);
        if (const int error = libbpf_get_error(attached))
            return fail(Status::AttachFailed, "attach", error,
                        std::string("Cannot attach BPF program ") + bpf_program__name(program) +
                        " section=" + bpf_program__section_name(program));
        links_.emplace_back(attached, bpf_link__destroy);
    }
    result_ = {Status::Attached, "attach", 0, {}};
    runtime_log.log(kylinrca::LogLevel::Info, name, "BPF probe attached");
    return true;
}

// 主线程退出时调用：逐一销毁挂载连接，停止继续采集；保留 BPF 对象和表，供读取最终计数。
void BpfProbe::detach()
{
    while (!links_.empty())
        links_.pop_back();
}
