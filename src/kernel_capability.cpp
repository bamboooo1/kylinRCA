#include "kernel_capability.h"

#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <filesystem>
#include <fstream>
#include <initializer_list>

using Status = CapabilityStatus;

ModuleCapability check_probe_build(std::string_view path)
{
    if (path.empty())
        return {Status::NotBuilt, "build", 0, "Probe omitted by core-only build"};
    return {Status::Prechecked, "build", 0, {}};
}

KernelCapabilities::~KernelCapabilities()
{
    btf__free(types_);
}

// 预检只确认采样器的系统文件和自身进程信息可读。其他 PID 可能退出或不可见，仍由采样器逐项处理。
static ModuleCapability check_memory(const std::filesystem::path& root)
{
    std::error_code scan_error;
    std::filesystem::directory_iterator entries(root, scan_error);
    if (scan_error) {
        const auto status = scan_error == std::errc::permission_denied ? Status::PermissionDenied :
                            scan_error == std::errc::no_such_file_or_directory ? Status::Unsupported : Status::Unknown;
        return {status, "procfs", -scan_error.value(), "Cannot enumerate " + root.string()};
    }
    for (const char* file : {"meminfo", "vmstat", "self/status"}) {
        const auto path = root / file;
        errno = 0;
        std::ifstream input(path);
        if (input.peek() == std::ifstream::traits_type::eof()) {
            const int error = errno;
            // 缺一个指标文件仍可能读取其他数据，不能断言整个 Memory 模块不可用。
            const auto status = error == EACCES || error == EPERM ? Status::PermissionDenied : Status::Unknown;
            return {status, "procfs", -error, "Cannot read " + path.string()};
        }
    }
    return {Status::Prechecked, "procfs", 0, {}};
}

// 四个探针都读取内核结构。标准路径缺失时保留 libbpf 查找匹配内核映像的能力，
// 文件存在但解析失败时保留原始错误，不能将损坏或权限问题当作无 BTF。
static ModuleCapability load_types(btf*& types)
{
    auto* result = btf__parse("/sys/kernel/btf/vmlinux", nullptr);
    int error = libbpf_get_error(result);
    if (error == -ENOENT) {
        result = btf__load_vmlinux_btf();
        error = libbpf_get_error(result);
        if (error == -ESRCH || error == -ENOENT)
            return {Status::Unsupported, "btf", error, "No runtime kernel BTF for CO-RE"};
    }
    if (error) {
        const auto status = error == -EACCES || error == -EPERM ? Status::PermissionDenied : Status::Unknown;
        return {status, "btf", error, "Cannot read kernel BTF /sys/kernel/btf/vmlinux"};
    }
    types = result;
    return {Status::Prechecked, "btf", 0, {}};
}

// 解析掉 typedef 和 const 等修饰，返回借用的类型。缺少必要类型时调用方必须停止匹配。
static const btf_type* resolved_type(const btf* types, unsigned id)
{
    const int resolved = btf__resolve_type(types, id);
    return resolved > 0 ? btf__type_by_id(types, resolved) : nullptr;
}

// CPU 和 I/O 的原始跟踪点直接按下标取参，CO-RE 只能调整结构字段，不能替换参数下标。
enum class Argument { Task, Request, Byte, U32 };

// 按探针实际读取的指针目标或整数宽度核对参数。类型不明时拒绝按预期布局取值。
static bool matches_argument(const btf* types, unsigned id, Argument expected)
{
    const auto* type = resolved_type(types, id);
    if (!type) return false;
    if (expected == Argument::Byte || expected == Argument::U32)
        return btf_is_int(type) && type->size == (expected == Argument::Byte ? 1u : 4u);
    if (!btf_is_ptr(type)) return false;
    const auto* target = resolved_type(types, type->type);
    if (!target || !btf_is_struct(target)) return false;
    const char* name = btf__name_by_offset(types, target->name_off);
    return name && std::string_view(name) == (expected == Argument::Task ? "task_struct" : "request");
}

// 从跟踪点 typedef 找到函数原型。BTF 回调多一个前置上下文参数，跳过它再逐项核对实际参数。
static bool check_prototype(const btf* types, const char* name, std::initializer_list<Argument> args)
{
    const int id = btf__find_by_name_kind(types, name, BTF_KIND_TYPEDEF);
    const auto* ptr = id > 0 ? resolved_type(types, id) : nullptr;
    if (!ptr || !btf_is_ptr(ptr)) return false;
    const auto* proto = btf__type_by_id(types, ptr->type);
    if (!proto || !btf_is_func_proto(proto) || btf_vlen(proto) != args.size() + 1)
        return false;
    const auto* param = btf_params(proto) + 1;
    for (auto expected : args) {
        if (!matches_argument(types, param->type, expected)) return false;
        ++param;
    }
    return true;
}

// 返回首个参数不符的跟踪点名称，供启动日志和上层策略定位实际缺失的能力。
static ModuleCapability incompatible(const char* name)
{
    return {Status::Unsupported, "tracepoint", 0, std::string("Missing or incompatible signature: ") + name};
}

// 调度探针读取切换时的 preempt、前后任务和 prev_state，不能在缺少第四个参数时继续加载。
static ModuleCapability cpu_probe_compatible(const btf* types)
{
    for (const char* name : {"btf_trace_sched_wakeup", "btf_trace_sched_wakeup_new", "btf_trace_sched_process_free"})
        if (!check_prototype(types, name, {Argument::Task}))
            return incompatible(name);
    if (!check_prototype(types, "btf_trace_sched_switch",
                         {Argument::Byte, Argument::Task, Argument::Task, Argument::U32}))
        return incompatible("btf_trace_sched_switch");
    return {Status::Prechecked, "signature", 0, {}};
}

// I/O 除下发、完成和重排外，还通过 kprobe 读取释放函数的首参。任何一项无法确认都停止加载。
static ModuleCapability io_probe_compatible(const btf* types)
{
    for (const char* name : {"btf_trace_block_rq_issue", "btf_trace_block_rq_requeue"})
        if (!check_prototype(types, name, {Argument::Request}))
            return incompatible(name);
    if (!check_prototype(types, "btf_trace_block_rq_complete",
                         {Argument::Request, Argument::Byte, Argument::U32}))
        return incompatible("btf_trace_block_rq_complete");
    const int id = btf__find_by_name_kind(types, "__blk_mq_free_request", BTF_KIND_FUNC);
    const auto* fn = id > 0 ? btf__type_by_id(types, id) : nullptr;
    const auto* proto = fn ? btf__type_by_id(types, fn->type) : nullptr;
    if (!proto || !btf_is_func_proto(proto) || !btf_vlen(proto) ||
        !matches_argument(types, btf_params(proto)[0].type, Argument::Request))
        return {Status::Unsupported, "kprobe", 0, "Missing or incompatible signature: __blk_mq_free_request"};
    return {Status::Prechecked, "signature", 0, {}};
}

ModuleCapability KernelCapabilities::check(std::string_view module, const char* proc_root)
{
    if (module == "memory")
        return check_memory(proc_root);
    if (module != "cpu" && module != "syscall" && module != "lock" && module != "io")
        return {Status::Unknown, "module", 0, "Unknown module"};
    if (btf_result_.status == Status::Unchecked)
        btf_result_ = load_types(types_);
    if (!types_)
        return btf_result_;
    if (module == "cpu")
        return cpu_probe_compatible(types_);
    if (module == "io")
        return io_probe_compatible(types_);
    return btf_result_;
}
