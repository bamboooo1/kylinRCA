#include "bpf_probe.h"
#include "syscall/collector.h"

#include <bpf/btf.h>
#include <cassert>
#include <cerrno>
#include <filesystem>
#include <iostream>
#include <string_view>

using Status = CapabilityStatus;

static bool live = false;
static int btf_error = ENOENT;
static int load_error = EINVAL;
static int attach_count = 0;

// 仅测试目标通过链接器替换系统边界。普通 CTest 无需特权，--live 保留真实加载与首次挂载。
extern "C" {
btf* __real_btf__parse(const char*, btf_ext**);
btf* __real_btf__load_vmlinux_btf();
int __real_bpf_object__load(bpf_object*);
bpf_link* __real_bpf_program__attach(const bpf_program*);

// 模拟标准路径的缺失、权限和解析错误，零值提供块设备参数数量错误的 BTF。
btf* __wrap_btf__parse(const char* path, btf_ext** ext)
{
    if (live) return __real_btf__parse(path, ext);
    if (!btf_error) {
        auto* types = btf__new_empty();
        assert(types);
        const int proto = btf__add_func_proto(types, 0);
        const int ptr = btf__add_ptr(types, proto);
        assert(btf__add_typedef(types, "btf_trace_block_rq_issue", ptr) > 0);
        return types;
    }
    errno = btf_error;
    return nullptr;
}

// 标准路径缺失时同时模拟 libbpf 未找到其他内核类型来源。
btf* __wrap_btf__load_vmlinux_btf()
{
    if (live) return __real_btf__load_vmlinux_btf();
    errno = ESRCH;
    return nullptr;
}

// 使用真实编译的对象，仅替换加载结果，验证错误不会被误报为可降级。
int __wrap_bpf_object__load(bpf_object* object)
{
    return live ? __real_bpf_object__load(object) : -load_error;
}

// 实机第二次挂载注入失败，验证已经持有的连接和接收器随作用域释放。
bpf_link* __wrap_bpf_program__attach(const bpf_program* program)
{
    if (++attach_count == 2) {
        errno = EIO;
        return nullptr;
    }
    return __real_bpf_program__attach(program);
}
}

// 每轮建立与 daemon 相同的对象生命周期。返回错误副本，调用方可在资源销毁后检查结果。
static ModuleCapability start_syscall(const char* path,
                                      std::initializer_list<BpfProbe::MapCapacity> capacities = {})
{
    EventQueue queue(0);
    BpfProbe probe;
    RingBufferConsumer consumer(queue);
    kylinrca::Logger log;
    const bool ok = probe.start("syscall", path, configure_syscall_namespace, consumer, log, capacities);
    assert(ok == (probe.result().status == Status::Attached));
    return probe.result();
}

// 统计本进程打开的描述符，迭代器自身的描述符在每次统计时都包含在内。
static auto fd_count()
{
    return std::distance(std::filesystem::directory_iterator("/proc/self/fd"),
                         std::filesystem::directory_iterator{});
}

// 特权回归重复走部分挂载失败和成功路径，检查实际挂载次数及进程内描述符是否恢复。
static void check_live()
{
    for (int i = 0; i < 3; ++i) {
        const auto before = fd_count();
        assert(KernelCapabilities{}.check("syscall").status == Status::Prechecked);
        attach_count = 0;
        const auto failed = start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT);
        assert(failed.status == Status::AttachFailed && failed.error == -EIO && attach_count == 2);
        assert(failed.reason.find("section=") != std::string::npos);
        assert(fd_count() == before);
        assert(start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT,
                             {{"start_map", 4096}, {"events", 131072}}).status == Status::Attached);
        assert(fd_count() == before);
    }
}

// 使用真实构建开关及受控系统输入检查分类。错误的参数数量必须被识别，即使跟踪点名称存在。
static void check_controlled()
{
    assert(check_probe_build(KYLINRCA_SYSCALL_BPF_OBJECT).status == Status::Prechecked);
    const auto expected = KYLINRCA_TEST_CORE_ONLY ? Status::NotBuilt : Status::Prechecked;
    assert(check_probe_build(KYLINRCA_LOCK_BPF_OBJECT).status == expected);
    assert(check_probe_build(KYLINRCA_IO_BPF_OBJECT).status == expected);
    KernelCapabilities missing;
    for (const char* module : {"syscall", "cpu", "lock", "io"}) {
        const auto result = missing.check(module);
        assert(result.status == Status::Unsupported && result.stage == "btf" && result.error == -ESRCH);
    }
    assert(missing.check("memory").status == Status::Prechecked);
    assert(missing.check("memory", "/proc/self/nonexistent").status == Status::Unsupported);
    assert(missing.check("memory", "/proc/self").status == Status::Unknown);
    btf_error = EACCES;
    assert(KernelCapabilities{}.check("io").status == Status::PermissionDenied);
    btf_error = EINVAL;
    assert(KernelCapabilities{}.check("cpu").status == Status::Unknown);
    btf_error = 0;
    const auto absent = KernelCapabilities{}.check("cpu");
    assert(absent.status == Status::Unsupported && absent.stage == "tracepoint");
    const auto mismatch = KernelCapabilities{}.check("io");
    assert(mismatch.status == Status::Unsupported && mismatch.reason.find("block_rq_issue") != std::string::npos);
    // 第二张表失败也要释放第一张表所属对象，且非法环大小不能被 libbpf 取整后继续加载。
    const auto before = fd_count();
    for (unsigned size : {0u, 1u, 12288u}) {
        const auto invalid = start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT, {{"start_map", 4096}, {"events", size}});
        assert(invalid.stage == "map_resize" && invalid.error == -EINVAL);
        assert(fd_count() == before);
    }
    assert(start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT, {{"absent", 1}}).stage == "map_lookup");
    const auto bad = start_syscall("/dev/null");
    assert(bad.status == Status::ObjectError && bad.stage == "open" && bad.error != 0);
    const auto failed = start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT);
    assert(failed.status == Status::LoadFailed && failed.error == -EINVAL && failed.stage == "load");
    load_error = EACCES;
    assert(start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT).status == Status::LoadFailed);
    load_error = EPERM;
    assert(start_syscall(KYLINRCA_SYSCALL_BPF_OBJECT).status == Status::PermissionDenied);
    assert(attach_count == 0);
}

// CTest 默认只运行受控用例。显式传入 --live 时要求当前用户有真实 BPF 加载和挂载权限。
int main(int argc, char** argv)
{
    live = argc == 2 && std::string_view(argv[1]) == "--live";
    if (live) check_live();
    else check_controlled();
    std::cout << (live ? "live" : "controlled") << " capability checks passed\n";
}
