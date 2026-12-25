#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <cstdlib>
#include <string_view>

// 仅在 daemon 集成测试子进程内提供受控 BTF。空类型表模拟跟踪点缺少必要签名。
extern "C" btf* btf__parse(const char*, btf_ext**)
{
    const std::string_view mode(std::getenv("TEST_BTF"));
    if (mode == "signature" || mode == "load") return btf__new_empty();
    errno = mode == "denied" ? EACCES : mode == "broken" ? EINVAL : ENOENT;
    return nullptr;
}

// 标准位置与备用来源都缺失才允许以无运行时 BTF 为由跳过探针。
extern "C" btf* btf__load_vmlinux_btf()
{
    errno = ESRCH;
    return nullptr;
}

// Syscall 在空类型表下仍进入加载阶段，固定错误以免测试依赖本机 BPF 权限。
extern "C" int bpf_object__load(bpf_object*)
{
    return -EINVAL;
}
