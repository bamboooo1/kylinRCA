#ifndef KYLINRCA_KERNEL_CAPABILITY_H
#define KYLINRCA_KERNEL_CAPABILITY_H

#include <string>
#include <string_view>

struct btf;

// 只有 NotBuilt 和 Unsupported 表示已确认的能力缺失。是否允许跳过模块由 daemon 决定。
enum class CapabilityStatus {
    Unchecked, Prechecked, Attached, NotBuilt, Unsupported, PermissionDenied,
    ObjectError, LoadFailed, AttachFailed, Unknown
};

struct ModuleCapability {
    CapabilityStatus status = CapabilityStatus::Unchecked;
    std::string stage;
    int error = 0; // 保留 libbpf 负错误码，无底层错误码时为零。
    std::string reason;
};

// 启动方按构建时的对象路径检查模块。空路径表示编译时省略，安装后丢失文件由打开阶段报告。
ModuleCapability check_probe_build(std::string_view path);

// 主线程在挂载前创建一次，按需读取运行内核的 BTF，供多个模块共享，离开作用域即释放。
class KernelCapabilities {
public:
    KernelCapabilities() = default;
    ~KernelCapabilities();
    KernelCapabilities(const KernelCapabilities&) = delete;
    KernelCapabilities& operator=(const KernelCapabilities&) = delete;

    // 传入项目模块名。Memory 单独检查 procfs，四个探针检查 CO-RE 前提及必要签名。
    // 预检通过仍需实际加载和挂载，未知模块或读失败均返回具体阶段和原因。
    ModuleCapability check(std::string_view module, const char* proc_root = "/proc");

private:
    btf* types_ = nullptr;
    ModuleCapability btf_result_;
};

#endif
