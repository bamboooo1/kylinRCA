#include "bpf_probe.h"
#include "tracer_bpf_config.h"

#include <string>
#include <string_view>

// daemon 和原始事件专项传入模块名、对象路径及配置回调。依次打开、加载、配置和挂载，
// 任一步失败都记录实际使用的文件并返回 false，已取得的资源随探针对象释放。
bool BpfProbe::start(const char* name, const char* path, const std::function<bool(bpf_object*)>& configure,
           RingBufferConsumer& consumer, kylinrca::Logger& runtime_log)
{
    const auto fail = [&](const char* message) {
        runtime_log.log(kylinrca::LogLevel::Error, name, std::string(message) + ": " + path);
        return false;
    };
    auto* opened = bpf_object__open_file(path, nullptr);
    if (!opened || libbpf_get_error(opened))
        return fail("Cannot open BPF object");
    object_.reset(opened);
    if (bpf_object__load(object()) != 0)
        return fail("Cannot load BPF object");
    // Syscall、CPU、Lock 使用通用采集进程配置；I/O 只有自己的设备配置表，不能写不存在的通用表。
    if ((std::string_view(name) != "io" && !configure_tracer_pid(object())) ||
        !configure(object()))
        return fail("Cannot configure BPF maps");
    if (!consumer.add(object()))
        return fail("Cannot add BPF ring buffer");

    // 反向遍历本项目的程序定义，让 Syscall、Lock 的结束处理先于开始处理挂载。
    for (auto* program = bpf_object__prev_program(object(), nullptr);
         program; program = bpf_object__prev_program(object(), program)) {
        auto* attached = bpf_program__attach(program);
        if (!attached || libbpf_get_error(attached))
            return fail("Cannot attach BPF program");
        links_.emplace_back(attached, bpf_link__destroy);
    }
    runtime_log.log(kylinrca::LogLevel::Info, name, "BPF probe attached");
    return true;
}

// 主线程退出时调用：逐一销毁挂载连接，停止继续采集；保留 BPF 对象和表，供读取最终计数。
void BpfProbe::detach()
{
    while (!links_.empty())
        links_.pop_back();
}
