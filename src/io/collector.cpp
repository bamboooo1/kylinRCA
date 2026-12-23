#include "io/collector.h"
#include "bpf_counter.h"
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cerrno>
#include <vector>

// 将配置管理器已经校验的设备条件写入 io_config，供内核在记录请求时过滤设备。
// device 为空时关闭过滤；写入发生在程序加载完成之后、开始挂载之前。
bool configure_io_probe(bpf_object* object, const std::string& device)
{
    kylinrca_io_config config{};
    if (!device.empty()) {
        //当 device 非空时（预期格式为 "主设备号:次设备号"，例如 "8:0"）
        const auto colon = device.find(':');
        config.filter_device = 1;
        config.major = std::stoul(device.substr(0, colon));
        config.minor = std::stoul(device.substr(colon + 1));
    }
    const __u32 zero = 0;
    const int fd = bpf_object__find_map_fd_by_name(object, "io_config");
    return fd >= 0 && bpf_map_update_elem(fd, &zero, &config, BPF_ANY) == 0;
}
// 主线程读取累计健康数据：汇总各 CPU 的普通计数、生命周期计数，并遍历未完成请求表。
// 最大重排次数取各 CPU 最大值，其余相应计数求和；运行中读取并非同一时刻的原子快照。
bool read_io_probe_health(bpf_object* object, IoProbeHealth& health)
{
    const int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0) return false;
    std::vector<uint64_t> values(cpus);
    // 读取一张按 CPU 分开的计数表；max_key 指定需要取最大值的项目，其他项目累加。
    const auto read = [&](const char* name, auto& output, int max_key) {
        const int fd = bpf_object__find_map_fd_by_name(object, name);
        if (fd < 0) return false;
        for (__u32 k = 0; k < output.size(); ++k) {
            const auto count = read_per_cpu_counter(fd, k, values, int(k) == max_key);
            if (!count) return false;
            output[k] = *count;
        }
        return true;
    };
    if (!read("io_stats", health.stats, -1) ||
        !read("io_lifecycle_stats", health.lifecycle, IO_LIFE_MAX_REQUEUES)) return false;
    const int fd = bpf_object__find_map_fd_by_name(object, "io_starts");
    if (fd < 0) return false;
    // 采集期间请求表会变化，限制遍历次数以免主线程长期停留；退出后可核对最终残留数量。
    __u64 key = 0, next = 0;
    health.pending = 0;
    int error = bpf_map_get_next_key(fd, nullptr, &next);
    while (!error && health.pending < 16384) {
        ++health.pending;
        key = next;
        error = bpf_map_get_next_key(fd, &key, &next);
    }
    return !error || errno == ENOENT;
}
