#include "cpu/collector.h"

#include <charconv>
#include <chrono>
#include <cmath>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <sys/prctl.h>
#include <thread>
#include <utility>
#include <unistd.h>

namespace {

void require(bool condition, const char* message)
{
    if (!condition)
        throw std::runtime_error(message);
}

// CTest 只读少量样本，手工压测可指定更多轮次，仍使用相同的读取和差分检查。
int sample_count(int argc, char** argv)
{
    if (argc == 1)
        return 6;
    require(argc == 2, "Usage: kylinrca_cpu_proc_test [sample-count]");
    const std::string_view value(argv[1]);
    int count = 0;
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), count);
    require(parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size() && count >= 2,
            "sample-count must be an integer of at least 2");
    return count;
}

} // 命名空间结束

int main(int argc, char** argv)
{
    try {
        const int count = sample_count(argc, argv);
        const int pid = getpid();
        const long ticks_per_second = sysconf(_SC_CLK_TCK);
        require(ticks_per_second > 0, "cannot read CLK_TCK");
        // 首次取样会走启动阶段共用的全线程扫描；缺少 BPF 读数仍可建立 procfs 基线。
        CpuUsageSampler sampler;
        std::optional<CpuUsageObservation> observation;
        require(sampler.sample(observation) && !observation, "cannot establish the procfs thread baseline");

        CpuStatSample previous_system;
        ThreadCpuStatSample previous_process;
        require(read_system_cpu_stat(previous_system), "cannot read /proc/stat");
        require(read_process_cpu_stat(pid, previous_process), "cannot read own /proc/<pid>/stat");
        // 更名不改变进程身份。让下一次真实采样覆盖 comm 内的空格、右括号和换行。
        constexpr char task_name[] = "cpu )\nworker";
        require(prctl(PR_SET_NAME, task_name) == 0, "无法设置测试线程名");
        ThreadCpuStatSample missing;
        require(!read_process_cpu_stat(std::numeric_limits<int>::max(), missing),
                "missing process stat accepted");

        int valid_system_pairs = 0;
        for (int i = 1; i < count; ++i) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            CpuStatSample system;
            ThreadCpuStatSample process;
            require(read_system_cpu_stat(system), "cannot read next /proc/stat");
            require(read_process_cpu_stat(pid, process) && process.comm == task_name &&
                    process.pid == pid && process.tid == pid &&
                    process.starttime_ticks == previous_process.starttime_ticks &&
                    process.sampled_at_ns > previous_process.sampled_at_ns, "invalid process stat sample");

            double usage_percent = 0;
            // 内核 iowait 累计偶尔回退；读取仍有效，但该对样本不能用于系统差分。
            if (calculate_system_cpu_usage(previous_system, system, usage_percent)) {
                require(usage_percent >= 0 && usage_percent <= 100, "invalid system CPU usage");
                ++valid_system_pairs;
            }
            require(calculate_thread_cpu_usage(previous_process, process, 1.0, ticks_per_second, usage_percent) &&
                    std::isfinite(usage_percent) && usage_percent >= 0, "invalid process CPU usage");
            previous_system = system;
            previous_process = std::move(process);
        }
        require(valid_system_pairs > 0, "no usable system CPU interval");
        double unused = 0;
        require(!calculate_system_cpu_usage(previous_system, previous_system, unused),
                "unchanged system counters accepted");
        require(!calculate_thread_cpu_usage(previous_process, previous_process, 1.0, ticks_per_second, unused),
                "unchanged process sample time accepted");
        std::cout << "CPU procfs samples checked: " << count << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
