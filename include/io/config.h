#ifndef KYLINRCA_IO_CONFIG_H
#define KYLINRCA_IO_CONFIG_H
#include <cstddef>
#include <cstdint>
#include <istream>
#include <string>

// worker 用这些阈值和容量创建 IoAnalyzer，独立分析工具也可直接传入规则。
struct IoAnalyzerConfig {
    uint64_t latency_threshold_ns = 10'000'000; // 设备窗口的 P95 延迟达到此值才满足延迟条件。
    uint64_t min_samples = 10; // 设备窗口的样本过少时不判异常。
    std::size_t max_samples_per_device = 100000;
    std::size_t max_devices = 128; // 当前样本和持续告警状态共用设备容量。
    std::size_t max_total_samples = 100000;
    std::size_t alert_consecutive_windows = 3;
    std::size_t recovery_consecutive_windows = 3; // 未满足异常条件的完整窗口可以确认恢复，包括空窗。
    uint64_t window_ns = 1'000'000'000; // daemon 根据公共 window_ms 设置实际窗口长度。
};

// 主线程分别将设备过滤交给探针、将分析规则交给 worker。
struct IoConfig {
    std::string device; // 空字符串表示全部设备，否则为经过校验的“主设备号:次设备号”。
    IoAnalyzerConfig analyzer;

    // 主线程在显式指定 --io-config 时调用，打开文件并解析；错误包含文件路径，不静默回退默认值。
    static IoConfig load(const std::string& path);
    // 解析模块的三个配置项，检查重复键、整数范围和设备格式；返回完整值或抛出带行号的错误。
    static IoConfig parse(std::istream& input);
};
#endif
