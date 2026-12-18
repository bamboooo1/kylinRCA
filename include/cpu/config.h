#ifndef KYLINRCA_CPU_CONFIG_H
#define KYLINRCA_CPU_CONFIG_H
#include <cstddef>
#include <cstdint>
#include <istream>
#include <optional>
#include <string>

// daemon 将解析后的规则交给 CpuAnalyzer；省略模块配置时使用这里的默认值。
struct CpuAnalyzerConfig {
    double high_usage_threshold_percent = 80.0;
    // 使用较低的恢复阈值，避免使用率在告警阈值附近波动时反复触发。
    double recovery_threshold_percent = 50.0;
    // 配置文件用微秒，分析器用纳秒和调度事件直接比较。
    uint64_t runqueue_delay_threshold_ns = 10'000'000;
    std::size_t alert_consecutive_samples = 3;
    std::size_t recovery_consecutive_samples = 3;
};

// CPU 模块配置持有分析规则，公共窗口、日志和模块开关由 AppConfig 管理。
struct CpuConfig {
    CpuAnalyzerConfig analyzer;
    // 未指定时由主线程取公共 window_ms，采样本身仍按相邻真实读数做差。
    std::optional<uint32_t> sample_interval_ms;
    // 主线程处理 --cpu-config 时读取文件；缺失或非法配置明确报错，包含文件路径。
    static CpuConfig load(const std::string& path);
    // 读取模块字段，检查单项范围和阈值关系；省略的参数保留分析器已有默认值。
    static CpuConfig parse(std::istream& input);
};
#endif
