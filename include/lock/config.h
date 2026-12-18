#ifndef KYLINRCA_LOCK_CONFIG_H
#define KYLINRCA_LOCK_CONFIG_H
#include <cstddef>
#include <cstdint>
#include <istream>
#include <optional>
#include <string>

// worker 和独立分析工具把这些规则传给 LockAnalyzer。daemon 使用公共 window_ms 设置窗口长度。
struct LockAnalyzerConfig {
    uint64_t window_ns = 1'000'000'000;
    uint64_t minimum_wait_ns = 1'000'000;
    uint64_t average_wait_threshold_ns = 10'000'000;
    uint64_t max_wait_threshold_ns = 50'000'000;
    std::size_t minimum_waiting_threads = 2;
    std::size_t recovery_windows = 2; // 连续正常或空窗口达到此数后解除告警。
};

// 主线程解析模块规则并交给 worker。公共窗口、日志和模块开关由 AppConfig 管理。
struct LockConfig {
    LockAnalyzerConfig analyzer;
    uint32_t target_pid = 0;
    std::optional<uint32_t> start_map_entries;

    // 启动前由主线程传入公共预设，显式条目数优先，省略时才按部署环境选取容量。
    uint32_t capacity(bool embedded) const { return start_map_entries.value_or(embedded ? 4096 : 16384); }
    // 主线程处理 --lock-config 时读取文件；缺失或非法配置明确报错，包含文件路径。
    static LockConfig load(const std::string& path);
    // 读取模块字段，检查单项范围和阈值关系；省略的参数保留分析器已有默认值。
    static LockConfig parse(std::istream& input);
};
#endif
