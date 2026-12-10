#ifndef KYLINRCA_MEMORY_CONFIG_H
#define KYLINRCA_MEMORY_CONFIG_H

#include <cstdint>
#include <istream>
#include <string>

struct MemoryConfig {
    uint32_t sample_interval_ms = 1000;
    double available_trigger_percent = 10;
    double available_recovery_percent = 15;
    double oom_available_percent = 3;
    uint32_t direct_reclaim_trigger_pages_per_sec = 2048;
    uint32_t direct_reclaim_recovery_pages_per_sec = 256;
    uint32_t trigger_samples = 2;
    uint32_t recovery_samples = 2;

    // daemon 处理 --memory-config 时读取规则；打开或校验失败时抛出带路径的异常。
    static MemoryConfig load(const std::string& path);
    // 从配置流读取间隔和规则，省略项沿用默认值，拒绝不能形成滞回的阈值组合。
    static MemoryConfig parse(std::istream& input);
};

#endif
