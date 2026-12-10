#ifndef KYLINRCA_SYSCALL_CONFIG_H
#define KYLINRCA_SYSCALL_CONFIG_H

#include <cstdint>
#include <istream>
#include <string>

// worker 在公共窗口结算时使用这两个阈值筛选失败率异常。
struct SyscallAnalyzerConfig {
    uint64_t min_samples = 20;
    double error_rate_threshold_percent = 80;
};

struct SyscallConfig {
    SyscallAnalyzerConfig analyzer;

    // daemon 解析 --syscall-config 时调用，文件读取或字段校验失败时抛出带路径的异常。
    static SyscallConfig load(const std::string& path);
    // 从配置流读取失败率和最少样本数；省略的字段沿用默认值。
    static SyscallConfig parse(std::istream& input);
};

#endif
