#include "syscall/config.h"
#include "module_config_reader.h"

// 主线程指定模块文件时调用。打开失败或参数有误时保留路径并抛出异常。
SyscallConfig SyscallConfig::load(const std::string& path)
{
    return module_config::load<SyscallConfig>(path);
}

// 模块加载器传入配置流，逐项检查范围与阈值约束，全部合法后返回完整规则。
SyscallConfig SyscallConfig::parse(std::istream& input)
{
    SyscallConfig config;
    for (const auto& field : module_config::read(input)) {
        const auto& key = field.key;
        if (key == "min_samples") {
            config.analyzer.min_samples = module_config::integer(field);
        } else if (key == "error_rate_threshold_percent") {
            config.analyzer.error_rate_threshold_percent = module_config::percent(field);
            if (config.analyzer.error_rate_threshold_percent <= 0)
                module_config::fail(field.line, "error_rate_threshold_percent must be in (0, 100]");
        } else {
            module_config::fail(field.line, "unknown Syscall key: " + key);
        }
    }
    return config;
}
