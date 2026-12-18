#include "memory/config.h"
#include "module_config_reader.h"

#include <stdexcept>

// 主线程指定模块文件时调用。打开失败或参数有误时保留路径并抛出异常。
MemoryConfig MemoryConfig::load(const std::string& path)
{
    return module_config::load<MemoryConfig>(path);
}

// 模块加载器传入配置流，逐项检查范围与阈值约束，全部合法后返回完整规则。
MemoryConfig MemoryConfig::parse(std::istream& input)
{
    MemoryConfig config;
    for (const auto& field : module_config::read(input)) {
        const auto& key = field.key;
        if (key == "sample_interval_ms") {
            config.sample_interval_ms = module_config::integer(field, 100, 60000);
        } else if (key == "available_trigger_percent")
            config.available_trigger_percent = module_config::percent(field);
        else if (key == "available_recovery_percent")
            config.available_recovery_percent = module_config::percent(field);
        else if (key == "oom_available_percent")
            config.oom_available_percent = module_config::percent(field);
        else if (key == "direct_reclaim_trigger_pages_per_sec")
            config.direct_reclaim_trigger_pages_per_sec = module_config::integer(field);
        else if (key == "direct_reclaim_recovery_pages_per_sec")
            config.direct_reclaim_recovery_pages_per_sec = module_config::integer(field, 0);
        else if (key == "trigger_samples")
            config.trigger_samples = module_config::integer(field);
        else if (key == "recovery_samples")
            config.recovery_samples = module_config::integer(field);
        else
            module_config::fail(field.line, "unknown Memory key: " + key);
    }
    if (config.oom_available_percent >= config.available_trigger_percent ||
        config.available_trigger_percent >= config.available_recovery_percent)
        throw std::runtime_error("expected oom_available_percent < available_trigger_percent < available_recovery_percent");
    if (config.direct_reclaim_recovery_pages_per_sec >= config.direct_reclaim_trigger_pages_per_sec)
        throw std::runtime_error("direct_reclaim_recovery_pages_per_sec must be below direct_reclaim_trigger_pages_per_sec");
    return config;
}
