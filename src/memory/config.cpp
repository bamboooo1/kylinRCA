#include "memory/config.h"
#include "module_config_reader.h"

#include <stdexcept>

MemoryConfig MemoryConfig::load(const std::string& path)
{
    return module_config::load<MemoryConfig>(path);
}

MemoryConfig MemoryConfig::parse(std::istream& input)
{
    MemoryConfig config;
    for (const auto& [key, value, line] : module_config::read(input)) {
        if (key == "sample_interval_ms") {
            config.sample_interval_ms = module_config::integer(value, false, line);
            if (config.sample_interval_ms < 100 || config.sample_interval_ms > 60'000)
                module_config::fail(line, "sample_interval_ms must be in [100, 60000]");
        } else if (key == "available_trigger_percent")
            config.available_trigger_percent = module_config::percent(value, line);
        else if (key == "available_recovery_percent")
            config.available_recovery_percent = module_config::percent(value, line);
        else if (key == "oom_available_percent")
            config.oom_available_percent = module_config::percent(value, line);
        else if (key == "direct_reclaim_trigger_pages_per_sec")
            config.direct_reclaim_trigger_pages_per_sec = module_config::integer(value, false, line);
        else if (key == "direct_reclaim_recovery_pages_per_sec")
            config.direct_reclaim_recovery_pages_per_sec = module_config::integer(value, true, line);
        else if (key == "trigger_samples")
            config.trigger_samples = module_config::integer(value, false, line);
        else if (key == "recovery_samples")
            config.recovery_samples = module_config::integer(value, false, line);
        else
            module_config::fail(line, "unknown Memory key: " + key);
    }
    if (config.oom_available_percent >= config.available_trigger_percent ||
        config.available_trigger_percent >= config.available_recovery_percent)
        throw std::runtime_error("expected oom_available_percent < available_trigger_percent < available_recovery_percent");
    if (config.direct_reclaim_recovery_pages_per_sec >= config.direct_reclaim_trigger_pages_per_sec)
        throw std::runtime_error("direct reclaim recovery rate must be below trigger rate");
    return config;
}
