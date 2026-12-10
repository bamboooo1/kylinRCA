#include "syscall/config.h"
#include "module_config_reader.h"

SyscallConfig SyscallConfig::load(const std::string& path)
{
    return module_config::load<SyscallConfig>(path);
}

SyscallConfig SyscallConfig::parse(std::istream& input)
{
    SyscallConfig config;
    for (const auto& [key, value, line] : module_config::read(input)) {
        if (key == "min_samples") {
            config.analyzer.min_samples = module_config::integer(value, false, line);
        } else if (key == "error_rate_threshold_percent") {
            config.analyzer.error_rate_threshold_percent = module_config::percent(value, line);
            if (config.analyzer.error_rate_threshold_percent <= 0)
                module_config::fail(line, "error_rate_threshold_percent must be in (0, 100]");
        } else {
            module_config::fail(line, "unknown Syscall key: " + key);
        }
    }
    return config;
}
