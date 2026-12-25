#ifndef KYLINRCA_CONFIG_MANAGER_H
#define KYLINRCA_CONFIG_MANAGER_H

#include "logger.h"

#include <cstdint>
#include <istream>
#include <string>

namespace kylinrca {

// 值类型：每次解析先建立候选配置，成功后一次性返回。
struct AppConfig {
    LogLevel log_level = LogLevel::Info;
    std::string socket_path = "/run/kylinrca/kylinrca.sock"; //设定本机 CLI 和 daemon 通信时使用的 Socket 路径。
    std::uint32_t window_ms = 1000; //五模块共享的分析窗口，CPU 未指定采样间隔时沿用此值。
    bool enable_syscall = true;
    bool enable_cpu = true;
    bool enable_lock = true;
    bool enable_io = true;
    bool enable_memory = true;
    bool allow_module_fallback = false; // 仅允许跳过预检已确认能力缺失的探针。
    bool embedded = false;
    std::uint32_t event_queue_capacity = 16384; // 普通事件容量，定时消息另计。
    bool enable_resource_monitor = false;
    std::string resource_output_path = "/var/log/kylinrca/resources.ndjson";
    std::uint32_t resource_interval_ms = 5000; // 独立于公共窗口。

    // 各模块和报告统一使用单调时钟纳秒，配置文件仍以毫秒为单位。
    uint64_t window_ns() const
    {
        return uint64_t{window_ms} * 1'000'000;
    }
};

class ConfigManager {
public:
    // load()：负责打开文件，调用解析函数。
    // 显式指定的文件打不开时抛出异常，不静默退回默认配置。
    static AppConfig load(const std::string& path);

    // parse()：负责读取内容、检查并生成配置。
    // 接受文件流或字符串流，便于独立验证。
    static AppConfig parse(std::istream& input);
};

} // kylinrca 命名空间结束

#endif
