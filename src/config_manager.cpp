#include "config_manager.h"

#include "module_config_reader.h"
#include <fstream>
#include <stdexcept>
#include <sys/un.h>

namespace kylinrca {
namespace {

using module_config::fail;

// 将配置文本转换成 Logger 的日志等级，严格区分大小写。
LogLevel parse_level(const std::string& value, std::size_t line)
{
    if (value == "debug") return LogLevel::Debug;
    if (value == "info") return LogLevel::Info;
    if (value == "warn") return LogLevel::Warn;
    if (value == "error") return LogLevel::Error;
    fail(line, "log_level must be debug/info/warn/error");
}

// 开关只接受 true/false，避免把拼写错误或其他约定当成合法值。
bool parse_bool(const module_config::Field& field)
{
    const auto& value = field.value;
    if (value == "true") return true;
    if (value == "false") return false;
    fail(field.line, field.key + " boolean value must be true/false");
}

// 验证路径型 Unix Socket 的地址表示；不创建 Socket，不检查目录和运行时权限。
void validate_socket(const std::string& value, std::size_t line)
{
    const sockaddr_un address{}; // 仅用于取得系统定义的 sun_path 数组容量。
    if (value.empty() || value.front() != '/') {
        fail(line, "socket_path must be an absolute pathname");
    }

    // C 路径不能含内嵌空字节，数组容量还需给结尾的 '\0' 留一个字节。
    if (value.find('\0') != std::string::npos ||
        value.size() >= sizeof(address.sun_path)) {
        fail(line, "socket_path contains NUL or exceeds sun_path capacity");
    }
}

} // 本文件辅助函数命名空间结束

// 打开指定文件并解析；出错时补充文件路径，显式指定的文件打不开就报错。
AppConfig ConfigManager::load(const std::string& path)
{
    // 相对路径以进程当前工作目录为起点；input 析构时自动关闭文件。
    std::ifstream input(path);
    if (!input.is_open()) {
        throw std::runtime_error("cannot open config file: " + path);
    }
    try {
        return parse(input);
    } catch (const std::runtime_error& error) {
        throw std::runtime_error(path + ": " + error.what());
    }
}

// 从文件流或字符串流读取配置；全部成功才返回候选值，不向调用者泄漏部分解析结果。
AppConfig ConfigManager::parse(std::istream& input)
{
    AppConfig candidate;
    const auto fields = module_config::read(input);
    // 先确定预设再应用显式值，避免 profile 在文件中的位置改变最终配置。
    for (const auto& field : fields) {
        if (field.key != "profile") continue;
        if (field.value == "embedded") {
            candidate.embedded = true;
            candidate.window_ms = 2000;
            candidate.resource_interval_ms = 10000;
            candidate.event_queue_capacity = 4096;
        } else if (field.value != "full") {
            fail(field.line, "profile must be full/embedded");
        }
    }
    for (const auto& field : fields) {
        const auto& [key, value, line] = field;
        if (key == "profile") continue;
        if (key == "event_queue_capacity") {
            candidate.event_queue_capacity = module_config::integer(field, 1, 65536);
        } else if (key == "enable_resource_monitor") {
            candidate.enable_resource_monitor = parse_bool(field);
        } else if (key == "resource_output_path") {
            if (value.front() != '/' || value.find('\0') != std::string::npos ||
                value == "/var/log/kylinrca/diagnoses.ndjson" ||
                value.rfind("/var/log/kylinrca/diagnoses.ndjson.", 0) == 0)
                fail(line, "resource_output_path must be an absolute path separate from diagnoses");
            candidate.resource_output_path = value;
        } else if (key == "resource_interval_ms") {
            candidate.resource_interval_ms = module_config::integer(field, 1000, 60000);
        } else if (key == "log_level") {
            candidate.log_level = parse_level(value, line);
        } else if (key == "socket_path") {
            validate_socket(value, line);
            candidate.socket_path = value;
        } else if (key == "window_ms") {
            candidate.window_ms = module_config::integer(field, 1, 60000);
        } else if (key == "enable_syscall") {
            candidate.enable_syscall = parse_bool(field);
        } else if (key == "enable_cpu") {
            candidate.enable_cpu = parse_bool(field);
        } else if (key == "enable_lock") {
            candidate.enable_lock = parse_bool(field);
        } else if (key == "enable_io") {
            candidate.enable_io = parse_bool(field);
        } else if (key == "allow_module_fallback") {
            candidate.allow_module_fallback = parse_bool(field);
        } else if (key == "enable_memory") {
            candidate.enable_memory = parse_bool(field);
        } else {
            fail(line, "unknown key: " + key);
        }
    }
    return candidate;
}

} // kylinrca 命名空间结束
