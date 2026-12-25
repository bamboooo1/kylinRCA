#include "config_manager.h"

#include <filesystem>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace {

// 测试断言：条件不满足时抛异常，不受 NDEBUG 编译选项影响。
void require(bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

// 验证非法配置被拒绝，且错误消息包含 expected 指定的信息。
void rejects(const std::string& text, const std::string& expected)
{
    std::istringstream input(text); // 内存文本模拟输入文件，不需要创建临时文件。
    try {
        (void)kylinrca::ConfigManager::parse(input);
    } catch (const std::runtime_error& error) {
        require(std::string(error.what()).find(expected) != std::string::npos,
                "unexpected error: " + std::string(error.what()));
        return; //当非法错误被拒绝，并且错误信息包含预期原因时就返回
    }
    throw std::runtime_error("invalid config accepted: " + text);
}

// CTest 直接加载部署示例，确保显式字段不会意外覆盖预设。
void check_examples(const std::filesystem::path& directory)
{
    const auto common = kylinrca::ConfigManager::load((directory / "kylinrca.conf.example").string());
    require(common.log_level == kylinrca::LogLevel::Info && common.window_ms == 1000 &&
            common.socket_path == "/run/kylinrca/kylinrca.sock" && common.enable_syscall &&
            common.enable_cpu && common.enable_lock && common.enable_io && common.enable_memory,
            "bad common example");

    const auto embedded = kylinrca::ConfigManager::load((directory / "embedded.conf.example").string());
    require(embedded.embedded && embedded.window_ms == 2000 && embedded.event_queue_capacity == 4096 &&
            embedded.enable_resource_monitor && embedded.resource_interval_ms == 10000 &&
            embedded.enable_syscall && embedded.enable_cpu && embedded.enable_memory &&
            embedded.enable_lock && embedded.enable_io, "bad embedded example");

    const auto memory = kylinrca::ConfigManager::load((directory / "memory-only.conf.example").string());
    require(memory.log_level == kylinrca::LogLevel::Info && memory.window_ms == 1000 &&
            memory.socket_path == "/tmp/kylinrca-memory.sock" && !memory.enable_syscall &&
            !memory.enable_cpu && !memory.enable_lock && !memory.enable_io && memory.enable_memory,
            "bad memory-only example");
}

} // 本文件测试辅助函数命名空间结束

// 传入示例目录时检查真实配置文件，否则验证解析边界及错误处理。
int main(int argc, char** argv)
{
    using kylinrca::ConfigManager;
    using kylinrca::LogLevel;
    try {
        require(argc <= 2, "Usage: kylinrca_config_test [config-directory]");
        if (argc == 2) {
            check_examples(argv[1]);
            return 0;
        }
        std::istringstream empty(""); //检验空配置是否保存默认值
        const auto defaults = ConfigManager::parse(empty);
        require(defaults.log_level == LogLevel::Info && defaults.window_ms == 1000 &&
                defaults.socket_path == "/run/kylinrca/kylinrca.sock" &&
                defaults.enable_syscall && defaults.enable_cpu &&
                defaults.enable_lock && defaults.enable_io && defaults.enable_memory && !defaults.allow_module_fallback, "bad defaults");

        // 旧配置省略 Memory 时继承新版默认值，显式关闭仍然生效。
        std::istringstream legacy("window_ms=2000\n");
        std::istringstream disabled("enable_memory=false\n");
        require(ConfigManager::parse(legacy).enable_memory &&
                !ConfigManager::parse(disabled).enable_memory, "memory upgrade defaults");

        std::istringstream small("profile=embedded");
        std::istringstream custom_queue("event_queue_capacity=1\nprofile=embedded");
        require(defaults.event_queue_capacity == 16384 &&
                ConfigManager::parse(small).event_queue_capacity == 4096 &&
                ConfigManager::parse(custom_queue).event_queue_capacity == 1, "queue capacity");
        rejects("event_queue_capacity=0", "event_queue_capacity");
        rejects("event_queue_capacity=65537", "event_queue_capacity");
        require(!defaults.enable_resource_monitor &&
                defaults.resource_output_path == "/var/log/kylinrca/resources.ndjson", "resource defaults");
        rejects("enable_resource_monitor=yes", "enable_resource_monitor");
        rejects("resource_output_path=/var/log/kylinrca/diagnoses.ndjson.1", "resource_output_path");
        rejects("resource_output_path=relative", "resource_output_path");
        rejects("resource_output_path=/var/log/kylinrca/diagnoses.ndjson", "resource_output_path");
        require(!defaults.embedded && defaults.resource_interval_ms == 5000, "legacy defaults");
        std::istringstream full("profile=full"), embedded("profile=embedded");
        const auto standard = ConfigManager::parse(full);
        const auto compact = ConfigManager::parse(embedded);
        require(!standard.embedded && standard.window_ms == 1000 && standard.resource_interval_ms == 5000,
                "full defaults");
        require(compact.embedded && compact.window_ms == 2000 && compact.resource_interval_ms == 10000,
                "embedded defaults");
        for (const auto* text : {"window_ms=501\nresource_interval_ms=1000\nprofile=embedded",
                                 "profile=embedded\nresource_interval_ms=1000\nwindow_ms=501"}) {
            std::istringstream fields(text);
            const auto custom = ConfigManager::parse(fields);
            require(custom.embedded && custom.window_ms == 501 && custom.resource_interval_ms == 1000,
                    "profile override");
        }
        rejects("profile=tiny", "profile");
        std::istringstream explicit_window("profile=embedded\nwindow_ms=1000\nevent_queue_capacity=16384");
        const auto overridden = ConfigManager::parse(explicit_window);
        require(overridden.embedded && overridden.window_ms == 1000 && overridden.event_queue_capacity == 16384,
                "explicit full values must override embedded defaults");
        std::istringstream fallback("allow_module_fallback=true\nprofile=embedded");
        require(ConfigManager::parse(fallback).allow_module_fallback, "embedded fallback override");
        rejects("allow_module_fallback=1", "true/false");
        rejects("allow_module_fallback=false\nallow_module_fallback=true", "duplicate key");
        rejects("profile=full\nprofile=embedded", "duplicate key");
        for (const auto* value : {"999", "60001", "1000ms", "4294967296"})
            rejects(std::string("resource_interval_ms=") + value, "resource_interval_ms");

        // 同时覆盖注释、空行、首尾空白、CRLF，以及末行没有换行的情况。
        std::istringstream valid(
            "# comment\r\n\r\n log_level = debug \r\n"
            "socket_path=/tmp/kylinrca.sock\nwindow_ms=2000\n"
            "enable_syscall=false\nenable_cpu=false\nenable_lock=false\nenable_io=false");
        const auto config = ConfigManager::parse(valid);
        require(config.log_level == LogLevel::Debug && config.window_ms == 2000 &&
                config.socket_path == "/tmp/kylinrca.sock" &&
                !config.enable_syscall && !config.enable_cpu &&
                !config.enable_lock && !config.enable_io, "valid parse failed");

        for (const auto* level : {"debug", "info", "warn", "error"}) {
            std::istringstream input(std::string("log_level=") + level);
            (void)ConfigManager::parse(input);
        }
        for (const auto* window : {"1", "60000"}) {
            std::istringstream input(std::string("window_ms=") + window);
            (void)ConfigManager::parse(input);
        }
        // 越界、符号、小数、尾随字符和整数溢出都必须被拒绝。
        for (const auto* value : {"0", "60001", "-1", "+1", "1.5", "1000ms",
                                  "999999999999999999999999999999"}) {
            rejects(std::string("window_ms=") + value, "line 1");
        }
        rejects("log_level=INFO", "log_level"); //大写等级不符合本版语法
        rejects("log_level=info\nlog_level=debug", "line 2: duplicate key");//重复键应该在第二行报错。
        rejects("log_levle=debug", "unknown key");//拼错的键不能静默忽略
        rejects("enable_io=1", "true/false"); //检查严格布尔值
        rejects("enable_io=true # comment", "true/false"); //本版不支持行尾注释
        rejects("enable_io=", "must not be empty"); //空值
        rejects("=true", "must not be empty"); //空键
        rejects("enable_io", "expected key=value"); //缺少等号
        rejects("socket_path=relative.sock", "absolute"); //Socket 路径必须是绝对路径
        rejects("socket_path=/" + std::string(107, 'a'), "sun_path");
        rejects(std::string("socket_path=/tmp/a\0b", 20), "NUL"); // 显式长度保留内嵌空字节。
        rejects("[daemon]\nlog_level=info", "expected key=value");

        // 公共配置不接收模块专用参数，防止 CPU、Lock、I/O 的规则再次平铺到 AppConfig。
        for (const auto* key : {"io_threshold_us", "io_min_samples", "io_device",
                                "high_usage_threshold_percent", "minimum_wait_us", "recovery_windows"})
            rejects(std::string(key) + "=1", "unknown key");

        // 模拟底层读取故障；logic_error 不会被预期的 runtime_error 分支吞掉。
        std::istringstream broken("");
        broken.setstate(std::ios::badbit);
        try {
            (void)ConfigManager::parse(broken);
            throw std::logic_error("bad stream accepted");
        } catch (const std::runtime_error&) {
            // 预期的读取错误。
        }

        kylinrca::AppConfig active{}; // 模拟调用方正在使用的旧配置。
        active.window_ms = 500;
        std::istringstream partial("window_ms=2000\nenable_io=invalid");
        try {
            // 第二行失败后函数无法返回，赋值不发生，旧窗口必须保持为 500。
            active = ConfigManager::parse(partial);
            throw std::logic_error("partial config accepted");
        } catch (const std::runtime_error&) {
            require(active.window_ms == 500, "active config changed after failure");
        }
        std::cout << "config_manager tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
