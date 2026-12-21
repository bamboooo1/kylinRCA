#include "logger.h"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace kylinrca {

namespace {

const char* level_name(LogLevel level)
{
    switch (level) {
    case LogLevel::Debug:
        return "DEBUG";
    case LogLevel::Info:
        return "INFO";
    case LogLevel::Warn:
        return "WARN";
    case LogLevel::Error:
        return "ERROR";
    }

    return "UNKNOWN";
}

} // 匿名命名空间

Logger::Logger(LogLevel minimum)
    : minimum_(minimum)
{
}

// 调整后续日志的最低等级，与写入共用锁，保证一条消息只按一个等级判断。
void Logger::set_level(LogLevel minimum)
{
    std::lock_guard<std::mutex> lock(mutex_);
    minimum_ = minimum;
}

// 各线程按最低等级过滤运行日志。先组装完整的一行再写入，减少管道满时写出半条日志的机会。
// 非阻塞管道暂时写满时放弃本条，下次仍可写入。日志失败不应阻止主线程停机。
void Logger::log(LogLevel level,
                 std::string_view module,
                 std::string_view message)
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (level < minimum_ || !std::cerr)
        return;

    std::ostringstream line;
    const auto now = std::chrono::system_clock::now();
    const std::time_t seconds = std::chrono::system_clock::to_time_t(now);
    std::tm local_time{};
    if (::localtime_r(&seconds, &local_time) != nullptr)
        line << std::put_time(&local_time, "%Y-%m-%dT%H:%M:%S%z");
    else
        line << "time-unavailable";

    line << " [" << level_name(level) << "] [" << module << "] ";
    for (char ch : message) {
        if (ch == '\n')
            line << "\\n";
        else if (ch == '\r')
            line << "\\r";
        else
            line << ch;
    }
    line << '\n';
    std::cerr << line.str();
    if (!std::cerr)
        std::cerr.clear();
}

} // kylinrca 命名空间
