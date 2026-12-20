#include "logger.h"

#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <thread>

int main()
{
    using kylinrca::LogLevel;
    kylinrca::Logger logger(LogLevel::Info);
    std::ostringstream output;
    auto* previous = std::cerr.rdbuf(output.rdbuf());

    // 遍历四种最低等级，逐一验证边界本身可见、更低等级被过滤。
    const LogLevel levels[] = {LogLevel::Debug, LogLevel::Info, LogLevel::Warn, LogLevel::Error};
    const char* names[] = {"DEBUG", "INFO", "WARN", "ERROR"};
    std::set<std::string> matrix;
    for (int minimum = 0; minimum < 4; ++minimum) {
        logger.set_level(levels[minimum]);
        for (int level = 0; level < 4; ++level) {
            const auto tag = std::to_string(minimum) + "-" + std::to_string(level);
            logger.log(levels[level], "matrix", tag);
            if (level >= minimum)
                matrix.insert(std::string(" [") + names[level] + "] [matrix] " + tag);
        }
    }
    logger.set_level(LogLevel::Info);
    logger.log(LogLevel::Debug, "test", "hidden");
    logger.log(LogLevel::Info, "test", "visible");
    logger.set_level(LogLevel::Debug);
    logger.log(LogLevel::Debug, "test", "enabled");
    logger.log(LogLevel::Error, "test", "first\nsecond\rthird");

    // 两个线程写同一个 Logger。验证每条消息仍完整且只出现一次，无需规定写入顺序。
    const auto write = [&](const char* id) {
        for (int i = 0; i < 100; ++i)
            logger.log(LogLevel::Warn, "worker", std::string(id) + std::to_string(i));
    };
    std::thread worker(write, "child-");
    write("main-");
    worker.join();
    std::cerr.rdbuf(previous);

    std::set<std::string> expected{
        " [INFO] [test] visible", " [DEBUG] [test] enabled", " [ERROR] [test] first\\nsecond\\rthird",
    };
    expected.merge(matrix);
    for (int i = 0; i < 100; ++i) {
        expected.insert(" [WARN] [worker] child-" + std::to_string(i));
        expected.insert(" [WARN] [worker] main-" + std::to_string(i));
    }
    std::istringstream lines(output.str());
    for (std::string line; std::getline(lines, line);) {
        const auto fields = line.find(" [");
        if (fields == std::string::npos || !expected.erase(line.substr(fields))) {
            std::cerr << "Unexpected log line: " << line << '\n';
            return 1;
        }
    }
    if (!expected.empty()) {
        std::cerr << "Missing log lines: " << expected.size() << '\n';
        return 1;
    }
    return 0;
}
