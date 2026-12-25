#include "syscall/report.h"
#include "syscall/analyzer.h"

#include <iostream>
#include <sstream>
#include <string>
#include <sys/syscall.h>

int main()
{
    SyscallAnalyzer analyzer;

    syscall_event event1{}; // syscall_analyzer.h 包含 event.h → 获得 syscall_event 定义
    event1.header.pid = 1234;
    event1.syscall_id = SYS_read;
    event1.ret = 128;
    event1.duration_ns = 1000;

    syscall_event event2{};
    event2.header.pid = 1234;
    event2.syscall_id = SYS_read;
    event2.ret = 64;
    event2.duration_ns = 3000;

    syscall_event event3{};
    event3.header.pid = 1234;
    event3.syscall_id = SYS_write;
    event3.ret = -1;
    event3.duration_ns = 2000;

    analyzer.process(event1);
    analyzer.process(event2);
    analyzer.process(event3);

    std::string json;
    append_syscall_stats(json, analyzer);

    std::cout << json;

    if (json.find("\"pid\":1234") == std::string::npos) {
        std::cerr << "Missing PID in JSON" << std::endl;
        return 1; // std::string::npos 表示“没有找到对应字符串”。
    }

    if (json.find("\"name\":\"read\"") == std::string::npos) {
        std::cerr << "Missing read syscall in JSON" << std::endl;
        return 1;
    }

    if (json.find("\"count\":2") == std::string::npos) {
        std::cerr << "Unexpected read count" << std::endl;
        return 1;
    }

    if (json.find("\"avg_duration_ns\":2000") == std::string::npos) {
        std::cerr << "Unexpected average duration" << std::endl;
        return 1;
    }

    // 同耗时跨 PID 和调用编号的边界不能因小堆的遍历顺序改变。
    SyscallAnalyzer ties;
    for (unsigned pid = 20; pid; --pid) {
        event1.header.pid = pid;
        event1.syscall_id = 12;
        ties.process(event1);
        event1.syscall_id = 11;
        ties.process(event1);
    }
    std::ostringstream top;
    write_syscall_top(top, ties, 3);
    const auto text = top.str();
    const auto a = text.find("\"pid\":1,\"syscall_id\":11,");
    const auto b = text.find("\"pid\":1,\"syscall_id\":12,");
    const auto c = text.find("\"pid\":2,\"syscall_id\":11,");
    if (!(a < b && b < c && c != std::string::npos) || text.find("\"pid\"", c + 1) != std::string::npos)
        return 1;
    std::ostringstream empty;
    write_syscall_top(empty, ties, 0);
    if (empty.str() != "[]") return 1;

    // 单次调用的有符号编号和无符号耗时都须保留完整十进制精度。
    SyscallAnalyzer extremes;
    event1.syscall_id = INT64_MIN;
    event1.duration_ns = UINT64_MAX;
    extremes.process(event1);
    std::string large = "prefix";
    append_syscall_stats(large, extremes);
    if (large.find("prefix[") != 0 || large.find("-9223372036854775808") == std::string::npos ||
        large.find("18446744073709551615") == std::string::npos)
        return 1;
    std::cout << "JSON reporter smoke OK" << std::endl;

    return 0;
}