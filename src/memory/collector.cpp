#include "memory/collector.h"

#include <array>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <fstream>
#include <string_view>
#include <utility>

namespace {

using namespace std::chrono_literals;
constexpr auto process_scan_budget = 20ms;
constexpr unsigned max_directory_entries = 2048;

// 打开或读取失败时保留原因。进程消失只对 PID 文件有意义，系统文件缺失算读取失败。
MemoryReadingState read_error(int error, bool process)
{
    if (error == EACCES || error == EPERM)
        return MemoryReadingState::permission_denied;
    if (process && (error == ENOENT || error == ESRCH))
        return MemoryReadingState::process_exited;
    return MemoryReadingState::read_failed;
}

// 解析 procfs 字段的无符号整数。内核用 kB 书写 KiB，计数器则没有单位后缀。
MemoryReading parse_number(std::string_view text, bool kib)
{
    const auto first = text.find_first_not_of(" \t");
    if (first == std::string_view::npos)
        return {MemoryReadingState::invalid};
    text.remove_prefix(first);
    uint64_t number = 0;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), number);
    if (parsed.ec != std::errc{})
        return {MemoryReadingState::invalid};
    text.remove_prefix(parsed.ptr - text.data());
    const auto suffix = text.find_first_not_of(" \t");
    if ((!kib && suffix != std::string_view::npos) ||
        (kib && (suffix == std::string_view::npos || suffix == 0 ||
                 text.substr(suffix, text.find_last_not_of(" \t") - suffix + 1) != "kB")))
        return {MemoryReadingState::invalid};
    return {MemoryReadingState::valid, number};
}

// 读取 meminfo 或 vmstat 的两个目标字段。缺字段只影响该字段，流读取错误使整份文件读数失效。
std::array<MemoryReading, 2> read_system_metrics(const std::filesystem::path& path,
                                                std::array<std::string_view, 2> keys,
                                                bool kib)
{
    std::array<MemoryReading, 2> values;
    errno = 0;
    std::ifstream file(path);
    if (file.is_open()) {
        std::string line;
        while (std::getline(file, line)) {
            const auto separator = line.find_first_of(kib ? ":" : " \t");
            if (separator == std::string::npos)
                continue;
            const std::string_view field(line);
            for (std::size_t index = 0; index < keys.size(); ++index)
                if (field.substr(0, separator) == keys[index])
                    values[index] = parse_number(field.substr(separator + 1), kib);
        }
        if (!file.bad() && file.eof())
            return values;
    }
    values.fill({read_error(errno, false)});
    return values;
}

// 将单个 PID 的结果追加到本轮样本。只保存有效 RSS，同时统计各类跳过原因。
void record_process(ProcessMemorySample& sample, uint32_t pid, MemoryReading rss)
{
    switch (rss.state) {
    case MemoryReadingState::valid: sample.rss.push_back({pid, rss.value}); break;
    case MemoryReadingState::process_exited: ++sample.exited; break;
    case MemoryReadingState::permission_denied: ++sample.permission_denied; break;
    case MemoryReadingState::missing: ++sample.missing_rss; break;
    case MemoryReadingState::invalid: ++sample.invalid_rss; break;
    default: ++sample.read_failed; break;
    }
}

} // 命名空间结束

// 枚举 PID 后读取 status。进程可在两步之间退出；僵尸与仍存活但没有 VmRSS 的进程分别计数。
MemoryReading read_process_rss(const std::filesystem::path& path, MemoryReading* threads)
{
    MemoryReading rss;
    if (threads)
        *threads = {MemoryReadingState::missing};
    errno = 0;
    std::ifstream file(path);
    if (!file.is_open()) {
        const MemoryReading failure{read_error(errno, true)};
        if (threads) *threads = failure;
        return failure;
    }
    std::string line;
    while (std::getline(file, line)) {
        const std::string_view field(line);
        if (field.substr(0, 6) == "State:") {
            const auto state = field.find_first_not_of(" \t", 6);
            if (state != std::string_view::npos && (field[state] == 'Z' || field[state] == 'X'))
                return {MemoryReadingState::process_exited};
        } else if (field.substr(0, 6) == "VmRSS:") {
            rss = parse_number(field.substr(6), true);
            if (!threads)
                return rss;
        } else if (threads && field.substr(0, 8) == "Threads:") {
            *threads = parse_number(field.substr(8), false);
        }
    }
    if (!file.bad() && file.eof())
        return rss;
    const MemoryReading failure{read_error(errno, true)};
    if (threads) *threads = failure;
    return failure;
}

ProcMemorySampler::ProcMemorySampler(std::filesystem::path proc_root)
    : proc_root_(std::move(proc_root))
{
}

MemorySample ProcMemorySampler::sample(uint64_t timestamp_ns, const std::atomic<bool>& stop_requested)
{
    MemorySample sample;
    sample.timestamp_ns = timestamp_ns;
    const auto meminfo = read_system_metrics(proc_root_ / "meminfo", {"MemTotal", "MemAvailable"}, true);
    sample.mem_total_kib = meminfo[0];
    sample.mem_available_kib = meminfo[1];
    const auto vmstat = read_system_metrics(proc_root_ / "vmstat", {"pgscan_direct", "oom_kill"}, false);
    sample.direct_reclaim_scanned_pages = vmstat[0];
    sample.oom_kills = vmstat[1];

    const auto scan_deadline = std::chrono::steady_clock::now() + process_scan_budget;
    const std::filesystem::directory_iterator end;
    const bool new_scan = next_process_ == end;
    std::error_code error;
    if (new_scan)
        next_process_ = std::filesystem::directory_iterator(proc_root_, error);
    if (error)
        return sample;

    // 预算用尽时下轮从当前位置继续，避免大量 PID 抢占公共采集循环或一直漏掉目录尾部。
    for (unsigned entries = 0; next_process_ != end && entries < max_directory_entries &&
         !stop_requested.load(std::memory_order_relaxed) &&
         std::chrono::steady_clock::now() < scan_deadline; ++entries) {
        const auto& path = next_process_->path();
        const auto name = path.filename().native();
        uint32_t pid = 0;
        const auto parsed = std::from_chars(name.data(), name.data() + name.size(), pid);
        if (parsed.ec == std::errc{} && parsed.ptr == name.data() + name.size() && pid != 0)
            record_process(sample.processes, pid, read_process_rss(path / "status"));
        next_process_.increment(error);
        if (error)
            break;
    }
    sample.processes.state = new_scan && !error && next_process_ == end
        ? ProcessScanState::complete : ProcessScanState::partial;
    return sample;
}
