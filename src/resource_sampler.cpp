#include "resource_sampler.h"
#include "memory/collector.h"

#include <cerrno>
#include <chrono>
#include <dirent.h>
#include <fcntl.h>
#include <sstream>
#include <system_error>
#include <sys/stat.h>
#include <unistd.h>

using namespace std::chrono;

// 资源线程用两次进程 stat 计算 CPU 占用；单项回退也丢弃本次差分，下次使用新基线。
ResourceRate resource::cpu_rate(const std::optional<ThreadCpuStatSample>& previous,
                                const std::optional<ThreadCpuStatSample>& current, long ticks)
{
    if (!current) return {0, "read_failed"};
    if (!previous) return {0, "no_baseline"};
    if (current->pid != previous->pid || current->starttime_ticks != previous->starttime_ticks)
        return {0, "new_process"};
    if (current->utime < previous->utime || current->stime < previous->stime)
        return {0, "counter_reset"};
    if (current->sampled_at_ns <= previous->sampled_at_ns)
        return {0, "invalid_time"};
    double percent = 0;
    const double seconds = (current->sampled_at_ns - previous->sampled_at_ns) / 1e9;
    if (!calculate_thread_cpu_usage(*previous, *current, seconds, ticks, percent))
        return {0, "invalid_stat"};
    return {percent};
}

// 入队、出队和模块计数共用差分规则，先检查再做无符号减法。
static ResourceRate counter_rate(uint64_t before, uint64_t after, uint64_t start, uint64_t end)
{
    if (end <= start) return {0, "invalid_time"};
    if (after < before) return {0, "counter_reset"};
    return {(after - before) / ((end - start) / 1e9)};
}

// 队列读数在锁内取时，即使快照停止发布也能观察出队进度。
ResourceRate resource::queue_rate(const QueueStats* previous, const QueueStats& current,
                                  uint64_t QueueStats::*counter)
{
    if (!previous) return {0, "no_baseline"};
    if (!previous->sampled_ns) return {0, "invalid_time"};
    return counter_rate(previous->*counter, current.*counter, previous->sampled_ns, current.sampled_ns);
}

// 模块计数按公共窗口结束时间做差，独立于资源线程和快照实际发布时间。
ResourceRate resource::event_rate(const AnalysisProgress* previous, const AnalysisProgress& current,
                                  uint64_t AnalysisProgress::*counter)
{
    if (!previous) return {0, "no_baseline"};
    if (current.started_ns != previous->started_ns) return {0, "new_process"};
    if (current.snapshot_id == previous->snapshot_id) return {0, "repeated_snapshot"};
    return counter_rate(previous->*counter, current.*counter, previous->window_end_ns, current.window_end_ns);
}

namespace {
// 只枚举本进程打开的描述符，跳过目录本身。枚举中断时舍弃不完整的计数。
std::optional<unsigned> count_fds()
{
    DIR* directory = opendir("/proc/self/fd");
    if (!directory) return std::nullopt;
    const auto own = std::to_string(dirfd(directory));
    unsigned count = 0;
    errno = 0;
    while (auto* entry = readdir(directory)) {
        if (entry->d_name[0] != '.' && entry->d_name != own)
            ++count;
    }
    const bool complete = errno == 0;
    closedir(directory);
    if (!complete) return std::nullopt;
    return count;
}

// 每个指标写成数值或 null；只有缺失时增加同名原因字段，保留其余有效指标。
void write_metric(std::ostream& out, const char* key, ResourceRate metric, bool first = false)
{
    if (!first) out << ',';
    out << "\"" << key << "\":";
    if (metric.reason)
        out << "null,\"" << key << "_reason\":\"" << metric.reason << '"';
    else
        out << metric.value;
}

// status 的字段独立判定，缺失或格式异常都不能按正常零值输出。
ResourceRate reading(MemoryReading field)
{
    if (field.state == MemoryReadingState::valid) return {static_cast<double>(field.value)};
    if (field.state == MemoryReadingState::missing) return {0, "missing"};
    if (field.state == MemoryReadingState::invalid) return {0, "invalid"};
    return {0, "read_failed"};
}

// 采样线程按行追加，信号中断时重试，其他写错误交给线程入口记录。
void append_record(int fd, std::string_view record)
{
    while (!record.empty()) {
        const auto size = write(fd, record.data(), record.size());
        if (size < 0 && errno == EINTR) continue;
        if (size <= 0)
            throw std::system_error(size < 0 ? errno : EIO, std::generic_category(), "resource write");
        record.remove_prefix(size);
    }
}
}

ResourceSampler::ResourceSampler(const kylinrca::AppConfig& config, const SnapshotStore& snapshots,
                                 const EventQueue& queue, kylinrca::Logger& log)
    : config_(config), snapshots_(snapshots), queue_(queue), log_(log)
{
}

ResourceSampler::~ResourceSampler()
{
    stop();
}

void ResourceSampler::start()
{
    if (!config_.enable_resource_monitor || thread_.joinable()) return;
    const auto& path = config_.resource_output_path;
    // 非阻塞打开避免误配到无读者的管道时卡住启动。通过设备和 inode 识别输出别名。
    fd_ = open(path.c_str(), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW, 0600);
    if (fd_ < 0) throw std::system_error(errno, std::generic_category(), path);
    try {
        struct stat file{}, stream{};
        if (fstat(fd_, &file) || !S_ISREG(file.st_mode))
            throw std::runtime_error("Expected regular resource file: " + path);
        for (int target : {STDOUT_FILENO, STDERR_FILENO}) {
            if (!fstat(target, &stream) && stream.st_dev == file.st_dev && stream.st_ino == file.st_ino)
                throw std::runtime_error("Resource output overlaps standard stream: " + path);
        }
        stopping_ = false;
        thread_ = std::thread(&ResourceSampler::run, this);
    } catch (...) {
        close(fd_);
        fd_ = -1;
        throw;
    }
}

void ResourceSampler::stop()
{
    if (!thread_.joinable()) return;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        stopping_ = true;
    }
    // 即使通知发生在采样期间，下一轮等待也会先读到停止标志。等待回收时必须释放互斥锁。
    wake_.notify_one();
    thread_.join();
    close(fd_);
    fd_ = -1;
}

void ResourceSampler::run()
{
    try {
        const auto pid = getpid();
        const auto ticks = sysconf(_SC_CLK_TCK);
        const milliseconds period(config_.resource_interval_ms);
        std::optional<ThreadCpuStatSample> previous_cpu;
        std::optional<AnalysisProgress> previous;
        std::optional<QueueStats> previous_queue;
        auto deadline = steady_clock::now();
        for (;;) {
            {
                std::unique_lock<std::mutex> lock(mutex_);
                if (wake_.wait_until(lock, deadline, [this] { return stopping_; })) return;
            }
            // 复制同一版本的进度后立即释放快照，后续 procfs 和文件操作不持有仓库锁。
            const auto progress = snapshots_.read()->progress;
            const auto queue = queue_.stats();
            const auto unix_ms = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
            std::optional<ThreadCpuStatSample> cpu;
            if (!read_process_cpu_stat(pid, cpu.emplace())) cpu.reset();
            const auto now_ns = cpu ? cpu->sampled_at_ns : cpu_monotonic_ns();
            MemoryReading threads;
            const auto rss = read_process_rss("/proc/self/status", &threads);
            const auto fds = count_fds();
            std::ostringstream row;
            row.precision(15);
            row << "{\"pid\":" << pid << ",\"started_ns\":" << progress.started_ns
                << ",\"monotonic_ns\":" << now_ns << ",\"unix_ms\":" << unix_ms
                << ",\"snapshot_id\":" << progress.snapshot_id
                << ",\"snapshot_ns\":" << progress.window_end_ns
                << ",\"published_ns\":" << progress.published_ns
                << ",\"queue_sampled_ns\":" << queue.sampled_ns
                << ",\"queue_depth\":" << queue.depth
                << ",\"queue_peak_depth\":" << queue.peak_depth
                << ",\"pending_depth\":" << progress.pending.depth
                << ",\"pending_peak\":" << progress.pending.peak
                << ",\"pending_dropped\":" << progress.pending.capacity_drops
                << ",\"queued_ticks\":" << queue.ticks
                << ",\"total_enqueued\":" << queue.enqueued
                << ",\"total_dequeued\":" << queue.dequeued
                << ",\"queue_dropped\":" << queue.dropped;
            const auto* prior = previous_queue ? &*previous_queue : nullptr;
            write_metric(row, "enqueue_rate", resource::queue_rate(prior, queue, &QueueStats::enqueued));
            write_metric(row, "dequeue_rate", resource::queue_rate(prior, queue, &QueueStats::dequeued));
            previous_queue = queue;
            write_metric(row, "cpu_percent", resource::cpu_rate(previous_cpu, cpu, ticks));
            write_metric(row, "rss_kib", reading(rss));
            write_metric(row, "threads", reading(threads));
            write_metric(row, "fd_count", fds ? ResourceRate{static_cast<double>(*fds)}
                                              : ResourceRate{0, "read_failed"});
            const auto* last = previous ? &*previous : nullptr;
            row << ",\"events_per_sec\":{";
            write_metric(row, "syscall", resource::event_rate(last, progress, &AnalysisProgress::syscall_events), true);
            write_metric(row, "cpu", resource::event_rate(last, progress, &AnalysisProgress::cpu_events));
            write_metric(row, "lock", resource::event_rate(last, progress, &AnalysisProgress::lock_events));
            write_metric(row, "io", resource::event_rate(last, progress, &AnalysisProgress::io_events));
            row << "}}\n";
            append_record(fd_, row.str());
            previous_cpu = std::move(cpu);
            previous = progress;
            // 采样延误时跳过已经错过的期限，避免连续补写虚假样本。
            deadline += period;
            const auto now = steady_clock::now();
            if (deadline <= now) deadline = now + period;
        }
    } catch (const std::exception& error) {
        log_.log(kylinrca::LogLevel::Error, "resource", error.what());
    }
}
