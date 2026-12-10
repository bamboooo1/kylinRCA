#include "bpf_counter.h"
#include "cpu/collector.h"

#include "bpf_abi/cpu.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cctype>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>
#include <utility>

namespace {

using ThreadCpuStatMap = std::unordered_map<std::uint32_t, ThreadCpuStatSample>;

bool is_decimal_name(const std::string& name)
{
    if (name.empty())
        return false;

    for (unsigned char ch : name) {
        if (!std::isdigit(ch))
            return false;
    }

    return true;
}

/*
 * 读取单个 /proc/<pid>/task/<tid>/stat。
 *
 * comm 可能包含空格和右括号，因此仍然使用第一个左括号与最后一个
 * 右括号定位，不能直接用空格拆分整行。
 */
bool read_thread_cpu_stat(
    int pid,
    int tid,
    ThreadCpuStatSample& sample)
{
    const std::string path =
        "/proc/" + std::to_string(pid) +
        "/task/" + std::to_string(tid) +
        "/stat";

    std::ifstream file(path);
    std::string line;

    if (!file.is_open() ||
        !std::getline(file, line))
        return false;

    const std::size_t left_paren = line.find('(');
    const std::size_t right_paren = line.rfind(')');

    if (left_paren == std::string::npos ||
        right_paren == std::string::npos ||
        right_paren <= left_paren ||
        right_paren + 2 >= line.size())
        return false;

    int parsed_tid = 0;

    try {
        parsed_tid =
            std::stoi(line.substr(0, left_paren));
    } catch (...) {
        return false;
    }

    std::istringstream fields(
        line.substr(right_paren + 2));

    long long ignored_signed = 0;
    unsigned long long ignored_unsigned = 0;

    sample = ThreadCpuStatSample{};
    sample.pid = pid;
    sample.tid = parsed_tid;
    sample.comm =
        line.substr(
            left_paren + 1,
            right_paren - left_paren - 1);

    if (!(fields
          >> sample.state
          >> ignored_signed
          >> ignored_signed
          >> ignored_signed
          >> ignored_signed
          >> ignored_signed
          >> ignored_unsigned
          >> ignored_unsigned
          >> ignored_unsigned
          >> ignored_unsigned
          >> ignored_unsigned
          >> sample.utime
          >> sample.stime))
        return false;

    /* 跳过第 16～21 字段，读取第 22 字段 starttime。 */
    long long skipped = 0;
    for (int field = 16; field <= 21; ++field) {
        if (!(fields >> skipped))
            return false;
    }
    if (!(fields >> sample.starttime_ticks))
        return false;
    timespec now {};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return false;
    sample.sampled_at_ns = static_cast<uint64_t>(now.tv_sec) * 1000000000ULL
                         + static_cast<uint64_t>(now.tv_nsec);
    return sample.tid == tid;
}

/*
 * 内核整项替换 Map 值，采集器可读取到一致快照。
 * 正在运行的尾部也补到读取时刻，不必等线程切出才获得证据。
 * 读取耗时作为不确定度保留，失败时将 BPF 读数标为无效。
 */
void read_cpu_runtime(int fd, ThreadCpuStatSample& sample)
{
    sample.bpf_valid = false;
    const uint32_t tid = sample.tid;
    cpu_runtime_value value {};
    const uint64_t before = cpu_monotonic_ns();
    if (bpf_map_lookup_elem(fd, &tid, &value) != 0)
        return;
    const uint64_t after = cpu_monotonic_ns();
    if (!before || after < before || value.pid != static_cast<uint32_t>(sample.pid)
        || (value.running_since_ns && value.running_since_ns > after))
        return;
    sample.bpf_total_ns = value.completed_ns;
    if (value.running_since_ns)
        sample.bpf_total_ns += after - value.running_since_ns;
    sample.bpf_birth_ns = value.birth_ns;
    sample.bpf_sample_ns = after;
    sample.bpf_uncertainty_ns = after - before;
    sample.bpf_valid = true;
}

// 采集器用两次遍历结果做差。线程退出或权限不足只跳过对应条目，一条都未读到时返回 false。
bool read_all_thread_cpu_stats(int runtime_fd, ThreadCpuStatMap& samples)
{
    samples.clear();

    std::error_code proc_error;
    std::filesystem::directory_iterator proc_it(
        "/proc",
        std::filesystem::directory_options::skip_permission_denied,
        proc_error); //从 /proc 开始遍历目录，跳过没有权限的文档，把错误写进proc_error

    const std::filesystem::directory_iterator end;

    while (!proc_error && proc_it != end) {
        const std::string pid_name =
            proc_it->path().filename().string(); //取当前目录项名字 eg:/proc/1234, 得到'1234'

        proc_it.increment(proc_error); //iterator 前进一个

        if (!is_decimal_name(pid_name)) //过滤非进程目录
            continue;

        int pid = 0;

        try {
            pid = std::stoi(pid_name); //把 PID 字符串转成整数
        } catch (...) {
            continue;
        }

        const std::filesystem::path task_path =
            std::filesystem::path("/proc") /
            pid_name /
            "task"; //构造 /proc/<pid>/task

        std::error_code task_error;
        std::filesystem::directory_iterator task_it(
            task_path,
            std::filesystem::directory_options::skip_permission_denied,
            task_error); //创建线程目录遍历器

        while (!task_error && task_it != end) {
            const std::string tid_name =
                task_it->path().filename().string();

            task_it.increment(task_error);

            if (!is_decimal_name(tid_name))
                continue;

            int tid = 0;

            try {
                tid = std::stoi(tid_name);
            } catch (...) {
                continue;
            }

            ThreadCpuStatSample sample;

            /*
             * 扫描期间线程退出是正常竞态，只跳过该线程，不能让整个
             * 系统快照失败。
             */
            if (read_thread_cpu_stat(
                    pid,
                    tid,
                    sample)) {
                // 紧接着读取同一线程的 BPF 快照，缩小两种累计读数的采样时间差。
                read_cpu_runtime(runtime_fd, sample);
                samples[
                    static_cast<std::uint32_t>(tid)] =
                    std::move(sample); //允许把 sample 里的资源移动进 map，而不是复制
            }
        }
    }

    return !samples.empty(); //只要最终成功获取到至少一个线程样本，就认为这次扫描有效
}

std::uint64_t cpu_total_time(const CpuStatSample& sample)
{
    return sample.user
         + sample.nice
         + sample.system
         + sample.idle
         + sample.iowait
         + sample.irq
         + sample.softirq
         + sample.steal;
}


std::uint64_t cpu_idle_time(const CpuStatSample& sample)
{
    return sample.idle
         + sample.iowait;
}

// 调度事件可能丢失。采集器汇总选定的 per-CPU 计数，任一计数不可读时保留为缺失。
std::optional<uint64_t> read_probe_errors(int fd)
{
    const int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0)
        return std::nullopt;

    const uint32_t keys[] = {CPU_STAT_RINGBUF_DROP, CPU_STAT_BAD_RUNQUEUE_TIMESTAMP,
        CPU_STAT_BAD_ONCPU_TIMESTAMP, CPU_STAT_WAKEUP_UPDATE_FAIL,
        CPU_STAT_ONCPU_UPDATE_FAIL, CPU_STAT_REQUEUE_UPDATE_FAIL};
    std::vector<uint64_t> values(cpus);
    uint64_t total = 0;
    for (const uint32_t key : keys) {
        const auto count = read_per_cpu_counter(fd, key, values);
        if (!count)
            return std::nullopt;
        total += *count;
    }
    return total;
}

// 采集器将通过差分校验的线程归到所属进程，运行时间有效性和 /proc 使用率分别保留。
std::vector<CpuProcessUsageObservation> build_process_observations(
    const ThreadCpuStatMap& previous, const ThreadCpuStatMap& current,
    double elapsed_seconds, long clock_ticks)
{
    std::vector<CpuProcessUsageObservation> processes;
    std::unordered_map<uint32_t, std::size_t> indexes;
    const auto tracer_pid = getpid();

    for (const auto& [tid, sample] : current) {
        if (sample.pid == tracer_pid)
            continue;
        const auto prior = previous.find(tid);
        double usage = 0.0;
        if (prior == previous.end() ||
            !calculate_thread_cpu_usage(prior->second, sample, elapsed_seconds,
                                        clock_ticks, usage))
            continue;

        const auto pid = static_cast<uint32_t>(sample.pid);
        const auto [index, inserted] = indexes.emplace(pid, processes.size());
        if (inserted) {
            processes.emplace_back();
            processes.back().pid = pid;
        }
        auto& process = processes[index->second];
        if (process.comm.empty() || sample.tid == sample.pid)
            process.comm = sample.comm;
        process.process_usage_percent += usage;

        CpuThreadUsageObservation thread;
        thread.tid = static_cast<uint32_t>(sample.tid);
        thread.comm = sample.comm;
        thread.usage_percent = usage;
        thread.runtime_valid = calculate_runtime_delta(prior->second, sample,
                                                       thread.runtime_ns,
                                                       thread.runtime_window_ns);
        thread.runtime_uncertainty_ns = prior->second.bpf_uncertainty_ns +
                                        sample.bpf_uncertainty_ns;
        process.threads.push_back(std::move(thread));
    }

    return processes;
}

} // 匿名命名空间结束

bool configure_cpu_namespace(bpf_object* object)
{
    // 内核按观测程序可见的 PID/TID 输出，部署时 /proc 必须和 daemon 的 PID 命名空间匹配。
    struct stat info {};
    if (stat("/proc/self/ns/pid", &info) != 0)
        return false;
    bpf_map* map = bpf_object__find_map_by_name(object, "namespace_config");
    if (!map)
        return false;
    const uint32_t key = 0;
    const cpu_namespace_config config {static_cast<__u64>(info.st_ino)};
    return bpf_map_update_elem(bpf_map__fd(map), &key, &config, BPF_ANY) == 0;
}

uint64_t cpu_monotonic_ns()
{
    timespec now {};
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0;
    return static_cast<uint64_t>(now.tv_sec) * 1000000000ULL + now.tv_nsec;
}

bool read_system_cpu_stat(CpuStatSample& sample)
{
    std::ifstream file("/proc/stat"); //打开 Linux 提供的 /proc/stat

    if (!file.is_open()) {
        return false;
    }

    std::string line;

    if (!std::getline(file, line)) { //读取第一行数据
        return false;
    }

    std::istringstream iss(line);

    std::string cpu_label;

    if (!(iss >> cpu_label)) {
        return false;
    }

    /*
     * 第一行必须是：
     *
     * cpu  user nice system ...
     */
    if (cpu_label != "cpu") {
        return false;
    }

    if (!(iss
          >> sample.user
          >> sample.nice
          >> sample.system
          >> sample.idle
          >> sample.iowait
          >> sample.irq
          >> sample.softirq
          >> sample.steal)) {
        return false;
    }

    return true;
}

/*
 *  /proc/<pid>/stat 输出形式：
 *  "2667 (sleep) S 326 2667 326 34816 2721 4194304 510 0 0 0 0 0 0 20 0 1 0 1675508 ..."
 */

bool read_process_cpu_stat(
    int pid,
    ProcessCpuStatSample& sample)
{
    std::string path =
        "/proc/" + std::to_string(pid) + "/stat";

    std::ifstream file(path);

    if (!file.is_open()) {
        return false;
    }

    std::string line;

    if (!std::getline(file, line)) {
        return false;
    }

    // 定位进程名
    std::size_t left_paren = line.find('('); //从左往右寻找第一个 '(' 出现的位置

    std::size_t right_paren = line.rfind(')'); //从右往左找最后一个 ')'。

    if (left_paren == std::string::npos ||
        right_paren == std::string::npos ||
        right_paren <= left_paren) {
        return false;
    }

    try {
        sample.pid = std::stoi(line.substr(0, left_paren));
	    //从位置 0 开始，截取 left_paren 个字符，并转换成整数得到pid
    } catch (...) { //如果捕获到异常，返回false
        return false;
    }

    sample.comm = line.substr(left_paren + 1, right_paren - left_paren - 1); //截取括号内的进程名

    if (right_paren + 2 >= line.size()) {
        return false;
    }

    std::string rest =
        line.substr(right_paren + 2); //从右括号之后的第二个位置开始截取，因为括号后紧接着是空格

    std::istringstream iss(rest);

    /*
     * ')' 后面的字段从 stat 的第 3 字段开始：
     *
     * 3  state
     * 4  ppid
     * 5  pgrp
     * 6  session
     * 7  tty_nr
     * 8  tpgid
     * 9  flags
     * 10 minflt
     * 11 cminflt
     * 12 majflt
     * 13 cmajflt
     * 14 utime
     * 15 stime
     */

    long long ppid;
    long long pgrp;
    long long session;
    long long tty_nr;
    long long tpgid;

    unsigned long long flags;
    unsigned long long minflt;
    unsigned long long cminflt;
    unsigned long long majflt;
    unsigned long long cmajflt;

    if (!(iss
          >> sample.state
          >> ppid
          >> pgrp
          >> session
          >> tty_nr
          >> tpgid
          >> flags
          >> minflt
          >> cminflt
          >> majflt
          >> cmajflt
          >> sample.utime
          >> sample.stime)) {
        return false;
    }

    return true;
}

bool calculate_system_cpu_usage(
    const CpuStatSample& previous,
    const CpuStatSample& current,
    double& usage_percent)
{
    std::uint64_t previous_total =
        cpu_total_time(previous);

    std::uint64_t current_total =
        cpu_total_time(current);

    std::uint64_t previous_idle =
        cpu_idle_time(previous);

    std::uint64_t current_idle =
        cpu_idle_time(current);


    if (current_total < previous_total ||
        current_idle < previous_idle) {
        return false;
    }


    std::uint64_t total_delta =
        current_total - previous_total;

    std::uint64_t idle_delta =
        current_idle - previous_idle;


    if (total_delta == 0) {
        return false;
    }


    if (idle_delta > total_delta) {
        return false;
    }


    std::uint64_t busy_delta =
        total_delta - idle_delta;


    usage_percent =
        static_cast<double>(busy_delta)
        * 100.0
        / static_cast<double>(total_delta);


    return true;
}

bool calculate_process_cpu_usage(
    const ProcessCpuStatSample& previous,
    const ProcessCpuStatSample& current,
    double elapsed_seconds,
    long clock_ticks_per_second,
    double& usage_percent)
{
    if (previous.pid != current.pid) {
        return false;
    }

    if (elapsed_seconds <= 0.0) {
        return false;
    }

    if (clock_ticks_per_second <= 0) {
        return false;
    }


    std::uint64_t previous_cpu_time =
        previous.utime + previous.stime; //用户态进程使用时间与内核时间

    std::uint64_t current_cpu_time =
        current.utime + current.stime;


    if (current_cpu_time < previous_cpu_time) {
        return false;
    }


    std::uint64_t cpu_delta_ticks =
        current_cpu_time - previous_cpu_time;


    double cpu_seconds =
        static_cast<double>(cpu_delta_ticks)
        / static_cast<double>(clock_ticks_per_second);


    usage_percent =
        cpu_seconds
        / elapsed_seconds
        * 100.0;


    return true;
}


bool calculate_thread_cpu_usage(
    const ThreadCpuStatSample& previous,
    const ThreadCpuStatSample& current,
    double elapsed_seconds,
    long clock_ticks_per_second,
    double& usage_percent)
{
    /*
     * TID 可能被内核复用，因此同时检查 PID 和 TID。采样窗口内新建或
     * 已退出的线程没有完整的前后样本，本轮不参与责任线程排名。
     */
    if (previous.pid != current.pid ||
        previous.tid != current.tid ||
        previous.starttime_ticks != current.starttime_ticks ||
        elapsed_seconds <= 0.0 ||
        clock_ticks_per_second <= 0)
        return false;

    /* 每个线程使用自己的读取间隔，不把整次扫描耗时分配给所有线程。 */
    if (previous.sampled_at_ns && current.sampled_at_ns) {
        if (current.sampled_at_ns <= previous.sampled_at_ns)
            return false;
        elapsed_seconds = static_cast<double>(current.sampled_at_ns -
                                               previous.sampled_at_ns) / 1e9;
    }

    const std::uint64_t previous_ticks =
        previous.utime + previous.stime;

    const std::uint64_t current_ticks =
        current.utime + current.stime;

    if (current_ticks < previous_ticks)
        return false;

    usage_percent =
        static_cast<double>(
            current_ticks - previous_ticks) /
        static_cast<double>(
            clock_ticks_per_second) /
        elapsed_seconds *
        100.0;

    return true;
}

bool calculate_runtime_delta(
    const ThreadCpuStatSample& previous,
    const ThreadCpuStatSample& current,
    uint64_t& runtime_ns,
    uint64_t& window_ns)
{
    // 先清空输出，保留运行时间和有效性之间的一致性。
    runtime_ns = 0;
    window_ns = 0;
    if (!previous.bpf_valid || !current.bpf_valid ||
        previous.pid != current.pid || previous.tid != current.tid ||
        previous.starttime_ticks != current.starttime_ticks ||
        previous.bpf_birth_ns != current.bpf_birth_ns ||
        current.bpf_sample_ns <= previous.bpf_sample_ns ||
        current.bpf_total_ns < previous.bpf_total_ns)
        return false;
    const uint64_t runtime = current.bpf_total_ns - previous.bpf_total_ns;
    const uint64_t window = current.bpf_sample_ns - previous.bpf_sample_ns;
    /* 考虑读取的不确定度后，单个线程的运行时间仍不能超过整个窗口。 */
    if (runtime > window + previous.bpf_uncertainty_ns + current.bpf_uncertainty_ns)
        return false;
    runtime_ns = runtime;
    window_ns = window;
    return true;
}

bool read_cpu_probe_stats(bpf_object* object, std::array<uint64_t, CPU_STAT_MAX>& stats)
{
    auto* map = bpf_object__find_map_by_name(object, "cpu_stats");
    const int cpus = libbpf_num_possible_cpus();
    if (!map || cpus <= 0 || bpf_map__max_entries(map) != CPU_STAT_MAX ||
        bpf_map__value_size(map) != sizeof(uint64_t) || bpf_map__type(map) != BPF_MAP_TYPE_PERCPU_ARRAY)
        return false;

    std::vector<uint64_t> values(cpus);
    for (uint32_t key = 0; key < stats.size(); ++key) {
        const auto count = read_per_cpu_counter(bpf_map__fd(map), key, values);
        if (!count)
            return false;
        stats[key] = *count;
    }
    return true;
}

bool CpuUsageSampler::start(bpf_object* object)
{
    runtime_fd_ = bpf_object__find_map_fd_by_name(object, "runtime_map");
    stats_fd_ = bpf_object__find_map_fd_by_name(object, "cpu_stats");
    clock_ticks_ = sysconf(_SC_CLK_TCK);
    return runtime_fd_ >= 0 && stats_fd_ >= 0 && clock_ticks_ > 0 && read(previous_);
}

bool CpuUsageSampler::read(Snapshot& snapshot) const
{
    if (!read_system_cpu_stat(snapshot.system) ||
        !read_all_thread_cpu_stats(runtime_fd_, snapshot.threads))
        return false;

    snapshot.timestamp_ns = cpu_monotonic_ns();
    snapshot.probe_errors = read_probe_errors(stats_fd_);
    return true;
}

bool CpuUsageSampler::sample(std::optional<CpuUsageObservation>& observation)
{
    observation.reset();
    Snapshot current;
    if (!read(current)) {
        // 读取中断会使上下两次跨越缺口；丢弃旧基线，下一次成功读取只重新建立起点。
        previous_ = {};
        return false;
    }

    double usage = 0.0;
    if (previous_.timestamp_ns && current.timestamp_ns > previous_.timestamp_ns &&
        calculate_system_cpu_usage(previous_.system, current.system, usage)) {
        auto& result = observation.emplace();
        result.timestamp_ns = current.timestamp_ns;
        result.window_start_ns = previous_.timestamp_ns;
        result.system_usage_percent = usage;
        result.has_runtime_snapshots = true;
        result.scheduling_evidence_valid = current.probe_errors &&
                                           current.probe_errors == previous_.probe_errors;
        const double elapsed = (current.timestamp_ns - previous_.timestamp_ns) / 1e9;
        result.processes = build_process_observations(previous_.threads, current.threads,
                                                      elapsed, clock_ticks_);
    }
    // 本次即使无法做差，只要读取成功就可作为下一次的基线。
    previous_ = std::move(current);
    return true;
}
