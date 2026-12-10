#ifndef KYLINRCA_CPU_COLLECTOR_H
#define KYLINRCA_CPU_COLLECTOR_H

#include "bpf_abi/cpu.h"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

struct bpf_object;

/*
 * 一次采样窗口中的线程 CPU 使用率。
 */
struct CpuThreadUsageObservation {
    uint32_t tid = 0;
    std::string comm;
    double usage_percent = 0.0;
    bool runtime_valid = false;
    uint64_t runtime_ns = 0;
    uint64_t runtime_window_ns = 0;
    uint64_t runtime_uncertainty_ns = 0;
};

/*
 * 一次采样窗口中的进程 CPU 使用率，以及该进程的线程明细。
 */
struct CpuProcessUsageObservation {
    uint32_t pid = 0;
    std::string comm;
    double process_usage_percent = 0.0;
    std::vector<CpuThreadUsageObservation> threads;
};

/*
 * 采集器用两次累计读数计算出的 CPU 窗口。
 *
 * 主线程通过 AnalysisTick 将它交给分析器，分析器据此关联同一窗口的调度事件。
 */
struct CpuUsageObservation {
    /*
     * 本次采样的单调时钟读数，单位为纳秒，也是窗口的右边界。
     */
    uint64_t timestamp_ns = 0;

    /*
     * 整个系统的 CPU 使用率，通常位于 0～100。
     */
    double system_usage_percent = 0.0;

    /*
     * 被分析进程的 PID。
     * pid == 0 表示当前没有指定目标进程。
     */
    int pid = 0;

    /*
     * 目标进程 CPU 使用率。
     *
     * 多线程进程可能超过100%，因为100%通常表示占满一个逻辑核心。
     */
    double process_usage_percent = 0.0;

    /*
     * 全系统模式下保存本轮所有进程及线程的 CPU 使用率。
     * 为空时仍按原来的指定 PID 模式处理，保持现有调用方兼容。
     */
    std::vector<CpuProcessUsageObservation> processes;
    /* 实采用 BPF 累计快照提供运行证据，合成事件也可单独验证聚合。 */
    bool has_runtime_snapshots = false;
    uint64_t window_start_ns = 0;
    bool scheduling_evidence_valid = true;
};

struct CpuStatSample {
    std::uint64_t user = 0; //用户态普通进程运行时间
    std::uint64_t nice = 0; //调整过 nice 的用户态进程运行时间
    std::uint64_t system = 0; //内核态运行时间
    std::uint64_t idle = 0; //CPU 空闲时间
    std::uint64_t iowait = 0; //等待 I/O 的时间
    std::uint64_t irq = 0; //处理硬中断时间
    std::uint64_t softirq = 0; //处理软中断时间
    std::uint64_t steal = 0; //虚拟机被宿主机抢走的 CPU 时间
};

struct ProcessCpuStatSample {
    int pid = 0;
    std::string comm;
    char state = '?';

    std::uint64_t utime = 0;
    std::uint64_t stime = 0;
};

/*
 * 全系统线程 CPU 快照中的一条记录。
 *
 * pid 是线程组 ID（进程 ID），tid 是具体线程 ID。utime/stime 来自
 * /proc/<pid>/task/<tid>/stat，用于计算每个线程在采样窗口内的 CPU
 * 使用率。
 */
struct ThreadCpuStatSample {
    int pid = 0;
    int tid = 0;
    std::string comm;
    char state = '?';
    std::uint64_t utime = 0;
    std::uint64_t stime = 0;
    /* stat 第 22 字段；识别数字 PID/TID 是否已被内核复用。 */
    std::uint64_t starttime_ticks = 0;
    std::uint64_t sampled_at_ns = 0;

    /* 独立的 BPF 累计运行快照，不用 /proc 使用率伪造运行证据。 */
    bool bpf_valid = false;
    std::uint64_t bpf_total_ns = 0;
    std::uint64_t bpf_birth_ns = 0;
    std::uint64_t bpf_sample_ns = 0;
    std::uint64_t bpf_uncertainty_ns = 0;
};

class CpuUsageSampler {
public:
    // 主线程在挂载探针后调用，取 Map 句柄并建立首次差分的基线；初始化失败返回 false。
    bool start(bpf_object* object);
    // 主线程按窗口调用。读取失败返回 false 并清除基线；只有有效差值会填入 observation。
    bool sample(std::optional<CpuUsageObservation>& observation);

private:
    struct Snapshot {
        CpuStatSample system;
        std::unordered_map<std::uint32_t, ThreadCpuStatSample> threads;
        uint64_t timestamp_ns = 0;
        std::optional<uint64_t> probe_errors;
    };

    bool read(Snapshot& snapshot) const;

    int runtime_fd_ = -1;
    int stats_fd_ = -1;
    long clock_ticks_ = 0;
    Snapshot previous_;
};

/* daemon 加载 BPF 对象后、挂载前调用。读取或写入失败时返回 false，调用方据此停止启动。 */
bool configure_cpu_namespace(bpf_object* object);

// 供原始事件专项在解除挂载后检查各项累计计数，读取或 Map 规格不符时返回 false。
bool read_cpu_probe_stats(bpf_object* object, std::array<uint64_t, CPU_STAT_MAX>& stats);

/* 采集器和主线程共享单调时钟口径，返回纳秒；取时失败返回 0。 */
std::uint64_t cpu_monotonic_ns();

/* 采集器和独立采样程序读取 /proc/stat 的系统累计时间，读取或解析失败返回 false。 */
bool read_system_cpu_stat(CpuStatSample& sample);

/* 独立采样程序读取指定 PID 的累计 CPU 时间，进程退出或字段不可读时返回 false。 */
bool read_process_cpu_stat(int pid, ProcessCpuStatSample& sample);

/* 采集器和独立采样程序用相邻系统样本计算使用率，累计值无法有效做差时返回 false。 */
bool calculate_system_cpu_usage(
    const CpuStatSample& previous,
    const CpuStatSample& current,
    double& usage_percent);

/* 独立采样程序用同一进程的相邻样本计算使用率；时间间隔或累计值不合规时返回 false。 */
bool calculate_process_cpu_usage(
    const ProcessCpuStatSample& previous,
    const ProcessCpuStatSample& current,
    double elapsed_seconds,
    long clock_ticks_per_second,
    double& usage_percent);

/* 采集器按线程读取间隔计算使用率。生命周期不一致、时间或累计值异常时返回 false。 */
bool calculate_thread_cpu_usage(
    const ThreadCpuStatSample& previous,
    const ThreadCpuStatSample& current,
    double elapsed_seconds,
    long clock_ticks_per_second,
    double& usage_percent);

/* 采集器用两次同线程累计快照计算运行时间。校验失败返回 false，并清零两个输出值。 */
bool calculate_runtime_delta(
    const ThreadCpuStatSample& previous,
    const ThreadCpuStatSample& current,
    std::uint64_t& runtime_ns,
    std::uint64_t& window_ns);

#endif
