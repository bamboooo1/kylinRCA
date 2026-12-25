#ifndef KYLINRCA_DAEMON_SNAPSHOT_H
#define KYLINRCA_DAEMON_SNAPSHOT_H

#include "config_manager.h"
#include "kernel_capability.h"
#include "cpu/analyzer.h"
#include "diagnosis.h"
#include "io/report.h"
#include "lock/analyzer.h"
#include "memory/analyzer.h"
#include "syscall/analyzer.h"

#include <cstddef>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

// 仅统计 worker 暂存的跨窗完成事件。所有未来窗口共用上限，与入口队列分开计数。
struct PendingEvents {
    static constexpr std::size_t capacity = 65'536;
    std::size_t depth = 0;
    std::size_t peak = 0;
    uint64_t capacity_drops = 0;
};

struct AnalysisProgress {
    uint64_t snapshot_id = 0;
    uint64_t started_ns = 0; //本次运行从什么时候开始。
    uint64_t window_start_ns = 0; //当前窗口从什么时候开始
    uint64_t window_end_ns = 0; // 最近一次公共窗口或尾窗的结束时间。
    uint64_t published_ns = 0; // 仓库交换指针时的单调时间，独立于业务 tick。
    uint64_t queue_dropped = 0; // 截至该 tick 入队，因用户态队列满而丢弃的事件总数。
    uint64_t completed_windows = 0; // 已经完成的窗口数量。
    uint64_t syscall_events = 0; // 已经处理的 syscall_event 数量。
    uint64_t late_syscalls = 0; // 已关闭窗口的迟到调用只纳入累计统计。
    uint64_t cpu_events = 0;
    uint64_t lock_events = 0;
    uint64_t io_events = 0;
    PendingEvents pending;
    uint32_t cpu_interval_ms = 0;
    bool complete = false;
    bool final = false;
    std::vector<Diagnosis> window_diagnoses;
};

/*快照*/
struct DaemonSnapshot {
    std::string status_json;
    std::string top_json;
    std::string report_json;
    DiagnosisReport diagnosis_report;
    AnalysisProgress progress{}; // 与 status 同批发布，资源线程直接读取计数和时间。
};

class SnapshotStore {
public:
    // 启动时保存第一份只读快照；分析器仍由分析线程独占。
    explicit SnapshotStore(DaemonSnapshot initial_snapshot);
    // 锁外准备结果，仅替换指针时持锁；向调用方返回本次发布版本，已有读者可继续使用旧快照。
    std::shared_ptr<const DaemonSnapshot> publish(DaemonSnapshot next_snapshot);
    // 短暂加锁取得共享指针；序列化和 Socket 收发都在锁外完成。
    std::shared_ptr<const DaemonSnapshot> read() const;

private:
    mutable std::mutex mutex_;
    std::shared_ptr<const DaemonSnapshot> current_snapshot_;
};

// 只记录用户请求但在挂载前跳过的模块。用户主动关闭的模块没有降级原因。
using DegradedModules = std::map<std::string, ModuleCapability>;

// 分析线程读取各模块结果，生成同批查询字符串和最终 I/O 状态；不采集、不持仓库锁。
// 各模块共用公共边界，真实采样时间单列；禁用模块和没有报告的窗口明确返回 null。
DaemonSnapshot make_daemon_snapshot(const kylinrca::AppConfig& settings,
                                  const AnalysisProgress& progress,
                                  const SyscallAnalyzer& syscall_totals,
                                  const SyscallAnalyzer& syscall_window,
                                  const CpuWindow& cpu_window,
                                  const CpuAnalyzer& cpu_analysis,
                                  const LockAnalyzer& lock_analysis,
                                  const IoSnapshot& io_state,
                                  const MemorySnapshot& memory,
                                  const std::optional<Diagnosis>& syscall_diagnosis,
                                  const DegradedModules& degraded = {});

#endif
