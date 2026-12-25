#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#include "event.h"
#include "bpf_common.h"

#include "bpf_abi/syscall.h"

// 每个正在执行系统调用的线程只占一个起点。正常返回和线程退出分别负责回收。
KYLINRCA_DECLARE_HASH_MAP(start_map, __u64, struct syscall_start, 16384);
KYLINRCA_DECLARE_RINGBUF(events, 256 * 1024);

// 记录采集进程在目标 PID 命名空间内的编号。
KYLINRCA_DECLARE_TRACER_PID_MAP(config_map);

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, SYSCALL_STAT_MAX);
    __type(key, __u32);
    __type(value, __u64);
} syscall_stats SEC(".maps");

// 由进入、返回和退出清理路径按枚举键累计本 CPU 次数，独立于事件输出，避免共享计数器争用。
static __always_inline void count_syscall(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&syscall_stats, &key);
    if (value)
        (*value)++;
}

// namespace_config[0] 保存采集程序所在 PID 命名空间的 inode。
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} namespace_config SEC(".maps");

// 查找任务在指定命名空间中的编号；该任务不可见或读取失败时返回 0。
static __always_inline __u32 visible_id(struct task_struct *task, __u64 inode)
{
    struct pid *pid = BPF_CORE_READ(task, thread_pid);
    if (!pid)
        return 0;
    unsigned int level = BPF_CORE_READ(pid, level);
    if (level > 32)
        return 0;
    for (int i = 0; i <= 32; ++i) {
        if (i > level)
            break;
        struct upid number = {};
        if (bpf_core_read(&number, sizeof(number), &pid->numbers[i]) < 0)
            return 0;
        if (number.ns && BPF_CORE_READ(number.ns, ns.inum) == inode)
            return number.nr;
    }
    return 0;
}

// 系统调用进入时记录起点。过滤不可见线程和采集器自身，供返回时计算耗时。
SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    count_syscall(SYSCALL_STAT_ENTER);
    struct syscall_start start = {};

    __u32 zero = 0;
    __u64 *inode = bpf_map_lookup_elem(&namespace_config, &zero);
    if (!inode || !*inode)
        goto filtered;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    start.tid = visible_id(task, *inode);
    // 内核 TID 等于 TGID 时，当前任务就是线程组长，可直接复用可见 TID，少遍历一次命名空间。
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    start.pid = (__u32)pid_tgid == (pid_tgid >> 32) ? start.tid :
                visible_id(BPF_CORE_READ(task, group_leader), *inode);
    if (!start.pid || !start.tid)
        goto filtered;

    // config_map 中是 getpid() 的结果，必须用同一命名空间的 PID 比较。
    __u32 *tracer_pid = bpf_map_lookup_elem(&config_map, &zero);
    if (tracer_pid && start.pid == *tracer_pid)
        goto filtered;

    start.timestamp_ns = bpf_ktime_get_ns();
    start.syscall_id = ctx->id;
    if (bpf_map_update_elem(&start_map, &pid_tgid, &start, BPF_ANY) < 0)
        count_syscall(SYSCALL_STAT_START_UPDATE_FAIL);
    return 0;

filtered:
    count_syscall(SYSCALL_STAT_FILTERED);
    return 0;
}

// 系统调用返回时按内核线程身份配对。无起点可能来自过滤或附加时已在执行的调用，不计为丢弃。
SEC("tracepoint/raw_syscalls/sys_exit")
int handle_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    struct syscall_start *start = bpf_map_lookup_elem(&start_map, &pid_tgid);
    if (!start)
        return 0;

    __u64 end_ns = bpf_ktime_get_ns();
    struct syscall_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (event) {
        event->header.version = KYLINRCA_EVENT_VERSION;
        event->header.type = EVENT_TYPE_SYSCALL;
        event->header.size = sizeof(*event);
        event->header.timestamp_ns = start->timestamp_ns;
        event->header.pid = start->pid;
        event->header.tid = start->tid;
        event->syscall_id = start->syscall_id;
        event->ret = ctx->ret;
        event->duration_ns = end_ns - start->timestamp_ns;
        bpf_ringbuf_submit(event, 0);
        count_syscall(SYSCALL_STAT_EMITTED);
    } else {
        count_syscall(SYSCALL_STAT_RINGBUF_DROP);
    }
    if (bpf_map_delete_elem(&start_map, &pid_tgid) < 0)
        count_syscall(SYSCALL_STAT_DELETE_FAIL);
    return 0;
}

// exit、exit_group 等调用不会正常返回。内核在线程退出时触发这里，
// 用与 sys_enter 相同的键移除未配对起点。没有记录时无需处理，也不生成虚假的完成事件。
SEC("tracepoint/sched/sched_process_exit")
int handle_syscall_thread_exit(void *ctx)
{
    (void)ctx;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (bpf_map_delete_elem(&start_map, &pid_tgid) == 0)
        count_syscall(SYSCALL_STAT_THREAD_EXIT_CLEANUP);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
