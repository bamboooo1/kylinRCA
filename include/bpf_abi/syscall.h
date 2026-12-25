#ifndef KYLINRCA_BPF_ABI_SYSCALL_H
#define KYLINRCA_BPF_ABI_SYSCALL_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

// 按 CPU 计数，顺序供基准工具读取。进入量包含过滤项，退出清理不生成完成事件。
enum syscall_stat_key {
    SYSCALL_STAT_ENTER = 0,
    SYSCALL_STAT_FILTERED,
    SYSCALL_STAT_START_UPDATE_FAIL,
    SYSCALL_STAT_EMITTED,
    SYSCALL_STAT_RINGBUF_DROP,
    SYSCALL_STAT_THREAD_EXIT_CLEANUP,
    SYSCALL_STAT_DELETE_FAIL,
    SYSCALL_STAT_MAX,
};

// start_map 用内核 pid_tgid 配对。值中的 PID、TID 属于采集端命名空间，供上报和退出清理测试使用。
struct syscall_start {
    __u64 timestamp_ns;
    __s64 syscall_id;
    __u32 pid;
    __u32 tid;
};

#endif
