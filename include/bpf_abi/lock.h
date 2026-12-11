#ifndef KYLINRCA_BPF_ABI_LOCK_H
#define KYLINRCA_BPF_ABI_LOCK_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* 用户态写入 lock_config，探针据此选择可见进程并识别 futex 等待。 */
struct kylinrca_lock_config {
    __u64 namespace_inode; // PID 命名空间的 inode，用于转换可见 PID 和 TID。
    __s64 futex_syscall_id; // 当前平台的 futex 系统调用编号。
    __u32 target_pid; // 目标进程在该命名空间内的 PID，0 表示全部可见进程。
    __u32 futex_wait;
    __u32 futex_wait_bitset;
    __u32 futex_cmd_mask; // 去除附加标志后再比较等待操作编号。
};

/* 探针按编号累加 lock_stats，独立采集工具用相同的键汇总各 CPU 的次数。 */
enum kylinrca_lock_stat_key {
    LOCK_STAT_FUTEX_ENTER = 0,
    LOCK_STAT_WAIT_ENTER,
    LOCK_STAT_WAIT_EXIT, // 找到调用起点的等待退出次数。
    LOCK_STAT_START_UPDATE_FAIL,
    LOCK_STAT_START_MISS, // 目标 futex 调用退出时缺少起点的次数。
    LOCK_STAT_DELETE_FAIL,
    LOCK_STAT_RINGBUF_DROP,
    LOCK_STAT_BAD_TIMESTAMP,
    LOCK_STAT_THREAD_EXIT_CLEANUP, // 线程退出时发现遗留起点的次数。
    LOCK_STAT_MAX,
};

#endif
