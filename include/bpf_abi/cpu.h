#ifndef KYLINRCA_BPF_ABI_CPU_H
#define KYLINRCA_BPF_ABI_CPU_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* 用户态写入观测进程所在 PID 命名空间的 inode，供探针转换对外输出的 PID 和 TID。 */
struct cpu_namespace_config {
    __u64 inode;
};

/*
 * 探针整项替换运行时间读数，用户态一次取得同一份累计值和运行起点。
 * birth_ns 区分同一数字 TID 的不同生命周期，避免跨线程复用计算差值。
 */
struct cpu_runtime_value {
    __u32 reserved;
    __u32 pid;
    __u64 birth_ns;
    __u64 completed_ns;
    __u64 running_since_ns;
};

/* 探针按编号写入 cpu_stats，用户态按同一组编号读取。已有编号决定 Map 的键。 */
enum cpu_stat_key {
    CPU_STAT_WAKEUP_UPDATE_FAIL = 0,
    CPU_STAT_WAKEUP_MISS,
    CPU_STAT_ONCPU_UPDATE_FAIL,
    CPU_STAT_ONCPU_MISS,
    CPU_STAT_REQUEUE_UPDATE_FAIL,
    CPU_STAT_RINGBUF_DROP,
    CPU_STAT_DELETE_FAIL,
    CPU_STAT_BAD_RUNQUEUE_TIMESTAMP,
    CPU_STAT_BAD_ONCPU_TIMESTAMP,
    CPU_STAT_MAX,
};

#endif
