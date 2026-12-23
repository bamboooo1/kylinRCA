#ifndef KYLINRCA_BPF_ABI_SYSCALL_H
#define KYLINRCA_BPF_ABI_SYSCALL_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

// start_map 用内核 pid_tgid 配对。值中的 PID、TID 属于采集端命名空间，供上报和退出清理测试使用。
struct syscall_start {
    __u64 timestamp_ns;
    __s64 syscall_id;
    __u32 pid;
    __u32 tid;
};

#endif
