#ifndef KYLINRCA_BPF_ABI_IO_H
#define KYLINRCA_BPF_ABI_IO_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

/* 用户态写入 io_config 的设备条件，探针在请求下发时检查主、次设备号。 */
struct kylinrca_io_config {
    __u32 filter_device;
    __u32 major;
    __u32 minor;
};

/* 探针按编号更新 io_stats，用户态按同一组键汇总各 CPU 的计数。 */
enum kylinrca_io_stat {
    IO_STAT_ISSUE = 0,
    IO_STAT_COMPLETE,
    IO_STAT_PARTIAL,
    IO_STAT_REQUEUE,
    IO_STAT_UNMATCHED,
    IO_STAT_MAP_UPDATE_FAIL,
    IO_STAT_MAP_DELETE_FAIL,
    IO_STAT_RINGBUF_DROP,
    IO_STAT_BAD_TIMESTAMP,
    IO_STAT_READ_FAIL,
    IO_STAT_EMITTED,
    IO_STAT_REISSUE,
    IO_STAT_MAX,
};

/* 探针和用户态共用 io_lifecycle_stats 的键。最大重排次数取各 CPU 的最大值，其余计数求和。 */
enum io_lifecycle_stat {
    IO_LIFE_REQUEUED_COMPLETED = 0, // 经历过重排且已完成的请求数。
    IO_LIFE_COMPLETED_REQUEUES, // 已完成请求累计的重排次数。
    IO_LIFE_MAX_REQUEUES, // 已完成请求中单个请求的最多重排次数。
    IO_LIFE_UNEXPECTED_REISSUE, // 未观察到重排便再次下发的次数。
    IO_LIFE_RELEASE_CLEANUP, // 请求释放时清理的遗留记录数。
    IO_LIFE_MAX,
};

#endif
