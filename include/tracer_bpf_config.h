#ifndef KYLINRCA_TRACER_BPF_CONFIG_H
#define KYLINRCA_TRACER_BPF_CONFIG_H

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <unistd.h>

// 挂载前写入采集进程 PID；身份专项可传 0，临时允许采到自身。
inline bool configure_tracer_pid(bpf_object* object, __u32 pid = getpid())
{
    const int fd = bpf_object__find_map_fd_by_name(object, "config_map");
    const __u32 key = 0;
    return fd >= 0 && bpf_map_update_elem(fd, &key, &pid, BPF_ANY) == 0;
}

#endif
