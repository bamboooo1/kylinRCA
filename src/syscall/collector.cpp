#include "syscall/collector.h"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sys/stat.h>

bool configure_syscall_namespace(bpf_object* object)
{
    // 探针用这个 inode 找到采集进程可见的 PID 和 TID，供用户态归因和自过滤使用。
    struct stat info {};
    if (stat("/proc/self/ns/pid", &info) != 0)
        return false;
    bpf_map* map = bpf_object__find_map_by_name(object, "namespace_config");
    if (!map)
        return false;
    const __u32 key = 0;
    const __u64 inode = info.st_ino;
    return bpf_map_update_elem(bpf_map__fd(map), &key, &inode, BPF_ANY) == 0;
}
