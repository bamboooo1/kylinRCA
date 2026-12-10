#ifndef KYLINRCA_LOCK_COLLECTOR_H
#define KYLINRCA_LOCK_COLLECTOR_H

#include <cstdint>

struct bpf_object;

// daemon 和独立工具在加载后、挂载前写入 PID 命名空间及 futex 参数。
// target_pid 为 0 时观察全部可见进程。读取命名空间或写表失败时返回 false，由调用方结束启动。
bool configure_lock_probe(bpf_object* object, std::uint32_t target_pid);

#endif
