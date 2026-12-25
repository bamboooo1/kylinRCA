#ifndef KYLINRCA_SYSCALL_COLLECTOR_H
#define KYLINRCA_SYSCALL_COLLECTOR_H

struct bpf_object;

// daemon 和突发专项共用。embedded 把 Lock 和 I/O 各让出的 128 KiB 留给高频系统调用。
constexpr unsigned syscall_ring_bytes(bool embedded) { return (embedded ? 512 : 256) * 1024; }

// daemon 和 PID 测试在加载后、挂载前调用，向探针写入采集进程所在的 PID 命名空间。
// 读取命名空间或写表失败时返回 false，由调用方结束启动。
bool configure_syscall_namespace(bpf_object* object);

#endif
