# Syscall PID 命名空间修复与验证

## 问题与修改

同一进程的 `getpid()` 返回 `793858`，旧探针事件却输出 `21722`。这两个编号分别来自采集程序所在的 PID 命名空间和内核的初始 PID 命名空间，不能直接比较。旧的 tracer 自过滤和用户态进程存活检查也会因此受到影响。

用户态现在通过 `/proc/self/ns/pid` 获取当前命名空间的 inode，并在挂载前写入 `namespace_config[0]`。BPF 通过任务的 PID 信息查找该命名空间里的 PID、TID，进入调用时一起保存，退出时写入事件。对采集程序不可见的任务不输出事件；配置缺失时也不退回输出内核编号。部署时 `/proc` 必须与采集程序所在的 PID 命名空间匹配。

`config_map[0]` 仍保存用户态 `getpid()` 的结果，自过滤改用转换后的进程 PID 比较，因此整个采集进程的线程都会被排除。`start_map` 内部仍使用原始内核 `pid_tgid` 配对。共享事件结构和 JSON 格式保持不变。`SyscallAnalyzer` 无须转换编号，直接使用事件 PID 做统计和 `kill(pid, 0)` 存活检查。

## 构建及非特权检查

在工程根目录执行：

```bash
cmake -S . -B build
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

`syscall_analyzer` 检查统计结果，并验证真实存活进程被保留、已退出子进程被清理。CTest 不加载 BPF，不能替代下面的实采验证。

## PID、TID 和自过滤实采

```bash
sudo ./build/kylinrca_syscall_pid_test
```

测试使用与 daemon 相同的 `syscall.bpf.o` 和命名空间配置函数，需要 BPF 加载权限。第一阶段临时允许采集自身，由工作线程各调用三次 `getpid` 和 `gettid`，依据返回值及调用时间范围找到对应事件，核对事件 PID、TID。第二阶段排除自身，确认六次工作线程调用均不出现，同时另一个进程的两次调用仍能正常采到。

成功时打印：

```text
[SYSCALL PID] identity=PASS matched_calls=6
[SYSCALL PID] self_filter=PASS excluded_calls=6 child_calls=2
```

任何编号不符、预期事件缺失、自过滤失败或子进程未被采集，都会以非零状态退出。不要继续使用旧的 `/tmp/kylinrca-syscall-idcheck` 二进制：它没有配置新增的命名空间 Map。

## 通过 daemon 核对真实读写统计

用临时配置只启用 Syscall，在终端一启动 daemon：

```bash
run=$(mktemp -d /tmp/kylinrca-syscall.XXXXXX)
printf 'socket_path=%s/daemon.sock
enable_syscall=true
enable_cpu=false
enable_lock=false
enable_io=false
' "$run" > "$run/daemon.conf"
echo "$run"
sudo ./build/kylinrcad --config "$run/daemon.conf"
```

看到 Ready 后，在终端二运行读写负载，并记下输出的 PID：

```bash
python3 -c '
import os
r, w = os.pipe()
print(os.getpid(), flush=True)
for _ in range(100):
    os.write(w, b"x")
    assert os.read(r, 1) == b"x"
input("请在另一终端查询报告，再按回车退出。")
'
```

保持负载存活。在终端三把路径和 PID 替换为本轮实际值，查询累计统计：

```bash
sudo ./build/kylinrca_client --socket /tmp/kylinrca-syscall.XXXXXX/daemon.sock report |
  jq --argjson pid 12345 '.data.syscall.processes[] | select(.pid == $pid)'
```

该 PID 的 `read`、`write` 次数应各不少于 100，且二者 `error_count` 为零。
查询完成后结束负载，在终端一按 Ctrl+C，确认 daemon 退出并清理 Socket。
自动核心实采由 `scripts/check_daemon.py --suite pi-core` 负责，同时调用 PID 专项测试。
