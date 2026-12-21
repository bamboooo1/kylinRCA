# W6 停机验收（#61）

主线程负责退出顺序，见[线程所有权与停机](../../design.md#线程所有权与停机)。服务配置使用
SIGTERM，`TimeoutStopSec=15s`。专项直接启动构建目录的子进程，使用独立配置和同一个测试
Socket，不操作已安装的服务。每轮只向本次创建的进程发信号。

## 普通用户复测

在仓库根目录按 [README](../../README.md#构建) 准备好构建依赖和 `vmlinux.h` 后执行。

```bash
cmake -S . -B build/shutdown -DKYLINRCA_CORE_ONLY=OFF
cmake --build build/shutdown -j4
ctest --test-dir build/shutdown --output-on-failure
cmake -S . -B build/shutdown-core -DKYLINRCA_CORE_ONLY=ON
cmake --build build/shutdown-core -j4
ctest --test-dir build/shutdown-core --output-on-failure
```

只复跑 daemon 与资源线程用例时可用以下命令。找到 Python 时 CMake 注册 `daemon_integration`，
其中会调用 fixture 自检。缺少 Python 时仅注册 `daemon_pipeline`，无法覆盖真实进程和客户端用例。

```bash
ctest --test-dir build/shutdown -R '^(daemon_integration|daemon_pipeline|resource_monitor)$' --output-on-failure
python3 -B scripts/check_memory.py --build build/shutdown --sigint
python3 -B scripts/check_memory.py --build build/shutdown
```

- fixture 在三个告警窗和一个恢复窗后，按 Syscall、CPU、Lock、I/O 各投递 1024 条事件，
  投递 final tick 并关闭队列后才启动正式 worker。检查累计消费量、尾窗明细和末行报告。
  1024 次失败调用不新建 Syscall 诊断，I/O 恢复计数仍为 1，Memory 没有新增样本。
- 通过 8 MiB 报告让 Socket 接待线程处于发送等待。客户端窥看首字节后暂停读取，要求
  fixture 在 0.8 秒内停止，客户端读到截断数据和 EOF。另用 `/dev/full` 验证真实 daemon
  最终报告写入失败时清理入口并返回 1。
- 真实 Memory 单模块用例把采样和窗口都设为 60 秒，在首个期限前触发退出。
  另行执行的 `check_memory.py` 会实际采样，验证带负载告警、恢复和退出。
- `test_shutdown_with_stderr_pipe` 将 stdout 接到普通文件，启用资源采样，等到 `Ready` 后
  分别关闭 stderr 读端、填满管道并暂停读取、保持正常读取。每种情况各发一次 SIGINT 和 SIGTERM，
  要求 3 秒内退出且返回 0、Socket 已删除、末行是唯一最终报告。正常管道还须收到一次 `Stopping`。
  父进程保留的写端应维持阻塞模式。
- `resource_monitor` 暂停读取 stdout，等资源记录显示 8 个普通 tick 槽已满再发 SIGTERM。
  读端仍暂停时要求 Socket 已删除、资源文件已关闭，进程仅剩主线程与 worker。
  跨过下次资源采样期限后再发 SIGINT 并恢复读取，要求资源文件不再增长、报告连续且只结算一次。
  另一次关闭读端，要求进程记录报告写入错误并返回 1。

## 完整构建的实采

需要 BTF、加载四类探针的权限及 `bpftool`。专项复用 Pi 轻量负载，不创建 loop 设备。
`--suite all` 也会执行这组检查。

```bash
sudo python3 -B scripts/check_daemon.py --build build/shutdown --suite shutdown
```

下表各执行 SIGINT、SIGTERM 一次，共 14 次正常停机。前 8 次也由非特权回归执行。

| 场景 | 何时停止 | 重点检查 |
| --- | --- | --- |
| `idle` | 仅 Memory，尚未开始采样 | worker 能回收，尾窗无补采。另测普通文件和活跃 Socket 冲突，失败实例返回 1，日志指出路径，原文件或服务保持可用 |
| `resource` | 同 idle，开启资源监控并等首样写完 | 资源线程无需等满 60 秒即可退出，无额外采样 |
| `partial` | 接入客户端后只收到 `sta` | 连接结束且没有响应正文 |
| `repeat` | 半条命令期间发出首个信号，观察到 `Stopping` 后追加同种及另一种信号 | 只结算一次 |
| `core` | Syscall 和 CPU 事件均增长，写入进程已进入报告 | 发信号时两个负载仍在运行，最终报告保留写入进程 |
| `full` | 五模块开启，使用与 core 相同的受控负载 | 另核对最终 `io_health.received` 和 `probe.emitted` 相同 |
| `slow` | 核心采集期间请求真实报告，窥看首字节后暂停读取 | 客户端随服务结束。真实报告可能放得进发送缓冲区，持续阻塞由 8 MiB 用例验证 |

`resource`、`repeat`、`full`、`slow` 开启 60 秒资源监控。核对首样 PID 和启动时间、
停机前 4 个线程、停机后资源文件仍为原来的一条记录。其余场景要求只有 3 个线程且无资源文件。
所有场景要求最终 `queue_dropped`、跨窗暂存深度和容量丢弃数均为 0。

以脚本打印的验收目录为准。根目录 `environment.json` 记录提交、工作区及内核，
`results.json` 汇总结果。每轮配置、日志、标准输出和细项在 `shutdown/<场景>-<信号>/`。
失败时先查看该目录的 `results.json`、`daemon.log` 和冲突用例的 `collision.log`。

正常退出要求从首个信号到进程回收小于 15 秒，退出码 0，未强杀。逐行解析 `daemon.json`，
快照编号连续，末行是唯一的 `final=true`。发信号前记录线程、FD 数和本实例 FD 对应的 BPF
程序 ID，停机后核对线程消失、程序释放、Socket 删除及路径锁可重新获得。锁文件保留复用。
负载进程由本轮脚本回收。每次重启都检查 `status.data.pid` 与新子进程一致。

## 临时 systemd 服务

使用独占目录和随机单元名，复用 [服务配置](../../packaging/kylinrcad.service) 的停止信号、
超时时间和重启策略。两代实例共用 Socket 和追加输出路径，日志留在临时单元对应的默认 journal。
脚本只操作自己创建的单元。普通用户使用用户服务和 Memory，系统级另启 Syscall、CPU 并核对 BPF 程序释放。

```bash
python3 -B scripts/check_shutdown_service.py --build build/shutdown
sudo python3 -B scripts/check_shutdown_service.py --build build/shutdown
```

每轮首窗发布后核对 MainPID，依次执行 restart 和 stop。检查旧线程消失、新实例可查询、
两轮均在 15 秒内结束、每轮各有一个资源样本和一份最终报告。查看输出目录的 `exits.log`
核对 systemd 的 SERVICE_RESULT、EXIT_CODE、EXIT_STATUS，查看 `journal.log` 排查超时或强杀。
restart 耗时含 systemctl 命令开销，不含新进程发布首窗的等待。

## 合入 #71 后的 WSL 联调

### PR #72 日志管道回归

2026-12-21 在 WSL2 x86_64 复现。提交 `67e0cdd` 在 stderr 读端关闭时因 SIGPIPE 终止，
在管道写满时等待超过 15 秒，两种情况都未清理 Socket 或输出最终报告。修复后双信号下的
正常、断开、写满共 6 个组合全部通过。另将管道在启动前填满，等首窗报告写出再排空日志管道，
两种信号下均恢复输出 `Stopping`。用户级临时 systemd 单元 restart 和 stop 均以 0 退出。

### 资源采样与停机

2026-12-20 至 21 日，WSL2 x86_64，基于合并提交 `9de5731` 的开发工作区。
完整构建 `build/shutdown-71` 和 Core-only 构建 `build/shutdown-71-core` 的 CTest 均通过 31/31。
非特权矩阵额外复跑 8/8，记录位于 `build/shutdown-71/matrix-mlzxj9qx/`。每次退出码 0，
无强杀，末行是唯一最终报告，线程、Socket 和路径锁均已清理或释放。

| 场景 | SIGINT（ms） | SIGTERM（ms） | 各轮资源样本数 |
| --- | ---: | ---: | ---: |
| 空闲 | 114.063 | 114.179 | 0 |
| 资源线程长周期等待 | 114.244 | 114.209 | 1 |
| 半条命令 | 113.709 | 114.112 | 0 |
| 重复信号 | 114.931 | 115.240 | 1 |

按 [GDB 复现步骤](../module_configuration.md#资源采样线程停机复现) 在 Debug 构建用 SIGTERM 分别验证。
PID 254226 停在 `wait_until`，主线程通知前 `stopping_` 已为真。PID 43117 的资源线程停在
读取进程 stat 的 `getline`，Socket 已清理，主线程停在 `std::thread::join`。恢复读取后完成当前样本。
两次都在关闭资源文件前确认只剩主线程和 worker，均正常退出，资源文件各一条，最终报告各一份。
调试记录位于 `build/shutdown-71/` 下的 `wait-8762t_br/` 和 `read-3dnd2kfu/`，断点耗时不计入性能验收。

用户级 systemd 复跑时，PID 254705 的 restart 耗时 121.947 ms，PID 254734 的 stop 耗时 119.483 ms。
两次均为 `success exited 0`，无超时强杀。每代各输出两份报告，只有末行是最终报告。
本机记录位于 `/tmp/krca61-tl_e0rdw/`。

另行保持管道读端打开且始终不读。8 个普通 tick 槽满时发 SIGTERM，约 12.108 秒后进程记录
`Cannot write daemon reports` 并返回 1。此项属于输出故障，不计入正常停机通过数。

### 2026-12-21 完整构建验收

以下三项使用 `build/shutdown-71`。查看[联调记录](records/integration.json)可核对各轮信号、
触发时刻、耗时、线程数、BPF 程序 ID、退出状态和 I/O 事件计数。保留合入前记录供对照。

```bash
sudo python3 -B scripts/check_daemon.py --build build/shutdown-71 --suite shutdown
sudo python3 -B scripts/check_shutdown_service.py --build build/shutdown-71
sudo python3 -B scripts/check_daemon.py --build build/shutdown-71 --suite io --repeat 1
```

**停机专项通过 14/14**。14 个进程均以 0 退出，无强杀、无残留线程和 Socket，路径锁均可重新取得。
逐行复核 22 份报告，每个进程只有末行标记为最终报告。普通事件队列丢弃数和跨窗容量丢弃数均为 0，
最终跨窗暂存深度均为 0。8 次开启资源监控的进程各写出一条记录。6 次带探针停机共释放 50 个不同的 BPF 程序。

| 场景 | SIGINT（ms） | SIGTERM（ms） | 每轮报告数 | 每轮资源样本数 |
| --- | ---: | ---: | ---: | ---: |
| 空闲 | 114.212 | 114.173 | 1 | 0 |
| 资源线程长周期等待 | 114.330 | 114.351 | 1 | 1 |
| 半条命令 | 114.062 | 114.308 | 1 | 0 |
| 重复信号 | 115.675 | 115.686 | 1 | 1 |
| Syscall 和 CPU | 314.263 | 314.206 | 2 | 0 |
| 五模块 | 514.851 | 716.124 | 3 | 1 |
| 慢读 | 314.936 | 264.713 | 2 | 1 |

两次五模块首窗分别暂存 12、25 条跨窗事件，下一窗均降至 0。Memory 首窗各有两个样本，后两窗无补采。
最终 I/O 接收量分别为 4、0，与探针上报量一致。原始记录位于
`/tmp/kylinrca-daemon-validation/run-1797829055684991303/`。

**系统级临时服务** `krca61-mrv92tu8.service` 启用 Memory、CPU、Syscall 和资源监控。
restart 耗时 311.952 ms，PID 从 256340 变为 256351，随后 stop 耗时 286.748 ms。
每代均有 4 个线程、6 个 BPF 程序，退出码为 0，输出两份报告，其中一份为最终报告。
脚本确认旧线程和程序均已释放。系统 journal 两次记录正常停止，未见超时或强杀。
本机记录位于 `/tmp/krca61-mrv92tu8/`。安装版服务仍需在 #65 树莓派 ARM64 验收时复核。

**五模块 I/O 共存**使用临时 loop 设备 `7:0`，在负载结束且告警恢复后发送 SIGTERM。
219 次 Socket 查询，16 个整窗和一个约 716 ms 的尾窗，只有末行标记为最终报告。
用 [I/O 校验函数](../../scripts/io_validation.py) 回放后，`issue`、`complete`、`emitted`、
`received` 和逐窗样本之和均为 81,347，合计 10,652,639,232 字节。跨窗暂存峰值 4,403 条，
最终深度、队列丢弃、跨窗容量丢弃、RingBuffer 丢弃和迟到事件均为 0。进程正常退出，loop 设备关联和镜像已清理。

`unmatched=163` 表示完成通知找不到开始记录。[探针](../../bpf/io.bpf.c) 在下发阶段过滤设备，
其他设备或挂载前已有的请求也可能产生这样的完成通知。现有记录无法逐条归因。
已上报的 81,347 条事件全部计入窗口。原始记录位于
`/tmp/kylinrca-daemon-validation/run-1797829081539223384/io-01/`。

## 合入 #71 前的 WSL 开发验收

2026-12-20，WSL2 x86_64，内核 `6.18.58.1-microsoft-standard-WSL2`，基于 `f29c170`
的开发工作区。完整构建和 Core-only 的 CTest 均通过 28/28，分别包含 44 个 Python daemon 用例。
两种信号的 Memory 实采均通过，各输出 6 份报告，停机耗时均为 114 ms。

对同一完整构建额外运行 10 轮非特权矩阵，以下耗时包含父进程等待回收的开销。

| 场景 | 正常退出 | 停机耗时范围 |
| --- | --- | --- |
| 空闲 | 20/20 | 113.8–114.4 ms |
| 半条命令 | 20/20 | 113.8–114.4 ms |
| 重复信号 | 20/20 | 114.9–116.0 ms |

60 次均无强杀、无遗留线程和 Socket，文件锁已释放，最终报告各一份。本机原始记录位于
`build/shutdown/stress-1797754285196255020/`。

### 完整构建停机专项

同一开发工作区的 `--suite shutdown` 通过 **12/12**。最慢一次是五模块 SIGTERM，
耗时 565.197 ms。12 个实例均以 0 退出，无强杀，无遗留线程或 Socket，路径锁均可重新取得。
每个实例仅输出一份标记为 `final=true` 的报告，且位于末行。另两次受控启动冲突均以 1 退出，
普通文件内容和原服务查询均正常。

| 场景 | SIGINT（ms） | SIGTERM（ms） | 每轮报告总数 | 每轮释放的 BPF 程序数 |
| --- | ---: | ---: | ---: | ---: |
| 空闲 | 113.989 | 113.855 | 1 | 0 |
| 半条命令 | 114.150 | 114.209 | 1 | 0 |
| 重复信号 | 115.817 | 115.595 | 1 | 0 |
| Syscall 和 CPU | 314.224 | 314.219 | 2 | 6 |
| 五模块 | 564.892 | 565.197 | 3 | 13 |
| 慢读 | 314.277 | 264.045 | 2 | 6 |

6 次带探针停机共核对 50 个不同的程序 ID，进程退出后均已释放。两次五模块停机前可查询的
快照编号均为 1。收尾期间跨过下一条 500 ms 边界，worker 补齐第 2 个整窗后发布尾窗。
写入负载的累计系统调用次数分别为 1110 → 1381 → 1381 和 1036 → 1295 → 1295。
两次的三份报告均只在首窗包含 2 个 Memory 样本，后两窗无补采。

本轮写入目标是 `/dev/null`，两次五模块最终 `received` 和 `emitted` 均为 0。
非零积压量由 fixture 验证，真实块事件数量由下方的五模块共存实采核对。

[逐场景记录](records/results.json) 汇总了本轮环境、信号、资源、退出状态和报告计数。
`writer_syscalls_by_snapshot` 按报告顺序统计写入负载 PID 的累计调用次数。
`workload_exits` 中的 -15 表示脚本在 daemon 退出后向测试负载发送 SIGTERM。
本机原始记录位于 `/tmp/kylinrca-daemon-validation/run-1797754495488649040/`。

### 五模块共存与最终 I/O 计数

同一工作区于 2026-12-20 运行以下命令，使用临时 loop 设备 `7:0`，五模块全部启用。
脚本在 fio 等负载结束并观察告警恢复后发送 SIGTERM。本轮验证的是非零累计计数在停机后完整保留，
未覆盖 fio 仍在写入时发信号的情况。

```bash
sudo python3 -B scripts/check_daemon.py --build build/shutdown --suite io --repeat 1
```

| 核对项 | 实测结果 |
| --- | --- |
| 请求与事件 | `issue`、`complete`、`emitted`、`received`、逐窗样本数之和均为 119,257 |
| 设备读写 | 读 84 次，写 119,173 次，窗口合计与最终计数均为 15,621,578,752 字节 |
| 健康计数 | 未完成、RingBuffer 丢弃、无效、迟到、容量丢弃及 Map 更新和删除失败均为 0 |
| 告警与恢复 | 第 5 窗确认 `IO_LATENCY`，第 8、9 窗恢复计数为 1、2，第 10 窗解除 |
| 退出与清理 | 219 次 Socket 查询，daemon 退出码 0，Socket 已移除，临时 loop 设备关联和镜像已清理 |

17 份连续报告包含 16 个 1 秒整窗和 1 个约 817 ms 的尾窗。仅末行标记为最终报告，
`completed_windows` 保持 16。尾窗没有 CPU 或 Memory 补采，Syscall 诊断沿用上一整窗的证据。

`unmatched=92` 表示完成通知到达时没有找到对应的开始记录。
[探针](../../bpf/io.bpf.c)在下发阶段按设备过滤，完成阶段仍可能收到其他设备或挂载前在途请求的通知。
现有记录不能逐条确定这 92 次的原因。已提交到 RingBuffer 的 119,257 条事件均已接收并计入窗口。

[I/O 复核记录](records/io.json) 提取了逐窗 I/O 数据、采样数、最终健康对象及校验所需的 fio 字段。
使用 [现有校验函数](../../scripts/io_validation.py) 分别回放原始报告和归档数据，结果一致。
本机原始记录位于 `/tmp/kylinrca-daemon-validation/run-1797754671276102217/io-01/`。
