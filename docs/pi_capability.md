# Raspberry Pi 兼容性与部署

## 当前部署与验收

W6 的 systemd 安装、配置重启、实采、卸载和独立场景归档见 [安装版服务验收](w6-pi/README.md)。下方核心部署脚本会启动自己的 daemon。

在目标 Pi 上使用 64 位 ARM 用户空间及带可读 BTF 的内核。应用依据目标内核的 BTF 完成 CO-RE 重定位。
确认安装 C++ 编译器、CMake、带 BPF 后端的 Clang、bpftool、pkg-config、libbpf 开发包和 Python 3。
历史 Pi 3 的原厂内核缺少 BTF，换用支持 BTF 的内核后才完成核心实采；下面的历史记录保留原始口径。

在 Pi 上检出要验收的提交，保持工作区干净，再以普通用户执行：

```bash
uname -m
getconf LONG_BIT
test -r /sys/kernel/btf/vmlinux
bash scripts/deploy_pi.sh
```

脚本通过 `build_arm64.sh --core-only` 调用 `gen_vmlinux.sh`，构建 `build/pi-deployment`，
运行 CTest，然后通过 sudo 执行 `check_daemon.py --suite pi-core`。它核对 Syscall 原生 PID/TID、自过滤、
CPU runtime、Socket 查询、退出及清理，输出验收目录。查看目录中的 `environment.json`、`results.json`
以及 `pi-core/` 原始记录。可按下列命令复用同一个构建目录调查失败项：

```bash
sudo python3 -B scripts/check_daemon.py --build build/pi-deployment --suite pi-core
```

Core-only 默认构建 Syscall、CPU 探针，并保留 Memory 用户态模块。手动启动时须显式关闭 Lock 和 I/O。
x86_64 上运行 `pi-core` 可验证核心构建的入口与协议。ARM64 结论须来自 Pi 上的原生构建与实采。
完整构建和查询说明见 [README](../README.md)。

## 历史能力预检与 W4 验收

以下章节保留对应内核、提交、构建步骤和实测结果。

## 1. 测试环境

- 设备型号：Raspberry Pi 3 Model B Plus Rev 1.3
- 操作系统：Debian GNU/Linux 13（trixie）
- 架构：aarch64
- 用户空间位数：64-bit
- Kernel：6.18.39+rpt-rpi-v8
- Hostname：kylinrca-pi3

## 2. BPF 内核能力

通过内核配置和运行时能力检查，确认当前树莓派内核具备基础 eBPF 支持。

已确认的能力包括：

- `CONFIG_BPF=y`
- `CONFIG_BPF_SYSCALL=y`
- `CONFIG_BPF_JIT=y`
- eBPF tracepoint 程序类型可用
- BPF Hash Map 可用
- BPF Ring Buffer Map 可用

运行时检查结果：

```text
eBPF program_type tracepoint is available
eBPF map_type hash is available
eBPF map_type ringbuf is available
```

### 结论

当前 Raspberry Pi 内核具备 KylinRCA 的 Syscall 和 CPU 数据采集路径所需的基础 eBPF 能力。

## 3. BTF 能力

当前系统不存在标准内核 BTF 文件：

```text
/sys/kernel/btf/vmlinux
```

运行时检查结果：

```text
[FAIL] Kernel BTF unavailable
```

同时，测试内核上也不存在：

```text
/sys/kernel/btf
```

因此，当前项目中的：

```text
scripts/gen_vmlinux.sh
```

无法直接通过目标 Raspberry Pi 内核生成：

```text
bpf/include/vmlinux.h
```

### 结论

当前 Raspberry Pi 内核不提供标准 Kernel BTF。

## 4. CO-RE 能力

当前 KylinRCA 的标准 CO-RE 工作流依赖目标内核提供：

```text
/sys/kernel/btf/vmlinux
```

由于当前测试的 Raspberry Pi 内核不提供 Kernel BTF，因此当前项目的标准 CO-RE 构建流程无法直接在该系统上使用。

需要注意：

**Kernel BTF 不可用，并不代表 eBPF 本身不可用。**

当前状态如下：

- eBPF 程序执行：支持
- tracepoint 挂载：支持
- 当前项目所需 BPF Map：支持
- 目标内核 BTF：不支持
- 当前 KylinRCA 标准 CO-RE 路径：无法直接使用

因此，后续 Raspberry Pi 部署需要提供明确的能力降级或 fallback 路径，而不能在 BTF 不存在时静默失败。

可考虑的 fallback 方向包括：

1. 如果能够获取与目标内核严格匹配的外部 BTF，则使用外部 BTF。
2. 使用启用了 BTF 的 Raspberry Pi 内核。
3. 为当前使用的 tracepoint 提供非 CO-RE / tracepoint ABI fallback。

Week 2 阶段的主要目标是确认能力边界，因此当前只记录这一限制，不在本阶段重新编译 Raspberry Pi 内核。

## 5. tracefs 与 Tracepoint 能力

当前系统已经挂载 tracefs：

```text
/sys/kernel/tracing
```

KylinRCA CPU 模块当前所需的 tracepoint 均存在：

```text
sched/sched_switch
sched/sched_wakeup
sched/sched_wakeup_new
```

KylinRCA Syscall 模块当前所需的 tracepoint 也存在：

```text
raw_syscalls/sys_enter
raw_syscalls/sys_exit
```

### 5.1 `sched_switch` 字段

当前内核中观测到：

```text
prev_pid    offset:24 size:4
prev_state  offset:32 size:8
next_pid    offset:56 size:4
```

这些字段与当前 `cpu.bpf.c` 中使用的数据字段一致。

### 5.2 `sched_wakeup` / `sched_wakeup_new` 字段

两个 tracepoint 中均存在：

```text
pid offset:24 size:4
```

这与当前 CPU BPF 程序中的：

```c
ctx->pid
```

访问方式相对应。

### 5.3 `raw_syscalls` 字段

`sys_enter` 中存在：

```text
id offset:8 size:8
```

`sys_exit` 中存在：

```text
id  offset:8  size:8
ret offset:16 size:8
```

这些字段与当前 `syscall.bpf.c` 中使用的数据字段一致。

需要注意：

以上 offset 仅代表当前测试内核：

```text
6.18.39+rpt-rpi-v8
```

的实际观测结果，不能认为这些偏移在所有 Linux Kernel 上都固定不变。

## 6. 开发工具链

当前 Raspberry Pi 已安装并确认可用：

```text
bpftool v7.7.0
clang 19.1.7
libbpf-dev 1.5.0
cmake 3.31.6
```

Clang 已包含 BPF backend：

```text
bpf - BPF (host endian)
```

因此，当前 Raspberry Pi 已具备本地编译 eBPF 字节码所需的基础工具链。

## 7. 当前 KylinRCA 兼容性

### 当前已具备

- ARM64 用户空间构建环境
- Clang BPF backend
- libbpf 用户空间开发库
- BPF tracepoint 程序类型
- BPF Hash Map
- BPF Ring Buffer
- `sched_switch`
- `sched_wakeup`
- `sched_wakeup_new`
- `raw_syscalls/sys_enter`
- `raw_syscalls/sys_exit`

### 当前缺失

- `/sys/kernel/btf/vmlinux`
- 基于目标内核 BTF 生成的 `vmlinux.h`
- 当前标准 CO-RE 构建流程的直接可用性

因此，当前 Raspberry Pi 已经具备 KylinRCA 所需的大部分基础 eBPF 能力，但在完整 ARM64 部署之前，仍需要解决 BTF / CO-RE fallback 问题。

## 8. Week 2 结论

Raspberry Pi 3 ARM64 可以作为 KylinRCA 的嵌入式部署平台继续推进。

当前已经确认：

- eBPF 基础能力可用
- tracepoint 程序类型可用
- Hash Map 可用
- Ring Buffer 可用
- CPU 模块所需 tracepoint 可用
- Syscall 模块所需 tracepoint 可用
- ARM64 本地编译工具链可用

Week 2 能力预检发现的主要兼容性问题是：

```text
/sys/kernel/btf/vmlinux
```

不存在。

这会阻塞当前基于目标内核 BTF 生成 `vmlinux.h` 的标准 CO-RE 流程，但不会阻塞底层 eBPF 与 tracepoint 能力。

后续 ARM64 部署阶段需要显式加入 BTF / CO-RE 能力检测与 fallback 方案，确保当目标系统缺少 BTF 时，程序能够给出明确提示或采用兼容路径，而不是静默失败。

## W4 Issue #42：ARM64 daemon 与 CLI 验收

原厂内核 `6.18.39+rpt-rpi-v8` 未导出 `/sys/kernel/btf/vmlinux`，构建配置为 `CONFIG_DEBUG_INFO_NONE=y`。匹配的 `rpi-v8-dbg` 包有符号表，但无 DWARF 类型信息及 `.BTF` 段，实测 `pahole` 无法生成外部 BTF。

内核在 Ubuntu WSL 上交叉编译。源码固定为 Raspberry Pi 的 `stable_20261103`（提交 `0b41724521c9adf5399409d02aece6c1df0a4432`）。以原内核配置为基线，启用 `CONFIG_DEBUG_INFO_DWARF5=y`、`CONFIG_DEBUG_INFO_BTF=y`，用 `ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-` 构建镜像、模块和设备树。测试机的候选内核 `6.18.60-v8-kylinrca-btf+` 使用同版本的模块和 initramfs，并通过已配置的 `tryboot.txt` 用 `sudo reboot '0 tryboot'` 一次启动。普通重启仍使用原厂内核。其他设备需要先部署适配硬件的 BTF 内核及配套启动文件。

应用在 Pi 上原生构建，要求 64 位用户空间、带 BPF 后端的 Clang、CMake、bpftool、pkg-config 和本机 libbpf 开发包。脚本从运行内核的 BTF 生成 `vmlinux.h`，缺少可读 BTF 时以退出码 2 提示启动支持 BTF 的内核。CMake 在 ARM64 使用 `__TARGET_ARCH_arm64`，在 x86_64 使用 `__TARGET_ARCH_x86`。BPF 对象为 BPF 字节码，daemon 和 CLI 为目标机的 ELF。CO-RE 依据目标内核 BTF 完成字段重定位。已知系统调用名称使用本机 `<sys/syscall.h>` 中的 `SYS_*` 常量，未收录编号显示 `unknown`。本次覆盖原生 ARM64 调用 ABI，32 位兼容进程的调用编号未单独验证。

默认构建四个探针。只验收 Syscall 和 CPU 时，在仓库根目录执行：

~~~bash
bash scripts/build_arm64.sh --core-only
ctest --test-dir build --output-on-failure

work=$(mktemp -d)
printf 'enable_lock=false\nenable_io=false\nsocket_path=%s\n' "$work/kylinrca.sock" > "$work/core.conf"
printf '%s\n' "$work/kylinrca.sock"
sudo ./build/kylinrcad --config "$work/core.conf"
~~~

在另一个终端用 `sudo ./build/kylinrca_client --socket <上面打印的路径> status` 查询，再用 `top`、`report` 检查快照。运行 `sudo ./build/kylinrca_syscall_pid_test` 可核对原生调用编号、PID/TID 和自过滤。核心构建若配置启用了省略的模块，daemon 会在挂载前指出需要关闭的开关。探针绝对路径由 CMake 从实际构建目录传给可执行文件。需要四个探针时，重新执行默认构建。

2026-11-29 在 `main` 基线 `35b2ef9` 加本次修复上完成技术验收：

- Pi 3 Model B+，`aarch64`、64 位用户空间，运行 `6.18.60-v8-kylinrca-btf+`，运行内核 BTF 约 5.1 MiB。Clang 19.1.7、bpftool 7.7.0、libbpf 开发包 1.5.0。
- ARM64 核心构建只生成 `syscall.bpf.o` 和 `cpu.bpf.o`。用 `file` 确认 daemon、CLI 均为 AArch64 ELF，CTest **20/20** 通过。
- daemon 从 `/tmp` 启动，成功加载并挂载 Syscall、CPU 探针。CLI 三个查询均成功，四个窗口内消费 14,188 条 Syscall 和 1,211 条 CPU 事件，退出后清理了 Socket。独立 Syscall 实测通过编号、身份和自过滤检查。
- 启用核心构建中省略的 Lock 或 I/O 时，启动会报错并指出对应配置项。在独立挂载命名空间隐藏 BTF 后重新执行构建，脚本输出缺失的路径和内核版本，返回退出码 2。
- Ubuntu x86_64 默认构建 CTest **23/23**，核心构建 CTest **20/20**。当前轮次覆盖统一 daemon 的核心采集和查询，树莓派默认内核及长期运行未纳入此次验证。

技术验收日志位于本地 `build/issue42-evidence/`，实机工作目录为 `~/pi-btf-work/issue42-main-35b2ef9/`。Issue 要求的 A 方 Review 由队友独立完成。

## W4 Issue #43：Pi 首次部署和实采

本流程复用 #42 的 ARM64 原生构建和已部署的 BTF 内核。验收从 Git 提交检出源码，在 Pi 上生成 `vmlinux.h`、编译 daemon 与 CLI，并以短时 Python 负载验证 Syscall 和 CPU。验收进程退出后会清理本轮 Socket。

### 设备和连接

使用 64 位 ARM 用户空间及可读的 `/sys/kernel/btf/vmlinux`。本次设备是 Raspberry Pi 3 Model B+，运行 `6.18.60-v8-kylinrca-btf+`。使用已配置候选内核的测试机时，如普通重启回到了旧内核，按 #42 的步骤试启动并重新 SSH 登录。在 Debian 13 上准备 Git、Bash、Python 3、C/C++ 编译器、CMake、Clang、bpftool、pkg-config 和 libbpf 开发包。核心验收的两个负载由 Python 标准库执行。

先让 Pi 和电脑连接同一个手机热点。Pi 终端执行：

~~~bash
sudo nmcli --ask device wifi connect "手机热点名称"
hostname -I
~~~

电脑终端执行 `ssh bamboooo@192.168.43.10`。地址以 Pi 上 `hostname -I` 的实际输出为准。

### 同步与启动

分支已推送时，可以在 Pi 上直接用 Git 检出：

~~~bash
git clone --branch feat/pi-first-deployment https://github.com/bamboooo1/kylinRCA.git kylinrca-pi
cd kylinrca-pi
~~~

如果分支尚未推送，先在电脑仓库根目录打包分支提交，通过 SCP 传输。在本次验收中使用了这种方式：

~~~bash
mkdir -p build
git bundle create build/pi-first-deployment.bundle feat/pi-first-deployment
scp build/pi-first-deployment.bundle bamboooo@192.168.43.10:~/
~~~

在 Pi 上检出 bundle：

~~~bash
git clone --branch feat/pi-first-deployment ~/pi-first-deployment.bundle kylinrca-pi
cd kylinrca-pi
~~~

以上两种同步方式任选一种。从检出的 Pi 仓库根目录，以普通用户执行：

~~~bash
git rev-parse HEAD
uname -r
test -r /sys/kernel/btf/vmlinux
bash scripts/deploy_pi.sh
~~~

脚本先构建 `build/pi-deployment` 并运行 CTest，再通过 sudo 调用已有的 `check_daemon.py --suite pi-core`。该场景用临时配置启动 `kylinrcad`，通过实际的 `kylinrca_client` 向 Unix Socket 发送 `status`、`top`、`report`。它同时检查：

- 独立探针收到的真实 Syscall 事件与测试进程的 PID、线程 TID 和原生返回值一致，耗时大于零并且落在用户态包围调用的时间区间内。
- 统一 daemon 的累计报告包含目标进程写入 `/dev/null` 的次数及正的耗时。CPU 热点包含目标负载的 PID/TID、正的使用率和有效的 BPF 运行时间，CPU 报告包含真实采集的事件。
- Lock 与 I/O 在 `status` 中为 `false`，在 `top` 和 `report` 中为 `null`。完成后 daemon 正常退出并清理 Socket。

结果路径由脚本打印。根目录的 `environment.json` 记录检出 SHA 和内核，`results.json` 记录最终是否通过，`pi-core/` 包含启动配置、[CLI 查询日志](daemon_socket.md#验收查询日志)、原始 Syscall 事件和分场景汇总。失败时根据该目录中的日志排查。此流程用于首次部署验收，结束后不会留下 daemon 后台服务。

### 2026-11-29 实机结果

- 验收提交为 `42e1e4d0f465874ac56f0dc2e94aaff7ff9d3028`，通过 Git bundle 在 Pi 的新目录检出，验收时工作区干净。命令为 `JOBS=3 bash scripts/deploy_pi.sh`，退出码为 0。
- Pi 使用 `6.18.60-v8-kylinrca-btf+`，`aarch64`、64 位用户空间，libbpf 开发包为 1.5.0。原生核心构建 CTest **20/20** 通过。Ubuntu 默认构建 CTest **23/23** 通过。
- 一个原始 Syscall 样本的预期 PID/TID 与实际值均为 `3078/3079`，测得耗时 1,406 ns。CLI 的累计报告中，目标 `write` 的平均耗时为 2,515 ns，最大耗时为 10,937 ns。
- CLI 的 CPU 热点匹配测试线程，使用率约为 99.6%，有效 BPF 运行时间为 521,918,088 ns。两个完成的窗口内，daemon 共消费 4,226 条 Syscall 事件和 2,147 条 CPU 事件。
- 三个 CLI 查询全部通过，Lock、I/O 均显示为禁用，daemon 正常退出并清理了 Socket。原始日志归档于 Pi 的 `~/pi-btf-work/issue43-evidence.tar.gz`，构建与测试日志位于 `~/pi-btf-work/issue43-build-and-test.log`。

## W5 Issue #54：五类轻量验收

在已启动 BTF 内核的 Pi 上使用干净检出。核心构建覆盖 CPU、Syscall 和 Memory。
需要 Lock 和 I/O 时，以普通用户另建完整版本：

~~~bash
PATH=/usr/sbin:/sbin:$PATH BUILD_DIR="$PWD/build/pi-full" bash scripts/build_arm64.sh
ctest --test-dir build/pi-full --output-on-failure
sudo bash scenarios/run_all_scenarios.sh --build build/pi-full --output /tmp/kylinrca-five
sudo bash scenarios/lock.sh --build build/pi-full --lock-mode uncontended
~~~

逐项入口为 `cpu.sh`、`syscall.sh`、`memory.sh`、`lock.sh` 和 `io.sh`。
可向统一入口传入部分名称，例如 `run_all_scenarios.sh cpu syscall`，也可用 `--help`
查看参数范围。场景输出目录必须是新目录。仅运行 Memory 时可使用普通用户。

| 场景 | 本轮通过条件 | 负载限制 |
| --- | --- | --- |
| CPU | PID/TID 匹配、有效 runtime，统一报告出现该线程的 `CPU_HIGH_USAGE` | 单忙线程，默认 6 秒 |
| Syscall | 原始 PID/TID 和自过滤通过，目标 PID 的 `write` 有有效耗时，`close` 的失败突发诊断在停载后恢复 | 写 `/dev/null` 和受控失败调用，默认 6 秒 |
| Memory | RSS 匹配实际负载，系统 `MEMORY_PRESSURE` 告警与恢复均有新样本 | 默认分配 64 MiB，限制虚拟内存，运行前核对系统及 cgroup 余量 |
| Lock | 竞争 PID 和 futex 地址匹配统一报告，停载后恢复，无竞争对照不产生目标告警 | 默认 4 线程，主线程持锁 200 ms |
| I/O | 仅核对本轮 loop 设备的主次号、写入样本、P95、告警和恢复 | 默认 32 MiB 临时镜像，fio 速率 4 MiB/s，队列深度 4 |

测试规则随运行输出保存在各模块配置文件中。CPU 的阈值按逻辑核数推导，
Memory 的阈值由空闲样本和负载上限推导，I/O 默认测试阈值是 100 微秒。

CPU、Syscall、Lock 和 I/O 需要 BPF 权限。核心构建省略的 Lock 和 I/O 探针，
内核 I/O 跟踪点 BTF 签名不兼容，或缺少 fio、losetup、loop 设备时，结果记录为
`skipped` 并给出重跑条件。场景失败返回非零值，用户中断结束剩余场景并返回 130。
I/O 的临时镜像只在确认 loop 解除关联后删除。

最终复验应保留提交 SHA、BTF 校验和、构建测试日志、根目录 `results.json` 和各场景目录。
场景目录包含配置、CLI 查询、实际 PID/TID、负载起止时间和清理结果。验证失败路径可用
`cpu.sh --timeout 1` 触发总超时，再分别在等待 daemon 就绪和负载运行时发送中断。

### 2026-12-13 Issue #54 实机验收

验收提交为 e58727022e6f1f0e7f7b904a2c3651e40321302b。Pi 3 Model B+ 运行
6.18.60-v8-kylinrca-btf+，ARM64 完整构建和 WSL 核心构建的 CTest 均为 26/26。
Pi 上组合 pi-core、五类顺序实采、五个单项入口和无竞争对照均通过。
核心构建对 Lock 和 I/O 返回 skipped，并给出完整构建的重跑条件。
显式在核心构建中启用 Lock 时，daemon 返回 1，日志指出应设置 enable_lock=false。

| 场景 | 顺序运行中的证据 |
| --- | --- |
| CPU | PID/TID 5156/5156，98.58% 使用率，517350505 ns 的有效 runtime，确认 CPU_HIGH_USAGE |
| Syscall | PID 5299 的 584 次成功 write，目标 close 诊断窗口有 100 次失败，停载后告警恢复 |
| Memory | PID 5457 的 RSS 为 73828 KiB，64 MiB 负载触发系统 MEMORY_PRESSURE 后恢复 |
| Lock | PID 5514 的四个线程等待同一 futex 地址，命中 LOCK_CONTENTION 并恢复 |
| I/O | loop 设备 7:1 出现 IO_LATENCY 并恢复，结束后解除关联且镜像已删除 |

等待 Ready 时的超时和中断均纳入 CTest 回归。运行实际 CPU 负载期间制造的超时与 SIGINT
分别返回 1 和 130，记录的 daemon、负载均退出，本轮 Socket 均删除。首次 Lock 试跑
在 daemon 原始快照中已产生目标告警，但 CLI 漏掉了短快照。将场景的恢复观察设置为
三个窗口后，CLI 取到了原窗口的证据，并验证了地址和实际等待 TID。

原始证据位于 Pi 的 ~/issue54-pi-acceptance.dwQZ2D，含构建测试日志、套件及单项结果、
内核/BTF 校验和、命令、配置、原始 CLI 响应和清理证据。独立 Review 可按本节完整构建和
五类入口命令复测。
