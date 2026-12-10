# kylinRCA
Cross-architecture eBPF anomaly observability and root cause analysis agent for Linux

## Development Environment

KylinRCA is currently developed and tested on:

- Ubuntu 26.04 LTS
- WSL2 Linux Kernel 6.18+
- x86_64
- GCC 15+
- Clang/LLVM 21+
- CMake 3.16+
- bpftool 7+
- libbpf 1.6+

### 目录介绍
- src/：用户态核心代码，负责加载探针、处理事件、分析数据和输出结果。
- include/：头文件，定义接口和数据结构，部分由用户态与内核态共用。
- bpf/：运行在内核中的 eBPF 探针，负责采集系统调用、调度和锁等待等事件。
- scenarios/：制造实际场景，例如多个线程竞争同一把锁。
- tests/：检查模块或验证结果。
- scripts/：构建、环境准备和自动验收脚本，负责启动程序、收集并核对结果。

### Required packages

```bash
sudo apt install -y \
    git make cmake gcc g++ clang llvm \
    bpftool libbpf-dev libelf-dev zlib1g-dev pkg-config \
    python3 stress-ng fio util-linux
```

### Generate vmlinux.h

The eBPF programs use BTF/CO-RE.
Generate the kernel type header with:

```bash
./scripts/gen_vmlinux.sh
```
The generated file is: bpf/include/vmlinux.h

vmlinux.h is generated from the target kernel BTF and is therefore not committed to the repository.

### Build

Configure:
```bash
cmake -S . -B build
```

Build:
```bash
cmake --build build
```

## 统一采集进程

构建后启动 `kylinrcad`，默认同时挂载 Syscall、CPU、Lock、I/O 探针：

```bash
sudo ./build/kylinrcad > /tmp/kylinrcad.json
```

可用 `--config config/kylinrca.conf.example` 设置模块开关、公共窗口时长和日志等级。
至少启用一个采集模块。daemon 每次发布快照时向标准输出写一条 `daemon_report` JSON，
退出时最后一条的 `data.final` 为 `true`，`data.io_health` 保留退出时的 I/O 计数和探针状态。运行日志写标准错误。

看到 `[daemon] Ready` 后，可以在另一个终端用真实负载验证 Syscall、CPU、Lock 链路：

```bash
sh -c 'echo "Syscall PID=$$"; exec cat /proc/self/status >/dev/null'
stress-ng --cpu "$(nproc)" --timeout 12s &
./build/kylinrca_lock_test --scenario contention --threads 8 --auto
wait
```

等待几个窗口让告警恢复后，在 daemon 终端按 Ctrl+C。检查 Syscall 的目标
PID 统计、CPU 的热点与 runtime 有效性、Lock 的竞争 PID/地址及恢复。
SIGINT 和 SIGTERM 都会解除挂载、排空队列并等待分析线程退出。

I/O 直接由 IoAnalyzer 处理事件、推进窗口和结算尾窗，daemon 负责 JSON 输出与快照发布。
模块配置示例：

~~~bash
sudo ./build/kylinrcad --config config/kylinrca.conf.example \
  --cpu-config config/cpu.conf.example \
  --lock-config config/lock.conf.example \
  --io-config config/io.conf.example \
  --syscall-config config/syscall.conf.example \
  --memory-config config/memory.conf.example
~~~

模块配置文件均可省略，省略时使用各模块默认规则。
CPU、Lock 参数说明、校验规则及实测记录见
[模块配置与验证](docs/module_configuration.md)。

产品默认 P95 阈值保持 10ms。
check_daemon.py 覆盖 Socket、模块配置、五模块共存与开关模式：

~~~bash
sudo python3 scripts/check_daemon.py
# 单独复测 Socket、I/O 或开关：
sudo python3 scripts/check_daemon.py --suite socket
sudo python3 scripts/check_daemon.py --suite io --repeat 1
sudo python3 scripts/check_daemon.py --suite modes
~~~

脚本在新建的临时 loop 镜像上运行；100μs 仅为 loop 验收阈值。
数据路径、统一快照和历史实采记录见
[W4 I/O daemon 集成报告](docs/io_daemon_w4_report.md)。

### 查询运行中的 daemon

终端 1 启动 `kylinrcad`，等待日志显示 `[daemon] Ready`。

```bash
sudo ./build/kylinrcad > /tmp/kylinrcad.json
```

终端 2 运行以下查询。客户端只读取 daemon 已发布的快照。Socket 权限为 `0600`，
使用 `sudo` 启动 daemon 后，查询也使用 `sudo`。

```bash
sudo ./build/kylinrca_client status
sudo ./build/kylinrca_client top
sudo ./build/kylinrca_client report
sudo ./build/kylinrca_client report --format markdown
./build/kylinrca_client --help
```

`status` 显示模块开关、事件计数、采样可用性和已结算窗口数。I/O 累计计数及探针健康见 `data.io`。`top` 按模块列出最近窗口的起止时间、
排序指标和最多 10 个热点，责任对象分别用 PID 和系统调用编号、PID 和 TID、PID 和锁地址、
设备主次编号和进程 PID 标识。没有可用窗口的模块显示为 `null`。`report` 默认输出 JSON，
`data.diagnoses` 是五模块当前告警数组，恢复后撤下对应条目。模块明细提供 CPU 窗口指标、
Lock 等待统计、I/O 延迟统计和 Syscall 累计统计（`data.syscall.processes`）。
Markdown 直接输出可保存的文档，同一个 `snapshot_id` 的两种报告使用相同证据。失败信息写到标准错误，命令以非零状态退出。

公共配置设 `enable_memory=true` 可采集内存。Memory 在 `status` 显示采样状态，
在 `top` 按进程 RSS 排名，在统一报告里以系统为告警对象。
采样配置、规则和 Ubuntu 验证命令见 [Memory 查询与规则](docs/daemon_socket.md#memory-查询与规则)。

客户端默认连接 `/run/kylinrca/kylinrca.sock`。如果 daemon 的配置将 `socket_path`
设为 `/tmp/kylinrca-demo.sock`，终端 2 用相同路径查询。

```bash
sudo ./build/kylinrca_client --socket /tmp/kylinrca-demo.sock status
```

协议、字段、排序、路径清理和本地验收步骤见 [Socket 查询说明](docs/daemon_socket.md)。

## W3 四模块整合验收

Syscall、CPU、Lock、I/O 的早期运行步骤及实测证据见
[W3 四模块整合验收](docs/w3_integration_validation.md)。

2026-11-21 在最新 `main` 基线 `e694090` 完成 Debug 构建、CTest 18/18，
以及 Syscall、两种 CPU 压力、三轮 Lock 竞争与对照、三轮 fio/BPF 实采。
[本轮结果](docs/w3-integration/records/2026-11-21/summary.json)和原始记录已归档。
这轮按模块依次运行；双方已有互审记录，数据流讲解仍需双方确认。

## CPU、I/O 和 Lock 专项实采

统一验收入口启动正式 daemon 检查诊断与热点，并用同一套采集实现检查原始事件。

```bash
sudo python3 scripts/check_daemon.py --build build --suite cpu
sudo python3 scripts/check_daemon.py --build build --suite io --repeat 1
sudo python3 scripts/check_daemon.py --build build --suite io-probe
sudo python3 scripts/check_daemon.py --build build --suite lock
sudo python3 scripts/check_daemon.py --build build --suite memory
```

- `cpu` 核对两类调度事件、真实负载 PID/TID、BPF runtime 与 procfs 使用率误差，以及高占用、排队压力和恢复。
- `io` 用临时设备运行 fio，核对告警、恢复和真实多模块重叠。`io-probe` 单独核对设备过滤、原始身份、传输溢出与资源释放，需要 `bpftool`。
- `lock` 保留精确 futex 用例及 pthread 竞争和无竞争对照，逐条核对等待计时、地址和探针计数，再用正式分析路径核对窗口。
- `memory` 依次运行独立和五模块共存验证。

模块口径、字段及日志保存位置见 [daemon 验收说明](docs/daemon_socket.md#提交前完整验证)。
