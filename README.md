# kylinRCA

面向 Linux 的系统监控与根因分析工具。`kylinrcad` 结合 eBPF 和 procfs，在同一时间窗口内分析
系统调用异常、CPU 占用与排队、锁竞争、块设备 I/O 延迟和内存压力。
通过本机 Unix Socket，可以先查采集是否正常，再定位热点线程、进程或设备，最后用 JSON 或 Markdown
核对告警证据和恢复情况。各模块的判断依据见[架构说明](design.md)。

## 构建

以下命令适用于 Ubuntu 24.04 通用内核。`bpftool` 由 `linux-tools-common` 和与内核匹配的
`linux-tools` 包提供。其他发行版若已能运行 `bpftool version`，可跳过这两个包。

```bash
sudo apt update
sudo apt install -y git make cmake g++ clang llvm libbpf-dev libelf-dev zlib1g-dev pkg-config python3
sudo apt install -y linux-tools-common "linux-tools-$(uname -r)"
bpftool version
git clone https://github.com/bamboooo1/kylinRCA.git
cd kylinRCA
bash scripts/gen_vmlinux.sh
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

`scripts/gen_vmlinux.sh` 从本机可读的 `/sys/kernel/btf/vmlinux` 生成 `bpf/include/vmlinux.h`。
生成文件和构建产物由 Git 忽略。
运行前可按[内核能力矩阵与验证步骤](docs/pi_capability.md#内核能力矩阵与验证步骤)核对模块依赖、失败阶段和清理结果。

完整构建默认生成 Syscall、CPU、Lock、I/O 探针，Memory 在用户态采集。下面的选项只默认生成
Syscall 和 CPU 探针，仍支持 Memory 及非特权回归。树莓派使用目标机内核 BTF 原生构建。 [树莓派部署](docs/pi_capability.md#当前部署与验收)

```bash
cmake -S . -B build-core -DKYLINRCA_CORE_ONLY=ON
cmake --build build-core -j4
ctest --test-dir build-core --output-on-failure
```

构建选项决定生成哪些探针。运行时的 `full` 和 `embedded` 预设调整资源预算与窗口参数，
两种预设的开销和告警延迟对照见[实测报告](benchmark.md)。

## 快速上手

构建后可用普通用户试跑 Memory，无需安装服务或挂载探针。两个终端都从仓库根目录操作，
Core-only 构建请将 `build` 换为 `build-core`。在第一个终端启动采集并保持运行。

```bash
./build/kylinrcad --config config/memory-only.conf.example
```

看到 `[daemon] Ready` 后，在第二个终端查询。先确认 `status` 的 `data.modules.memory` 为
`true`，若 `data.completed_windows` 仍为 0，等一秒再查，首个窗口结束后再看热点和报告。

```bash
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock status
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock top
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock report
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock report --format markdown
```

`top` 的 `data.memory.items` 按进程 RSS 从高到低排列。空闲时报告可能显示“当前无告警”。
核对两种格式时，确认 JSON 的 `data.snapshot_id` 与 Markdown 的快照编号相同。
在第一个终端按 Ctrl+C，daemon 输出最终报告并移除 Socket。

## 安装为 systemd 服务

在启用 systemd 的 Ubuntu 上，从仓库根目录安装。核心构建将下面的 `build` 换成 `build-core`。
安装只重载服务定义，首次启动需手动执行 `start`。等 daemon 完成探针加载并创建 Socket 后再查询。

```bash
sudo python3 scripts/service.py install build
sudo systemctl start kylinrcad
sudo /usr/local/bin/kylinrca_client status
```

更新时重新构建并再次执行安装命令，已有配置和报告会保留。请串行执行安装、卸载和重启。
脚本在原目录用硬链接暂存旧文件，目标文件系统须支持硬链接。发布 installed.txt 前遇到可处理的异常，
按逆序恢复旧文件并清除新增文件。若恢复本身报错，保留对应的 .bak 供人工核对。
清单发布后的 daemon-reload 或启动失败、断电、进程被强杀均不在此保护范围内。
切换到核心构建时，先确认
`/etc/kylinrca/kylinrca.conf` 已关闭 Lock 和 I/O，再执行 `sudo systemctl restart kylinrcad`。
直接从构建目录启动时请避免与服务共用 [Socket 路径](docs/daemon_socket.md#路径与权限)。

卸载会停止服务、取消开机自启并删除清单登记的文件，保留 `/etc/kylinrca/` 下的配置和历史诊断报告。

```bash
sudo python3 scripts/service.py uninstall
```

服务的诊断报告由 daemon 按整行轮转，目标每文件 8 MiB，保留 7 份归档。升级时需同时更新服务单元和程序。
服务的运行日志使用独立的 journal 命名空间，安装环境需支持 `LogNamespace=`。
用 `sudo journalctl --namespace=kylinrca -u kylinrcad -n 40` 查询。服务启动前的 systemd 错误查
`sudo journalctl -u kylinrcad`。配置优先级、Lock 过滤、日志保留和重启复测见
[配置与日志验收](docs/module_configuration.md#运行日志与诊断)。

公共配置 `event_queue_capacity` 限制待处理普通事件条数。满时拒收新事件，
请在 status 或 report 核对 `queue_dropped`。[过载策略](docs/module_configuration.md#事件队列与过载)

需要观察 daemon 自身开销时，在公共配置中启用 `enable_resource_monitor=true`。
默认追加到 `/var/log/kylinrca/resources.ndjson`，独立于诊断流。
[字段、差分口径与复测](docs/module_configuration.md#daemon-自身资源采样)

## 启动与查询

五个模块按公共 `window_ms` 同时结算。CPU 和 Memory 各自通过模块文件中的
`sample_interval_ms` 指定采样间隔。以 5 秒公共窗口、1 秒 CPU 和 500 毫秒 Memory 为例，
正常一窗汇总 5 份 CPU 差分和 10 次 Memory 读数，客户端只看到一次更新。
`report.data.diagnoses` 是当前告警，未到采样期限的空窗仍保留活动告警的原始证据。
`window_diagnoses` 保留窗内确认的采样异常，
包括已经恢复的 OOM 风险。长窗口会增加告警可见延迟。详见[窗口与数据流](design.md#启动窗口与查询)。

如果 systemd 服务已启动，直接用 `sudo /usr/local/bin/kylinrca_client` 执行下方查询。
手动运行时，在第一个终端启动 daemon。完整示例默认启用四类 BPF 模块和 Memory。
旧配置省略 `enable_memory` 时也会开启，需关闭请显式设为 `false`。

```bash
sudo ./build/kylinrcad --config config/kylinrca.conf.example
```

看到 `[daemon] Ready` 后，在第二个终端查询：

```bash
sudo ./build/kylinrca_client status
sudo ./build/kylinrca_client top
sudo ./build/kylinrca_client report
sudo ./build/kylinrca_client report --format markdown
```

`status` 查看采样与健康，`top` 查看模块热点，`report` 查看统计与当前告警。
默认 Socket 是 `/run/kylinrca/kylinrca.sock`，修改 `socket_path` 时须向客户端传入相同的 `--socket`。
用 Ctrl+C 或 SIGTERM 正常结束采集。报告及协议详见 [Socket 查询](docs/daemon_socket.md)，配置项见 [模块配置](docs/module_configuration.md)。

默认严格启动。Core-only 请显式设置 `enable_lock=false` 和 `enable_io=false`，树莓派部署脚本已按此配置。
需要跨内核运行时，可在公共配置写入 `allow_module_fallback=true`。例如运行内核没有可用 BTF 时，
保留已请求的 procfs Memory，`status` 列出跳过的探针及原因。权限、对象和加载错误仍会中止启动。
详见[模块降级策略](docs/module_configuration.md#模块降级策略)和[树莓派双内核复测](docs/pi_capability.md#w7-03-双内核复测)。

## 验收

- [W8 Ubuntu 安装版回归](docs/w8-ubuntu.md) 记录干净虚拟机的构建、同一服务的五类异常与恢复、重启卸载和日志轮转复测。
- [W7 最终性能与树莓派长稳报告](benchmark.md) 汇总双平台对照、五模块能力、内核成本、IPC 和安装版四小时验收。
- [W7 内核资源与事件核对](docs/w7-bpf.md) 说明预设容量、突发专项和 Benchmark 的 `--kernel-metrics`。
- [W7 用户态分析管线与 embedded 对照](docs/w7-embedded.md) 提供[五模块部署示例](config/embedded.conf.example)、离线回放数据和单因素实采命令。
- [W7 双平台基线与字段说明](docs/w7-baseline.md) 介绍 `scripts/benchmark.py` 的免特权冒烟、独立候选和安装版采集。测试工具与被测构建可以来自不同提交。
- [W7 三轮性能对照](docs/w7-comparison.md) 固定 W6、W7 和采集工具版本，分平台复核资源、诊断、内核上报与 IPC 延迟。
- `ctest --test-dir build --output-on-failure` 检查分析、样本、配置与 Socket。正式采集需要适用的内核能力和权限。
- Ubuntu 安装版服务的五模块短测、资源采样和 6 小时验收口径见 [W6 稳定性验收](docs/w6-stability/README.md)。
- 对已运行的服务执行 1000 次查询，使用 `scripts/check_ipc.py`。[大报告发送对照](docs/w7-ipc.md)单独测量服务端。见 [IPC 实采结果与 Ubuntu 复测步骤](docs/w6-ipc/README.md)。
- 在树莓派上使用 `scripts/check_pi_service.py` 验证安装版服务的 CPU、Syscall 实采和停载恢复。试装、重启及卸载需要显式选择 `--suite lifecycle`。见 [W6 树莓派验收](docs/w6-pi/README.md)。
- 完整构建可用 `sudo python3 -B scripts/check_daemon.py --build build --suite shutdown` 验证双信号停机、清理和重启。
  在启用 systemd 的环境可用 `python3 -B scripts/check_shutdown_service.py --build build` 验证临时用户服务的重启与停止。见 [停机专项](docs/w6-shutdown/README.md)。
- `python3 -B scripts/check_memory.py --build build` 用有上限的真实 Memory 负载验证采样、告警、恢复及清理。
- `sudo python3 -B scripts/check_daemon.py --build build --suite all` 运行综合功能回归。除 BPF、BTF 和临时 loop 权限外，
  需要 `stress-ng`、`fio`、`losetup`、`bpftool`。
  `--repeat` 只控制 I/O 共存轮数；独立 CPU、Lock、I/O 原始探针和树莓派核心实采可通过 `--suite` 选择。 [验收命令与结果路径](docs/daemon_socket.md#提交前完整验证)

[W3 四模块实采](docs/w3_integration_validation.md) 和 [CPU 调试记录](docs/cpu-debug/README.md) 保留当时的源码与验证口径。

Pi 的 CPU、Syscall、Memory、Lock 和 I/O 单项及顺序实采入口见 [五类轻量验收](docs/pi_capability.md#w5-issue-54五类轻量验收)。
