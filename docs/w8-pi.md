# W8 · #91 发布验收

**2026-12-28 通过。** 树莓派 ARM64 双模式构建、安装升级、五类独立场景、混合负载和卸载均通过。见[实机摘要及 22 份证据的 SHA-256](w8-pi.json)。本轮为发布前短测，四小时长稳数据来自 W7。

## 在 Pi 上开始前

使用独占的 ARM64 测试机、64 位用户空间、支持 BTF 的内核和 systemd。按[部署说明](deployment.md)准备编译依赖，另需 `fio`、`losetup`、`sudo` 和可用的 loop 设备。保证两个构建目录写完后还有至少 1 GiB 可用空间。Memory 场景会在检查可用余量后申请 128 MiB，I/O 场景使用 32 MiB 临时镜像。

**本轮会临时安装、启动、重启和卸载服务**。脚本拒绝接管已有安装、服务单元或 Socket。现有配置会被暂时替换并在正常清理时恢复，历史报告可能轮转。请先备份需要保留的配置和日志。遇到原有服务时改用空闲测试环境，不要为了绕过检查直接删除清单或单元。

在发布分支的干净检出中，以普通用户执行。不要使用 Lock 练习分支。使用离线包时，先把 `kylinRCA-W8.bundle` 放在 Pi 的家目录，在一个新目录检出。

```bash
git clone -b build/release-embedded "$HOME/kylinRCA-W8.bundle" "$HOME/kylinRCA-w8"
cd "$HOME/kylinRCA-w8"
bash scripts/check_pi_release.sh
```

已有正确检出的机器只需要最后一条命令。脚本默认 `JOBS=1`、`CXXFLAGS=-O2`，实采阶段 sudo 可能要求输入密码。保持终端会话，记下第一行输出的独立目录 `$HOME/kylinrca-w8-XXXXXXXX`。每次执行使用新目录。

## 验收顺序与判定

| 阶段 | 证据（相对本次目录） | 通过条件 |
|---|---|---|
| 原生构建 | `run.log`、`core/Testing/Temporary/LastTest.log`、`full/Testing/Temporary/LastTest.log` | 记录候选 SHA、实际内核，Core-only 和完整构建各自 CTest 全通过。 |
| 离线升级 | `config.sha256`、`stage/`、`run.log` | 用正式入口安装核心版，再更新为完整版。Lock 对象内容匹配，升级、卸载均保留六份配置，卸载移除程序。 |
| 安装版生命周期 | `lifecycle/results.json`、`lifecycle/environment.json` | 重装保留配置，systemd 重启得到新实例，CPU 与 Syscall 实采、停止清理和卸载通过。 |
| embedded 同实例短测 | `embedded/environment.json`、`embedded/results.json`、`embedded/final.json` | 通过 `--target-sha` 核对候选及安装产物，五模块开启，公共窗 2 秒。验证正常、触发、命中目标、停载、恢复，并检查混合场景、IPC、实例身份、容量损失与唯一尾窗。 |
| 收尾 | 两份 `results.json`，`embedded/stop.log` | 检查 `passed` 和 `uninstalled`，确认预期停机、程序及 Map 释放、Socket 删除和配置恢复。 |

W8 的场景门槛为至少四类。自动短测按五类执行，任一步失败都会停止并保留证据；不能把跳过项、另一实例的数据或核心版结果补入本轮。若有一项受平台限制，单列原因、已通过的完整场景和剩余清理检查，交叉复核后再决定是否满足里程碑。短测不计入 W7 的四小时时长。

## ARM64 实测结果

2026-12-28，在 Raspberry Pi 3 Model B Plus Rev 1.3 上测试提交 `d502df7e42f7db52bd9b4589c33ca3607f1ce974`。系统为 Debian 13（aarch64），使用 GCC 14.2、Clang 19.1.7 和 libbpf 1.5.0。

原厂内核 `6.18.39+rpt-rpi-v8` 缺少 BTF，`bash scripts/build_arm64.sh` 按预期返回 2。通过已配置的 tryboot 临时启动 `6.18.60-v8-kylinrca-btf+`，默认启动配置未改动。在 `~/kylinRCA-w8/candidate` 执行 `JOBS=2 bash scripts/check_pi_release.sh`，两个构建均使用 `-O2`。

### 构建和安装

- Core-only 的 CTest 通过 35/35（58.94 秒），完整构建通过 35/35（57.82 秒）。离线升级到完整版后 Lock 对象内容匹配，升级和卸载均保留六份配置。
- 正式服务重装保留配置。手动重启耗时 514.225 ms，PID 从 4831 变为 4863，随后停止耗时 532.623 ms。两个实例均无自动重启，各有且只有一个尾窗，Syscall 和 CPU 实采通过。

### embedded 同实例短测

另行启动完整安装版，启用五模块，公共窗 2 秒。北京时间 17:16:20 至 17:22:03，单调时钟计时 343.522 秒。23 次核对中，systemd 的 MainPID 与 CLI 返回的 PID 均为 5272，`started_ns`、`InvocationID` 保持不变，自动重启 0 次。

下表记录首次观测到诊断和恢复的快照编号。触发耗时从加载开始算起，恢复耗时从停载算起，均包含轮询等待。Memory 为系统级告警，表内 PID 标识施压进程。最后两行来自同一轮混合负载。

| 场景 | 负载目标 | 诊断 | 命中 → 恢复快照 | 触发耗时（ms） | 恢复耗时（ms） |
|---|---|---|---|---:|---:|
| Memory | PID 5380，128 MiB | `MEMORY_PRESSURE` | 19 → 28 | 3301.2 | 4647.7 |
| CPU | PID 5597 | `CPU_HIGH_USAGE` | 36 → 45 | 3307.1 | 4578.7 |
| Syscall | PID 5803 | `SYSCALL_ERROR_BURST` | 52 → 61 | 1473.3 | 3294.9 |
| Lock | PID 6013 | `LOCK_CONTENTION` | 69 → 80 | 1934.4 | 7451.0 |
| I/O | PID 6309，设备 7:1 | `IO_LATENCY` | 88 → 97 | 5693.5 | 6079.0 |
| 混合 CPU | PID 6519 | `CPU_HIGH_USAGE` | 102 → 110 | 4877.9 | 3850.1 |
| 混合 Syscall | PID 6520 | `SYSCALL_ERROR_BURST` | 101 → 110 | 2630.1 | 3850.1 |

- IPC 查询 1,000/1,000 成功，`status`、`top`、`report` 和 `report --format markdown` 各 250 次。
- 每 5 秒采样，共 69 份，估计缺失 0 份。报告轮转 37 次，共 174 份报告，含唯一尾窗。队列与待处理项峰值分别为 1,401 和 1,025，丢弃均为 0。四个 eBPF 探针的 `ringbuf_drop` 均为 0。
- 停止耗时 706.782 ms，14 个 BPF 程序和 23 张 Map 均释放。卸载后服务状态为 `not-found`、`inactive`，MainPID 为 0，安装清单、守护程序和 Socket 均已移除，六份原配置的 SHA-256 全部恢复。
- 另用同一构建模拟部分挂载失败，检查前后无新增程序、Map 或 Link。恢复后五模块均能采样，守护进程正常退出并清除 Socket。

### 证据与排查

本次原始记录在树莓派 `~/kylinrca-w8-BCDGPDOD/`，部分挂载失败与恢复的补测记录在其 `attach-check/` 下。[摘要](w8-pi.json)中 `sha256` 的路径均相对此目录，22 份文件已逐一复核。原厂内核预检日志与测试前配置、历史日志备份分别在 `~/kylinRCA-w8/stock-preflight.log` 和 `~/kylinRCA-w8/before.tar`，未提交仓库。

若失败，先查 `run.log` 末尾及对应阶段的 `results.json`、`failure.log`。启动失败先查 [Pi 能力矩阵](pi_capability.md) 和 journal；中断后核对服务状态、配置备份与清单再重试。不要将完整原始日志或本机配置提交仓库。

## 开发机已验证的范围

2026-12-28，Ubuntu 26.04 LTS，WSL2 x86_64，内核 `6.18.33.2-microsoft-standard-WSL2`。基线 `bfc4238`。下列路径相对本机主工作区的 `build-w8-check/`，本地记录未随源码打包。

| 实测 | 结果 | 本地证据 |
|---|---|---|
| 从 `64171f9` 干净克隆，源外构建，CXXFLAGS=-O2 | core 和 full 各 35/35，离线核心版升级、卸载前后六份配置校验一致 | `clean/ctest-*.log`、`clean/config.sha256` |
| CPU、Syscall 与核心构建 | CPU 原始事件 2,484 条，两个异常时间戳计数、环丢弃均为 0，wakeup_miss 为 1。高占用、排队压力、Syscall 身份、自过滤、退出清理和 pi-core 入口通过 | `clean/cpu/`、`clean/pid.log`、`clean/pi-core/` |
| 故障与回收 | 对开发中的 W8 构建注入部分挂载失败及损坏的第二个对象，新增程序、Map、Link 均为 0。重试五模块采样成功，双信号停机 14/14 | `live/partial/objects.json`、`live/restored/results.json`、`shutdown/results.json` |
| 降级与缺依赖 | Core-only 严格拒绝可选探针，允许降级时只保留 Syscall、CPU、Memory。在私有挂载空间遮蔽 BTF 后，构建返回 2，已构建程序显式降级仅保留 Memory | `core-reject/`、`core-fallback/`、`missing/stock/` |
| 隔离安装和实际运行 | 两种构建均重复试装，使用独立的临时 systemd 单元运行安装产物；重启后 PID 更新，CLI 与 MainPID 一致，每代一个尾窗，停机清除 Socket，卸载保留配置和报告 | `installed-UtpR2q7p/full/`、`installed-UtpR2q7p/core/` |

开发机保留了原有服务。试装使用 `--root` 和临时单元，未替换开发机的 `kylinrcad.service`。树莓派正式单元的安装与卸载结果见上文。
