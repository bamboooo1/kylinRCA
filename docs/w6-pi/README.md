# W6 树莓派安装版验收（#65）

A 在 Pi 上验证安装版服务，B 在 Ubuntu 上做长稳。双方使用同一个候选提交，分别记录构建模式、平台差异、配置和原始证据。本文末尾记录 Pi 实测结果。

**Pi 结论**　2026-12-21 在 `0b3fbec` 上完成 ARM64 完整构建，CTest 31/31 通过。安装版服务的配置重启、CPU 与 Syscall 实采、停载恢复和卸载均通过。独立五项场景首轮四项通过，Memory 同参数单项复测通过。Ubuntu 1000 次查询、6 小时稳定性和双方互审另行汇总。

## 固定版本与原生构建

在 Pi 的干净仓库中用 Bash 执行。核对 HEAD 与双方约定的 SHA 一致，架构为 aarch64 或 arm64，用户态为 64 位。若当前内核没有可读 BTF，先按[部署说明](../pi_capability.md)处理。使用一次性 tryboot 的设备每次重启后都要重新检查。

```bash
set -o pipefail
export PATH="/usr/sbin:/sbin:$PATH"
SHA=$(git rev-parse HEAD)
export BUILD_DIR="$PWD/build/pi-full-$SHA"
EVIDENCE="$HOME/w6-evidence/$SHA"
mkdir -p "$EVIDENCE"
{
    git rev-parse HEAD
    git status --short
    uname -a
    getconf LONG_BIT
    sha256sum /sys/kernel/btf/vmlinux
    cmake --version
    c++ --version
    clang --version
    bpftool version
    pkg-config --modversion libbpf
} | tee "$EVIDENCE/preflight.log"
```

首次构建使用新目录。下列任一步失败就先保留日志并排查。已完成同一提交构建时直接执行 CTest。

```bash
JOBS=1 bash scripts/build_arm64.sh 2>&1 | tee "$EVIDENCE/build.log"
ctest --test-dir "$BUILD_DIR" --output-on-failure 2>&1 | tee "$EVIDENCE/ctest.log"
```

## 安装版全流程

仅用于允许临时安装和卸载的测试机。已有清单、已加载单元或默认 Socket 时会拒绝接管。验收期间请勿并发操作安装器、配置或服务。每轮用新的输出目录，目录由 root 创建，包含配置、进程及诊断信息，公开前先脱敏。

```bash
sudo python3 -B scripts/check_pi_service.py --suite lifecycle \
    --build "$BUILD_DIR" --output "$EVIDENCE/installed-01"
sudo cat "$EVIDENCE/installed-01/results.json"
```

1. 脚本切换到 `/`，调用 `scripts/service.py` 的正式安装逻辑。先备份配置，临时写入 2000 ms 窗口和 1000 ms 资源采样周期，重复安装后逐字节比对配置。完整构建打开五模块，核心构建只打开 CPU、Syscall 和 Memory。
2. 通过 systemd 启动并等到首个完整窗口。将窗口改为 1000 ms 后重启，核对两代服务的 PID、启动时间、InvocationID、实际可执行文件、探针目录、配置路径、模块开关及窗口参数。
3. 对第二代服务施加下述负载。停止后检查线程、BPF 程序 ID、Socket、退出状态、两代 journal、每代唯一尾窗和资源记录。只截取本轮追加的 NDJSON，保留历史文件。
4. 正常退出、可处理异常和中断均进入清理流程。恢复公共配置后按清单卸载，核对配置、诊断和资源文件仍在。安装器会留下初次创建的配置和记录。Socket 锁文件可保留，监听 Socket 必须消失。

如果断电、进程被强杀或清理失败，先检查 `systemctl status kylinrcad`、`/usr/local/share/kylinrca/installed.txt` 和证据目录中的 `original/`。确认属于本轮后，停止服务、恢复公共配置并按[卸载步骤](../../README.md#安装为-systemd-服务)处理。该轮单列失败，复测另建目录。

## 仅验证已运行的安装版

```bash
sudo python3 -B scripts/check_pi_service.py --suite collection \
    --output "$EVIDENCE/collection-01"
```

默认模式为 `collection`。如已修改 Socket，可追加 `--socket /绝对路径`。此模式会产生真实负载和查询，保留原服务的配置和启停状态。两种模式都要求 CPU 和 Syscall 已启用。每次取证都比对 MainPID 和 CLI 的 `status.data.pid`，检查启动时间、InvocationID 及重启计数。采集期间服务变化会使该轮失败。

- 两个单线程子进程默认并行运行 8 秒，`--duration` 可设 6 至 15 秒。保存 PID/TID、UTC 和单调时钟起止时间，停止时间取父进程确认退出时刻。
- 同一组 status、top 和 report 必须属于同一快照。CPU 要求目标 PID/TID 匹配，使用率和有效 runtime 均大于零，采样区间与负载重叠。Syscall 要求目标 PID 存在成功的 `write` 和有效耗时，当窗有该 PID 的 `close` 失败突发诊断。两项均要求对应模块的处理计数较基线增加。
- 停载后至少等到一个完全位于负载结束之后的有效窗口，目标 CPU 热点和目标诊断均消退，再核对 JSON 与 Markdown。CPU 高使用率告警另由 W5 专项使用测试阈值验证。

## 证据与单独场景

| 文件 | 复核内容 |
| --- | --- |
| `environment.json`、`results.json` | 提交、工作区、脚本校验和、平台、参数、实例、负载、证据窗口、恢复及失败原因 |
| `cli-queries.jsonl`、`report.md` | [CLI 查询记录格式](../daemon_socket.md#验收查询日志)与恢复时的 Markdown |
| `installed/`、全流程的 `original/` 和 `window-*.conf` | 安装配置、备份及实际使用的两份公共配置 |
| 全流程的 `installed.txt`、`startup-*.jsonl`、`restart.log`、`stop.log` | 安装清单、启动及每代服务日志。失败时也会尝试保存 `failure.log` |
| 全流程的 `diagnoses.ndjson`、`resources.ndjson` | 按启动时间核对两代报告和资源样本 |

确认安装版已停止并清理后，再复跑[W5 五类矩阵](../pi_capability.md#w5-issue-54五类轻量验收)。该脚本自行启动 daemon，结果单独归档。

```bash
sudo python3 -B scripts/pi_scenarios.py --build "$BUILD_DIR" --output "$EVIDENCE/w5-matrix"
```

逐项查看 `w5-matrix/results.json` 中的 `outcome`。跳过须填原因及重跑条件，例如核心构建缺失 Lock 和 I/O 探针时，换新目录完整构建再复跑。CPU 和 Syscall 实采必须通过。提交报告时附上构建与 CTest 日志、原始证据位置、问题原因、修复提交和复测范围。

## 2026-12-21 Pi 3 Model B+ 实测

完整构建目录为 `~/kylinrca-w6/build/pi-full-0b3fbec`，原始记录位于 Pi 的 `~/w6-evidence/0b3fbec/`。已交叉核对 `environment.txt`、`build.log`、`ctest.log` 和 `installed-01/environment.json`。

| 项目 | 实测值 |
| --- | --- |
| 候选提交 | `0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1`，工作区干净 |
| 系统 | Debian GNU/Linux 13.5 (trixie)，aarch64，64 位用户态 |
| 内核 | `6.18.60-v8-kylinrca-btf+` |
| 内核 BTF SHA-256 | `18221ecb06decb9c27a534002f10887f761c52cc3b90f0da8e170032f356f0fe` |
| 构建依赖 | CMake 3.31.6、G++ 14.2.0、Clang 19.1.7，CMake 通过 pkg-config 检出 libbpf 1.5.0 |
| 验收工具 | bpftool 7.7.0（自身报告使用 libbpf 1.7）、systemd 257.13、Python 3.13.5、fio 3.39 |
| 验收脚本 SHA-256 | `9c20f606338884afa8e67e0b8c2b925358432cecf09686ef0973cd5949cac6fe`，与 WSL 上的脚本一致 |

验收脚本由 WSL 单独复制到 Pi 的 `build/`，通过以下命令复用候选版本的 Python 模块。该版本的 31 项 CTest 未包含本次新增的 `pi_service_validation`。

```bash
sudo env PYTHONPATH="$PWD/scripts" python3 -B build/check_pi_service.py \
    --suite lifecycle --build "$BUILD_DIR" --output "$EVIDENCE/installed-01"
```

服务由 `/etc/systemd/system/kylinrcad.service` 启动，运行 `/usr/local/sbin/kylinrcad`，读取 `/etc/kylinrca/` 下的配置和 `/usr/local/lib/kylinrca/bpf/` 下的四个探针。安装版 CLI 连接 `/run/kylinrca/kylinrca.sock`。下表中除 `ctest.log` 外的相对文件名均位于 `installed-01/`。

| 项目 | 实测 | 结论 | 原始记录 |
| --- | --- | --- | --- |
| 原生构建与 CTest | 31/31 通过，耗时 46.77 秒 | 通过 | `ctest.log` |
| 安装与配置 | 重复安装保留配置，五模块开启，重启后窗口由 2000 ms 变为 1000 ms | 通过 | `installed-01/installed/`、`window-*.conf`、`startup-*.jsonl` |
| 实例与退出 | 两代 MainPID 分别为 5588、5636，均与 CLI 一致，自动重启次数均为 0。重启耗时 663.89 ms，停止耗时 553.20 ms，停止后 MainPID 为 0，退出码为 0 | 通过 | `installed-01/results.json`、`restart.log`、`stop.log` |
| 清理与卸载 | 两代各释放 13 个 BPF 程序，各有 1 份最终报告，资源样本分别为 2 和 12 条。线程、Socket、卸载和配置恢复检查通过 | 通过 | `installed-01/results.json`、`diagnoses.ndjson`、`resources.ndjson` |
| CPU | 快照 3 命中 PID/TID 5655，使用率 100.02%，runtime 有效，采样区间 999.824 ms 内运行 998.740 ms | 通过 | `installed-01/cli-queries.jsonl` |
| Syscall | 快照 2 中 PID 5656 的累计 write 成功 54 次，平均耗时 4199 ns。当窗 close 共 563 次，失败 540 次，触发失败突发诊断 | 通过 | `installed-01/cli-queries.jsonl` |
| 停载恢复 | 两项 8 秒负载均正常退出并回收。快照 11 的窗口起点晚于两项负载退出确认时间约 294 ms，目标热点和诊断均消退，队列与跨窗容量丢弃均为 0 | 通过 | `installed-01/results.json`、`report.md` |

安装版实采在第二代服务 PID 5636 上完成。以下时间取自 `results.json`，为同一台 Pi 上的单调时钟纳秒数，结束时间取父进程确认负载退出的时刻。

| 负载 | PID/TID | 开始 | 结束 | 证据窗口 |
| --- | --- | ---: | ---: | --- |
| CPU | 5655/5655 | 4434970659988 | 4443314461334 | 快照 3，4435608721260 至 4436608721260 |
| Syscall | 5656/5656 | 4434972561097 | 4443314625346 | 快照 2，4434608721260 至 4435608721260 |

两代服务共 14 条资源记录，均为 4 个线程、67 个 FD。第二代 12 条记录的 RSS 从 7300 KiB 增至 10480 KiB。这段短测覆盖启动与负载，缺少同负载长时对照，仅用于确认资源采样与退出清理。

### W5 独立场景复测

在安装版卸载后用同一完整构建运行 `scripts/pi_scenarios.py`，保留默认参数。首轮四项通过、一项失败，原始汇总为 `w5-matrix/results.json`。Memory 随后以相同参数独立复测通过。五个场景均取得通过记录，无跳过。

| 场景 | 验收结论与证据 | 场景目录 |
| --- | --- | --- |
| CPU | 通过。快照 12 命中 PID/TID 6015，使用率 100.01%，有效 runtime 为 499554740 ns，触发 `CPU_HIGH_USAGE` | `w5-matrix/cpu/` |
| Syscall | 通过。原始 PID/TID 和自过滤校验通过。PID 6198 累计成功 write 582 次，快照 13 的 close 失败 240/241 次，快照 14 告警消退 | `w5-matrix/syscall/` |
| Memory | 首轮未确认 `MEMORY_PRESSURE`，单项复测通过 | `w5-matrix/memory/`、`w5-memory-02/memory/` |
| Lock | 按目标锁判据通过。PID 6814 下的 4 个线程等待同一把锁，平均等待 201.81 ms，触发 `LOCK_CONTENTION`。快照 3 的告警目标已换为 PID 1126 | `w5-matrix/lock/` |
| I/O | 通过。临时设备 `7:1` 的快照 11 有 15 次写入，P95 为 398594 ns，超过 100000 ns 阈值并出现 `IO_LATENCY`。快照 15 告警消退，临时设备与镜像已清理 | `w5-matrix/io/` |

Lock 复核时按目标 PID 和锁地址区分竞争对象。快照 1 的目标地址与负载日志中的 `0x55a55562b0` 一致，等待线程为 6816 至 6819。快照 2 沿用原告警，快照 3 已由另一把锁取代。该记录证明目标锁退出当前诊断，不能据此判定全机无锁竞争或已连续三个窗口无竞争。

### Memory 首轮排查

首轮使用 64 MiB、6 秒负载。`w5-matrix/memory/results.json` 记录 PID 6500 的退出码为 0，Socket 已清理。脚本提示“负载提前退出”表示轮询时负载已经结束，退出前尚未确认全部验收条件。`queries.jsonl` 的快照 4 至 8 均列出目标 RSS 73824 KiB，超过 58982.4 KiB 的验收下限。

本轮可用内存触发线为 35.1734%，恢复线为 36.9516%。快照 4 的窗口最低值为 33.8290%，快照 5 至 8 的最低值均高于触发线。核对 `w5-matrix/memory/daemon.json` 的 10 份快照，`diagnoses` 和 `window_diagnoses` 均仅在快照 4 出现 `MEMORY_RECLAIM_PRESSURE`，未记录 `MEMORY_PRESSURE`。两种告警独立判断。可用内存压力要求连续两个有效采样点达到触发条件，每 250 ms 采样一次。单个 1 秒窗口的最低值无法证明连续触发。

### Memory 单项复测

保留首轮目录，沿用同一构建、64 MiB 负载和 6 秒时长参数。验收规则保持不变，脚本按本轮可用内存基线 378376 KiB 重新计算触发线 36.6199% 和恢复线 38.3981%。

```bash
sudo python3 -B scripts/pi_scenarios.py memory --build "$BUILD_DIR" \
    --memory-mib 64 --duration 6 --output "$EVIDENCE/w5-memory-02"
```

`w5-memory-02/memory/results.json` 显示三个阶段的 JSON 与 Markdown 快照编号分别一致。

| 阶段 | 快照 | 可用内存比例 | 实测结果 |
| --- | --- | --- | --- |
| 空闲 | 3 | 40.77% | 高于恢复线，无内存告警 |
| 负载 | 4 | 35.78% | PID/TID 7482 的 RSS 为 73828 KiB，系统触发 `MEMORY_PRESSURE` |
| 恢复 | 5 | 41.47% | 停载后的新样本高于恢复线，内存告警已撤下 |

脚本确认负载证据后即发送 SIGTERM 进入恢复阶段，本轮从启动到回收负载约 0.96 秒，`workload_exit=-15` 符合预期。共执行 249 次 CLI 查询。daemon PID 7317 在 114 ms 内以退出码 0 停止，Socket 已删除。

### 归档与互审

WSL 本地归档为 `build/w6-evidence/pi-w6-0b3fbec.tar.gz`，包含 `0b3fbec/` 下的证据和根目录的 `check_pi_service.py`，共 82 个文件。归档包含配置和原始进程信息，保存在 Git 忽略目录。接收端通过 gzip 完整性检查，SHA-256 为 `a39bac6c65203f62cf57bd153ca049c473a234be6a94ebd5a790793d45915a45`。

离线复核时，归档脚本与本次 WSL 脚本逐字节一致。安装版两次启动共 10 条状态记录，实采日志有 58 条查询记录。按快照编号比对 CLI 和 daemon 报告，重新提取出 Syscall 快照 2、CPU 快照 3 和恢复快照 11，恢复报告与 Markdown 一致。独立场景的汇总与各目录记录一致，首轮失败和单项复测分别保留。

Ubuntu 端可直接复用 [IPC 复测步骤](../w6-ipc/README.md)和[停机专项](../w6-shutdown/README.md#完整构建的实采)。双方合并报告前核对候选 SHA、配置和差异，单独列出 Ubuntu 的查询成功率、连续运行时间及资源趋势。
