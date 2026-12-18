# W6 Unix Socket 与 CLI 验收

[Issue #60](https://github.com/bamboooo1/kylinRCA/issues/60) · [协议与退出码](../daemon_socket.md) · [压测脚本](../../scripts/check_ipc.py) · [Ubuntu 复测](#ubuntu-复测)

**基线和受控负载各完成 1000/1000 次连续查询，失败 0 次。** 两组共 500 次 `status` 返回同一个 PID 和启动时间。负载结束前，公共窗口推进 232 次，Syscall 和 CPU 事件计数分别增加 581,832 和 215,049。

## 实采范围

- 2026-12-17，Ubuntu 26.04.1 LTS，WSL2 x86_64，内核 `6.18.58.1-microsoft-standard-WSL2`。测试对象是基于 `5278913` 的 `feat/ipc-protocol` 工作区，包含本次尚未提交的改动。
- 从完整构建目录直接启动同一个 `kylinrcad`，只启用 Syscall 和 CPU 真实探针，`window_ms=200`。服务 PID 为 `92959`，`started_ns=22230296957320`。
- 基线不加额外负载。负载阶段使用 [项目已有的工作负载](../../scripts/pi_scenarios.py)，一个进程约每毫秒向 `/dev/null` 写入 1 字节，另一个持续计算。两个 PID 为 `94075`、`94076`，最后一次查询完成时均存活。计数反映整个服务的采集范围，包含其他进程的事件。
- 本次将服务标准输出送到 `/dev/null`，保留 CLI 逐次记录和服务日志。未测量 systemd 追加写入 `diagnoses.ndjson` 的存储成本。树莓派安装版验收及 Ubuntu 6 小时稳定性测试由 [#65](https://github.com/bamboooo1/kylinRCA/issues/65) 跟踪。

## 两轮结果

每轮按 `status`、`top`、`report`、`report --format markdown` 的顺序依次启动四个 CLI 进程。每个场景执行 250 轮，失败不重试。异常连接在独立回归中验证。

| 命令 | 基线成功 / 失败 | 基线 P95 / 最大值（ms） | 负载成功 / 失败 | 负载 P95 / 最大值（ms） |
| --- | ---: | ---: | ---: | ---: |
| `status` | 250 / 0 | 7.030 / 9.335 | 250 / 0 | 5.486 / 7.913 |
| `top` | 250 / 0 | 6.829 / 15.199 | 250 / 0 | 5.541 / 7.896 |
| `report` | 250 / 0 | 60.090 / 123.317 | 250 / 0 | 96.810 / 169.905 |
| `report --format markdown` | 250 / 0 | 6.904 / 19.484 | 250 / 0 | 5.390 / 6.839 |

单次耗时包含启动 CLI 和读取输出。P95 取该命令 250 次耗时升序排列后的第 238 个值。整轮用时还包含 Python 解析、校验和写记录的时间。JSON 报告包含累计统计明细，Markdown 主要展示诊断，二者输出量不同。

| 指标 | 基线 | 受控负载 |
| --- | ---: | ---: |
| 整轮用时 | 19.731 s | 49.887 s |
| 首末 `status` 的快照编号 | 0 → 90 | 93 → 325 |
| 已完成窗口数 | 0 → 90 | 93 → 325 |
| Syscall 事件数 | 0 → 286,755 | 299,410 → 881,242 |
| CPU 事件数 | 0 → 70,074 | 73,175 → 288,224 |
| 同快照逐字段比对通过 | 176 组 | 46 组 |
| 跨快照仅分别校验 | 74 组 | 204 组 |

两次请求之间可能发布新快照。只有编号一致时才比较两种报告的元数据和每条告警的类型、对象、证据窗口、置信度及证据。跨快照的请求各自接受格式检查。测试结束后 daemon 退出码为 0，Socket 已清理。

**复测说明。** 首次试跑的负载只持续 30 秒，早于第二组查询结束，因此整次试跑未计入上表。正式复测使用 300 秒的负载安全上限，查询结束后确认两个负载仍在运行，再主动回收。上表两组数据均来自同一次复测 `w6-ipc-gug252_s`。

## 证据与复核

[汇总数据](records/results.json) 合并了本轮运行摘要与两份统计，移除了本机客户端和临时 Socket 路径，补充同批及跨批组数和原始 JSONL 的 SHA-256。
[基线记录](records/baseline.jsonl.gz) 和 [负载记录](records/load.jsonl.gz) 分别无损压缩了 1000 条 CLI 记录。序号在每个场景内从 1 开始。可从仓库根目录读取指定请求并校验解压后的摘要。

```bash
gzip -dc docs/w6-ipc/records/load.jsonl.gz | sed -n '997p'
for phase in baseline load; do
    gzip -dc "docs/w6-ipc/records/$phase.jsonl.gz" | sha256sum
done
```

提交前在独立源码目录中分别构建完整版本和 Core-only 版本，两者的 CTest 均通过 27/27 项，各自的 `daemon_integration` 均通过 33 个用例。另用完整构建运行 256 MiB Memory 实采，空闲、告警、恢复三个阶段的 JSON 与 Markdown 分别在快照 3、6、8 对齐。慢客户端实测及接待恢复时间见[慢连接回归](../daemon_socket.md#慢连接回归)。

## Ubuntu 复测

从候选提交的仓库根目录执行。先按 [README](../../README.md#构建) 准备依赖和构建。以下回归不会重启已安装的服务。

```bash
git rev-parse HEAD
ctest --test-dir build -R '^(daemon_integration|daemon_pipeline|json_reporter)$' --output-on-failure
```

### 1. 核对服务并运行基线

按 [安装说明](../../README.md#安装为-systemd-服务) 确认候选版本已经运行，且 Syscall 和 CPU 已启用。对照 `MainPID` 和 `status.data.pid`。若自定义了路径，修改下列两个变量。测试期间不重启服务，也不额外启动 daemon。

```bash
sock=/run/kylinrca/kylinrca.sock
client=/usr/local/bin/kylinrca_client
out=$(mktemp -d /var/tmp/kylinrca-ipc.XXXXXXXX)
echo "$out"
sudo systemctl show kylinrcad -p ActiveState -p MainPID -p NRestarts
sudo "$client" --socket "$sock" status
sudo python3 -B scripts/check_ipc.py --socket "$sock" --client "$client" --output "$out/baseline"
```

### 2. 保持同一服务并施加受控负载

在同一终端执行。下面的命令用普通用户运行两个负载，调用压测脚本时使用 sudo。脚本独立检查两个模块的事件计数和窗口增量。命令结束时只回收本次启动的负载。

```bash
sudo -v && python3 -B - "$sock" "$client" "$out/load" <<'PY'
import subprocess
import sys
import time

sys.path.insert(0, "scripts")
from pi_scenarios import CPU_WORKLOAD, SYSCALL_WRITE_WORKLOAD
from validation_common import require, stop_monitor

sock, client, output = sys.argv[1:]
loads = []
try:
    for workload in (SYSCALL_WRITE_WORKLOAD, CPU_WORKLOAD):
        loads.append(subprocess.Popen([sys.executable, "-c", workload, "300"]))
    print("负载 PID", [p.pid for p in loads], flush=True)
    time.sleep(0.4)
    subprocess.run(["sudo", "-n", "python3", "-B", "scripts/check_ipc.py",
                    "--socket", sock, "--client", client, "--output", output,
                    "--require-events", "syscall", "cpu"], check=True)
    require(all(p.poll() is None for p in loads), "负载提前结束，本次结果无效")
    print("查询结束时两项负载均在运行")
finally:
    for process in loads:
        stop_monitor(process)
PY
```

### 3. 核对结果

```bash
sudo systemctl show kylinrcad -p ActiveState -p MainPID -p NRestarts
sudo cat "$out/baseline/results.json" "$out/load/results.json"
```

两轮应各成功 1000 次，`failed_sequences` 和 `progress_errors` 均为空。核对两轮首末 PID 和 `started_ns` 一致、服务未重启、负载全程存活，且负载期间至少推进两个公共窗口，Syscall 和 CPU 事件数均增长。若窗口不足，保留本次结果，用新输出目录和更多轮数另做进度验证。遇到失败，可按 `failed_sequences` 中的序号定位同目录 `queries.jsonl` 的对应行。

请将候选提交 SHA、模块配置、服务身份、负载 PID 与存活检查、两组结果及逐次记录位置关联到 #65。长稳计时和停机回归分别按 #65、[#61](https://github.com/bamboooo1/kylinRCA/issues/61) 的条件执行。
