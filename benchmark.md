# W7 嵌入式性能与树莓派长稳验收

## 结论与适用范围

树莓派安装版在同一实例上连续运行 14,400.062 秒，13 个受控目标均命中并恢复，4,000 次 IPC 压测查询全部成功。
全程无重启、未观测到容量丢弃，末段空闲 RSS 比基线高 5924 KiB。详见[四小时验收](#pi-同实例四小时验收)。

在 Raspberry Pi 3 B+ 上，embedded 适合重视内核内存预算、能接受 2 秒公共窗的部署。
四个探针的 Map 计费比同版本 full 少 7,471,104 字节（67.43%）。三轮交叉对照中，仅 I/O 和 IPC 两场能确认
daemon CPU 与 RSS 同时下降。告警时效优先时建议使用 full。高并发部署还需要按实际峰值复测队列和各张表的容量。

## W8 发布前复核

下表仅对应 W7 被测版本 `24098f1`，由已归档的 JSON 摘要重新计数并与分场记录交叉核对。
W8 在开发机和树莓派上另做了发布验收，详见 [#91 实测记录](docs/w8-pi.md)。

| 复核内容 | W7 证据与口径 |
|---|---|
| Pi 内核内存 | [embedded 明细](docs/w7-bpf-pi.json)按 ID 去重后 24 张 Map 合计 3,608,104 字节，对照 [full 记录](docs/w7-bpf.md) 的 11,079,208 字节，差额占 full 的 67.43%。该比例不适用于 RSS。 |
| 诊断及恢复 | [四小时摘要](docs/w7-pi-endurance.json)的独立目标 5 个，另有 4 轮混合负载、每轮 2 个目标。13 个目标的恢复窗口均晚于各自命中窗口，仅代表这组受控样本。 |
| 同一服务实例 | 单调时长 14,400.062 秒，资源采样 2,880 份，重启 0 次，7,202 份报告含唯一尾窗。四类 IPC 各成功 1,000 次，失败均为 0。末段空闲 RSS 中位数仍高出 5,924 KiB，不能据此承诺长期内存恒定。 |
| 双平台边界 | [Pi](docs/w7-comparison-pi.md) 和 [WSL](docs/w7-comparison-wsl.md) 分别比较同平台数据。保留 WSL 突发失败和时延代价，不能把 Pi 两场的 CPU、RSS 同降推广到所有场景。 |

W8 移除了 CPU 时间戳异常路径的内核调试打印。在同一台 Pi、同一 BTF 内核上，
[W8 候选 `d502df7`](docs/w8-pi.json) 的 embedded 实例共有 23 张 Map，`bytes_memlock` 合计 3,607,752 字节。
按模块、名称、类型和计费字节数逐项比对，W8 仅少了 W7 的 `cpu.rodata`，相差 352 字节。
该差值仅反映本次 Map 内核计费，不能推算进程 RSS 或 CPU 的变化。W8 功能短测未重复三轮性能对照或四小时长稳验收。

## 版本与方法

- [#74 双平台对照](docs/w7-comparison.md)由 A 完成。W6 为 `0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1`，
  W7 为 `24098f1327693058008abfdab20f62c31decdfae`。B 在 Pi 上独立检出同一 W7 SHA，完整构建，
  CMake `-DCMAKE_CXX_FLAGS=-O2`，核对安装版 daemon、CLI 和四个 BPF 对象与构建产物的 SHA-256。
- [Pi 分场记录](docs/w7-comparison-pi.md)为 Debian 13、ARM64 四核、GCC 14.2、libbpf 1.5.0，
  内核 `6.18.60-v8-kylinrca-btf+`。[WSL 分场记录](docs/w7-comparison-wsl.md)为 Ubuntu 26.04.1、
  x86_64 八逻辑核、GCC 15.2、libbpf 1.6.3、内核 `6.18.58.1-microsoft-standard-WSL2`。仅在同一平台比较。
- #74 在每台机器上轮换 W6、W7 full、W7 embedded，按场景取三轮中位数。CPU 为单核百分比，
  RSS 为进程常驻内存。两指标各自三轮范围都严格分离且下降才确认同降。主阶段差分要求两个样本都落在区间内。
  无基线、重复窗口与缺样保留原因，失败不补零，不拿复测替换失败场次。详见[统计口径](docs/w7-baseline.md)。

## 双平台交叉对照

下表摘录 W7 同版两预设的主阶段均值中位数，箭头方向为 full → embedded。
IPC 每场 1,000 次查询，表中延迟为真实 CLI 的 JSON report P95。I/O 的时延列为首次观测目标告警所用时间。

| 平台与场景 | CPU % | RSS KiB | 时延 ms | 吞吐或查询量 |
|---|---:|---:|---:|---|
| Pi I/O | 8.60 → 7.80 | 7985.45 → 7826.91 | 2826 → 6011 | 均约 4 MiB/s |
| Pi IPC | 17.20 → 15.94 | 14485.38 → 13733.66 | 40.83 → 40.82 | 1000 次用时 53.10 → 52.59 秒 |
| WSL IPC | 18.75 → 19.67 | 16517.85 → 15230.08 | 24.23 → 25.95 | 每组 3,000 次 |

Pi W6 → W7 full 的 IPC CPU 从 23.62% 降至 17.20%，RSS 从 19935.79 降至 14485.38 KiB。
进一步切换到 embedded 后两项继续下降，但 JSON 延迟范围重叠。Pi I/O 恢复中位数从 3216 增至 7284 ms，
Lock 从 3658 增至 7682 ms。WSL 同版比较没有确认同降的场景。不同平台的事件量、磁盘和宿主调度均有差异。

两端各有 45/45 个指定异常对象命中并恢复，18,000 次 IPC 全部成功。命中率只覆盖受控场景，无法推断生产误报率。
Pi 共 63 场通过。WSL 62 场通过，`03-embedded/01-lock` 虽命中并恢复，同期出现 25,029 次
`sched_yield` 突发，普通队列峰值 4096，丢弃 3806，四个内核环与跨窗丢弃均为 0。
三次定向复测没有复现同等规模的突发，仍保留原失败。两端均无跳过。

## 优化和运行能力

- [#75 用户态管线](docs/w7-embedded.md)给出预设与单因素结果。普通队列从 full 的 16384 缩到 4096，
  公共窗与默认 CPU 采样从 1 秒增至 2 秒，Memory 保持 1 秒。减少唤醒要付出检测延迟和突发余量的代价。
- [#77 内核实采](docs/w7-bpf.md)按程序引用的 Map ID 去重，Pi full / embedded 计费为
  11,079,208 / 3,608,104 字节，与 RSS 分列。复用 CPU 运行起点，保留 PID/TID、时间和返回值。
  embedded 中主要起点表各 4096 条，CPU、Syscall、Lock、I/O 的环分别为 256、512、128、128 KiB。
  Pi 正常单项四场均命中并恢复，未观测到已计数的容量损失。故意暂停消费的 6000 次突发中，
  256 KiB 三轮均漏收，512 KiB 三轮均收齐。内核上报、采集器自过滤和用户态丢弃分别计数。
- [#79 IPC 第一阶段](docs/w7-ipc.md)用 `sendmsg` 引用已发布快照，减少大字符串拼接，仍有内核拷贝。
  WSL 固定 8 MiB、每 50 ms 一次，CPU 15.11% → 7.46%，RSS 29276 → 12896 KiB，
  P50/P95/P99 从 10.68/12.37/15.81 降至 5.91/6.86/7.14 ms。这组测量不含 CLI 启动和 JSON 解析。
- [#78 能力矩阵](docs/pi_capability.md#支持矩阵与证据)和 [#76 双内核复测](docs/pi_capability.md#w7-03-双内核复测)
  说明完整构建在两端带 BTF 的测试内核上可同时运行五模块。Core-only 包含 CPU、Syscall 和 Memory。
  Pi 原厂 `6.18.39+rpt-rpi-v8` 缺少 BTF，严格模式无法启用四个探针。显式允许降级后可保留 Memory，
  关闭 Memory 后没有可用模块则启动失败。仅未构建或确认不支持的模块允许降级，权限、对象损坏与未知错误仍失败。
  切回带 BTF 的内核后重新启动可恢复五模块。

## Pi 同实例四小时验收

**通过。** 2026-12-26 北京时间 16:43:40 至 20:43:40，单调时间从 1,067,605,671,889 到
15,467,667,497,470 ns，共 **14,400.062 秒**。本轮独立完整构建，Pi CTest 35/35。
[取证摘要与输入校验值](docs/w7-pi-endurance.json)保留生效配置、各负载的单调时间、目标和窗口编号。

- 486 次检查中，systemd MainPID 和 CLI PID 均为 7717，`started_ns=1065232641643`，
  InvocationID 为 `d9a21cac775b4c1f8eb33942b89abd5d`，NRestarts 始终为 0。
  空闲时约每 30 秒查询，负载期间复查身份，IPC 批次另核对前后 systemd 状态及每次 status 的实例标识。
- [embedded 配置](config/embedded.conf.example)下五模块启用，禁止降级，CPU 与公共窗 2 秒，
  Memory 1 秒，资源采样显式改为 5 秒。首个检查点可用 3,946,213,376 字节，最低 3,781,345,280 字节。
  四项探针实挂载，普通队列容量 4096，跨窗容量 65536。从首个完整窗口起，主日志中的 597 份 status 均显示五模块采样正常。
- daemon 连续发布 7,201 个完整窗及唯一尾窗，经历 153 次文件轮转。报告覆盖整个进程生命周期，
  包括开始计时前等待的首窗。停机耗时 592 ms，退出码 0，尾窗无待处理事件。旧线程、Socket、
  14 个程序和 24 张 Map 均已释放。临时单元已卸载，六份原配置逐一通过 SHA-256 校验。

### 负载与诊断

以下为相对计时起点的秒数。先预热 180 秒，基线空闲 180–780 秒。单项列实际负载起止，
混合列从启动到两个对象都恢复。各单项完成后另留 30 秒观察。触发指启动至首次同窗命中，
恢复指观测到子进程退出至首个有效恢复窗，两者均包含查询等待。混合结果按 CPU / Syscall 排列。

| 阶段 | 相对秒 | 目标 | 触发 ms | 恢复 ms |
|---|---:|---|---:|---:|
| Memory | 786.6–803.6 | PID 7923，128 MiB，系统压力 | 3282 | 2664 |
| CPU | 848.2–864.7 | PID/TID 8129 | 3941 | 3957 |
| Syscall | 908.8–925.2 | PID 8333，失败调用 | 1375 | 3491 |
| Lock | 969.8–986.1 | 13 次短竞争，首次命中 PID 8554 | 1342 | 8521 |
| I/O | 1030.6–1047.6 | 临时 loop 7:1，PID 8867 | 5961 | 6701 |
| 混合 1 | 1086.6–1106.2 | 9054 / 9055 | 4079 / 2096 | 2669 / 2669 |
| 混合 2 | 3000.1–3020.6 | 10386 / 10387 | 4225 / 2119 | 3816 / 3816 |
| 混合 3 | 6600.1–6620.5 | 11870 / 11871 | 4217 / 2114 | 3791 / 3791 |
| 混合 4 | 10200.1–10220.6 | 13368 / 13369 | 4175 / 2078 | 3913 / 3913 |

单项 5/5，混合 8/8 个目标命中并恢复。采用定向验收阈值，Memory 的可用内存触发 / 恢复线为
69.20% / 72.76%，按启动前五次可用内存中位数计算，分配前要求系统可用内存和已设限的 cgroup 余量均至少为负载的四倍（512 MiB）。
Lock 按命中的短进程计触发，整组停止后计恢复。I/O 只向 32 MiB 临时镜像上的 loop 写入，
实测 4.00 MiB/s 并已回收。常驻探针观察所有设备，验收只匹配该设备。

### 资源趋势与缺样

资源文件含一条计时前无基线读数。计时内共 2880 条，最大间隔 5000.261 ms，按采样周期估计缺样 0，
未见重复快照。全程 CPU 均值 3.33%，P95 5.60%，峰值 15.20%。RSS 均值 14,377.74 KiB，峰值 26,084 KiB。
下表各取 600 秒、120 条记录，差分 CPU 只用两端均在区间内的 119 个值。每轮取下次混合开始前或结束前的空闲段。

| 空闲区间（相对秒） | CPU 均值 % | RSS 中位数 KiB | 线程 / FD 中位数 |
|---|---:|---:|---:|
| 基线 180–780 | 3.10 | 8192 | 4 / 70 |
| 第一轮后 2400–3000 | 3.02 | 8002 | 4 / 70 |
| 第二轮后 6000–6600 | 2.84 | 15332 | 4 / 70 |
| 第三轮后 9600–10200 | 2.91 | 17656 | 4 / 70 |
| 末段 13800–14400 | 2.82 | 14116 | 4 / 70 |

**末段 RSS 比基线高 5924 KiB**，较第三轮后的空闲段回落 3540 KiB，末段首尾又下降 76 KiB。
全程线程数为 4，FD 有 7 次采到 71，其余为 70，末段均为 70。四小时内未见持续增长或明显泄漏。
本轮没有跟踪堆分配，无法归因残留增量或排除更慢的泄漏。部署预算应考虑负载后的常驻量和峰值。

平均入队、出队各 336.39 条/s。普通队列与跨窗暂存的累计峰值为 2658 / 2138，两者丢弃均为 0。
每 5 秒采样时两者最长分别连续 1 / 6 次非空，最后一次均归零，未见持续积压。
按已发布窗口统计的 Syscall、CPU、Lock、I/O 平均处理速率为 193.23、139.46、2.88、1.14 条/s。
内核首尾计数分别上报 2,779,629、2,008,753、41,262、16,427 条，已计数的 Map 更新、删除和环预留失败均为 0。
内核边界与进程采样、封窗时刻不同，不能直接相减推算损失。

### 常驻查询与尾延迟

每轮混合恢复后执行 250 组四命令，最短组间隔 250 ms。四个查询主阶段合计 313.75 秒，约 12.75 次/s。
合并四批逐次记录，按命令取最近秩分位数。计时包含启动 CLI 及读取输出，外部 Python 校验在计时后进行。
1,000 对报告中 902 对同快照且内容一致，98 对跨窗保留记录，不参与内容比对。

| 命令 | 成功 / 尝试 | P50 ms | P95 ms | P99 ms | 最大 ms |
|---|---:|---:|---:|---:|---:|
| status | 1000 / 1000 | 7.01 | 9.08 | 183.39 | 327.10 |
| top | 1000 / 1000 | 6.82 | 8.98 | 189.06 | 226.91 |
| report | 1000 / 1000 | 28.50 | 170.38 | 314.17 | 531.57 |
| report --format markdown | 1000 / 1000 | 7.29 | 8.94 | 16.34 | 297.74 |

JSON report 的 P95 高于 #74 独立场景。该轮使用持续写诊断日志的安装版，另有验收线程读取轮转报告，
最大 CLI 输出达 3,060,664 字节。两轮实例历史、报告大小和查询节奏均未配平，无法单独归因。
对尾延迟敏感的部署，应按实际报告大小复测。

### 证据和失败记录

原始目录为 Pi 的 `~/krca79-24098f1/`。首次短测 `trial/` 在归档改名时读到旧路径，第 37、38 窗
实际连续，验收程序误判丢窗。改用独立线程并在解析前固定文件描述符后，`trial2/` 在 41 次轮转下通过，
共 174 份报告、唯一尾窗，1,000 次查询全部成功。两次短测均未计入正式结果。

正式目录 `long/` 包含 `identity.jsonl`、`reports.jsonl`、`resources.ndjson`、`status.jsonl`、
各场景结果、`final.json` 和 `stop.log`。已从原始记录重算资源、身份、窗口和 IPC 汇总。
原始 `results.json` 中 `trend_review=pending` 为停机时的脚本输出，上述趋势复核另行记录，保留原件。
同目录上一级的 `long-review.tgz` 为复核输入归档，SHA-256 为
`62d7ffb69ab19737fca24ae89e70fefddc97948af10394ecf44b65bc7f3f8ad0`。
仓库只保留摘要和文件校验值。提取归档后可在仓库根目录用以下命令复核，`long` 指向解压目录。

```bash
PYTHONPATH=scripts python3 -B - long <<'PY'
import json
import sys
from pathlib import Path
from benchmark import digest
from check_ipc import summarize
from check_pi_endurance import analyze
from check_shutdown import check_shutdown_sequence

root = Path(sys.argv[1])
record = json.loads(Path("docs/w7-pi-endurance.json").read_text())
for name, expected in record["inputs_sha256"].items():
    assert digest(root / name) == expected, name
result = json.loads((root / "results.json").read_text())
assert result["passed"] and not result["preflight"]
analyze(result, root)
assert result["metrics"] == record["metrics"]
instance = record["instance"]
for line in (root / "identity.jsonl").read_text().splitlines():
    point = json.loads(line)
    unit = point["unit"]
    assert int(unit["MainPID"]) == point["pid"] == instance["pid"]
    assert point["started_ns"] == instance["started_ns"]
    assert unit["InvocationID"] == instance["invocation"] and int(unit["NRestarts"]) == 0
check_shutdown_sequence([json.loads(line) for line in (root / "reports.jsonl").read_text().splitlines()])
queries = [json.loads(line) for path in root.glob("ipc-*/ipc/queries.jsonl") for line in path.read_text().splitlines()]
for command, stats in summarize(queries).items():
    assert stats == record["ipc"][command]
print("资源、停机和查询记录复核通过")
PY
```

## 复测和失败处理

使用独占的 Pi 时段，确认当前没有其他采集任务、已安装单元或占用中的 Socket。使用与 #74 相同的可读 BTF 内核，
准备完整构建依赖、bpftool、fio、loop、systemd 和至少 1 GiB 可用空间。历史诊断文件会按服务自身策略轮转，
如需保留旧数据请先备份。验收程序拒绝接管现有单元。临时安装、覆盖本轮规则及卸载需要 root。
结束时恢复安装前已有配置，保留日志。全部会重启服务的测试必须先完成。

以下命令从包含本报告的仓库根目录运行。用独立检出保证被测源码干净，将验收入口放在候选目录外，
以便复用候选的采集实现。若使用 SSH，请在可靠的终端会话或 systemd 临时单元中运行正式验收。

```bash
sha=24098f1327693058008abfdab20f62c31decdfae
work=$(mktemp -d "$HOME/krca79-XXXXXXXX")
git clone --no-hardlinks . "$work/candidate"
cp scripts/check_pi_endurance.py "$work/"
cd "$work/candidate"
git switch --detach "$sha"
sha256sum /sys/kernel/btf/vmlinux
bash scripts/gen_vmlinux.sh
cmake -S . -B build -DKYLINRCA_CORE_ONLY=OFF -DCMAKE_CXX_FLAGS=-O2
cmake --build build -j2
ctest --test-dir build --output-on-failure
sudo build/kylinrca_capability_test --live
sudo build/kylinrca_syscall_pid_test
for i in 1 2 3; do sudo build/kylinrca_syscall_pid_test --burst; done
sudo python3 -B scripts/check_daemon.py --build build --suite shutdown --output ../shutdown
sudo python3 -B scripts/benchmark.py --mode isolated --build build --target-sha "$sha" \
  --profile embedded --kernel-metrics --cases cpu syscall lock io --duration 10 --cooldown 6 --output ../bpf
cd "$work"
sudo env PYTHONPATH="$work/candidate/scripts" python3 -B check_pi_endurance.py \
  --build candidate/build --output trial --preflight
sudo env PYTHONPATH="$work/candidate/scripts" python3 -B check_pi_endurance.py \
  --build candidate/build --output long
```

逐步检查退出码和结果后再继续。短测不计入 14,400 秒。中断、标识变化、窗口停滞、测量缺口或丢弃
均需保留失败目录和原因，另建目录从头计时。单调时钟决定时长，UTC 仅供关联日志。
`results.json` 的 `passed` 只表示脚本检查通过，资源趋势需单独复核，不能只看结束时的一次采样。
双平台对照使用 [#74 复测命令](docs/w7-comparison.md)，不在计时期间执行。
