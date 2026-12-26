# W7 第一阶段 · 双平台性能基线

[Issue #74](https://github.com/bamboooo1/kylinRCA/issues/74) 的第一阶段交付采集工具、逐轮记录和字段说明。
正式基线分别在 Ubuntu x86_64 和 Raspberry Pi 3 ARM64 上原生采集。同一组对照固定被测 SHA、工具版本、
编译方式、启用模块、测试参数和场景顺序。本次[第二阶段对照](w7-comparison.md)经约定使用 WSL Ubuntu
作为 x86_64 端，单独标明与原生环境的差异。仅启用 Memory 的冒烟结果不参与性能对照。

## 选择入口

| 模式 | 服务归属 | 用途 |
|---|---|---|
| smoke | 临时启动，仅启用 Memory | 无需 sudo，默认跑空闲和 IPC，可显式加入限额 Memory |
| isolated | 每场启动独立候选进程，结束检查尾窗和 Socket | 推荐用于两端采用相同测试规则的首次基线。发现已有 daemon 或默认服务 Socket 就停止 |
| installed | 只连接已经启动的 systemd 服务 | 核对安装文件、实际程序、探针、配置、MainPID、Socket 和运行实例。不写系统配置，不启动、重启或停止服务 |

三个入口都需要 `--build` 指向被测程序的原生 CMake 构建目录。在工具仓库根目录执行。
先用本地已有构建检查 CLI 和资源记录，输出路径必须不存在。

```bash
python3 -B scripts/benchmark.py --mode smoke --build build \
  --cases idle ipc --output "/tmp/krca-smoke-$(date +%s%N)"
```

## 固定 W6 候选并在两台机器上独立构建

默认采用 [#65 树莓派实测](w6-pi/README.md) 的 `0b3fbec`。测试工具留在当前仓库。
需要更换双方约定的基线时，两台机器使用相同的完整提交号和 `--target-sha`。在每个平台各执行一次。
准备 [构建依赖](../README.md#构建)、fio、losetup 和可读的运行内核 BTF。Pi 使用支持 BTF 的内核，建议单任务编译。

```bash
set -e
export PATH="/usr/sbin:/sbin:$PATH"
SHA=0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1
BASE="$HOME/krca-w6-$SHA"
git clone --local --no-checkout . "$BASE"
git -C "$BASE" checkout --detach "$SHA"
bash "$BASE/scripts/gen_vmlinux.sh"
BUILD="$BASE/build"
cmake -S "$BASE" -B "$BUILD" -DKYLINRCA_CORE_ONLY=OFF
cmake --build "$BUILD" --target kylinrcad kylinrca_client kylinrca_lock_test -j1
```

正式模式核实 CMake 源目录的 HEAD 和干净状态，保存构建缓存、程序及探针哈希。
构建后不要在被测目录切换提交或复用其他版本的二进制。旧程序没有内嵌源码 SHA，构建来源依赖上述干净构建过程。
两个版本分别记录，工具有未提交修改时还要保留对应脚本内容。

## 采集和复跑

首次运行选空闲机器，预留日志空间，避免并行压测。建议两端使用相同的默认参数。
以下独立模式每场只运行一个 daemon。每轮包含七个场景，`--repeat 3` 连续运行三轮，首次联调可先用 1。

```bash
OUT="$HOME/w7-evidence/$(uname -m)-$(date +%s%N)"
sudo python3 -B scripts/benchmark.py --mode isolated --build "$BUILD" \
  --target-sha "$SHA" --repeat 3 --output "$OUT"
sudo cat "$OUT/summary.md"
```

如目标是已部署的服务，使用下面的连接模式。先确认目标程序、客户端和已部署探针与被测目录一致，
服务同时开启 CPU、Syscall、资源监控和待测模块。建议资源周期 1000 ms，记录安装配置后不要在运行中改写。
如使用 5000 ms 周期，将持续负载延长至至少 15 秒。已安装的规则决定能否触发诊断，
例如默认的内存压力阈值可能无法被 64 MiB 负载触发。保留未命中结果，禁止为触发诊断无限增加负载。

```bash
OUT="$HOME/w7-evidence/installed-$(date +%s%N)"
sudo python3 -B scripts/benchmark.py --mode installed --build "$BUILD" \
  --cases idle ipc --duration 15 --output "$OUT"
```

可用 `--cases cpu syscall memory lock io` 指定模块子集，省略时跑完整列表。
需要复跑时先核对工具及构建版本，再查看输出目录中的 `rerun.sh`，其命令会追加新时间戳。
失败返回 1，只有跳过且其余通过返回 2，全部所选场景通过返回 0。
`complete` 仅表示本机完整七场景通过，冒烟、子集和跳过均不能标为完整基线。

## 场景与测量边界

独立模式默认使用 full 配置、1000 ms 公共窗和 1000 ms 资源周期。显式指定 `--profile` 时使用对应预设，
保留 1000 ms 资源取样频率。可单独设置 `--window-ms`、`--cpu-ms`、`--memory-ms`、`--queue-capacity`。
未指定 profile 时 Memory 专项保留原 250 ms 周期，显式选择预设时默认使用模块的 1000 ms。
可额外指定 `--cases churn` 核验短进程累计统计，详见[单因素对照](w7-embedded.md)。完整构建同时启用五模块，
核心构建跳过 Lock 和 I/O。目标模块按场景使用轻量测试阈值，其他模块沿用候选程序默认值。
安装版只读取原配置，比较时须核对两端实际配置和模块。独立场景从新进程开始，安装版累计状态会保留，两种模式分组统计。

| 场景 | 负载和判定 |
|---|---|
| idle | 预热后停止主动查询。资源线程须在空闲主阶段内观测到该阶段新发布的快照，恢复期才推进判失败 |
| cpu | 单线程计算，核对目标 PID、TID、有效调度时间与高占用诊断 |
| syscall | 在同一进程产生正常写入和失败关闭，核对目标统计与错误突发证据 |
| memory | 默认 64 MiB，允许 32 到 128 MiB。核对系统和 cgroup 余量、限制地址空间并逐页写入。独立模式复用五点基线推算阈值，检查目标 RSS、系统压力和恢复线 |
| lock | 依次运行八线程、持锁 500 ms 的短竞争。独立模式要求至少六个等待线程，安装模式沿用服务规则。记录每个子进程，核对命中的互斥锁地址和等待线程 |
| io | 新建 32 MiB 私有镜像和临时 loop，只向该设备执行 4 MiB/s、深度 4 的 fio 写入。用本轮 workload.fio 指定所有参数，复核归属、生效参数、写入时长、写入量和命中设备，退出时按镜像解除 |
| ipc | 默认 250 轮，每轮顺序调用四种真实 CLI，最短轮间隔 100 ms。失败不重试，单独保存全部尝试。用 `--ipc-interval-ms 0` 可执行连续查询，注意保证有足够资源样本 |

首窗后预热至少 3 秒，持续负载默认 8 秒，取证查询最短间隔 400 ms。跨窗响应保留原文，不拼接作证。
模块场景要求观测到目标统计和诊断，结束后须出现完全落在停载后的有效恢复窗。
至少观察 4 秒恢复期，默认恢复超时 20 秒，单场测量时限 240 秒。慢设备可显式增加 `--timeout`。
中断或失败仍回收本轮子进程及镜像。若解除设备失败，保留镜像和错误记录，勿手动解除未知设备。

若 Memory 超时，核对 `recovery_max_percent`、恢复线和停载后的内存告警。该值只统计完整停载窗内的有效读数。
在空闲内存充足的 WSL 上可指定 `--memory-mib 128` 做联调，仍须通过系统和 cgroup 余量检查。跨版本比较时固定同一负载。
Lock 只发布累计等待时间最大的合格对象。目标有等待明细但诊断指向其他进程时，保留明细并判为未命中。
I/O 用 fio 的实际写入字节除以作业写入耗时计算平均吞吐，目标为 4 MiB/s。
为容纳块粒度和计时偏差，验收区间为 3.6 至 4.4 MiB/s（含端点）。超出范围时该场失败，
在 `target.json` 保留 `write_bytes`、`runtime_ms`、`write_mib_per_sec` 和 `target_mib_per_sec`。
旧版工具产生的 I/O 数据需检查 fio 日志，若实际时长、范围、深度或吞吐与计划不符，应重新采集。

## 可选内核计数

在 isolated 或 installed 模式追加 `--kernel-metrics`，需要 bpftool 及 libbpf 动态库。
每场的 kernel 字段记录归属、容量、计数端点和差值，summary.md 单列内核上报与损失。
旧探针缺少 Syscall 计数时留空，不能用窗口消费速率代替。见[内核资源与事件核对](w7-bpf.md)。

## 交接字段

| 路径 | 复核内容 |
|---|---|
| environment.json、CMakeCache.txt | 工具与目标提交、脚本及制品哈希、构建方式、架构、系统、内核、BTF 和依赖版本 |
| results.json、summary.md、rerun.sh | 整轮结果、逐场汇总表、同参数复跑命令 |
| 各场景的 result.json | 实例、实际窗口和模块、负载、证据、首次触发和恢复、分阶段统计、清理结果、失败或跳过原因 |
| 各场景的配置、日志、target.json | 独立模式保存传给 daemon 的参数及规则，安装模式在 installed/ 保存配置副本。负载进程按 PID 与单调时间追溯 |
| cli-queries.jsonl、resources.ndjson | CLI 取证原文及同快照报告引用、资源原始样本。安装版只复制本轮新增部分 |
| ipc/queries.jsonl、ipc/results.json | 命令、顺序、起始时刻、耗时、输出字节、退出结果、失败序号及各命令 P50/P95/P99 |
| diagnoses.ndjson、daemon.log | 独立模式下的逐窗报告、尾窗与运行日志 |

- 先按 PID 和单调启动时间核实同一实例。进程、队列、业务窗口分别按 `monotonic_ns`、`queue_sampled_ns`、`snapshot_ns` 分段。阶段左闭右开，差分两端都要在阶段内。重复快照不重复计权。无有效值显示为 null 或表中横线。
- `metrics` 含 warmup、load（或 idle、ipc）及 recovery。各数值分布记录 n、mean、p95、peak。CPU 以单核 100% 计算，RSS 单位 KiB，增长量取首末有效值之差。核对 `invalid_reasons`、`missing_estimate`、`max_gap_ms` 和实际样本数。
- `invalid_reasons` 按对应指标的时钟归入阶段，按无效字段计数。业务速率在快照去重前统计原因，保留重复采样记录。
- 队列和暂存深度使用阶段内采样值，`instance_peaks` 单列进程历史峰值。丢弃取区间端点累计量之差。四类 `events_per_sec` 是用户态消费速率，Memory 另看定时样本。B 的内核上报量与内核侧丢弃单独记录。
- 触发和恢复为脚本首次观察到有效证据的耗时，包含轮询等待。IPC 计时含客户端启动和输出读取，按命令对全部尝试使用最近秩法，结合失败数判断。P99 的解释需同时考虑样本数。
- 将两端各自的完整证据目录、机器类型和参数交给 B。共享前检查配置、命令行和进程信息。跨版本收益、重复轮次中位数和范围由第二阶段评估。
