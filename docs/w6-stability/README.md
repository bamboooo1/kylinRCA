# W6 Ubuntu 安装版服务验收

对应 [#65](https://github.com/bamboooo1/kylinRCA/issues/65) 的 B 侧。2026-12-21 的候选提交为
`0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1`。树莓派由 A 独立验收，双方合并结论前需核对 SHA。
本页不沿用 W5 的通过记录。**两次独立六小时实测均正常结束。第二次后半程 RSS 趋稳，仍需复核首尾差值和突发负载丢弃。**

## 正式结果与重跑范围

- 首轮 2026-12-21 15:03 至 19:52，PID 67907。第六轮 Syscall 负载的 PID 125047 没有 write 统计，
  全局 Syscall 计数停在 9131220。脚本判失败并停服。记录见本机
  `build/w65-0b3fbec/six-hours-20261221-1504/`，不计入重测时长。
- [受控复现与修复](../syscall_pid_validation.md#65-短生命周期进程回归)验证了短命进程遗留调用起点会耗尽 Map。
  在 0b3fbec 上应用本地修复后重新构建，两次测试均在提交前运行。可按[重测摘要](ubuntu-six-hours.json)
  中的 sources、installed 和 config_sha256 核验文件。文末 git archive 命令仅用于还原原始版本。
  重跑修复版应使用包含本修复的源码构建，开始前核对已安装对象和配置。
- 修复后完整及 Core-only 构建各通过 32/32 项 CTest。双信号专项 14/14，
  系统级临时服务 restart 406.55 ms、stop 434.57 ms。更新安装后同一服务的空闲和带载查询各 1000/1000。
- 北京时间 2026-12-21 20:32:09 至 12-22 02:32:09，单调计时 21600.031 秒。
  986 次身份检查均为 PID 192606、started_ns 24914144080873、NRestarts 0，窗口 2 → 21603。
  六轮五模块共 30 个阶段全部匹配。每轮首次匹配时的目标 write 次数依次为 570、543、489、464、604、545。
  七次独立抽查 Map 占用 38 至 48 条，均未发现 exit 或 exit_group 记录。抽查不代表全程峰值。
- 4320 个计时样本，最长间隔 5.0024 秒以内，无缺样、无无效指标，队列和跨窗容量丢弃为 0。
  进程 CPU 中位数 0.80%，峰值 18.60%。事件速率中位数分别为 Syscall 12.2、CPU 2.8、Lock 0、I/O 1 条/秒。
  最终 I/O 接收与上报均为 43472，另有 3897 次未匹配通知未归因。退出码 0，最终报告、线程、
  Socket、探针释放和临时设备回收检查通过，安装版保持停止。
- 复测原始记录根目录为 `build/w65-0b3fbec/syscall-fix/`，长稳记录在其
  `six-hours-20261221/` 下的 timeline.jsonl、resources.ndjson、start-map.jsonl、results.json、final.json、journal.log。
  摘要的 passed 仅对应采集与清理，不表示 #65 已关闭。

### 内存趋势

两段空闲对照均为 900 秒、180 样本。预热后 RSS 中位数 11224 KiB，末段 14592 KiB，
增加 3368 KiB（约 3.29 MiB）。全程范围 9632 至 15224 KiB，线程数始终 4，FD 始终 70。

| 轮次 | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| 每轮五段恢复期合并的 RSS 中位数（KiB） | 11908 | 11968 | 12276 | 12284 | 13568 | 14296 |

末段三个连续五分钟的中位数为 14296、14592、14632 KiB。最后五分钟保持 14632 KiB，
但单凭这轮采样无法把增长全部归因于分配器。此项暂不判通过。

### 2026-12-22 空闲页回收对照

在同一台 Ubuntu WSL 上运行独立五模块实例，窗口和采样周期均为 1 秒。
用额外的观测线程记录 glibc `mallinfo2`，同时读取进程的 `/proc/<pid>/status`。
第 6、15、24 秒各启动 65 个短命的 `/usr/bin/true` 进程，等待两轮 PID 清理。
该线程只用于实验，正式服务不加载它。原始记录在本机 `build/rss-65/`。

- 单次干预实验（before.txt）中，过期统计清理后手动调用一次 `malloc_trim(0)`。
  相邻样本的堆在用量均为 601 KiB，文件页均为 7952 KiB，匿名页从 4968 降到 1628 KiB，
  RSS 从 12920 降到 9580 KiB。这证明当时有可归还的空闲页，无法据此反推旧长测的全部增长来源。
- 修改后，glibc 构建仅在清理了 PID 且普通封窗发布后尝试归还空闲页。新旧对照均关闭手动回收。
  下表为采样序号 132 至 139 的中位数，单位 KiB。两次各 141 条资源采样，队列和跨窗丢弃均为零。

| 版本 | RSS | 匿名页 | 文件页 | 堆在用量 | 队列深度峰值（条） |
|---|---:|---:|---:|---:|---:|
| 修改前 old.txt | 11828 | 3676 | 8152 | 896 | 309 |
| 修改后 new.txt | 9600 | 1680 | 7920 | 585 | 629 |

两次全系统背景事件和堆在用量有差异，不能将 RSS 差额全部计为修复收益。
完整和 Core-only 构建各通过 32/32 项 CTest。

安装版短测持续 222.33 秒，45 个有效样本，无缺样或丢弃。RSS 峰值 17048 KiB，
末段中位数 14040 KiB，仍比短基线高 3964 KiB。短基线只有 12 秒，不能判定长期趋势。

### 增加空闲页回收后的六小时复测

[第二次完整实测摘要](ubuntu-six-hours-rss.json)记录了各阶段时间线、配置与文件校验值。
北京时间 2026-12-22 13:18 至 19:18，连续 21600.037 秒，986 次核对均为 PID 213949，
NRestarts 为 0。六轮共 30 个负载阶段通过，4320 条有效资源样本，无缺样，最长间隔 5.033 秒。
CPU 中位数 1.00%，线程数始终为 4，FD 始终为 70。最终报告、正常停机及清理检查通过。

| 轮次 | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---:|---:|---:|---:|---:|---:|
| 每轮五段恢复期合并的 RSS 中位数（KiB） | 11512 | 12726 | 12828 | 13304 | 13296 | 13284 |

全程 RSS 范围 9372 至 20020 KiB。首尾各 900 秒的 RSS 中位数从 10452 增至 13448 KiB，
增加 2996 KiB。最后三个五分钟中位数为 13342、13468、13468 KiB。后半程趋稳，尚不能排除其他增长来源。
外部进程每 30 秒读取 /proc 下的 status 与 smaps_rollup，首尾匿名页中位数从 2450 增至 5308 KiB。
该采样与 5 秒资源采样频率不同，两组中位数不能直接相加。摘要中的区间数组依次为最小值、中位数和最大值。

14:27:09 和 14:27:14 两次采样观察到队列累计丢弃增至 1517、68569 条，此后未再增加。
同期 Syscall 速率约 74104 条/秒，进程 CPU 峰值 95.4%。跨窗暂存丢弃为 0。
同期有外部磁盘扫描，因果关系未验证。两次长测背景负载不同，无法将首尾差值变化全部归因于回收优化。
原始记录在本机 `build/rss-65/six-hours-20261222/`，含 timeline.jsonl、resources.ndjson、
pages.jsonl、results.json 和 final.json。两端仍需对齐最终提交并互审。

## 环境与前置检查

本机证据根目录为 `build/w65-0b3fbec/`，构建产物和原始记录不进 Git。Ubuntu 26.04 LTS，
WSL2 x86_64，内核 6.18.33.2-microsoft-standard-WSL2，8 个逻辑 CPU，systemd 259。
用 `git archive` 导出提交，按运行内核的 BTF 重新生成 vmlinux.h，完整模式构建。
依赖和 BTF 摘要见 `environment.txt`，配置见 `config.before/` 和 `config.active/`。
验收工具按当前工作区运行，daemon、CLI、探针和安装文件均来自候选提交。

| 检查 | 本机结果 | 证据 |
|---|---|---|
| 全量 CTest | 31/31 | ctest.log |
| SIGINT、SIGTERM 和负载停机 | 14/14，最慢 566.754 ms | shutdown/results.json |
| CPU、Lock 配置 | 触发、对照及过滤共 6 项通过 | config/results.json |
| 配置错误、修复、采样和 journal | 四档周期通过，64 MiB 轮转保留连续 4869 行 | logging2/ |
| 安装、重复安装、重启 | PID 55015 → 55189，配置保留，资源文件开始写入 | install.log、first.unit、restart.unit、restart.json |
| 停止、卸载、重装 | 正常退出 0，Socket 清理，二进制及 unit 移除，配置保留 | stopped.unit、installed.log、ipc-final.json、install.log |

首次运行 `check_logging.py` 在“未看到独立 Memory 更新”处失败。统一窗口只在封窗时发布，
同一快照内看不到中间采样。现按连续四窗的报告校验每窗样本数与实际跨度，首窗扣掉首样基线。
400/100、600/100、600/200、600/200 ms 四组分别要求 4、6、3、3 个样本，
每窗平均周期须为目标的 90% 至 125%。修正脚本后复测通过，未改变服务采样行为。

## 安装版 IPC

通过 `/usr/local/bin/kylinrca_client` 连接 `/run/kylinrca/kylinrca.sock`，权限 0600。
两轮均为 PID 55189，started_ns 为 4387454437571，停止前后无自动重启。
每轮依次执行 status、top、report、Markdown report 各 250 次，失败不重试。
第二轮在已有 CPU 计算和 Syscall 写入负载下执行。原始记录在 `baseline/`、`loaded/`。

| 阶段 | 成功 | 公共窗口 | status / top / report / Markdown 的 P95（ms） |
|---|---|---|---|
| 空闲 | 1000/1000 | 3 → 12 | 4.01 / 3.63 / 23.90 / 4.01 |
| 带载 | 1000/1000 | 12 → 38 | 4.12 / 3.67 / 44.12 / 4.00 |

## 五模块短测

两轮为独立服务实例。采样周期 5 秒，表内不计启动时的基线样本。原始记录在 `short1/` 和
`short2/`，仓库保留[本次环境、IPC、停机和短测数据摘要](ubuntu-preflight.json)。
摘要中的 rss_kib_by_5s 包含启动首样，summary 只统计计时区间。修改验收工具后的工作树另做
完整构建，CTest 32/32（含新增的稳定性判据测试），见 `review-ctest.log`。

| 服务 PID | 计时 | 有效样本 | 线程 / FD | CPU 中位数 | 基线 → 末段 RSS 中位数（KiB） |
|---|---:|---:|---|---:|---:|
| 57592 | 95.10 s | 19 | 4 / 67 | 5.8% | 11244 → 24124 |
| 58549 | 221.38 s | 44 | 4 / 67 | 4.1% | 11224 → 17396 |

首轮末段仅 12 秒。第二轮降低已取证后的查询频率，增加 120 秒停载观察，再比较首尾各 12 秒。
第二轮 RSS 峰值 21220 KiB，末段回落但仍比基线高 6172 KiB。两轮查询频率和时间均不同，
不能将差值变化归因于某一个因素。短测不足以判断长期漂移。

第二轮安装版服务的 started_ns 为 4654666647335。以下均为匹配的单次 CLI 观测。

| 场景 | 目标 | 实测 |
|---|---|---|
| CPU | PID/TID 58662 | 使用率 100.04%，runtime_valid 为 true，运行 999547853 ns |
| Syscall | PID 58727 | write 累计 615 次，无错误 |
| Memory | PID 58807 | RSS 141096 KiB |
| Lock | PID 58890 | 4 个线程共等待 4 次 |
| I/O | fio PID 58922，设备 7:0 | 匹配窗口写 10 次，fio 总写入 16 MiB |

两轮均无自动重启、资源缺样、队列或跨窗容量丢弃，停机退出码均为 0，已检查线程、Socket、
BPF 程序和 loop 回收。最终报告的 I/O 上报与接收分别为 611/611 和 852/852，RingBuffer 丢弃为零。
另有 18 和 42 次完成通知未匹配开始记录，尚未逐条归因，正式测试须持续记录该计数。

## 重跑方式

先检查 `systemctl show kylinrcad -p ActiveState -p FragmentPath`。本机首次测试前没有已装服务或用户配置。
以下命令使用新的构建和证据目录，需有 BTF、systemd、bpftool、fio、stress-ng、loop 和 BPF 权限。

```bash
set -e
base=0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1
d="$PWD/build/w65-$(date +%s)"
mkdir -p "$d/source"
git archive "$base" | tar -xC "$d/source"
bash "$d/source/scripts/gen_vmlinux.sh"
cmake -S "$d/source" -B "$d/full" -DKYLINRCA_CORE_ONLY=OFF
cmake --build "$d/full" -j6
ctest --test-dir "$d/full" --output-on-failure
sudo python3 -B scripts/check_daemon.py --build "$d/full" --suite shutdown --output "$d/shutdown"
sudo python3 -B scripts/check_daemon.py --build "$d/full" --suite config --output "$d/config"
sudo python3 -B scripts/check_logging.py --build "$d/full" --output "$d/logging"
sudo python3 "$d/source/scripts/service.py" install "$d/full"
sudo systemd-analyze verify /etc/systemd/system/kylinrcad.service
sudo systemctl start kylinrcad
sudo systemctl show kylinrcad -p MainPID -p NRestarts -p ActiveState
sudo /usr/local/bin/kylinrca_client status
```

候选版本的 `config/kylinrca.conf.example` 已显式开启五模块。核对安装后的 `/etc/kylinrca/kylinrca.conf`，
保留全部五个 `enable_模块名=true` 和 `window_ms=1000`，将下列字段各设置一次。已有配置会被安装器保留。

```ini
enable_resource_monitor=true
resource_interval_ms=5000
resource_output_path=/var/log/kylinrca/resources.ndjson
```

```bash
sudo python3 "$d/source/scripts/service.py" install "$d/full"
sudo systemctl restart kylinrcad
sleep 3
sudo /usr/local/bin/kylinrca_client status
sudo journalctl --namespace=kylinrca -u kylinrcad -n 20 --no-pager
sudo tail -1 /var/log/kylinrca/resources.ndjson
sudo python3 -B scripts/check_ipc.py --client /usr/local/bin/kylinrca_client \
  --socket /run/kylinrca/kylinrca.sock --rounds 250 --output "$d/baseline"
```

带载轮按 [IPC 复测](../w6-ipc/README.md) 启动 `CPU_WORKLOAD` 与 `SYSCALL_WRITE_WORKLOAD`，
继续用上面的已安装客户端和同一 Socket，输出改到 `"$d/loaded"` 并增加 `--require-events cpu syscall`。
本轮用 `build/w65-0b3fbec/ipc.py` 调用同一 `run_validation`，退出时回收两个子进程。
先完成停机和重装，再单独短测。以下入口只供本轮测试环境使用，会启动并停止已安装的服务。

```bash
sudo systemctl stop kylinrcad
sudo python3 "$d/source/scripts/service.py" uninstall
sudo python3 "$d/source/scripts/service.py" install "$d/full"
sudo python3 -B scripts/check_stability.py --build "$d/full" --output "$d/short"
```

## 正式计时方案

仅在正式验收时给短测入口加 `--six-hours`，另选全新输出目录。启动前核实版本、配置和时钟，
确保 WSL 不休眠。启动三秒后开始计时。预热 600 秒、基线 900 秒，按 CPU、Syscall、Memory、Lock、
I/O 顺序执行六轮轻量脉冲，每个负载后恢复 600 秒。最后留足两个清理周期，补齐空闲时间，
以 900 秒末段空闲作对照。等待期间每 30 秒以内通过 CLI 和 systemd 核对一次，资源每 5 秒取样。
CPU 和 Syscall 各持续约 8 秒，Memory 触页 128 MiB 并限制地址空间，锁用四线程竞争 900 ms。
fio 复用项目配置，本次实际运行约 4 秒、限速 4 MiB/s，仅写本轮新建的 128 MiB loop 镜像。
以 fio JSON 实测为准，场景文件的 runtime=4 覆盖命令行中传入的 8。

- `timeline.jsonl` 留存单调时间、阶段、systemd 和完整 status。每阶段目录保存子进程、命令、CLI 证据与日志。
  身份变化、重启、阶段失败、中断、清理失败均不能拼接续跑。
- `resources.ndjson` 仅保留匹配 PID 和 started_ns 的资源记录。首样无差分基线，不纳入计时区间。
  按 5 秒周期估算丢失条数，同时报告最大间隔、不可用读数、排队及跨窗丢弃。缺样影响判读须重新测试。
- 对照相同采样和查询频率下首尾空闲 RSS 中位数，报告差值、全程范围和逐轮恢复中位数。
  若同阶段中位数持续上升且末段仍在增长，须进一步区分进程留存、分配器高水位和泄漏。
  FD、线程数逐轮比较并检查末段是否回落。单次峰值或短测差值不能证明长期漂移。
  `results.json` 的 passed 仅指采集、身份和清理检查，资源趋势及两端结论仍需人工审核。
