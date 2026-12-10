# daemon 统一快照、诊断与 Socket 查询

`kylinrcad` 统一采集 Syscall、CPU、Lock、I/O 和 Memory。`kylinrca_client` 通过 Unix Domain Socket
查询状态、热点和已有报告。启动和查询命令见 [README](../README.md#查询运行中的-daemon)。

## 职责与数据流

五个模块的用户态代码按模块名放在 `include/` 和 `src/` 下，例如 CPU 的分析接口是
`include/cpu/analyzer.h`，实现是 `src/cpu/analyzer.cpp`。每个模块都可按
`collector`、`config`、`analyzer`、`report` 的职责查找代码。Lock 和 Syscall
的用户态采集配置在各自的 `collector.h`，事件仍由公共 RingBuffer 接收。
CPU 的采集辅助实现与 Memory 的原始样本类型分别归在模块的 `collector/` 子目录，
I/O 的最近窗口和探针健康数据在 `io/report.h` 定义，由报告层接入统一快照。

| 位置 | 职责 |
| --- | --- |
| `src/kylinrcad.cpp` | 配置、CPU/内核健康与 Memory 采样、定时与停止通知 |
| `src/bpf_probe.cpp` | 供 daemon 和专项共用的加载、挂载与断开流程 |
| `src/daemon_analysis.cpp` | 分析线程独占 Analyzer，处理队列、结算窗口并制作快照 |
| `IoSnapshot` | I/O 启用状态、累计计数、最近窗口、探针健康数据的值副本 |
| `DaemonSnapshot` | 同批保存 status/top/report JSON 与供 Markdown 渲染的统一诊断 |
| `src/daemon_snapshot.cpp` | 调用各模块的报告接口，汇总已确认的告警并组装快照 |
| `src/diagnosis_reporter.cpp` | 从同一份诊断结果渲染 JSON 和 Markdown |
| `SnapshotStore` | 唯一共享仓库，在锁外准备快照，仅在交换或读取共享指针时加锁 |
| `src/unix_socket_server.cpp` | 独立线程接收请求，读取只读快照，在锁外发送答案 |

原来的 IoSnapshotStore 已合入统一发布机制。模块负责分析，快照负责保存结果，
Socket 负责通信；查询不重新分析，也不直接访问 Analyzer。

主线程把事件和 AnalysisTick 放进 EventQueue。事件用于累计统计，只有分析线程处理
tick 时才结算并发布快照。Lock 和 I/O 按完成时间判断归属，跨到下一窗口的记录先暂存，
等 tick 打开相应窗口后再加入统计。恰好在结束边界的记录，Lock 计入下一窗，
I/O 计入当前窗。

Memory 样本在主线程读取 procfs 后移入 `AnalysisTick.memory`，由队列持有直到 worker 取走。
当只有 Memory 到期时，worker 更新 Memory 结果与快照的 `updated_ns`，公共窗口边界和
`completed_windows` 沿用上一次公共 tick。Syscall 的热点继续读取最近完成的公共窗口。
Memory 与公共窗口同时到期时可合用一条 tick。

如果一条 tick 跨过多个完整窗口，分析线程逐窗结算 Lock 和 I/O，每份结果在被替换前
先发布，CPU 和 Syscall 沿用这条 tick 的同一份结果。SnapshotStore 对新查询提供最新
快照，已经开始的查询可继续持有旧快照，直到使用完毕。
排序、报告渲染和 Socket 收发都不持仓库锁，采集线程也不使用这把锁。

停止时先结束 Socket 接待，再解除四种探针、消费尾部，投递 final tick。
分析线程结算 Lock/I/O 尾窗，输出一条 `final=true` 的统一报告，队列关闭排空后退出。
final tick 不增加公共窗口计数，也不确认新的 Syscall 告警。

## 最小协议

- AF_UNIX、SOCK_STREAM，一次连接发送一个请求并读取一个响应，随后服务端关闭连接。
- 请求区分大小写，以一个 LF（`\n`）结束：`status\n`、`top\n`、`report\n`、`report-markdown\n`。
  不接受参数、空格或 CRLF；最多 64 字节，包含 LF。只处理第一行，其后内容忽略。
- 请求可以分多次发送；响应也可能分多次收到，不能把一次 recv 当成消息边界。
- 响应是 UTF-8 单行 JSON，以 LF 结束；客户端读取到 LF 即取得完整响应。
- 成功：`{"ok":true,"command":"status","data":{...}}`。
- Markdown 的多行正文封装在 `report-markdown` 响应的 `data.markdown` 字符串中。
  CLI 使用 `report --format markdown` 请求并解码正文。默认 `report` 和显式 `--format json` 使用原来的 JSON 查询。
- 空命令或未知命令：`{"ok":false,"error":"unknown_command"}`。
- 超长命令：`{"ok":false,"error":"request_too_long"}`。
- 不完整请求在断开或收发等待约 1 秒没有进展时关闭。发送使用 MSG_NOSIGNAL，
  对方提前断开不会因 SIGPIPE 终止 daemon。

服务端一个线程依次处理客户端，监听等待队列设置为 8。慢客户端可能使其他查询排队，
不阻止分析线程发布新快照。协议没有订阅和长连接。

## status

| 字段 | 含义 |
| --- | --- |
| `state` | 服务可查询期间为 running；启动失败不提供查询服务 |
| `pid` | daemon 自身 PID |
| `started_ns` | 本次开始初始化采集时的单调时钟时间 |
| `updated_ns` | 当前快照对应的 tick 时间，首次为 started_ns |
| `snapshot_id` | 本次 daemon 运行内递增的发布序号；同一 tick 的多次发布也各有一个序号 |
| `completed_windows` | 已处理的公共 tick 数，启动时为 0，最终尾窗与单独的 Memory tick 均不计入 |
| `window_ms` | 公共采样周期，Memory 有单独的 `sample_interval_ms` |
| `modules` | syscall/cpu/lock/io/memory 的实际启用状态 |
| `processed_events` | 分析线程自启动以来消费的四类事件数量，不包含 tick |
| `sampling` | syscall/cpu/lock/io 的采样状态，取值为 disabled、waiting_for_sample、ok、unavailable |
| `cpu_scheduling_evidence_valid` | 有 CPU 使用率窗口时报告调度证据的有效性；没有该窗口时为 null |
| `io` | I/O 累计读写、字节、无效/迟到/容量丢弃和 `probe` 计数；禁用时为 null |
| `memory` | Memory 采样状态、采样间隔和最近样本 |

消费计数包含随后被分析器拒绝的事件，并非 BPF 内核总数。I/O 累计迟到计数为 `status.data.io.late_events`，
Lock 分析器的细分计数在 `report.data.lock`。
所有时间戳和耗时以纳秒计；时间戳使用 CLOCK_MONOTONIC，不是日历时间。
Syscall、Lock 和 I/O 结算的空窗仍是可用窗口。CPU 当前使用率不可用时会中断连续确认并撤下 CPU 告警。
CPU 使用率可读但调度证据不足时，保留使用率规则；I/O 健康读数缺失时 `status.data.io.probe=null`，
该窗口已经收到的 I/O 事件仍可参与分析。

## top

外层含 snapshot_id、updated_ns、limit=10 和五个模块，每个模块有 window_start_ns、window_end_ns、
sort_by、items。未启用或没有已结算结果时为 null，有窗口但没有热点时 items 为 []。

| 模块 | 责任对象 | 主排序字段 |
| --- | --- | --- |
| syscall | PID + 系统调用编号 | total_duration_ns 降序 |
| cpu | PID + TID | usage_percent 降序 |
| lock | PID + futex 地址 | total_wait_ns 降序 |
| io | 设备主/次编号 | p95_duration_ns 降序 |
| memory | PID | rss_kib 降序 |

主指标相同，按 PID/调用编号、PID/TID、PID/锁地址或设备主/次编号升序；每模块最多 10 项。
CPU 百分比保留可回读精度。锁地址使用十六进制字符串，避免浮点数转换损失。

Syscall 按两次 tick 之间消费的已完成调用统计，发布后清空本轮记录；它的 tick 区间
与事件真实时间可能因队列和缓冲区排空略有偏差，累计结果另存于 report。
CPU 使用 /proc 和 BPF runtime 的真实采样窗口，runtime_valid=false 表示读数不可用，
不能解释成零运行时间；本轮未取得 CPU 观测时为 null。
Lock 读取最近结算窗口，仅排名 wait_count>0 的对象。I/O 仅排名有样本设备，
没有样本但仍处于恢复观察的告警保留在 report，不作为本轮热点。

模块各自保留时间边界。I/O 还含 window_complete，
最终不足整窗的结果为 false，尾窗不改变连续异常/恢复次数。

## report

外层含 `snapshot_id`、`updated_ns`、`final`、`diagnoses` 和四个模块明细。
禁用的模块和还没有窗口的 CPU、Lock、I/O 明细为 `null`。

- `data.syscall` 含 `since_ns`、`until_ns` 和 `processes`。累计表会清理已退出且超过 60 秒无事件的进程。
- `data.cpu` 含系统使用率、有效的调度等待汇总、窗口和实际配置 `thresholds`。
  各线程的使用率与 runtime 有效性见 `top.data.cpu.items`。
- `data.lock` 含当前窗口的逐锁等待指标、阈值和分析器的累计接收、拒收与迟到计数。
- `data.io` 含已结算窗口的设备样本数、字节、读写次数、错误、平均延迟、P95/P99 及窗口拒收计数。
  `window_abnormal` 是当窗的指标判断，尚待确认的连续次数在设备统计中。活动告警的连续次数在其证据中。
- `data.diagnoses` 是五模块当前已确认的告警数组。每项含 `type`、`target`、`window`、
  `confidence` 和 `evidence`。恢复观察期间，`window` 仍指向最近一次满足条件的证据窗口。
  Lock 和 I/O 的 `evidence.recovery_windows` 表示当前恢复进度。告警恢复后从数组撤下，
  可结合 `status.data.sampling` 和 `status.data.memory` 确认采样可用性。

| 类型 | 责任对象及证据 |
| --- | --- |
| `SYSCALL_ERROR_BURST` | `process` 的 `pid`，证据含调用编号、样本数、失败次数和失败率 |
| `CPU_HIGH_USAGE` / `CPU_RUNQUEUE_PRESSURE` | `thread` 的 `pid`/`tid`，只有进程时用 `process`，归因证据不足时用 `unknown`；受害线程单独列在证据中 |
| `LOCK_CONTENTION` | `lock` 的 `pid` 和十六进制 `lock_addr`，证据含等待线程数、平均和最大等待耗时 |
| `IO_LATENCY` | `device` 的 `dev_major` 和 `dev_minor`，证据含触发窗口的 P95、P99、样本及拒收计数 |
| `MEMORY_PRESSURE` / `MEMORY_RECLAIM_PRESSURE` / `MEMORY_OOM_RISK` | `system`，证据见下文 Memory 规则 |

`high` 表示直接证据充分，例如有效的 CPU runtime、多个线程的锁等待或样本充足且窗口无拒收的 I/O 分位数。
`medium` 表示已观察到异常，归因或部分旁证仍有限，例如仅有 CPU 使用率、Syscall 负返回值或 I/O 窗口出现拒收。
`low` 表示异常成立但观察不到可归因的对象。无效 CPU runtime 保留 `runtime_valid=false`，统一证据中省略时长。

Syscall 规则读 [syscall.conf.example](../config/syscall.conf.example)，用 `--syscall-config` 指定。
对每个 PID 和调用编号按公共窗口计算失败率，默认至少 20 次、负返回值占比达到 80% 才告警。
多个对象同时达标时选失败次数最多的对象，次数相同按 PID 和调用编号升序。
下一完整窗未达门槛或为空时撤下相应告警。已有累计统计和热点仍用于排查，持续失败也可能来自应用预期的返回值。

`report --format markdown` 从同一份诊断快照输出对象、窗口、置信度和证据。
分开查询 JSON 和 Markdown 时，用 JSON 的 `snapshot_id` 与 Markdown 的 `Snapshot ID` 核对是否同一批次。

### 标准输出迁移

daemon 标准输出统一为逐行 JSON，每行形如 `{"type":"daemon_report","data":{...}}`，
`data` 与该批次的 Socket `report` 数据一致，最后一行带 `data.final=true`。
最后一行还包含同批的 `data.io_health`，可用 `jq -c 'select(.data.final) | .data.io_health'`
核对退出时的 I/O 累计计数及探针健康。平时通过 `status.data.io` 查询这一组计数。
同一个模块窗口可能被后续 Memory tick 再次携带，按窗口边界去重可恢复模块窗口序列。
原始事件专项与 daemon 共用探针和 RingBuffer 接收。daemon 运行日志走标准错误。

## Memory 查询与规则

Memory 默认关闭。在公共配置中设 `enable_memory=true`，用 `--memory-config`
指定模块配置。省略该参数时使用 [memory.conf.example](../config/memory.conf.example)
中相同的默认值。只开 Memory 时直接使用公共示例：

```bash
./build/kylinrcad --config config/memory-only.conf.example --memory-config config/memory.conf.example
# 在另一终端运行
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock status
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock top
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock report
./build/kylinrca_client --socket /tmp/kylinrca-memory.sock report --format markdown
```

| 读数 | 单位 | 用途 |
| --- | --- | --- |
| `/proc/meminfo` 的 `MemTotal`、`MemAvailable` | KiB，procfs 记为 `kB` | 总内存和内核估算的可用内存；两者相除得到 `mem_available_percent` |
| `/proc/vmstat` 的 `pgscan_direct` | 运行以来累计扫描的页数 | 窗内增加量 `direct_reclaim_scanned_pages_delta`，除以实际经过秒数得到 `direct_reclaim_scanned_pages_per_sec`；反映分配路径上的回收活动 |
| `/proc/vmstat` 的 `oom_kill` | 运行以来累计 OOM kill 次数 | `oom_kills_delta` 大于零确认本窗发生 OOM kill |
| `/proc/<pid>/status` 的 `VmRSS` | KiB | 进程当前驻留内存，`top.memory.items` 输出 `pid` 和 `rss_kib`，同值按 PID 升序 |

以上系统读数采用 daemon 可见的 procfs 范围。进程 RSS 可包含共享页，仅用于热点展示。
内存告警统一使用 `target: {"kind":"system"}`。每轮 PID 扫描最多遍历 2048 个目录项，
在相邻目录项之间检查约 20ms 的时间预算和停止标志。超限时下轮从当前游标继续，
`process_scan=partial` 的排名仅覆盖本轮读到的 PID。

`status.data.memory.state` 有四种取值：

| 状态 | 含义 |
| --- | --- |
| `disabled` | 公共配置关闭 Memory |
| `waiting_for_sample` | 等待第一个样本，或至少一条计数器已有首读但尚无差值 |
| `ok` | 当前可用率和两个计数器的差值均可用 |
| `unavailable` | 至少一项系统证据缺失、无效、读取失败或发生计数回退 |

KiB 原始读数和累计计数的差值都有 `state` 和 `value`，例如有效零为 `{"state":"valid","value":0}`，
初值为 `{"state":"no_baseline","value":null}`。差值只计算相邻有效读数。
字段缺失（`missing`）或读取失败（`read_failed`、`permission_denied`）后丢弃旧基线；
字段格式或取值非法时标记 `invalid`。计数回退的窗口标记 `counter_reset`，
下轮从本次的新基线开始做差。进程退出、无法访问、没有 VmRSS 和读取失败各自计数；
权限策略若让内核返回 ENOENT，只能观察到进程路径消失。RSS 缺失不会中断系统级规则。

| 告警 `type` | 触发 | 恢复 |
| --- | --- | --- |
| `MEMORY_PRESSURE` | 可用率 ≤ `available_trigger_percent`（默认 10%） | 可用率 ≥ `available_recovery_percent`（默认 15%） |
| `MEMORY_RECLAIM_PRESSURE` | 直接回收速率 ≥ `direct_reclaim_trigger_pages_per_sec`（默认 2048 页/秒） | 速率 ≤ `direct_reclaim_recovery_pages_per_sec`（默认 256 页/秒） |
| `MEMORY_OOM_RISK` | OOM kill 增加时立即触发；或可用率 ≤ `oom_available_percent`（默认 3%）且直接回收达到触发速率 | 可用率和回收速率均达到各自恢复阈值，且有效 OOM kill 差值为零 |

触发和恢复分别要求连续 `trigger_samples`、`recovery_samples` 个样本，默认各两个。
两个边界之间会中断连续计数；确认恢复前保留最近一次满足触发条件的证据窗口。
必要证据中断时，受影响的告警及其连续计数随即撤下，可从 status 确认中断。
可用率告警通常为 `medium`，伴随超阈值的直接回收时为 `high`；直接回收告警为 `high`。
OOM 风险预警为 `medium`，观察到新增 OOM kill 时为 `high`。
`evidence` 只写入本次触发窗口内有效的指标。所有时间戳使用 CLOCK_MONOTONIC 纳秒。
首次计数采样只建立基线；可用率仍可参与判断，若首样本便触发，可用率窗口的起止相同。

Ubuntu 实采验证脚本连续通过 CLI 查询三个命令，核对空闲期无告警、限额负载的 PID 和 RSS、
系统告警、停止负载后的有效恢复，以及退出和 Socket 回收。脚本取启动前五次可用内存读数的中位数，
把测试触发线和恢复线设在该值减去预计负载的 5/8、3/8 处，给停载后的系统波动留出空间。
默认分配并写入 256 MiB，开始前核对系统和 cgroup v2 余量。结果含配置、日志和完整查询。
如果等待超时，`results.json` 的 `phase_timeout` 会记录采样状态、有效样本数及可用率范围。

```bash
python3 scripts/check_memory.py --build build
python3 scripts/check_memory.py --build build --sigint
# 在具备 BPF 权限的 Ubuntu 上联合运行五个模块
sudo python3 scripts/check_memory.py --build build --with-probes
```

## 路径与权限

默认 /run/kylinrca/kylinrca.sock，可由公共 socket_path 修改；自动创建缺失父目录，
目录权限遵循 umask，Socket 在监听前设为 0600。root 启动的 daemon 使用 sudo 查询。
路径已存在时启动失败，不覆盖其他 daemon 或普通文件。
正常退出或绑定后启动失败时，删除本进程创建的 Socket，保留父目录。
SIGKILL 无法执行清理，确认旧进程退出后再手动删除残留路径。

## 双方测试如何合并

| 原测试 | 原覆盖重点 | 当前归属 |
| --- | --- | --- |
| event_queue_test.cpp | 长度/类型、副本、关闭排空和等待唤醒 | daemon_fixture.cpp 的队列检查 |
| io_daemon_test.cpp | 四类型分发、I/O 边界、迟到、恢复、尾窗、并发快照 | 同一 fixture 的 I/O 边界检查 |
| socket_server_fixture.cpp / socket_server_test.py | 三个查询、排序、断开、慢客户端、路径权限 | daemon_fixture.cpp / daemon_test.py，增加 I/O |
| daemon_config_options_test.py | 模块参数错误和读取顺序 | daemon_test.py 的配置用例 |
| check_daemon_socket.py | 三模块热点身份、runtime、协议、两种停止信号和重启 | check_daemon.py 的 socket 场景 |
| check_daemon_io.py | 临时 loop、fio、四模块重叠、告警恢复和计数闭环 | 统一入口的 io/modes 场景，增加连续 Socket 查询 |
| check_daemon_module_config.py | CPU/Lock 阈值触发与对照 | 统一入口的 config 场景，同时核对 Socket 阈值 |

无特权回归由一个 daemon_integration 用例运行，fixture 使用与真实 daemon 相同的
analyze_events，避免另写一套分析流程。I/O 专用算法和配置的独立单测继续保留。
check_daemon.py 包含完整实采验收：运行入口、Socket 场景、CPU/Lock 配置测试、
I/O 共存与开关模式，以及 CPU、I/O、Lock 原始探针专项和两种 Memory 模式。
进程启动、就绪等待、Socket 查询、报告读取和清理由 `scripts/validation_common.py` 共用。

## 提交前完整验证

1. 编译和无特权回归：

   ```bash
   cmake -S . -B build
   cmake --build build -j4
   ctest --test-dir build --output-on-failure
   git diff --check
   ```

   daemon_integration 覆盖五模块查询、JSON/Markdown 逐字段比对、告警恢复、尾窗、健康计数、
   模块禁用、配置生效、非法/分段请求、提前断开、8MiB 响应、慢客户端发布与路径清理。
   同一测试核对 `kylinrca_client` 的三个查询与 Socket 快照一致，并检查客户端报错和退出码。
   合成事件不代表真实 BPF 实采已通过。

2. 完整实采需要 BPF、BTF 和 loop 设备权限，并安装 `stress-ng`、`fio`、`losetup`、`bpftool`。
   默认包括三轮隔离 fio，I/O 共存场景验证 Syscall 失败率告警与恢复：

   ```bash
   sudo python3 scripts/check_daemon.py
   ```

   默认记录在 /tmp/kylinrca-daemon-validation/run-*，末尾打印实际位置。
   results.json 的 passed 必须为 true；各场景记录查询原文、配置、命令与清理结果。
   fio 只写本轮新建的 128MiB loop 镜像，100μs 是验收阈值，产品默认仍为 10ms。
   CPU 热点身份检查需要测试线程进入前 10；繁忙机器需结合记录排查排名和 runtime。
   Socket 场景持续六秒制造锁竞争，分别核对各测试进程的 PID 和锁地址，避免一次短负载
   落在两次定时快照发布之间而未被查询观察到。查询只返回最近快照，不保存所有历史窗口。

3. 可分场景定位失败，不必重复全部负载：

   ```bash
   sudo python3 scripts/check_daemon.py --suite socket
   sudo python3 scripts/check_daemon.py --suite config
   sudo python3 scripts/check_daemon.py --suite io --repeat 1
   sudo python3 scripts/check_daemon.py --suite modes
   sudo python3 scripts/check_daemon.py --suite cpu
   sudo python3 scripts/check_daemon.py --suite io-probe
   sudo python3 scripts/check_daemon.py --suite lock
   sudo python3 scripts/check_daemon.py --suite memory
   sudo python3 scripts/check_daemon.py --suite pi-core --build build-core
   ```

4. 在终端 1 运行 `sudo ./build/kylinrcad`。终端 2 分别用 `sudo ./build/kylinrca_client`
   执行 `status`、`top`、`report`。确认三次查询都返回 `ok=true`。终端 1 按 Ctrl+C 后，
   确认 Socket 路径消失，重启 daemon 后可以继续查询。

5. PR 分别记录合成事件回归和实采的真实结果。B 拉取分支复测并 Review，作为合并验收。
   2026-11-26 的历史实采记录保留在原报告中，不能代替本次统一快照改动的验收。
