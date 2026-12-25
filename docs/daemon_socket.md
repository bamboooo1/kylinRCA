# daemon 统一快照、诊断与 Socket 查询

`kylinrcad` 统一采集 Syscall、CPU、Lock、I/O 和 Memory。`kylinrca_client` 通过 Unix Domain Socket
查询状态、热点和已有报告。启动和查询命令见 [README](../README.md#启动与查询)。

查询仅读取 daemon 已发布的快照。线程分工、窗口归属与异常规则见 [架构说明](../design.md)，
模块开关与阈值见 [配置说明](module_configuration.md)。

## 最小协议

- AF_UNIX、SOCK_STREAM，一次连接发送一个请求并读取一个响应，随后服务端关闭连接。
- 请求区分大小写，以一个 LF（`\n`）结束：`status\n`、`top\n`、`report\n`、`report-markdown\n`。
  不接受参数、空格或 CRLF。首行最多 64 字节（含 LF），按字节计数。首行后的内容仅丢弃，
  不计入长度，也不产生第二条响应。
- 请求可以分多次发送；响应也可能分多次收到，不能把一次 recv 当成消息边界。
- 响应是 UTF-8 单行 JSON，以 LF 结束；客户端读取到 LF 即取得完整响应。
- 成功：`{"ok":true,"command":"status","data":{...}}`。
- Markdown 的多行正文封装在 `report-markdown` 响应的 `data.markdown` 字符串中。
  CLI 使用 `report --format markdown` 请求并解码正文。默认 `report` 和显式 `--format json` 使用原来的 JSON 查询。
- 空命令或未知命令：`{"ok":false,"error":"unknown_command"}`。
- 前 64 字节内没有 LF 时，立即返回 `{"ok":false,"error":"request_too_long"}`。
  例如 63 个 `x` 加 LF 长度合规，返回 `unknown_command`。64 个 `x` 已超限，无需继续等 LF。
- 接通后有 1 秒收齐首行，响应准备好后另有 1 秒将整条响应写入 Socket。两段分别按单调时钟计时，
  分段收发不会重置期限。请求超时直接关闭连接，响应超时可能只收到部分数据，缺少 LF 表示响应不完整。
  发送使用 MSG_NOSIGNAL，对方提前断开不会因 SIGPIPE 终止 daemon。

服务端一个线程依次处理客户端，监听等待队列设置为 8。慢客户端可能使其他查询排队，
不阻止分析线程发布新快照。排队时间和报告生成时间不计入上述收发期限。
CLI 的单次收发等待超时仍为 3 秒。协议没有订阅和长连接。

## CLI 退出码与输出

| 退出码 | 含义 | 输出 |
| --- | --- | --- |
| `0` | 查询成功或显示帮助 | 标准输出为一行 JSON、Markdown 正文或帮助信息，标准错误为空 |
| `1` | 连接、收发、协议或输出失败 | 标准错误说明原因，服务端返回的错误码原样保留 |
| `2` | 命令或选项不合法，包括空路径和超长路径 | 标准错误显示原因和用法，标准输出为空 |

Linux 的 `--socket` 文件路径最多为 107 字节。路径合法但不存在，或没有进程监听时，
客户端会在标准错误中显示路径并提示检查 `kylinrcad`。

客户端收到 LF 后才检查响应外层结构和命令回显，Markdown 还需成功解码才会输出。
服务端报错、响应截断或等待超时时，标准输出为空。如果管道读端提前关闭或重定向目标空间不足，
已写入的内容可能不完整，脚本应同时检查客户端退出码。

## status

| 字段 | 含义 |
| --- | --- |
| `state` | 服务可查询期间为 running；启动失败不提供查询服务 |
| `pid` | daemon 自身 PID |
| `started_ns` | 本次开始初始化采集时的单调时钟时间 |
| `updated_ns` | 当前公共窗口的结算截止时间，首次为 started_ns |
| `snapshot_id` | 本次 daemon 运行内递增的发布序号；同一 tick 的多次发布也各有一个序号 |
| `completed_windows` | 已结算的完整窗口数，启动时为 0。延迟唤醒可增加多次，尾窗不计入 |
| `window_ms` | 公共结算周期。CPU 和 Memory 分别配置采样周期 |
| `window_start_ns`、`window_end_ns` | 本批公共窗口边界，初始快照两者均为 `started_ns` |
| `cpu_sample_interval_ms` | CPU 的生效采样间隔，未配置时等于 `window_ms` |
| `late_syscalls` | 完成时间早于当前窗口起点、只能纳入运行期累计的调用数 |
| `pending_events` | Syscall、Lock、I/O 跨窗暂存区的总容量 `capacity`、发布时深度 `depth`、运行期峰值 `peak` 和累计丢弃数 `capacity_drops` |
| `modules` | syscall/cpu/lock/io/memory 的实际启用状态，保持原有五个布尔值 |
| `requested_modules` | 同样五个键，配置解析后的请求，包含默认开启项 |
| `allow_module_fallback` | 本次启动是否允许跳过确认不支持的探针 |
| `degraded_modules` | 按模块名记录实际跳过原因，无降级时为 `{}` |
| `queue_dropped` | 截至当前 tick 入队的用户态队列满累计拒收数，report 同步提供。计数增长期间诊断依据可能不完整 |
| `processed_events` | 分析线程自启动以来消费的四类事件数量，不包含 tick |
| `sampling` | syscall/cpu/lock/io 的采样状态，取值为 disabled、waiting_for_sample、ok、unavailable |
| `cpu_scheduling_evidence_valid` | 有 CPU 使用率窗口时报告调度证据的有效性；没有该窗口时为 null |
| `io` | I/O 累计读写、字节、无效/迟到/容量丢弃和 `probe` 计数；禁用时为 null |
| `memory` | Memory 采样状态、采样间隔和最近样本 |

当某项 `requested_modules` 为 false 时，用户已关闭该模块。请求为 true 且 `modules` 为 false
时，查看 `degraded_modules` 对应项。示例为 Core-only 中跳过 Lock 的一条记录。

```json
{"lock":{"status":"not_built","stage":"build","error":0,"reason":"Probe omitted by core-only build"}}
```

`status` 取 `not_built` 或 `unsupported`，`stage` 取 `build`、`btf`、`tracepoint` 或 `kprobe`，
`error` 是底层负错误码，没有底层错误时为 0。启动日志用 `off`、`enabled`、`degraded` 标明三种状态，
降级另有告警。初始快照和后续窗口采用同一决策。被跳过的探针与用户关闭时一样，采样状态为
`disabled`，`top` 与 `report` 的对应项为 `null`，不贡献诊断。严格失败时没有可查询的 Socket，查看启动错误日志。

消费计数包含随后被分析器拒绝的事件。跨窗暂存事件在交给分析器时计入 `processed_events`。
所有未来窗口共用 65,536 条额度，超限时只丢弃新到的跨窗事件，计入 `pending_events.capacity_drops`，
不计入消费量、入口队列丢弃或 I/O 模块内部的容量丢弃。I/O 累计迟到计数为 `status.data.io.late_events`，
Lock 分析器的细分计数在 `report.data.lock`。
所有时间戳和耗时以纳秒计；时间戳使用 CLOCK_MONOTONIC，不是日历时间。
Syscall、Lock 和 I/O 结算的空窗仍是可用窗口。CPU 未到采样期限的空窗为 `waiting_for_sample`。
到期却没有有效差分将中断连续确认并标记 `unavailable`。同窗已有有效样本时保留汇总及 `failed_samples`。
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

Syscall、Lock、I/O 以完成时间归入 `[window_start_ns, window_end_ns)`。恰好落在右边界的事件进入下一窗。
Syscall 的运行期累计结果另存于 report。CPU 使用真实差分加权，`runtime_valid=false` 表示运行证据不可用。
CPU 和 Memory 的 `sample_start_ns`、`sample_end_ns` 单列实际采样时间，前者覆盖有效差分，后者标记最后一轮 RSS 样本。
没有读数的窗口不显示旧热点。
Lock 读取最近结算窗口，仅排名 wait_count>0 的对象。I/O 仅排名有样本设备，
没有样本但仍处于恢复观察的告警保留在 report，不作为本轮热点。

各模块热点使用同一对公共时间边界。I/O 还含 `window_complete`，
最终不足整窗的结果为 false，尾窗不改变连续异常/恢复次数。

## report

外层含 `snapshot_id`、`updated_ns`、`final`、`window_start_ns`、`window_end_ns`、
`window_complete`、`completed_windows`、`pending_events`、`diagnoses`、`window_diagnoses` 和五个模块明细。
禁用的模块和还没有窗口的 CPU、Lock、I/O、Memory 明细为 `null`。
`pending_events` 与同一快照的 status 一致。实采脚本读取逐窗报告时会检查是否发生过暂存丢弃。

- `data.syscall` 含 `since_ns`、`until_ns` 和 `processes`。累计表会清理已退出且超过 60 秒无事件的进程。
- `data.cpu` 含系统使用率、有效的调度等待汇总、窗口和实际配置 `thresholds`。
  `sample_count` 只统计有效差分，`valid_duration_ns` 为它们的真实时长之和。`sample_start_ns` 到
  `sample_end_ns` 是首尾读数的跨度，期间可能有采样中断。各线程使用率与 runtime 有效性见 `top.data.cpu.items`。
- `data.memory` 有 `sample_count`、`sample_start_ns`、`sample_end_ns`、`min_available_percent`、
  `min_available_ns`、`reclaim_duration_ns`、`direct_reclaim_scanned_pages_delta`、
  `direct_reclaim_scanned_pages_per_sec`、`oom_intervals` 和 `oom_kills_delta`。
  增量仅累加有效差分，没有有效区间时为 `null`。`status.data.memory.sample` 仍是本窗最后一次真实采样。
- `data.lock` 含当前窗口的逐锁等待指标、阈值和分析器的累计接收、拒收与迟到计数。
- `data.io` 含已结算窗口的设备样本数、字节、读写次数、错误、平均延迟、P95/P99 及窗口拒收计数。
  `window_abnormal` 是当窗的指标判断，尚待确认的连续次数在设备统计中。活动告警的连续次数在其证据中。
- `data.diagnoses` 是五模块当前已确认的告警数组。每项含 `type`、`target`、`window`、
  `confidence` 和 `evidence`。恢复观察期间，`window` 仍指向最近一次满足条件的证据窗口。
  CPU 或 Memory 尚未到采样期限时，即使本窗明细为 `null`，活动告警仍在，证据时间保持不变。
  空窗不会把此前的触发重复记入 `window_diagnoses`。
  Lock 和 I/O 的 `evidence.recovery_windows` 表示当前恢复进度。告警恢复后从数组撤下，
  可结合 `status.data.sampling` 和 `status.data.memory` 确认采样可用性。

- `data.window_diagnoses` 保留本窗真实采样中确认的 CPU 和 Memory 告警。每种类型保留一份，
  较高置信度优先，同级取首次。它和当前告警可重叠。窗内 OOM 后已经恢复时，
  这里仍能查到触发时间和证据，`diagnoses` 中已无对应的活动告警。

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

`report --format markdown` 输出《服务端诊断报告》。标题和标签使用中文，异常类型、诊断对象类型、
置信度、对象标识字段和证据字段与 JSON 保持一致。没有告警时显示“当前无告警”。
分开查询两种格式时，用 JSON 的 `snapshot_id` 与 Markdown 的“快照编号”核对是否同一批次。

### JSON 与 Markdown 对照

固定快照回归和 Memory 实采共用 `scripts/validation_common.py` 的报告校验逻辑。编号相同时，
核对更新时间、最终报告标记和告警数量，再逐条核对异常类型、诊断对象、证据窗口、置信度及全部证据。
例如证据中的布尔值 `true` 与数字 `1` 视为不同。JSON 中 `diagnoses` 为空数组时，
Markdown 会显示“当前无告警。”，随后仍可列出以“窗内确认 · ”开头的历史证据。
两个数组分别核对，禁止把历史证据混入当前告警。

- 固定快照回归期间不发布新快照，两种格式的编号必须相同。跨窗用例会主动在两次查询之间发布新快照，
  验证旧 JSON 不会与新 Markdown 比较。
- `scripts/check_memory.py` 在空闲、负载、恢复三个阶段分别取样。若查询跨越快照，
  脚本会在阶段时限内重新取样。同批内容有差异时立即报错。
  验收目录中 `results.json` 的 `report_checks` 记录每次对照的阶段及两个编号。
  可用编号在 `queries.jsonl` 查找完整报告，并与各阶段保存的 `idle.md`、`load.md`、`recovered.md` 核对。

### 验收查询日志

`check_daemon.py`、`check_memory.py` 和 Pi 场景的循环查询仍逐次执行、校验并记录。
同一个 daemon 的快照编号递增。日志逐行保留 `status`、`top` 和每个快照的首份完整 `report`。
再次读到同一快照时，脚本先核对报告内容，再用 `report_ref` 指向同一文件中完整报告的行号，第一行编号为 1。
如果同一编号返回不同内容，脚本保留两份原文并报告验收失败。

例如 Memory 进入负载阶段时仍读到空闲阶段的快照，日志保留当前阶段及原文位置。

```json
{"phase":"load","response":{"ok":true,"command":"report","data":{"snapshot_id":3},"report_ref":42}}
```

用 `sed -n '42p' queries.jsonl` 可查看该次报告的完整内容。Pi 的 `cli-queries.jsonl` 直接记录响应，
`report_ref` 位于顶层。daemon 标准输出的逐窗报告和 `check_ipc.py` 的压测记录格式不变。

### 标准输出迁移

daemon 标准输出统一为逐行 JSON，每行形如 `{"type":"daemon_report","data":{...}}`，
`data` 与该批次的 Socket `report` 数据一致，最后一行带 `data.final=true`。
最后一行还包含同批的 `data.io_health`，可用 `jq -c 'select(.data.final) | .data.io_health'`
核对退出时的 I/O 累计计数及探针健康。平时通过 `status.data.io` 查询这一组计数。
每个完整公共窗口只输出一次。采样、告警确认和全局发布可以发生在不同时间。
补算时读取 stdout 可见逐窗结果，Socket 只提供最近一次发布的快照。
若 Syscall、Lock 或 I/O 在停机截止时刻 T 完成，尾窗的排他右端点为 T + 1 ns。
T 恰好是整窗边界时，先输出截至 T 的完整窗口，再输出 `[T, T + 1 ns)` 的最终尾窗，
只有后者带 `final=true`，两份报告的 `completed_windows` 相同。
原始事件专项与 daemon 共用探针和 RingBuffer 接收。daemon 运行日志走标准错误。

## Memory 查询与规则

Memory 的开启方式见 [README](../README.md#启动与查询)，参数和默认值见 [Memory 配置](module_configuration.md#memory)。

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
| `waiting_for_sample` | 本窗未采样，或至少一条计数器已有首读但尚无差值 |
| `ok` | 当前可用率和两个计数器的差值均可用 |
| `unavailable` | 至少一项系统证据缺失、无效、读取失败或发生计数回退 |

KiB 原始读数和累计计数的差值都有 `state` 和 `value`，例如有效零为 `{"state":"valid","value":0}`，
初值为 `{"state":"no_baseline","value":null}`。差值只计算相邻有效读数。
字段缺失（`missing`）或读取失败（`read_failed`、`permission_denied`）后丢弃旧基线；
字段格式或取值非法时标记 `invalid`。计数回退的窗口标记 `counter_reset`，
下轮从本次的新基线开始做差。进程退出、无法访问、没有 VmRSS 和读取失败各自计数；
权限策略若让内核返回 ENOENT，只能观察到进程路径消失。RSS 缺失不会中断系统级规则。

`data.diagnoses` 用系统对象输出内存压力、直接回收和 OOM 风险告警，证据只包含当前触发窗口中有效的读数。
确认恢复和证据中断都可能使告警撤下，可用上表状态和分项读数区分。 [Memory 分析规则](../design.md#memory)

## 路径与权限

默认 /run/kylinrca/kylinrca.sock，可由公共 socket_path 修改；自动创建缺失父目录，
目录权限遵循 umask，Socket 在监听前设为 0600。root 启动的 daemon 使用 sudo 查询。

daemon 在同目录创建并复用 `<socket_path>.lock`，从启动到清理结束持有独占锁。
同一路径的第二个实例拿不到锁会立即退出。进程退出或被 SIGKILL 后内核释放锁，
锁文件保留，运行时不要删除它。请使用只有可信用户可修改的目录，文件锁只约束遵守该协议的实例。

进程被 SIGKILL 后可能留下 Socket 路径，下次启动时由 daemon 自动探测，无需手动删除。
绑定遇到地址占用时，daemon 只检查属于当前有效用户的 Socket。
Linux 数据报探测返回 `ECONNREFUSED` 且设备号、inode 未变时，删除失效入口并重试绑定一次。
其他程序已经绑定但尚未监听的入口、正在监听的入口、普通文件和符号链接都会保留。
正常退出或绑定后启动失败时，同样核对文件身份再清理，保留父目录。

## 慢连接回归

运行 `ctest --test-dir build -R '^daemon_integration$' -V` 可查看四种慢连接的等待时间。
测试使用正式的 Socket 服务和快照仓库。客户端只发出部分请求，或请求 8 MiB 测试报告后停止读取。
持续慢发和慢读场景每隔 220 ms 分别发送 1 字节或读取最多 256 KiB。保持慢连接打开，
先发布两次快照，再用另一条连接查询 `status`，核对进程 PID 和最新窗口计数。

本地 x86_64 单次回归记录如下。计时从发出不完整请求或观察到报告首字节开始，包含两次发布耗时。

| 场景 | 发布两次快照 | 至排队的 status 完成 |
| --- | ---: | ---: |
| 请求未写完 | 1.9 ms | 1.002 s |
| 不读响应 | 5.4 ms | 1.002 s |
| 持续慢发 | 1.9 ms | 1.000 s |
| 持续慢读 | 2.3 ms | 1.001 s |

另用仅启用 Memory 的 `kylinrcad` 和正式 CLI 验证，公共窗口为 200 ms。
在请求未写完、持续慢发两次等待期间，同一 PID 的 `completed_windows` 依次从 0 增至 5、再增至 10。

## 连续 1000 次 CLI 查询

先启动服务，再将实际路径传给压测脚本。以下示例查询由 root 启动的服务。
两轮实测结果、逐次记录和已安装服务的负载复测命令见 [W6 IPC 验收](w6-ipc/README.md)。

```bash
sudo python3 -B scripts/check_ipc.py --socket /run/kylinrca/kylinrca.sock --client build/kylinrca_client
```

默认顺序执行 250 轮，每轮依次运行 `status`、`top`、`report`、`report --format markdown`。
每次启动一个客户端，单次进程限时 5 秒。失败后继续下一条，不重试。可用 `--rounds 2` 做短测。
脚本不会启动或停止服务。异常连接用例在 `daemon_integration` 中单独执行。

脚本打印本次记录目录，也可用 `--output` 指定一个尚不存在的目录。
`queries.jsonl` 按序记录命令、耗时、退出码、快照编号及错误。耗时从启动 CLI 到读完输出并回收进程，
超时或无法启动时退出码为空。`results.json` 保存失败序号、首末状态和每条命令的成功数、失败数、
P95 及最大耗时。P95 包含失败尝试，取耗时升序排列后第 ⌈0.95 × 次数⌉ 个值。

另做受控负载验收时，先在外部运行对应负载，再加上例如 `--require-events syscall cpu`。
此时首末 `status` 之间至少要推进两个公共窗口，且两个模块的累计事件数均需增加。
若固定轮数用时过短，可在这次独立验证中增加 `--rounds`。仅启用 Memory 时没有 BPF 事件计数，
可查看快照编号和窗口进度。任何请求失败或指定的进度检查未通过，脚本都返回 1。

## 提交前完整验证

在 Ubuntu 的完整构建上运行综合功能回归：

```bash
ctest --test-dir build --output-on-failure
sudo python3 -B scripts/check_daemon.py --build build --suite all
```

非特权回归包含五模块合成事件、JSON/Markdown 对照、配置、窗口边界、并发快照、慢连接、
分段协议及 Socket 清理。`all` 运行一套综合功能回归，包括 Socket、停机、模块配置、
CPU 压力和原始探针、I/O、Lock、Memory 与开关模式。需要 BPF、BTF、临时 loop 权限和
`stress-ng`、`fio`、`losetup`、`bpftool`。结果默认保存在 `/tmp/kylinrca-daemon-validation/run-*/results.json`，
同目录保存环境、配置、[验收查询日志](#验收查询日志)和分场景日志。

```bash
sudo python3 -B scripts/check_daemon.py --build build --suite cpu
sudo python3 -B scripts/check_daemon.py --build build --suite shutdown
sudo python3 -B scripts/check_daemon.py --build build --suite io --repeat 1
sudo python3 -B scripts/check_daemon.py --build build --suite io-probe
sudo python3 -B scripts/check_daemon.py --build build --suite lock
sudo python3 -B scripts/check_daemon.py --build build --suite memory
sudo python3 -B scripts/check_daemon.py --build build-core --suite pi-core
```

- [停机专项](w6-shutdown/README.md)在同一路径连续启动临时 daemon，覆盖 SIGINT、SIGTERM、重复信号、
  慢客户端及带负载退出。接待线程先退出，最终报告从本轮 `daemon.json` 的最后一行核对。
- `--repeat` 只控制 `all` 或 `io` 中的 I/O 共存轮数，默认三轮，每轮以新建的 128 MiB loop 镜像运行 fio。
  I/O 测试阈值写入临时配置。综合用例里的 pthread 竞争和无竞争对照各运行一次。
- 需要重复 Lock 原始事件和分析回放时，用 `sudo python3 -B scripts/check_lock_rca.py --build-dir build --rounds 3`。
  `--rounds` 分别应用于每个选定的 mutex 场景。专项重复与综合回归是不同的验证口径，W5 正式多轮稳定性验收另行开展。
- CPU 压力期间以 `status.sampling.cpu` 和 `cpu_scheduling_evidence_valid` 核对连续已发布窗口，
  并覆盖停载后结算的第一个窗口。同批报告用于匹配真实负载 PID/TID、runtime 和有效恢复窗。
  该状态反映相邻 CPU 快照中特定错误计数汇总是否发生变化。CPU 原始专项提供逐项内核计数，
  `check_daemon.py` 的 CPU 压力场景仅记录该场景所需的证据。
  `check_ipc.py` 在每次 `status` 的逐条记录中保存窗口及四类累计事件计数。
- `python3 -B scripts/check_memory.py --build build` 可以普通用户执行 Memory 实采。256 MiB 为默认测试负载上限，
  测试阈值按读到的空闲余量计算。日志随临时路径输出，超时详见对应的 `results.json`。
- `pi-core` 适用于 Core-only 构建的核心采集检查。目标 ARM64 内核和实机部署证据见 [树莓派部署](pi_capability.md#当前部署与验收)。
