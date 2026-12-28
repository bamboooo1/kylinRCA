# kylinRCA 当前架构

kylinRCA 在 Linux 上采集 Syscall、CPU、Lock、I/O 与 Memory，按窗口聚合并关联异常。
正式入口为 `kylinrcad`。查询由 `kylinrca_client` 通过本机 Unix Socket 完成。
构建及启动见 [README](README.md)，字段契约见 [Socket 协议](docs/daemon_socket.md)，参数见 [模块配置](docs/module_configuration.md)。

## 总体数据流

```mermaid
flowchart TB
    Config["公共配置与模块规则"] --> Probe
    subgraph Main["daemon 主线程"]
        Probe["能力预检、加载和挂载"]
        Ring["RingBufferConsumer 接收事件"]
        Sampler["定时采样与窗口时钟"] --> Tick["AnalysisTick"]
    end
    Probe --> Kernel["内核 eBPF 探针"]
    Kernel -->|RingBuffer| Ring
    Kernel -->|CPU 运行时间与 I/O 健康 Map| Sampler
    Proc["procfs"] -->|CPU 与 Memory| Sampler
    Ring --> Queue["EventQueue"]
    Tick --> Queue
    subgraph Worker["分析线程"]
        Analyze["五类分析器按窗口聚合"] --> Report["生成统计、热点与诊断"]
    end
    Queue -->|按入队顺序取出| Analyze
    Report --> Store["SnapshotStore 发布只读快照"]
    Report -->|发布后写入| NDJSON["daemon 标准输出"]
    Queue -.->|队列计数| Resources["资源采样线程（可选）"]
    Store -.->|分析进度| Resources
    Proc -.->|本进程资源| Resources
    Resources --> Records["独立资源 NDJSON"]
    Store --> Socket["Unix Socket 接待线程"]
    CLI["kylinrca_client"] -->|单次查询| Socket
    Socket -->|单行 JSON| CLI
    CLI --> Output["JSON 或 Markdown 正文"]
```

| 位置 | 职责与调用方向 |
| --- | --- |
| `bpf/*.bpf.c` | 在内核跟踪点处理事件，维护起点、计数和累计值，经 Map 或 RingBuffer 提供数据。 |
| `include/event.h`、`include/bpf_abi/`、`bpf/include/` | 分别保存公共事件头和载荷、模块跨内核/用户态的 Map 布局，以及 BPF 私有辅助代码。 |
| `src/kylinrcad.cpp` | 解析配置，调用模块 Collector 和 `BpfProbe`，驱动轮询、定时采样及退出。 |
| `src/kernel_capability.cpp` | 按构建路径、运行内核 BTF、原始跟踪点签名和 procfs 返回分阶段结果。预检不创建内核对象，不负责决定是否降级。 |
| `src/bpf_probe.cpp`、`src/ring_buffer_consumer.cpp` | 管理 BPF 对象与挂载连接。消费者接收多个探针的 RingBuffer，将记录交给队列校验与复制。 |
| `src/event_queue.cpp`、`include/event_queue.h` | 保存内核记录的值副本及定时消息。版本、类型或精确长度不符时拒收；关闭后 worker 可以继续取完已有消息。 |
| `include/analysis_window.h` | 用同一单调时钟起点和固定周期计算截止时间、已过周期数及下一期限。 |
| `src/resource_sampler.cpp` | 资源线程复制快照中的 AnalysisProgress，在锁外读取自身 procfs 并写入资源文件。条件变量只控制等待，停止时主线程在锁外 join。 |
| `src/daemon_analysis.cpp` | 单个 worker 独占 Analyzer，按事件类型分发，根据 tick 结算窗口并发布快照。 |
| `src/<模块>/collector.cpp`、`config.cpp`、`analyzer.cpp`、`report.cpp` | 分别负责读数或探针配置、规则解析、聚合与状态判断、统计及诊断转换。头文件在 `include/<模块>/`。 |
| `src/daemon_snapshot.cpp`、`src/diagnosis_reporter.cpp` | 前者组装状态、热点及报告，后者把同一组 `Diagnosis` 渲染为 JSON 或 Markdown。 |
| `src/unix_socket_server.cpp`、`src/kylinrca_client.cpp` | 接待线程读取只读快照，客户端发送请求并输出响应。 |
| `config/`、`scenarios/`、`tests/`、`scripts/` | 提供配置示例、实际负载、非特权与原始事件专项、构建和实采验收。 |

## 启动、窗口与查询

服务模式下标准错误进入独立的 journald 命名空间。标准输出由 systemd 以追加方式打开，
分析线程发布快照后、写整行前调用 prepare_diagnoses，必要时归档并用 dup2 切换标准输出。
轮转与日志保留预算独立。服务文件和直接重定向的标准输出都检查每次刷新结果。
写入失败会关闭队列并通知主线程停止采集，进程报错退出，此时快照可能已发布。

1. 主线程读取公共配置和显式指定的模块规则。模块开关决定启用路径，至少开启一个模块。
   完整构建生成四种内核探针并支持用户态 Memory。Core-only 默认生成 Syscall 和 CPU 探针，
   两种服务示例均默认开启 Memory。严格模式下请求构建省略的 Lock 或 I/O 会报配置错误。
2. 启用的探针共享一次运行内核 BTF 预检。CPU 和 I/O 读取原始参数，必须确认跟踪点签名，
   I/O 另核对释放函数的首参。Memory 单独检查 procfs，缺失指标沿用逐项容错。预检结束即释放 BTF。
   `allow_module_fallback` 默认为 false。显式开启后，主线程只对预检返回 NotBuilt 或 Unsupported
   的探针清除本次配置副本中的开关，并保存降级原因。没有剩余模块时退出。
   实际开关控制后续挂载、定时采样和窗口结算。初始与后续快照均以实际开关和降级记录还原用户请求。
   随后按模块打开、加载 BPF 对象，`BpfProbe::result()` 保留实际启动结果、阶段、错误码和上下文。
   在挂载前写入自过滤、命名空间或设备配置，并登记事件缓冲区。Syscall 和 Lock 先挂退出一侧，
   以便请求开始被观察时已经可以取得完成记录。
3. CPU 采样器建立基线，主线程创建初始快照，依次启动 Socket 接待、可选的资源采样线程和分析 worker，输出 Ready。
   主线程在公共窗口、CPU 采样、Memory 采样的最近期限醒来，轮询最多等待 100ms。
   主线程先完成到期采样，公共窗口到期时还读取已启用的 I/O 健康计数。
   若公共窗口或 CPU 采样到期，投递 `AnalysisTick` 前先排空已可读事件，让 worker 先处理采样期间的调度证据。
   仅采样到期时只更新分析器，等公共窗口结束才发布结果。
4. worker 独占公共分析窗口，起点为 `started_ns`，长度为 `window_ms`。按固定边界逐窗
   调用模块结算，更新 `completed_windows` 并发布同批结果。采集端只安排唤醒，无权封窗。
   例如 5 秒一窗，首次在第 16 秒醒来，先后发布 [0,5)、[5,10)、[10,15) 三窗，剩余部分继续积累。
5. `SnapshotStore` 只在交换或读取快照指针时持锁。接待线程取得共享指针后在锁外渲染或发送，
   正在进行的查询可以持有旧批次。三个命令各有用途。

| 查询 | 输出 |
| --- | --- |
| `status` | 模块开关、采样有效性、已消费事件与窗口计数，以及 I/O 和 Memory 健康信息。 |
| `top` | 本公共窗口内按模块排名的热点，每组最多 10 项。 |
| `report` | 模块统计、当前告警 `data.diagnoses` 和采样异常记录 `data.window_diagnoses`。 |

`Diagnosis` 包含类型、责任对象、证据窗口、置信度与证据。时间戳使用单调时钟纳秒。
JSON 和 Markdown 取同一批 `DiagnosisReport`，跨请求对照时先确认 `snapshot_id` 相同。
告警确认恢复后从列表撤下。CPU 和 Memory 的证据缺失也可能使当前告警撤下，可配合
`status` 区分恢复、尚无样本和数据不可用。无效 runtime 有单独的有效性字段。

daemon 为普通事件设置独立容量，满时丢弃新事件；已接收的消息按 FIFO 排空。
另预留 8 个普通 tick 槽和一个 final 槽。普通 tick 满时等待出队，每隔至多 100 ms 检查停止请求。
收到请求可取消尚未入队的普通 tick，已入队消息保留。final 不等待槽位。每个 tick 带入队时的累计丢弃数。
资源线程在队列锁内复制深度、峰值、累计计数和时间，锁外按实际间隔计算吞吐量。
快照在交换指针时另记发布时间，原有业务计数仍按窗口结束时间做差。

普通事件按值入队，低频 tick 单独持有采样对象。唯一消费者只在空队列上阻塞，
生产者在空转非空时通知。worker 每次最多移出 32 条，遇到第一条 tick 即停，
在锁外依序处理。批中普通事件已计入出队，尚未发布的分析进度需结合快照和暂存统计判断。
跨窗暂存仍由一个 worker 独占，不引入多消费者重排和封窗同步。

worker 每 60 秒检查一次 Syscall 累计表，只清理已退出且至少 60 秒未出现的 PID。
若清理了记录，等下一次普通封窗发布较小的快照后，glibc 构建调用一次 `malloc_trim(0)`，
让分配器尝试归还空闲整页。仍被查询线程引用的快照保持有效，RSS 不保证立即回到基线。
其他 libc 沿用默认回收机制。停机尾窗跳过这一步。

### 事件和样本怎样归窗

- Syscall、Lock、I/O 按完成时间进入左闭右开区间 `[start_ns, end_ns)`。Syscall 的事件头记录
  进入时间，因此要加 `duration_ns`。另两种事件头已记录完成时间。跨边界操作的完整耗时只算一次。
  提前到达的记录按窗口编号暂存。迟到记录不回写已发布快照，Syscall 继续计入累计表，
  Lock 和 I/O 保留迟到计数。I/O 只保留最近一次结算结果，补算时每窗都经过正常告警与恢复规则。
- worker 的跨窗暂存区把所有窗口的 Syscall、Lock、I/O 完成事件合计限制在 65,536 条。
  满载时丢弃新到的跨窗事件并累计计数，当前窗事件和 tick 仍正常处理。阻塞 worker 会让排在后面的
  tick 无法释放暂存空间。暂存区随窗口推进释放对应记录，独立于 EventQueue 和模块内部的容量统计。
- 采样点恰逢窗口结束时先处理该读数。对一次普通唤醒，按到期期限判断样本是否属于刚结束的窗口。
  读数时间可能稍晚于计划边界。CPU 差分与目标窗口必须有正时长的重叠。例如首窗在 200ms
  结束，CPU 基线在 200ms 或之后才建立，首窗的 CPU 结果为空，差分和告警在下一窗处理一次。
  若主线程漏过多个公共窗口，最新读数只进入唤醒时的开放窗口，
  恰在边界时进入最后一窗。缺失的采样不补做，差分不拆分也不重复。下次期限从原起点计算。
- CPU、Memory 的连续次数按实际采样更新。未到期的空窗和停机尾窗保留活动告警及原始证据时间，
  不复用旧热点和样本，不新增触发记录，也不累计恢复次数。读数无效时撤下证据中断的告警。
  `window_diagnoses` 对每种本窗确认的采样异常保留一份证据，优先较高置信度，同级保留首次。
  告警仍有效时也出现在 `diagnoses`，两张列表不能相加作为异常次数。

## 线程所有权与停机

主线程持有队列、探针、接收器、采样器和快照仓库。CPU 和 Memory 采样以及 RingBuffer 回调
都在主线程执行，只有它向队列写入。接待线程由 `UnixSocketServer` 管理，worker 由主线程直接回收。
资源线程仅读快照、队列计数和自身 procfs。Socket 或采样器启动失败时尚未创建 worker。
若 worker 创建失败，按析构顺序先回收资源线程、接待线程，再释放它们借用的对象。

1. SIGINT 和 SIGTERM 只设置同一个无锁原子标志。主线程检查标志后离开采集循环。
   采集故障也进入同一条收尾路径。重复信号不会发起第二次结算。
2. 主线程尝试记录 `Stopping`，调用 `query_server.stop()`。监听和客户端收发每次等待最多 100 ms
   就检查停止请求。接待线程退出后，按文件身份清理入口并释放路径锁，保留可复用的锁文件。
3. 主线程调用 `resources.stop()`，唤醒定时等待或等本次读写完成。资源线程退出、输出文件关闭后，
   主线程才开始解除挂载。关闭监控时无需启动或等待资源线程。
4. 解除全部探针挂载，保留 BPF 对象，排空 RingBuffer，再读取最终 I/O 健康计数。
   最后只投递一条带 `final=true` 的 tick，不补采 CPU 或 Memory。主线程随后关闭队列，不再投递。
5. worker 从 `wait_batch()` 依序取完消息。先补齐到期整窗，再结算剩余尾窗。尾窗不增加
   `completed_windows`，不触发新 Syscall 诊断或推进 I/O 恢复，有锁数据时保留短时竞争判断。
   若完成事件恰与停机截止点同刻，尾窗右端延长 1 ns，确保左闭右开区间覆盖它。整窗边界上
   有此类事件时追加 1 ns 尾窗，否则最后一个到期整窗可直接标为最终报告。仅末行附最终 I/O 健康计数。
6. 正常收尾时 worker 刷新最终报告，取完关闭队列中的消息后退出。主线程 `join()` 后检查执行结果，
   再释放快照、接收器和探针对象。若 worker 写入失败，它会提前关闭队列，唤醒生产者并报错退出。
   轮询、排空或最终 I/O 计数读取失败时仍完成收尾，报告流写入失败也返回 1。正常退出返回 0。

systemd 使用 SIGTERM，停止时限为 15 秒。服务以追加方式写普通文件，停止总耗时还包括正在进行的采样、
队列排空和文件 I/O。若内核中的文件读写长期阻塞，轮询上限无法保证总时限。

daemon 在解析配置前忽略 SIGPIPE，让写入方按用途处理失败。stderr 为管道时，通过
`/proc/self/fd/2` 单独打开非阻塞写端，避免修改父进程共享的文件状态。管道满或读端断开时
放弃当前日志，后续日志仍可尝试写入。无法建立非阻塞写端时停用本进程的标准错误流日志。
日志写入失败不改变停机退出码。普通文件、终端和 systemd 的 journal 保持原有输出方式。

直接把 daemon 的 stdout 接到管道时，由 worker 独占写端，按 `PIPE_BUF` 分块等待可写。
运行时允许读端暂停。worker 观察到停止请求后，管道输出共用 12 秒预算，避免一直等待读端。
读端关闭或预算耗尽会走报告写入失败路径，返回 1，此时不能保证有完整最终报告。
复测见 [停机专项](docs/w6-shutdown/README.md)。

### Socket 发送

CLI 每次连接只发一条以换行结尾的请求。接待线程读取快照并返回一行 JSON，随后关闭连接。
CLI 收齐整行后检查命令回显和响应状态。选择 Markdown 时，它发送 `report-markdown`，再从 JSON 的
`data.markdown` 解码正文。请求和响应的分段、超时及错误处理见[最小协议](docs/daemon_socket.md#最小协议)。

接待线程持有一次读取的只读快照，使用 sendmsg 分段发送协议头、正文与行尾。短写只推进本地游标，所有分段共用一秒期限。慢读期间 worker 仍可发布下一窗，代价是旧快照保留到本次发送结束。详见[发送对照](docs/w7-ipc.md)。

### 设计取舍与瓶颈

| 设计 | 收益与限制 |
| --- | --- |
| 单个 worker 顺序处理 | 避免多个线程同时修改窗口状态。报告写入变慢也会拖慢出队，队列满后丢弃新事件。排查时要分别检查内核环、普通队列和跨窗暂存的丢弃。 |
| 单个接待线程读取快照 | 查询无需访问分析器，慢客户端仍会推迟后续请求。连续查询可能跨窗，比较结果前要核对快照编号。 |
| 统一窗口、独立采样 | 同一批报告便于对照五类证据。拉长窗口能降低发布频率，也会推迟告警可见时间。同窗出现的热点和告警仍需结合责任对象与采样有效性判断。 |

[W7 对照](benchmark.md)中，WSL 的一次突发让普通队列达到 4096 条并丢弃 3806 条事件，内核环和跨窗暂存均未丢弃。
树莓派从 full 切到 embedded 后，I/O 场景的首次告警时间中位数从 2826 ms 增至 6011 ms。
两种预设同时改变了窗口和资源预算，不能单凭这组结果推算某个参数的独立影响。

## CPU

- **数据与指标。** `bpf/cpu.bpf.c` 从调度唤醒、切换和退出取得排队及运行片段，同时更新按线程累计的
  runtime Map。切入时只记录一次 running_since_ns，切出时按线程身份和出生时刻核对起点，
  同一时段既生成片段也更新累计值。预留失败仍累计，首次切出没有起点时不推算。
  `CpuUsageSampler` 读 `/proc/stat` 的系统累计 tick 和 `/proc/<pid>/task/<tid>/stat`
  的线程累计 tick。系统使用率是忙碌 tick 增量除以总 tick 增量，`idle+iowait` 计为空闲。
  线程使用率是运行 tick 增量除以 `CLK_TCK` 和该线程两次读取的时间间隔，进程使用率是各线程的和。
- **公共窗口。** 采样间隔省略时跟随 `window_ms`。`CpuWindow` 按系统总 tick 增量加权，
  回放缺少计数时按真实时长加权。线程按自身读取间隔加权，TID 复用时重新累计。
  runtime 时长、观测区间和不确定度分别求和。等待平均值按事件数计算，最大延迟保留对应受害线程。
  单次规则按真实差分确认，告警的责任线程和触发读数不会被窗口平均值替换。
- **调度与 runtime。** runtime 根据两次同生命周期的 BPF 累计读数做差，读取前后时刻用于计算不确定度。
  当前线程正在运行的尾部会补到读取时刻。TID 复用、计数回退、缺失读数或超出有效时间范围会置为无效。
  相邻快照中选定的丢失、写入和时间错误计数总量一致，调度证据才可用。CPU 事件按时间落入
  `(window_start_ns, timestamp_ns]`，旧事件不影响本窗，未来事件留到后续窗口。
- **告警与归因。** `CpuAnalyzer` 在系统使用率达到阈值并连续确认后输出高占用；
  同时有有效调度证据且最大排队延迟达到阈值时，排队压力规则独立连续确认并优先报告。
  高占用连续低于恢复线才解除，排队压力在连续不满足条件时解除，调度证据失效时撤下压力结论。
  优先选择总使用率最高的进程及其中最忙的线程，最大排队延迟的受害线程另记在证据中。
- **接口与测试。** `src/cpu/report.cpp` 输出 `CPU_HIGH_USAGE` 或 `CPU_RUNQUEUE_PRESSURE`。
  阈值由 [cpu.conf.example](config/cpu.conf.example) 配置。`cpu_proc_sampling` 覆盖 procfs 和差分，
  `cpu_runtime_window` 覆盖 runtime 及跨窗有效性，`--suite cpu` 验证原始探针和正式 CPU 压力链路。

## Memory

- **数据与指标。** `ProcMemorySampler` 读取 `/proc/meminfo` 的 `MemAvailable` 和 `MemTotal`、
  `/proc/vmstat` 的 `pgscan_direct` 和 `oom_kill`，并读取各 PID 的 `VmRSS`。可用率用两项 KiB
  读数相除，回收速率用直接扫描页数差值除以真实采样间隔。OOM kill 以次数差值表示。
  RSS 可含共享页，仅用于热点，进程级读数失败不影响系统告警。
- **公共窗口。** 保留最低可用率及其时刻，累计有效的 OOM kill 和回收增量。
  回收速率为有效增量之和除以相应实测时长之和。没有有效区间时差值为 `null`。
  RSS 用本窗最后一次真实扫描。OOM kill 在采样时立即确认，外部在封窗后看到证据，
  正常运行时可能多等近一个公共窗口。需要低延迟时应缩短 `window_ms`。
- **有效性与规则。** `MemoryAnalyzer` 只对相邻有效累计读数做差。缺失时丢弃基线，回退时把本窗标为
  无效并重建基线。可用率低触发内存压力，直接扫描速率高触发回收压力。
  OOM kill 新增时立即告警，极低可用率和高回收速率同时出现也会发出 OOM 风险。恢复要求达到各自
  恢复阈值，OOM 风险还要求有效的 OOM kill 差值为零。阈值之间的样本会打断连续计数。
- **接口与测试。** `src/memory/report.cpp` 将确认的告警写成以 `system` 为对象的统一 Diagnosis。
  参数由 [memory.conf.example](config/memory.conf.example) 配置。
  `memory_sampling_and_analysis` 验证缺失、差分、滞回与恢复，`check_memory.py` 和 `--suite memory`
  通过真实 daemon 验证 RSS、告警、恢复和清理。

## Lock

- **数据与指标。** `bpf/lock.bpf.c` 追踪 `FUTEX_WAIT` 和 `FUTEX_WAIT_BITSET` 的进入与退出，
  发送完成时刻、进入到退出的等待耗时、返回值和 futex 地址。`configure_lock_probe()` 配置可见 PID
  命名空间和平台的 futex 编号；原始专项可限制目标 PID。正式 daemon 观察全部可见目标。
- **告警与恢复。** `LockAnalyzer` 按 PID 和 futex 地址聚合。失败及短成功调用分别计数，只有达到等待下限的
  成功调用进入合格等待的均值、最大值和不同 TID 统计。满足线程数、平均值和最大值阈值时选择累计
  等待时间最大的对象。正常或空窗口达到恢复次数后解除，恢复观察期间保留此前竞争窗的证据。
  退出尾窗有数据时也走 Lock 的现有窗口结算规则。
- **接口与测试。** `src/lock/report.cpp` 用 PID 与十六进制地址标识 `LOCK_CONTENTION`。
  地址指的是 futex 等待字，可落在 pthread mutex 内部，统计不能据此确定持锁线程。
  参数由 [lock.conf.example](config/lock.conf.example) 配置。
  `lock_analyzer` 验证聚合和恢复，`--suite lock` 核对精确 futex、pthread 竞争及无竞争对照。

## I/O

- **数据与指标。** `bpf/io.bpf.c` 在块请求的下发、部分或最终完成、重排和释放路径维护请求状态。
  从首次观察到的下发跨重排计时，最终完成时发出设备号、读写、字节和延迟。
  设备主次号可配置过滤。请求表、生命周期计数、每 CPU 计数及未完成请求由 `src/io/collector.cpp` 汇总。
- **告警与恢复。** `IoAnalyzer` 按设备统计读写、错误、平均值及 P95/P99。分位数使用排序后的最近秩，
  样本数和 P95 达标且经过连续完整窗口确认后触发 `IO_LATENCY`。未达门槛或空窗连续达到规定次数后解除；
  不完整尾窗输出统计，保留原有异常和恢复计数。无效、迟到和容量丢弃有各自的计数。
- **接口与测试。** `src/io/report.cpp` 用设备主次号标识告警，保留达标窗口的分位数、样本数和丢失证据。
  可配置项见 [io.conf.example](config/io.conf.example)。
  `io_request_lifecycle` 和 `io_analyzer` 验证请求状态及分位数，`--suite io-probe` 查原始过滤、计数与
  资源清理，`--suite io` 用 fio 复核正式 daemon 的异常、恢复和并发采集。

## Syscall

快照直接将累计 PID 和调用明细追加到最终 JSON 字符串，只对其余模块和报告头尾使用格式流。
容量估算仅用于预留空间，没有条目截断和跨快照缓存。热点遍历完整窗口，以有限大小的堆选出前十项，
总耗时相同时保持 PID 和调用编号升序。详见[对照数据与复跑](docs/w7-embedded.md)。

- **数据与指标。** `bpf/syscall.bpf.c` 以同一线程配对进入、退出，发出 PID/TID、调用编号、返回值和总耗时。
  `configure_syscall_namespace()` 配置采集进程可见的 PID 命名空间，公共探针配置负责自过滤。
  `start_map` 用内核 `pid_tgid` 保存当前调用的起点。正常返回时由 `sys_exit` 清理。对于
  `exit`、`exit_group` 等不会正常返回的调用，由 `sched_process_exit` 清理当前线程的记录，
  不合成完成事件。该表与用户态按时间淘汰已退出 PID 的累计统计相互独立。
  `SyscallAnalyzer` 按 PID 和调用编号同时维护运行期累计和当前窗统计。负返回值计为失败；
  失败率为失败次数除以该对象本窗样本数。
- **告警与恢复。** 达到样本数和失败率阈值后，选择失败次数最多的对象，次数相同按 PID 和调用编号选取。
  下一完整窗达不到条件时撤下，退出尾部只保留前一完整窗诊断。`make_syscall_diagnosis()` 以进程为对象
  生成 `SYSCALL_ERROR_BURST`，附调用编号和失败统计。参数由 [syscall.conf.example](config/syscall.conf.example) 配置。
- **验证。** `syscall_analyzer` 检查累计与对象选择；`kylinrca_syscall_pid_test` 检查实际系统调用 ABI、
  线程身份和自过滤。`--suite pi-core` 核对真实 PID 事件及正式 CLI 查询，I/O 共存场景覆盖失败率告警恢复。

## 内核资源核对

daemon 在加载前按预设设置各模块的 Hash 和环容量，使用 Map FD 逐张回读后才挂载。
Benchmark 可选 `--kernel-metrics` 通过本实例的程序和 Map ID 记录容量以及负载两端的每 CPU 计数。
Syscall 将过滤、起点写入失败、正常上报、退出清理与环预留失败分列。详见[内核实测](docs/w7-bpf.md)。

## 测试与构建边界

[#74 基准采集](docs/w7-baseline.md) 在进程外复用安装版身份检查、轻量场景和真实 CLI 压测。
独立模式每场运行一个候选进程，安装模式全程只观察既有实例并复制本轮新增的资源记录。
取证按同一实例和快照核对，资源汇总分别使用进程、队列和公共窗口时钟。
负载及临时镜像由测试工具回收，已安装服务仍由 systemd 管理。
[#74 三轮对照](docs/w7-comparison.md) 用 `benchmark_matrix.py` 轮换基线和两种候选预设，
用 `benchmark_compare.py` 离线复核同一平台的原始记录。每次运行独立计算差分，再按场景统计轮间波动。

- 模块单测直接链接正式 Collector 或 Analyzer。CPU 的 Analyzer 与 Report 由 `kylinrca_cpu_analysis`
  编译一次，生产和测试共用。Memory 单测直接链接自身采样和分析库。
- `daemon_fixture.cpp` 投递合成事件及 tick，沿用正式 worker 和快照。Python 客户端回归核对 Socket 协议、
  两种格式、窗口边界、同时查询和退出清理。
- `kylinrca_probe_capture` 是原始事件专项工具，复用探针与接收设施。Lock 专项可将同一次原始事件和 tick
  交给正式 worker 回放校验。Syscall PID 专项独立控制两次自过滤状态。
- [W7 树莓派验收](benchmark.md)由 `scripts/check_pi_endurance.py` 在空闲设备临时安装候选构建。
  计时期间只连接同一服务。独立读取线程在诊断文件轮转前后按实例和快照编号取证，停机再核对唯一尾窗。
  短测与四小时记录使用不同目录，失败后不能续接。
- `scripts/check_stability.py` 从 systemd 启动已安装且原本停止的服务，持续核对 MainPID、启动时间和重启计数。
  它用安装版 CLI 匹配负载，按本轮身份筛选资源记录，停机后检查最终报告和探针释放。验收口径见
  [Ubuntu 稳定性验收](docs/w6-stability/README.md)。
- `check_daemon.py` 驱动统一实采和分场景验收。CPU 压力用正式 status 检查负载及首个停载窗口的健康，
  原始专项可另行读取逐项探针计数。重复次数与现行命令见 [验收说明](docs/daemon_socket.md#提交前完整验证)。
  目标机部署见 [树莓派部署](docs/pi_capability.md#当前部署与验收)。
- `scripts/validation_common.py` 的 `QueryLog` 在验收端按快照编号复用完整报告。
  重复查询仍会校验响应，日志通过行号引用原文，减少测试写入对可用内存的影响。

Pi 轻量场景由 `scripts/pi_scenarios.py` 编排正式 daemon、实际负载与 CLI，各 `scenarios/*.sh` 入口只转发参数。组合 `pi-core` 与 CPU、Syscall 单项共用进程管理和采集断言，Memory 复用自己的阶段验证。实采证据格式见 [Pi 验收说明](docs/pi_capability.md#w5-issue-54五类轻量验收)。

[Pi 安装版验收](docs/w6-pi/README.md)由 `scripts/check_pi_service.py` 复用上述 CPU、Syscall 负载和证据提取逻辑。daemon 由 systemd 管理，验收脚本通过安装版 CLI 查询，并将 MainPID、启动时间和单元调用 ID 绑定到同一轮采集。全流程模式复用正式安装器及停机专项的资源释放和尾窗检查。
