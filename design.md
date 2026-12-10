# 模块文件分工设计

## 第一个模板模块选 CPU

本文件先规划 CPU。按文件分工看，它覆盖了本项目最丰富的采集路径。daemon 启动时向 BPF Map 写配置，运行时一边接收 RingBuffer 调度事件，一边定时读取 `/proc` 和 BPF Map。两条路径最终在同一个分析器里汇合，再由公共快照交给 CLI。

下文的**目标布局**用于评审。数据流部分根据当前仓库核对，函数名沿用现有入口，方便对照源码。其它模块可以用 CPU 的职责边界填自己的文件清单。

## 1. CPU 的目标文件布局

```text
include/
  cpu/
    config.h           分析规则和配置读取入口
    collector.h        用户态采集入口及采样数据
    analyzer.h         数据分析入口及 CPU 诊断结果
    report.h           CPU 明细、热点和统一诊断的输出入口
  bpf_abi/
    cpu.h              CPU 专用 BPF Map 结构和计数器编号
  event.h              多模块共用的 RingBuffer 事件协议
src/
  cpu/
    config.cpp
    collector.cpp
    analyzer.cpp
    report.cpp
bpf/
  cpu.bpf.c            内核侧调度探针
  include/
    bpf_common.h       BPF 程序共用的 Map 和 RingBuffer 定义
    vmlinux.h          构建使用的内核类型
config/
  cpu.conf.example     可运行的 CPU 规则示例
```

| 文件 | 谁调用、处理什么、把结果交给谁 |
| --- | --- |
| `include/cpu/config.h`、`src/cpu/config.cpp` | daemon 参数解析通过 `CpuConfig::load()` 读取 `--cpu-config`，解析并校验使用率、排队延迟和连续确认次数，交给 worker 构造 `CpuAnalyzer`。公共 `window_ms` 决定采样节奏。目标布局将 `CpuAnalyzerConfig` 放在这一对文件的接口侧。 |
| `include/cpu/collector.h`、`src/cpu/collector.cpp` | daemon 用 `configure_cpu_namespace()` 写探针配置，用 `CpuUsageSampler::start()` 建立基线，再调用 `sample()`。这一对文件收纳 `/proc` 解析、BPF runtime 读取和探针配置。头文件提供 `CpuUsageObservation` 和调用方依赖的接口，实现文件负责文件读取、Map 调用、差分与有效性校验。 |
| `include/cpu/analyzer.h`、`src/cpu/analyzer.cpp` | worker 通过 `process()` 送入调度事件，通过 `process_usage()` 送入定时样本。分析器归窗、聚合、判断异常与恢复，并保存责任线程、受害线程和触发窗口。输出由 `diagnosis()`、`active_evidence()` 等接口供报告层读取。 |
| `include/cpu/report.h`、`src/cpu/report.cpp` | 公共快照调用 `write_cpu_stats()` 输出窗口明细，调用 `append_cpu_diagnoses()` 追加统一诊断。`write_cpu_top()` 由快照传入确切窗口和公共条目上限。 |
| `bpf/cpu.bpf.c` | Linux 调度跟踪点调用 BPF 程序。程序维护等待起点和累计 runtime，通过 RingBuffer 发出调度事件，通过 Map 提供累积读数和探针健康计数。 |
| `include/bpf_abi/cpu.h` | 规划把当前 `include/cpu_runtime.h` 的 Map 值布局和 `include/cpu_probe_stats.h` 的计数器编号收进这一个 C 兼容头文件。BPF 程序和用户态采集代码从同一份声明读取定义。新增 CPU 专用 Map 结构也归这里。 |
| `include/event.h` | 定义公共事件头、版本、类型和 `cpu_event` 等有效载荷。BPF 按同一结构写记录，用户态队列按类型、版本和长度验证后复制。 |
| `bpf/include/bpf_common.h`、`bpf/include/vmlinux.h` | CPU BPF 程序使用公共宏建立 Map 和 RingBuffer，使用内核类型及 CO-RE 读取调度任务的字段。CMake 直接编译 `cpu.bpf.c` 得到 daemon 加载的 `cpu.bpf.o`。 |

**CPU 的用户态采集最终只有一对 `collector.h/.cpp`。** 当前 `include/cpu/collector/` 里的 `probe_config.h`、`proc_sampler.h`、`runtime_sampler.h`，以及 `src/cpu/collector/proc_sampler.cpp` 都并入这一对文件。daemon 和测试使用统一的采集头文件。模块顶层因此有四对清楚对应的文件，共享二进制协议放在单独的 ABI 目录。

### 公共文件怎样接入 CPU

| 公共文件 | 在 CPU 链路中的调用或职责 |
| --- | --- |
| `CMakeLists.txt` | 编译生成 `cpu.bpf.o`，为 daemon 和测试提供对象路径，编译并链接 CPU 用户态源文件。 |
| `config/kylinrca.conf.example`、`include/config_manager.h`、`src/config_manager.cpp` | 提供和读取 `enable_cpu`、`window_ms` 等公共设置。CPU 专用阈值来自 `config/cpu.conf.example` 所示的模块配置。 |
| `src/kylinrcad.cpp`、`include/tracer_bpf_config.h` | 主线程调用各模块的配置和采集接口，管理探针生命周期和采样时机。公共头文件提供 `configure_tracer_pid()`。 |
| `include/ring_buffer_consumer.h`、`src/ring_buffer_consumer.cpp` | `RingBufferConsumer` 替各个探针登记 `events`，在 libbpf 回调里调用 `EventQueue::push_record()`。 |
| `include/event_queue.h`、`src/event_queue.cpp` | 事件入口将原始记录转为带类型的值，定时入口接收 `AnalysisTick`，worker 用 `wait_pop()` 读取两类消息。 |
| `include/daemon_analysis.h`、`src/daemon_analysis.cpp` | `analyze_events()` 独占各模块分析器，按消息类型调用 CPU 分析接口，并发起快照发布。 |
| `include/daemon_snapshot.h`、`src/daemon_snapshot.cpp` | `make_daemon_snapshot()` 调用模块报告入口组装公共响应，`SnapshotStore::publish()` 发布不可变快照。 |
| `include/diagnosis.h`、`include/diagnosis_reporter.h`、`src/diagnosis_reporter.cpp` | `Diagnosis` 统一告警结构，公共渲染函数把同一份 `DiagnosisReport` 转成 JSON 或 Markdown。 |
| `src/unix_socket_server.cpp`、`src/kylinrca_client.cpp` | `UnixSocketServer::handle_client()` 读取快照并响应命令，CLI 的 `query_daemon()` 通过 Socket 发出请求。 |

## 2. 启动时，用户态怎样配置内核态

1. 主线程 `src/kylinrcad.cpp` 读取公共开关和 CPU 规则。启用 CPU 时，`Probe::start()` 打开并加载 `cpu.bpf.o`，得到 Map 和程序句柄。
2. 公共的 `configure_tracer_pid()` 将观测程序的 PID 送入 `config_map[0]`，供 BPF 跳过自身产生的事件。模块的 `configure_cpu_namespace()` 读取 `/proc/self/ns/pid` 的 inode，写入 `namespace_config[0]`。
3. `RingBufferConsumer::add()` 登记探针的 `events`，随后 daemon 挂载调度探针。这样调度回调开始时已经能使用配置，事件也有接收方。
4. `CpuUsageSampler::start()` 找到 `runtime_map` 和 `cpu_stats` 的句柄，读取时钟节拍并建立第一份快照。基线阶段只保存累计读数，等下一次采样才能计算一个窗口。探针或采样器启动失败时，daemon 记录错误并结束启动。

PID 命名空间是两条采集路径的连接点。BPF 内部的临时表按**内核 TID**保存。输出到 RingBuffer 的 PID/TID 和用户态查询 `runtime_map` 用的键，都转换到观测程序可见的命名空间。daemon 所读的 `/proc` 也应对应这一命名空间。线程数值编号可能被复用，因此内核用 `birth_ns` 识别生命周期，用户态还检查 `/proc` 的启动时间。

| 内核对象 | 读写方向及用途 |
| --- | --- |
| `config_map`、`namespace_config` | 用户态写，BPF 读。分别记录观测进程的 PID 和 PID 命名空间的 inode。 |
| `runnable_ts_map`、`oncpu_start_map` | BPF 内部按内核 TID 读写，分别记录进入运行队列和开始在 CPU 上运行的时刻，单位为纳秒。 |
| `task_ids` | BPF 内部按内核 TID 保存可见 PID、TID 和 `birth_ns`，供任务释放时定位并清理对应状态。 |
| `runtime_map` | BPF 按可见 TID 更新累计运行时间及尚未结束的运行起点，采集器按同一个 TID 读取，时间量均为纳秒。 |
| `cpu_stats` | BPF 按 CPU 和计数器编号累加事件丢失、时间戳异常等计数。采集器汇总选定计数并检查两次样本间是否变化。 |
| `events`、`ringbuf_submit_seq` | BPF 向 `events` 提交事件，用户态消费。`ringbuf_submit_seq` 只由 BPF 使用，控制提交时唤醒用户态的频率。 |

## 3. 运行时，两条证据路径怎样汇合

```mermaid
flowchart TD
    subgraph UserStart["用户态主线程"]
        Config["config.cpp 读取 CPU 规则"]
        Start["kylinrcad.cpp 加载与挂载探针"]
        Sampler["cpu/collector.cpp 定时生成 CPU 样本"]
        Config --> Start
        Start --> Sampler
    end
    subgraph Kernel["Linux 内核"]
        Rules["config_map 与 namespace_config"]
        Bpf["cpu.bpf.c 调度跟踪点"]
        Ring["events RingBuffer"]
        Runtime["runtime_map 与 cpu_stats"]
        Proc["procfs 累计统计"]
        Rules --> Bpf
        Bpf --> Ring
        Bpf --> Runtime
    end
    Start -->|写入 PID 和命名空间| Rules
    Start -->|挂载| Bpf
    Runtime -->|读取累计值和健康计数| Sampler
    Proc -->|读取系统和线程使用率| Sampler
    Ring --> Consumer["RingBufferConsumer"]
    Consumer -->|复制 cpu_event| Queue["EventQueue"]
    Sampler -->|AnalysisTick.cpu| Queue
    Queue --> Worker["daemon_analysis.cpp 分发并结算"]
    Worker --> Analyzer["cpu/analyzer.cpp 归窗和诊断"]
    Analyzer --> Report["cpu/report.cpp 转成报告字段"]
    Report --> Snapshot["daemon_snapshot.cpp 发布快照"]
    Snapshot --> Socket["unix_socket_server.cpp"]
    Socket --> Client["kylinrca_client.cpp"]
```

### 3.1 调度事件路径

| 内核入口 | 它做的事 | 用户态怎样使用 |
| --- | --- | --- |
| `handle_sched_wakeup()`、`handle_sched_wakeup_new()` | 通过 `wakeup()` 在 `runnable_ts_map` 记下线程成为可运行状态的时间。 | 等到该线程真正切入时才形成等待耗时。 |
| `handle_sched_switch()` | 切出时结算本次运行片段并更新累计 runtime，仍可运行的线程重新登记排队起点。切入时从登记的起点计算等待耗时，发出 `CPU_EVENT_RUNQUEUE_DELAY`，同时登记运行起点。已结束的运行片段可产生 `CPU_EVENT_ONCPU_TIME`。 | 排队事件参加 CPU 窗口判断。运行片段用于生命周期累计统计，当前窗口的线程 runtime 证据由 Map 快照差分提供。 |
| `handle_sched_free()` | 在任务释放时按生命周期清理临时表和对应的 `runtime_map` 项。 | 新线程即使取得同一个数字 TID，也能从身份校验中区分。 |

`RingBufferConsumer::poll()` 和 `drain()` 触发回调。回调经 `EventQueue::push_record()` 校验事件头与整条记录长度，再把 `cpu_event` 值副本入队。回调退出后，worker 读取的是队列持有的独立数据。worker 收到 `cpu_event` 时调用 `CpuAnalyzer::process()`。

### 3.2 定时采样路径

1. 公共窗口到期，主线程调用 `CpuUsageSampler::sample()`。采集器读 `/proc/stat` 的系统累计时间和 `/proc/<pid>/task/<tid>/stat` 的线程累计时间，通过前后差值算使用率。系统 CPU 百分比范围为 0 到 100，多线程进程可超过 100。
2. 采集器同时查询各线程的 `runtime_map` 累计运行时间，补上仍在运行的尾段，再算相邻快照的差值。校验包含 PID、TID、生命周期、时间戳和物理可能的运行时长。采集器还比较两次 `cpu_stats` 中选定的探针错误计数，决定调度证据能否参与排队压力判断。
3. 聚合后的 `CpuUsageObservation` 放入 `AnalysisTick.cpu`。主线程在公共 tick 入队前消费当时已可读的 RingBuffer 记录。worker 后续依据事件自身时间戳归窗，CPU 窗口边界取样本的 `window_start_ns` 和 `timestamp_ns`。

| 采样或事件情况 | 分析和输出行为 |
| --- | --- |
| 第一份快照或计数无法做出有效差值 | 保留基线信息，`AnalysisTick.cpu` 可以为空。读数失败时丢弃旧基线，下一次成功读取用来重建起点。 |
| 单个线程缺少有效 runtime | 保留可用的 `/proc` 使用率。统一诊断含 `runtime_valid=false`，只在有效时输出运行时间证据。 |
| 调度证据不完整 | 当前排队压力告警失效，CPU 高占用规则继续使用有效的使用率。 |
| CPU 整体样本不可用 | worker 撤下本轮 CPU 诊断并中断连续确认。`status` 的 `sampling.cpu` 显示 `disabled`、`waiting_for_sample`、`ok` 或 `unavailable`。`cpu_scheduling_evidence_valid` 独立标记调度证据的有效性。 |
| 事件跨窗口 | 已收集的排队事件只在 `(window_start_ns, timestamp_ns]` 内参与本轮判断。未来事件保留，过期事件清出待处理集合。 |

## 4. 分析结果怎样变成 CLI 报告

1. **分析器结算。** `CpuAnalyzer::process_usage()` 把本窗排队事件与使用率样本结合起来。daemon 正常采集时，高占用使用系统使用率阈值，排队压力还要求调度证据有效且本窗最大排队延迟达到阈值。两条规则各自连续计数。高占用用较低的恢复阈值确认恢复，排队压力随连续有效窗口未满足压力条件而恢复。责任进程和线程来自 CPU 使用率，排队最久的线程保留为受害者证据。分析器保存最近一次触发证据，恢复观察期间仍能指出原来的责任对象和窗口。
2. **CPU 报告层转换。** `append_cpu_diagnoses()` 将当前告警转换为统一的 `Diagnosis`，填入 `type`、`target`、`window`、`confidence` 和 `evidence`。`write_cpu_stats()` 提供模块明细，报告层根据分析结果输出字段。
3. **公共层发布。** `src/daemon_analysis.cpp` 调用 `make_daemon_snapshot()` 汇总各模块结果，再通过 `SnapshotStore::publish()` 发布 `DaemonSnapshot`。报告 JSON 在发布前生成，Markdown 查询从快照内的同一份诊断生成文本。两种格式的渲染共用 `src/diagnosis_reporter.cpp`，同一 `snapshot_id` 对应同一批诊断。
4. **Socket 和 CLI 查询。** `src/unix_socket_server.cpp` 按命令读取已发布的只读快照，`src/kylinrca_client.cpp` 负责发送请求和输出响应。`status` 查看模块和采样状态，`top` 查看热点线程，`report` 查看明细和当前告警。执行 `report --format markdown` 时，CLI 发送 `report-markdown` 并解码响应中的 Markdown 文本。

线程分工沿用同一条边界。**主线程**持有 BPF 对象、挂载和采样器，**worker**独占分析器，**查询线程**读取快照。停止时，主线程先关闭 Socket 服务，再解除探针挂载并排空 RingBuffer，投递 final tick，关闭队列并等待 worker 退出。CPU 的 final tick 沿用最近可用窗口，结束动作本身不计为一个恢复样本。

## 5. 迁移顺序和验收

| 建议的迁移顺序 | 涉及的引用 |
| --- | --- |
| 1. 收拢 CPU 采集实现 | 把采集子目录内的代码并入 `collector.h/.cpp`。更新 daemon 和 CPU 测试的引用。CMake 建议用一个 CPU 采集编译目标供 daemon、探针测试、RCA 测试和采样测试共用。`cpu_monotonic_ns()` 当前也给 daemon 的公共 tick 计时，迁移时随采集接口更新引用并保持 `CLOCK_MONOTONIC` 纳秒口径。 |
| 2. 归位 CPU 专用 ABI | 把两个 Map 共享头归入 `include/bpf_abi/cpu.h`，同步修改 BPF、用户态和测试的 `#include`，并更新 CMake 中 clang 自定义命令的 `DEPENDS`。核对结构体布局、字段宽度、计数器编号和 `cpu_event` 协议。 |
| 3. 对齐四类接口边界 | `CpuUsageObservation` 等观测类型归采集接口，`CpuAnalyzerConfig` 归配置接口，CPU 热点格式归报告层。队列存放值副本，需要引用完整的观测类型。分析器公开接口可用前置声明接收观测，具体读取发生在实现文件。 |

实际迁移时逐步验证，核对原有窗口、阈值、CLI 字段和两种报告格式。无特权回归覆盖 runtime 有效性、CPU 分析器、配置与 daemon 合成集成。真实负载使用正式 daemon 的状态、热点和报告，原始事件及探针计数由专项工具检查。

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
git diff --check

# 在具备 BPF 加载权限的 Ubuntu 上执行实采
sudo python3 scripts/check_daemon.py --build build --suite cpu
```

## 6. 其它模块怎样照这个模板规划

每个模块按顺序确定下面四件事，再画它自己的调用链。

1. **Config** 确定哪些参数属于本模块，谁在启动时读取与校验，谁消费这些参数。把写 BPF Map 的操作归采集初始化。
2. **Collector** 列出实际来源、采集入口、产生的数据类型及失败信号。需要 BPF 的模块再列出 `bpf/<模块>.bpf.c`，以及内核和用户态都需要读写的专用 ABI。只在探针内部使用的临时状态就在 BPF 源文件里定义。
3. **Analyzer** 列出窗口的时间口径、有效性检查、异常与恢复规则、输出证据。写清楚调度入口究竟是事件、定时样本，还是两者都有。
4. **Report** 列出本模块的明细、热点与统一诊断字段，以及 daemon 如何把这些结果放进公共快照。继续复用公共队列、Socket 和双格式渲染。

## 7. I/O 模块整理方案

I/O 已经有 `config`、`collector`、`analyzer`、`report` 四对用户态文件。这次沿用 CPU 的分工，重点是把**分析规则类型、探针共享 ABI 和设备热点输出**放回各自负责的文件。I/O 的性能样本来自内核发出的块请求完成事件，定时读取的是探针健康数据，两个入口都使用公共队列。当前 I/O 无需读取 `/proc`。

### 7.1 目标文件布局

```text
include/io/
  config.h              模块配置和 IoAnalyzerConfig
  collector.h           I/O 探针兼容性、设备配置和健康采样接口
  analyzer.h            按设备归窗和诊断的接口及结果类型
  report.h              I/O 快照、明细、设备热点和统一诊断的接口
src/io/
  config.cpp
  collector.cpp
  analyzer.cpp
  report.cpp
include/bpf_abi/
  io.h                   I/O 探针和用户态共用的设备配置及计数器编号
include/event.h          多模块共用的 RingBuffer 事件协议
bpf/
  io.bpf.c               块请求生命周期探针和 Map
  include/
    io_request_state.h    BPF 请求状态和生命周期逻辑，由独立单测直接验证
config/
  io.conf.example         I/O 模块配置示例
```

| 文件 | 谁调用、处理什么、把结果交给谁 |
| --- | --- |
| `include/io/config.h`、`src/io/config.cpp` | `kylinrcad.cpp` 调用 `IoConfig::load()` 解析 `--io-config`。校验 `device` 和 `min_samples`，将 `latency_threshold_us` 从微秒转换成纳秒。将当前在 `analyzer.h` 中定义的 `IoAnalyzerConfig` 移到 `config.h`，由 `analyzer.h` 引入。主线程将设备条件交给采集器，worker 将分析规则和公共 `window_ms` 交给 `IoAnalyzer`。 |
| `include/io/collector.h`、`src/io/collector.cpp` | daemon 启动时调用 `io_probe_compatible()` 和 `configure_io_probe()`，公共 tick 和退出时调用 `read_io_probe_health()`。采集器传出 `IoProbeHealth`，`event_queue.h` 用 `std::optional<IoProbeHealth>` 保存实际读数。 |
| `include/io/analyzer.h`、`src/io/analyzer.cpp` | worker 通过 `process()` 提交每条完成事件，通过 `advance_window()` 或 `flush()` 结算窗口。`IoAnalyzer` 保存每设备的统计和连续状态，通过 `report()`、`counters()` 和 `take_reports()` 提供分析结果。 |
| `include/io/report.h`、`src/io/report.cpp` | `make_io_snapshot()` 收集分析结果和探针健康读数。`write_io_stats()`、`write_io_health()` 和 `append_io_diagnoses()` 分别负责窗口明细、累计健康和统一诊断。`write_io_top()` 接收最新 `IoReport` 和公共条目上限。 |
| `include/bpf_abi/io.h` | 收纳 `include/io_probe_stats.h` 的设备配置结构 `kylinrca_io_config` 和 `IO_STAT_*`，以及 `bpf/include/io_request_state.h` 中的 `IO_LIFE_*`。保持 C 兼容、结构布局和枚举编号。`collector.h` 从这里取得数组长度和编号，移除对 BPF 状态头文件的跨目录引用。 |
| `bpf/io.bpf.c`、`bpf/include/io_request_state.h` | BPF 源文件实现 issue、requeue、complete 和 free 四个入口。私有头保留 `io_request_start` 和 `io_state_*`，供探针和 `tests/io_lifecycle_smoke.cpp` 运行同一套请求状态逻辑。 |
| `include/event.h` | 提供公共事件头和 64 字节的 `kylinrca_io_event`。BPF 写入，`EventQueue::push_record()` 按版本、类型和长度检查后复制，分析器读取事件中的设备号、字节数和时间。 |

### 7.2 用户态怎样配置探针，内核怎样采集

1. `kylinrcad.cpp` 读取公共 `enable_io`、`window_ms` 和专用 `--io-config`。启用 I/O 时，`io_probe_compatible()` 在加载前读取内核 BTF，检查 `block_rq_issue`、`block_rq_complete` 和 `block_rq_requeue` 的参数数量和类型。BTF 检查拒绝不兼容的入口，CO-RE 按内核类型读取结构字段。
2. `Probe::start()` 加载 `io.bpf.o` 后调用 `configure_io_probe()`，将 `device=MAJOR:MINOR` 写入 `io_config[0]`。空设备条件表示采集全部设备。探针按 `gendisk` 的 `major` 和 `first_minor` 匹配。随后登记 `events` 并挂载程序，加载、配置或挂载失败时结束启动。
3. `handle_io_issue()` 按请求地址保存首次下发时间、设备、操作和原始字节数。`handle_io_requeue()` 记下重排，后续再次下发保留首次数据。`handle_io_complete()` 暂存部分完成的首个非零状态，等最终完成时计算从首次下发到完成的耗时、清理状态并发送一次事件。`handle_io_free()` 补充清理遗留请求。

| 内核对象 | 数据和方向 |
| --- | --- |
| `io_config` | 用户态写 `filter_device`、`major` 和 `minor`，探针据此过滤。 |
| `io_starts` | BPF 以请求地址为键读写状态，用户态只遍历键估计待完成请求数 `pending`。运行中遍历有 16384 项上限，结果会受并发请求变化影响。 |
| `io_stats`、`io_lifecycle_stats` | BPF 按 CPU 更新累计计数，用户态按统计项合计。`IO_LIFE_MAX_REQUEUES` 取所有 CPU 的最大值。 |
| `events` | BPF 写块请求完成事件，用户态从 RingBuffer 消费。耗时和完成时间使用单调时钟纳秒，`bytes` 以字节计。异步完成无法可靠确定发起进程，`pid` 和 `tid` 保持为 0，诊断以设备为对象。 |

### 7.3 性能事件和健康读数怎样到达 CLI

```mermaid
flowchart LR
    Config["io/config.cpp 解析设备条件和规则"] --> Daemon["kylinrcad.cpp 检查、加载和挂载"]
    Daemon -->|写 io_config| Bpf["io.bpf.c 跟踪块请求"]
    Bpf -->|最终完成事件| Ring["events RingBuffer"]
    Ring --> Consumer["RingBufferConsumer"] --> Queue["EventQueue"]
    Bpf -->|累计计数和待完成请求| Maps["io_stats、io_lifecycle_stats、io_starts"]
    Maps --> Collector["io/collector.cpp"] -->|AnalysisTick.io| Queue
    Queue --> Worker["daemon_analysis.cpp 分发并结算"]
    Worker -->|完成事件和窗口边界| Analyzer["io/analyzer.cpp 按设备分析"]
    Analyzer --> Report["io/report.cpp 生成 I/O 输出"]
    Worker -->|探针健康读数| Report
    Report --> Snapshot["daemon_snapshot.cpp 组装统一快照"]
    Snapshot --> Socket["Unix Socket"] --> Client["kylinrca_client"]
```

- **块请求性能。** `RingBufferConsumer` 将完成事件交给公共队列。worker 在 `analyze_events()` 中把本窗事件送入 `IoAnalyzer::process()`，将超过右边界的事件留到后续窗口。时间归属为 `(start_ns, end_ns]`，按完成时间归窗。分析器按设备计算样本数、字节数、平均值、P95 和 P99，并区分无效事件、迟到事件和容量丢弃。
- **探针健康。** 主线程在公共 tick 和 final tick 读取累计值，经 `AnalysisTick.io` 送给 worker。仅进行 Memory 采样的 tick 沿用最近的 I/O 结果。健康读取失败时将 `AnalysisTick.io` 置空，已经进入队列的事件仍正常结算。有窗口但缺少有效健康读数时，`status` 的 `sampling.io` 为 `unavailable`，`report` 的 `data.io.probe` 为 `null`。有窗口也有有效读数时为 `ok`，启用但首窗尚未结算时为 `waiting_for_sample`，禁用时为 `disabled`。
- **告警和恢复。** 每设备的完整窗口满足 `sample_count >= min_samples` 且 `p95_duration_ns >= latency_threshold_ns` 时计为异常。现有默认值是连续 3 个异常完整窗口触发 `IO_LATENCY`，连续 3 个未满足异常条件的完整窗口恢复，空窗可参与恢复。仍在告警的设备保留最近一次符合条件的完整窗口证据。统一诊断的置信度依据该窗口的无效、迟到和容量丢弃计数，探针健康数据单独展示。
- **快照和退出。** `make_daemon_snapshot()` 组装 `status`、`top` 和 `report`，`report --format markdown` 从同批统一诊断渲染。I/O `top` 只展示有样本的设备，按 P95 降序，同值按主设备号和次设备号升序，最多 10 项。退出时关闭 Socket、解除挂载、排空 RingBuffer 并读取最终健康计数，再投递 final tick。worker 结算完整窗口和不足整窗的尾窗，尾窗的 `window_complete=false` 且不推进告警或恢复计数。

### 7.4 迁移顺序和验收

| 顺序 | 实施范围 |
| --- | --- |
| 1. 归位配置和报告 | `IoAnalyzerConfig` 移至 `io/config.h`，保持当前默认值和三个配置键。将 `write_io_top()` 移至 I/O 报告层，由 daemon 保留窗口外层结构和公共热点上限。 |
| 2. 归位共享 ABI | 新建 `include/bpf_abi/io.h`，替换旧 `include/io_probe_stats.h`。修改 `bpf/io.bpf.c`、`io/collector.h`、I/O 原始采集专项的引用，并更新 CMake 中 `io_bpf` 的 clang `DEPENDS`。保留 `io_request_state.h` 和 `event.h` 的构建依赖。 |
| 3. 对齐构建边界 | 将 `io/collector.cpp` 纳入 daemon 与原始专项共享的 `kylinrca_bpf_capture`。保留 `kylinrca_io_analysis` 编译分析与报告，`kylinrca_module_config` 编译配置。原始专项共用正式挂载、接收、设备过滤和统计读取；异常与恢复实采走 daemon。 |

普通构建验证 `io_analyzer`、`io_module_config`、`io_request_lifecycle`、`io_fio_validation`、共享原始采集工具的帮助入口和 `daemon_integration`。对照检查窗口边界、告警与恢复、设备过滤编号、退出尾窗以及现有 CLI 字段。`KYLINRCA_CORE_ONLY=ON` 构建需要继续运行用户态分析回归，启用 I/O 时仍明确报告当前构建缺少探针。

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
git diff --check

# 在具备 BTF、BPF 和 loop 设备权限且装有负载工具的 Ubuntu 上验证实采
sudo python3 scripts/check_daemon.py --build build --suite io-probe
sudo python3 scripts/check_daemon.py --build build --suite io --repeat 1
```

后续调整入口分别是公共配置的 `window_ms`、`config/io.conf.example` 所示的设备过滤和阈值、`IoAnalyzerConfig` 中的连续窗口默认值，以及 `src/io/report.cpp` 的 I/O 输出字段。

## 8. Lock 模块整理方案

Lock 已有四个用户态头文件，采集实现还内联在 `collector.h`。这次按 CPU 和 I/O 的分工补齐 `collector.cpp`，再归位分析规则、共享 ABI 和热点输出。Lock 的样本是**用户态同步原语进入内核后已返回的 futex 等待**。测试里的 `pthread_mutex` 用来制造可对照的竞争，竞争慢路径可能进入 futex，无竞争快路径通常在用户态完成。报告中的地址是 futex 字地址，耗时是从 futex 调用进入到返回的时间。

### 8.1 目标文件布局

```text
include/lock/
  config.h               模块配置和 LockAnalyzerConfig
  collector.h            探针配置入口
  analyzer.h             事件分析接口、窗口统计和诊断结果
  report.h               锁明细、热点和统一诊断的输出接口
src/lock/
  config.cpp
  collector.cpp          启动时读取 PID 命名空间并写入探针配置
  analyzer.cpp
  report.cpp
include/bpf_abi/
  lock.h                 内核与用户态共用的配置结构和计数器编号
include/event.h          多模块共用的 RingBuffer 事件协议
bpf/
  lock.bpf.c             futex 进入、退出和线程清理探针
config/
  lock.conf.example      Lock 模块配置示例
```

| 文件 | 谁调用、处理什么、把结果交给谁 |
| --- | --- |
| `include/lock/config.h`、`src/lock/config.cpp` | 主线程调用 `LockConfig::load()` 解析 `--lock-config`。将 `LockAnalyzerConfig` 从 `analyzer.h` 移到 `config.h`，由分析器引入。配置文件接受三个微秒阈值、最少等待线程数和恢复窗口数，解析时转换到纳秒并校验范围与阈值顺序。worker 从公共 `window_ms` 设置实际窗口长度。 |
| `include/lock/collector.h`、`src/lock/collector.cpp` | daemon 和独立探针工具在对象加载后、挂载前调用 `configure_lock_probe()`。头文件声明入口并前置声明 `bpf_object`，实现文件负责读取命名空间、组装平台相关 futex 参数和调用 libbpf 写表。 |
| `include/lock/analyzer.h`、`src/lock/analyzer.cpp` | worker 调用 `process()` 接收已经返回的等待，用 `advance_window()` 和 `flush()` 结算。`LockAnalyzer` 管理窗口、按进程和地址聚合，并向报告层提供 `stats()` 和 `diagnosis()`。 |
| `include/lock/report.h`、`src/lock/report.cpp` | `write_lock_stats()` 输出 Lock 明细，`append_lock_diagnoses()` 生成统一诊断。`write_lock_top()` 由公共快照传入分析器和条目上限。锁地址沿用十六进制字符串。 |
| `include/bpf_abi/lock.h` | 接收 `include/lock_probe.h` 的 `kylinrca_lock_config` 与 `LOCK_STAT_*`，保持 C 兼容、结构布局及编号。BPF 和采集器使用同一个配置结构，`tests/lock_probe_test.cpp` 直接引用计数器编号。 |
| `bpf/lock.bpf.c` | 维护 `lock_call_start`、探针 Map 和跟踪入口。调用起点属于 BPF 临时状态，保留在这个 C 文件里。探针显式引用共享 ABI 和 `event.h`。 |
| `include/event.h` | 继续定义 `kylinrca_lock_event` 及公共事件头。探针填入完成时刻、可见 PID/TID、地址、耗时、操作和返回值，队列校验版本、类型和长度后复制。 |

### 8.2 启动与内核采集

1. `kylinrcad.cpp` 读取公共 `enable_lock` 与 `window_ms` 和专用规则文件。启用 Lock 时，公共 `Probe::start()` 加载 `lock.bpf.o`，调用 `configure_tracer_pid()` 把观测进程 PID 写入 `config_map[0]`，再调用 Lock 的配置入口。
2. `configure_lock_probe()` 用 `stat()` 取得 `/proc/self/ns/pid` 对应的 inode，用于把探针输出转换到观察者可见的 PID 命名空间。它将 inode、`SYS_futex`、目标 PID、`FUTEX_WAIT`、`FUTEX_WAIT_BITSET` 和操作掩码写入 `lock_config[0]`。daemon 传 `target_pid=0` 观测全部可见目标，独立工具可通过 `--pid` 限定目标。读取或写表失败时，调用者终止启动。
3. 配置完成后登记 `events` 的消费者，再挂载退出和线程清理入口，最后挂载进入入口。这个次序让新记录从开始就有对应的清理路径。解除挂载时先关闭进入入口。

| 内核入口与 Map | 数据如何流动 |
| --- | --- |
| `handle_lock_enter()` | 从 `raw_syscalls/sys_enter` 筛选 futex 调用，按命名空间和目标进程过滤并跳过观测进程。以 `bpf_get_current_pid_tgid()` 的内核组合号作为 `start_map` 的键，保存开始时间、地址、可见 PID/TID 和操作。 |
| `handle_lock_exit()` | 从 `raw_syscalls/sys_exit` 按相同的键取出并清理起点。对 `WAIT` 和 `WAIT_BITSET` 计算单调时钟纳秒差，经 `events` 发送完成事件，原始返回值由分析器分类。 |
| `handle_lock_thread_exit()` | 接到 `sched_process_exit` 时清理该线程残留的起点，避免长期占用 Map。 |
| `lock_stats` | BPF 按 CPU 维护进入、等待完成、起点丢失、RingBuffer 丢弃等累计计数。独立探针工具在退出时跨 CPU 汇总并打印 `[LOCK PROBE]`；daemon 的窗口由完成事件和公共 tick 推进。 |

### 8.3 从等待事件到 CLI

```mermaid
flowchart LR
    Config["lock/config.cpp 读取分析规则"] --> Worker["daemon_analysis.cpp 分发并结算"]
    Main["kylinrcad.cpp 加载和挂载"] --> Collector["lock/collector.cpp 写探针配置"]
    Collector --> Bpf["lock.bpf.c 配对 futex 进入和退出"]
    Bpf -->|完成事件| Ring["events RingBuffer"]
    Ring --> Consumer["RingBufferConsumer"] --> Queue["EventQueue"]
    Main -->|公共 tick 和 final tick| Queue
    Queue --> Worker --> Analyzer["lock/analyzer.cpp 按进程和地址聚合"]
    Analyzer --> Report["lock/report.cpp 生成明细、热点和诊断"]
    Report --> Snapshot["daemon_snapshot.cpp 组装并发布快照"]
    Snapshot --> Socket["Unix Socket"] --> Client["kylinrca_client"]
```

- **归窗。** worker 按 `CLOCK_MONOTONIC` 的整窗刻度初始化，并按 futex 返回时刻归入 `[start_ns, end_ns)`。正好在右边界结束的事件属于下一窗，跨窗等待的完整耗时计入结束窗，已经结算的窗口拒收迟到事件。公共 `AnalysisTick` 用来推进窗口，`/proc/self/ns/pid` 的读取只发生在启动阶段。
- **告警。** 分析器以 `PID + futex 地址` 为对象。成功返回且耗时达到 `minimum_wait_ns` 的事件才累加明显等待和去重线程数。短等待、`EAGAIN`、超时、信号中断和其他错误分别计数。某个对象在同一窗达到最少线程数、平均等待阈值和最大等待阈值时即触发 `LOCK_CONTENTION`。多个对象达标时选累计等待最长的一个，同值按 PID 和地址顺序选择。恢复观察期间继续引用触发窗，达到配置要求的连续正常或空窗口数后撤下诊断，默认是 2 窗。
- **查询。** `status` 的 `sampling.lock` 现有值为 `disabled`、`waiting_for_sample` 和 `ok`，结算过空窗也可查询。`top` 只列最近窗口有明显等待的对象，按累计等待纳秒降序，同值按 PID 和地址升序，由公共上限保留最多 10 项。`report` 返回明细及 `data.diagnoses`，`report --format markdown` 渲染同批诊断。告警对象类型为 `lock`，用 PID 和十六进制 futex 地址定位。
- **退出。** daemon 关闭 Socket、解除挂载、排空 RingBuffer，再投递 final tick 并等待 worker 结束。`LockAnalyzer::flush()` 先处理完整窗口。若还有待结算事件或此前尚无窗口报告，末尾片段会走同一套 `finish_window()`，可以按现有规则更新诊断。

### 8.4 迁移顺序和验收

| 顺序 | 实施范围 |
| --- | --- |
| 1. 归位配置和报告 | 将 `LockAnalyzerConfig` 移到 `lock/config.h`。将 `write_lock_top()` 移到 Lock 报告层，复用地址格式化逻辑，由 daemon 传入公共上限并保留窗口外层结构。 |
| 2. 归位共享 ABI | 建立 `include/bpf_abi/lock.h` 并替换旧 `include/lock_probe.h`。更新 BPF、采集器、独立探针测试和 CMake 中 `lock_bpf` 的 `DEPENDS`，保留 `event.h` 的公共协议和构建依赖。 |
| 3. 分离采集实现 | 将 `configure_lock_probe()` 的实现移到新 `src/lock/collector.cpp`。新增 `kylinrca_lock_collector` 供 `kylinrcad` 和 `kylinrca_probe_capture` 共用，采集器的 libbpf 依赖留在使用它的构建目标。`kylinrca_lock_analysis` 继续编译分析和报告，`kylinrca_module_config` 继续编译模块配置。专项保留目标 PID 过滤和原始输出，并可把同一次捕获交给正式 worker 结算。 |

迁移后用 `lock_analyzer`、`cpu_lock_module_config`、`lock_json_reporter`、`lock_rca_validation` 和 `daemon_integration` 检查窗口、返回值分类、阈值、告警恢复、尾窗和 CLI 输出。`core-only` 构建下仍可运行纯用户态分析回归，启用 Lock 时应明确提示缺少探针。Ubuntu 实采用直接 futex 和 pthread mutex 竞争对照核对 PID、地址和耗时，再查看 daemon 的热点与退出清理。

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
cmake -S . -B build-core -DKYLINRCA_CORE_ONLY=ON
cmake --build build-core -j4
ctest --test-dir build-core --output-on-failure
git diff --check

# 在具备 BTF 和 BPF 跟踪权限的 Ubuntu 上验证实采
sudo python3 scripts/check_daemon.py --build build --suite lock
sudo python3 scripts/check_daemon.py --build build --suite socket
```

统计窗口从公共配置的 `window_ms` 调整，告警阈值和恢复次数从 `config/lock.conf.example` 所示的模块配置调整，输出字段从 `src/lock/report.cpp` 调整。

## 9. Memory 模块整理方案

Memory 已有 `config`、`collector`、`analyzer`、`report` 四对文件。按 CPU 的采集分工，把目前单独放在 `include/memory/collector/sample.h` 的读数和样本类型收进 `collector.h`，采集实现继续集中在 `collector.cpp`。Memory 的数据由内核通过 procfs 提供，daemon 在用户态定时读取，经公共队列送给分析线程。单独启用 Memory 可以用普通用户运行。

### 9.1 目标文件布局

```text
include/memory/
  config.h               MemoryConfig、采样间隔和告警规则
  collector.h            ProcMemorySampler、原始读数状态和样本类型
  analyzer.h             差分与告警接口、分析证据和 MemorySnapshot
  report.h               采样状态、RSS 热点和统一诊断的输出接口
src/memory/
  config.cpp
  collector.cpp          读取 procfs，限时扫描进程并记录失败原因
  analyzer.cpp
  report.cpp
config/
  memory.conf.example     Memory 模块配置示例
  memory-only.conf.example  只启用 Memory 的公共配置示例
```

| 文件 | 谁调用、处理什么、把结果交给谁 |
| --- | --- |
| `include/memory/config.h`、`src/memory/config.cpp` | `kylinrcad.cpp` 调用 `MemoryConfig::load()` 解析 `--memory-config`。主线程用 `sample_interval_ms` 安排采样，worker 用同一份配置应用告警规则。解析器校验间隔为 100～60000 毫秒、阈值能形成滞回、连续样本数为正。模块开关 `enable_memory` 由公共配置提供。 |
| `include/memory/collector.h`、`src/memory/collector.cpp` | 主线程到期调用 `ProcMemorySampler::sample()`，测试可通过构造函数传入样板目录。将 `MemoryReadingState`、`MemoryReading`、`ProcessRss`、`ProcessScanState`、`ProcessMemorySample` 和 `MemorySample` 合并到采集头文件。采集器返回原始读数和状态，累计值随样本交给分析器。 |
| `include/memory/analyzer.h`、`src/memory/analyzer.cpp` | worker 将样本交给 `MemoryAnalyzer::process()`。分析器负责基线、实际采样间隔、告警连续计数及 `MemorySnapshot`。证据和快照按值保存部分采集类型，因此 `analyzer.h` 直接包含 `memory/collector.h`。 |
| `include/memory/report.h`、`src/memory/report.cpp` | `make_daemon_snapshot()` 调用 `write_memory_status()`、`write_memory_top()` 和 `append_memory_diagnoses()`。报告接口用 `const MemorySnapshot&` 传递结果，头文件可前置声明该类型，实现文件包含 `memory/analyzer.h` 并完成字段转换。 |
| `include/event_queue.h`、`src/daemon_analysis.cpp` | 队列按值持有 `AnalysisTick.memory` 的 `std::optional<MemorySample>`，因此 `event_queue.h` 改为直接包含 `memory/collector.h`。worker 取出样本并移交分析器，再通过现有快照发布路径提供 CLI 查询。 |

### 9.2 procfs 读数和采样时机

| 采集来源 | 单位和用途 |
| --- | --- |
| `/proc/meminfo` 的 `MemTotal`、`MemAvailable` | KiB，procfs 写成 `kB`。分析器用有效的可用内存除以总内存得到可用率，用于系统内存压力判断。 |
| `/proc/vmstat` 的 `pgscan_direct` | 累计页数。分析器计算相邻采样间新增扫描页数，再除以实际经过秒数，得到直接回收速率。 |
| `/proc/vmstat` 的 `oom_kill` | 累计次数。有效差值大于零表示两次采样之间新增了 OOM kill。 |
| `/proc/<pid>/status` 的 `VmRSS` | KiB。有效值用于本轮 PID 热点排名，系统告警使用系统读数。 |

1. `kylinrcad.cpp` 分别维护公共窗口 `next_tick` 和 Memory 期限 `next_memory_sample`，等待较早的那个。延迟后读取一次真实样本，以单调时钟纳秒记录采样时刻。`sample_interval_ms` 可以短于公共 `window_ms`。
2. 采集器先读系统值，再扫描 PID 目录。在相邻目录项之间检查约 20 毫秒的时间预算、最多 2048 个目录项的限制和 `stop_requested`。预算耗尽时保留游标供下轮继续。只在本轮从目录开头完整走完时标为 `complete`，续扫、预算耗尽或遍历中断标为 `partial`，无法打开目录时为 `unavailable`。进程退出、权限不足、RSS 缺失、格式无效和读取失败分别计数，本轮排名使用本轮有效 RSS。
3. 到期读出的 `MemorySample` 总会携带各项结果状态，即使部分文件读不到。没有到期的公共 tick，其 `AnalysisTick.memory` 为空。单独到期时，worker 结算 Memory 并发布快照，其他模块沿用最近一次结算结果。两种期限都到期时，用同一个 tick 推进对应模块。

### 9.3 从样本到告警和 CLI

```mermaid
flowchart LR
    Config["memory/config.cpp 读取间隔和阈值"] --> Main["kylinrcad.cpp 安排独立采样"]
    Main --> Collector["memory/collector.cpp 读取系统和 RSS 样本"]
    Proc["内核 procfs"] --> Collector
    Collector -->|AnalysisTick.memory| Queue["EventQueue"]
    Queue --> Worker["daemon_analysis.cpp 分发并发布"]
    Worker --> Analyzer["memory/analyzer.cpp 差分与告警"]
    Analyzer -->|MemorySnapshot| Report["memory/report.cpp 输出状态、热点和诊断"]
    Report --> Snapshot["daemon_snapshot.cpp 组装统一快照"]
    Snapshot --> Socket["Unix Socket"] --> Client["kylinrca_client"]
```

- **基线和时间。** 两条累计计数各自建立基线。首次有效计数标记 `no_baseline`，可用率仍能更新相应规则。计数回退标记 `counter_reset`，以当前值作为下次基线。缺失、无效和读取失败会断开基线，时间戳未前进的样本也按无效处理。有效计数相等时保留真实差值 `0`。Memory 的窗口由相邻采样时刻组成，首次采样可出现起止时刻相同的窗口。
- **告警和恢复。** `MEMORY_PRESSURE` 由可用率触发和恢复，`MEMORY_RECLAIM_PRESSURE` 由直接回收页速率触发和恢复。`MEMORY_OOM_RISK` 在确认新增 OOM kill 时立即触发，或在可用率极低并且直接回收速率达标时按连续样本确认。OOM 风险恢复要求可用率和回收速率达到各自的恢复阈值，且有效 OOM kill 差值为零。样本落在触发与恢复阈值之间时中断连续确认，并保留已确认的告警。恢复确认期间保留最近一次满足触发条件的证据窗。证据失效时撤下受影响的告警并清空其连续计数，其他规则仍使用各自有效的证据。
- **查询。** `status.data.memory` 区分 `disabled`、`waiting_for_sample`、`ok`、`unavailable`，并保留逐字段状态、采样间隔和 PID 扫描结果。`top.data.memory` 按 RSS 降序、同值按 PID 升序，最多使用公共上限，扫描不可用时输出 `null`。`report.data.diagnoses` 和 Markdown 使用同一批已确认告警，统一对象为 `system`，证据只输出该触发窗口中的有效指标。Memory 的状态和热点由 `memory/report.cpp` 负责，daemon 保留公共响应和快照发布职责。
- **退出。** 采集器在 PID 扫描中检查停止标志。主线程结束采集循环后关闭 Socket 服务，解除已挂探针并排空 RingBuffer，再投递 final tick、关闭队列并等待 worker。final tick 沿用最后一次已结算的 Memory 结果，确认告警或恢复只使用实际采集的样本。

### 9.4 迁移顺序和验收

| 顺序 | 实施范围 |
| --- | --- |
| 1. 收拢原始样本类型 | 将 `include/memory/collector/sample.h` 中的类型及其注释并入 `include/memory/collector.h`，移除旧头文件和子目录。同步更新 `event_queue.h`、`memory/analyzer.h` 等直接引用，保持字段、类型和默认值。 |
| 2. 对齐接口依赖 | 用 `MemoryConfig` 作为配置入口，`daemon_analysis.h` 直接引入该配置头。`MemorySnapshot` 留在分析接口，Memory 的报告头用前置声明接收结果，由对应实现文件取得完整定义。 |
| 3. 复用采集编译目标 | 建立 `kylinrca_memory_collector` 编译 `src/memory/collector.cpp`，由 `kylinrcad` 和 `kylinrca_memory_test` 共用，替换两处重复编译。这个目标只使用用户态 procfs 采样依赖。分析和报告继续由 `kylinrca_daemon_analysis` 提供，配置由 `kylinrca_module_config` 提供。 |

迁移后运行 `memory_sampling_and_analysis` 校验样板 procfs、实际间隔差分、回退和无效数据、触发及恢复，用 `daemon_integration` 校验独立 tick、快照和 CLI。对比整理前后的 `status`、`top`、JSON 和 Markdown，覆盖首个基线、告警、采样不可用及退出。普通构建和 `core-only` 构建都验证 Memory-only 启动。Ubuntu 实采用有上限的普通用户负载核对空闲、告警、停止负载后的恢复以及 SIGTERM、SIGINT 退出清理。

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
cmake -S . -B build-core -DKYLINRCA_CORE_ONLY=ON
cmake --build build-core -j4
ctest --test-dir build-core --output-on-failure
git diff --check

# 只启用 Memory，普通用户可运行
python3 scripts/check_memory.py --build build
python3 scripts/check_memory.py --build build-core --sigint
```

采样频率从 `config/memory.conf.example` 所示的 `sample_interval_ms` 调整，告警阈值和确认次数也使用该配置。判断条件位于 `MemoryAnalyzer::process()`，输出字段位于 `src/memory/report.cpp`。

## 10. Syscall 模块整理方案

Syscall 已有 `config`、`collector`、`analyzer`、`report` 四个用户态头文件，采集实现还内联在 `collector.h`。按 CPU 和 Lock 的分工补齐 `collector.cpp`，归位规则类型和热点输出，并让 daemon 与 PID 专项测试复用采集代码。Syscall 的性能样本来自内核发出的调用完成记录，按公共 tick 期间消费到的事件结算。

### 10.1 目标文件布局

```text
include/syscall/
  config.h               SyscallConfig 和 SyscallAnalyzerConfig
  collector.h            探针的 PID 命名空间配置入口
  analyzer.h             按进程和调用编号统计、查询失败率异常
  report.h               累计明细、热点和统一诊断的输出接口
src/syscall/
  config.cpp
  collector.cpp          读取观察者的 PID 命名空间并写入 BPF Map
  analyzer.cpp
  report.cpp
bpf/
  syscall.bpf.c          系统调用进入和退出探针
include/event.h          多模块共用的 RingBuffer 事件协议
config/
  syscall.conf.example   Syscall 模块配置示例
```

| 文件 | 谁调用、处理什么、把结果交给谁 |
| --- | --- |
| `include/syscall/config.h`、`src/syscall/config.cpp` | 主线程调用 `SyscallConfig::load()` 解析 `--syscall-config`，校验正整数 `min_samples` 和 `(0, 100]` 的 `error_rate_threshold_percent`。将 `SyscallAnalyzerConfig` 从 `analyzer.h` 移到 `config.h`，`daemon_analysis.h` 直接引入配置头。分析器公开的 `error_burst()` 以引用接收规则，使用成员值的实现文件显式包含配置定义。 |
| `include/syscall/collector.h`、`src/syscall/collector.cpp` | 将 `configure_syscall_namespace()` 移到实现文件。daemon 和 `tests/syscall_pid_test.cpp` 都在加载后、挂载前调用。头文件只声明入口和 `bpf_object`，实现文件负责取得命名空间 inode、查找 Map 和写入配置。 |
| `include/syscall/analyzer.h`、`src/syscall/analyzer.cpp` | worker 调用 `process()`，按 `PID + syscall_id` 累加调用数、负返回值数、总耗时和最大耗时。worker 对结算窗口调用 `error_burst()`，对累计表调用 `cleanup_exited_processes()`。 |
| `include/syscall/report.h`、`src/syscall/report.cpp` | `write_syscall_stats()` 输出累计明细，`make_syscall_diagnosis()` 把窗口判断转换为统一诊断。将 `daemon_snapshot.cpp` 中的 `write_syscall_top()` 移到报告层，daemon 传入窗口分析器和公共热点上限。调用名称继续使用现有的 `syscall_name()` 映射。 |
| `bpf/syscall.bpf.c`、`include/event.h` | BPF 源文件维护内部起点 `syscall_start` 和两处跟踪入口，`event.h` 提供通用事件头及 `syscall_event`。Syscall 的内核与用户态共享边界由这份事件协议和两个标量配置 Map 组成。 |

### 10.2 从用户态配置到内核事件

1. daemon 读取公共 `enable_syscall`、`window_ms` 及专用规则文件。启用后，`Probe::start()` 加载 `syscall.bpf.o`。公共 `configure_tracer_pid()` 将采集进程的 `getpid()` 写入 `config_map[0]`，`configure_syscall_namespace()` 用 `stat()` 取得 `/proc/self/ns/pid` 的 inode 并写入 `namespace_config[0]`。两个 Map 的键均为 `__u32`，值分别为 `__u32` PID 和 `__u64` inode。读取命名空间或写表失败时，启动入口报错并清理对象。
2. daemon 登记 `events` 消费者，然后先挂载 `handle_sys_exit()` 再挂载 `handle_sys_enter()`。PID 实采测试沿用同一挂载及消费流程，并先临时允许采集自身再设置自过滤，以检查同进程各线程和子进程的身份。
3. `handle_sys_enter()` 将任务的 PID、TID 转换到观察者可见的命名空间，过滤不可见任务和采集进程。然后用内核的 `bpf_get_current_pid_tgid()` 作为 `start_map` 的键，保存进入时间、调用编号及可见 PID/TID。内部配对使用内核编号，输出使用观察者可见编号。
4. `handle_sys_exit()` 查找同一线程的起点，计算结束时间减进入时间，向 `events` RingBuffer 写入 `syscall_event` 并清除起点。缓冲区无法分配时仍清理已有起点。事件在完成时发出，其中 `header.timestamp_ns` 保存**调用进入时间**，`duration_ns` 是完整调用耗时，两者均为单调时钟纳秒。分析器用原始 `ret < 0` 统计失败次数。

### 10.3 从完成事件到 CLI

```mermaid
flowchart LR
    Config["syscall/config.cpp 读取失败率规则"] --> Worker["daemon_analysis.cpp 分发和结算"]
    Main["kylinrcad.cpp 加载与挂载"] --> Collector["syscall/collector.cpp 写命名空间"]
    Collector --> Bpf["syscall.bpf.c 配对进入和退出"]
    Bpf --> Ring["events RingBuffer"] --> Consumer["RingBufferConsumer"] --> Queue["EventQueue"]
    Main -->|公共 tick| Queue --> Worker
    Worker --> Analyzer["syscall/analyzer.cpp 统计和失败率分析"]
    Analyzer --> Report["syscall/report.cpp 输出明细、热点和诊断"]
    Report --> Snapshot["daemon_snapshot.cpp 组装快照"]
    Snapshot --> Socket["Unix Socket"] --> Client["kylinrca_client"]
```

- **累计和窗口。** `EventQueue::push_record()` 按版本、类型和长度校验后复制记录。worker 每收到一条 `syscall_event`，同时更新 `syscall_totals` 和 `syscall_window`。前者提供运行期累计明细，并定期清理已退出且超过 60 秒无事件的 PID。后者在公共 tick 结算，按 worker 在两个 tick 之间消费到的完成事件归窗。独立 Memory tick 发布快照时沿用最近结算的 Syscall 窗口。
- **告警和恢复。** 每个 `PID + syscall_id` 在一个完整公共窗口内同时达到样本数和失败率阈值时参与候选，默认是 20 次和 80%。多个候选优先选失败次数最多的对象，同值依次比较 PID 和调用编号。`SYSCALL_ERROR_BURST` 使用本公共窗口的边界，有 PID 时目标为 `process`，置信度为 `medium`。下一完整窗口未达门槛或为空时撤下告警。
- **查询。** `status` 用 `sampling.syscall` 显示 `disabled`、`waiting_for_sample` 或 `ok`，启用后的首个完整空窗也可查询。`top` 读取最近结算的热点，按累计耗时降序，同值按 PID、调用编号升序，最多由公共上限保留 10 项。`report.data.syscall.processes` 提供累计统计，当前告警写进 `data.diagnoses`，Markdown 读取同一批诊断。
- **退出。** daemon 停止 Socket 服务、解除探针挂载、排空 RingBuffer，再投递 final tick、关闭队列并等待 worker。退出前读到的事件进入累计统计，final tick 结算待处理窗口并沿用最近一次完整窗口的告警与公共窗口计数。累计统计由 daemon 和 CLI 提供。

### 10.4 迁移顺序和验收

| 顺序 | 实施范围 |
| --- | --- |
| 1. 归位配置和报告 | 将 `SyscallAnalyzerConfig` 移到 `syscall/config.h`，更新 `daemon_analysis.h` 和实际读取配置字段的实现文件。将 `write_syscall_top()` 移到 `syscall/report.h/.cpp`，由 daemon 继续组装窗口和传入热点上限。 |
| 2. 归位采集实现 | 将 `configure_syscall_namespace()` 移到 `src/syscall/collector.cpp`。CMake 增加 `kylinrca_syscall_collector` 供 daemon 和 `kylinrca_syscall_pid_test` 共用，libbpf 由采集目标使用。BPF 目标沿用 `syscall_bpf` 及公共事件头的构建依赖。 |
| 3. 复用分析和报告目标 | 建立 `kylinrca_syscall_analysis` 编译 `analyzer.cpp` 和 `report.cpp`，供 `kylinrca_daemon_analysis`、`kylinrca_syscall_analyzer_smoke` 和 `kylinrca_json_reporter_smoke` 链接。配置继续由 `kylinrca_module_config` 提供。 |

普通构建和 `core-only` 构建均验证 `syscall_analyzer`、`json_reporter` 和 `daemon_integration`。用合成场景对比窗口热点、累计明细、失败率告警和恢复以及 JSON/Markdown。具备 BPF 和跟踪权限的 Ubuntu 环境运行 PID 自过滤测试及核心 daemon 的 Socket 实采。真实失败率告警和恢复可通过现有的五模块 I/O 联合验收复核，该场景使用临时 loop 设备、`fio` 和 `stress-ng`。

用 daemon 和 CLI 核对真实读写累计统计。[实采步骤](docs/syscall_pid_validation.md)

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
cmake -S . -B build-core -DKYLINRCA_CORE_ONLY=ON
cmake --build build-core -j4
ctest --test-dir build-core --output-on-failure
git diff --check

# 在具有 BPF 加载与跟踪权限的 Ubuntu 上验证 PID 和 daemon 查询
sudo ./build/kylinrca_syscall_pid_test
sudo python3 scripts/check_daemon.py --build build-core --suite pi-core
# 在同时具备临时 loop 设备权限和负载工具时验证失败率告警与恢复
sudo python3 scripts/check_daemon.py --build build --suite io --repeat 1
```

统计窗口从公共配置的 `window_ms` 调整，最低样本数和失败率阈值从 `config/syscall.conf.example` 所示的模块配置调整，热点和诊断字段从 `src/syscall/report.cpp` 调整。

## W5 报告生成精简

| 命令 | 快照中的数据 |
| --- | --- |
| `status` | 运行信息、模块开关、累计消费计数、采样可用性、`data.io` 累计与探针健康、`data.memory` 读数 |
| `top` | 各模块最近窗口的热点与指标，CPU 线程的 runtime 有效性随热点发布 |
| `report` | `data.diagnoses` 保存五模块当前告警；CPU、Lock、I/O 输出窗口统计，Syscall 输出累计统计 |

各模块的 `report.cpp` 读取 Analyzer 的结果。CPU、Lock、I/O 和 Memory 用 `append_*_diagnoses()`
追加活动告警，Syscall 在公共窗口结算时由 `make_syscall_diagnosis()` 转换本窗结果。窗内统计与
告警证据的时间可以不同，例如 I/O 当前没有设备样本时，仍处于恢复观察的告警保留原触发窗的 P95/P99。
Lock 和 I/O 活动条目的 `evidence.recovery_windows` 表示本次快照观察到的恢复进度。

`make_daemon_snapshot()` 把这些数据组装成同批快照。`write_diagnoses_json()` 和 `diagnosis_markdown()`
从同一个 `DiagnosisReport` 读取对象、窗口、置信度和证据。退出时 Socket 已停止接待，最后一条
NDJSON 的 `data.io_health` 保存与该批 status 同口径的 I/O 累计计数，便于验收核对。
独立 CPU、Lock 和 I/O 工具沿用各自采集流程，共用模块的诊断转换和 JSON 渲染。

## W5 独立采集与实采归属

生产入口是 `kylinrcad`，用户查询入口是 `kylinrca_client`。
`BpfProbe::start()` 负责打开对象、加载、调用模块配置、登记接收和挂载。
`RingBufferConsumer` 把合法内核事件复制到 `EventQueue`。daemon 的 worker 结算窗口，发布只读快照供 CLI 查询。

原始事件专项由 `tests/probe_capture.cpp` 承担，启动及接收复用生产实现。
I/O 核对设备过滤、内核生命周期计数、传输溢出和资源清理，延迟告警与恢复走正式 daemon。
CPU 用正式 daemon 的同批快照核对使用率、runtime、诊断和恢复，原始事件专项保留两类调度事件与错误计数。
Lock 的同一次原始捕获既用于核对 PID/TID、等待地址和区间，也可连同 tick 传给正式 `analyze_events()` 回放，
使脚本能够逐窗复算统计、竞争对象和恢复。精确 futex 与 pthread 场景使用各自的负载程序。
Syscall 专项通过同一采集入口临时关闭自过滤，以验证本进程线程，再开启自过滤验证子进程。
统一验收入口见 [Socket 验收说明](docs/daemon_socket.md#提交前完整验证)。
