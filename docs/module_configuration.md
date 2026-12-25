# daemon 与模块配置

公共 `--config` 管理部署预设、日志等级、Socket 路径、模块开关、公共窗口及资源周期。五个模块各从独立文件读取专用规则。
文件路径、开关及查询入门见 [README](../README.md)，算法和窗口口径见 [架构说明](../design.md)。

```bash
sudo ./build/kylinrcad --config config/kylinrca.conf.example \
  --cpu-config config/cpu.conf.example --lock-config config/lock.conf.example \
  --io-config config/io.conf.example --memory-config config/memory.conf.example \
  --syscall-config config/syscall.conf.example
```

文件选项可任意排序、独立省略。显式指定的文件即使对应模块关闭也会校验。
文件使用一行一个 `key=value`，支持空行、整行注释、首尾空白和 CRLF。
重复选项或键、未知字段、文件缺失、行尾注释以及非法值都会在挂载探针前报错。
省略文件或其中的字段使用默认值。配置错误注明文件及可定位的行号。

## 公共配置

| 字段 | 默认 | 规则 |
| --- | --- | --- |
| `profile` | `full` | 仅接受 `full`、`embedded`，不改变构建能力或模块开关 |
| `event_queue_capacity` | 16384 | 普通事件上限，1 到 65536 条，embedded 默认 4096。重启生效 |
| `enable_resource_monitor` | false | true 时启动本进程资源采样线程 |
| `resource_interval_ms` | 5000 | 1000 到 60000 ms，embedded 默认 10000 |
| `resource_output_path` | `/var/log/kylinrca/resources.ndjson` | 独立普通文件的绝对路径，父目录须存在且可写 |
| `log_level` | `info` | `debug`、`info`、`warn` 或 `error` |
| `socket_path` | `/run/kylinrca/kylinrca.sock` | 有效且能装入 Unix Socket 地址的绝对路径 |
| `window_ms` | 1000 | 整数 1 到 60000，控制五模块统一结算和快照发布 |
| `enable_syscall`、`enable_cpu`、`enable_lock`、`enable_io` | `true` | 布尔值，Core-only 严格启动时须关闭 Lock 和 I/O |
| `allow_module_fallback` | `false` | 布尔值，仅在挂载前跳过确认不支持的探针 |
| `enable_memory` | `true` | 布尔值；只开 Memory 可用 `config/memory-only.conf.example` |

先选预设，再应用显式字段，文件行序和命令行选项顺序均不影响覆盖。省略 profile 保留原行为。
embedded 将公共窗口设为 2000 ms、资源周期设为 10000 ms，Lock 起点表和普通事件队列分别设为 4096 条。
正式配置已有的 `window_ms=1000` 仍会生效，验证预设时需要注释该行。
也可直接使用[五模块 embedded 示例](../config/embedded.conf.example)，该文件不覆盖窗口、队列及资源周期。
同时检查 CPU 模块是否指定了独立周期、Lock 模块是否指定了 Map 容量。详见[部署与对照](w7-embedded.md)。
升级注意：旧配置省略 enable_memory 时，Memory 从默认关闭变为开启，会定期扫描 procfs。显式写 enable_memory=false 仍关闭。安装器保留已有配置，旧示例中的 false 不会自动改为 true。

公共窗口看 `status.data.completed_windows`。Memory 独立采样时不额外发布快照，
可在封窗后查看 `report.data.memory.sample_count` 和 `status.data.memory.sample.end_ns`。
资源周期可在 debug 启动日志核对，
启用后比较同一运行实例相邻记录的 `monotonic_ns`。

所有整数均使用十进制，正 uint32 为 1 到 4294967295。百分比默认范围为 0 到 100。
非法配置退出 2，修正报错文件和字段后手动重启。模块关闭也会校验显式传入的文件。

## 模块降级策略

两个 profile 默认都严格启动。配置文件只接受小写 `true` 和 `false`。若同一套 ARM64 产物必须兼容没有运行时 BTF 的设备，
在公共配置中设置 `allow_module_fallback=true` 并保留 `enable_memory=true`。已有字段直接改值，重复键会报错。

| 启动条件 | 默认严格 | 明确允许降级 |
| --- | --- | --- |
| Core-only 请求 Lock 或 I/O | 退出 2，提示关闭对应模块 | 跳过构建省略的探针 |
| 标准 BTF 缺失且 libbpf 未找到备用来源 | 退出 1 | 跳过请求的 BPF 探针，保留已启用的 Memory |
| CPU、I/O 跟踪点或 I/O 释放函数签名不兼容 | 退出 1 | 只跳过受影响的探针 |
| 所有模块均被用户关闭、显式配置有误 | 退出 2 | 退出 2 |
| BTF 解析失败、探针权限不足、对象损坏或丢失、加载或挂载失败 | 退出 1 | 退出 1 |

不自动开启用户关闭的模块。降级后没有可用模块时退出 1。Memory 单项读数缺失沿用原有逐项容错，
整个 procfs 缺失且请求了 Memory 时启动失败。启动后不动态重试，修复环境后重启即可按原配置重新预检。
安装版沿用既有配置，更新程序不会替用户启用降级。用 [status](daemon_socket.md#status) 核实实际运行组合。

## CPU

| 字段 | 默认 | 规则 |
| --- | --- | --- |
| `sample_interval_ms` | 跟随 `window_ms` | 整数 1 到 60000，按实际采样差分计算使用率 |
| `high_usage_threshold_percent` | 80 | 系统使用率达到此百分比时满足高使用条件 |
| `recovery_threshold_percent` | 50 | 低于此百分比时可累计高使用恢复次数；须严格低于触发值 |
| `runqueue_delay_threshold_us` | 10000 | 正 uint32，最大排队延迟门槛，读取后转为纳秒 |
| `alert_consecutive_samples` | 3 | 正 uint32，确认所需连续异常样本数 |
| `recovery_consecutive_samples` | 3 | 正 uint32，确认所需连续恢复样本数 |

例如公共配置 `window_ms=5000`，CPU 文件 `sample_interval_ms=1000`，Memory 文件
`sample_interval_ms=500`。三个期限独立运行，间隔可不整除窗口长度，也可比公共窗口长。
未取得真实差分时，窗口不借用上一轮的指标。连续异常和恢复阈值仍按实际采样次数计算。

百分比接受 0 到 100 之间的有限十进制值。日常调参可在 `report.data.cpu.thresholds` 核对实际生效值。

## Lock

| 字段 | 默认 | 规则 |
| --- | --- | --- |
| `target_pid` | 0 | 0 观察全部，1 到 2147483647 为 daemon 所在 PID 命名空间可见的进程号，包含它的各线程 |
| `start_map_entries` | 16384 | 整数 1024 到 65536 条，控制 Lock 的 `start_map` 容量 |
| `minimum_wait_us` | 1000 | 成功等待低于此值时归入短等待 |
| `average_wait_threshold_us` | 10000 | 合格等待的平均耗时门槛 |
| `max_wait_threshold_us` | 50000 | 合格等待的最大耗时门槛 |
| `minimum_waiting_threads` | 2 | 至少两个不同 TID |
| `recovery_windows` | 2 | 连续正常或空窗口的数量，须为正 uint32 |

三个时间值为正 uint32 微秒，依次满足最短等待 ≤ 平均阈值 ≤ 最大阈值。
报告以纳秒输出 `report.data.lock.thresholds`。

本版仅 Lock 开放按 PID 采集过滤。Memory 反映系统压力，I/O 按设备汇总，CPU 和 Syscall 的进程统计不受该参数限制。
用户可单独覆盖 Lock 起点表。打开对象后、加载前设置容量，加载后读取内核 Map FD 核实，失败时在挂载该探针前退出 1。
查看 info 日志中的 `start_map requested=… actual=…`，在报告中核对 `lock.processes[].pid`。
固定配置表和统计表不随预设改变。Syscall 起点、CPU 的 runnable_ts_map、runtime_map、task_ids 以及 I/O 的 io_starts 在 full 各为 16384 条，embedded 各为 4096 条。
full 每个环 256 KiB。embedded 中 Syscall、CPU、Lock、I/O 分别为 512、256、128、128 KiB。
容量不足会产生更新失败或环预留失败，使用 [内核资源专项](w7-bpf.md) 核对。

## I/O

| 字段 | 默认 | 规则 |
| --- | --- | --- |
| `latency_threshold_us` | 10000 | 设备 P95 延迟门槛，正 uint32 微秒 |
| `min_samples` | 10 | 每设备每完整窗最小样本数，正 uint32 |
| `device` | 省略时观察全部 | 用两个 uint32 组成的主次设备号，例如 `7:0` |

规则按三个连续异常完整窗触发、三个连续正常完整窗恢复。报告中的采集损失与分位数分别记录。

## Memory

| 字段 | 默认 | 规则 |
| --- | --- | --- |
| `sample_interval_ms` | 1000 | 整数 100 到 60000，独立于公共窗口 |
| `available_trigger_percent` | 10 | 可用率小于或等于此值累计触发 |
| `available_recovery_percent` | 15 | 可用率大于或等于此值累计恢复 |
| `oom_available_percent` | 3 | 回收速率已达门槛时使用的 OOM 风险可用率阈值 |
| `direct_reclaim_trigger_pages_per_sec` | 2048 | 正 uint32，直接回收速率触发线 |
| `direct_reclaim_recovery_pages_per_sec` | 256 | uint32，直接回收速率恢复线 |
| `trigger_samples`、`recovery_samples` | 各 2 | 正 uint32，触发和恢复的连续样本数 |

OOM 可用率阈值须低于普通触发线，普通触发线须低于恢复线。直接回收恢复线须低于触发线。
新增 OOM kill 立即确认风险。MemAvailable、差分计数和原始 RSS 字段见 [Memory 查询](daemon_socket.md#memory-查询与规则)。

## Syscall

| 字段 | 默认 | 规则 |
| --- | --- | --- |
| `min_samples` | 20 | 单窗每个 PID 和调用编号的最小样本数，正 uint32 |
| `error_rate_threshold_percent` | 80 | 失败比例门槛，有限十进制百分比，取值大于 0 且不超过 100 |

属于不同窗口的样本不会共同触发失败率告警。累计统计仍能在 `report.data.syscall.processes` 查询。

## 事件队列与过载

`event_queue_capacity` 仅限制 daemon 中等待出队的四类普通事件总条数。满时拒收新事件，保留已接收记录及其与 tick 的顺序。
普通 tick 另有 8 个槽，全部占用时主线程等待 worker 释放槽位，可能使内核 RingBuffer 更早填满。
停机用的唯一 final tick 额外占一个槽。峰值最多为普通容量加 9。
容量按条数计算；tick 携带的动态采样数据、worker 已取走的暂存记录、分析器和内核 Map 另占内存。

`status` 和 `report` 的 `queue_dropped` 记录截至该 tick 入队时累计因队列满而拒绝的普通事件数。
相邻报告计数增加说明期间证据有缺失，可能漏报或影响阈值判断。停机时累计值非零会输出一条告警。
监控关闭时仍限制容量并记录丢弃。原始采集专项和离线回放保留完整输入。

## daemon 自身资源采样

在公共配置中启用并重启。启动时以追加模式打开输出，拒绝末级符号链接和与标准输出、标准错误重合的文件。
打开失败记录 resource 错误并退出 1。运行中写失败时记录错误并结束采样线程，业务继续运行。
资源文件独立于诊断和 journal，长稳测试前检查可用空间。第一条立即采集，后续按单调时钟等待。
停机时允许正在执行的采样收尾，回收后停止写入。监控开关不改变业务 tick。

| 字段 | 单位与计算方法 |
| --- | --- |
| `pid`、`started_ns` | 与 status 一致的进程号、daemon 启动单调时间。按此组合分组，跨重启重新建基线 |
| `unix_ms`、`monotonic_ns` | Unix 毫秒用于对齐日志，单调纳秒用于计算实际间隔。时间间隔异常变大可提示采样中断 |
| `cpu_percent` | 进程 utime 和 stime 增量之和除以 CLK_TCK、实际采样秒数，再乘 100。单核满载为 100，多线程可超过 100 |
| `rss_kib`、`threads` | /proc/self/status 的 VmRSS 和 Threads，内核 kB 按 KiB 记录，除以 1024 得 MiB |
| `fd_count` | 枚举 /proc/self/fd，扣除枚举目录自身。其他线程临时打开的文件也会计入 |
| `snapshot_id`、`snapshot_ns` | 同一份 status 的快照编号和 updated_ns。仅在公共窗口或尾窗结算时更新 |
| `events_per_sec` | syscall、cpu、lock、io 各自的 processed_events 增量除以快照时间差（秒），单位为 worker 消费条数/秒。模块开关查 status，Memory 使用定时采样 |

队列与发布时间字段（2026-12-20 新增）如下。

| 字段 | 单位与计算方法 |
| --- | --- |
| `published_ns` | 快照交换时的单调纳秒，减去 `snapshot_ns` 可估算从窗口结束到发布的延迟，包含排队、分析及序列化 |
| `queue_sampled_ns` | 在队列互斥锁内读取统计的单调纳秒，队列和业务快照独立取样 |
| `pending_depth`、`pending_peak`、`pending_dropped` | 最近业务快照中的跨窗暂存条数、峰值、累计拒收数，三类完成事件共用 65536 条限额，与入口队列分开统计 |
| `queue_depth`、`queue_peak_depth`、`queued_ticks` | 当前总消息数、本次进程运行期间的总消息峰值、当前排队的 tick 数 |
| `total_enqueued`、`total_dequeued`、`queue_dropped` | 普通事件累计成功入队、累计出队、容量拒收数。前两项之差等于当前总深度减去排队 tick 数 |
| `enqueue_rate`、`dequeue_rate` | 相邻队列计数增量除以队列实际取数间隔秒数，首样为 null。即使业务快照重复也可计算 |

2026-12-20 在 WSL2 Ubuntu x86_64 完整构建中将普通容量设为 1，公共窗口 250 ms，资源周期 1000 ms。
四探针运行期间分三批各调用 20000 次 stat，最后一个资源样本入队和出队均为 8544，当前深度 0，
含 tick 的峰值 2，队列拒收 51754。停机排空后累计拒收 51877，18 条报告含唯一 final，SIGTERM 至退出约 568 ms。
这是刻意触发过载的短测。运行 `ctest --test-dir build-w64 -R 'daemon_pipeline|resource_rates|resource_monitor' -V`
可用固定输入复核队列满、时间差和停机行为。

#### 队列容量与退出边界

2026-12-20 在 WSL2 Ubuntu 的 Debug 构建中短测，RSS 取自 /proc/self/status，单位 KiB。
本地复测脚本和输出位于 build-w64 下，构建目录不随仓库提交。

- pressure.cpp 链接正式队列，容量 4096，无消费者。填满后及投递 50 万、100 万次时 RSS 均为 5848，
  累计拒收 995904 条。再加入 8 条各含 32768 项进程 RSS 的模拟 Tick 后为 9984，排空后为 5856。
- 合入 #70 之前，pending.cpp 调用当时的 analyze_events，暂不发 Tick，注入时间戳超出当前窗口的模拟 I/O。
  每 65536 条等队列清空再读数。累计 0 至 262144 条时 RSS 依次为 4524、10552、14648、18744、22840。
  #70 已将跨窗暂存限制为 65536 条，以上是旧版本对照。实验刻意不投递 Tick，说明队列限额无法约束暂存向量、分析器和采样数据的总内存，不能据此推断泄漏。
- slow.py 仅开 Memory，公共窗口 2 ms，stdout 管道容量 4096 字节，读端每 80 ms 最多取 512 字节。
  连续四个每秒样本均有 8 条排队 Tick，快照编号从 48 推进至 163。SIGTERM 后约 315 ms 退出，173 行中只有一行 final。
- pressure.py 使用 10 ms 窗口，填满 8 个 Tick 后发 SIGTERM，继续暂停读取 250、1000、2000 ms，
  退出分别耗时 267、1060、2064 ms，三次均有唯一 final。管道模拟慢输出，不代表磁盘延迟。
  #61 后续联调中，普通 Tick 等待槽位时也会检查停止请求，stdout 管道的停止等待预算为 12 秒。
  [停机专项](w6-shutdown/README.md)分别检查读端恢复和关闭。普通文件的写入仍可能受磁盘阻塞影响。
  #65 需同时观察 RSS、queued_ticks、snapshot_id、丢弃数、磁盘空间和退出耗时。

以下为新增队列字段前 WSL2 Ubuntu x86_64 四探针短测的两行原始记录，公共窗口 250 ms，资源周期 1000 ms。
首行缺基线，第二行有新快照但 Lock 和 I/O 计数未增加。

```json
{"pid":22598,"started_ns":845611412880,"monotonic_ns":845778209581,"unix_ms":1797593850860,"snapshot_id":0,"snapshot_ns":845611412880,"cpu_percent":null,"cpu_percent_reason":"no_baseline","rss_kib":9016,"threads":4,"fd_count":67,"events_per_sec":{"syscall":null,"syscall_reason":"no_baseline","cpu":null,"cpu_reason":"no_baseline","lock":null,"lock_reason":"no_baseline","io":null,"io_reason":"no_baseline"}}
{"pid":22598,"started_ns":845611412880,"monotonic_ns":846778238779,"unix_ms":1797593851860,"snapshot_id":4,"snapshot_ns":846534596378,"cpu_percent":0,"rss_kib":9120,"threads":4,"fd_count":67,"events_per_sec":{"syscall":25.9969984862099,"cpu":21.664165405175,"lock":0,"io":0}}
```

失败字段写 null 并附原因。例如模拟 stat 读取失败得到 `{"cpu_percent":null,"cpu_percent_reason":"read_failed"}`，
下一次成功读取建立新基线，再下一次才有百分比。缺字段或格式错误用 missing、invalid。
重复快照用 repeated_snapshot，计数回退用 counter_reset，时间差异常用 invalid_time，
进程变化用 new_process，CPU 时钟参数无效用 invalid_stat。单项失败仍保留可用读数。

### 资源采样复测与调试

```bash
cmake -S . -B build-w64 -DCMAKE_BUILD_TYPE=Debug
cmake --build build-w64 -j4
ctest --test-dir build-w64 -R 'resource_rates|resource_monitor|daemon_integration' -V
```

2026-12-18 在 WSL2 Ubuntu 上运行正式 daemon，仅开 Memory，公共窗口 200 ms。
`resource_monitor` 将 Memory 周期设为 1500 ms，错开 FD 对照时刻。关闭和开启监控各运行约 2.25 秒，
均推进 11 个公共窗口，CLI 可查询，停机各输出一条最终报告。PID 21237 采得 5764 KiB、4 线程、6 FD，
稍后读取同 PID 的 procfs 得 5772 KiB、4 线程、6 FD，读数时刻相差约 0.25 秒。
60 秒周期下 SIGINT 到检测退出约 114 ms。原始记录见本地 `build-w64/Testing/Temporary/LastTest.log`。

### 资源采样线程停机复现

主线程在 Socket 就绪后构造 ResourceSampler，调用 start() 打开文件并创建线程。
stop() 合并停止和回收两个步骤，先在锁内置 stopping_，解锁后 notify_one()，再 join()，最后关闭文件。
主线程先停止接待，再调用 stop()，返回后才解除探针挂载并排空事件。析构时重复调用 stop() 安全。
队列、快照、配置和日志均存活到 join 返回。通知不能中断正在执行的系统调用，永久阻塞的 I/O 没有退出时限保证。

使用上述 Debug 构建，在仓库根目录执行。每个场景单独启动 GDB，使用新的临时目录。仅启用 Memory，
不需要 root。下列行号对应本次提交，代码变更后按语句定位。

```bash
dir=$(mktemp -d)
cat > "$dir/daemon.conf" <<EOF
socket_path=$dir/daemon.sock
window_ms=200
enable_syscall=false
enable_cpu=false
enable_lock=false
enable_io=false
enable_memory=true
enable_resource_monitor=true
resource_interval_ms=60000
resource_output_path=$dir/resources.ndjson
EOF
gdb -q -nx --args build-w64/kylinrcad --config "$dir/daemon.conf"
```

```gdb
set non-stop on
handle SIGTERM nostop noprint pass
break src/resource_sampler.cpp:156
break src/resource_sampler.cpp:158
# 仅在读取中停机时加下面这个断点，等待场景跳过
break src/cpu/collector.cpp:41
run &
```

等待场景在 Ready 后等一秒，让首条写完。读取场景等采样线程停在读取进程 stat 的 getline 处。
随后在 GDB 执行以下命令，只向当前调试的子进程发信号。

```gdb
python import os,signal; os.kill(gdb.selected_inferior().pid,signal.SIGTERM)
```

主线程停在 notify_one 前时，info threads 确认线程编号。以下为 WSL2 Ubuntu x86_64 本次实测，
主线程 1，资源线程 3。切到线程 1 执行 p stopping_，两次均为 true，接待线程均已退出。

- 等待中（PID 169717）：切到线程 3，执行 interrupt 后用 bt 14 确认 wait_until。
  先执行 continue & 恢复线程 3，再切到线程 1 执行 continue & 发出通知。
- 读取中（PID 169701）：线程 3 已停在 read_task_cpu_stat，调用栈可追到 ResourceSampler::run。
  只在线程 1 执行 continue &，稍后 interrupt 和 bt 8 可见主线程等待 std::thread::join。
  恢复线程 1，再切到线程 3 执行 continue &，当次读取和写入完成后，停止谓词阻止下一次定时等待。
- 两次均在 close(fd_) 前用 info threads 确认资源线程已退出，仅剩主线程和 worker。
  切回线程 1 执行 continue &，均正常退出，资源文件各一行，stdout 各有唯一 final，Socket 路径均已清理。
  断点实验用于核对顺序，停机时延用不带调试器的 resource_monitor 测量。

## 运行日志与诊断

Logger 按 debug、info、warn、error 从低到高过滤，保留最低等级及以上。日志含时间、等级和模块，
同一 Logger 串行写入 stderr。libbpf 自身的 stderr 不受 Logger 等级控制。
服务通过 `LogNamespace=kylinrca` 使用独立 journal。安装器把
[策略文件](../packaging/journald@kylinrca.conf) 安装到 `/etc/systemd/journald@kylinrca.conf`，
更新时替换，卸载时移除。管理员可用同名的 `.conf.d/` 目录覆盖策略。
修改策略后重启正在运行的 `systemd-journald@kylinrca.service`，再重启 daemon。
直接在终端运行的日志由调用者管理。

持久日志单文件目标上限 8 MiB，最长一天轮转，归档保留最多七天，空间预算 64 MiB。
达到大小或时间条件后 journald 切换活跃文件，应用沿用原 stderr。空间不足时可能更早清理，
清理针对归档文件，活跃文件及分配粒度可能导致短时超额。诊断 stdout 独立追加到
`/var/log/kylinrca/diagnoses.ndjson`，不计入 journal 预算。
服务的 UMask=0077 限制新建文件，安装器初始化报告为 0640，目录为 0750。

### 诊断报告轮转

服务单元通过 KYLINRCA_DIAGNOSES_PATH 指定与 StandardOutput=append 相同的路径。
daemon 启动和每次输出前核对追加模式、设备号和 inode。路径不符时拒绝启动或终止写入。
没有该环境变量时，终端和手动重定向沿用普通 stdout，不自动管理文件。

单个 daemon 独占报告路径及数字后缀。下一整行将使非空文件超过 8 MiB 时，先将归档依次后移，
活动文件改名为 diagnoses.ndjson.1，重建活动文件并重新绑定 fd 1，再写入该行。
最多保留 .1 至 .7，.1 最新。正常预算为 8 × 8 MiB，独立于 journal。
单条超大报告保持完整，升级前的大文件也会整体归档，实际占用可超预算。不要再对同一文件运行外部轮转。
多次改名不具备事务性，磁盘故障或强杀可能留下不完整的归档序列或末行。输出故障记录到 stderr 并以 1 退出。
资源采样的 resources.ndjson 另计，#65 运行前仍需为它预留空间。

用 ctest --test-dir build-w64 -R 'diagnoses_rotation|service_installation' -V 复核安装、归档淘汰、
权限、重启追加和故障退出。长稳验收还需核对实际服务的活动文件、七份归档、逐行 JSON 及重启后的新报告。

```bash
sudo systemctl restart kylinrcad
sudo journalctl --namespace=kylinrca -u kylinrcad -n 40 --no-pager
sudo journalctl --namespace=kylinrca --disk-usage
sudo /usr/local/bin/kylinrca_client status
sudo systemctl show kylinrcad -p StandardOutput -p StandardError -p ExecMainStatus
sudo journalctl -u kylinrcad -n 20 --no-pager
```

进程启动前的输出连接错误查主 journal。209/STDOUT 时核对报告路径和父目录写权限；
222/STDERR 时核对标准错误目标及命名空间服务。修复后重启。配置错误看独立 journal 中的文件、行和字段。
CPU 和 Lock 看报告的 thresholds、进程和诊断，I/O 看目标设备及延迟，Memory 看状态和样本，
Syscall 看按进程和调用编号统计的失败率。修改开关后用 status 的 modules 复核。

## 验证

```bash
ctest --test-dir build --output-on-failure
sudo python3 -B scripts/check_daemon.py --build build --suite config
sudo python3 -B scripts/check_daemon.py --build build --suite io --repeat 1 \
  --cpu-config config/cpu.conf.example --lock-config config/lock.conf.example
```

`--suite config` 核对 CPU、Lock 实际阈值和触发、对照结果。`--suite io` 可向共存场景传入 CPU、Lock 配置，
在真实负载下核对窗口和告警。验收配置写入本轮输出目录。 [统一验收](daemon_socket.md#提交前完整验证)

## W6 配置与日志验收

2026-12-17，Ubuntu 26.04、WSL2 x86_64、systemd 259。基于 5278913 的本地工作树。
下表证据路径相对本机 `build-w63/`。原始记录留在构建目录，重新验收请使用新的输出目录。
日志专项需要 root、systemd 和约 100 MiB 测试写入，使用临时服务与独立命名空间，结束时清理测试 journal。
不会覆盖正式配置。运行以下命令可重建证据。

```bash
ctest --test-dir build-w63 -R 'config|logger|daemon_integration|service_installation' --output-on-failure
sudo python3 -B scripts/check_daemon.py --build build-w63 --suite config --output build-w63/config-repeat
sudo python3 -B scripts/check_logging.py --build build-w63 --output build-w63/log-repeat
```

| 配置值 | 操作 | 预期 | 实测 | 证据路径 |
|---|---|---|---|---|
| 省略 profile、full | 读取旧示例和空配置 | 原窗口 1000 ms、资源 5000 ms、Lock 16384 条 | 默认值测试通过，实采回读 16384 | test.log、config-final/lock-alert/daemon.log |
| embedded，显式窗口 501 ms | 交换 profile 和字段顺序 | 两种顺序均使用 501 ms | 均通过 | test.log 中 config_manager |
| CPU、Lock 自定义阈值 | 分别触发告警和对照负载 | 只在触发组出现告警 | CPU 13 与 0 个告警窗，Lock 1 与 0 个 | config-final/results.json |
| embedded，省略 PID、容量 | 并发运行两个竞争进程 | 均可见、4096 条 | 158945 和 158946 均可见，回读 4096 | config-final/lock-unfiltered/daemon.log、config-final/results.json |
| target_pid=158997，容量 2048 | 同时运行 158997 和 158998 | 仅目标可见 | 仅 158997，回读 2048 | config-final/lock-filter/daemon.log、config-final/results.json |
| resource_interval_ms=999 后改 1000 | 启动失败后修复并重启 | 退出 2，修复后就绪 | 指明 daemon.conf 第 1 行和键名，重启 Ready | log-final/runtime.log |
| window_ms 从 400 改 600 | 重启后观察四个公共窗口 | 约 1600、2400 ms | 1614、2417 ms | log-final/periods.json |
| sample_interval_ms 从 100 改 200 | 保持公共窗口 600 ms，重启 | Memory 间隔跟随改变 | 中位数 100.55、200.60 ms | log-final/periods.json |
| resource_interval_ms 从 1000 改 3000 | 只改资源周期并重启 | 新进程读取 3000，业务时钟不变 | debug 确认 3000，四窗 2412 ms，Memory 中位数 201.04 ms。资源记录间隔待 #64 | log-final/runtime.log、log-final/periods.json |
| 四档日志等级 | 遍历全部等级组合并发写入 | 只保留达标行，线程消息完整 | 16 种组合、200 条并发消息通过 | test.log 中 logger |
| 不可写标准流 | 临时单元分别指定 /proc 下不可创建的文件 | systemd 标明失败阶段 | 209/STDOUT、222/STDERR | log-final/unwritable.json |
| 64 MiB 预算 | 写入约 96 MiB，轮转后重启 | 淘汰早期记录，后续可读，诊断逐行合法 | 占用 64M，保留序号 1275 至 6143 共 4869 条，重启 Ready，93 行诊断均解析通过 | log-final/rotation.json、log-final/after.log、log-final/diagnoses.ndjson |

七天时间保留策略未做等时长实测。日志专项通过临时单元模拟标准流连接失败，未破坏正式 journal 服务。

## W4 历史实测

2026-11-26，Ubuntu 26.04 / x86_64 / WSL2：
干净 Debug 构建通过，CTest 25/25。
CPU 触发与对照、Lock 触发与对照四个实采用例均通过；
三份模块配置同时输入时的四模块并发及 I/O 告警恢复通过。

本地归档 `docs/module-config/records/2026-11-26/summary.json` 记录环境、配置、原始报告与汇总。
这份记录与此前 I/O 重构证据分别归档。结果基于未提交工作树，汇总中的源码哈希标识版本。
Socket 查询现已接入统一快照，并在模块配置实采中核对相同阈值；上述历史记录仍只代表原版本。CLI 与人工 Review 按对应任务完成。
