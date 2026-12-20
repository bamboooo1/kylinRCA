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
| `resource_interval_ms` | 5000 | 整数 1000 到 60000 ms，资源线程使用的独立周期，实际采样依赖 #64 |
| `log_level` | `info` | `debug`、`info`、`warn` 或 `error` |
| `socket_path` | `/run/kylinrca/kylinrca.sock` | 有效且能装入 Unix Socket 地址的绝对路径 |
| `window_ms` | 1000 | 整数 1 到 60000，控制五模块统一结算和快照发布 |
| `enable_syscall`、`enable_cpu`、`enable_lock`、`enable_io` | `true` | 布尔值，Core-only 启动时须关闭 Lock 和 I/O |
| `enable_memory` | `true` | 布尔值；只开 Memory 可用 `config/memory-only.conf.example` |

先选预设，再应用显式字段，文件行序和命令行选项顺序均不影响覆盖。省略 profile 保留原行为。
embedded 只把公共窗口改为 2000 ms、资源周期改为 10000 ms、Lock 起点表改为 4096 条。
正式配置已有的 `window_ms=1000` 仍会生效，验证预设时需要注释该行。
升级注意：旧配置省略 enable_memory 时，Memory 从默认关闭变为开启，会定期扫描 procfs。显式写 enable_memory=false 仍关闭。安装器保留已有配置，旧示例中的 false 不会自动改为 true。

公共窗口看 `status.data.completed_windows`。Memory 独立采样时不额外发布快照，
可在封窗后查看 `report.data.memory.sample_count` 和 `status.data.memory.sample.end_ns`。
资源周期可在 debug 启动日志核对，
等 #64 提供资源记录后再比较相邻记录的单调时间。当前没有启动资源线程或生成资源文件。

所有整数均使用十进制，正 uint32 为 1 到 4294967295。百分比默认范围为 0 到 100。
非法配置退出 2，修正报错文件和字段后手动重启。模块关闭也会校验显式传入的文件。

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
只允许调整 Lock 起点表。打开对象后、加载前设置容量，加载后读取内核 Map FD 核实，失败时在挂载该探针前退出 1。
查看 info 日志中的 `start_map requested=… actual=…`，在报告中核对 `lock.processes[].pid`。
固定配置表、统计表及 RingBuffer 不随预设改变。容量过小可能增加丢失起点的风险。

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
