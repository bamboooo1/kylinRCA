# daemon 与模块配置

公共 `--config` 管理日志等级、Socket 路径、模块开关和公共窗口。五个模块各从独立文件读取专用规则。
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
| `log_level` | `info` | `debug`、`info`、`warn` 或 `error` |
| `socket_path` | `/run/kylinrca/kylinrca.sock` | 有效且能装入 Unix Socket 地址的绝对路径 |
| `window_ms` | 1000 | 整数 1 到 60000，控制五模块统一结算和快照发布 |
| `enable_syscall`、`enable_cpu`、`enable_lock`、`enable_io` | `true` | 布尔值，Core-only 启动时须关闭 Lock 和 I/O |
| `enable_memory` | `false` | 布尔值；只开 Memory 可用 `config/memory-only.conf.example` |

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
| `minimum_wait_us` | 1000 | 成功等待低于此值时归入短等待 |
| `average_wait_threshold_us` | 10000 | 合格等待的平均耗时门槛 |
| `max_wait_threshold_us` | 50000 | 合格等待的最大耗时门槛 |
| `minimum_waiting_threads` | 2 | 至少两个不同 TID |
| `recovery_windows` | 2 | 连续正常或空窗口的数量，须为正 uint32 |

三个时间值为正 uint32 微秒，依次满足最短等待 ≤ 平均阈值 ≤ 最大阈值。
报告以纳秒输出 `report.data.lock.thresholds`。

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

## 验证

```bash
ctest --test-dir build --output-on-failure
sudo python3 -B scripts/check_daemon.py --build build --suite config
sudo python3 -B scripts/check_daemon.py --build build --suite io --repeat 1 \
  --cpu-config config/cpu.conf.example --lock-config config/lock.conf.example
```

`--suite config` 核对 CPU、Lock 实际阈值和触发、对照结果。`--suite io` 可向共存场景传入 CPU、Lock 配置，
在真实负载下核对窗口和告警。验收配置写入本轮输出目录。 [统一验收](daemon_socket.md#提交前完整验证)

## W4 历史实测

2026-11-26，Ubuntu 26.04 / x86_64 / WSL2：
干净 Debug 构建通过，CTest 25/25。
CPU 触发与对照、Lock 触发与对照四个实采用例均通过；
三份模块配置同时输入时的四模块并发及 I/O 告警恢复通过。

本地归档 `docs/module-config/records/2026-11-26/summary.json` 记录环境、配置、原始报告与汇总。
这份记录与此前 I/O 重构证据分别归档。结果基于未提交工作树，汇总中的源码哈希标识版本。
Socket 查询现已接入统一快照，并在模块配置实采中核对相同阈值；上述历史记录仍只代表原版本。CLI 与人工 Review 按对应任务完成。
