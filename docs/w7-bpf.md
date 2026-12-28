# W7 内核资源与事件核对（#77）

## 设计取舍

CPU 的切入起点原本同时保存在 oncpu_start_map 和 runtime_map。两者使用同一次 sched_switch 的单调时刻。切出时直接取 runtime_map 中同一可见 TID、PID 和 birth_ns 的 running_since_ns，首次未观察到切入时只记录缺失。由此省掉每片运行时间的一次额外起点写入、查找和删除。线程释放仍用内核 TID 和出生时刻关联 task_ids，避免旧任务清除复用编号的新任务。RingBuffer 预留失败不影响累计时间。full 也移除冗余表，其余原表容量不变。

Syscall 入口先取得命名空间内的 TID。内核线程号等于线程组号时直接复用该读数，工作线程仍解析组长，事件时间戳、返回值和耗时口径不变。保留按采集器身份过滤。CPU 排队与运行片段、Syscall 失败调用需要按时间归窗，未按比例采样或跨窗聚合。新增 per-CPU 计数有读写和少量常驻内存成本。当前没有证据支持把事件量波动归因于过滤优化。

普通 Hash 满时会拒绝插入。embedded 预设面向同时跟踪对象量较小的设备，4096 指每张表的并发记录数，和队列容量独立。高并发线程、长阻塞或深队列设备需实测更新失败；超出预算时用 full，Lock 可独立调整。仅凭 CPU 或 RSS 下降不能认定优化成功。

## 实测口径

Ubuntu 26.04 LTS，WSL2 x86_64，6.18.33.2-microsoft-standard-WSL2，8 个逻辑 CPU，完整构建，CMake 设置 `-DCMAKE_CXX_FLAGS=-O2`。使用 #74 单独进程模式与 #75 预设，8 秒负载、每秒资源采样。full 公共窗 1 秒、embedded 2 秒。比较同预设，未将窗口差异记为内核优化。基准为 7bae4d0，首轮 b75dc28，最终代码 4b96583。原始临时目录在本机 /tmp/ 下，目录名与[逐场数据](w7-bpf.json)中的组名相同。

`--kernel-metrics` 在预热前从 daemon 的 fdinfo 取程序 ID，再通过 bpftool 的 map_ids 关联并去重。Map 名称可能截为 15 字节，同名 events 不能按名称跨探针汇总。以下使用内核报告的 bytes_memlock，包含这些 Map 的计费开销，不含程序、用户态 RSS 或整个系统物理内存变化。实际键值、类型、条目和每张表的字节数见 JSON 中各组首场 maps，其他场次的 ID 仅用于各自归属。RingBuffer 的 max_entries 单位为字节。

| 模块 | 基准 embedded 字节 | 候选 embedded 字节 | 候选 full 字节 |
|---|---:|---:|---:|
| cpu | 6314424 | 1430264 | 4870904 |
| syscall | 1851056 | 935384 | 1851864 |
| lock | 705216 | 573632 | 1983168 |
| io | 2377128 | 672680 | 2377128 |
| 合计 | 11247824 | 3611960 | 11083064 |

### 事件与损失

主阶段边界读两次各 CPU 的累计计数，读表本身也产生少量系统调用。各键顺序读取，跨 CPU 非原子，原始 result.json 的 kernel.first/last 保存读表起止时间。分母使用两次读取开始时间差。每条速率均为系统级，含其他进程。用户态 events_per_sec 按已发布窗口计时，不能与本表直接相减推算损失。

- Syscall 的 enter 含 filtered，线程退出清理不产生返回事件，区间两端还可能有在途调用。基准版没有内核计数，缺测留空。
- CPU 的 emitted 来自通知序列，计数的是提交事件数而非唤醒次数。未单独统计过滤前所有调度回调。CPU 的 delete_fail 是预留键，不能据此证明没有删除失败。
- Lock 统计可见 futex、等待进入和配对退出。成功上报按 wait_exit 减去时间错误与预留失败推导。I/O 取 issue、complete 和 emitted，设备过滤前的请求数不可见。未配对返回也可能来自探针挂载前启动的请求。
- 汇总将 Map 更新失败、已计数的删除失败及环预留失败与队列、跨窗容量丢弃分列。启用该选项时任一已观测的上述损失使场景失败。不同场次不跨实例拼接。

| 主阶段 | 版本 | CPU 条/s | Syscall 条/s | Lock 条/s | I/O 条/s | 判定 |
|---|---|---:|---:|---:|---:|---|
| idle | 基准 embedded | 445.0 | — | 112.5 | 0.0 | passed |
| idle | 候选 embedded | 109.2 | 538.5 | 29.6 | 0.0 | passed |
| idle | 候选 full | 24.1 | 694.7 | 6.5 | 0.0 | passed |
| cpu | 基准 embedded | 262.4 | — | 25.0 | 0.5 | passed |
| cpu | 候选 embedded | 132.5 | 1116.6 | 5.9 | 9.8 | passed |
| cpu | 候选 full | 291.6 | 3887.7 | 33.2 | 0.5 | passed |
| syscall | 基准 embedded | 1633.0 | — | 336.1 | 0.6 | passed |
| syscall | 候选 embedded | 300.1 | 2128.9 | 2.5 | 0.0 | passed |
| syscall | 候选 full | 421.3 | 2641.2 | 34.6 | 0.0 | passed |
| lock | 基准 embedded | 457.7 | — | 84.5 | 0.0 | passed |
| lock | 候选 embedded | 380.4 | 5776.6 | 51.5 | 0.5 | passed |
| lock | 候选 full | 346.0 | 5081.1 | 44.8 | 0.0 | passed |
| io | 基准 embedded | 477.2 | — | 5.4 | 37.0 | passed |
| io | 候选 embedded | 463.6 | 3196.1 | 4.6 | 37.0 | passed |
| io | 候选 full | 463.9 | 3076.1 | 6.9 | 37.0 | passed |
| memory | 候选 embedded | 132.2 | 1126.6 | 6.2 | 3.1 | passed |
| ipc | 候选 embedded | 1436.6 | 7658.0 | 17.8 | 0.5 | passed |
| churn | 候选 embedded | 609.1 | 2972.9 | 87.0 | 0.0 | passed |

### 突发专项及验证边界

首轮 embedded 空闲场景出现 811 次 Syscall 预留失败，用户队列和暂存容量丢弃均为 0。保留首轮记录。为隔离消费间隔的影响，在相同探针上暂停消费，连续发起 6000 次 getpid，解除挂载再排空。三次均得到下表。预留失败含后台调用，目标匹配只统计专项进程。该人为饱和实验不能推断正常运行的丢弃率。

| 环容量 | 匹配目标调用 | 全机预留失败 |
|---|---:|---:|
| 256 KiB | 4677 / 6000 | 1326 |
| 512 KiB | 6000 / 6000 | 0 |

embedded 将较低频的 Lock 和 I/O 环各减至 128 KiB，Syscall 扩到 512 KiB，CPU 保持 256 KiB。四个环数据区合计仍为 1 MiB。高峰持续超过消费能力仍会丢弃。首轮 Memory 未命中目标诊断，也单独保留。试验过程中一次旧 SHA 与工作区不符，工具在采集前拒绝启动，未纳入对照。

最终 embedded 的 8 个场景和 full 的 5 个对照场景均通过。目标模块在对应负载下命中诊断并恢复，主阶段各模块可观测的更新失败、环预留失败均为 0，队列和跨窗容量丢弃均为 0。embedded 的 Map 合计由 11247824 降至 3611960 字节，减少 67.89%。该结果不含程序 JIT 内存。事件速率来自单轮，背景负载不同，不能将速率变化当作性能提升。

完整 CTest 35/35。真实挂载的第二次 attach 故障注入、作用域回收与重启连续 3 轮通过。Syscall PID/TID、自过滤、子进程可见性及退出清理通过。配置专项验证 embedded 默认值和 Lock 显式覆盖 2048 条。CPU 原始探针、满载及超额调度专项通过，两个压力场景各核对 17 个健康窗口，分别命中 CPU_HIGH_USAGE 和 CPU_RUNQUEUE_PRESSURE。专项原始输出在 /tmp/k77config 和 /tmp/k77cpu。

## 复测

基准和候选各用干净源码目录构建。使用候选版本的工具读取两者。默认独立场景会拒绝已有 daemon。I/O 只使用脚本新建的临时镜像与 loop。

```bash
bash scripts/gen_vmlinux.sh
cmake -S . -B build -DCMAKE_CXX_FLAGS=-O2
cmake --build build -j2
ctest --test-dir build --output-on-failure
sudo build/kylinrca_capability_test --live
sudo build/kylinrca_syscall_pid_test
sudo build/kylinrca_syscall_pid_test --burst
sudo python3 -B scripts/check_daemon.py --build build --suite config
sudo python3 -B scripts/check_daemon.py --build build --suite cpu
sudo python3 -B scripts/benchmark.py --mode isolated --profile embedded --kernel-metrics \
  --target-sha "$(git rev-parse HEAD)" --build build --duration 8 --memory-mib 128 \
  --cases idle cpu syscall lock io memory ipc churn --output "/tmp/krca77-$(date +%s%N)"
```

对照时将 build、target-sha 指向相应构建和源码，老版及 full 取前五个场景。Pi 根据实际内存余量选择限额，保留设备和阈值差异。

## 2026-12-26 树莓派独立复核

Raspberry Pi 3 B+，Debian 13，ARM64 四核，4 KiB 页，运行内核 `6.18.60-v8-kylinrca-btf+`。
使用与 [#74 对照](w7-comparison-pi.md) 相同的 `24098f1327693058008abfdab20f62c31decdfae`
和 BTF。独立完整构建，CTest 35/35。真实探针通过 verifier 并挂载，三轮模拟第二次 attach 失败后均完成回收与重新挂载。
Syscall 的 PID/TID、自过滤、子进程及退出清理检查通过，双信号停机回归通过。

[逐场计数和 Map 明细](w7-bpf-pi.json)按上述归属方法保存。四次单独启动的 embedded 实例均为 24 张 Map，
合计 3,608,104 字节。与 #74 同一候选 full 的 11,079,208 字节比较，减少 67.43%。
两种预设都已经移除 CPU 冗余表，不能把预设差额全部算到这一处优化。

| 独立负载 | 模块 Map 字节 | 环 KiB | 该模块上报条数 | 条/s | 命中对象 | 触发 / 恢复 ms |
|---|---:|---:|---:|---:|---|---:|
| CPU | 1428776 | 256 | 3628 | 347.1 | PID/TID 2809 | 2850 / 2456 |
| Syscall | 934776 | 512 | 27205 | 2602.1 | PID 2976 | 837 / 2458 |
| Lock | 572928 | 128 | 107 | 10.3 | PID 3173 的竞争锁 | 786 / 6489 |
| I/O | 671624 | 128 | 390 | 35.7 | 临时 loop 7:1 | 4858 / 6035 |

每场目标负载约 10 秒，资源采样 1 秒，四场都命中预期诊断并恢复，无预计缺样。
四个模块已计数的 Map 更新和删除失败、环预留失败、入口及跨窗丢弃均为 0。
Syscall 的 98,688 次进入包含 71,389 次过滤，另有 91 次线程退出清理。Lock 的 331 次 futex 进入中，
等待进入和配对退出各 107 次。I/O 仅向 32 MiB 临时镜像上的 loop 写入，实测 4.00 MiB/s，结束后回收。
目标 issue、complete 和 emitted 都为 390，另有 23 次 unmatched。设备过滤发生在 issue 端，
complete 仍可能收到其他设备或挂载前的完成通知，无法由该计数判定目标设备丢失了 23 条。

单独禁止消费并突发 6,000 次目标调用，256 KiB 三轮命中 4679、4620、4679，环预留失败 1324、1398、1324。
512 KiB 三轮各命中 6000，预留失败均为 0。目标调用按进程匹配，环统计覆盖探针所见系统活动，两者分母不同。
这项人为制造的溢出与上表正常消费分开报告。原始构建和验收记录位于 Pi 的
`~/krca79-24098f1/{build.log,bpf/,shutdown/}`，本节 JSON 附原始文件校验值。

按上方命令构建、运行 CTest、实挂载和身份检查后，在候选源码根目录执行以下命令。

```bash
for i in 1 2 3; do sudo build/kylinrca_syscall_pid_test --burst; done
sudo python3 -B scripts/check_daemon.py --build build --suite shutdown
sudo python3 -B scripts/benchmark.py --mode isolated --build build --target-sha "$(git rev-parse HEAD)" \
  --profile embedded --kernel-metrics --cases cpu syscall lock io --duration 10 --cooldown 6 \
  --output "/tmp/krca77-pi-$(date +%s%N)"
```
