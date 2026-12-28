# Raspberry Pi 兼容性与部署

## 当前部署与验收

W8 正式部署见[双平台构建、安装和卸载](deployment.md)。在空闲的 ARM64 测试机执行[发布短测](w8-pi.md)时，
由脚本分别构建核心版和完整版，只有完整版的安装服务用于五模块验收。下方 `deploy_pi.sh` 仍用于快速定位核心链路故障。

W6 的 systemd 安装、配置重启、实采、卸载和独立场景归档见 [安装版服务验收](w6-pi/README.md)。下方核心部署脚本会启动自己的 daemon。

在目标 Pi 上使用 64 位 ARM 用户空间及带可读 BTF 的内核。应用依据目标内核的 BTF 完成 CO-RE 重定位。
确认安装 C++ 编译器、CMake、带 BPF 后端的 Clang、bpftool、pkg-config、libbpf 开发包和 Python 3。
历史 Pi 3 的原厂内核缺少 BTF，换用支持 BTF 的内核后才完成核心实采；下面的历史记录保留原始口径。

在 Pi 上检出要验收的提交，保持工作区干净，再以普通用户执行：

```bash
uname -m
getconf LONG_BIT
test -r /sys/kernel/btf/vmlinux
bash scripts/deploy_pi.sh
```

脚本通过 `build_arm64.sh --core-only` 调用 `gen_vmlinux.sh`，构建 `build/pi-deployment`，
运行 CTest，然后通过 sudo 执行 `check_daemon.py --suite pi-core`。它核对 Syscall 原生 PID/TID、自过滤、
CPU runtime、Socket 查询、退出及清理，输出验收目录。查看目录中的 `environment.json`、`results.json`
以及 `pi-core/` 原始记录。可按下列命令复用同一个构建目录调查失败项：

```bash
sudo python3 -B scripts/check_daemon.py --build build/pi-deployment --suite pi-core
```

Core-only 默认构建 Syscall、CPU 探针，并保留 Memory 用户态模块。默认严格启动需显式关闭 Lock 和 I/O。若允许降级，见[模块降级策略](module_configuration.md#模块降级策略)。
x86_64 上运行 `pi-core` 可验证核心构建的入口与协议。ARM64 结论须来自 Pi 上的原生构建与实采。
完整构建和查询说明见 [README](../README.md)。

## 内核能力矩阵与验证步骤

### 从内核类型到用户态报告

1. **编译与加载。** BTF 描述内核类型和字段。构建时 bpftool 从运行内核导出 `vmlinux.h`，
   Clang 生成带重定位信息的 BPF 对象。加载时 libbpf 根据目标内核 BTF 调整 CO-RE 字段访问。
   CPU 调度和 I/O 的原始参数位置还依赖跟踪点签名，不能仅凭存在 BTF 就假定这些参数兼容。
2. **采集。** `BpfProbe::start` 在加载前设置 Map 容量，加载后通过 FD 回读实际容量，
   写入本次运行配置、登记事件环并挂载。以 CPU 为例，唤醒时将线程出生时间和时间戳写入 Map，
   切入时核对线程身份再计算排队延迟。时间倒退时只增加对应的每 CPU 异常计数，不向 trace 日志写入 TID 和时间。
3. **传递与分析。** Map 保存跨事件状态或累计计数，RingBuffer 传递已完成的事件。
   环空间不足会丢弃本条事件并计数。用户态接收器将数据交给 EventQueue 校验并复制，
   worker 按窗口分析后发布只读快照。Memory 直接采样 procfs，不占用 BPF 事件环。
   排查缺失记录时应分别检查内核环预留失败、用户态队列丢弃和跨窗暂存丢弃。
4. **失败与停机。** 加载或挂载失败时保留阶段和错误码，已经取得的连接和对象随实例释放。
   正常停机先解除挂载，再排空已提交事件、读取最终计数，结算尾窗。调试时可用
   `bpftool -j prog show`、`bpftool -j map show` 和 `bpftool -j link show` 比较本实例持有的 ID；
   同名 Map 不能代替 ID 作归属判断。用户态 FD 清理和内核对象释放应分别核对。

### W7-05 的接口约定

`include/kernel_capability.h` 定义单模块结果 `ModuleCapability{status, stage, error, reason}`。调用方按模块名保存结果。
`src/kylinrcad.cpp` 按以下顺序接入探测结果，严格模式为默认行为。

1. 只对请求启用的 BPF 模块调用 `check_probe_build(构建路径)`。空路径得到 `NotBuilt`。非空路径的文件若在安装后丢失，由打开阶段报错。
2. 在一个局部作用域共享 `KernelCapabilities kernel`，调用 `kernel.check("cpu")` 等。Memory 直接调用 `kernel.check("memory")`，不依赖 BTF。销毁时释放 BTF，预检不创建 Map、程序或连接。
3. `Prechecked` 只覆盖当前检查。用现有 `BpfProbe::start()` 加载真实对象并读取 `result()`。只有所有程序挂载成功才返回 `Attached`。失败时沿用退出路径，先销毁共享接收器再释放探针。不要在已登记 RingBuffer 后直接跳过失败的探针并继续运行。
4. 只有 `NotBuilt` 和确定缺少必要能力的 `Unsupported` 可以交给显式策略考虑降级。用户关闭、未检查、预检成功和实际运行应分别记录。权限、配置、文件和未知错误均应报错。Memory 单项不可读只告警，采样器保留其他可读字段。

| W7-03 输入示例 | status | stage | error | 依据 |
|---|---|---|---:|---|
| Core-only 请求 Lock 或 I/O | NotBuilt | build | 0 | 构建路径为空 |
| 标准 BTF 缺失且 libbpf 未发现内核类型 | Unsupported | btf | -ESRCH | 受控输入，需按实际返回码记录 |
| I/O 下发参数数量不符 | Unsupported | tracepoint | 0 | reason 包含 btf_trace_block_rq_issue，禁止加载 |
| 普通用户加载 CPU | PermissionDenied | load | -EPERM | 本机实测 |
| 无效 ELF | ObjectError | open | -4001 | 本机 libbpf 1.6.3 打开 /dev/null |
| 未知加载失败 | LoadFailed | load | -EINVAL | 受控输入，不能据此推断 Map 不受支持 |
| 第二次挂载失败 | AttachFailed | attach | -EIO | 受控注入，保留程序名、section、对象路径 |
| BTF 解析异常 | Unknown | btf | -EINVAL | 受控输入，不能按缺少 BTF 处理 |

`error` 保留负错误码，日志同时保留 libbpf 原始输出。加载阶段的 `-EACCES` 可能来自校验器，保留为 `LoadFailed`。
构建头文件只提供编译时类型，已有 `.bpf.o` 仍需运行内核类型完成 CO-RE 字段重定位。标准路径缺失时允许 libbpf 查找匹配映像。
CMake 为 x86_64 和 aarch64 分别选择 x86 和 arm64。寄存器约定和系统调用号依赖目标架构，不跨架构复用对象。

### 模块依赖

四个 BPF 模块均使用 HASH、ARRAY、RINGBUF，CPU、Lock、I/O 还使用 PERCPU_ARRAY。实际加载验证 Map 创建、校验器与 CO-RE，实际挂载验证事件和权限。使用具备相应权限的服务身份复测，不能从内核版本、UID 或单次 feature 输出推断实际可挂载。

| 模块 | 采集及参数约束 | 失败定位与处理 |
|---|---|---|
| Syscall | raw_syscalls 的 sys_enter.id、sys_exit.ret，使用 task_struct、pid 和命名空间字段 | 核对 tracepoint、运行 BTF 和命名空间配置 |
| CPU | sched_wakeup、sched_wakeup_new、sched_process_free 接收 task_struct 指针，sched_switch 依次读取 preempt、prev、next、prev_state | 核对四个原始签名及 start_boottime，保留不匹配的跟踪点名称 |
| Lock | raw_syscalls 进入与退出、sched_process_exit，读取 futex 号、地址、操作和返回值 | 核对目标架构的 futex 号、PID 命名空间及跟踪点 |
| I/O | block_rq_issue、block_rq_requeue 取 request 指针，block_rq_complete 另取 1 字节状态和 4 字节长度，__blk_mq_free_request 首参为 request 指针 | 无法确认签名即停止。核对 request.q、磁盘字段、kprobe 符号及权限 |
| Memory | 枚举 /proc，读取 meminfo、vmstat、self/status，采样时读取各 PID 的 status | 核对 procfs 挂载和可见性，自身可读不保证其他 PID 可读 |

### 支持矩阵与证据

2026-12-23，基于 057f6d3 的 W7-05 工作区。Ubuntu 26.04 LTS，WSL2 x86_64，64 位用户空间，libbpf 1.6.3。
本机 BTF SHA-256 为 `55cdb8ae39bae9966047ed0592044309f5474eed017ae79c09ef4f7d56eabab5`。Pi 行为本次双内核实测，历史结果另见下文。

| 环境、内核 | BTF / 构建 | Syscall | CPU | Lock | I/O | Memory | 方法与建议 |
|---|---|---|---|---|---|---|---|
| WSL2 6.18.33.2-microsoft-standard-WSL2 | 可读 / 完整 | 挂载 | 挂载 | 挂载 | 挂载 | 有报告 | 特权启动，status 五项开启，report 五项非空，退出 0 |
| 同一 WSL2 | 可读 / Core-only | 实采 | 实采 | 未构建 | 未构建 | 保留 | pi-core 验证前两项，显式关闭 Lock、I/O |
| Pi 3 B+ ARM64 原厂 6.18.39+rpt-rpi-v8 | 无运行 BTF / 复用完整与核心构建 | 缺 BTF | 缺 BTF | 缺 BTF | 缺 BTF | 独立实采 | BPF 预检明确失败，Memory 独立负载通过 |
| Pi 3 B+ ARM64 6.18.60-v8-kylinrca-btf+ | 可读 / 完整 | 实采 | 实采 | 实采 | 实采 | 实采 | 五模块同时运行及五项独立场景均通过 |
| 同一 Pi BTF 内核 | 可读 / Core-only | 实采 | 实采 | 未构建 | 未构建 | 保留 | 核心组合通过，显式请求任一缺失探针均退出 2 |

WSL2 两种构建各通过 33/33 项 CTest。特权测试连续三轮先在第二次挂载注入失败，再完整挂载，每轮结束 FD 数恢复。五模块运行、核心采集及开关模式测试结束后，比较相邻的 bpftool 程序、Map 和 Link 清单，未见新增残留，测试 Socket 已移除。WSL2 缺 BTF、签名不符和未知加载失败属于受控输入，真实缺 BTF 另见 Pi 记录。

### Pi 3 B+ 双内核对照（2026-12-23）

设备为 Raspberry Pi 3 Model B Plus Rev 1.3，aarch64、64 位，Clang 19.1.7、bpftool 7.7.0、libbpf 开发包 1.5.0。
使用 057f6d3 加本次工作区源码，在独立目录生成测试快照。两套内核的特权 feature 检查均支持上述四种 Map 和 tracepoint、raw_tracepoint、kprobe。
原厂内核执行 `scripts/build_arm64.sh` 在 BTF 检查处退出 2。随后用已有 tryboot 配置启动 BTF 内核，原生构建工具和探针，未修改默认内核。

- 运行内核 BTF SHA-256 为 `18221ecb06decb9c27a534002f10887f761c52cc3b90f0da8e170032f356f0fe`。四个对象联合提取最小 BTF 成功，实际挂载与事件采集也通过。
- 完整构建 CTest 33/33，补充场景错误分类后单独复跑 pi_scenarios_cleanup 通过。普通用户的 CPU、I/O 预检通过，加载返回 -EPERM。特权测试三轮部分挂载失败与重试通过。全开时 status 五项为真，report 五项非空，退出 0，Socket 删除。BPF 程序、Map、Link 前后清单一致。
- Core-only 在独立目录构建 daemon、客户端、能力测试及 Syscall 身份测试。kernel_capability 1/1 和 pi-core 通过，未跑全套 Core-only CTest。完整构建也通过 pi-core。
- 首轮五项场景与核心构建并行，Memory 的 64 MiB 负载正常结束，5 秒内观测到最低可用率 52.86%，未达到该轮触发线 45.60%，验收失败。编译完成后以相同参数单独复测及整套复测均通过。整套复测五项均为 passed，Memory 最低 72.81%，当轮触发线 75.16%。阈值由每轮基线计算，未修改验收逻辑。I/O 使用临时 loop 镜像并完成清理。

普通重启回到原厂内核后没有重编译。完整及核心两套 daemon、客户端与探针共 10 个文件逐项通过 SHA-256 校验。完整构建 daemon 的 SHA-256 为 `d29354e8c2fcba8a2f85e41f962f60a003ec6014d4da3c71ca7fa0d469266ab1`。

- 普通用户下测试完整全开、四个 BPF 模块分别单开、核心构建启用 Syscall 和 CPU，共六组。均在加载前返回 `No runtime kernel BTF for CO-RE stage=btf error=-3`，进程退出 1，均未留下监听 Socket。全开时按顺序报告第一个失败的 Syscall。原厂内核受控能力测试也通过。
- 显式只开 Memory，64 MiB、5 秒负载实测通过，目标进程 RSS 为 73832 KiB，告警、恢复和 Socket 清理均通过。这组配置由测试显式选择，不能据此认定已自动降级。
- 本机证据目录 `build/w705-pi/`。查看 `btf/ctest.log`、`btf/live.log`、`btf/all.out`、`btf/core-pipeline/results.json`、`btf/idle-scenarios/results.json`、`stock/comparison.log`、`stock/memory/memory/results.json`。首轮 Memory 失败记录在 `btf/scenarios/memory/`。远端使用独立测试快照，`btf/validation.patch` 为随后更新的验收脚本和回归用例，不改变二进制文件。

### 复现命令

在仓库根目录按 README 构建后执行以下命令。完整构建目录与核心目录必须分开，避免旧对象干扰。

```bash
uname -a
getconf LONG_BIT
test -r /sys/kernel/btf/vmlinux && sha256sum /sys/kernel/btf/vmlinux
sudo bpftool feature probe kernel
bpftool gen min_core_btf /sys/kernel/btf/vmlinux build/min.btf build/*.bpf.o
ctest --test-dir build -R '^(kernel_capability|io_request_lifecycle|io_module_config|daemon_integration)$' --output-on-failure
ctest --test-dir build-core -R kernel_capability --output-on-failure
sudo ./build/kylinrca_capability_test --live
sudo python3 -B scripts/check_daemon.py --build build --suite modes
sudo python3 -B scripts/check_daemon.py --build build-core --suite pi-core
sudo python3 -B scripts/pi_scenarios.py --build build --duration 5
sha256sum build/kylinrcad build/kylinrca_client build/*.bpf.o build-core/kylinrcad build-core/kylinrca_client build-core/*.bpf.o > build/arm64.sha256
# 普通重启回到原厂内核后，在相同目录执行下列命令。
sha256sum -c build/arm64.sha256
sudo ./build/kylinrcad --config config/kylinrca.conf.example
python3 -B scripts/pi_scenarios.py memory --build build --duration 5
```

WSL2 目录为 `build/w705-full`、`build/w705-core`，对应的 `.ctest` 文件记录两轮结果。
`build/w705/` 下的 features.log、live.log、all.log、status.json、report.json、verify-core/、verify-modes/ 和 *.verify-start、*.verify-end 为本地证据，构建目录不入库。

## W7-03 双内核复测

### 定位与实现

原厂内核上的失败发生在共享 BTF 预检，早于加载首个探针。仅把这一步改成继续执行，
后续仍会按原开关打开对象、启动 CPU 采样和读取 I/O Map。只修改查询输出也无法改变采集行为。
主线程现在在第一次挂载前完成选择，复用上面的 W7-05 结果，跳过项只修改本次启动的配置副本。
内核恢复后重新读取同一份配置即可恢复全部请求，不写回配置。若已开始挂载，失败时先析构接收器，再释放探针和连接。

调试时把三类环境问题分开核对。

- Core-only 的空构建路径和安装后丢失对象含义不同。前者允许显式跳过，后者在打开对象时失败。
- 生成 `vmlinux.h` 需要构建时的类型信息。保留头文件或旧对象不能代替运行内核的 CO-RE 类型。
  标准路径不存在时仍让 libbpf 搜索备用来源。拒绝访问、解析错误和未知加载错误都不触发降级。
- CPU 或 I/O 签名不符时保留具体符号。测试进程通过预加载小型测试库分别模拟无 BTF、缺少签名、
  权限不足、损坏和加载失败。正式服务不依赖该库。无探针时主循环按采样时钟唤醒，Memory 使用真实 procfs。

### 本轮调试记录

2026-12-25，基于合并 #83 的 `7bae4d0`。WSL 完整和 Core-only 构建各通过 35/35 项 CTest。
完整构建首轮的资源监控用例在 200 ms 窗口计数断言处失败，未改断言，单项连续三轮和整套复测均通过。
未确定首轮失败原因。日志在 `build/w76/first-ctest.log`、`build/w76/ctest.log` 与 `build/w76-core/ctest.log`。

WSL 另用真实 Core-only 构建请求 Lock、I/O 和 Memory。日志同时出现 `syscall=off`、
`lock=degraded` 和 `memory=enabled`，两次查询均取得新样本和测试诊断，退出 0。
关闭 Memory 后无剩余模块，退出 1。完整构建开启降级时，普通用户加载 Syscall 得到
`stage=load error=-1`，指定缺少对象的目录得到 `stage=open error=-2`，均退出 1。
四组均无 Socket 残留，原始记录在 `build/w76/manual-xactgkx5/`。

Pi 3 B+ 在 `6.18.60-v8-kylinrca-btf+` 上原生完整构建，`config_manager`、`kernel_capability`、
`daemon_integration`、`service_installation` 四项通过。构建和测试日志保存在设备
`~/krca76-7bae4d0/build.log` 与 `ctest.log`。daemon SHA-256 为
`a130817a65bee6cf3b34a65fcc21b1c6b91b3a54306f1fa0c44837e4f5014a0f`。
此阶段的无 BTF 用例为受控输入。

普通重启切换到原厂内核 `6.18.39+rpt-rpi-v8` 后，以普通用户复用上述 ARM64 构建。
七个构建产物和验收脚本的 SHA-256 与重启前一致。标准 BTF 路径不存在，
libbpf 在备用内核映像中也没有找到有效的 `.BTF` 段。三组实测均通过且未留下 Socket。

| 场景 | 启动及查询结果 | 退出码 |
| --- | --- | --- |
| 五模块，默认严格 | Syscall 首先报告 `No runtime kernel BTF for CO-RE stage=btf error=-3` | 1 |
| 允许降级，显式关闭 Memory | 四个探针均报告缺少 BTF，随后报 `No usable modules after capability fallback` | 1 |
| 五模块，允许降级 | `status` 保留全部请求，只有 Memory 运行。四个探针均记录 `unsupported` 和 `btf`，对应热点及报告均为 `null` | 0 |

降级实例的第 1、2 个完整窗口各有 3 份 Memory 样本，均出现测试阈值触发的 `MEMORY_PRESSURE`。
第 3 个快照是唯一尾窗。配置、日志、CLI 原始响应和退出记录在 Pi 的
`~/w7-evidence/pi76/stock/`，WSL 备份在 `build/w76/pi76/stock/`。

首次切回 BTF 内核后，进程内三轮挂载失败和 FD 回收检查通过。Syscall 已挂载时打开损坏的 CPU
对象，日志出现 `stage=open error=-4001`，退出 1，Socket、程序、Map 和 Link 均无新增残留。
随后五模块全部启用，但验收脚本在首窗误判失败。该窗结束时间为 365367509750 ns，
CPU 差分起点为 365443948328 ns，晚约 76 ms。首窗已有 Memory 读数，CPU 仍在等首次采样，
因而 CPU 热点及报告为 `null`。第 2 个完整窗口已出现 CPU 差分。原始记录保留在
`~/w7-evidence/pi76/recovered/`，WSL 备份在 `build/w76/pi76/recovered-first/`。

修正后，脚本在原有 10 秒期限内等待实际启用模块结束 `waiting_for_sample`，遇到
`unavailable` 或开关与采样状态矛盾立即失败。仍须取得两份不同的新样本，每份均要求
三个 CLI 查询来自同一完整窗口、热点及报告与模块开关一致、Memory 测试诊断存在。

### 恢复复测结果

2026-12-25，Pi 3 B+ 切回 `6.18.60-v8-kylinrca-btf+`，运行时 BTF SHA-256 为
`18221ecb06decb9c27a534002f10887f761c52cc3b90f0da8e170032f356f0fe`。
使用 `8a272fa` 的验收脚本复测，未重新编译。与原厂内核对照的七个产物逐项校验一致。
两次正常运行的配置仅临时 Socket 路径不同，均请求五模块并允许降级。脚本输出 `PASS recovered`，退出 0。
修正脚本后，Pi 的 `daemon_integration` 通过，WSL 完整与 Core-only 构建重新运行 CTest 均通过 35/35 项。

| 检查项 | 复测证据 |
| --- | --- |
| 部分初始化失败 | 三轮第二次挂载失败和重试后 FD 数均恢复。损坏 CPU 对象使 daemon 退出 1，未留下 Socket，程序、Map 和 Link 的前后 ID 集合分别相同 |
| 模块恢复 | `requested_modules` 与 `modules` 五项均为 true，`degraded_modules` 为空。第 1 窗 CPU 仍待采样，第 2、3 窗的 `status`、`top` 和 `report` 分别同批，五个模块均有热点和统计对象 |
| 采样与诊断 | 第 2、3 窗分别有 3、4 份 Memory 样本，均出现测试阈值触发的 `MEMORY_PRESSURE`。Syscall 累计消费量从 703 增至 1651，CPU 从 266 增至 504 |
| 停机清理 | 第 5 个快照是唯一尾窗。daemon 退出 0，Socket 已删除，本实例持有的 14 个 BPF 程序 ID 均已释放 |

这两个窗口内 Lock 和 I/O 的事件计数均为 0。本轮确认两者重新挂载且空窗可查询，未验证负载下的告警。
Pi 证据目录为 `~/w7-evidence/pi76-retest/`，其中 `stock/` 是原厂阶段记录的原样副本，
`recovered/` 为本次复测。WSL 在 `build/w76/pi76/retest/` 保存两阶段记录、复测脚本与集成测试日志。

### 操作顺序

在有可读 BTF 的内核上以普通用户构建完整版本。以下重启方式仅用于已部署并核对过一次性
`tryboot.txt` 的这台 Pi 3 B+。安排好本地控制台和维护时间，停止其他会增删 BPF 对象的测试。
原厂内核阶段和恢复阶段都在同一检出目录执行，期间不要重编译。每次复测使用新的证据目录。

```bash
export PATH="/usr/sbin:/sbin:$PATH"
JOBS=2 bash scripts/build_arm64.sh
ctest --test-dir build -R '^(config_manager|kernel_capability|daemon_integration|service_installation)$' --output-on-failure
sudo reboot
```

回到原厂内核后检查 `uname -r`，以普通用户执行。若标准路径不存在但 libbpf 仍能找到备用类型，
本轮无法复现无 BTF 条件，须核对启动日志。先确认输出 `PASS stock` 再切回 BTF 内核。

```bash
python3 -B scripts/check_fallback.py --build build --output "$HOME/w7-evidence/pi76" --phase stock
sudo reboot '0 tryboot'
```

再次连接后核对 `uname -r` 和 `/sys/kernel/btf/vmlinux`，以具有 BPF 权限的用户执行恢复测试。

```bash
sudo python3 -B scripts/check_fallback.py --build build --output "$HOME/w7-evidence/pi76" --phase recovered
sudo chown -R "$(id -u):$(id -g)" "$HOME/w7-evidence/pi76/recovered"
```

两阶段 `results.json` 记录内核、架构、BTF 和七个文件的 SHA-256。恢复阶段要求原厂阶段已通过且校验和一致。
`stock/strict` 验证默认退出 1，`stock/none` 验证禁用 Memory 后无模块可用，
`stock/fallback` 和 `recovered/restored` 采用相同模块请求和规则，使用独立临时 Socket。
每组保存配置、启动日志、退出码和 Socket 清理结果。成功启动时还保存原始 CLI 与尾窗。
测试将 Memory 触发线设为 99.99% 以检查连续窗口中的诊断通路，不作为真实内存压力或性能结论。

`recovered/live.log` 记录三轮第二次挂载失败和重试，测试进程内部核对 FD 数恢复。
`recovered/partial` 在 Syscall 已挂载后令 CPU 打开损坏对象，要求退出 1、无 Socket，
并检查前后程序、Map 和 Link ID 的新增集合为空。随后使用正常对象验证五模块数据和正常停机。
B 复测时请独立保存两阶段目录并在复核中注明提交、内核、校验和与结论。

## 历史能力预检与 W4 验收

以下章节保留对应内核、提交、构建步骤和实测结果。

## 1. 测试环境

- 设备型号：Raspberry Pi 3 Model B Plus Rev 1.3
- 操作系统：Debian GNU/Linux 13（trixie）
- 架构：aarch64
- 用户空间位数：64-bit
- Kernel：6.18.39+rpt-rpi-v8
- Hostname：kylinrca-pi3

## 2. BPF 内核能力

通过内核配置和运行时能力检查，确认当前树莓派内核具备基础 eBPF 支持。

已确认的能力包括：

- `CONFIG_BPF=y`
- `CONFIG_BPF_SYSCALL=y`
- `CONFIG_BPF_JIT=y`
- eBPF tracepoint 程序类型可用
- BPF Hash Map 可用
- BPF Ring Buffer Map 可用

运行时检查结果：

```text
eBPF program_type tracepoint is available
eBPF map_type hash is available
eBPF map_type ringbuf is available
```

### 结论

当前 Raspberry Pi 内核具备 KylinRCA 的 Syscall 和 CPU 数据采集路径所需的基础 eBPF 能力。

## 3. BTF 能力

当前系统不存在标准内核 BTF 文件：

```text
/sys/kernel/btf/vmlinux
```

运行时检查结果：

```text
[FAIL] Kernel BTF unavailable
```

同时，测试内核上也不存在：

```text
/sys/kernel/btf
```

因此，当前项目中的：

```text
scripts/gen_vmlinux.sh
```

无法直接通过目标 Raspberry Pi 内核生成：

```text
bpf/include/vmlinux.h
```

### 结论

当前 Raspberry Pi 内核不提供标准 Kernel BTF。

## 4. CO-RE 能力

当前 KylinRCA 的标准 CO-RE 工作流依赖目标内核提供：

```text
/sys/kernel/btf/vmlinux
```

由于当前测试的 Raspberry Pi 内核不提供 Kernel BTF，因此当前项目的标准 CO-RE 构建流程无法直接在该系统上使用。

需要注意：

**Kernel BTF 不可用，并不代表 eBPF 本身不可用。**

当前状态如下：

- eBPF 程序执行：支持
- tracepoint 挂载：支持
- 当前项目所需 BPF Map：支持
- 目标内核 BTF：不支持
- 当前 KylinRCA 标准 CO-RE 路径：无法直接使用

因此，后续 Raspberry Pi 部署需要提供明确的能力降级或 fallback 路径，而不能在 BTF 不存在时静默失败。

可考虑的 fallback 方向包括：

1. 如果能够获取与目标内核严格匹配的外部 BTF，则使用外部 BTF。
2. 使用启用了 BTF 的 Raspberry Pi 内核。
3. 为当前使用的 tracepoint 提供非 CO-RE / tracepoint ABI fallback。

Week 2 阶段的主要目标是确认能力边界，因此当前只记录这一限制，不在本阶段重新编译 Raspberry Pi 内核。

## 5. tracefs 与 Tracepoint 能力

当前系统已经挂载 tracefs：

```text
/sys/kernel/tracing
```

KylinRCA CPU 模块当前所需的 tracepoint 均存在：

```text
sched/sched_switch
sched/sched_wakeup
sched/sched_wakeup_new
```

KylinRCA Syscall 模块当前所需的 tracepoint 也存在：

```text
raw_syscalls/sys_enter
raw_syscalls/sys_exit
```

### 5.1 `sched_switch` 字段

当前内核中观测到：

```text
prev_pid    offset:24 size:4
prev_state  offset:32 size:8
next_pid    offset:56 size:4
```

这些字段与当前 `cpu.bpf.c` 中使用的数据字段一致。

### 5.2 `sched_wakeup` / `sched_wakeup_new` 字段

两个 tracepoint 中均存在：

```text
pid offset:24 size:4
```

这与当前 CPU BPF 程序中的：

```c
ctx->pid
```

访问方式相对应。

### 5.3 `raw_syscalls` 字段

`sys_enter` 中存在：

```text
id offset:8 size:8
```

`sys_exit` 中存在：

```text
id  offset:8  size:8
ret offset:16 size:8
```

这些字段与当前 `syscall.bpf.c` 中使用的数据字段一致。

需要注意：

以上 offset 仅代表当前测试内核：

```text
6.18.39+rpt-rpi-v8
```

的实际观测结果，不能认为这些偏移在所有 Linux Kernel 上都固定不变。

## 6. 开发工具链

当前 Raspberry Pi 已安装并确认可用：

```text
bpftool v7.7.0
clang 19.1.7
libbpf-dev 1.5.0
cmake 3.31.6
```

Clang 已包含 BPF backend：

```text
bpf - BPF (host endian)
```

因此，当前 Raspberry Pi 已具备本地编译 eBPF 字节码所需的基础工具链。

## 7. 当前 KylinRCA 兼容性

### 当前已具备

- ARM64 用户空间构建环境
- Clang BPF backend
- libbpf 用户空间开发库
- BPF tracepoint 程序类型
- BPF Hash Map
- BPF Ring Buffer
- `sched_switch`
- `sched_wakeup`
- `sched_wakeup_new`
- `raw_syscalls/sys_enter`
- `raw_syscalls/sys_exit`

### 当前缺失

- `/sys/kernel/btf/vmlinux`
- 基于目标内核 BTF 生成的 `vmlinux.h`
- 当前标准 CO-RE 构建流程的直接可用性

因此，当前 Raspberry Pi 已经具备 KylinRCA 所需的大部分基础 eBPF 能力，但在完整 ARM64 部署之前，仍需要解决 BTF / CO-RE fallback 问题。

## 8. Week 2 结论

Raspberry Pi 3 ARM64 可以作为 KylinRCA 的嵌入式部署平台继续推进。

当前已经确认：

- eBPF 基础能力可用
- tracepoint 程序类型可用
- Hash Map 可用
- Ring Buffer 可用
- CPU 模块所需 tracepoint 可用
- Syscall 模块所需 tracepoint 可用
- ARM64 本地编译工具链可用

Week 2 能力预检发现的主要兼容性问题是：

```text
/sys/kernel/btf/vmlinux
```

不存在。

这会阻塞当前基于目标内核 BTF 生成 `vmlinux.h` 的标准 CO-RE 流程，但不会阻塞底层 eBPF 与 tracepoint 能力。

后续 ARM64 部署阶段需要显式加入 BTF / CO-RE 能力检测与 fallback 方案，确保当目标系统缺少 BTF 时，程序能够给出明确提示或采用兼容路径，而不是静默失败。

## W4 Issue #42：ARM64 daemon 与 CLI 验收

原厂内核 `6.18.39+rpt-rpi-v8` 未导出 `/sys/kernel/btf/vmlinux`，构建配置为 `CONFIG_DEBUG_INFO_NONE=y`。匹配的 `rpi-v8-dbg` 包有符号表，但无 DWARF 类型信息及 `.BTF` 段，实测 `pahole` 无法生成外部 BTF。

内核在 Ubuntu WSL 上交叉编译。源码固定为 Raspberry Pi 的 `stable_20261103`（提交 `0b41724521c9adf5399409d02aece6c1df0a4432`）。以原内核配置为基线，启用 `CONFIG_DEBUG_INFO_DWARF5=y`、`CONFIG_DEBUG_INFO_BTF=y`，用 `ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-` 构建镜像、模块和设备树。测试机的候选内核 `6.18.60-v8-kylinrca-btf+` 使用同版本的模块和 initramfs，并通过已配置的 `tryboot.txt` 用 `sudo reboot '0 tryboot'` 一次启动。普通重启仍使用原厂内核。其他设备需要先部署适配硬件的 BTF 内核及配套启动文件。

应用在 Pi 上原生构建，要求 64 位用户空间、带 BPF 后端的 Clang、CMake、bpftool、pkg-config 和本机 libbpf 开发包。脚本从运行内核的 BTF 生成 `vmlinux.h`，缺少可读 BTF 时以退出码 2 提示启动支持 BTF 的内核。CMake 在 ARM64 使用 `__TARGET_ARCH_arm64`，在 x86_64 使用 `__TARGET_ARCH_x86`。BPF 对象为 BPF 字节码，daemon 和 CLI 为目标机的 ELF。CO-RE 依据目标内核 BTF 完成字段重定位。已知系统调用名称使用本机 `<sys/syscall.h>` 中的 `SYS_*` 常量，未收录编号显示 `unknown`。本次覆盖原生 ARM64 调用 ABI，32 位兼容进程的调用编号未单独验证。

默认构建四个探针。只验收 Syscall 和 CPU 时，在仓库根目录执行：

~~~bash
bash scripts/build_arm64.sh --core-only
ctest --test-dir build --output-on-failure

work=$(mktemp -d)
printf 'enable_lock=false\nenable_io=false\nsocket_path=%s\n' "$work/kylinrca.sock" > "$work/core.conf"
printf '%s\n' "$work/kylinrca.sock"
sudo ./build/kylinrcad --config "$work/core.conf"
~~~

在另一个终端用 `sudo ./build/kylinrca_client --socket <上面打印的路径> status` 查询，再用 `top`、`report` 检查快照。运行 `sudo ./build/kylinrca_syscall_pid_test` 可核对原生调用编号、PID/TID 和自过滤。核心构建若配置启用了省略的模块，daemon 会在挂载前指出需要关闭的开关。探针绝对路径由 CMake 从实际构建目录传给可执行文件。需要四个探针时，重新执行默认构建。

2026-11-29 在 `main` 基线 `35b2ef9` 加本次修复上完成技术验收：

- Pi 3 Model B+，`aarch64`、64 位用户空间，运行 `6.18.60-v8-kylinrca-btf+`，运行内核 BTF 约 5.1 MiB。Clang 19.1.7、bpftool 7.7.0、libbpf 开发包 1.5.0。
- ARM64 核心构建只生成 `syscall.bpf.o` 和 `cpu.bpf.o`。用 `file` 确认 daemon、CLI 均为 AArch64 ELF，CTest **20/20** 通过。
- daemon 从 `/tmp` 启动，成功加载并挂载 Syscall、CPU 探针。CLI 三个查询均成功，四个窗口内消费 14,188 条 Syscall 和 1,211 条 CPU 事件，退出后清理了 Socket。独立 Syscall 实测通过编号、身份和自过滤检查。
- 启用核心构建中省略的 Lock 或 I/O 时，启动会报错并指出对应配置项。在独立挂载命名空间隐藏 BTF 后重新执行构建，脚本输出缺失的路径和内核版本，返回退出码 2。
- Ubuntu x86_64 默认构建 CTest **23/23**，核心构建 CTest **20/20**。当前轮次覆盖统一 daemon 的核心采集和查询，树莓派默认内核及长期运行未纳入此次验证。

技术验收日志位于本地 `build/issue42-evidence/`，实机工作目录为 `~/pi-btf-work/issue42-main-35b2ef9/`。Issue 要求的 A 方 Review 由队友独立完成。

## W4 Issue #43：Pi 首次部署和实采

本流程复用 #42 的 ARM64 原生构建和已部署的 BTF 内核。验收从 Git 提交检出源码，在 Pi 上生成 `vmlinux.h`、编译 daemon 与 CLI，并以短时 Python 负载验证 Syscall 和 CPU。验收进程退出后会清理本轮 Socket。

### 设备和连接

使用 64 位 ARM 用户空间及可读的 `/sys/kernel/btf/vmlinux`。本次设备是 Raspberry Pi 3 Model B+，运行 `6.18.60-v8-kylinrca-btf+`。使用已配置候选内核的测试机时，如普通重启回到了旧内核，按 #42 的步骤试启动并重新 SSH 登录。在 Debian 13 上准备 Git、Bash、Python 3、C/C++ 编译器、CMake、Clang、bpftool、pkg-config 和 libbpf 开发包。核心验收的两个负载由 Python 标准库执行。

先让 Pi 和电脑连接同一个手机热点。Pi 终端执行：

~~~bash
sudo nmcli --ask device wifi connect "手机热点名称"
hostname -I
~~~

电脑终端执行 `ssh bamboooo@192.168.43.10`。地址以 Pi 上 `hostname -I` 的实际输出为准。

### 同步与启动

分支已推送时，可以在 Pi 上直接用 Git 检出：

~~~bash
git clone --branch feat/pi-first-deployment https://github.com/bamboooo1/kylinRCA.git kylinrca-pi
cd kylinrca-pi
~~~

如果分支尚未推送，先在电脑仓库根目录打包分支提交，通过 SCP 传输。在本次验收中使用了这种方式：

~~~bash
mkdir -p build
git bundle create build/pi-first-deployment.bundle feat/pi-first-deployment
scp build/pi-first-deployment.bundle bamboooo@192.168.43.10:~/
~~~

在 Pi 上检出 bundle：

~~~bash
git clone --branch feat/pi-first-deployment ~/pi-first-deployment.bundle kylinrca-pi
cd kylinrca-pi
~~~

以上两种同步方式任选一种。从检出的 Pi 仓库根目录，以普通用户执行：

~~~bash
git rev-parse HEAD
uname -r
test -r /sys/kernel/btf/vmlinux
bash scripts/deploy_pi.sh
~~~

脚本先构建 `build/pi-deployment` 并运行 CTest，再通过 sudo 调用已有的 `check_daemon.py --suite pi-core`。该场景用临时配置启动 `kylinrcad`，通过实际的 `kylinrca_client` 向 Unix Socket 发送 `status`、`top`、`report`。它同时检查：

- 独立探针收到的真实 Syscall 事件与测试进程的 PID、线程 TID 和原生返回值一致，耗时大于零并且落在用户态包围调用的时间区间内。
- 统一 daemon 的累计报告包含目标进程写入 `/dev/null` 的次数及正的耗时。CPU 热点包含目标负载的 PID/TID、正的使用率和有效的 BPF 运行时间，CPU 报告包含真实采集的事件。
- Lock 与 I/O 在 `status` 中为 `false`，在 `top` 和 `report` 中为 `null`。完成后 daemon 正常退出并清理 Socket。

结果路径由脚本打印。根目录的 `environment.json` 记录检出 SHA 和内核，`results.json` 记录最终是否通过，`pi-core/` 包含启动配置、[CLI 查询日志](daemon_socket.md#验收查询日志)、原始 Syscall 事件和分场景汇总。失败时根据该目录中的日志排查。此流程用于首次部署验收，结束后不会留下 daemon 后台服务。

### 2026-11-29 实机结果

- 验收提交为 `42e1e4d0f465874ac56f0dc2e94aaff7ff9d3028`，通过 Git bundle 在 Pi 的新目录检出，验收时工作区干净。命令为 `JOBS=3 bash scripts/deploy_pi.sh`，退出码为 0。
- Pi 使用 `6.18.60-v8-kylinrca-btf+`，`aarch64`、64 位用户空间，libbpf 开发包为 1.5.0。原生核心构建 CTest **20/20** 通过。Ubuntu 默认构建 CTest **23/23** 通过。
- 一个原始 Syscall 样本的预期 PID/TID 与实际值均为 `3078/3079`，测得耗时 1,406 ns。CLI 的累计报告中，目标 `write` 的平均耗时为 2,515 ns，最大耗时为 10,937 ns。
- CLI 的 CPU 热点匹配测试线程，使用率约为 99.6%，有效 BPF 运行时间为 521,918,088 ns。两个完成的窗口内，daemon 共消费 4,226 条 Syscall 事件和 2,147 条 CPU 事件。
- 三个 CLI 查询全部通过，Lock、I/O 均显示为禁用，daemon 正常退出并清理了 Socket。原始日志归档于 Pi 的 `~/pi-btf-work/issue43-evidence.tar.gz`，构建与测试日志位于 `~/pi-btf-work/issue43-build-and-test.log`。

## W5 Issue #54：五类轻量验收

在已启动 BTF 内核的 Pi 上使用干净检出。核心构建覆盖 CPU、Syscall 和 Memory。
需要 Lock 和 I/O 时，以普通用户另建完整版本：

~~~bash
PATH=/usr/sbin:/sbin:$PATH BUILD_DIR="$PWD/build/pi-full" bash scripts/build_arm64.sh
ctest --test-dir build/pi-full --output-on-failure
sudo bash scenarios/run_all_scenarios.sh --build build/pi-full --output /tmp/kylinrca-five
sudo bash scenarios/lock.sh --build build/pi-full --lock-mode uncontended
~~~

逐项入口为 `cpu.sh`、`syscall.sh`、`memory.sh`、`lock.sh` 和 `io.sh`。
可向统一入口传入部分名称，例如 `run_all_scenarios.sh cpu syscall`，也可用 `--help`
查看参数范围。场景输出目录必须是新目录。仅运行 Memory 时可使用普通用户。

| 场景 | 本轮通过条件 | 负载限制 |
| --- | --- | --- |
| CPU | PID/TID 匹配、有效 runtime，统一报告出现该线程的 `CPU_HIGH_USAGE` | 单忙线程，默认 6 秒 |
| Syscall | 原始 PID/TID 和自过滤通过，目标 PID 的 `write` 有有效耗时，`close` 的失败突发诊断在停载后恢复 | 写 `/dev/null` 和受控失败调用，默认 6 秒 |
| Memory | RSS 匹配实际负载，系统 `MEMORY_PRESSURE` 告警与恢复均有新样本 | 默认分配 64 MiB，限制虚拟内存，运行前核对系统及 cgroup 余量 |
| Lock | 竞争 PID 和 futex 地址匹配统一报告，停载后恢复，无竞争对照不产生目标告警 | 默认 4 线程，主线程持锁 200 ms |
| I/O | 仅核对本轮 loop 设备的主次号、写入样本、P95、告警和恢复 | 默认 32 MiB 临时镜像，fio 速率 4 MiB/s，队列深度 4 |

测试规则随运行输出保存在各模块配置文件中。CPU 的阈值按逻辑核数推导，
Memory 的阈值由空闲样本和负载上限推导，I/O 默认测试阈值是 100 微秒。

CPU、Syscall、Lock 和 I/O 需要 BPF 权限。核心构建省略的 Lock 和 I/O 探针，
内核 I/O 跟踪点 BTF 签名不兼容，或缺少 fio、losetup、loop 设备时，结果记录为
`skipped` 并给出重跑条件。场景失败返回非零值，用户中断结束剩余场景并返回 130。
I/O 的临时镜像只在确认 loop 解除关联后删除。

最终复验应保留提交 SHA、BTF 校验和、构建测试日志、根目录 `results.json` 和各场景目录。
场景目录包含配置、CLI 查询、实际 PID/TID、负载起止时间和清理结果。验证失败路径可用
`cpu.sh --timeout 1` 触发总超时，再分别在等待 daemon 就绪和负载运行时发送中断。

### 2026-12-13 Issue #54 实机验收

验收提交为 e58727022e6f1f0e7f7b904a2c3651e40321302b。Pi 3 Model B+ 运行
6.18.60-v8-kylinrca-btf+，ARM64 完整构建和 WSL 核心构建的 CTest 均为 26/26。
Pi 上组合 pi-core、五类顺序实采、五个单项入口和无竞争对照均通过。
核心构建对 Lock 和 I/O 返回 skipped，并给出完整构建的重跑条件。
显式在核心构建中启用 Lock 时，daemon 返回 1，日志指出应设置 enable_lock=false。

| 场景 | 顺序运行中的证据 |
| --- | --- |
| CPU | PID/TID 5156/5156，98.58% 使用率，517350505 ns 的有效 runtime，确认 CPU_HIGH_USAGE |
| Syscall | PID 5299 的 584 次成功 write，目标 close 诊断窗口有 100 次失败，停载后告警恢复 |
| Memory | PID 5457 的 RSS 为 73828 KiB，64 MiB 负载触发系统 MEMORY_PRESSURE 后恢复 |
| Lock | PID 5514 的四个线程等待同一 futex 地址，命中 LOCK_CONTENTION 并恢复 |
| I/O | loop 设备 7:1 出现 IO_LATENCY 并恢复，结束后解除关联且镜像已删除 |

等待 Ready 时的超时和中断均纳入 CTest 回归。运行实际 CPU 负载期间制造的超时与 SIGINT
分别返回 1 和 130，记录的 daemon、负载均退出，本轮 Socket 均删除。首次 Lock 试跑
在 daemon 原始快照中已产生目标告警，但 CLI 漏掉了短快照。将场景的恢复观察设置为
三个窗口后，CLI 取到了原窗口的证据，并验证了地址和实际等待 TID。

原始证据位于 Pi 的 ~/issue54-pi-acceptance.dwQZ2D，含构建测试日志、套件及单项结果、
内核/BTF 校验和、命令、配置、原始 CLI 响应和清理证据。独立 Review 可按本节完整构建和
五类入口命令复测。
