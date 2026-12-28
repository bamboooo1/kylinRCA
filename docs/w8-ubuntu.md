# W8 Ubuntu 安装版回归

2026-12-28 在独立 Ubuntu x86_64 虚拟机上完成 [#90 第 3 项](https://github.com/bamboooo1/kylinRCA/issues/90)。
复测退出码为 0。五个受控目标均在同一安装版实例上命中并恢复。最后主动重启一次、停止并卸载。
首次验收因报告副本不完整而失败，保留两轮记录，以下数据均取自复测。

## 环境和候选版本

| 项目 | 实测值 |
| --- | --- |
| 系统 | Ubuntu Server 24.04.5 LTS，QEMU / WHPX，x86_64，4 vCPU，2 GiB 内存，25 GiB 虚拟磁盘 |
| 内核 | `6.8.0-155-generic`，本机 BTF 可读，tracefs 已挂载 |
| 工具 | CMake 3.28.3、G++ 13.3.0、Clang 18.1.3、libbpf 1.3.0、bpftool 7.4.0、systemd 255、fio 3.36 |
| GitHub 克隆基线 | `bfc4238901ee099bf0a28cbea28f2127d44c8aae` |
| 虚拟机本地候选提交 | `f4ace5a06767534773fc35c50961fefc0587a27e`，源码树 `a4f99ac90455b7052e4cf942b897e10c9ca952de` |
| PR 对应提交 | [`8699e7e`](https://github.com/bamboooo1/kylinRCA/commit/8699e7e0d9580385595fb239c28316054df9fe98)，与虚拟机候选提交的源码树相同 |
| 构建 | 默认完整构建，两个并行任务，四个 BPF 对象及用户态 Memory，CTest 35/35 通过 |

首次安装前未发现服务单元、已安装程序或配置。克隆后应用当时 WSL 分支的六个文件差异并逐个校验。
构建后将同一份修改记录为虚拟机本地提交，运行安装版验收时工作区干净。该提交未推送，
可用下文的增量 Git bundle 还原。两次系统级验收使用相同的 daemon、CLI 和四个探针。

## 五类异常和恢复

复测于北京时间 17:07:50 至 17:09:40 进行。systemd 的 MainPID 为 `8830`，
InvocationID 为 `12d44978369b4256bc8cafffcda60adf`，单调启动时间为 `4504830619882` ns。
每场核对这三项，自动重启次数为 0。安装文件的 SHA-256 与本轮构建一致。
快照 1 的 `status`、`top`、`report` 和 Markdown 报告同窗，JSON 与 Markdown 的诊断证据一致。

公共窗口和资源采样周期均为 1 秒。每场负载约 10 秒。表中的三个编号分别对应负载前、
首次观测到目标诊断、停载后首次确认恢复的快照。恢复耗时包含查询间隔。

| 场景 | 快照 | 基线和受控负载 | 诊断证据 | 停载后首个有效恢复窗 |
| --- | --- | --- | --- | --- |
| Memory | 5 → 8 → 19 | 可用内存 80.27%，PID 8887 分配并触碰 128 MiB | `MEMORY_PRESSURE`，可用率 73.89%，无 OOM kill | 可用率回到 80.07%，内存告警撤下，2.02 秒 |
| CPU | 24 → 26 → 36 | 系统占用 8.29%，PID/TID 9085 单线程计算 | `CPU_HIGH_USAGE`，系统占用 35.20%，目标线程 99.13%，调度证据有效 | 目标离开热点和告警列表，系统占用 12.81%，1.59 秒 |
| Syscall | 42 → 43 → 54 | 基线无目标告警，PID 9266 重复发起失败的 `close` | `SYSCALL_ERROR_BURST`，808 次中失败 770 次，错误率 95.30% | PID 9266 的告警撤下，1.98 秒 |
| Lock | 59 → 61 → 74 | 基线无目标竞争，顺序执行 9 轮短竞争 | `LOCK_CONTENTION`，首个命中 PID 9451，8 个等待线程，平均等待 504.81 ms | 各轮竞争进程的告警均撤下，4.11 秒 |
| I/O | 77 → 81 → 92 | 基线无目标设备样本，fio 对临时 loop 设备 `7:0` 写入 40 MiB，约 4 MiB/s | `IO_LATENCY`，32 个样本，P95 为 1.630 ms，连续 3 窗异常 | 设备告警撤下，4.01 秒，临时镜像已回收 |

验收使用临时规则。Memory 按五次基线推导触发线 76.23%、恢复线 77.86%。CPU 触发线为 10%，
恢复线为 5%。Syscall 要求至少 20 个样本、错误率达到 80%。Lock 至少 6 个等待线程，
平均和最大等待阈值均为 1 ms。I/O 延迟阈值为 100 µs，最少 2 个样本。

**恢复按本轮目标判断。** 基线已有 PID 1 的系统调用告警及 PID 8761 的 CPU 告警。
快照 36 仍有 PID 8761 的告警，系统 CPU 占用也高于 5% 恢复线。此处确认的是受控线程退出、
目标告警消退，未证明系统整体回落到恢复线以下。其他设备的告警也不计入 `7:0` 的命中。
本轮验证功能和服务生命周期，不据此判断默认阈值的误报率。

## 停机、报告和卸载

| 主进程 | 操作 | systemctl 耗时 | 报告 | 资源样本 |
| --- | --- | ---: | --- | ---: |
| 8830 | restart | 312.39 ms | 编号 1～93，92 个整窗和 1 个最终尾窗 | 93 |
| 9891 | stop | 332.73 ms | 编号 1～2，1 个整窗和 1 个最终尾窗 | 2 |

按启动时间分组复核 95 份报告，每组编号连续，只有末行标记为最终报告。普通队列丢弃和跨窗暂存容量丢弃均为 0。
两次操作后均确认旧线程退出、对应 BPF 程序 ID 已释放。第二代退出码为 0，Socket 已移除。
卸载后单元状态为 `not-found`，安装清单和登记文件已删除，临时规则已还原，配置、诊断和资源记录保留。
运行目录中保留可复用的 `kylinrca.sock.lock`。

## 首次失败与复测

首轮 `installed-1798447968851049614` 的五场负载均通过，但第一代 PID 7098 的报告副本仅有
第 87～95 号，最终连续性校验失败。末期单份报告接近 3 MB，服务按约 8 MiB 一份、保留 7 份归档轮转。
初版脚本停机后才回溯文件，早期窗口已超出保留范围。无法从这份副本验证完整序列。

修订版在启动前定位文件末尾，每 0.5 秒跟进新增字节，保留已打开的文件描述符，按时间顺序补读轮转归档，
停机后读完尾部。模拟 24 次轮转、半行写入和重启通过，缺窗、重复行和缺少最终报告均按预期失败。
保留原有连续性和清理断言，完整重跑为 `retest-1798448870227617558`。

## 复现与证据

复核代码时，可在 PR 分支运行 `git rev-parse 8699e7e^{tree}`，对照上表的源码树。
后续文档提交仅增加本页及 README 中的验收入口。

WSL 的 `~/w8-evidence/` 保存了 `ubuntu90-k9Us8Peg.tar.gz`、`ubuntu90-k9Us8Peg.bundle` 及对应的
`.sha256` 文件。前者含原始记录、候选补丁和两版临时验收脚本，后者依赖上文的 GitHub 基线。
这两个文件保存在本机，未随仓库提交。按原环境复测时，先将它们及校验文件复制到独立 Ubuntu 虚拟机的
`/home/ubuntu/w8-evidence/`。临时脚本限定主机名 `kylinrca-w8`、用户目录 `/home/ubuntu`，
仅在没有既有安装、单元和 Socket 的环境运行。

```bash
cd ~/w8-evidence
sha256sum -c ubuntu90-k9Us8Peg.tar.gz.sha256
sha256sum -c ubuntu90-k9Us8Peg.bundle.sha256
tar -xzf ubuntu90-k9Us8Peg.tar.gz
OUT="$HOME/w8-evidence/ubuntu90-k9Us8Peg"
sudo apt update
sudo apt install -y git make cmake g++ clang llvm libbpf-dev libelf-dev zlib1g-dev \
  pkg-config python3 linux-tools-common "linux-tools-$(uname -r)" stress-ng fio util-linux
bpftool version
git clone https://github.com/bamboooo1/kylinRCA.git ~/kylinRCA
cd ~/kylinRCA
git fetch "$OUT.bundle" HEAD
git switch --detach FETCH_HEAD
git rev-parse HEAD
sha256sum -c "$OUT/sources.sha256"
bash scripts/gen_vmlinux.sh
cmake -S . -B build
cmake --build build -j2
ctest --test-dir build --output-on-failure
```

Ubuntu 24.04 此镜像上的 `bpftool` 是虚拟包，直接安装同名包没有候选版本。
刷新索引后安装上列内核工具包即可。原机离线试装和卸载通过，普通用户 Memory 场景通过，
IPC 查询 96/96 成功，24 对同窗 JSON 与 Markdown 报告一致。重建时另建输出目录，
重新记录构建摘要，保留原始证据不变。

```bash
E=$(mktemp -d "$HOME/w8-evidence/verify-XXXXXXXX")
mkdir "$E/offline"
python3 -B scripts/service.py install build --root "$E/offline"
python3 -B scripts/service.py uninstall --root "$E/offline"
cp "$OUT/check_ubuntu_v2.py" "$OUT/candidate.commit" "$E/"
sha256sum build/{kylinrcad,kylinrca_client,*.bpf.o} > "$E/build.sha256"
python3 -B scripts/benchmark.py --mode smoke --build build --target-sha "$(git rev-parse HEAD)" \
  --output "$E/smoke" --cases memory ipc --memory-mib 128 --ipc-rounds 24 --ipc-interval-ms 150
sudo python3 -B "$E/check_ubuntu_v2.py" "$E/installed"
```

临时入口调用 [安装器](../scripts/service.py)、[安装版生命周期检查](../scripts/check_pi_service.py)
和 [Benchmark](../scripts/benchmark.py) 的 installed 模式。由 systemd 启动、重启和停止服务，
退出时恢复配置并卸载。原始首轮使用 `check_ubuntu.py`，复测使用 `check_ubuntu_v2.py`。
复核时从 `results.json` 查看实例和清理结果，`environment.json` 核对构建，
`frame.json` 与 `report.md` 对照格式，按模块进入 `result.json` 和 `cli-queries.jsonl` 查目标及恢复窗。
使用 `diagnoses.ndjson` 和 `resources.ndjson` 按实例复核全序列。
