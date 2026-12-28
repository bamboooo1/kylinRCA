# W8 · #91 发布验收

**状态**　Ubuntu x86_64 开发机回归已完成。树莓派 ARM64 原生构建、安装版场景和卸载待实测。W7 四小时记录只作历史参考。

## 在 Pi 上开始前

使用独占的 ARM64 测试机、64 位用户空间、支持 BTF 的内核和 systemd。按[部署说明](deployment.md)准备编译依赖，另需 `fio`、`losetup`、`sudo` 和可用的 loop 设备。保证两个构建目录写完后还有至少 1 GiB 可用空间。Memory 场景会在检查可用余量后申请 128 MiB，I/O 场景使用 32 MiB 临时镜像。

**本轮会临时安装、启动、重启和卸载服务**。脚本拒绝接管已有安装、服务单元或 Socket。现有配置会被暂时替换并在正常清理时恢复，历史报告可能轮转。请先备份需要保留的配置和日志。遇到原有服务时改用空闲测试环境，不要为了绕过检查直接删除清单或单元。

在发布分支的干净检出中，以普通用户执行。不要使用 Lock 练习分支。使用离线包时，先把 `kylinRCA-W8.bundle` 放在 Pi 的家目录，在一个新目录检出。

```bash
git clone -b build/release-embedded "$HOME/kylinRCA-W8.bundle" "$HOME/kylinRCA-w8"
cd "$HOME/kylinRCA-w8"
bash scripts/check_pi_release.sh
```

已有正确检出的机器只需要最后一条命令。脚本默认 `JOBS=1`、`CXXFLAGS=-O2`，实采阶段 sudo 可能要求输入密码。保持终端会话，记下第一行输出的独立目录 `$HOME/kylinrca-w8-XXXXXXXX`。每次执行使用新目录。

## 验收顺序与判定

| 阶段 | 证据（相对本次目录） | 通过条件 |
|---|---|---|
| 原生构建 | `run.log`、`core/Testing/Temporary/LastTest.log`、`full/Testing/Temporary/LastTest.log` | 记录候选 SHA、实际内核，Core-only 和完整构建各自 CTest 全通过。 |
| 离线升级 | `config.sha256`、`stage/`、`run.log` | 用正式入口安装核心版，再更新为完整版。Lock 对象内容匹配，升级、卸载均保留六份配置，卸载移除程序。 |
| 安装版生命周期 | `lifecycle/results.json`、`lifecycle/environment.json` | 重装保留配置，systemd 重启得到新实例，CPU 与 Syscall 实采、停止清理和卸载通过。 |
| embedded 同实例短测 | `embedded/environment.json`、`embedded/results.json`、`embedded/final.json` | 通过 `--target-sha` 核对候选及安装产物，五模块开启，公共窗 2 秒。验证正常、触发、命中目标、停载、恢复，并检查混合场景、IPC、实例身份、容量损失与唯一尾窗。 |
| 收尾 | 两份 `results.json`，`embedded/stop.log` | 检查 `passed` 和 `uninstalled`，确认预期停机、程序及 Map 释放、Socket 删除和配置恢复。 |

W8 的场景门槛为至少四类。自动短测按五类执行，任一步失败都会停止并保留证据；不能把跳过项、另一实例的数据或核心版结果补入本轮。若有一项受平台限制，单列原因、已通过的完整场景和剩余清理检查，交叉复核后再决定是否满足里程碑。短测不计入 W7 的四小时时长。

## 回填表

| 项目 | ARM64 实测 |
|---|---|
| 提交 SHA、机型、系统、内核与 BTF | 待测 |
| 核心版 / 完整版 CTest、升级、重启、卸载 | 待测 |
| CPU、Syscall、Memory、Lock、I/O 各自的目标、告警和恢复窗口 | 待测 |
| mixed、IPC、重启次数、丢弃、尾窗、资源释放 | 待测 |
| 失败原因、复测目录、结论 | 待测 |

若失败，先查 `run.log` 末尾及对应阶段的 `results.json`、`failure.log`。启动失败先查 [Pi 能力矩阵](pi_capability.md) 和 journal；中断后核对服务状态、配置备份与清单再重试。不要将完整原始日志或本机配置提交仓库。

## 开发机已验证的范围

2026-12-28，Ubuntu 26.04 LTS，WSL2 x86_64，内核 `6.18.33.2-microsoft-standard-WSL2`。基线 `bfc4238`。下列路径相对本机主工作区的 `build-w8-check/`，本地记录未随源码打包。

| 实测 | 结果 | 本地证据 |
|---|---|---|
| 从 `64171f9` 干净克隆，源外构建，CXXFLAGS=-O2 | core 和 full 各 35/35，离线核心版升级、卸载前后六份配置校验一致 | `clean/ctest-*.log`、`clean/config.sha256` |
| CPU、Syscall 与核心构建 | CPU 原始事件 2,484 条，两个异常时间戳计数、环丢弃均为 0，wakeup_miss 为 1。高占用、排队压力、Syscall 身份、自过滤、退出清理和 pi-core 入口通过 | `clean/cpu/`、`clean/pid.log`、`clean/pi-core/` |
| 故障与回收 | 对开发中的 W8 构建注入部分挂载失败及损坏的第二个对象，新增程序、Map、Link 均为 0。重试五模块采样成功，双信号停机 14/14 | `live/partial/objects.json`、`live/restored/results.json`、`shutdown/results.json` |
| 降级与缺依赖 | Core-only 严格拒绝可选探针，允许降级时只保留 Syscall、CPU、Memory。在私有挂载空间遮蔽 BTF 后，构建返回 2，已构建程序显式降级仅保留 Memory | `core-reject/`、`core-fallback/`、`missing/stock/` |
| 隔离安装和实际运行 | 两种构建均重复试装，使用独立的临时 systemd 单元运行安装产物；重启后 PID 更新，CLI 与 MainPID 一致，每代一个尾窗，停机清除 Socket，卸载保留配置和报告 | `installed-UtpR2q7p/full/`、`installed-UtpR2q7p/core/` |

本机有已有安装，保留其原状。试装使用 `--root`，临时单元未替代系统的 `kylinrcad.service`。上述结果不涵盖本机正式单元的全局安装与卸载，也不代表 Pi 上已经通过。
