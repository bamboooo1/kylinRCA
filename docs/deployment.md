# KylinRCA 构建、安装与卸载

适用 Ubuntu x86_64 和树莓派 Linux ARM64，在目标机上原生构建。初次部署按下文操作。要在独占的 Pi 上执行 W8 验收，请直接看[短测步骤](w8-pi.md)，先不要安装常驻服务。

## 1. 准备环境

需要 Git、Bash、CMake、Make、C++17 编译器、支持 BPF 后端的 Clang、bpftool、libbpf 开发包、pkg-config 和 Python 3。Debian 系的依赖示例如下。

```bash
sudo apt update
sudo apt install git build-essential cmake clang llvm bpftool pkg-config libbpf-dev libelf-dev zlib1g-dev python3
uname -m
getconf LONG_BIT
test -r /sys/kernel/btf/vmlinux
ps -p 1 -o comm=
```

部分 Ubuntu 发行版由内核工具包提供 bpftool，以 `bpftool version` 能成功执行为准。原生 ARM64 需要 64 位用户空间。正式服务需要 systemd、支持 LogNamespace 的 journald、可创建硬链接的安装目录和运行 BPF 的权限。Pi 轻量验收另需 sudo、fio、losetup 和可用的 loop 设备。

## 2. 构建

从干净检出开始，以下命令在仓库根目录执行。普通用户编译，管理系统服务时再用 sudo。

```bash
bash scripts/build.sh
ctest --test-dir build --output-on-failure
```

默认输出到仓库的 `build/`，并行度为 2。脚本检查依赖，由 `gen_vmlinux.sh` 根据运行内核生成头文件，再配置和构建 CMake 目标。生成失败会停止构建，保留上次完整头文件。CMake 自动选择 x86 或 ARM64。切换内核、工具链或编译选项后建议用新目录。Pi 内存紧张时设置 `JOBS=1`。

| 构建方式 | 可用模块 | 首次安装时的开关 |
|---|---|---|
| 默认完整构建 | Syscall、CPU、Memory、Lock、I/O | 五项均开 |
| `--core-only` | Syscall、CPU、Memory | Lock、I/O 关闭 |

```bash
BUILD_DIR=build-core JOBS=1 bash scripts/build.sh --core-only
ctest --test-dir build-core --output-on-failure
```

`BUILD_DIR` 相对当前工作目录解析。自定义构建目录时安装也要显式指定同一目录。Core-only 决定编译哪些探针，`profile=embedded` 调整运行时容量和周期，两者相互独立。需要五模块低开销配置时用完整构建，参考 [embedded 配置](../config/embedded.conf.example)。不要与已有配置直接拼接，显式参数优先，重复键会报错。

## 3. 安装与查询

```bash
sudo bash scripts/install.sh
sudo systemctl start kylinrcad
sudo systemctl status kylinrcad --no-pager
sudo /usr/local/bin/kylinrca_client status
sudo /usr/local/bin/kylinrca_client top
sudo /usr/local/bin/kylinrca_client report
```

省略参数时安装仓库 `build/`，核心版改用 `sudo bash scripts/install.sh build-core`。安装器按 CMake 缓存判断模式，登记文件，初始化缺失配置并重载单元。启动后等 Socket 就绪且 `completed_windows` 大于零，核对 `modules`、`sampling` 和 `degraded_modules`。先读日志再判断探针可用性。

- 公共配置在 `/etc/kylinrca/kylinrca.conf`，各模块规则在同目录。服务读取 `/usr/local/lib/kylinrca/bpf/` 的对象。
- 诊断报告在 `/var/log/kylinrca/diagnoses.ndjson`，受轮转策略限制。运行日志看 `sudo journalctl --namespace=kylinrca -u kylinrcad -n 50`，启动前错误看 `sudo journalctl -u kylinrcad -n 50`。
- 不要同时运行使用相同 Socket 的独立 daemon。安装、升级、重启及卸载需串行执行。

## 4. 更新与卸载

升级时重新构建，执行同一安装命令，检查保留的配置后运行 `sudo systemctl restart kylinrcad`。完整构建切换到核心构建前先关闭 Lock、I/O。反向切换时原配置仍然保留，若要启用这两项需明确修改开关。文件发布和故障回滚边界见[服务说明](systemd_service.md)。

```bash
sudo bash scripts/uninstall.sh
```

卸载会停止服务、取消自启并移除清单登记的程序、对象和单元，保留配置和历史报告。只检查安装布局时，可在临时目录试装，不操作本机 systemd。

```bash
stage=$(mktemp -d)
bash scripts/install.sh build --root "$stage"
cat "$stage/usr/local/share/kylinrca/installed.txt"
bash scripts/uninstall.sh --root "$stage"
```

## 5. 故障定位

| 现象 | 先核对什么 |
|---|---|
| clang 不支持 BPF 或 libbpf 缺失 | 检查 `command -v clang`、`clang -print-targets` 和 `pkg-config --modversion libbpf`。缺少构建工具时按第 1 节安装。 |
| 生成内核头返回 2 | 检查运行内核与 BTF 可读性，Pi 启动支持 BTF 的内核后重新构建。运行时降级不能替代生成头文件。 |
| 安装提示找不到 CMakeCache.txt | 核对工作目录、构建是否成功和传给安装器的路径。 |
| 安装提示冲突 | 对照清单确认冲突对象归属，备份后处理，不覆盖未登记的同名文件。 |
| 启动失败或模块被跳过 | 核对构建模式、模块开关、日志中失败阶段与错误码。权限、对象损坏、加载和挂载错误不参与自动降级。见[能力矩阵](pi_capability.md)。 |
| CLI 无法连接 | 比较服务状态、日志和配置的 Socket 路径，确认查询权限和服务是否完成启动。 |
