#!/usr/bin/env bash
# 在独占的 ARM64 测试机上串行复用发布构建、离线升级、服务生命周期和五模块短测。
# 任一步失败都保留该次目录并返回非零，避免把重试结果混进上轮记录。
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
if (( EUID == 0 || $# != 0 )); then
    echo "请在独占的测试机上以普通用户运行 bash scripts/check_pi_release.sh" >&2
    exit 1
fi
export PATH="$PATH:/usr/sbin:/sbin"
sha=$(git rev-parse HEAD)
changes=$(git status --porcelain)
if [[ -n $changes ]]; then
    echo "请使用干净的候选提交，避免把未提交的改动计入 $sha" >&2
    exit 1
fi
if [[ -e /usr/local/share/kylinrca/installed.txt || -e /run/kylinrca/kylinrca.sock ]] ||
   [[ $(systemctl show kylinrcad.service -p LoadState --value) != not-found ]]; then
    echo "已有安装、单元或 Socket，或 systemd 不可用。请使用没有现有服务的独占测试机。" >&2
    exit 1
fi
for tool in fio losetup sudo bpftool; do
    if ! command -v "$tool" >/dev/null; then
        echo "缺少验收工具：$tool" >&2
        exit 1
    fi
done

# mktemp 创建的外层目录仅本人可访问，内部仍按安装测试要求保留报告文件的组读权限。
umask 027
out=$(mktemp -d "$HOME/kylinrca-w8-XXXXXXXX")
echo "验收目录 $out"
exec > >(tee "$out/run.log") 2>&1
echo "候选提交 $sha"
uname -a
export JOBS=${JOBS:-1}
export CXXFLAGS=${CXXFLAGS:--O2}
BUILD_DIR="$out/core" bash scripts/build_arm64.sh --core-only
ctest --test-dir "$out/core" --output-on-failure
BUILD_DIR="$out/full" bash scripts/build_arm64.sh
ctest --test-dir "$out/full" --output-on-failure

# 在空目录检查核心版升级到完整版。保留原配置，不能通过切换构建模式擅自开启模块。
stage="$out/stage"
mkdir "$stage"
bash scripts/install.sh "$out/core" --root "$stage"
sha256sum "$stage"/etc/kylinrca/*.conf > "$out/config.sha256"
bash scripts/install.sh "$out/full" --root "$stage"
sha256sum -c "$out/config.sha256"
cmp "$stage/usr/local/lib/kylinrca/bpf/lock.bpf.o" "$out/full/lock.bpf.o"
bash scripts/uninstall.sh --root "$stage"
sha256sum -c "$out/config.sha256"
test ! -e "$stage/usr/local/sbin/kylinrcad"

# 两次实采各自试装、恢复配置并卸载，前一次的重启不能算入后一次的同实例验收。
sudo python3 -B scripts/check_pi_service.py --suite lifecycle --build "$out/full" --output "$out/lifecycle"
sudo python3 -B scripts/check_pi_endurance.py --preflight --target-sha "$sha" \
    --build "$out/full" --output "$out/embedded"
echo "Pi 发布短测通过，记录目录 $out"
