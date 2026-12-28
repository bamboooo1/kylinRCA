#!/usr/bin/env bash
# 在目标机生成内核头并构建。默认完整模式，核心模式只编译 Syscall 和 CPU 探针。
set -euo pipefail
project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
build=${BUILD_DIR:-"$project/build"}
jobs=${JOBS:-2}
core=OFF
if [[ $# == 1 && $1 == --core-only ]]; then
    core=ON
elif (( $# != 0 )); then
    echo "用法：BUILD_DIR=目录 JOBS=并行数 bash scripts/build.sh [--core-only]" >&2
    exit 1
fi
if [[ ! $jobs =~ ^[1-9][0-9]*$ ]]; then
    echo "JOBS 必须是正整数" >&2
    exit 1
fi

# Debian 的普通用户 PATH 可能不含 bpftool 所在目录。
export PATH="$PATH:/usr/sbin:/sbin"
for tool in cmake ctest c++ clang pkg-config python3; do
    if ! command -v "$tool" >/dev/null; then
        echo "缺少构建或验收工具：$tool，依赖清单见 docs/deployment.md" >&2
        exit 1
    fi
done
if ! clang -target bpf -x c -c /dev/null -o /dev/null; then
    echo "当前 clang 不支持 BPF 目标" >&2
    exit 1
fi
if ! pkg-config --print-errors --exists libbpf; then
    echo "无法找到 libbpf 开发包，请安装 libbpf-dev 或检查 PKG_CONFIG_PATH" >&2
    exit 1
fi
bash "$project/scripts/gen_vmlinux.sh"
cmake -S "$project" -B "$build" -DKYLINRCA_CORE_ONLY="$core"
cmake --build "$build" --parallel "$jobs"
echo "构建完成：$build（KYLINRCA_CORE_ONLY=$core）"
