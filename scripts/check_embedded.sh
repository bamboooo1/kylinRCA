#!/usr/bin/env bash
# 在同一平台串行运行 #75 对照。两份独立源码的 build/ 均须是相同编译选项的完整构建。
# 只编排现有验收入口，任何失败立即停止，保留已生成的逐场证据和复跑命令。
set -euo pipefail
if [[ $# -lt 4 || $# -gt 5 || $EUID -ne 0 || ( $# -eq 5 && $5 != --controls-only ) ]]; then
    echo '用法 sudo bash scripts/check_embedded.sh 优化前源码 优化后源码 新输出目录 内存负载MiB [--controls-only]' >&2
    exit 2
fi
before=$(realpath "$1")
after=$(realpath "$2")
out=$(realpath -m "$3")
memory=$4
scripts=$(cd "$(dirname "$0")" && pwd)
umask 077
mkdir -p "$(dirname "$out")"
mkdir "$out"
echo "验收记录 $out"

# 所有组使用相同工具和负载时长。每份源码的版本和生成物由 benchmark 再次核实。
run_group() {
    local group=$1 source=$2 profile=$3 sha
    shift 3
    sha=$(git -c safe.directory="$source" -C "$source" rev-parse HEAD)
    python3 -B "$scripts/benchmark.py" --mode isolated --build "$source/build" \
        --target-sha "$sha" --profile "$profile" --duration 10 --cooldown 6 \
        --memory-mib "$memory" --output "$out/$group" "$@"
}

if [[ ${5:-} != --controls-only ]]; then
    python3 -B "$scripts/check_daemon.py" --build "$after/build" --suite shutdown --output "$out/shutdown"
    cases=(idle cpu syscall memory lock io ipc churn)
    run_group before "$before" full --cases "${cases[@]}"
    run_group full "$after" full --cases "${cases[@]}"
    run_group embedded "$after" embedded --cases "${cases[@]}"
fi

# 以下只改一个因素。改变窗口时固定 CPU 采样，避免隐式跟随公共窗。Lock Map 仍为 full。
run_group short-window "$after" full --window-ms 500 --cpu-ms 1000 --cases cpu memory churn
run_group long-window "$after" full --window-ms 2000 --cpu-ms 1000 --cases cpu memory churn
run_group cpu-period "$after" full --cpu-ms 2000 --cases cpu
run_group memory-period "$after" full --memory-ms 2000 --cases memory
run_group queue "$after" full --queue-capacity 4096 --cases churn
