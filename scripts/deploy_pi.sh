#!/usr/bin/env bash
set -euo pipefail

# 在 Pi 上以普通用户构建当前提交，验收时才用 sudo 启动探针。
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$project_dir"
if (( $# != 0 )) || (( EUID == 0 )); then
    echo "请以普通用户运行 bash scripts/deploy_pi.sh" >&2
    exit 1
fi
if [[ -n "$(git status --porcelain --untracked-files=normal)" ]]; then
    echo "工作区有未提交的文件，请提交改动或使用干净检出后再验收。" >&2
    exit 1
fi
export PATH="/usr/sbin:/sbin:$PATH"
build_dir="$project_dir/build/pi-deployment"
echo "部署提交：$(git rev-parse HEAD)"
BUILD_DIR="$build_dir" bash scripts/build_arm64.sh --core-only
ctest --test-dir "$build_dir" --output-on-failure
sudo python3 scripts/check_daemon.py --suite pi-core --build "$build_dir"
