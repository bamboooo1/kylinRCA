#!/usr/bin/env bash
# Pi 部署入口先确认原生 ARM64 环境，再交给通用构建脚本处理参数、依赖和编译。
set -euo pipefail
arch=$(uname -m)
if [[ ( $arch != aarch64 && $arch != arm64 ) || $(getconf LONG_BIT) != 64 ]]; then
    echo "需要 ARM64 内核和 64 位用户空间，当前架构：$arch" >&2
    exit 1
fi
exec bash "$(dirname -- "${BASH_SOURCE[0]}")/build.sh" "$@"
