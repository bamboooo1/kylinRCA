#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="${BUILD_DIR:-$PROJECT_DIR/build}"

BTF_FILE="/sys/kernel/btf/vmlinux"
JOBS="${JOBS:-2}"

# 默认构建四个模块。Pi 只验收核心采集时可跳过 Lock 和 I/O 探针。
CORE_ONLY=OFF
if [[ "$#" == 1 && "$1" == --core-only ]]; then
    CORE_ONLY=ON
elif (( $# != 0 )); then
    echo "Usage: $0 [--core-only]" >&2
    exit 1
fi

echo "KylinRCA ARM64 build precheck"
echo "Project: $PROJECT_DIR"

ARCH="$(uname -m)"

if [[ ( "$ARCH" != "aarch64" && "$ARCH" != "arm64" ) || "$(getconf LONG_BIT)" != 64 ]]; then
    echo "Error: ARM64 build script requires an ARM64 kernel and 64-bit userspace."
    echo "Detected architecture: $ARCH"
    exit 1
fi

echo "[OK] Architecture: $ARCH"

for cmd in clang cmake pkg-config bpftool; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Error: required command not found: $cmd"
        exit 1
    fi
done

if ! clang -target bpf -x c -c /dev/null -o /dev/null; then
    echo "Error: clang cannot compile for the BPF target." >&2
    exit 1
fi

echo "[OK] clang: $(clang --version | head -n 1)"
echo "[OK] bpftool: $(bpftool version | head -n 1)"

if ! pkg-config --exists libbpf; then
    echo "Error: libbpf development package is unavailable."
    exit 1
fi

echo "[OK] libbpf: $(pkg-config --modversion libbpf)"

if [[ ! -r "$BTF_FILE" ]]; then
    echo "[BLOCKED] Running kernel $(uname -r) has no readable BTF: $BTF_FILE" >&2
    echo "Boot a BTF-enabled kernel before building; see docs/pi_capability.md." >&2
    exit 2
fi

echo "[OK] Kernel BTF: $BTF_FILE"

bash "$PROJECT_DIR/scripts/gen_vmlinux.sh"

cmake \
    -S "$PROJECT_DIR" \
    -B "$BUILD_DIR" \
    -DKYLINRCA_CORE_ONLY="$CORE_ONLY"

cmake \
    --build "$BUILD_DIR" \
    -j"$JOBS"

echo
echo "[OK] KylinRCA ARM64 build completed."
