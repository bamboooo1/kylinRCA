#!/usr/bin/env bash

set -euo pipefail

PROJECT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)

BTF_FILE="/sys/kernel/btf/vmlinux"
OUTPUT_FILE="$PROJECT_DIR/bpf/include/vmlinux.h"

if ! command -v bpftool > /dev/null 2>&1; then
    echo "未找到 bpftool，请先安装并确认 PATH" >&2
    exit 1
fi

if [[ ! -r "$BTF_FILE" ]]; then
    echo "内核 BTF 不可读：$BTF_FILE，请检查启动内核，见 docs/pi_capability.md" >&2
    exit 2
fi

mkdir -p "$(dirname "$OUTPUT_FILE")"

# bpftool 中途失败时保留原来的头文件，避免下一次增量构建误用不完整的类型定义。
temporary=$(mktemp "$OUTPUT_FILE.XXXXXX")
trap 'rm -f -- "$temporary"' EXIT
bpftool btf dump file "$BTF_FILE" format c > "$temporary"
test -s "$temporary"
if ! cmp -s "$temporary" "$OUTPUT_FILE"; then
    chmod 644 "$temporary"
    mv -- "$temporary" "$OUTPUT_FILE"
fi
echo "已核对内核头文件：$OUTPUT_FILE"
