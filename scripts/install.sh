#!/usr/bin/env bash
# 统一由 service.py 校验权限、管理安装清单和操作 systemd，离线试装可传 --root。
set -euo pipefail
scripts=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if (( $# == 0 )) || [[ $1 == --root || $1 == --root=* ]]; then
    set -- "$scripts/../build" "$@"
fi
exec python3 "$scripts/service.py" install "$@"
