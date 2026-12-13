#!/usr/bin/env bash
# 供单项验收调用，将构建目录、运行时限和归档参数交给公共入口。
exec python3 "$(dirname -- "$0")/../scripts/pi_scenarios.py" syscall "$@"
