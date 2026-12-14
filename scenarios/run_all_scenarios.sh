#!/usr/bin/env bash
# 供 Pi 综合验收调用；未指定场景时按默认顺序逐项执行，结果由 Python 入口统一归档。
exec python3 "$(dirname -- "$0")/../scripts/pi_scenarios.py" "$@"
