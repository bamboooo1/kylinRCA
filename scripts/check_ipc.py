#!/usr/bin/env python3
"""对已运行的 kylinrcad 顺序发起 CLI 查询，逐次记录结果，不启动服务、不重试失败请求。"""

import argparse
import json
import math
from pathlib import Path
import subprocess
import tempfile
import time

from validation_common import check_report_pair, parse_markdown_report, require, save


COMMANDS = ("status", "top", "report", "report --format markdown")
EVENT_MODULES = ("syscall", "cpu", "lock", "io")
MODULES = (*EVENT_MODULES, "memory")


def check_status(data, first, row):
    """记录服务身份与采集进度，检查状态和首次查询的身份，进程被替换时保留现场数据。"""
    row["status"] = {key: data[key] for key in ("pid", "started_ns", "snapshot_id", "completed_windows",
                                                "processed_events", "modules")}
    require(data["state"] == "running", "服务未处于 running 状态")
    for key in ("pid", "started_ns", "completed_windows"):
        require(type(data[key]) is int and data[key] >= (0 if key == "completed_windows" else 1),
                f"status.{key} 无效")
    for name in MODULES:
        require(type(data["modules"][name]) is bool, f"{name} 开关无效")
    for name in EVENT_MODULES:
        count = data["processed_events"][name]
        require(type(count) is int and count >= 0, f"{name} 事件数无效")
    if first is not None:
        for key in ("pid", "started_ns", "modules"):
            require(data[key] == first[key], f"服务的 {key} 与首次查询不一致")


def check_top(data, status):
    """按模块开关检查热点及窗口。仅同一快照能用采样状态判定本窗应否有结果。"""
    require(status is not None, "缺少可用于核对模块开关的 status")
    require(data["limit"] == 10, "top.limit 应为 10")
    for name in MODULES:
        top = data[name]
        if not status["modules"][name]:
            require(top is None, f"已禁用的 {name} 仍有热点结果")
            continue
        if data["snapshot_id"] == status["snapshot_id"]:
            if name == "memory":
                sample = status["memory"]["sample"]
                ready = sample is not None and sample["process_scan"]["state"] != "unavailable"
            else:
                # CPU 缺少使用率读数时撤下热点，I/O 缺少探针健康读数时仍有窗口。
                sampling = status["sampling"][name]
                ready = sampling == "ok" or (name == "io" and sampling == "unavailable")
                if name == "cpu" and sampling == "unavailable":
                    ready = status["cpu_scheduling_evidence_valid"] is not None
            require((top is not None) == ready, f"{name} 热点与本窗采样状态不符")
        if top is None:
            continue
        start, end = top["window_start_ns"], top["window_end_ns"]
        # 即使首份 Memory 读数只有基线，热点也标注完整公共窗口。
        require(type(start) is int and type(end) is int and 0 <= start < end == data["updated_ns"],
                f"{name} 窗口边界错误")
        require(isinstance(top["items"], list) and len(top["items"]) <= data["limit"],
                f"{name} 热点列表无效或超过上限")


def run_query(args, row):
    """每次启动一个真实 CLI，耗时包含进程启动和输出读取。超时或启动失败时退出码保留为空。"""
    command = row["command"]
    started = time.monotonic_ns()
    row["started_ns"] = started
    try:
        result = subprocess.run([args.client, "--socket", args.socket, *command.split()],
                                capture_output=True, timeout=5)
    finally:
        row["elapsed_ms"] = (time.monotonic_ns() - started) / 1_000_000
    row["exit_code"] = result.returncode
    row["stdout_bytes"] = len(result.stdout)
    require(result.returncode == 0 and not result.stderr,
            result.stderr.decode(errors="replace").strip() or f"CLI 退出码 {result.returncode}")
    output = result.stdout.decode()
    if command == "report --format markdown":
        data = parse_markdown_report(output)
    else:
        response = json.loads(output)
        require(response["ok"] is True and response["command"] == command, "响应失败或命令回显不符")
        data = response["data"]
    snapshot_id = data["snapshot_id"]
    require(type(snapshot_id) is int and snapshot_id >= 0, "快照编号无效")
    row["snapshot_id"] = snapshot_id
    return data


def percentile(ordered, percent):
    """按最近秩法读取升序样本，缺样保留为空，避免把未观测到的延迟记为零。"""
    return ordered[math.ceil(len(ordered) * percent / 100) - 1] if ordered else None


def summarize(rows):
    """按命令对全部尝试计算延迟分位数，失败另计，保留原来的 P95 与最大值口径。"""
    summary = {}
    for command in COMMANDS:
        group = [row for row in rows if row["command"] == command]
        times = sorted(row["elapsed_ms"] for row in group)
        failed = sum(row["error"] is not None for row in group)
        summary[command] = {"success": len(group) - failed, "failed": failed,
                            "p50_ms": percentile(times, 50), "p95_ms": percentile(times, 95),
                            "p99_ms": percentile(times, 99), "max_ms": times[-1]}
    return summary


def run_validation(args, output, *, expected=None, interval_ms=0):
    """按轮查询，失败不重试。基准测试可绑定首个实例并指定轮间最短周期，独立运行默认连续查询。"""
    rows = []
    first = last = status = None
    previous_id = -1
    with (output / "queries.jsonl").open("x", buffering=1) as log:
        for iteration in range(1, args.rounds + 1):
            if iteration > 1 and interval_ms:
                time.sleep(max(0, next_round - time.monotonic()))
            next_round = time.monotonic() + interval_ms / 1000
            report = None
            for command in COMMANDS:
                row = {"seq": len(rows) + 1, "round": iteration, "command": command,
                       "exit_code": None, "snapshot_id": None, "error": None}
                try:
                    data = run_query(args, row)
                    if command == "status":
                        check_status(data, first or expected, row)
                    require(row["snapshot_id"] >= previous_id, f"快照编号倒退，上次为 {previous_id}")
                    if command == "status":
                        last = row["status"]
                        if first is None:
                            first = last
                        status = data
                    elif command == "top":
                        check_top(data, status)
                    elif command == "report":
                        require(isinstance(data["diagnoses"], list), "report.diagnoses 不是数组")
                        report = data
                    elif report is not None:
                        row["same_snapshot"] = check_report_pair(report, data)
                    previous_id = row["snapshot_id"]
                except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError) as error:
                    row["error"] = f"{type(error).__name__}: {error}"
                log.write(json.dumps(row, ensure_ascii=False) + "\n")
                rows.append(row)

    failures = [row["seq"] for row in rows if row["error"] is not None]
    progress_errors = []
    if first is not None:
        if args.require_events and last["completed_windows"] - first["completed_windows"] < 2:
            progress_errors.append("受控负载期间公共窗口未推进至少两次")
        for name in args.require_events:
            if not first["modules"][name] or last["processed_events"][name] <= first["processed_events"][name]:
                progress_errors.append(f"{name} 未启用或累计事件数未增加")
    result = {"passed": not failures and not progress_errors, "client": str(args.client),
              "socket": args.socket, "rounds": args.rounds, "total": len(rows),
              "success": len(rows) - len(failures), "failed": len(failures),
              "failed_sequences": failures, "commands": summarize(rows),
              "first_status": first, "last_status": last,
              "require_events": args.require_events, "progress_errors": progress_errors}
    save(output / "results.json", result)
    return result


def main():
    """读取现有服务和客户端路径，创建独立记录目录。请求或负载校验失败时返回 1。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--socket", required=True, help="已运行服务的 Socket 路径")
    parser.add_argument("--client", required=True, type=Path, help="kylinrca_client 可执行文件路径")
    parser.add_argument("--rounds", type=int, default=250, help="每轮四条命令，默认 250 轮")
    parser.add_argument("--output", type=Path, help="新建的记录目录，默认在临时目录中创建")
    parser.add_argument("--require-events", nargs="+", choices=EVENT_MODULES, default=[],
                        help="外部受控负载期间要求至少推进两个公共窗口且指定模块的事件数增加")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds 必须大于零")
    args.client = args.client.absolute()
    if args.output is None:
        output = Path(tempfile.mkdtemp(prefix="kylinrca-ipc-"))
    else:
        output = args.output.absolute()
        try:
            output.mkdir(parents=True)
        except OSError as error:
            parser.error(f"无法新建记录目录 {error}")
    print(f"验证记录 {output}", flush=True)
    result = run_validation(args, output)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
