#!/usr/bin/env python3
"""用真实 daemon 和 CLI 验证 Memory 空闲、限额负载、告警、恢复与退出。"""

import argparse
import json
from pathlib import Path
import resource
import signal
from statistics import median
import subprocess
import sys
import tempfile
import time

from validation_common import (MODULES, QueryLog, check_report_pair, parse_markdown_report, read_daemon_reports,
                               require, save, start_daemon, stop_monitor, write_case_config)


MIB = 1024 * 1024
WORKLOAD = """
import os, resource, sys, time

size = int(sys.argv[1])
limit = size + 64 * 1024 * 1024
resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
data = bytearray(size)
for offset in range(0, size, os.sysconf("SC_PAGE_SIZE")):
    data[offset] = 1
time.sleep(float(sys.argv[2]))
"""


def available_memory(load_bytes, minimum_available_mib=1024):
    """供 Memory 验收检查系统和 cgroup v2 余量，系统余量还需达到场景指定的 MiB 下限。"""
    fields = dict(line.split(":", 1) for line in Path("/proc/meminfo").read_text().splitlines())
    total_kib = int(fields["MemTotal"].split()[0])
    available_kib = int(fields["MemAvailable"].split()[0])
    require(available_kib * 1024 >= max(minimum_available_mib * MIB, 4 * load_bytes),
            "系统可用内存不足以安全运行验证负载")
    cgroup_root = Path("/sys/fs/cgroup")
    for line in Path("/proc/self/cgroup").read_text().splitlines():
        if not line.startswith("0::"):
            continue
        group = cgroup_root / line[3:].lstrip("/")
        for directory in (group, *group.parents):
            if not directory.is_relative_to(cgroup_root):
                break
            current = directory / "memory.current"
            if not current.is_file():
                continue
            for name in ("memory.max", "memory.high"):
                limit_file = directory / name
                if limit_file.is_file():
                    limit = limit_file.read_text().strip()
                    require(limit == "max" or int(limit) - int(current.read_text()) >= 4 * load_bytes,
                            f"{limit_file} 的余量不足以安全运行验证负载")
    return total_kib, available_kib


def memory_plan(load_bytes, minimum_available_mib):
    """在分配前核对地址空间与可用余量，返回五次基线和按负载推导的触发、恢复百分比。"""
    _, hard_limit = resource.getrlimit(resource.RLIMIT_AS)
    require(hard_limit == resource.RLIM_INFINITY or hard_limit >= load_bytes + 64 * MIB,
            "当前 RLIMIT_AS 不足以运行验证负载")
    total_kib, available_kib = available_memory(load_bytes, minimum_available_mib)
    baseline_samples_kib = [available_kib]
    for _ in range(4):
        time.sleep(0.25)
        _, available_kib = available_memory(load_bytes, minimum_available_mib)
        baseline_samples_kib.append(available_kib)
    baseline_kib = median(baseline_samples_kib)
    load_kib = load_bytes // 1024
    # 把原有四分之一负载宽度的滞回区间放到预期降幅的中间，为启动开销和停载后的系统波动留余量。
    trigger = round((baseline_kib - 5 * load_kib / 8) / total_kib * 100, 9)
    recovery = round((baseline_kib - 3 * load_kib / 8) / total_kib * 100, 9)
    return baseline_samples_kib, trigger, recovery


def run_validation(args, output, *, minimum_available_mib=1024, duration=15, socket_path=None):
    """供完整和 Pi 验收复用，按给定负载时长、余量和 Socket 跑空闲、告警、恢复与清理。"""
    daemon = workload = None
    result = {"passed": False, "report_checks": []}
    socket_path = socket_path or output / "daemon.sock"
    try:
        load_bytes = args.load_mib * MIB
        baseline_samples_kib, trigger, recovery = memory_plan(load_bytes, minimum_available_mib)
        baseline_kib = median(baseline_samples_kib)
        common = output / "daemon.conf"
        modules = write_case_config(common, MODULES if args.with_probes else ("memory",),
                                    socket_path=socket_path, window_ms=1000)
        rules = output / "memory.conf"
        rules.write_text(f"sample_interval_ms=250\navailable_trigger_percent={trigger:.9f}\n"
                         f"available_recovery_percent={recovery:.9f}\noom_available_percent=0\n")
        daemon_options = ("--memory-config", str(rules))
        daemon_command = [str(args.build / "kylinrcad"), "--config", str(common), *daemon_options]
        cli = [str(args.build / "kylinrca_client"), "--socket", str(socket_path)]
        load_command = [sys.executable, "-c", WORKLOAD, str(load_bytes), str(duration)]
        result.update(daemon_command=daemon_command, cli=cli, workload_command=load_command,
                      load_mib=args.load_mib, baseline_samples_kib=baseline_samples_kib,
                      baseline_available_kib=baseline_kib, trigger_percent=trigger, recovery_percent=recovery)

        daemon = start_daemon(args.build, output, options=daemon_options,
                              on_start=lambda process: result.update(daemon_pid=process.pid))

        samples = set()
        query_count = 0

        def memory_diagnoses(frame):
            """五模块联合实采时只检查本场景负责的 Memory 告警。"""
            return [row for row in frame["report"]["diagnoses"] if row["type"].startswith("MEMORY_")]

        with (output / "queries.jsonl").open("w", buffering=1) as queries:
            query_log = QueryLog(queries)

            def wait_for_phase(name, matches, sample_after_ns=0):
                """等待同批响应满足阶段条件，超时时记录状态与有效样本范围供定位。"""
                nonlocal query_count
                until = time.monotonic() + 8
                available_by_sample_ns = {}
                sampling_states = set()
                while time.monotonic() < until:
                    frame = {}
                    for command in ("status", "top", "report"):
                        response = json.loads(subprocess.check_output([*cli, command], text=True, timeout=4))
                        require(response["ok"] and response["command"] == command, "CLI 响应错误")
                        frame[command] = response["data"]
                        query_log.write(response, phase=name)
                        query_count += 1
                    status = frame["status"]
                    require(status["modules"] == modules, "daemon 模块状态与测试配置不符")
                    memory = status["memory"]
                    sampling_states.add(memory["state"])
                    sample = memory["sample"]
                    if sample:
                        samples.add(sample["end_ns"])
                        # 恢复阶段忽略负载退出前的最后一份快照，避免把旧读数算作恢复证据。
                        if memory["state"] == "ok" and sample["end_ns"] > sample_after_ns:
                            available_by_sample_ns[sample["end_ns"]] = sample["mem_available_percent"]
                    # 只用同一份快照核对状态、热点与报告，避免恰好跨过一个采样点。
                    if len({reply["snapshot_id"] for reply in frame.values()}) == 1 and matches(frame):
                        summary = frame["report"]["memory"]
                        require(status["snapshot_id"] == status["completed_windows"] and
                                summary["sample_end_ns"] == sample["end_ns"] and
                                summary["window_end_ns"] == status["updated_ns"] and
                                summary["window_end_ns"] - summary["window_start_ns"] == 1_000_000_000,
                                "独立采样额外发布或 Memory 与公共快照不一致")
                        markdown = subprocess.check_output([*cli, "report", "--format", "markdown"],
                                                           text=True, timeout=4)
                        query_count += 1
                        (output / f"{name}.md").write_text(markdown)
                        rendered = parse_markdown_report(markdown)
                        result["report_checks"].append({
                            "phase": name, "json_snapshot_id": frame["report"]["snapshot_id"],
                            "markdown_snapshot_id": rendered["snapshot_id"],
                        })
                        # 两次查询之间可能发布新快照。仅跨批时重新取样，同批内容不同立即失败。
                        if check_report_pair(frame["report"], rendered):
                            return frame
                    time.sleep(0.04)
                available_percent = available_by_sample_ns.values()
                result["phase_timeout"] = {
                    "phase": name,
                    "sampling_states": sorted(sampling_states),
                    "valid_samples": len(available_by_sample_ns),
                    "min_available_percent": min(available_percent, default=None),
                    "max_available_percent": max(available_percent, default=None),
                }
                raise RuntimeError(f"等待 {name} 超时，见 {output / 'queries.jsonl'}")

            def idle_is_healthy(frame):
                """空闲期至少观察三个独立样本，健康快照需要可用率高于恢复线。"""
                memory = frame["status"]["memory"]
                return (len(samples) >= 3 and memory["state"] == "ok" and
                        memory["sample"]["mem_available_percent"] >= recovery and not memory_diagnoses(frame))

            idle = wait_for_phase("idle", idle_is_healthy)
            result["idle"] = idle["status"]["memory"]["sample"]
            available_memory(load_bytes, minimum_available_mib)
            with (output / "workload.log").open("w") as log:
                workload = subprocess.Popen(load_command, stdout=log, stderr=log)
                result.update(workload_pid=workload.pid, workload_tid=workload.pid,
                              workload_started_ns=time.monotonic_ns())

            def load_is_reported(frame):
                """仅在独立负载仍运行、系统告警有效且该 PID 有实际 RSS 时通过。"""
                require(workload.poll() is None, f"负载提前退出，见 {output / 'workload.log'}")
                top = frame["top"]["memory"]
                return frame["status"]["memory"]["state"] == "ok" and top and any(
                    entry["pid"] == workload.pid and entry["rss_kib"] >= load_bytes / 1024 * 0.9
                    for entry in top["items"]
                ) and any(
                    diagnosis["type"] == "MEMORY_PRESSURE" and diagnosis["target"] == {"kind": "system"} and
                    diagnosis["window"]["end_ns"] > result["idle"]["end_ns"] and
                    diagnosis["evidence"]["mem_available_percent"] <= trigger + 1e-9
                    for diagnosis in memory_diagnoses(frame)
                )

            loaded = wait_for_phase("load", load_is_reported)
            result["load"] = loaded["status"]["memory"]["sample"]
            result["diagnoses"] = loaded["report"]["diagnoses"]
            result["workload_rss"] = next(item for item in loaded["top"]["memory"]["items"]
                                          if item["pid"] == workload.pid)
            stop_monitor(workload)
            released_ns = time.monotonic_ns()
            result["workload_stopped_ns"] = released_ns

            def load_is_recovered(frame):
                """恢复需要停止负载后的新鲜有效样本，且报告中的告警已撤下。"""
                memory = frame["status"]["memory"]
                return (memory["state"] == "ok" and memory["sample"]["end_ns"] > released_ns and
                        memory["sample"]["mem_available_percent"] >= recovery and not memory_diagnoses(frame))

            recovered = wait_for_phase("recovered", load_is_recovered, sample_after_ns=released_ns)
            result.update(recovered=recovered["status"]["memory"]["sample"],
                          cli_queries=query_count, distinct_memory_samples=len(samples))

        stopped_at = time.monotonic()
        daemon.send_signal(signal.SIGINT if args.sigint else signal.SIGTERM)
        result["daemon_exit"] = daemon.wait(timeout=5)
        result["shutdown_ms"] = round((time.monotonic() - stopped_at) * 1000)
        result["socket_removed"] = not socket_path.exists()
        require(result["daemon_exit"] == 0 and result["socket_removed"], "daemon 退出或 Socket 清理失败")
        reports = read_daemon_reports(output / "daemon.json")
        require(reports and reports[-1]["final"] and not any(row["final"] for row in reports[:-1]),
                "未取得唯一的最终统一报告")
        complete = [row for row in reports if row["window_complete"]]
        require(any(row["memory"] and row["memory"]["sample_count"] > 1 for row in complete),
                "没有观察到同窗多次 Memory 采样")
        for number, row in enumerate(complete, 1):
            require(row["snapshot_id"] == row["completed_windows"] == number and
                    row["window_start_ns"] == complete[0]["window_start_ns"] + (number - 1) * 1_000_000_000,
                    "公共窗口漂移、重复发布或缺失")
        result["reports"] = len(reports)
        result["passed"] = True
    except BaseException as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        stop_monitor(workload)
        stop_monitor(daemon)
        if workload is not None:
            result.setdefault("workload_stopped_ns", time.monotonic_ns())
            result["workload_exit"] = workload.returncode
        result["socket_removed"] = not socket_path.exists()
        save(output / "results.json", result)


def main():
    """解析验证参数并创建独立记录目录；结果路径在运行前打印，失败时也能查日志。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=lambda path: Path(path).resolve(), default=Path("build").resolve())
    parser.add_argument("--load-mib", type=int, default=256)
    parser.add_argument("--with-probes", action="store_true", help="与四个 BPF 模块同启，需要探针权限")
    parser.add_argument("--sigint", action="store_true", help="结束时使用 SIGINT")
    args = parser.parse_args()
    if not 32 <= args.load_mib <= 512:
        parser.error("--load-mib 必须在 32 到 512 之间")
    output = Path(tempfile.mkdtemp(prefix="kylinrca-memory-", dir="/tmp"))
    print(f"验证记录 {output}", flush=True)
    run_validation(args, output)
    print("Memory 实采、CLI、恢复与清理验证通过")


if __name__ == "__main__":
    main()
