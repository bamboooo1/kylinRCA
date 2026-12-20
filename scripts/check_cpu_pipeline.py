"""CPU 正式采集链路和原始调度事件专项，由统一验收入口调用。"""

import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from validation_common import QueryRecorder, require, save, start_daemon, stop_monitor, wait_for_log


CPU_ERRORS = ("bad_runqueue_timestamp", "bad_oncpu_timestamp", "ringbuf_drop",
              "wakeup_update_fail", "oncpu_update_fail", "requeue_update_fail")


def check_cpu_window(cpu):
    """核对实采报告里的 CPU 差分与公共窗有正时长的交集，仅在边界相接时拒绝验收。"""
    start, end = cpu["window_start_ns"], cpu["window_end_ns"]
    first, last = cpu["sample_start_ns"], cpu["sample_end_ns"]
    require(max(start, first) < min(end, last),
            f"CPU 差分 ({first}, {last}] 与公共窗口 [{start}, {end}) 无重叠")


def validate_cpu_queries(replies, workers, started_ns, stopped_ns, oversubscribed):
    """用负载时段的 status 检查采样健康，并以同批报告核对归因、runtime 和恢复。"""
    batches = {}
    for row in replies:
        response = row["response"]
        data = response["data"]
        if response["command"] == "report" and data["cpu"] is not None:
            check_cpu_window(data["cpu"])
        batches.setdefault(data["snapshot_id"], {})[response["command"]] = data
    ordered = [row for _, row in sorted(batches.items())]
    statuses = [row["status"] for row in ordered if "status" in row]
    before = [s for s in statuses if s["updated_ns"] < started_ns]
    during = [s for s in statuses if started_ns <= s["updated_ns"] < stopped_ns]
    after = next((s for s in statuses if s["updated_ns"] >= stopped_ns), None)
    require(started_ns < stopped_ns and before and during and after,
            "missing CPU status around the workload")
    # 最后一个重叠窗口可能到停载之后才结算，因此也要检查第一个停载后的 status。
    health = [before[-1], *during, after]
    require(health[-1]["snapshot_id"] - health[0]["snapshot_id"] + 1 == len(health),
            "missing CPU status snapshot during the workload")
    require(all(s["sampling"]["cpu"] == "ok" and s["cpu_scheduling_evidence_valid"] is True for s in health),
            "CPU sampling or scheduling evidence unavailable during the workload")

    samples = [row for row in ordered if row.keys() >= {"status", "top", "report"}
               and row["top"]["cpu"] and row["report"]["cpu"]]
    require(len(samples) >= 9, "too few complete CPU snapshots")
    # 公共窗口和实际差分都要完全落在空闲或恢复阶段，避免跨越负载的读数被当作恢复。
    idle = [row for row in samples if row["report"]["cpu"]["window_end_ns"] <= started_ns
            and row["report"]["cpu"]["sample_end_ns"] <= started_ns]
    recovered = [row for row in samples if row["report"]["cpu"]["window_start_ns"] >= stopped_ns
                 and row["report"]["cpu"]["sample_start_ns"] >= stopped_ns]
    require(len(idle) >= 3 and len(recovered) >= 3, "missing CPU idle/recovery windows")
    # 恢复时也要有有效调度证据，否则告警消失可能只是采样中断。
    require(all(row["status"]["sampling"]["cpu"] == "ok"
                and row["status"]["cpu_scheduling_evidence_valid"] is True
                and not row["report"]["diagnoses"] for row in idle[:3] + recovered[-3:]),
            "CPU idle/recovery unavailable or retained an alert")

    kind = "CPU_RUNQUEUE_PRESSURE" if oversubscribed else "CPU_HIGH_USAGE"
    active = [row for row in samples if started_ns < row["report"]["updated_ns"] < stopped_ns]
    alerts = [(row["report"], d) for row in active for d in row["report"]["diagnoses"]
              if d["type"] == kind and d["target"]["kind"] == "thread"
              and d["target"].get("tid") in workers.get(d["target"].get("pid"), ())
              and started_ns < d["window"]["end_ns"] <= stopped_ns
              and d["window"]["start_ns"] < d["window"]["end_ns"]]
    require(alerts, f"missing CPU diagnosis {kind} attributed to a workload PID/TID during the load")
    latency = (alerts[0][0]["updated_ns"] - started_ns) / 1e9
    require(0 <= latency <= 10, "CPU alert did not start within 10 seconds of load")
    if oversubscribed:
        require(all(d["evidence"]["scheduling_evidence_valid"] and
                    d["evidence"]["max_runqueue_delay_ns"] >= report["cpu"]["thresholds"]["runqueue_delay_threshold_ns"]
                    for report, d in alerts), "CPU pressure lacks valid runqueue evidence")
    minimum_usage = 20 if oversubscribed else 80
    hotspots = [item for row in active for item in row["top"]["cpu"]["items"]
                if item["pid"] in workers and item["usage_percent"] >= minimum_usage]
    require(workers and hotspots, "no workload PID or CPU hotspot above the expected usage")
    differences = []
    for item in hotspots:
        require(item["tid"] in workers[item["pid"]], "CPU hotspot TID does not belong to the worker PID")
        duration, window = item["runtime_ns"], item["runtime_window_ns"]
        require(item["runtime_valid"] and duration > 0 and window > 0, "CPU runtime unavailable")
        require(duration <= window + item["runtime_uncertainty_ns"], "CPU runtime exceeds window and uncertainty")
        difference = abs(duration / window * 100 - item["usage_percent"])
        require(difference <= 15, "BPF and procfs hotspot utilization differs by more than 15 points")
        differences.append(difference)
    return {"passed": True, "type": kind, "windows": len(samples), "hot_samples": len(hotspots),
            "health_windows": len(health), "alert_latency_seconds": latency,
            "max_usage_difference_pp": max(differences)}


def run_cpu_case(build, output, oversubscribed):
    """启动正式 CPU daemon，验证普通或过量订阅负载，并保存 Socket 记录及退出结果。"""
    output.mkdir()
    daemon = load = None
    result = {"passed": False}
    try:
        sock = output / "daemon.sock"
        (output / "daemon.conf").write_text(
            f"socket_path={sock}\nwindow_ms=1000\n"
            "enable_syscall=false\nenable_lock=false\nenable_io=false\nenable_memory=false\nenable_cpu=true\n")
        # 独立控制排队门槛，分别触发高占用与排队压力；其它门槛沿用默认值。
        runqueue_us = 1000 if oversubscribed else 4294967295
        config = output / "cpu.conf"
        config.write_text(f"runqueue_delay_threshold_us={runqueue_us}\n")
        daemon = start_daemon(build, output, options=("--cpu-config", str(config)))
        count = len(os.sched_getaffinity(0)) * (2 if oversubscribed else 1)
        command = ["stress-ng", "--cpu", str(count), "--timeout", "15s", "--metrics-brief"]
        result["workload_command"] = command
        with QueryRecorder(sock, output / "queries.jsonl") as recorder, (output / "stress.log").open("w") as log:
            time.sleep(6)
            started_ns = time.monotonic_ns()
            load = subprocess.Popen(command, stdout=log, stderr=log)
            time.sleep(3)
            workers = {}
            # 从负载进程的实际子进程及线程记录取身份，避免用报告中的 PID 反证自身。
            for child in Path("/proc").iterdir():
                if not child.name.isdecimal():
                    continue
                try:
                    status = (child / "status").read_text().splitlines()
                    ppid = int(next(line for line in status if line.startswith("PPid:")).split()[1])
                    if ppid == load.pid and (child / "comm").read_text().strip() == "stress-ng-cpu":
                        workers[int(child.name)] = {int(task.name) for task in (child / "task").iterdir()}
                except (OSError, StopIteration):
                    continue
            require(load.wait(timeout=25) == 0, "CPU workload failed")
            stopped_ns = time.monotonic_ns()
            result.update(workload_started_ns=started_ns, workload_stopped_ns=stopped_ns)
            time.sleep(8)
        daemon.send_signal(signal.SIGTERM)
        require(daemon.wait(timeout=5) == 0 and not sock.exists(), "CPU daemon or Socket cleanup failed")
        result.update(validate_cpu_queries(recorder.replies, workers, started_ns, stopped_ns, oversubscribed))
        result["worker_pids"] = sorted(workers)
        return result
    except BaseException as error:
        result["error"] = str(error)
        raise
    finally:
        stop_monitor(load)
        stop_monitor(daemon)
        save(output / "results.json", result)


def run_cpu_probe(build, output):
    """用同一真实线程反复运行和睡眠，检查排队、运行事件身份及退出后的内核计数。"""
    output.mkdir()
    workload = probe = None
    path = output / "capture.log"
    result = {"passed": False}
    try:
        code = """
import time
input()
end = time.monotonic() + 1.5
while time.monotonic() < end:
    sum(range(5000))
    time.sleep(0.001)
"""
        workload = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE)
        with path.open("w") as log:
            command = [str(build / "kylinrca_probe_capture"), "cpu", "--pid", str(workload.pid),
                       "--seconds", "15", "--max-print", "8192"]
            probe = subprocess.Popen(command, stdout=log, stderr=log)
            wait_for_log(probe, path, "READY module=cpu")
            workload.communicate("start\n".encode(), timeout=5)
            require(workload.returncode == 0, "CPU raw workload failed")
            probe.send_signal(signal.SIGINT)
            require(probe.wait(timeout=5) == 0, "CPU raw probe rejected events or failed to drain")
        events, counters = [], {}
        for line in path.read_text().splitlines():
            if line.startswith("[CPU] "):
                events.append({k: int(v) for k, v in (field.split("=", 1) for field in line.split()[1:])})
            if line.startswith("[CPU PROBE] "):
                key, value = line.split()[2].split("=")
                counters[key] = int(value)
        require(all(counters.get(key) == 0 for key in CPU_ERRORS), "CPU health counter nonzero or missing")
        require(all(row["pid"] == row["tid"] == workload.pid for row in events)
                and {row["kind"] for row in events} == {1, 2}, "CPU scheduling events or identity missing")
        require(any(row["oncpu_ns"] > 0 for row in events) and any(row["runqueue_ns"] > 0 for row in events),
                "CPU timing events have no measured duration")
        result.update(passed=True, events=len(events), counters=counters)
        return result
    except BaseException as error:
        result["error"] = str(error)
        raise
    finally:
        stop_monitor(probe)
        stop_monitor(workload)
        save(output / "results.json", result)
