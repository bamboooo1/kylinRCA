"""在已安装且尚未启动的 Ubuntu 服务上验证五模块。默认短测，显式指定 --six-hours 才执行正式长稳。"""

import argparse
import json
import math
import os
from pathlib import Path
import signal
import statistics
import subprocess
import sys
import tempfile
import time

from check_memory import MIB, WORKLOAD, available_memory
from check_shutdown import check_program_release, process_resources
from io_validation import detach_loop_image
from pi_scenarios import observe, workload_plans
from validation_common import MODULES, require, run, save, stop_monitor

CLIENT = "/usr/local/bin/kylinrca_client"
SOCKET = Path("/run/kylinrca/kylinrca.sock")
LOG = Path("/var/log/kylinrca")
UNIT = "kylinrcad.service"
NS = 1_000_000_000


def service():
    """由阶段检查和停机清理读取同一组 systemd 属性，避免按进程名识别实例。"""
    fields = run(["systemctl", "show", UNIT, "-p", "MainPID,ActiveState,NRestarts,Result,ExecMainStatus"])
    return dict(line.split("=", 1) for line in fields.splitlines())


def cli(command):
    """通过安装版 CLI 读取指定命令的数据，连接、退出码或协议异常时立即中断本轮。"""
    response = json.loads(run([CLIENT, command]))
    require(response["ok"] and response["command"] == command, "CLI 响应错误")
    return response["data"]


def checkpoint(log, identity, phase):
    """主流程在阶段边界和等待期间核对服务身份、模块和采样，逐条落盘以便定位中断。"""
    unit = service()
    status = cli("status")
    now = time.monotonic_ns()
    log.write(json.dumps(dict(phase=phase, time_ns=now, unit=unit, status=status)) + "\n")
    require(unit["ActiveState"] == "active" and unit["NRestarts"] == "0" and
            (int(unit["MainPID"]), status["started_ns"]) == identity and
            status["pid"] == identity[0] and status["state"] == "running", "实例变化或发生重启")
    require(status["modules"] == dict.fromkeys(MODULES, True) and
            status["sampling"] == {m: "ok" for m in MODULES if m != "memory"} and
            status["memory"]["state"] == "ok", "五模块未正常采样")
    require(0 <= now - status["updated_ns"] < 4 * NS, "公共快照停止推进")
    return status


def idle(log, identity, phase, seconds):
    """按单调时钟等待预热、恢复或对照时段，最长每 30 秒核实一次进度，返回实测边界。"""
    start = time.monotonic_ns()
    end = start + seconds * NS
    before = checkpoint(log, identity, phase)
    # 均分等待，避免末尾不足一窗的零头被误判为窗口停滞。
    steps = math.ceil(seconds / 30)
    for index in range(1, steps + 1):
        target = start + (end - start) * index / steps
        time.sleep(max(0, (target - time.monotonic_ns()) / NS))
        after = checkpoint(log, identity, phase)
        require(after["completed_windows"] > before["completed_windows"], "窗口没有推进")
        before = after
    return dict(phase=phase, start_ns=start, end_ns=time.monotonic_ns())


def exercise(args, directory, module, log, identity):
    """一轮只启动指定负载。复用已有场景命令和统计匹配，退出时回收子进程并只解绑本轮镜像。"""
    directory.mkdir()
    loop = image = device = child = None
    evidence = None
    try:
        if module == "memory":
            size = 128 * MIB
            available_memory(size)
            command = [sys.executable, "-c", WORKLOAD, str(size), str(args.duration)]
        else:
            if module == "io":
                image = Path(tempfile.mkdtemp(prefix="krca65-")) / "disk.img"
                with image.open("xb") as stream:
                    stream.truncate(args.io_mib * MIB)
                loop = run(["losetup", "--find", "--show", str(image)])
                info = os.stat(loop).st_rdev
                device = f"{os.major(info)}:{os.minor(info)}"
            commands, _ = workload_plans(args, directory, [module], True, loop)
            command = commands[module]
        before = checkpoint(log, identity, module)
        start = time.monotonic_ns()
        with (directory / "workload.log").open("w") as output:
            child = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        work = dict(phase=module, pid=child.pid, started_ns=start, device=device, command=command)
        save(directory / "workload.json", work)
        # 锁竞争可能在下一次封窗前已退出，继续读取最后一个覆盖负载的窗口。
        while time.monotonic_ns() < start + (args.duration + 10) * NS:
            time.sleep(2 if evidence else .4)
            status = checkpoint(log, identity, module)
            if child.poll() is not None:
                work.setdefault("stopped_ns", time.monotonic_ns())
                require(child.returncode == 0, f"{module} 负载异常退出")
            if status["completed_windows"] == before["completed_windows"]:
                continue
            if evidence is None:
                frame = dict(top=cli("top"), report=cli("report"))
                if module == "memory":
                    top = frame["top"]["memory"] or {}
                    evidence = next((item for item in top.get("items", []) if item["pid"] == child.pid
                                     and item["rss_kib"] >= size / 1024 * .9), None)
                else:
                    evidence, _ = observe(module, frame, work, device)
                if evidence:
                    save(directory / "frame.json", frame)
            if "stopped_ns" in work and status["updated_ns"] > work["stopped_ns"]:
                break
        require(child.poll() == 0 and "stopped_ns" in work and status["updated_ns"] > work["stopped_ns"],
                "未在时限内完成负载和封窗")
        require(evidence, f"{module} 缺少目标统计")
        if module == "io":
            job = json.loads((directory / "workload.log").read_text())["jobs"][0]
            require(job["error"] == 0 and job["write"]["io_bytes"] > 0, "fio 未完成写入")
        if module == "lock":
            require("passed=1" in (directory / "workload.log").read_text(), "锁负载未通过")
        work.update(evidence=evidence, end_ns=time.monotonic_ns())
        save(directory / "workload.json", work)
        return work
    finally:
        stop_monitor(child)
        if image is not None and image.exists():
            detach_loop_image(image)

def summarize(rows, phases, start, end):
    """按本轮时间筛选资源样本，汇总缺样、同负载中位数和阶段趋势。漂移留给验收报告复核。"""
    samples = [r for r in rows if start <= r["monotonic_ns"] <= end]
    require(len(samples) >= 2, "缺少资源记录")
    times = [start, *(r["monotonic_ns"] for r in samples), end]
    gaps = [(b-a)/NS for a, b in zip(times, times[1:])]
    metrics = ("rss_kib", "threads", "fd_count", "cpu_percent")
    summary = dict(samples=len(samples), duration_s=(end-start)/NS, max_gap_s=max(gaps),
                   missing=sum(max(0, round(gap/5)-1) for gap in gaps),
                   queue_dropped=samples[-1]["queue_dropped"], pending_dropped=samples[-1]["pending_dropped"])
    for key in metrics:
        values = [r[key] for r in samples if r[key] is not None]
        summary[key] = [min(values), statistics.median(values), max(values)] if values else None
    summary["invalid"] = sum(any(r[k] is None for k in metrics) or
                             any(r["events_per_sec"].get(k) is None for k in ("syscall","cpu","lock","io"))
                             for r in samples)
    if summary["invalid"]:
        return summary
    for phase in phases:
        if phase["phase"] not in ("baseline", "end_idle", "recovery"):
            continue
        group = [r for r in samples if phase["start_ns"] <= r["monotonic_ns"] < phase["end_ns"]]
        require(group, "对照或恢复阶段缺样")
        phase["median"] = {k: statistics.median(r[k] for r in group) for k in metrics}
    summary["rss_delta_kib"] = phases[-1]["median"]["rss_kib"] - phases[1]["median"]["rss_kib"]
    return summary


def validate(args):
    """只启动原本停止的安装版服务，持续跟踪同一实例，失败时保存现场，禁止跨进程拼接时长。"""
    directory = args.output
    directory.mkdir(parents=True)
    require(service()["ActiveState"] == "inactive" and not SOCKET.exists(), "已有服务或 Socket，停止验收")
    result = dict(mode="six_hours" if args.six_hours else "short", passed=False, phases=[])
    phases = result["phases"]
    run(["systemctl", "start", UNIT])
    pid = int(service()["MainPID"])
    require(pid > 0, "服务未启动")
    try:
        time.sleep(3)
        first = cli("status")
        identity = pid, first["started_ns"]
        result.update(pid=pid, started_ns=identity[1], before=process_resources(pid))
        require(first["pid"] == pid and result["before"]["programs"], "服务身份或探针异常")
        with (directory / "timeline.jsonl").open("x", buffering=1) as log:
            start = time.monotonic_ns()
            result["start_ns"] = start
            phases.append(idle(log, identity, "warmup", 600 if args.six_hours else 6))
            phases.append(idle(log, identity, "baseline", 900 if args.six_hours else 12))
            for i in range(6 if args.six_hours else 1):
                for module in MODULES:
                    print(i + 1, module, flush=True)
                    phase = exercise(args, directory / f"{i+1}-{module}", module, log, identity)
                    phases.append(phase)
                    phases.append(idle(log, identity, "recovery", 600 if args.six_hours else 6))
                    save(directory / "results.json", result)
            # 停载观察覆盖两次 60 秒清理周期，最后再用相同长度的空闲区间对照。
            phases.append(idle(log, identity, "cooldown", 120))
            if args.six_hours:
                remaining = 21600 - (time.monotonic_ns() - start) / NS - 900
                if remaining > 0:
                    phases.append(idle(log, identity, "idle", max(3, remaining)))
            remaining = 900 if args.six_hours else 12
            phases.append(idle(log, identity, "end_idle", remaining))
            end = time.monotonic_ns()
            result["end_ns"] = end
    finally:
        save(directory / "results.json", result)
        if int(service()["MainPID"]) == pid:
            run(["systemctl", "stop", UNIT])
        result["after"] = service()
        save(directory / "results.json", result)
    after = result["after"]
    require(after["ActiveState"] == "inactive" and after["Result"] == "success" and
            after["ExecMainStatus"] == "0" and after["NRestarts"] == "0" and not SOCKET.exists() and
            not any(Path(f"/proc/{tid}").exists() for tid in result["before"]["threads"]), "停机或清理异常")
    check_program_release(result["before"]["programs"])
    with (LOG / "resources.ndjson").open() as stream:
        rows = [r for r in map(json.loads, stream) if (r["pid"], r["started_ns"]) == identity]
    with (directory / "resources.ndjson").open("w") as dest:
        for row in rows:
            dest.write(json.dumps(row) + "\n")
    final = json.loads(run(["tail", "-1", LOG / "diagnoses.ndjson"]))["data"]
    save(directory / "final.json", final)
    require(final["final"] and final["syscall"]["since_ns"] == identity[1] and
            final["updated_ns"] >= end and not final["pending_events"]["depth"], "最终报告不匹配")
    summary = summarize(rows, phases, start, end)
    result["summary"] = summary
    save(directory / "results.json", result)
    require(not summary["missing"] and not summary["invalid"], "资源记录缺样或指标不可用，需复核")
    require(not args.six_hours or summary["duration_s"] >= 21600, "运行时长不足")
    result.update(passed=True, trend_review="pending")
    save(directory / "results.json", result)
    print("采集和清理通过，资源趋势需单独审核", summary)


def interrupt(signum, frame):
    """收到终止请求时中断本轮，让负载和服务的清理逻辑正常运行。"""
    raise InterruptedError(f"收到信号 {signum}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--six-hours", action="store_true")
    parser.set_defaults(duration=8, threads=4, hold_ms=900, lock_mode="contention",
                        io_mib=128, io_threshold_us=100)
    signal.signal(signal.SIGTERM, interrupt)
    validate(parser.parse_args())
