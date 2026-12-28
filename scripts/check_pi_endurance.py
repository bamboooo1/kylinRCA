#!/usr/bin/env python3
"""在独占的树莓派上试装候选构建，验收同一 embedded 实例，结束时恢复原配置并卸载。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from threading import Event
import json
import os
from pathlib import Path
import shutil
import signal
from statistics import median
import subprocess
import time

import benchmark as bench
import check_pi_service as pi
import kernel_metrics
from benchmark_metrics import NS, check_samples, summarize_phase
from check_shutdown import check_shutdown_sequence
from pi_scenarios import utc_now, workload_plans, interrupted
from validation_common import MODULES, QueryLog, require, run, save, stop_monitor, write_rules

W7_SHA = "24098f1327693058008abfdab20f62c31decdfae"


@contextmanager
def configured(args, output, result):
    """只接管未安装的机器。使用基准测试规则，停止本轮服务后恢复所有被覆盖的配置。"""
    with pi.installation(args.build, output, result) as enabled:
        require(set(enabled) == set(MODULES), "需要完整构建")
        bench.environment(args, output)
        rules = output / "rules"
        rules.mkdir()
        workload_plans(args, rules, ("cpu", "syscall", "lock"), False, None, min_waiters=6)
        write_rules(rules / "io.conf", dict(latency_threshold_us=100, min_samples=2))
        samples, trigger, recovery = bench.memory_plan(args.memory_mib * bench.MIB, 128)
        result["available_kib"] = samples
        write_rules(rules / "memory.conf", dict(available_trigger_percent=trigger,
                                               available_recovery_percent=recovery, oom_available_percent=0))
        common = (bench.ROOT / "config/embedded.conf.example").read_text()
        (rules / "kylinrca.conf").write_text(common + "\nresource_interval_ms=5000\n")
        originals = {}
        try:
            for file in rules.glob("*.conf"):
                path = pi.COMMON.parent / file.name
                require(not path.is_symlink(), "拒绝改写符号链接配置")
                originals[path] = path.read_bytes()
                path.write_bytes(file.read_bytes())
            yield
        finally:
            try:
                if pi.unit_state()["ActiveState"] != "inactive":
                    run(["systemctl", "stop", pi.service.UNIT])
            finally:
                for path, data in originals.items():
                    path.write_bytes(data)


class ReportLog:
    """定期从上次读到的位置跟进诊断轮转，只把停机核验所需字段保存在内存。"""

    def __init__(self, path):
        """启动服务前记下原报告文件及偏移，避免历史尾窗混入本轮。"""
        self.path = path
        self.inode, self.offset = pi.log_cursor(path)
        self.rows = []
        self.rotations = 0

    def collect(self, instance, stream, output):
        """检查点及停机后按旧到新读取完整行。半行留待下次，轮转过快或混入其他实例则失败。"""
        # 单个大报告的解析可能跨过下一次轮转。先固定全部文件描述符，避免按旧文件名重复读取。
        with ExitStack() as stack:
            for attempt in range(3):
                try:
                    files = [stack.enter_context(self.path.open("rb"))]
                    while self.inode is not None and os.fstat(files[-1].fileno()).st_ino != self.inode:
                        path = self.path.with_name(f"{self.path.name}.{len(files)}")
                        files.append(stack.enter_context(path.open("rb")))
                    if self.path.stat().st_ino == os.fstat(files[0].fileno()).st_ino:
                        break
                except FileNotFoundError:
                    # 轮转时旧文件已改名，新文件可能尚未创建。
                    pass
                stack.close()
                time.sleep(.05)
            else:
                raise ValueError("诊断日志轮转过快，未能定位上次读取位置")
            self.rotations += len(files) - 1
            for src in reversed(files):
                inode = os.fstat(src.fileno()).st_ino
                if inode == self.inode:
                    src.seek(self.offset)
                while True:
                    pos = src.tell()
                    line = src.readline()
                    if not line.endswith(b"\n"):
                        self.inode, self.offset = inode, pos
                        break
                    raw = json.loads(line)
                    row = raw["data"]
                    require(raw["type"] == "daemon_report" and row["syscall"]["since_ns"] == instance["started_ns"],
                            "诊断实例变化")
                    require(row["snapshot_id"] == len(self.rows) + 1, "诊断轮转丢窗或重复")
                    item = {key: row[key] for key in ("snapshot_id", "completed_windows", "window_complete",
                                                       "updated_ns", "queue_dropped", "pending_events", "final")}
                    self.rows.append(item)
                    stream.write(json.dumps(item) + "\n")
                    if row["final"]:
                        save(output / "final.json", row)


def mixed(args, folder, queries):
    """同时运行 CPU 与失败系统调用，按各自 PID 取同窗证据并在两者退出后检查恢复。"""
    folder.mkdir()
    instance = args.service_identity
    commands, _ = workload_plans(args, folder, ["cpu", "syscall"], False, None, configure=False)
    cases = []
    children = []
    before = pi.cli(pi.SOCKET, "status", queries)
    pi.check_identity(pi.unit_state(), before, instance)
    try:
        for name, command in commands.items():
            start = time.monotonic_ns()
            child = subprocess.Popen(command, stdout=subprocess.DEVNULL)
            children.append(child)
            cases.append(dict(name=name, before=before, target=dict(pid=child.pid, started_ns=start)))
        deadline = time.monotonic() + args.duration + args.recovery
        while time.monotonic() < deadline:
            time.sleep(.6)
            frame = bench.read_frame(pi.CLIENT, pi.SOCKET, queries, instance, "mixed")
            now = time.monotonic_ns()
            for child, case in zip(children, cases):
                task = case["target"]
                if child.poll() is not None:
                    require(child.returncode == 0, "混合负载退出异常")
                    task.setdefault("stopped_ns", now)
                if frame:
                    bench.observe_load(case, frame, now)
                    if "diagnosis" in case and "stopped_ns" in task and bench.recovered(case, frame):
                        case.setdefault("recovery", dict(snapshot_id=frame["status"]["snapshot_id"],
                                                         elapsed_ms=(now - task["stopped_ns"]) / 1e6))
            if all("recovery" in case for case in cases):
                return cases
        raise TimeoutError("混合目标未全部命中和恢复")
    finally:
        for child in children:
            stop_monitor(child)
        save(folder / "targets.json", cases)


def analyze(result, output):
    """停机后校验本实例资源记录，分别汇总全程和首尾同长度空闲阶段，保留缺样及趋势。"""
    rows = [json.loads(line) for line in (output / "resources.ndjson").read_text().splitlines()]
    instance = result["instance"]
    check_samples(rows, instance)
    periods = [("whole", result["start_ns"], result["end_ns"])]
    periods.extend((p["phase"], p["start_ns"], p["end_ns"]) for p in result["phases"]
                   if p["phase"] in ("baseline", "end_idle"))
    metrics = result["metrics"] = {}
    for name, start, end in periods:
        data = summarize_phase(rows, start, end, result["period_ms"], instance["baseline"]["modules"])
        group = [r for r in rows if start <= r["monotonic_ns"] < end]
        data["median"] = {k: median(r[k] for r in group if r[k] is not None and (k != "cpu_percent" or r is not group[0]))
                          for k in ("cpu_percent", "rss_kib", "threads", "fd_count", "queue_depth", "pending_depth")}
        metrics[name] = data
    result["rss_delta_kib"] = metrics["end_idle"]["median"]["rss_kib"] - metrics["baseline"]["median"]["rss_kib"]
    result["queue_peak"] = max(r["queue_peak_depth"] for r in rows)
    result["pending_peak"] = max(r["pending_peak"] for r in rows)
    if not result["preflight"]:
        require(metrics["whole"]["duration_s"] >= 14400, "计时不足四小时")
    require(not rows[-1]["queue_dropped"] and not rows[-1]["pending_dropped"], "用户态容量丢弃")
    require(not metrics["whole"]["missing_estimate"], "采样缺口需要复核")


def monitor(args, output, result, queries, reports):
    """启动一次安装版，按单调时间分配负载。每次查询校验实例，失败不切换实例续跑。"""
    cursor = pi.log_cursor(pi.RESOURCES)
    log = ReportLog(pi.REPORTS)
    run(["systemctl", "start", pi.service.UNIT])
    instance = pi.running_instance(pi.SOCKET, queries, dict(window_ms=2000, modules=dict.fromkeys(MODULES, True)))
    result["instance"] = args.service_identity = instance
    path, profile, period = bench.installed_settings(output, instance)
    require(path == pi.RESOURCES and profile == "embedded" and period == 5000, "生效预设不符")
    result.update(period_ms=period, profile=profile)
    kernel = result["kernel"] = kernel_metrics.inventory(instance["pid"])
    kernel["first"] = kernel_metrics.counters(kernel)
    start = result["start_ns"] = time.monotonic_ns()
    result["start_utc"] = utc_now()
    previous = 0

    def checkpoint(phase):
        """核实 systemd 和 CLI 标识及窗口新鲜度，按轮转进度收集报告摘要并记录余量。"""
        nonlocal previous
        status = pi.cli(pi.SOCKET, "status", queries, phase=phase)
        unit = pi.unit_state()
        pi.check_identity(unit, status, instance)
        now = time.monotonic_ns()
        require(status["snapshot_id"] >= previous and 0 <= now - status["updated_ns"] < 10 * NS, "窗口倒退或停滞")
        previous = status["snapshot_id"]
        if reader.done():
            reader.result()
        free = shutil.disk_usage(output).free
        result["min_free_bytes"] = min(result["min_free_bytes"], free)
        require(free >= 512 * 1024**2, "剩余存储不足 512 MiB")
        result["last_check"] = dict(phase=phase, time_ns=now, utc=utc_now(), snapshot=previous,
                                    unit=unit, rotations=log.rotations, free_bytes=free,
                                    pid=status["pid"], started_ns=status["started_ns"])
        with (output / "identity.jsonl").open("a") as stream:
            stream.write(json.dumps(result["last_check"]) + "\n")
        print(phase, now, previous, unit["MainPID"], unit["NRestarts"], free, flush=True)
        save(output / "progress.tmp", result)
        (output / "progress.tmp").replace(output / "progress.json")

    def rest(phase, seconds):
        """按固定间隔查询状态，首尾对照采用相同查询频率和时长。"""
        begin = time.monotonic_ns()
        until = begin + int(seconds * NS)
        while time.monotonic_ns() < until:
            checkpoint(phase)
            time.sleep(max(0, min(30, (until - time.monotonic_ns()) / NS)))
        result["phases"].append(dict(phase=phase, start_ns=begin, end_ns=time.monotonic_ns()))

    def run_load(name, label):
        """复用 installed 场景，保留失败原因和原始文件。身份或清理异常必须停止。"""
        checkpoint(label)
        case = bench.run_case(args, output / label, name, MODULES)
        summary = {k: case[k] for k in ("outcome", "reason", "started_ns", "ended_ns", "trigger_ms",
                                         "recovery", "diagnosis_snapshot", "cleanup") if k in case}
        summary.update(phase=label, target=case["target"].get("pid"))
        if "ipc" in case:
            summary.update(success=case["ipc"]["success"], failed=case["ipc"]["failed"])
        result["phases"].append(summary)
        require(case["outcome"] == "passed", f"{label} 未通过 {case.get('reason')}")
        checkpoint(label)

    done = Event()

    def follow():
        """连续查询的耗时可超过七份归档的保留时间，独立按五秒间隔收集，主线程接收异常。"""
        while not done.wait(5):
            log.collect(instance, reports, output)

    with ThreadPoolExecutor(max_workers=1) as pool:
        reader = pool.submit(follow)
        try:
            control = 20 if args.preflight else 600
            rest("warmup", 6 if args.preflight else 180)
            rest("baseline", control)
            for name in ("memory", "cpu", "syscall", "lock", "io"):
                run_load(name, name)
                rest("recovery-" + name, 3 if args.preflight else 30)
            for index in range(1 if args.preflight else 4):
                label = f"mixed-{index+1}"
                checkpoint(label)
                begin = time.monotonic_ns()
                cases = mixed(args, output / label, queries)
                result["phases"].append(dict(phase=label, start_ns=begin, end_ns=time.monotonic_ns(),
                                             targets=[c["target"] for c in cases]))
                checkpoint(label)
                run_load("ipc", f"ipc-{index+1}")
                if not args.preflight:
                    until = start + (3600 * (index + 1) - control) * NS
                    rest(f"observe-{index+1}", max(0, (until - time.monotonic_ns()) / NS))
            rest("end_idle", control)
            checkpoint("finish")
        finally:
            done.set()
            reader.result()
    result.update(end_ns=time.monotonic_ns(), end_utc=utc_now())
    kernel["last"] = kernel_metrics.counters(kernel)
    pi.end_instance("stop", instance, output)
    remaining = {m["id"] for m in json.loads(run(["bpftool", "-j", "map", "show"]))}
    require(not remaining.intersection(m["id"] for m in kernel["maps"]), "停机后仍有本实例 Map")
    instance["maps_released"] = True
    log.collect(instance, reports, output)
    check_shutdown_sequence(log.rows)
    require(log.rows[-1]["updated_ns"] >= result["end_ns"], "尾窗未覆盖本轮")
    result.update(reports=len(log.rows), final_reports=1, rotations=log.rotations)
    pi.copy_appended(path, cursor, output / "resources.ndjson")
    kernel["summary"] = kernel_metrics.summarize(kernel)
    analyze(result, output)
    for module, stats in kernel["summary"].items():
        for key, value in stats["delta"].items():
            if key.endswith(("update_fail", "delete_fail", "ringbuf_drop")):
                require(not value, f"{module} 内核损失 {key}={value}")


def main():
    """仅允许在空闲设备新建独立验收目录，逐轮保存结果，异常与中断均退出安装上下文。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--preflight", action="store_true", help="独立短测，仅验证流程，不计入四小时")
    parser.add_argument("--target-sha", default=W7_SHA, help="被测提交的完整 SHA，省略时复测 W7 基线")
    parser.set_defaults(mode="installed", socket=pi.SOCKET, cases=MODULES, duration=16,
                        warmup=5, cooldown=8, recovery=45, poll_ms=650, kernel_metrics=True, timeout=480,
                        ipc_rounds=250, ipc_interval_ms=250, io_mib=32, io_threshold_us=100, memory_mib=128,
                        lock_mode="contention", threads=8, hold_ms=500)
    args = parser.parse_args()
    args.build = args.build.resolve()
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True)
    result = dict(started_utc=utc_now(), preflight=args.preflight, target_sha=args.target_sha,
                  passed=False, phases=[],
                  script_sha256=bench.digest(Path(__file__)), min_free_bytes=shutil.disk_usage(output).free)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, bench.timed_out)
    try:
        require(result["min_free_bytes"] >= 1024**3, "至少预留 1 GiB 空间")
        with configured(args, output, result):
            with (output / "status.jsonl").open("x", buffering=1) as stream, \
                    (output / "reports.jsonl").open("x", buffering=1) as reports:
                monitor(args, output, result, QueryLog(stream), reports)
        result.update(passed=True, trend_review="pending")
    except BaseException as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        result["finished_utc"] = utc_now()
        save(output / "results.json", result)


if __name__ == "__main__":
    main()
