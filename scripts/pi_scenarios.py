#!/usr/bin/env python3
"""顺序执行 Pi 轻量验收，保存真实 CLI 证据和进程回收结果。"""

import argparse
from configparser import ConfigParser
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

from check_memory import run_validation as run_memory
from io_validation import detach_loop_image
from validation_common import (MODULES, QueryLog, query, require, run, save, start_daemon, stop_monitor,
                               write_case_config, write_rules)

ROOT = Path(__file__).resolve().parents[1]
BPF_MODULES = ("cpu", "syscall", "lock", "io")
LIGHT_IO_MIB_PER_SEC = 4

# 共存验收只制造失败调用；Syscall 单项还在同一 PID 中产生成功写入，兼顾累计统计与诊断。
SYSCALL_FAILURE_WORKLOAD = """
import os
import sys
import time

duration = float(sys.argv[1]) if len(sys.argv) > 1 else 3
fd = os.open("/dev/null", os.O_WRONLY) if len(sys.argv) > 1 else None
until = time.monotonic() + duration
while time.monotonic() < until:
    for _ in range(10):
        try:
            os.close(-1)
        except OSError:
            pass
    if fd is not None:
        os.write(fd, b"x")
    time.sleep(0.01)
if fd is not None:
    os.close(fd)
"""
SYSCALL_WRITE_WORKLOAD = """
import os
import sys
import time

fd = os.open("/dev/null", os.O_WRONLY)
until = time.monotonic() + float(sys.argv[1])
while time.monotonic() < until:
    os.write(fd, b"x")
    time.sleep(.001)
os.close(fd)
"""
CPU_WORKLOAD = """
import sys
import time

until = time.monotonic() + float(sys.argv[1])
while time.monotonic() < until:
    sum(range(20000))
"""


class ScenarioSkipped(Exception):
    """场景前置检查确认缺少运行能力，调用者应保留原因和重跑条件。"""


def utc_now():
    """返回 UTC 墙钟时间，用于归档；诊断窗口仍用单调时钟核对。"""
    return datetime.now(timezone.utc).isoformat()


def check_support(build, module):
    """对可确认的构建或系统依赖缺失给出跳过原因，其他启动错误交给实采报告。"""
    cache = build / "CMakeCache.txt"
    if module in ("lock", "io") and cache.is_file() and (
        "KYLINRCA_CORE_ONLY:BOOL=ON" in cache.read_text().splitlines()
    ):
        raise ScenarioSkipped("核心构建未提供该探针；请用完整构建重新运行")
    if module == "io":
        missing = [name for name in ("fio", "losetup") if shutil.which(name) is None]
        if missing:
            raise ScenarioSkipped("缺少 " + "、".join(missing) + "；安装后重跑")
        if not Path("/dev/loop-control").exists() and not list(Path("/dev").glob("loop[0-9]*")):
            raise ScenarioSkipped("缺少 loop 设备；在支持 loop 的设备上重跑")


def light_io_options(args, loop):
    """返回轻量 I/O 的设备和负载限制，供生成作业与核对 fio 实际参数共用。"""
    return dict(filename=str(loop), size=f"{args.io_mib}m", runtime=str(args.duration),
                rate=f"{LIGHT_IO_MIB_PER_SEC}m", iodepth="4", thread="1")


def light_io_command(args, output, loop):
    """从共用模板生成本轮唯一的 fio 配置，避免模板中的时长、范围和队列深度覆盖命令行选项。"""
    job = ConfigParser(interpolation=None)
    job.read(ROOT / "scenarios/io_latency.fio")
    job["global"].update(light_io_options(args, loop))
    path = output / "workload.fio"
    with path.open("x") as stream:
        job.write(stream, space_around_delimiters=False)
    return ["fio", str(path), "--output-format=json"]


def workload_plans(args, output, modules, legacy, loop, *, configure=True, min_waiters=2):
    """返回轻量负载及启动参数。连接已有服务时只生成负载，不写 daemon 规则。"""
    commands = {}
    options = []
    for module in modules:
        if module == "cpu":
            commands[module] = [sys.executable, "-c", CPU_WORKLOAD, str(args.duration)]
            threshold = max(.01, 40 / (os.cpu_count() or 1))
            settings = {"high_usage_threshold_percent": threshold, "recovery_threshold_percent": threshold / 2,
                        "runqueue_delay_threshold_us": 4294967295, "alert_consecutive_samples": 1,
                        "recovery_consecutive_samples": 1}
        elif module == "syscall":
            workload = SYSCALL_WRITE_WORKLOAD if legacy else SYSCALL_FAILURE_WORKLOAD
            commands[module] = [sys.executable, "-c", workload, str(args.duration)]
            settings = {"min_samples": 20, "error_rate_threshold_percent": 80}
        elif module == "lock":
            commands[module] = [str(args.build / "kylinrca_lock_test"), "--scenario", args.lock_mode, "--auto",
                                "--threads", str(args.threads), "--hold-ms", str(args.hold_ms)]
            settings = {"minimum_wait_us": 1000, "average_wait_threshold_us": 1000,
                        "max_wait_threshold_us": 1000, "minimum_waiting_threads": min_waiters,
                        # 短负载可能只占一个窗口，保留诊断到下一轮 CLI 查询能够读取。
                        "recovery_windows": 3}
        else:
            device_stat = os.stat(loop)
            dev = f"{os.major(device_stat.st_rdev)}:{os.minor(device_stat.st_rdev)}"
            commands[module] = light_io_command(args, output, loop)
            settings = {"device": dev, "latency_threshold_us": args.io_threshold_us, "min_samples": 2}
        if not legacy and configure:
            specific = output / f"{module}.conf"
            write_rules(specific, settings)
            options.extend([f"--{module}-config", str(specific)])
    return commands, options


def observe(module, frame, workload, device):
    """从一组 CLI 响应提取本轮负载的统计和诊断，忽略其他对象和负载前的窗口。"""
    pid = workload["pid"]
    top = frame["top"][module] or {}
    report = frame["report"][module] or {}
    if module == "cpu":
        stats = next((item for item in top.get("items", []) if item["pid"] == item["tid"] == pid
                      and item["usage_percent"] > 0 and item["runtime_valid"] and item["runtime_ns"] > 0), None)
        diagnosis_type = "CPU_HIGH_USAGE"
        target = {"kind": "thread", "pid": pid, "tid": pid}
    elif module == "syscall":
        stats = next((entry for process in report.get("processes", []) if process["pid"] == pid
                      for entry in process["syscalls"] if entry["name"] == "write"
                      and entry["count"] > 0 and 0 < entry["avg_duration_ns"] <= entry["max_duration_ns"]), None)
        diagnosis_type = "SYSCALL_ERROR_BURST"
        target = {"kind": "process", "pid": pid}
    elif module == "lock":
        stats = next((entry for process in report.get("processes", []) if process["pid"] == pid
                      for entry in process["locks"] if entry["wait_count"] > 0), None)
        diagnosis_type = "LOCK_CONTENTION"
        target = {"kind": "lock", "pid": pid}
    else:
        major, minor = map(int, device.split(":"))
        stats = next((entry for entry in report.get("devices", []) if entry["device"] == device
                      and entry["sample_count"] > 0 and entry["writes"] > 0 and entry["p95_duration_ns"] > 0), None)
        diagnosis_type = "IO_LATENCY"
        target = {"kind": "device", "dev_major": major, "dev_minor": minor}
    diagnosis = next((row for row in frame["report"]["diagnoses"] if row["type"] == diagnosis_type
                      and all(row["target"].get(key) == value for key, value in target.items())
                      and row["evidence"] and row["window"]["start_ns"] < row["window"]["end_ns"]
                      and row["window"]["end_ns"] > workload["started_ns"]
                      and row["window"]["start_ns"] < workload.get("stopped_ns", time.monotonic_ns())), None)
    if module == "syscall" and diagnosis and not (
        diagnosis["evidence"]["syscall_name"] == "close" and diagnosis["evidence"]["error_count"] > 0
    ):
        diagnosis = None
    if module == "lock" and diagnosis and not stats:
        # 短竞争的明细可能已随窗口轮转，仍有效的诊断保留原窗口的等待统计。
        stats = {"lock_addr": diagnosis["target"]["lock_addr"], **diagnosis["evidence"]}
    return stats, diagnosis


def check_lock_target(path, workload, diagnosis):
    """进程退出后从日志补齐短命线程，若有竞争诊断则核对锁地址和等待线程归属。"""
    text = path.read_text()
    workload["tids"] = sorted(set(workload["tids"]) | set(map(int, re.findall(r"\btid=(\d+)", text))))
    mutexes = [(int(address, 16), int(size)) for address, size in
               re.findall(r"\bmutex_addr=(0x[0-9a-f]+) mutex_size=(\d+)", text)]
    require("passed=1" in text and mutexes, "锁负载未报告有效运行结果")
    if diagnosis is not None:
        address = int(diagnosis["target"]["lock_addr"], 16)
        require(any(start <= address < start + size for start, size in mutexes), "诊断锁地址与负载不符")
        tids = set(diagnosis["evidence"]["waiting_tids"])
        require(len(tids) >= 2 and tids <= set(workload["tids"]), "诊断等待线程与负载不符")


def run_bpf_case(args, output, modules, result, *, legacy=False):
    """驱动指定 BPF 负载并轮询正式 CLI，核对统计、诊断和恢复；退出总会检查进程、Socket 和镜像。"""
    socket_path = Path(result["socket_path"])
    common = output / "daemon.conf"
    enabled = write_case_config(common, modules, socket_path=socket_path, window_ms=500)
    result.update(modules=enabled, workloads={}, evidence={}, diagnoses={})
    processes = {}
    daemon = None
    image = None
    signal.setitimer(signal.ITIMER_REAL, args.timeout)
    try:
        for module in modules:
            check_support(args.build, module)
        if "syscall" in modules:
            with (output / "syscall-events.log").open("w") as log:
                identity = subprocess.run([str(args.build / "kylinrca_syscall_pid_test")],
                                          stdout=log, stderr=subprocess.STDOUT, timeout=15)
            require(identity.returncode == 0, "原始 Syscall 事件校验失败，见 syscall-events.log")

        loop = None
        device = None
        if "io" in modules:
            image = Path(tempfile.mkdtemp(prefix="kylinrca-io-", dir=args.io_temp)) / "disk.img"
            result["io_image"] = str(image)
            with image.open("wb") as stream:
                stream.truncate(args.io_mib * 1024 * 1024)
            loop = run(["losetup", "--find", "--show", str(image)])
            info = os.stat(loop)
            device = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
            result.update(loop=loop, device=device)
        commands, options = workload_plans(args, output, modules, legacy, loop)
        result["daemon_command"] = [str(args.build / "kylinrcad"), "--config", str(common), *options]
        try:
            daemon = start_daemon(args.build, output, options=options,
                                  on_start=lambda child: result.update(daemon_pid=child.pid))
        except RuntimeError as error:
            # 只跳过已确认缺失的能力。权限、解析及未知加载失败仍作为验收失败记录。
            if "No runtime kernel BTF for CO-RE stage=btf" in str(error):
                raise ScenarioSkipped("运行内核缺少 CO-RE 所需的 BTF") from error
            if "Missing or incompatible signature:" in str(error):
                raise ScenarioSkipped(f"运行内核签名无法确认：{error}") from error
            if "Probe omitted by core-only build" in str(error):
                raise ScenarioSkipped("核心构建未提供该探针；请用完整构建重跑") from error
            raise

        baseline = query(socket_path, "status")["data"]
        for module, command in commands.items():
            started_ns = time.monotonic_ns()
            workload = {"command": command, "started_ns": started_ns, "started_utc": utc_now()}
            result["workloads"][module] = workload
            with (output / f"{module}-workload.log").open("w") as log:
                child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT)
                processes[module] = child
            workload.update(pid=child.pid, tids=[child.pid])
        result["workload_pids"] = {module: child.pid for module, child in processes.items()}
        required_stats = set(modules)
        required_diagnoses = set() if legacy else set(modules)
        if modules == ("lock",) and args.lock_mode == "uncontended":
            required_stats.clear()
            required_diagnoses.clear()
        recovery_modules = required_diagnoses - {"cpu"}
        stopped_window = None
        with (output / "cli-queries.jsonl").open("w", buffering=1) as queries:
            query_log = QueryLog(queries)
            while True:
                frame = {}
                for command in ("status", "top", "report"):
                    argv = [str(args.build / "kylinrca_client"), "--socket", str(socket_path), command]
                    response = json.loads(run(argv))
                    query_log.write(response)
                    require(response["ok"] and response["command"] == command, f"CLI 查询失败：{command}")
                    frame[command] = response["data"]
                status = frame["status"]
                result["status"] = status
                require(status["pid"] == daemon.pid and status["state"] == "running"
                        and status["modules"] == enabled, "CLI 返回的 daemon PID 或模块状态不符")
                require(all(frame[key][module] is None for key in ("top", "report")
                            for module in BPF_MODULES if not enabled[module]), "已禁用的模块返回了数据")
                active_diagnoses = set()
                for module, child in processes.items():
                    workload = result["workloads"][module]
                    threads = Path(f"/proc/{child.pid}/task")
                    if module in ("lock", "io"):
                        try:
                            tids = {int(p.name) for p in threads.iterdir()}
                        except FileNotFoundError:
                            # 负载可能恰在采集线程编号时退出，保留之前观察到的 TID。
                            tids = set()
                        workload["tids"] = sorted(set(workload["tids"]) | tids)
                    code = child.poll()
                    if code is not None and "stopped_ns" not in workload:
                        workload.update(stopped_ns=time.monotonic_ns(), stopped_utc=utc_now(), exit_code=code)
                    require(code in (None, 0), f"{module} 负载退出码为 {code}，见负载日志")
                    stats, diagnosis = observe(module, frame, workload, device)
                    if stats and status["processed_events"][module] > baseline["processed_events"][module]:
                        result["evidence"][module] = stats
                    if diagnosis:
                        active_diagnoses.add(module)
                        result["diagnoses"][module] = diagnosis
                    if module == "lock" and args.lock_mode == "uncontended":
                        require(not diagnosis, "无竞争对照报告了目标锁竞争")

                if all(child.returncode is not None for child in processes.values()):
                    if stopped_window is None:
                        stopped_window = status["completed_windows"]
                    elif (status["completed_windows"] > stopped_window
                          and required_stats <= result["evidence"].keys()
                          and required_diagnoses <= result["diagnoses"].keys()
                          and not (active_diagnoses & recovery_modules)):
                        result["recovered_modules"] = sorted(recovery_modules)
                        break
                time.sleep(.12)

        if "lock" in modules:
            workload = result["workloads"]["lock"]
            diagnosis = result["diagnoses"]["lock"] if args.lock_mode == "contention" else None
            check_lock_target(output / "lock-workload.log", workload, diagnosis)
        daemon.terminate()
        require(daemon.wait(timeout=10) == 0, "daemon 退出失败")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        for module, child in processes.items():
            stop_monitor(child)
            workload = result["workloads"][module]
            workload.setdefault("pid", child.pid)
            workload.setdefault("tids", [child.pid])
            workload.setdefault("stopped_ns", time.monotonic_ns())
            workload.setdefault("stopped_utc", utc_now())
            workload["exit_code"] = child.returncode
        stop_monitor(daemon)
        result["socket_removed"] = not socket_path.exists()
        if image is not None:
            if image.exists():
                detach_loop_image(image)
            else:
                image.parent.rmdir()
            result["io_cleanup_complete"] = True
        result["processes_reaped"] = all(child.poll() is not None for child in processes.values())
        require(result["socket_removed"] and result["processes_reaped"], "本轮进程或 Socket 未回收")


def run_case(args, output, modules, *, legacy=False):
    """执行一个独立场景或组合基线，并用短 Socket 路径把结果写到调用者选择的目录。"""
    output.mkdir()
    with tempfile.TemporaryDirectory(prefix="krca-", dir="/tmp") as socket_dir:
        result = {"passed": False, "outcome": "failed", "started_utc": utc_now(),
                  "socket_path": str(Path(socket_dir) / "daemon.sock")}
        try:
            if modules == ("memory",):
                signal.setitimer(signal.ITIMER_REAL, args.timeout)
                memory_args = SimpleNamespace(build=args.build, load_mib=args.memory_mib, with_probes=False, sigint=False)
                run_memory(memory_args, output, minimum_available_mib=128, duration=args.duration,
                           socket_path=Path(result["socket_path"]))
            else:
                run_bpf_case(args, output, modules, result, legacy=legacy)
            result.update(passed=True, outcome="passed")
        except ScenarioSkipped as error:
            result.update(outcome="skipped", reason=str(error))
        except (Exception, KeyboardInterrupt) as error:
            result["error"] = f"{type(error).__name__}: {error}"
            if legacy or isinstance(error, KeyboardInterrupt):
                raise
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            if modules == ("memory",) and (output / "results.json").is_file():
                result["memory"] = json.loads((output / "results.json").read_text())
                result["socket_removed"] = result["memory"]["socket_removed"]
            result["stopped_utc"] = utc_now()
            save(output / "summary.json", result)
    return result


def timed_out(signum, frame):
    """在场景总时限到达时停止等待，由当前场景收尾并记录失败证据。"""
    raise TimeoutError("场景超时；末次查询与已取得的证据见场景目录")


def interrupted(signum, frame):
    """将终止信号交给当前场景清理，统一入口收到中断后停止执行剩余场景。"""
    raise KeyboardInterrupt(f"收到信号 {signum}")


def run_pi_core_case(build, output):
    """供 deploy_pi.sh 的组合验收使用，核对正式 daemon 的两个基础采集链路。"""
    signal.signal(signal.SIGALRM, timed_out)
    args = SimpleNamespace(build=build, duration=6, timeout=35)
    result = run_case(args, output, ("syscall", "cpu"), legacy=True)
    require(result["passed"], result.get("reason", "核心场景失败"))
    return result


def main():
    """校验参数和权限，执行所选场景，并在正常、失败或中断时写总结果。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenarios", nargs="*", metavar="场景", help="cpu、syscall、memory、lock、io，默认全部")
    parser.add_argument("--build", type=Path, default=ROOT / "build/pi-deployment")
    parser.add_argument("--output", type=Path, help="新建的结果目录，默认在 /tmp")
    parser.add_argument("--duration", type=int, default=6, help="CPU、Syscall、Memory、I/O 的持续秒数")
    parser.add_argument("--timeout", type=float, default=35, help="每个场景的总时限，秒")
    parser.add_argument("--threads", type=int, default=4, help="锁负载线程数")
    parser.add_argument("--hold-ms", type=int, default=200, help="锁竞争负载的持锁毫秒数")
    parser.add_argument("--lock-mode", choices=("contention", "uncontended"), default="contention")
    parser.add_argument("--memory-mib", type=int, default=64, help="Memory 负载分配 MiB")
    parser.add_argument("--io-mib", type=int, default=32, help="I/O 镜像大小 MiB")
    parser.add_argument("--io-temp", type=Path, default=Path("/tmp"), help="新建 I/O 镜像目录的父目录")
    parser.add_argument("--io-threshold-us", type=int, default=100, help="I/O 测试告警阈值，微秒")
    args = parser.parse_args()
    selected = args.scenarios or MODULES
    if len(set(selected)) != len(selected) or any(module not in MODULES for module in selected):
        parser.error("场景必须在 cpu、syscall、memory、lock、io 中选取且不得重复")
    if not (3 <= args.duration <= 15 and 0 < args.timeout <= 120 and 2 <= args.threads <= 8
            and 20 <= args.hold_ms <= 1000 and 32 <= args.memory_mib <= 128
            and 8 <= args.io_mib <= 64 and args.io_threshold_us > 0):
        parser.error("参数超出轻量范围，使用 --help 查看用途")
    if os.geteuid() != 0 and any(module != "memory" for module in selected):
        parser.error("BPF 场景需要 sudo；Memory 可用普通用户运行")
    args.build = args.build.resolve()
    output = (args.output or Path("/tmp") / f"kylinrca-scenarios-{time.time_ns()}").resolve()
    output.mkdir(parents=True)
    print(f"验证记录：{output}", flush=True)
    summary = {"started_utc": utc_now(), "git_commit": run(["git", "-c", f"safe.directory={ROOT}", "-C", str(ROOT), "rev-parse", "HEAD"]),
               "architecture": platform.machine(), "kernel": platform.release(), "build": str(args.build),
               "arguments": sys.argv[1:], "scenarios": {}}
    signal.signal(signal.SIGALRM, timed_out)
    signal.signal(signal.SIGTERM, interrupted)
    try:
        for module in selected:
            directory = output / module
            try:
                case = run_case(args, directory, (module,))
            except KeyboardInterrupt:
                report = directory / "summary.json"
                if report.is_file():
                    summary["scenarios"][module] = json.loads(report.read_text())
                raise
            summary["scenarios"][module] = case
            print(f"{module}: {case['outcome']} {case.get('reason', case.get('error', ''))}".rstrip(), flush=True)
    except KeyboardInterrupt:
        summary["interrupted"] = True
    finally:
        summary["stopped_utc"] = utc_now()
        save(output / "results.json", summary)
    if summary.get("interrupted"):
        return 130
    return int(any(case["outcome"] == "failed" for case in summary["scenarios"].values()))


if __name__ == "__main__":
    raise SystemExit(main())
