#!/usr/bin/env python3
"""#74 阶段一。固定被测构建，逐轮保存负载、同窗 CLI、资源记录及恢复证据。"""

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace

import check_ipc
import kernel_metrics
import check_pi_service as service
from benchmark_metrics import NS, check_samples, summarize_phase, write_table
from check_memory import MIB, WORKLOAD, available_memory, memory_plan
from check_shutdown import check_shutdown_sequence
from io_validation import detach_loop_image
from pi_scenarios import (LIGHT_IO_MIB_PER_SEC, ROOT, ScenarioSkipped, check_lock_target, check_support,
                          interrupted, light_io_options, observe, utc_now, workload_plans)
from validation_common import (MODULES, QueryLog, read_daemon_reports, require, run, save, start_daemon,
                               stop_monitor, write_case_config, write_rules)

W6 = "0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1"
CASES = ("idle", *MODULES, "ipc")
OVERRIDES = ("profile", "window_ms", "cpu_ms", "memory_ms", "queue_capacity")


def digest(path):
    """按内容标识实际运行的工具、二进制及内核类型信息，避免仅用目录名称推断版本。"""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_at(root, *args):
    """分别读取工具库和 CMake 指向的被测库，sudo 下只信任本次明确指定的仓库。"""
    return run(["git", "-c", f"safe.directory={root}", "-C", root, *args])


def environment(args, output):
    """记录构建来源及依赖。正式采集要求被测源码干净，安装版还要逐项核对二进制内容。"""
    cache = args.build / "CMakeCache.txt"
    shutil.copyfile(cache, output / cache.name)
    fields = dict(line.split("=", 1) for line in cache.read_text().splitlines()
                  if "=" in line and not line.startswith(("#", "//")))
    source = Path(fields["CMAKE_HOME_DIRECTORY:INTERNAL"])
    core = fields["KYLINRCA_CORE_ONLY:BOOL"] == "ON"
    btf = Path("/sys/kernel/btf/vmlinux")
    versions = {}
    for command in ("cmake --version", "c++ --version", "clang --version", "pkg-config --modversion libbpf",
                    "bpftool version", "systemctl --version", "fio --version", "losetup --version"):
        try:
            versions[command] = run(command.split()).splitlines()[0]
        except (OSError, subprocess.SubprocessError, IndexError) as error:
            versions[command] = str(error)
    env = dict(arch=platform.machine(), kernel=platform.release(), os=Path("/etc/os-release").read_text(),
               python=platform.python_version(), cpus=os.cpu_count(), btf_sha256=digest(btf) if btf.exists() else None,
               versions=versions, build=str(args.build), source=str(source), build_mode="core" if core else "full",
               build_type=fields.get("CMAKE_BUILD_TYPE:STRING") or "CMake default",
               target_sha=git_at(source, "rev-parse", "HEAD"), target_status=git_at(source, "status", "--short"),
               tool_sha=git_at(ROOT, "rev-parse", "HEAD"), tool_status=git_at(ROOT, "status", "--short"),
               tool_files={str(p.relative_to(ROOT)): digest(p) for p in
                           [*sorted((ROOT / "scripts").glob("*.py")), ROOT / "scenarios/io_latency.fio"]},
               arguments=sys.argv[1:], artifacts={})
    save(output / "environment.json", env)
    if args.mode != "smoke":
        require(env["target_sha"] == args.target_sha and not env["target_status"],
                "被测源码与指定提交不符或工作区不干净，请使用独立的候选构建")
        require(env["btf_sha256"], "缺少运行内核 BTF")
    paths = [service.DAEMON, service.CLIENT]
    if args.mode != "smoke":
        probes = ("syscall", "cpu") if core else check_ipc.EVENT_MODULES
        paths.extend(service.PROBES / f"{m}.bpf.o" for m in probes)
    for installed in paths:
        checksum = digest(args.build / installed.name)
        env["artifacts"][installed.name] = checksum
        if args.mode == "installed":
            require(digest(installed) == checksum, f"安装文件与候选构建不符 {installed}")
    if not core and "lock" in args.cases:
        env["artifacts"]["kylinrca_lock_test"] = digest(args.build / "kylinrca_lock_test")
    save(output / "environment.json", env)
    return env


def read_settings(path):
    """读取归档的扁平配置，保留原文件，实际窗口和模块另用在线状态确认。"""
    settings = {}
    for line in path.read_text().splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            settings[key.strip()] = value.strip()
    return settings


@contextmanager
def workload(args, directory, case):
    """只生成本场景的负载。I/O 在私有目录分配新 loop，失败或中断也按镜像归属解除。"""
    module = case["name"]
    image = loop = None
    task = case["target"]
    try:
        if module == "memory":
            size = args.memory_mib * MIB
            samples, trigger, recovery = memory_plan(size, 128)
            task.update(load_mib=args.memory_mib, available_kib=samples,
                        command=[sys.executable, "-c", WORKLOAD, str(size), str(args.duration)])
            rules = directory / "memory.conf"
            if args.mode != "installed":
                write_rules(rules, dict(available_trigger_percent=trigger,
                                        available_recovery_percent=recovery, oom_available_percent=0))
            yield ["--memory-config", str(rules)]
        elif module in check_ipc.EVENT_MODULES:
            check_support(args.build, module)
            if module == "io":
                image = Path(tempfile.mkdtemp(prefix="krca74-io-", dir="/tmp")) / "disk.img"
                task["image"] = str(image)
                with image.open("xb") as stream:
                    stream.truncate(args.io_mib * MIB)
                loop = run(["losetup", "--find", "--show", image])
                info = os.stat(loop)
                require(stat.S_ISBLK(info.st_mode) and os.major(info.st_rdev) == 7, "临时设备不是 loop")
                task.update(loop=loop, device=f"7:{os.minor(info.st_rdev)}")
            # 八线程竞争，独立模式要求至少六个等待线程，避免常驻小线程组占据唯一的主诊断。
            plans, options = workload_plans(args, directory, [module], False, loop,
                                            configure=args.mode != "installed", min_waiters=6)
            task["command"] = plans[module]
            yield options
        else:
            yield []
    finally:
        if image is not None:
            if image.exists():
                detach_loop_image(image)
            else:
                image.parent.rmdir()
            case["cleanup"]["image_removed"] = not image.exists()


def verify_loop(task):
    """启动 fio 前再按本轮镜像核对设备，拒绝使用重新绑定的路径。"""
    devices = run(["losetup", "--associated", task["image"]]).splitlines()
    require([line.split(":", 1)[0] for line in devices] == [task["loop"]], "临时 loop 归属改变，拒绝启动 fio")


def check_io_result(args, task, result):
    """用 fio 作业的写入字节和实际运行时间核对负载强度，超出容差时保留实测值并判失败。"""
    task["fio_options"] = result["global options"]
    jobs = result["jobs"]
    require(len(jobs) == 1 and not jobs[0]["error"], "fio 作业失败")
    write = jobs[0]["write"]
    task.update(write_bytes=write["io_bytes"], runtime_ms=write["runtime"])
    for key, expected in light_io_options(args, task["loop"]).items():
        actual = task["fio_options"].get(key)
        require(actual == expected, f"fio 参数 {key} 实际为 {actual}，预期 {expected}")
    require(task["write_bytes"] > 0 and task["runtime_ms"] >= args.duration * 1000,
            f"fio 写入 {task['write_bytes']} 字节，运行 {task['runtime_ms']} ms，预期 {args.duration} 秒")
    rate = task["write_bytes"] * 1000 / task["runtime_ms"] / MIB
    task.update(write_mib_per_sec=rate, target_mib_per_sec=LIGHT_IO_MIB_PER_SEC)
    # 允许块粒度和计时偏差，负载过轻或过重的结果均不能用于版本对照。
    require(0.9 * LIGHT_IO_MIB_PER_SEC <= rate <= 1.1 * LIGHT_IO_MIB_PER_SEC,
            f"fio 实测 {rate:.3f} MiB/s，超出目标 {LIGHT_IO_MIB_PER_SEC} MiB/s 的 ±10% 范围")


def installed_settings(directory, instance):
    """获取正在运行的安装配置，检查命令行与资源文件描述符，拒绝从旧日志推测当前实例。"""
    folder = directory / "installed"
    service.archive_config(folder)
    config = read_settings(folder / "kylinrca.conf")
    require(config.get("enable_resource_monitor") == "true", "安装版未开启资源采样")
    args = instance["argv"]
    for module in MODULES:
        require(Path(args[args.index(f"--{module}-config") + 1]) == service.COMMON.parent / f"{module}.conf",
                f"安装版 {module} 配置路径不符")
    resources = Path(config.get("resource_output_path", service.RESOURCES))
    require(resources.is_absolute() and not resources.is_symlink() and resources.is_file(), "资源文件路径无效")
    fds = Path("/proc") / str(instance["pid"]) / "fd"
    require(str(resources.resolve()) in [os.path.realpath(p) for p in fds.iterdir()], "服务未打开指定资源文件")
    profile = config.get("profile", "full")
    period = int(config.get("resource_interval_ms", 10000 if profile == "embedded" else 5000))
    require(config.get("socket_path", str(service.SOCKET)) == instance["socket"], "安装配置与实际 Socket 不一致")
    status = instance["baseline"]
    require(status["window_ms"] == int(config.get("window_ms", 2000 if profile == "embedded" else 1000))
            and all(status["modules"][m] == (config.get("enable_" + m, "true") == "true") for m in MODULES),
            "安装配置与在线窗口或模块不符，可能尚未重启生效")
    return resources, profile, period


def configure_candidate(args, directory, case, options, enabled, sock):
    """只写指定的覆盖值，未指定的周期交给候选程序解析。保留原七场景的 Memory 专项采样周期。"""
    common = {}
    if args.window_ms is not None:
        common["window_ms"] = args.window_ms
    if args.queue_capacity is not None:
        common["event_queue_capacity"] = args.queue_capacity
    memory_ms = args.memory_ms
    if memory_ms is None and case["name"] == "memory" and args.profile is None:
        memory_ms = 250
    for module, period in (("cpu", args.cpu_ms), ("memory", memory_ms)):
        if period is None:
            continue
        path = directory / f"{module}.conf"
        option = f"--{module}-config"
        if option not in options:
            options.extend([option, str(path)])
        with path.open("a") as stream:
            stream.write(f"sample_interval_ms={period}\n")
    case.update(profile=args.profile or "full", resource_interval_ms=1000, memory_ms=memory_ms or 1000)
    return write_case_config(directory / "daemon.conf", enabled, profile=case["profile"], **common,
                             enable_resource_monitor="true", resource_interval_ms=1000, socket_path=sock,
                             resource_output_path=directory / "resources.ndjson", log_level="debug")


def check_effective(args, directory, case, status):
    """用在线 CPU 周期、公共窗口、启动日志和内核回读核实实际配置，防止显式参数覆盖对照组。"""
    embedded = case["profile"] == "embedded"
    window = args.window_ms or (2000 if embedded else 1000)
    capacity = args.queue_capacity or (4096 if embedded else 16384)
    log = (directory / "daemon.log").read_text()
    require(status["window_ms"] == window and status["cpu_sample_interval_ms"] == (args.cpu_ms or window),
            "公共窗口或 CPU 采样周期不符")
    require(f"profile={case['profile']} window_ms={window} sample_interval_ms={case['memory_ms']} "
            f"event_queue_capacity={capacity} " in log, "启动日志中的预设、Memory 周期或队列容量不符")
    case.update(cpu_ms=status["cpu_sample_interval_ms"], queue_capacity=capacity)
    if status["modules"]["lock"]:
        entries = 4096 if embedded else 16384
        require(f"[lock] start_map requested={entries} actual={entries}" in log, "Lock 起点表容量与预设不符")
        case["lock_start_map_entries"] = entries


@contextmanager
def target(args, directory, case, options, queries, enabled):
    """安装模式仅连接 systemd 的现有实例。独立模式用短 Socket 路径和私有配置，退出核对尾窗。"""
    cleanup = case["cleanup"]
    if args.mode == "installed":
        instance = service.running_instance(args.socket, queries)
        case["instance"] = instance
        if args.service_identity is None:
            args.service_identity = instance
        else:
            service.check_identity(instance["systemd"], instance["baseline"], args.service_identity)
        path, profile, period = installed_settings(directory, instance)
        case.update(profile=profile, resource_interval_ms=period, resource_source=str(path))
        cursor = service.log_cursor(path)
        try:
            yield service.CLIENT, args.socket, instance
        finally:
            service.copy_appended(path, cursor, directory / "resources.ndjson")
            service.check_identity(service.unit_state(), service.cli(args.socket, "status", queries), instance)
            cleanup["service_unchanged"] = True
        return

    with tempfile.TemporaryDirectory(prefix="krca74-", dir="/tmp") as temp:
        sock = Path(temp) / "daemon.sock"
        expected = configure_candidate(args, directory, case, options, enabled, sock)
        daemon = None
        try:
            daemon = start_daemon(args.build, directory, options=["--bpf-dir", str(args.build), *options],
                                  reports_name="diagnoses.ndjson",
                                  on_start=lambda p: case.update(daemon_pid=p.pid))
            client = args.build / "kylinrca_client"
            deadline = time.monotonic() + 15
            while True:
                status = service.cli(sock, "status", queries, client=client, phase="startup")
                check_ipc.check_status(status, None, {})
                require(status["pid"] == daemon.pid and status["modules"] == expected, "独立 daemon 身份或模块不符")
                if status["completed_windows"]:
                    check_effective(args, directory, case, status)
                    break
                require(time.monotonic() < deadline, "首窗超时")
                time.sleep(.2)
            instance = dict(pid=daemon.pid, started_ns=status["started_ns"], baseline=status,
                            argv=list(map(str, daemon.args)), socket=str(sock))
            case["instance"] = instance
            yield client, sock, instance
        finally:
            stop_monitor(daemon)
            cleanup.update(socket_removed=not sock.exists(), daemon_exit=daemon.returncode if daemon else None)
        require(daemon.returncode == 0 and cleanup["socket_removed"], "独立 daemon 退出异常")
        path = directory / "diagnoses.ndjson"
        reports = read_daemon_reports(path)
        check_shutdown_sequence(reports)
        with path.open("rb") as stream:
            sizes = [len(line) for line in stream]
        case["report_bytes"] = dict(peak=max(sizes), final=sizes[-1], total=sum(sizes))
        if case["name"] == "churn":
            check_churn(case, reports)


def read_frame(client, sock, queries, instance, phase):
    """同一实例内按批核对三种查询。跨窗保留原文但不拼接，实例切换和序号回退直接失败。"""
    frame = {cmd: service.cli(sock, cmd, queries, client=client, phase=phase)
             for cmd in ("status", "top", "report")}
    status, report = frame["status"], frame["report"]
    if "invocation" in instance:
        service.check_identity(service.unit_state(), status, instance)
    else:
        check_ipc.check_status(status, instance["baseline"], {})
    ids = [entry["snapshot_id"] for entry in frame.values()]
    require(ids == sorted(ids) and ids[0] >= instance.get("last_id", instance["baseline"]["snapshot_id"]),
            "快照编号回退")
    instance["last_id"] = ids[-1]
    if ids[0] != ids[-1]:
        return None
    check_ipc.check_top(frame["top"], status)
    require(report["window_complete"] and not report["final"] and
            all(status[k] == report[k] for k in ("window_start_ns", "window_end_ns")) and
            frame["top"]["updated_ns"] == status["window_end_ns"], "非完整窗口或查询边界不一致")
    if status["modules"]["syscall"]:
        require(report["syscall"]["since_ns"] == instance["started_ns"], "报告实例不符")
    return frame


def valid_sample(module, frame):
    """拒绝用采样失败导致的告警消失证明恢复，CPU 还须有实际调度证据。"""
    status = frame["status"]
    if module == "memory":
        return status["memory"]["state"] == "ok" and bool(status["memory"]["sample"])
    if module in check_ipc.EVENT_MODULES:
        return status["sampling"][module] == "ok" and (
            module != "cpu" or (status["cpu_scheduling_evidence_valid"] and frame["top"]["cpu"] is not None))
    return True


def observe_load(case, frame, now):
    """仅记录与本轮时间、对象对应的统计和告警；短锁负载允许在退出后的封窗中取证。"""
    module, task = case["name"], case["target"]
    status = frame["status"]
    start, end = task["started_ns"], task.get("stopped_ns", now)
    if (not valid_sample(module, frame) or status["window_end_ns"] <= start
            or status["window_start_ns"] >= end):
        return
    if module == "lock":
        # 每次短竞争拥有独立进程，禁止拿前一个进程的等待线程验证另一个进程。
        for burst in task["bursts"]:
            stats, diagnosis = observe(module, frame, burst, None)
            if not stats or status["processed_events"]["lock"] <= case["before"]["processed_events"]["lock"]:
                continue
            case.setdefault("evidence", dict(snapshot_id=status["snapshot_id"], pid=burst["pid"],
                                              stats=stats, observed_ns=now))
            if diagnosis:
                burst.setdefault("diagnosis", diagnosis)
                if "diagnosis" not in case:
                    case.update(diagnosis=diagnosis, diagnosis_snapshot=status["snapshot_id"],
                                trigger_ms=(now - burst["started_ns"]) / 1e6)
        return
    if module == "memory":
        sample = status["memory"]["sample"]
        if sample["end_ns"] <= start or sample["end_ns"] > end:
            return
        top = frame["top"]["memory"] or {}
        stats = next((x for x in top.get("items", []) if x["pid"] == task["pid"] and
                      x["rss_kib"] >= .9 * task["load_mib"] * 1024), None)
        diagnosis = next((d for d in frame["report"]["diagnoses"] if d["type"] == "MEMORY_PRESSURE"
                          and d["target"]["kind"] == "system" and start < d["window"]["end_ns"] <= end
                          and d["evidence"]["mem_available_percent"] <= task["trigger_percent"] + 1e-9), None)
    else:
        if status["processed_events"][module] <= case["before"]["processed_events"][module]:
            return
        if module == "cpu":
            top = frame["top"]["cpu"]
            if top["sample_end_ns"] <= start or top["sample_start_ns"] >= end:
                return
        stats, diagnosis = observe(module, frame, task, task.get("device"))
    if stats:
        case.setdefault("evidence", dict(snapshot_id=status["snapshot_id"], stats=stats, observed_ns=now))
        if diagnosis and "diagnosis" not in case:
            case.update(diagnosis=diagnosis, diagnosis_snapshot=status["snapshot_id"],
                        trigger_ms=(now - start) / 1e6)


def recovered(case, frame):
    """必须有负载完全结束后的有效窗口，热点和本轮对象告警都已撤下才认可恢复。"""
    module, task = case["name"], case["target"]
    stop = task["stopped_ns"]
    if frame["status"]["window_start_ns"] < stop or not valid_sample(module, frame):
        return False
    diagnoses = frame["report"]["diagnoses"]
    if module == "memory":
        sample = frame["status"]["memory"]["sample"]
        if sample["start_ns"] < stop:
            return False
        available = sample["mem_available_percent"]
        case["recovery_max_percent"] = max(case.get("recovery_max_percent", available), available)
        return (available >= task["recovery_percent"]
                and not any(d["type"].startswith("MEMORY_") for d in diagnoses))
    if module == "lock":
        pids = {burst["pid"] for burst in task["bursts"]}
        return not any(d["target"].get("pid") in pids for d in diagnoses)
    if module == "io":
        return not any(d["target"]["kind"] == "device" and
                       f"{d['target']['dev_major']}:{d['target']['dev_minor']}" == task["device"]
                       for d in diagnoses)
    if module == "cpu":
        cpu = frame["top"]["cpu"]
        if cpu["sample_start_ns"] < stop or any(x["pid"] == task["pid"] for x in cpu["items"]):
            return False
    return not any(d["target"].get("pid") == task["pid"] for d in diagnoses)


def mark_load(case, boundary):
    """在实际负载两端读取可选内核计数。保留独立的读表时刻，便于核对与主阶段的偏差。"""
    if "kernel" in case:
        case["kernel"][boundary] = kernel_metrics.counters(case["kernel"])


def exercise(args, directory, case, capture):
    """每次只运行一个受控子进程，锁场景依次重复短竞争。停载后检查健康新窗，中断时仍回收进程。"""
    module, task = case["name"], case["target"]
    if module == "memory":
        available_memory(args.memory_mib * MIB, 128)
        folder = directory / "installed" if args.mode == "installed" else directory
        rules = read_settings(folder / "memory.conf")
        task.update(trigger_percent=float(rules.get("available_trigger_percent", 10)),
                    recovery_percent=float(rules.get("available_recovery_percent", 15)))
        baseline = case["before"]["memory"]
        available = baseline["sample"]["mem_available_percent"]
        require(available >= task["recovery_percent"],
                f"Memory 基线 {available:.3f}% 低于恢复线 {task['recovery_percent']:.3f}%")
    child = None
    task.update(started_ns=time.monotonic_ns(), started_utc=utc_now())
    mark_load(case, "first")
    if module == "lock":
        task["bursts"] = []
    try:
        finish = task["started_ns"] + args.duration * NS
        deadline = finish + 15 * NS
        while time.monotonic_ns() < deadline:
            if child is None:
                if module == "lock":
                    active = dict(started_ns=time.monotonic_ns(), log=f"lock-{len(task['bursts'])}.log")
                    task["bursts"].append(active)
                else:
                    active = task
                    active["log"] = "workload.log"
                if module == "io":
                    verify_loop(task)
                with (directory / active["log"]).open("xb") as stream:
                    child = subprocess.Popen(task["command"], stdout=stream, stderr=subprocess.STDOUT)
                active.update(pid=child.pid, tids=[child.pid])
                save(directory / "target.json", task)
            if child.poll() is not None and "stopped_ns" not in task:
                now = time.monotonic_ns()
                active.update(stopped_ns=now, exit_code=child.returncode)
                require(child.returncode == 0, f"{module} 负载失败，见 {active['log']}")
                if module == "io":
                    check_io_result(args, task, json.loads((directory / active["log"]).read_text()))
                if module == "lock" and now < finish:
                    child = None
                else:
                    require(now >= finish, "负载提前退出")
                    mark_load(case, "last")
                    task.update(stopped_ns=time.monotonic_ns(), stopped_utc=utc_now())
                    deadline = now + args.recovery * NS
            frame = capture("recovery" if "stopped_ns" in task else "load")
            if not frame:
                continue
            now = time.monotonic_ns()
            observe_load(case, frame, now)
            if "stopped_ns" in task and recovered(case, frame):
                if "diagnosis" in case:
                    case.setdefault("recovery", dict(snapshot_id=frame["status"]["snapshot_id"],
                                                      observed_ns=now, elapsed_ms=(now - task["stopped_ns"]) / 1e6))
                if now - task["stopped_ns"] >= args.cooldown * NS:
                    case["after"] = frame["status"]
                    break
        else:
            if "stopped_ns" not in task:
                raise TimeoutError("负载未在时限内完成")
            if module == "memory" and "recovery_max_percent" in case:
                raise TimeoutError(f"Memory 未确认恢复，停载后有效样本最高 {case['recovery_max_percent']:.3f}%，"
                                   f"恢复线 {task['recovery_percent']:.3f}%")
            raise TimeoutError("缺少有效停载恢复窗")
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        stop_monitor(child)
        if child is not None:
            active.setdefault("stopped_ns", time.monotonic_ns())
            active["exit_code"] = child.returncode
        task.setdefault("stopped_ns", time.monotonic_ns())
        task.setdefault("stopped_utc", utc_now())
        case["cleanup"]["child_reaped"] = child is None or child.returncode is not None
        save(directory / "target.json", task)
    if module == "lock":
        for burst in task["bursts"]:
            check_lock_target(directory / burst["log"], burst, burst.get("diagnosis"))
        save(directory / "target.json", task)
    require("evidence" in case, f"{module} 未观测到目标统计")
    require("diagnosis" in case, f"{module} 未命中目标诊断，请检查归档配置、阈值和负载窗口")


def run_churn(directory, case, duration):
    """按单调时间均匀启动 256 个短进程，每次只保留一个子进程，失败和中断也保存已启动的 PID。"""
    task = case["target"]
    task.update(command=["/bin/true"], pids=[])
    try:
        for i in range(256):
            deadline = task["started_ns"] + i * duration * NS // 256
            time.sleep(max(0, deadline - time.monotonic_ns()) / NS)
            child = subprocess.Popen(task["command"])
            try:
                task["pids"].append(child.pid)
                require(child.wait(timeout=3) == 0, "短进程退出异常")
            finally:
                stop_monitor(child)
        time.sleep(max(0, task["started_ns"] + duration * NS - time.monotonic_ns()) / NS)
    finally:
        task.update(stopped_ns=time.monotonic_ns(), stopped_utc=utc_now())
        case["cleanup"]["child_reaped"] = True
        save(directory / "target.json", task)


def check_churn(case, reports):
    """从停载后第一个完整覆盖恢复期的报告核对 PID 和累计调用，不跨越原有 60 秒清理期限。"""
    task = case["target"]
    report = next((r for r in reports if r["window_complete"] and r["window_start_ns"] >= task["stopped_ns"]), None)
    require(report is not None, "短进程停载后未完成新窗")
    pids = set(task["pids"])
    counts = {p["pid"]: sum(s["count"] for s in p["syscalls"]) for p in report["syscall"]["processes"]
              if p["pid"] in pids}
    case["churn"] = dict(snapshot_id=report["snapshot_id"], observed=len(counts),
                         missing=sorted(pids - counts.keys()), calls=sum(counts.values()))
    require(len(counts) == len(task["pids"]) and all(counts.values()), "短进程累计统计不完整，见 churn")


def measure(args, directory, case, client, sock, instance, queries):
    """按固定最小查询间隔采集，预热不计入主阶段。IPC 使用原有四命令压测和失败序号。"""
    module = case["name"]
    initial = instance["baseline"]
    if module in MODULES and not initial["modules"][module]:
        raise ScenarioSkipped(f"当前实例未启用 {module}")
    next_poll = 0

    def capture(phase):
        """每次尝试都留底，慢查询不追补；同窗才能用于判定。"""
        nonlocal next_poll
        time.sleep(max(0, next_poll - time.monotonic()))
        next_poll = time.monotonic() + args.poll_ms / 1000
        return read_frame(client, sock, queries, instance, phase)

    def checkpoint(phase, seconds, previous):
        """等待指定时长并确认至少发布一个新的完整公共窗口。"""
        until = time.monotonic() + seconds
        while time.monotonic() < until + 15:
            frame = capture(phase)
            if frame and time.monotonic() >= until and frame["status"]["completed_windows"] > previous:
                if module == "memory" and phase == "warmup":
                    require(not any(d["type"].startswith("MEMORY_") for d in frame["report"]["diagnoses"]),
                            "基线已存在内存告警")
                    # 采样周期长于公共窗时，预热截止可能正落在无采样的窗口。等下一份有效读数，
                    # 不复用更早快照，也不跳过真正的采集失败或低内存。
                    if frame["status"]["memory"]["state"] == "waiting_for_sample":
                        continue
                    require(valid_sample(module, frame), "Memory 基线采样不可用")
                return frame["status"]
        raise TimeoutError(f"{phase} 未取得推进后的同窗结果")

    case["enabled_modules"] = initial["modules"]
    case["window_ms"] = initial["window_ms"]
    if getattr(args, "kernel_metrics", False):
        case["kernel"] = kernel_metrics.inventory(initial["pid"])
    case["warmup_ns"] = time.monotonic_ns()
    before = checkpoint("warmup", args.warmup, initial["completed_windows"])
    case["before"] = before
    task = case["target"]
    if module in MODULES:
        exercise(args, directory, case, capture)
    else:
        task.update(pid=initial["pid"], started_ns=time.monotonic_ns(), started_utc=utc_now())
        mark_load(case, "first")
        if module == "ipc":
            ipc_args = SimpleNamespace(client=client, socket=str(sock), rounds=args.ipc_rounds, require_events=[])
            path = directory / "ipc"
            path.mkdir()
            case["ipc"] = check_ipc.run_validation(ipc_args, path, expected=initial, interval_ms=args.ipc_interval_ms)
            require(case["ipc"]["passed"], "IPC 查询失败，见 ipc/queries.jsonl")
            require(case["ipc"]["last_status"]["completed_windows"] >
                    case["ipc"]["first_status"]["completed_windows"], "IPC 压测期间窗口没有推进")
        elif module == "churn":
            run_churn(directory, case, args.duration)
        else:
            time.sleep(args.duration)
        mark_load(case, "last")
        task.update(stopped_ns=time.monotonic_ns(), stopped_utc=utc_now())
        case["after"] = checkpoint("recovery", args.cooldown, before["completed_windows"])
    case["end_ns"] = time.monotonic_ns()
    require(case["after"]["completed_windows"] > before["completed_windows"], "负载期间窗口停滞")
    after = case["after"]
    require(after["queue_dropped"] == before["queue_dropped"] and
            after["pending_events"]["capacity_drops"] == before["pending_events"]["capacity_drops"],
            "测量期间发生队列或跨窗容量丢弃")


def resources(directory, case):
    """先校验整份本轮增量，再分阶段统计；不借用恢复期的读数冒充负载。"""
    rows = [json.loads(line) for line in (directory / "resources.ndjson").read_text().splitlines()]
    check_samples(rows, case["instance"])
    require(rows, "本轮没有资源样本")
    task = case["target"]
    modules = case["instance"]["baseline"]["modules"]
    main = case["name"] if case["name"] in ("idle", "ipc", "churn") else "load"
    case["metrics"] = {}
    for name, start, end in (("warmup", case["warmup_ns"], task["started_ns"]),
                             (main, task["started_ns"], task["stopped_ns"]),
                             ("recovery", task["stopped_ns"], case["end_ns"])):
        case["metrics"][name] = summarize_phase(rows, start, end, case["resource_interval_ms"], modules)
    case["instance_peaks"] = dict(queue=max(r["queue_peak_depth"] for r in rows),
                                  pending=max(r["pending_peak"] for r in rows))
    metrics = case["metrics"][main]
    require(metrics["cpu_percent"]["n"] and metrics["rss_kib"]["n"] >= 2,
            "主阶段完整资源区间不足，延长负载、增加 IPC 轮次或缩短服务采样周期")
    require(not metrics["missing_estimate"], "主阶段资源采样中断，见 max_gap_ms")
    if main == "idle":
        # 保持空闲期无主动查询。窗口可能延迟发布，只采信本阶段已发布并被资源线程看到的新快照。
        require(any(r["snapshot_id"] > case["before"]["snapshot_id"] and
                    task["started_ns"] <= r["published_ns"] <= r["monotonic_ns"] < task["stopped_ns"]
                    for r in rows), "空闲主阶段未观测到新发布的快照")


def run_case(args, directory, name, enabled):
    """创建本轮私有目录，任何失败均记录原因。中断时保留已落盘数据并中止后续场景。"""
    directory.mkdir(mode=0o700)
    case = dict(name=name, directory=directory.name, outcome="failed", started_utc=utc_now(),
                started_ns=time.monotonic_ns(), cleanup={}, target={})
    try:
        if args.mode == "isolated":
            ensure_isolated()
        if name in MODULES and name not in enabled:
            raise ScenarioSkipped(f"构建未提供 {name}")
        with (directory / "cli-queries.jsonl").open("x", buffering=1) as stream:
            queries = QueryLog(stream)
            with workload(args, directory, case) as options:
                with target(args, directory, case, options, queries, enabled) as (client, sock, instance):
                    signal.setitimer(signal.ITIMER_REAL, args.timeout)
                    try:
                        measure(args, directory, case, client, sock, instance, queries)
                    finally:
                        signal.setitimer(signal.ITIMER_REAL, 0)
                        kernel = case.get("kernel")
                        if kernel and "last" in kernel:
                            kernel["summary"] = kernel_metrics.summarize(kernel)
        resources(directory, case)
        for module, stats in case.get("kernel", {}).get("summary", {}).items():
            for key, value in stats["delta"].items():
                if key.endswith(("update_fail", "delete_fail", "ringbuf_drop")):
                    require(not value, f"{module} 内核损失 {key}={value}")
        case["outcome"] = "passed"
    except ScenarioSkipped as error:
        case.update(outcome="skipped", reason=str(error))
    except (Exception, KeyboardInterrupt) as error:
        case["reason"] = f"{type(error).__name__}: {error}"
        if isinstance(error, subprocess.CalledProcessError):
            case["stderr"] = error.stderr
        if isinstance(error, KeyboardInterrupt):
            case["interrupted"] = True
    finally:
        case.update(ended_ns=time.monotonic_ns(), ended_utc=utc_now())
        save(directory / "result.json", case)
    return case


def parse_args():
    """限制轻量压力及持续时间，禁止直接指定写入设备。免特权冒烟只启用用户态 Memory。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("installed", "isolated", "smoke"), required=True,
                        help="已有安装版 / 独立候选构建 / 仅 Memory 的免特权冒烟")
    parser.add_argument("--build", type=Path, required=True, help="被测版本的原生 CMake 构建目录")
    parser.add_argument("--target-sha", default=W6, help="完整候选提交，默认 #65 Pi 实测提交")
    parser.add_argument("--output", type=Path, required=True, help="仅接受全新目录")
    parser.add_argument("--socket", type=Path, help="安装版现有 Socket 的绝对路径")
    parser.add_argument("--cases", nargs="+", choices=(*CASES, "churn"), help="默认七场景，churn 为独立短进程专项")
    parser.add_argument("--kernel-metrics", action="store_true", help="按本实例程序 ID 记录 Map 及主阶段内核计数")
    parser.add_argument("--profile", choices=("full", "embedded"), help="独立测试使用实际预设，资源采样统一为 1 秒")
    parser.add_argument("--window-ms", type=int, help="显式覆盖公共窗口")
    parser.add_argument("--cpu-ms", type=int, help="显式覆盖 CPU 周期")
    parser.add_argument("--memory-ms", type=int, help="显式覆盖 Memory 周期")
    parser.add_argument("--queue-capacity", type=int, help="显式覆盖普通事件容量")
    parser.add_argument("--repeat", type=int, default=1, help="完整场景列表重复次数")
    parser.add_argument("--duration", type=int, default=8, help="空闲和持续负载秒数，锁为顺序短竞争")
    parser.add_argument("--warmup", type=int, default=3, help="首窗之后的预热秒数")
    parser.add_argument("--cooldown", type=int, default=4, help="停载后至少采集秒数")
    parser.add_argument("--recovery", type=int, default=20, help="恢复超时秒数")
    parser.add_argument("--timeout", type=int, default=240, help="每场测量总时限，秒")
    parser.add_argument("--poll-ms", type=int, default=400, help="取证查询最短间隔")
    parser.add_argument("--ipc-rounds", type=int, default=250, help="每轮四种 CLI 查询，各执行一次")
    parser.add_argument("--ipc-interval-ms", type=int, default=100, help="IPC 每组最短周期，0 表示连续请求")
    parser.add_argument("--memory-mib", type=int, default=64, help="限定 32 到 128 MiB")
    parser.set_defaults(io_mib=32, io_threshold_us=100, threads=8, hold_ms=500, lock_mode="contention")
    args = parser.parse_args()
    if args.socket and (not args.socket.is_absolute() or args.mode != "installed"):
        parser.error("--socket 只适用于安装版且须使用绝对路径")
    args.socket = args.socket or service.SOCKET
    args.service_identity = None
    args.build = args.build.resolve()
    args.output = args.output.resolve()
    args.cases = args.cases or (["idle", "ipc"] if args.mode == "smoke" else list(CASES))
    if args.mode == "installed" and any(getattr(args, key) is not None for key in OVERRIDES):
        parser.error("安装模式不允许改写服务配置")
    for key, low, high in (("cpu_ms", 1, 60000), ("memory_ms", 100, 60000),
                           ("window_ms", 1, 60000), ("queue_capacity", 1, 65536)):
        value = getattr(args, key)
        if value is not None and not low <= value <= high:
            parser.error(f"{key} 超出范围 {low}..{high}")
    if "churn" in args.cases and (args.mode != "isolated" or args.duration > 30):
        parser.error("短进程专项需使用 isolated 模式且时长不超过 30 秒")
    if args.kernel_metrics and args.mode == "smoke":
        parser.error("smoke 不加载内核探针")
    if args.mode == "smoke" and set(args.cases) - {"idle", "memory", "ipc"}:
        parser.error("免特权冒烟仅支持 idle、memory、ipc")
    if args.mode != "smoke" and os.geteuid() != 0:
        parser.error("BPF 实测需要 sudo，可先用 --mode smoke 验证采集链路")
    if not (1 <= args.repeat <= 30 and 3 <= args.duration <= 60 and 32 <= args.memory_mib <= 128
            and 1 <= args.warmup <= 60 and 1 <= args.cooldown < args.recovery <= 120
            and 5 <= args.timeout <= 3600 and 100 <= args.poll_ms <= 2000
            and 1 <= args.ipc_rounds <= 5000 and 0 <= args.ipc_interval_ms <= 1000
            and len(args.cases) == len(set(args.cases))):
        parser.error("重复场景或时间、负载参数越界")
    return args


def ensure_isolated():
    """开测前检查已有服务和独立进程。枚举期间进程自然退出不影响后续检查。"""
    require(not service.SOCKET.exists(), "已有服务 Socket，请使用 installed")
    for path in Path("/proc").glob("[0-9]*/comm"):
        try:
            require(path.read_text(errors="replace").strip() != "kylinrcad", "已有 daemon，请使用 installed")
        except (FileNotFoundError, ProcessLookupError):
            continue


def timed_out(signum, frame):
    """场景时限独立于单次 CLI 超时。中断整轮查询，让上下文管理器回收本轮资源。"""
    raise RuntimeError("基准场景超过总时限")


def main():
    """按轮执行矩阵，分开报告跳过与失败。输出目录不可覆盖，复跑使用新的时间戳目录。"""
    args = parse_args()
    args.output.mkdir(mode=0o700, parents=True)
    print(f"验证记录 {args.output}", flush=True)
    result = dict(mode=args.mode, started_utc=utc_now(), cases=[], passed=False, complete=False)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, timed_out)
    try:
        env = environment(args, args.output)
        result["target_sha"] = env["target_sha"]
        result["platform"] = f"{env['arch']} / {env['kernel']}"
        command = [sys.executable, "-B", str(Path(__file__).resolve()), "--mode", args.mode,
                   "--build", str(args.build), "--target-sha", args.target_sha, "--cases", *args.cases]
        for key in ("duration", "repeat", "warmup", "cooldown", "recovery", "timeout", "poll_ms",
                    "ipc_rounds", "ipc_interval_ms", "memory_mib", *OVERRIDES):
            if getattr(args, key) is None:
                continue
            command.extend(["--" + key.replace("_", "-"), str(getattr(args, key))])
        if args.kernel_metrics:
            command.append("--kernel-metrics")
        if args.mode == "installed":
            command.extend(["--socket", str(args.socket)])
        result["replay"] = shlex.join(command) + ' --output ' + shlex.quote(str(args.output)) + '-$(date +%s%N)'
        if args.mode != "smoke":
            result["replay"] = "sudo " + result["replay"]
        (args.output / "rerun.sh").write_text(result["replay"] + "\n")
        enabled = ("cpu", "syscall", "memory") if env["build_mode"] == "core" else MODULES
        if args.mode == "smoke":
            enabled = ("memory",)
        for iteration in range(1, args.repeat + 1):
            for name in args.cases:
                case = run_case(args, args.output / f"{iteration:02}-{name}", name, enabled)
                result["cases"].append(case)
                print(case["directory"], case["outcome"], case.get("reason", ""), flush=True)
                write_table(args.output, result)
                save(args.output / "results.json", result)
                cleanup = case["cleanup"]
                clean = (cleanup.get("service_unchanged") or
                         (cleanup.get("socket_removed") and cleanup.get("daemon_exit") == 0))
                if case.get("interrupted") or (case["outcome"] == "failed" and not
                        (clean and ("image" not in case["target"] or cleanup.get("image_removed")))):
                    return 1
        result["passed"] = all(c["outcome"] == "passed" for c in result["cases"])
        result["complete"] = result["passed"] and args.mode != "smoke" and set(CASES) <= set(args.cases)
        if any(c["outcome"] == "failed" for c in result["cases"]):
            return 1
        return 0 if result["passed"] else 2
    except (Exception, KeyboardInterrupt) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        print(result["error"], file=sys.stderr)
        return 1
    finally:
        result["ended_utc"] = utc_now()
        save(args.output / "results.json", result)
        write_table(args.output, result)


if __name__ == "__main__":
    raise SystemExit(main())
