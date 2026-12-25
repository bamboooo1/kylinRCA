#!/usr/bin/env python3
"""#65 树莓派安装版验收。collection 对运行中的服务施加负载和查询，lifecycle 还会试装、重启并卸载。"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time

import service
from check_ipc import check_status, check_top
from check_shutdown import check_program_release, check_shutdown_sequence, process_resources
from pi_scenarios import CPU_WORKLOAD, SYSCALL_FAILURE_WORKLOAD, interrupted, observe, utc_now
from validation_common import (MODULES, QueryLog, check_report_pair, parse_markdown_report,
                               read_daemon_reports, require, run, save, stop_monitor, write_case_config)

ROOT = Path("/")
DAEMON = ROOT / "usr/local/sbin/kylinrcad"
CLIENT = ROOT / "usr/local/bin/kylinrca_client"
SOCKET = ROOT / "run/kylinrca/kylinrca.sock"
COMMON = ROOT / service.CONFIG / "kylinrca.conf"
PROBES = ROOT / service.BPF
REPORTS = ROOT / service.REPORTS / "diagnoses.ndjson"
RESOURCES = ROOT / service.REPORTS / "resources.ndjson"


def unit_state():
    """读取一次 systemd 属性快照，保留调用 ID，防止快速重启后误把两代数据拼在一起。"""
    props = "LoadState,ActiveState,MainPID,NRestarts,InvocationID,Result,ExecMainStatus,FragmentPath"
    text = run(["systemctl", "show", service.UNIT, "--no-pager", "-p", props])
    return dict(line.split("=", 1) for line in text.splitlines())


def check_identity(state, status, instance=None):
    """每次取证都要求 CLI 和 systemd 对应同一个运行实例。重启计数或单调启动时间变化立即失败。"""
    check_status(status, instance["baseline"] if instance else None, {})
    require(state["ActiveState"] == "active" and state["InvocationID"]
            and int(state["MainPID"]) == status["pid"] > 0, "MainPID 与服务 Socket 身份不符")
    identity = dict(pid=status["pid"], started_ns=status["started_ns"], invocation=state["InvocationID"],
                    restarts=int(state["NRestarts"]))
    if instance is not None:
        require(all(instance[k] == v for k, v in identity.items()), "实采期间服务被替换或重启")
    return identity


def cli(sock, command, queries, *, client=None, **metadata):
    """默认使用安装版 CLI，基准测试可指定候选客户端。记录阶段和接收时间后再检查错误响应。"""
    reply = json.loads(run([client or CLIENT, "--socket", sock, command]))
    queries.write(reply, monotonic_ns=time.monotonic_ns(), **metadata)
    require(reply["ok"] and reply["command"] == command, f"CLI 查询失败 {command}")
    return reply["data"]


def running_instance(sock, queries, expected=None):
    """等待首窗，核实实际执行文件、探针目录和启用模块。启动超时或配置未生效时拒绝施加负载。"""
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        state = unit_state()
        require(state["ActiveState"] in ("active", "activating"), f"服务未运行 {state}")
        if state["ActiveState"] == "active" and sock.is_socket():
            status = cli(sock, "status", queries)
            identity = check_identity(state, status)
            if status["completed_windows"]:
                break
        time.sleep(.2)
    else:
        raise TimeoutError("等待安装版服务首窗超时")
    pid = identity["pid"]
    proc = Path("/proc") / str(pid)
    argv = (proc / "cmdline").read_bytes().decode().rstrip("\0").split("\0")
    require((proc / "exe").samefile(DAEMON) and argv[argv.index("--bpf-dir") + 1] == str(PROBES)
            and argv[argv.index("--config") + 1] == str(COMMON), "进程未使用安装版程序、配置或探针目录")
    require(status["modules"]["cpu"] and status["modules"]["syscall"], "请同时启用 CPU 和 Syscall")
    if expected is not None:
        require(status["window_ms"] == expected["window_ms"] and status["modules"] == expected["modules"],
                "窗口周期或模块开关未按配置生效")
        require(identity["restarts"] == 0, "服务曾意外自动重启")
    before = process_resources(pid)
    require(before["programs"], "未找到本服务的 BPF 程序")
    return dict(**identity, **before, socket=str(sock), argv=argv, systemd=state, baseline=status)


def record_window(frame, result):
    """只接受同一快照的 CLI 证据。记录负载窗口，停载后须另有完整有效窗证明热点与告警消退。"""
    status, top, report = (frame[key] for key in ("status", "top", "report"))
    if len({row["snapshot_id"] for row in frame.values()}) != 1:
        return False
    check_top(top, status)
    require(report["syscall"]["since_ns"] == status["started_ns"] and not report["final"]
            and report["window_complete"] and status["window_end_ns"] == report["window_end_ns"]
            and status["window_start_ns"] == report["window_start_ns"] and top["updated_ns"] == status["window_end_ns"],
            "报告与服务实例或窗口不符")
    require(not status["queue_dropped"] and not status["pending_events"]["capacity_drops"], "采集发生容量丢弃")
    if any(status["sampling"][m] != "ok" for m in ("cpu", "syscall")) or not status["cpu_scheduling_evidence_valid"]:
        return False
    workloads = result["workloads"]
    evidence = result["evidence"]
    for module, task in workloads.items():
        if module in evidence or status["processed_events"][module] <= result["baseline"][module]:
            continue
        start = status["window_start_ns"]
        end = status["window_end_ns"]
        if end <= task["started_ns"] or start >= task.get("stopped_ns", end):
            continue
        stats, diagnosis = observe(module, frame, task, None)
        if not stats:
            continue
        if module == "cpu":
            cpu = top["cpu"]
            if cpu["sample_end_ns"] <= task["started_ns"] or cpu["sample_start_ns"] >= task.get("stopped_ns", end):
                continue
        elif (not diagnosis or stats["count"] <= stats["error_count"]
              or diagnosis["window"]["start_ns"] != start or diagnosis["window"]["end_ns"] != end):
            continue
        evidence[module] = dict(snapshot_id=status["snapshot_id"], start_ns=start, end_ns=end,
                                stats=stats, diagnosis=diagnosis)
    if len(evidence) != 2 or any("stopped_ns" not in task for task in workloads.values()):
        return False
    if min(status["window_start_ns"], top["cpu"]["sample_start_ns"]) < max(
            task["stopped_ns"] for task in workloads.values()):
        return False
    if any(row["pid"] == workloads["cpu"]["pid"] for row in top["cpu"]["items"]):
        return False
    if any(d["target"].get("pid") in (workloads["cpu"]["pid"], workloads["syscall"]["pid"])
           for d in report["diagnoses"]):
        return False
    result["recovery"] = status
    return True


def collect(instance, output, queries, duration, result):
    """并行运行两个单线程轻量负载。只对本轮子进程做清理，采集失败也保留 PID、退出码与时间线。"""
    sock = instance["socket"]
    baseline = cli(sock, "status", queries)
    check_identity(unit_state(), baseline, instance)
    result.update(baseline=baseline["processed_events"], workloads={}, evidence={})
    children = {}
    try:
        for module, code in (("cpu", CPU_WORKLOAD), ("syscall", SYSCALL_FAILURE_WORKLOAD)):
            task = dict(started_ns=time.monotonic_ns(), started_utc=utc_now(), duration_s=duration)
            result["workloads"][module] = task
            with (output / f"{module}.log").open("w") as log:
                child = subprocess.Popen([sys.executable, "-c", code, str(duration)], stdout=log, stderr=log)
            children[module] = child
            task.update(pid=child.pid, tids=[child.pid])
        deadline = time.monotonic() + duration + 30
        previous = baseline["snapshot_id"]
        while time.monotonic() < deadline:
            for module, child in children.items():
                task = result["workloads"][module]
                if child.poll() is not None and "stopped_ns" not in task:
                    task.update(stopped_ns=time.monotonic_ns(), stopped_utc=utc_now(), exit_code=child.returncode)
                    require(child.returncode == 0, f"{module} 负载失败，见 {module}.log")
            time.sleep(.2)
            status = cli(sock, "status", queries)
            check_identity(unit_state(), status, instance)
            require(status["snapshot_id"] >= previous, "快照序号回退")
            if status["snapshot_id"] == previous:
                continue
            previous = status["snapshot_id"]
            frame = dict(status=status, top=cli(sock, "top", queries), report=cli(sock, "report", queries))
            if record_window(frame, result):
                markdown = run([CLIENT, "--socket", sock, "report", "--format", "markdown"])
                (output / "report.md").write_text(markdown + "\n")
                if check_report_pair(frame["report"], parse_markdown_report(markdown)):
                    check_identity(unit_state(), cli(sock, "status", queries), instance)
                    return
        raise TimeoutError("缺少同窗 CPU、Syscall 证据或停载恢复，见 cli-queries.jsonl")
    finally:
        for module, child in children.items():
            stop_monitor(child)
            task = result["workloads"][module]
            if "stopped_ns" not in task:
                task.update(stopped_ns=time.monotonic_ns(), stopped_utc=utc_now(), exit_code=child.returncode)
        result["workloads_reaped"] = all(c.returncode is not None for c in children.values())


def archive_config(output):
    """保存安装版使用的全部配置，返回原始字节以便逐项验证重复安装和卸载保留策略。"""
    output.mkdir()
    saved = {}
    for name in ("kylinrca", *service.MODULES):
        path = COMMON.parent / f"{name}.conf"
        saved[path] = path.read_bytes()
        (output / path.name).write_bytes(saved[path])
    return saved


def log_cursor(path):
    """记录追加文件原来的身份和长度，避免历史报告混进本轮。"""
    if not path.exists():
        return None, 0
    info = path.stat()
    return info.st_ino, info.st_size


def copy_appended(path, cursor, dest):
    """停机后按时间顺序提取本轮追加的内容。遇到诊断轮转时回溯到最初的 inode。"""
    inode, offset = cursor
    parts = [path]
    while inode is not None and parts[-1].stat().st_ino != inode:
        parts.append(path.with_name(f"{path.name}.{len(parts)}"))
    with dest.open("wb") as out:
        for part in reversed(parts):
            with part.open("rb") as stream:
                stream.seek(offset)
                shutil.copyfileobj(stream, out)
            offset = 0


def check_outputs(output, instances):
    """按服务启动时间区分两代报告，逐代核对唯一尾窗和资源样本，拒绝串入其他实例。"""
    reports = read_daemon_reports(output / REPORTS.name)
    require(all(row["syscall"] for row in reports), "安装版报告缺少 Syscall 实例信息")
    samples = [json.loads(line) for line in (output / RESOURCES.name).read_text().splitlines()]
    for instance in instances:
        start = instance["started_ns"]
        rows = [row for row in reports if row["syscall"]["since_ns"] == start]
        check_shutdown_sequence(rows)
        group = [row for row in samples if row["started_ns"] == start and row["pid"] == instance["pid"]]
        require(group and any(row["rss_kib"] and row["threads"] and row["fd_count"] for row in group),
                "缺少本实例有效的资源样本")
        instance.update(reports=len(rows), final_reports=1, resource_samples=len(group))
    require(sum(i["reports"] for i in instances) == len(reports)
            and sum(i["resource_samples"] for i in instances) == len(samples), "混入其他实例的报告或资源样本")


def end_instance(action, instance, output):
    """停止或重启前复核身份，随后核对单元时限、旧线程、内核程序及本次调用的 journal。"""
    state = unit_state()
    check_identity(state, instance["baseline"], instance)
    start = time.monotonic_ns()
    instance.update(action=action, trigger_ns=start)
    run(["systemctl", action, service.UNIT])
    instance["elapsed_ms"] = (time.monotonic_ns() - start) / 1e6
    after = unit_state()
    instance["after"] = after
    require(instance["elapsed_ms"] < 15000, f"{action} 超过 15 秒")
    require(not any(Path(f"/proc/{tid}").exists() for tid in instance["threads"]), "旧服务线程残留")
    check_program_release(instance["programs"])
    instance["programs_released"] = True
    if action == "stop":
        require(after["ActiveState"] == "inactive" and after["MainPID"] == "0" and not SOCKET.exists()
                and after["Result"] == "success" and after["ExecMainStatus"] == "0", "停止异常或 Socket 残留")
    logs = run(["journalctl", "--namespace=kylinrca", "--no-pager",
                "_SYSTEMD_INVOCATION_ID=" + instance["invocation"]])
    (output / f"{action}.log").write_text(logs + "\n")
    require("[daemon] Ready" in logs and logs.count("[daemon] Stopping") == 1, "本次服务日志缺少就绪或停机记录")


@contextmanager
def installation(build, output, result):
    """只接管本轮从空机安装的单元。退出时先停止，再恢复临时配置、卸载，并确认保留项。"""
    manifest = ROOT / service.MANIFEST
    require(not os.path.lexists(manifest) and unit_state()["LoadState"] == "not-found"
            and not os.path.lexists(SOCKET), "已有安装、单元或 Socket，拒绝接管。可对运行中服务用 collection")
    require(not COMMON.is_symlink() and not RESOURCES.is_symlink()
            and (not RESOURCES.exists() or RESOURCES.is_file()), "公共配置或资源文件路径异常")
    try:
        service.manage(ROOT, build)
    except (Exception, KeyboardInterrupt):
        # 安装器写完清单后才通知 systemd，若通知失败，清理已经发布的文件。
        if manifest.is_file() and not manifest.is_symlink():
            service.manage(ROOT, None)
        raise
    original = None
    try:
        original = archive_config(output / "original")
        registered = manifest.read_text().splitlines()
        (output / "installed.txt").write_text(manifest.read_text())
        core = str(service.BPF / "lock.bpf.o") not in registered
        managed = service.files(build, core)
        require(set(registered) == set(map(str, managed)), "安装清单与构建模式不符")
        result["build_mode"] = "core" if core else "full"
        result["probes"] = [str(ROOT / p) for p in managed if p.parent == service.BPF]
        result["checksums"] = run(["sha256sum", DAEMON, CLIENT, *result["probes"]]).splitlines()
        yield ("cpu", "syscall", "memory") if core else MODULES
    except (Exception, KeyboardInterrupt):
        # 服务可能尚未到达首窗，仍要保留本次启动失败的日志。读取失败不能阻断卸载。
        if ROOT == Path("/"):
            try:
                logs = run(["journalctl", "--namespace=kylinrca", "-u", service.UNIT,
                            "--since", result["started_utc"], "--no-pager"])
                (output / "failure.log").write_text(logs + "\n")
            except (OSError, subprocess.SubprocessError) as error:
                result["journal_error"] = str(error)
        raise
    finally:
        # 失败或中断时也不遗留本轮临时配置和进程。卸载前保存当前配置，核对安装器的保留行为。
        try:
            if unit_state()["ActiveState"] != "inactive":
                run(["systemctl", "stop", service.UNIT])
        finally:
            if original is not None:
                COMMON.write_bytes(original[COMMON])
            installed = manifest.read_text().splitlines()
            service.manage(ROOT, None)
        require(not manifest.exists() and not SOCKET.exists()
                and not any((ROOT / name).exists() for name in installed)
                and unit_state()["LoadState"] == "not-found", "卸载后仍有服务、安装文件或 Socket")
        if original is not None:
            require(all(p.read_bytes() == data for p, data in original.items()), "配置未恢复或未保留")
        result["uninstalled"] = True


def lifecycle(build, output, queries, duration, result):
    """验收安装、重复安装、配置重启、同实例实采、停止与卸载，全程只由 systemd 管理 daemon。"""
    instances = result["instances"]
    with installation(build, output, result) as enabled:
        cursors = {p: log_cursor(p) for p in (REPORTS, RESOURCES)}
        for window in (2000, 1000):
            config = output / f"window-{window}.conf"
            modules = write_case_config(config, enabled, socket_path=SOCKET, window_ms=window,
                                        enable_resource_monitor="true", resource_interval_ms=1000,
                                        resource_output_path=RESOURCES)
            COMMON.write_bytes(config.read_bytes())
            if not instances:
                saved = archive_config(output / "installed")
                service.manage(ROOT, build)
                require(all(p.read_bytes() == data for p, data in saved.items()), "重复安装覆盖了已有配置")
                result["reinstall_preserved"] = True
                run(["systemctl", "start", service.UNIT])
            else:
                end_instance("restart", instances[0], output)
            with (output / f"startup-{window}.jsonl").open("w") as stream:
                instance = running_instance(SOCKET, QueryLog(stream), dict(window_ms=window, modules=modules))
            instances.append(instance)
        require(instances[0]["pid"] != instance["pid"] and instances[0]["started_ns"] < instance["started_ns"]
                and instances[0]["invocation"] != instance["invocation"],
                "重启后实例身份未更新")
        collect(instance, output, queries, duration, result)
        end_instance("stop", instance, output)
        for path, cursor in cursors.items():
            copy_appended(path, cursor, output / path.name)
        check_outputs(output, instances)
    require(REPORTS.exists() and RESOURCES.exists(), "卸载后诊断或资源文件丢失")


def main():
    """解析验收模式，新建独立证据目录并离开源码目录。失败返回非零并保存已获得的原始证据。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", choices=("collection", "lifecycle"), default="collection")
    parser.add_argument("--build", type=Path, help="lifecycle 专用，安装本机 CMake 构建并在结束后卸载")
    parser.add_argument("--socket", type=Path, help="collection 专用，指定安装版 Socket 的绝对路径")
    parser.add_argument("--output", type=Path, help="新建的证据目录，默认在系统临时目录")
    parser.add_argument("--duration", type=int, default=8, help="轻量负载运行秒数，6 到 15")
    args = parser.parse_args()
    if args.suite == "lifecycle" and (args.build is None or args.socket):
        parser.error("lifecycle 需要 --build，使用默认 Socket")
    if args.suite == "collection" and args.build:
        parser.error("collection 只连接已安装实例，不接收 --build")
    if not 6 <= args.duration <= 15 or (args.socket and not args.socket.is_absolute()):
        parser.error("负载时长或 Socket 路径无效")
    if os.geteuid() != 0:
        parser.error("读取安装版 Socket、探针及 journal 需要 sudo")
    build = args.build.resolve() if args.build else None
    if args.output:
        output = args.output.resolve()
        output.mkdir(mode=0o700, parents=True)
    else:
        output = Path(tempfile.mkdtemp(prefix="krca65-"))
    print(f"验证记录：{output}", flush=True)
    result = dict(passed=False, suite=args.suite, instances=[], started_utc=utc_now(), arguments=sys.argv[1:])
    signal.signal(signal.SIGTERM, interrupted)
    try:
        repo = service.PROJECT
        git = ["git", "-c", f"safe.directory={repo}", "-C", repo]
        require(shutil.which("bpftool"), "缺少 bpftool")
        save(output / "environment.json", {
            "kernel": platform.release(), "architecture": platform.machine(), "user_bits": run(["getconf", "LONG_BIT"]),
            "system": Path("/etc/os-release").read_text(), "build": str(build) if build else None,
            "git_commit": run([*git, "rev-parse", "HEAD"]), "git_status": run([*git, "status", "--short"]),
            "btf": run(["sha256sum", "/sys/kernel/btf/vmlinux"]), "script": run(["sha256sum", Path(__file__).resolve()]),
            "bpftool": run(["bpftool", "version"]), "systemd": run(["systemctl", "--version"]),
            "python": platform.python_version(),
        })
        os.chdir("/")
        with (output / "cli-queries.jsonl").open("w", buffering=1) as stream:
            queries = QueryLog(stream)
            if build:
                lifecycle(build, output, queries, args.duration, result)
            else:
                archive_config(output / "installed")
                instance = running_instance(args.socket or SOCKET, queries)
                result["instances"].append(instance)
                collect(instance, output, queries, args.duration, result)
        result["passed"] = True
    except (Exception, KeyboardInterrupt) as error:
        result["error"] = f"{type(error).__name__}: {error}"
        if isinstance(error, subprocess.CalledProcessError):
            result["stderr"] = error.stderr
            if error.stderr:
                print(error.stderr, file=sys.stderr)
        print("FAIL", result["error"], file=sys.stderr)
        return 1
    finally:
        result["stopped_utc"] = utc_now()
        save(output / "results.json", result)
    print(f"PASS {args.suite}，详见 {output / 'results.json'}")
    for module, evidence in result["evidence"].items():
        print(f"{module} PID={result['workloads'][module]['pid']} snapshot={evidence['snapshot_id']}")
    print(f"恢复窗口 snapshot={result['recovery']['snapshot_id']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
