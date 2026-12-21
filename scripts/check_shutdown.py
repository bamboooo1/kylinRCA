"""用独立配置和同一个临时 Socket 验证真实 daemon 停机及立即重启。"""

import fcntl
import json
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time

from pi_scenarios import CPU_WORKLOAD, SYSCALL_WRITE_WORKLOAD
from validation_common import (MODULES, query, read_daemon_reports, require, run, save, start_daemon,
                               stop_monitor, write_case_config, write_rules)


def process_resources(pid):
    """在发信号前记录本实例的线程、描述符和程序 ID。采样临时文件可能在枚举途中关闭。"""
    root = Path(f"/proc/{pid}")
    tasks = sorted(int(path.name) for path in (root / "task").iterdir())
    files = list((root / "fdinfo").iterdir())
    programs = set()
    for file in files:
        try:
            lines = file.read_text().splitlines()
        except FileNotFoundError:
            continue
        for line in lines:
            if line.startswith("prog_id:"):
                programs.add(int(line.split()[1]))
    return {"threads": tasks, "fd_count": len(files), "programs": sorted(programs)}


def check_program_release(programs):
    """按本实例持有的程序 ID 检查内核回收，允许异步释放，其他进程的同名程序不参与判定。"""
    deadline = time.monotonic() + 3
    while True:
        live = json.loads(run(["bpftool", "-j", "prog", "show"]))
        remaining = set(programs).intersection(entry["id"] for entry in live)
        if not remaining:
            return
        require(time.monotonic() < deadline, f"BPF 程序未释放 {sorted(remaining)}")
        time.sleep(.1)


def check_collision(build, directory, path, owner):
    """用同一配置启动第二个实例，要求失败原因指向原路径，原文件或原服务仍可用。"""
    original = path.stat()
    result = subprocess.run([build / "kylinrcad", "--config", directory / "daemon.conf"],
                            capture_output=True, text=True, timeout=10)
    (directory / "collision.log").write_text(result.stderr)
    require(result.returncode == 1 and "[socket]" in result.stderr and str(path) in result.stderr,
            f"启动未按预期在 Socket 阶段失败，见 {directory / 'collision.log'}")
    current = path.stat()
    require((current.st_dev, current.st_ino) == (original.st_dev, original.st_ino), "冲突路径被替换")
    if owner is None:
        require(path.read_text() == "keep", "原文件被改写")
    else:
        require(query(path, "status")["data"]["pid"] == owner, "原服务已不可用")
    return result.returncode


def wait_for_load(path, baseline, writer_pid):
    """等到两个模块相对启动快照都有新增事件，并确认本轮写入进程已经进入累计报告。"""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        status = query(path, "status")["data"]
        if all(status["processed_events"][key] > baseline["processed_events"][key] for key in ("cpu", "syscall")):
            report = query(path, "report")["data"]
            if any(p["pid"] == writer_pid for p in report["syscall"]["processes"]):
                return status
        time.sleep(.05)
    raise RuntimeError("未观察到本轮负载的 Syscall 和 CPU 事件")


def hold_client(path, mode):
    """半条命令等到服务端接入，慢读只窥看响应首字节。保持连接到 daemon 退出。"""
    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        client.settimeout(3)
        client.connect(str(path))
        if mode == "slow":
            client.sendall(b"report\n")
            require(client.recv(1, socket.MSG_PEEK), "未收到报告首字节")
        else:
            client.sendall(b"sta")
            deadline = time.monotonic() + .8
            while True:
                endpoints = Path("/proc/net/unix").read_text().splitlines()
                if sum(line.endswith(" " + str(path)) for line in endpoints) >= 2:
                    break
                require(time.monotonic() < deadline, "半条命令尚未被接待")
                time.sleep(.005)
        return client
    except BaseException:
        client.close()
        raise


def stop_daemon(daemon, directory, sig, result):
    """按单调时间记录首次请求到子进程退出的耗时。重复场景在收尾时追加同种及另一种信号。"""
    started = time.monotonic_ns()
    result["trigger_ns"] = started
    daemon.send_signal(sig)
    if result["mode"] == "repeat":
        # 看到主线程已离开采集循环后再发送，避免只验证内核合并相同的待处理信号。
        while "[daemon] Stopping" not in (directory / "daemon.log").read_text():
            require(daemon.poll() is None and time.monotonic_ns() - started < 2_000_000_000,
                    "未观察到停机开始")
            time.sleep(.001)
        for extra in (sig, signal.SIGTERM if sig == signal.SIGINT else signal.SIGINT):
            require(daemon.poll() is None, "额外信号未赶上停机阶段")
            daemon.send_signal(extra)
            result["signals"].append(extra.name)
    result["daemon_exit"] = daemon.wait(timeout=15)
    result["shutdown_ms"] = (time.monotonic_ns() - started) / 1e6
    require(result["daemon_exit"] == 0 and result["shutdown_ms"] < 15000, "退出码或停机耗时不符合要求")


def check_shutdown_sequence(rows):
    """核对同一实例的快照和完整窗计数，拒绝丢事件、重复结算或遗漏尾窗的验收记录。"""
    require(sum(row["final"] for row in rows) == 1 and rows[-1]["final"], "缺少唯一的末行最终报告")
    for index, row in enumerate(rows, 1):
        require(row["snapshot_id"] == index and row["completed_windows"] == index - int(not row["window_complete"]),
                "快照编号或完整窗口计数错误")
        require(row["window_complete"] or row["final"], "完整窗前出现尾窗")
    final = rows[-1]
    require(final["queue_dropped"] == 0 and final["pending_events"]["depth"] == 0,
            "停机时有队列丢失或尚未结算的跨窗事件")


def check_shutdown_reports(directory, result):
    """停机后按输出顺序检查最终报告、目标进程和 I/O 计数，长周期空闲场景应没有真实采样。"""
    rows = read_daemon_reports(directory / "daemon.json")
    result["reports"] = len(rows)
    result["final_reports"] = sum(row["final"] for row in rows)
    check_shutdown_sequence(rows)
    final = rows[-1]
    if "workload_pids" in result:
        require(any(p["pid"] == result["workload_pids"][0] for p in final["syscall"]["processes"]),
                "最终报告缺少本轮写入进程")
    else:
        require(len(rows) == 1 and not final["window_complete"] and
                final["completed_windows"] == 0 and final["memory"] is None, "空闲退出误封窗或补采")
    if result["mode"] == "full":
        health = final["io_health"]
        require(health["received"] == health["probe"]["emitted"], "最终 I/O 事件计数不符")


def shutdown_case(build, directory, path, mode, sig):
    """单轮使用独立报告和日志。只给本轮子进程发信号，超时清理不能算作正常退出。"""
    directory.mkdir()
    loaded = mode in ("core", "full", "slow")
    full = mode == "full"
    monitor = mode in ("resource", "repeat", "full", "slow")
    output = directory.resolve() / "resources.ndjson"
    enabled = ("syscall", "cpu") if loaded else ("memory",)
    if full:
        enabled = MODULES
    modules = write_case_config(directory / "daemon.conf", enabled, socket_path=path,
                                window_ms=500 if loaded else 60000, enable_resource_monitor=str(monitor).lower(),
                                resource_interval_ms=60000, resource_output_path=output)
    write_rules(directory / "memory.conf", {"sample_interval_ms": 250 if full else 60000})
    result = {"passed": False, "mode": mode, "signals": [sig.name], "socket": str(path)}
    daemon = client = None
    workloads = []
    try:
        if mode == "idle" and sig == signal.SIGINT:
            path.write_text("keep")
            result["file_conflict_exit"] = check_collision(build, directory, path, None)
            path.unlink()
        daemon = start_daemon(build, directory, options=["--memory-config", directory / "memory.conf"])
        result["pid"] = daemon.pid
        status = query(path, "status")["data"]
        require(status["pid"] == daemon.pid and status["modules"] == modules, "启动后的身份或模块不符")
        sample = None
        if monitor:
            # 等首样落盘再发信号，避免把线程尚未启动误判成唤醒成功。
            deadline = time.monotonic() + 3
            while not output.read_bytes().endswith(b"\n"):
                require(time.monotonic() < deadline and daemon.poll() is None, "缺少资源首样")
                time.sleep(.01)
            sample = output.read_bytes()
            first = json.loads(sample)
            require(first["pid"] == daemon.pid and first["started_ns"] == status["started_ns"],
                    "采样记录与本轮实例不符")
        if mode == "idle" and sig == signal.SIGTERM:
            result["socket_conflict_exit"] = check_collision(build, directory, path, daemon.pid)
        if loaded:
            for workload in (SYSCALL_WRITE_WORKLOAD, CPU_WORKLOAD):
                workloads.append(subprocess.Popen([sys.executable, "-c", workload, "30"]))
            result["workload_pids"] = [process.pid for process in workloads]
            status = wait_for_load(path, status, workloads[0].pid)
        result["status"] = status
        result["before"] = process_resources(daemon.pid)
        require(len(result["before"]["threads"]) == 3 + int(monitor), "线程数与资源开关不符")
        programs = result["before"]["programs"]
        require(bool(programs) == loaded, "本进程 BPF 程序与模块开关不符")
        if mode in ("partial", "repeat", "slow"):
            client = hold_client(path, mode)
        require(all(p.poll() is None for p in workloads), "发信号前负载已退出")
        require(daemon.poll() is None, "发信号前 daemon 已退出")
        stop_daemon(daemon, directory, sig, result)
        result["remaining_threads"] = [tid for tid in result["before"]["threads"] if Path(f"/proc/{tid}").exists()]
        require(not result["remaining_threads"] and not path.exists(), "线程或 Socket 未清理")
        after = output.read_bytes() if output.exists() else None
        require(after == sample, "资源记录异常或停机补采")
        result["resource_samples"] = len(after.splitlines()) if after is not None else 0
        with Path(str(path) + ".lock").open("rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result["lock_released"] = True
        if client is not None:
            with client.makefile("rb") as response:
                data = response.read()
            result["client_bytes"] = len(data)
            require(bool(data) == (mode == "slow"), "停机客户端收到意外响应")
        if programs:
            check_program_release(programs)
            result["programs_released"] = True
        check_shutdown_reports(directory, result)
        result["passed"] = True
    except BaseException as error:
        result["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        if client is not None:
            client.close()
        for process in workloads:
            stop_monitor(process)
        stop_monitor(daemon)
        result["workload_exits"] = [p.returncode for p in workloads]
        result["socket_removed"] = not path.exists()
        if daemon is not None:
            result["forced_kill"] = daemon.returncode == -signal.SIGKILL
        save(directory / "results.json", result)
    return result


def run_shutdown(build, output, with_probes):
    """连续复用同一路径验证重启。普通用户跑 Memory 场景，完整实采另加核心、五模块和慢读。"""
    output.mkdir()
    path = output.resolve() / "daemon.sock"
    modes = ["idle", "resource", "partial", "repeat"]
    if with_probes:
        modes.extend(["core", "full", "slow"])
    results = {}
    for mode in modes:
        for sig in (signal.SIGINT, signal.SIGTERM):
            name = f"{mode}-{sig.name}"
            row = shutdown_case(build, output / name, path, mode, sig)
            results[name] = {key: row[key] for key in ("pid", "shutdown_ms", "final_reports", "daemon_exit",
                                                       "socket_removed", "forced_kill", "resource_samples", "passed")}
    return results
