"""在唯一的临时 systemd 单元和 journal 命名空间验证重启、采样和轮转，不操作正式服务。"""

import argparse
import base64
import json
import os
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from validation_common import query, require, run, save

ROOT = Path(__file__).resolve().parents[1]


def sample(unit, directory, window, interval, resource):
    """由日志专项按给定周期重启临时服务，返回前四个整窗的采样证据。漏窗、少采或周期偏离均失败。"""
    sock = directory / "daemon.sock"
    (directory / "memory.conf").write_text(f"sample_interval_ms={interval}\n")
    (directory / "daemon.conf").write_text(
        f"socket_path={sock}\nlog_level=debug\nwindow_ms={window}\nresource_interval_ms={resource}\n"
        "enable_cpu=false\nenable_io=false\nenable_syscall=false\nenable_lock=false\nenable_memory=true\n")
    run(["systemctl", "restart", unit])
    deadline = time.monotonic() + 6
    while not sock.exists():
        require(time.monotonic() < deadline, "服务重启后未创建 Socket")
        time.sleep(.05)
    frames = []
    while time.monotonic() < deadline:
        status = query(sock, "status")["data"]
        if status["completed_windows"] > len(frames):
            # 统一快照只在封窗后发布。测试周期均整除，用实际样本数和时间跨度核实每窗采样周期。
            report = query(sock, "report")["data"]
            require(report["completed_windows"] == len(frames) + 1 and report["window_complete"],
                    "未连续读到前四个完整窗口")
            sample = report["memory"]
            require(sample and sample["sample_count"] == window // interval, "Memory 窗内样本数异常")
            # 首样没有前一读数，首窗的 N 个样本只覆盖 N-1 个采样间隔。
            gaps = sample["sample_count"] - int(not frames)
            period = (sample["sample_end_ns"] - sample["sample_start_ns"]) / gaps / 1e6
            require(interval * .9 <= period <= interval * 1.25, "Memory 周期异常")
            frames.append(dict(window=report["completed_windows"], samples=sample["sample_count"],
                               start_ns=sample["sample_start_ns"], end_ns=sample["sample_end_ns"], period_ms=period))
            if len(frames) == 4:
                break
        time.sleep(.04)
    require(len(frames) == 4 and status["completed_windows"] == 4, "缺少样本或公共窗口")
    period = statistics.median(frame["period_ms"] for frame in frames)
    elapsed = (status["updated_ns"] - status["started_ns"]) / 1e6
    require(status["window_ms"] == window and 3.9 * window <= elapsed <= 4.7 * window, "公共周期异常")
    return dict(pid=status["pid"], window_ms=window, four_windows_ms=elapsed, sample_interval_ms=interval,
                median_ms=period, resource_interval_ms=resource, observations=frames)


def rotate(namespace, journal):
    """向测试 journal 写入带序号的不可压缩行，验证早期记录淘汰、末尾记录保留以及轮转后仍能读取新日志。"""
    writer = ["systemd-cat", "--namespace=" + namespace, "-t", namespace]
    # 总量约 96 MiB，超过生产策略 64 MiB，行数低于默认突发限制。
    with subprocess.Popen(writer, stdin=subprocess.PIPE) as process:
        for number in range(6144):
            process.stdin.write(f"seq={number} ".encode() + base64.b64encode(os.urandom(12288)) + b"\n")
        process.stdin.write(b"after-rotation\n")
        process.stdin.close()
        require(process.wait(timeout=30) == 0, "发送测试日志失败")
    for _ in range(50):
        if "after-rotation" in run([*journal, "-t", namespace, "-n", "1"]):
            break
        time.sleep(.1)
    else:
        raise TimeoutError("未读到轮转后的标记")
    run([*journal, "--sync"])
    first = last = None
    marker = False
    count = 0
    with subprocess.Popen([*journal, "-t", namespace, "-o", "cat"], stdout=subprocess.PIPE) as reader:
        for line in reader.stdout:
            if line == b"after-rotation\n":
                marker = True
            if line.startswith(b"seq="):
                number = int(line.split(b" ", 1)[0][4:])
                if first is None:
                    first = number
                require(number == first + count, "保留区间内日志不连续")
                last = number
                count += 1
        require(reader.wait(timeout=10) == 0, "读取 journal 失败")
    require(first is not None and first > 0 and last == 6143 and marker, f"日志留存范围异常 {first}..{last}，末条标记 {marker}")
    return dict(first=first, last=last, retained=count, usage=run([*journal, "--disk-usage"]))


def check_unwritable(namespace, output):
    """以临时单元分别打开不可写的标准流，核对 systemd 对应的启动阶段和退出码，保留目标路径。"""
    failures = {}
    for stream, stage in (("StandardOutput", "209/STDOUT"), ("StandardError", "222/STDERR")):
        target = f"/proc/{namespace}.{stream}"
        result = subprocess.run(["systemd-run", "--wait", "--collect", "--unit", namespace + stream,
                                 "-p", f"{stream}=append:{target}", "/usr/bin/true"],
                                text=True, capture_output=True, timeout=10)
        failures[target] = result.stdout + result.stderr
        save(output / "unwritable.json", failures)
        require(result.returncode != 0 and stage in failures[target], f"{target} 未报告 {stage}")


def validate(build, directory, output):
    """主入口传入构建目录、独占临时目录和证据目录。复用生产日志策略，退出时只回收本次创建的单元及日志。"""
    namespace = directory.name
    unit = namespace + ".service"
    server = f"systemd-journald@{namespace}.service"
    policy = Path("/run/systemd") / f"journald@{namespace}.conf"
    journal = ["journalctl", "--namespace=" + namespace, "--no-pager"]
    reports = output / "diagnoses.ndjson"
    with policy.open("xb") as dest:
        dest.write((ROOT / "packaging/journald@kylinrca.conf").read_bytes())
    try:
        # 用临时单元复用服务的标准流设置，首次启动使用故意写错的配置，检查错误定位及修复重启。
        config = directory / "daemon.conf"
        config.write_text("resource_interval_ms=999\n")
        (directory / "memory.conf").touch()
        run(["systemd-run", "--unit=" + unit, "-p", "LogNamespace=" + namespace,
             "-p", "StandardError=journal", "-p", f"StandardOutput=append:{reports}",
             build / "kylinrcad", "--config", config, "--memory-config", directory / "memory.conf"])
        for _ in range(80):
            if "resource_interval_ms" in run([*journal, "-u", unit, "-n", "6"]):
                break
            time.sleep(.05)
        error = run([*journal, "-u", unit, "-n", "6"])
        require(str(config) in error and "resource_interval_ms" in error and
                run(["systemctl", "show", "-p", "ExecMainStatus", "--value", unit]) == "2", error)
        results = [sample(unit, directory, *values) for values in
                   ((400, 100, 1000), (600, 100, 1000), (600, 200, 1000), (600, 200, 3000))]
        logs = run([*journal, "-u", unit])
        (output / "runtime.log").write_text(logs + "\n")
        require(len({row["pid"] for row in results}) == 4 and "resource_interval_ms=3000" in logs,
                "重启或资源配置读取失败")
        save(output / "periods.json", results)
        check_unwritable(namespace, output)
        save(output / "rotation.json", rotate(namespace, journal))
        run(["systemctl", "restart", unit])
        for _ in range(50):
            latest = run([*journal, "-u", unit, "-n", "2"])
            if "[daemon] Ready" in latest:
                break
            time.sleep(.1)
        require("[daemon] Ready" in latest, "轮转后未收到服务日志")
        (output / "after.log").write_text(latest + "\n")
        run(["systemctl", "stop", unit])
        lines = reports.read_text().splitlines()
        require(lines and all(json.loads(line)["type"] == "daemon_report" for line in lines), "诊断流混入日志")
        print(f"PASS {len(lines)} 行诊断，周期与日志证据见 {output}")
    finally:
        subprocess.run(["systemctl", "stop", unit], capture_output=True)
        subprocess.run(["systemctl", "reset-failed", unit], capture_output=True)
        policy.unlink()
        run(["systemctl", "stop", server, f"systemd-journald@{namespace}.socket",
             f"systemd-journald-varlink@{namespace}.socket"])
        run(["systemctl", "clean", "--what=logs", "--what=runtime", server])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, default=ROOT / "build")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0, "需要 root 和 systemd")
    args.output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="krca63-", dir="/run") as tmp:
        validate(args.build.resolve(), Path(tmp), args.output.resolve())
