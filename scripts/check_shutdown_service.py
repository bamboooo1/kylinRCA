"""用独立 systemd 临时单元验证 restart 和 stop。普通用户仅开 Memory，系统级另开核心探针。"""

import argparse
import configparser
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from check_shutdown import check_program_release, check_shutdown_sequence, process_resources
from validation_common import query, read_daemon_reports, require, run, save, write_case_config


def running_instance(control, unit, sock):
    """等待本轮实例完成首窗，核对服务主进程和查询身份，返回回收前的线程及程序 ID。"""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if sock.exists():
            status = query(sock, "status")["data"]
            if status["completed_windows"]:
                pid = int(run([*control, "show", unit, "-p", "MainPID", "--value"]))
                require(pid == status["pid"], "Socket 连接到了其他实例")
                before = process_resources(pid)
                require(len(before["threads"]) == 4, "资源线程或业务线程未运行")
                return dict(pid=pid, started_ns=status["started_ns"], **before)
        time.sleep(.05)
    raise RuntimeError("未等到服务生成首窗")


def validate(build, directory):
    """按仓库服务的终止策略运行两代 daemon，逐次核对退出状态，最后校验共享的追加输出。"""
    system = os.geteuid() == 0
    scope = [] if system else ["--user"]
    control = ["systemctl", *scope]
    unit = directory.name + ".service"
    sock = directory / "daemon.sock"
    reports = directory / "diagnoses.ndjson"
    resources = directory / "resources.ndjson"
    config = directory / "daemon.conf"
    write_case_config(config, ["memory", "cpu", "syscall"] if system else ["memory"],
                      socket_path=sock, window_ms=500, enable_resource_monitor="true",
                      resource_interval_ms=60000, resource_output_path=resources)
    policy = configparser.ConfigParser()
    policy.read(Path(__file__).resolve().parents[1] / "packaging/kylinrcad.service")
    properties = []
    for key in ("Type", "StandardError", "KillSignal", "TimeoutStopSec",
                "Restart", "RestartPreventExitStatus", "RestartSec"):
        properties.extend(["-p", key + "=" + policy["Service"][key]])
    # 临时单元停止后可能立即被卸载。由 systemd 在每次回收后把原始结果留在独占目录中。
    run(["systemd-run", *scope, "--unit=" + unit, *properties,
         "-p", "WorkingDirectory=" + str(directory), "-p", f"StandardOutput=append:{reports}",
         "-p", "ExecStopPost=/bin/sh -c 'printenv SERVICE_RESULT EXIT_CODE EXIT_STATUS >> exits.log'",
         "--setenv=KYLINRCA_DIAGNOSES_PATH=" + str(reports),
         build / "kylinrcad", "--bpf-dir", build, "--config", config])
    instances = []
    try:
        for action in ("restart", "stop"):
            before = running_instance(control, unit, sock)
            require(bool(before["programs"]) == system, "探针开关与实际程序不符")
            start = time.monotonic_ns()
            run([*control, action, unit])
            elapsed = (time.monotonic_ns() - start) / 1e6
            require(elapsed < 15000, f"{action} 超过 15 秒")
            require(not any(Path(f"/proc/{tid}").exists() for tid in before["threads"]), "旧线程仍存在")
            if system:
                check_program_release(before["programs"])
            instances.append(dict(action=action, trigger_ns=start, elapsed_ms=elapsed, **before))
            require((directory / "exits.log").read_text().splitlines() == ["success", "exited", "0"] * len(instances),
                    "systemd 记录异常退出，见 exits.log")
        require(not sock.exists() and instances[0]["pid"] != instances[1]["pid"], "Socket 残留或 PID 未变")
        samples = [json.loads(line) for line in resources.read_text().splitlines()]
        require([(s["pid"], s["started_ns"]) for s in samples] ==
                [(i["pid"], i["started_ns"]) for i in instances], "资源样本未对应两轮进程")
        rows = read_daemon_reports(reports)
        finals = [i for i, row in enumerate(rows) if row["final"]]
        require(len(finals) == 2 and finals[-1] == len(rows) - 1, "两轮实例必须各有一份最终报告")
        split = finals[0] + 1
        for instance, group in zip(instances, (rows[:split], rows[split:])):
            check_shutdown_sequence(group)
            instance.update(reports=len(group), final_reports=1, daemon_exit=0)
    finally:
        if not instances or instances[-1]["action"] != "stop":
            subprocess.run([*control, "stop", unit], capture_output=True, timeout=30)
            subprocess.run([*control, "reset-failed", unit], capture_output=True, timeout=30)
        logs = run(["journalctl", *scope, "-u", unit, "--no-pager"])
        (directory / "journal.log").write_text(logs + "\n")
    require(logs.count("[daemon] Stopping") == 2 and "SIGKILL" not in logs and "timed out" not in logs,
            "停机日志不完整或有超时强杀，见 journal.log")
    return dict(unit=unit, system=system, instances=instances)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path)
    args = parser.parse_args()
    output = Path(tempfile.mkdtemp(prefix="krca61-"))
    print("验证记录：" + str(output), flush=True)
    result = validate(args.build.resolve(), output)
    save(output / "results.json", result)
    print("PASS", json.dumps(result, ensure_ascii=False))
