"""用临时 daemon 验证 Pi 场景在等待 Ready 时超时或中断仍会归档并回收。"""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]
DAEMON = """#!/usr/bin/env python3
import signal
import socket
import sys
import time
from pathlib import Path

config = Path(sys.argv[2])
socket_path = Path(config.read_text().splitlines()[0].split("=", 1)[1])
listener = socket.socket(socket.AF_UNIX)
listener.bind(str(socket_path))

def stop(signum, frame):
    socket_path.unlink()
    raise SystemExit(0)

signal.signal(signal.SIGTERM, stop)
(config.parent / "waiting").touch()
while True:
    time.sleep(.05)
"""
RUNNER = """
import signal
import sys
from pathlib import Path
from types import SimpleNamespace

from pi_scenarios import interrupted, run_case, timed_out

signal.signal(signal.SIGALRM, timed_out)
signal.signal(signal.SIGTERM, interrupted)
args = SimpleNamespace(build=Path(sys.argv[1]), duration=6, timeout=float(sys.argv[3]))
try:
    case = run_case(args, Path(sys.argv[2]), ("cpu",))
except KeyboardInterrupt:
    raise SystemExit(130)
raise SystemExit(0 if case["passed"] else 1)
"""


def verify_cleanup(build, output, interrupt):
    """启动一个永远没有 Ready 的 daemon，核对失败类别、退出码和归档中的清理状态。"""
    env = {**os.environ, "PYTHONPATH": str(ROOT / "scripts")}
    runner = subprocess.Popen([sys.executable, "-c", RUNNER, str(build), str(output),
                               "12" if interrupt else "2"], env=env)
    try:
        if interrupt:
            deadline = time.monotonic() + 5
            while not (output / "waiting").exists():
                assert runner.poll() is None and time.monotonic() < deadline, "测试 daemon 未启动"
                time.sleep(.02)
            runner.terminate()
        assert runner.wait(timeout=8) == (130 if interrupt else 1)
    finally:
        if runner.poll() is None:
            runner.terminate()
            runner.wait(timeout=8)

    case = json.loads((output / "summary.json").read_text())
    assert case["outcome"] == "failed"
    assert case["error"].startswith("KeyboardInterrupt:" if interrupt else "TimeoutError:")
    assert case["socket_removed"] and case["processes_reaped"]
    assert not Path(case["socket_path"]).exists()
    assert not Path(f"/proc/{case['daemon_pid']}").exists()


def verify_probe_error(build, name, message, expected):
    """用启动失败的替身检查场景分类。已确认的能力缺失可跳过，权限或解析失败必须报错。"""
    daemon = build / "kylinrcad"
    daemon.write_text(f"#!/usr/bin/env python3\nimport sys\nsys.exit({message!r})\n")
    output = build / name
    env = {**os.environ, "PYTHONPATH": str(ROOT / "scripts")}
    result = subprocess.run([sys.executable, "-c", RUNNER, str(build), str(output), "5"],
                            env=env, timeout=8)
    case = json.loads((output / "summary.json").read_text())
    assert result.returncode == 1 and case["outcome"] == expected
    assert case["socket_removed"] and case["processes_reaped"]


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        build = Path(directory)
        daemon = build / "kylinrcad"
        daemon.write_text(DAEMON)
        daemon.chmod(0o755)
        verify_cleanup(build, build / "timeout", interrupt=False)
        verify_cleanup(build, build / "interrupt", interrupt=True)
        verify_probe_error(build, "btf", "No runtime kernel BTF for CO-RE stage=btf error=-3", "skipped")
        verify_probe_error(build, "signature", "Missing or incompatible signature: btf_trace_sched_switch", "skipped")
        verify_probe_error(build, "permission", "Cannot load BPF object: cpu.bpf.o stage=load error=-1", "failed")
        verify_probe_error(build, "parse", "Cannot read kernel BTF stage=btf error=-22", "failed")
