"""用两版正式 Socket 服务和相同的 8 MiB 快照隔离发送成本。"""

import argparse
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import tempfile
import time

from check_ipc import percentile
from validation_common import require, stop_monitor


def measure(build, path):
    """启动一份测试服务，预热后定频查询。逐字节核对响应，返回服务端资源差值和客户端耗时。"""
    process = subprocess.Popen([build / "kylinrca_daemon_fixture", path], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, text=True)
    try:
        require(process.stdout.readline() == "ready\n", "测试服务启动失败")
        process.stdin.write("large\n")
        process.stdin.flush()
        require(process.stdout.readline() == "published\n", "大快照发布失败")
        proc = Path("/proc") / str(process.pid)
        expected = b'{"ok":true,"command":"report","data":{"payload":"' + b"x" * (8 << 20) + b'"}}\n'
        delays, rss = [], []
        for i in range(105):
            if i == 5:
                ticks = sum(map(int, (proc / "stat").read_text().split()[13:15]))
                start = time.monotonic_ns()
            if i >= 5:
                target = start + (i - 5) * 50_000_000
                time.sleep(max(0, (target - time.monotonic_ns()) / 1e9))
            begin = time.monotonic_ns()
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(2)
                client.connect(str(path))
                client.sendall(b"report\n")
                with client.makefile("rb") as stream:
                    data = stream.read()
            elapsed = (time.monotonic_ns() - begin) / 1e6
            require(data == expected, "报告截断或内容不符")
            if i >= 5:
                delays.append(elapsed)
                rss.append(int((proc / "statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") // 1024)
        cpu = sum(map(int, (proc / "stat").read_text().split()[13:15])) - ticks
        seconds = (time.monotonic_ns() - start) / 1e9
        return dict(bytes=len(data), seconds=seconds, cpu_percent=100 * cpu / os.sysconf("SC_CLK_TCK") / seconds,
                    rss_kib=statistics.mean(rss), peak_kib=max(rss), latency_ms=delays,
                    **{f"p{n}_ms": percentile(sorted(delays), n) for n in (50, 95, 99)})
    finally:
        stop_monitor(process)


def main():
    """交错运行新旧服务三轮，保存每次延迟和分轮结果。已有输出文件不覆盖。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("before", "after", "output"):
        parser.add_argument(key, type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory, args.output.open("x") as out:
        for i in range(3):
            for label in (("before", "after") if i != 1 else ("after", "before")):
                row = measure(getattr(args, label), Path(directory) / "daemon.sock")
                print(json.dumps(dict(version=label, **row)), file=out, flush=True)


if __name__ == "__main__":
    main()
