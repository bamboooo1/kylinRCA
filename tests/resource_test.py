"""用仅启用 Memory 的正式 daemon 对照资源记录、CLI、业务窗口和长周期停机。"""
import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from validation_common import read_daemon_reports, require, run, start_daemon, stop_monitor

DAEMON, CLIENT = map(Path, sys.argv[1:])


def scenario(root, enabled, interval):
    """按相同业务配置运行开关对照，检查同一进程的读数和尾窗，失败也回收进程。"""
    sock = root / "daemon.sock"
    output = root / "resources.ndjson"
    config = root / "daemon.conf"
    config.write_text(f"socket_path={sock}\nwindow_ms=200\nenable_memory=true\n"
                      "enable_syscall=false\nenable_cpu=false\nenable_lock=false\nenable_io=false\n"
                      f"enable_resource_monitor={str(enabled).lower()}\n"
                      f"resource_interval_ms={interval}\nresource_output_path={output}\n")
    # 将 Memory 扫描放在两次资源读数之间，以免在整秒统计到扫描其他进程的临时 FD。
    memory = root / "memory.conf"
    memory.write_text("sample_interval_ms=1500\n")
    process = start_daemon(DAEMON.parent, root, options=("--memory-config", memory))
    try:
        time.sleep(2.25 if interval == 1000 else .35)
        status = json.loads(run([CLIENT, "--socket", sock, "status"]))["data"]
        require(status["pid"] == process.pid and status["completed_windows"] > 0, "业务窗口未推进")
        if interval == 1000:
            require(9 <= status["completed_windows"] <= 12, "公共窗口数异常")
        require(output.exists() == enabled, "开关与文件状态不符")
        if enabled:
            rows = [json.loads(line) for line in output.read_text().splitlines()]
            require(len(rows) == (3 if interval == 1000 else 1), "资源记录周期错误")
            first, last = rows[0], rows[-1]
            require(first["enqueue_rate"] is None and first["dequeue_rate"] is None, "首样缺少队列基线")
            for row in rows:
                require(row["snapshot_ns"] <= row["published_ns"] <= row["queue_sampled_ns"]
                        <= row["monotonic_ns"], "发布或采样时钟错误")
                require(row["queue_depth"] == row["queued_ticks"] <= row["queue_peak_depth"]
                        and row["pending_depth"] == row["pending_peak"] == row["pending_dropped"] == 0
                        and row["total_enqueued"] == row["total_dequeued"] == row["queue_dropped"] == 0,
                        "Memory 和窗口 tick 混入事件计数")
            if len(rows) > 1:
                require(last["enqueue_rate"] == last["dequeue_rate"] == 0, "空闲队列速率错误")
            require(first["cpu_percent"] is None and first["cpu_percent_reason"] == "no_baseline",
                    "首次 CPU 样本必须缺少基线")
            require(last["pid"] == process.pid and last["started_ns"] == status["started_ns"], "身份错误")
            if len(rows) > 1:
                elapsed = (last["monotonic_ns"] - first["monotonic_ns"]) / 1e9
                require(1.8 < elapsed < 2.3 and last["cpu_percent"] >= 0, "CPU 或采样时间错误")
                require(last["events_per_sec"] == dict.fromkeys(("syscall", "cpu", "lock", "io"), 0),
                        "空闲窗口的消费速率应为零")
                proc = Path("/proc") / str(process.pid)
                fields = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
                fds = len(list((proc / "fd").iterdir()))
                rss = int(fields["VmRSS"].split()[0])
                require(last["threads"] == int(fields["Threads"]) and last["rss_kib"] > 0, "进程读数异常")
                require(last["fd_count"] == rows[-2]["fd_count"] == fds, "描述符泄漏或计入枚举目录")
                print("采样", last, "对照 RSS/KiB", rss, "线程", fields["Threads"], "FD", fds)
        start = time.monotonic()
        process.send_signal(signal.SIGINT if interval == 60000 else signal.SIGTERM)
        require(process.wait(timeout=5) == 0, "停机失败")
        print("监控", enabled, "周期/ms", interval, "停机/ms", round((time.monotonic() - start)*1000, 2),
              "窗口", status["completed_windows"])
        reports = read_daemon_reports(root / "daemon.json")
        if interval == 1000:
            # 公共窗口只保留本窗读数，检查全部报告，避免把最后一窗没有新样本误判为采样失败。
            samples = [row["memory"]["sample_count"] for row in reports if row["memory"]]
            require(samples == [1], "1500 ms 的 Memory 样本应只出现在一个窗口中")
        require(all("diagnoses" in row and "cpu_percent" not in row for row in reports), "诊断流被污染")
        require(sum(row["final"] for row in reports) == 1 and reports[-1]["final"], "尾窗异常")
        require(not sock.exists(), "Socket 残留")
    finally:
        stop_monitor(process)


for active, period in ((False, 1000), (True, 1000), (True, 60000)):
    with tempfile.TemporaryDirectory() as directory:
        scenario(Path(directory), active, period)
        if active and period == 60000:
            config = Path(directory) / "daemon.conf"
            config.write_text(config.read_text().replace("resources.ndjson", "missing/resources.ndjson"))
            result = subprocess.run([DAEMON, "--config", config], capture_output=True, text=True, timeout=5)
            require(result.returncode == 1 and "[resource]" in result.stderr and
                    not (Path(directory) / "daemon.sock").exists(), "启动失败后资源未清理")
