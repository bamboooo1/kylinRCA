"""统一 daemon 回归：复用真实分析循环，检查四模块快照、队列、配置、Socket 和客户端查询。"""

import fcntl
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest


FIXTURE = sys.argv.pop(1)
DAEMON = sys.argv.pop(1)
CLIENT = sys.argv.pop(1)
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_daemon import SYSCALL_FAILURE_WORKLOAD, QueryRecorder, check_protocol


def run_client(*args):
    """运行一次客户端并返回标准输出、标准错误和退出码。挂起时由测试超时报告失败。"""
    return subprocess.run([CLIENT, *args], text=True, capture_output=True, timeout=5)


def markdown_diagnoses(markdown):
    """从可读报告逐项取出对象和标量字段，核对两种输出的数值和类型一致。"""
    diagnoses = []
    for section in markdown.split("\n## ")[1:]:
        lines = section.splitlines()
        target = re.findall(r"`([^`]+)`", lines[2])
        start_ns, end_ns = map(int, re.findall(r"\d+", lines[3]))
        identity = (field.split("=", 1) for field in target[1:])
        evidence = re.findall(r"^\| `([^`]+)` \| `([^`]+)` \|$", section, re.MULTILINE)
        diagnoses.append({
            "type": lines[0],
            "target": {"kind": target[0], **{name: json.loads(value) for name, value in identity}},
            "window": {"start_ns": start_ns, "end_ns": end_ns},
            "confidence": lines[4].split()[-1],
            "evidence": {name: json.loads(value) for name, value in evidence},
        })
    return diagnoses


class DaemonQueryTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="kylinrca-socket-")
        self.addCleanup(self.directory.cleanup)
        self.socket_path = str(Path(self.directory.name) / "nested" / "daemon.sock")
        self.start_server()

    def start_server(self):
        """初始化及强杀后重启共用同一路径，只有正式 Socket 服务启动成功才继续查询。"""
        self.server_process = subprocess.Popen(
            [FIXTURE, self.socket_path], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        self.addCleanup(self.stop_server, self.server_process)
        self.assertEqual(self.server_process.stdout.readline(), "ready\n")

    def stop_server(self, process):
        """测试收尾时逐个回收启动过的实例和管道，超过等待时间则强杀并报告失败。"""
        if process.poll() is None:
            process.stdin.write("stop\n")
            process.stdin.flush()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            self.fail("Server did not stop while a client was idle")
        for stream in (process.stdin, process.stdout,
                       process.stderr):
            stream.close()

    def connect_client(self):
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(3)
        connection.connect(self.socket_path)
        return connection

    def receive_response(self, connection):
        chunks = []
        while chunk := connection.recv(65536):
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        raw_response = b"".join(chunks)
        self.assertTrue(raw_response.endswith(b"\n"))
        self.assertEqual(raw_response.count(b"\n"), 1)
        return json.loads(raw_response)

    def query(self, command):
        with self.connect_client() as connection:
            connection.sendall(command.encode() + b"\n")
            return self.receive_response(connection)

    def publish(self, phase):
        self.server_process.stdin.write(phase + "\n")
        self.server_process.stdin.flush()
        self.assertEqual(self.server_process.stdout.readline(), "published\n")

    def test_cli_matches_daemon_snapshot(self):
        """固定快照后分别直查 Socket 和运行客户端，逐字段核对三种输出。"""
        for phase in ("busy", "disabled"):
            self.publish(phase)
            for command in ("status", "top", "report"):
                with self.subTest(phase=phase, command=command):
                    expected = self.query(command)
                    result = run_client("--socket", self.socket_path, command)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, "")
                    self.assertEqual(json.loads(result.stdout), expected)

    def test_real_analyzer_results_and_window_scope(self):
        initial_status = self.query("status")["data"]
        self.assertEqual(initial_status["completed_windows"], 0)
        self.assertEqual(initial_status["pid"], self.server_process.pid)
        self.assertIsNone(self.query("top")["data"]["cpu"])

        self.publish("busy")
        status_response = self.query("status")
        self.assertTrue(status_response["ok"])
        self.assertEqual(status_response["command"], "status")
        self.assertEqual(status_response["data"]["processed_events"],
                         {"syscall": 14, "cpu": 0, "lock": 4, "io": 2})
        self.assertEqual(status_response["data"]["modules"],
                         {"syscall": True, "cpu": True, "lock": True, "io": True, "memory": False})
        self.assertEqual(status_response["data"]["memory"]["state"], "disabled")

        top_data = self.query("top")["data"]
        self.assertEqual(top_data["syscall"]["window_start_ns"], 2_000_000_000)
        self.assertEqual(top_data["syscall"]["window_end_ns"], 3_000_000_000)
        syscall_items = top_data["syscall"]["items"]
        self.assertEqual([entry["pid"] for entry in syscall_items], list(range(112, 102, -1)))
        self.assertEqual(syscall_items[0]["total_duration_ns"], 13_000_000)
        self.assertEqual(top_data["syscall"]["sort_by"], "total_duration_ns_desc")
        cpu_items = top_data["cpu"]["items"]
        self.assertEqual([entry["tid"] for entry in cpu_items], [201, 211, 202])
        self.assertTrue(cpu_items[0]["runtime_valid"])
        self.assertEqual(cpu_items[0]["runtime_ns"], 875_000_000)
        self.assertFalse(cpu_items[2]["runtime_valid"])
        self.assertEqual(top_data["lock"]["items"][0]["lock_addr"], "0xaaa")
        self.assertEqual(top_data["lock"]["items"][0]["total_wait_ns"], 120_000_000)

        report_data = self.query("report")["data"]
        reported_processes = report_data["syscall"]["processes"]
        self.assertIn(9999, [entry["pid"] for entry in reported_processes])
        self.assertEqual(report_data["cpu"]["system_usage_percent"], 90)
        self.assertEqual(report_data["cpu"]["thresholds"]["high_usage_threshold_percent"], 80.5)
        self.assertTrue(status_response["data"]["modules"]["io"])
        self.assertEqual(status_response["data"]["io"]["received"], 2)
        self.assertEqual(status_response["data"]["io"]["bytes"], 8192)
        self.assertEqual(status_response["data"]["io"]["probe"]["pending"], 2)
        self.assertEqual([entry["device"] for entry in top_data["io"]["items"]], ["7:1", "7:0"])
        self.assertEqual([entry["p95_duration_ns"] for entry in top_data["io"]["items"]], [30, 10])
        self.assertEqual([row["type"] for row in report_data["diagnoses"]], ["LOCK_CONTENTION"])

        self.publish("idle")
        idle_top = self.query("top")["data"]
        for module in ("syscall", "cpu", "lock", "io"):
            self.assertEqual(idle_top[module]["items"], [])
            self.assertEqual(idle_top[module]["window_end_ns"], 4_000_000_000)
        self.publish("disabled")
        self.assertIsNone(self.query("report")["data"]["syscall"])
        self.assertIsNone(self.query("top")["data"]["lock"])
        self.assertIsNone(self.query("report")["data"]["io"])
        self.assertFalse(self.query("status")["data"]["modules"]["io"])
        self.publish("missing_cpu_sample")
        self.assertEqual(self.query("status")["data"]["completed_windows"], 1)
        self.assertIsNone(self.query("top")["data"]["cpu"])
        self.assertIsNone(self.query("report")["data"]["cpu"])

    def test_tick_closes_lock_and_io_windows_without_mixing_events(self):
        for phase, window, ticks in (("tick_first_window", 0, 1),
                                     ("tick_second_window", 1, 2),
                                     ("tick_catch_up", 1, 1)):
            with self.subTest(phase=phase):
                self.publish(phase)
                status = self.query("status")["data"]
                self.assertEqual(status["completed_windows"], ticks)
                top = self.query("top")["data"]
                end_ns = (window + 2) * 1_000_000_000
                self.assertEqual(top["lock"]["window_end_ns"], end_ns)
                self.assertEqual(top["io"]["window_end_ns"], end_ns)
                self.assertEqual([item["lock_addr"] for item in top["lock"]["items"]],
                                 [hex(0xaaa + window)])
                self.assertEqual([item["dev_minor"] for item in top["io"]["items"]], [window])

    def test_memory_ticks_publish_diagnoses_with_independent_window(self):
        """独立 Memory 样本更新快照，并保留上次公共窗的热点和窗口边界。"""
        self.publish("memory_baseline")
        status = self.query("status")["data"]
        self.assertEqual(status["memory"]["state"], "waiting_for_sample")
        self.assertEqual(status["memory"]["sample"]["direct_reclaim_scanned_pages_delta"],
                         {"state": "no_baseline", "value": None})
        self.assertFalse(any(row["type"].startswith("MEMORY_")
                             for row in self.query("report")["data"]["diagnoses"]))

        self.publish("memory_alert")
        status = self.query("status")["data"]
        self.assertTrue(status["modules"]["memory"])
        self.assertEqual(status["memory"]["state"], "ok")
        self.assertEqual(status["memory"]["sample"]["oom_kills_delta"], {"state": "valid", "value": 0})
        self.assertEqual(status["updated_ns"], 3_500_000_000)
        self.assertEqual(status["completed_windows"], 2)
        result = run_client("--socket", self.socket_path, "report")
        self.assertEqual(result.returncode, 0, result.stderr)
        memory_diagnoses = [row for row in json.loads(result.stdout)["data"]["diagnoses"]
                            if row["type"].startswith("MEMORY_")]
        self.assertEqual(memory_diagnoses, [{
            "type": "MEMORY_PRESSURE", "target": {"kind": "system"},
            "window": {"start_ns": 3_250_000_000, "end_ns": 3_500_000_000},
            "confidence": "high",
            "evidence": {"mem_available_percent": 7.8, "direct_reclaim_scanned_pages_delta": 2400,
                         "direct_reclaim_scanned_pages_per_sec": 9600, "oom_kills_delta": 0},
        }])
        top = self.query("top")["data"]
        self.assertEqual(top["memory"]["items"], [
            {"pid": 110, "rss_kib": 2048}, {"pid": 120, "rss_kib": 2048}, {"pid": 130, "rss_kib": 0},
        ])
        self.assertEqual(top["syscall"]["window_end_ns"], 3_000_000_000)
        self.assertEqual(top["syscall"]["items"][0]["pid"], 112)
        for module in ("cpu", "lock", "io"):
            self.assertEqual(top[module]["window_end_ns"], 3_000_000_000)

        self.publish("memory_unavailable")
        self.assertFalse(any(row["type"].startswith("MEMORY_")
                             for row in self.query("report")["data"]["diagnoses"]))
        status = self.query("status")["data"]
        self.assertEqual(status["memory"]["state"], "unavailable")
        self.assertEqual(status["memory"]["sample"]["mem_available_kib"],
                         {"state": "read_failed", "value": None})

    def test_unified_report_matches_markdown_and_retains_trigger_evidence(self):
        """在同一个批次核对五模块诊断，并观察停止负载后保留证据与清除告警。"""
        self.publish("unified_alert")
        frame = self.query("report")["data"]
        for detail in (frame["cpu"], frame["lock"], frame["io"], *frame["io"]["devices"]):
            self.assertNotIn("diagnosis", detail)
            self.assertNotIn("diagnoses", detail)
        self.assertNotIn("summary", frame["syscall"])
        reports = {row["type"]: row for row in frame["diagnoses"]}
        self.assertEqual(set(reports), {"SYSCALL_ERROR_BURST", "CPU_RUNQUEUE_PRESSURE",
                                       "LOCK_CONTENTION", "IO_LATENCY", "MEMORY_PRESSURE"})
        self.assertEqual(self.query("status")["data"]["snapshot_id"], frame["snapshot_id"])
        self.assertEqual(self.query("top")["data"]["snapshot_id"], frame["snapshot_id"])
        self.assertEqual(reports["SYSCALL_ERROR_BURST"]["target"], {"kind": "process", "pid": 500})
        self.assertEqual(reports["SYSCALL_ERROR_BURST"]["evidence"]["error_count"], 8)
        self.assertEqual(reports["SYSCALL_ERROR_BURST"]["evidence"]["error_rate_percent"], 80)
        cpu = reports["CPU_RUNQUEUE_PRESSURE"]
        self.assertEqual(cpu["target"], {"kind": "thread", "pid": 200, "tid": 201})
        self.assertEqual(cpu["evidence"]["victim_tid"], 302)
        self.assertEqual(cpu["evidence"]["culprit_oncpu_time_ns"], 900_000_000)
        self.assertEqual(reports["LOCK_CONTENTION"]["target"],
                         {"kind": "lock", "pid": 400, "lock_addr": "0x2000123456789abc"})
        self.assertEqual(reports["IO_LATENCY"]["target"], {"kind": "device", "dev_major": 7, "dev_minor": 0})
        self.assertEqual(reports["IO_LATENCY"]["evidence"]["p95_duration_ns"], 10)
        self.assertEqual(reports["MEMORY_PRESSURE"]["target"], {"kind": "system"})
        self.assertTrue(all(row["window"] == {"start_ns": 3_000_000_000, "end_ns": 4_000_000_000}
                            for row in reports.values()))
        result = run_client("--socket", self.socket_path, "report", "--format", "markdown")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"**Snapshot ID** {frame['snapshot_id']}\n", result.stdout)
        self.assertEqual(markdown_diagnoses(result.stdout), frame["diagnoses"])
        self.assertEqual(self.query("report-markdown")["data"]["markdown"], result.stdout)
        explicit_json = run_client("--socket", self.socket_path, "--format", "json", "report")
        self.assertEqual(json.loads(explicit_json.stdout)["data"], frame)

        self.publish("unified_recovery")
        recovery = self.query("report")["data"]
        expected = frame["diagnoses"][1:]
        for row in expected:
            if row["type"] in ("IO_LATENCY", "LOCK_CONTENTION"):
                row["evidence"]["recovery_windows"] = 1
            if row["type"] == "IO_LATENCY":
                row["evidence"]["abnormal_windows"] = 0
        self.assertEqual(recovery["diagnoses"], expected)
        self.assertEqual(self.query("top")["data"]["cpu"]["items"][0]["pid"], 600)
        self.assertEqual(recovery["io"]["devices"], [])
        self.publish("unified_recovered")
        self.assertEqual(self.query("report")["data"]["diagnoses"], [])
        self.assertIn("No active diagnoses.", self.query("report-markdown")["data"]["markdown"])

    def test_unavailable_and_unknown_diagnosis(self):
        """缺失与恢复有不同 status，缺少归因证据时保留异常并标记 unknown。"""
        initial = self.query("status")["data"]
        self.assertEqual(initial["sampling"], dict.fromkeys(("syscall", "cpu", "lock", "io"), "waiting_for_sample"))
        self.assertIsNone(initial["io"]["probe"])
        self.publish("unified_unavailable")
        status = self.query("status")["data"]
        self.assertEqual(status["sampling"]["cpu"], "unavailable")
        self.assertEqual(status["sampling"]["io"], "unavailable")
        self.assertIsNone(status["cpu_scheduling_evidence_valid"])
        self.assertNotIn("CPU_RUNQUEUE_PRESSURE", {r["type"] for r in self.query("report")["data"]["diagnoses"]})
        self.publish("unified_unknown")
        status = self.query("status")["data"]
        self.assertEqual(status["sampling"]["cpu"], "ok")
        self.assertFalse(status["cpu_scheduling_evidence_valid"])
        cpu = next(row for row in self.query("report")["data"]["diagnoses"] if row["type"] == "CPU_HIGH_USAGE")
        self.assertEqual(cpu["target"], {"kind": "unknown"})
        self.assertEqual(cpu["confidence"], "low")
        self.assertFalse(cpu["evidence"]["runtime_valid"])
        self.assertNotIn("culprit_oncpu_time_ns", cpu["evidence"])
        self.assertNotIn("max_runqueue_delay_ns", cpu["evidence"])

    def test_io_top_limit_and_device_ties(self):
        self.publish("io_rank")
        io_top = self.query("top")["data"]["io"]
        self.assertEqual([item["dev_minor"] for item in io_top["items"]], [2, 5, 8, 11, 1, 4, 7, 10, 0, 3])
        self.assertEqual([item["p95_duration_ns"] for item in io_top["items"]], [30] * 4 + [20] * 4 + [10] * 2)
        self.assertEqual(self.query("status")["data"]["io"]["received"], 13)

    def test_final_tick_flushes_lock_when_io_is_disabled(self):
        self.publish("lock_tail")
        self.assertFalse(self.query("status")["data"]["modules"]["io"])
        self.assertIsNone(self.query("report")["data"]["io"])
        lock_report = self.query("report")["data"]["lock"]
        self.assertEqual(lock_report["window_end_ns"], 1_300_000_000)
        self.assertEqual(lock_report["processes"][0]["locks"][0]["wait_count"], 1)

    def test_live_validation_query_recorder(self):
        self.publish("busy")
        output_path = Path(self.directory.name) / "queries.jsonl"
        with QueryRecorder(self.socket_path, output_path) as recorder:
            deadline = time.monotonic() + 3
            while len(recorder.replies) < 6 and time.monotonic() < deadline:
                time.sleep(0.02)
        self.assertGreaterEqual(len(recorder.replies), 6)
        self.assertEqual({frame["command"] for frame in recorder.replies}, {"status", "top", "report"})
        self.assertTrue(all(json.loads(line)["response"]["ok"] for line in output_path.read_text().splitlines()))
        check_protocol(self.socket_path)

    def test_io_alert_recovery_tail_and_health(self):
        self.assertIsNone(self.query("top")["data"]["io"])
        self.assertIsNone(self.query("report")["data"]["io"])
        self.publish("io_alert")
        frame = self.query("report")["data"]
        self.assertEqual(self.query("status")["data"]["io"]["received"], 3)
        self.assertEqual([row["type"] for row in frame["diagnoses"]], ["IO_LATENCY"])
        self.assertEqual(frame["io"]["window_end_ns"], 4_000_000_000)
        self.assertNotIn("io_health", frame)
        self.publish("io_recovery")
        recovered = self.query("report")["data"]
        self.assertEqual(self.query("status")["data"]["io"]["received"], 3)
        self.assertEqual(recovered["diagnoses"], [])
        self.assertEqual(self.query("top")["data"]["io"]["items"], [])
        self.publish("io_tail")
        tail = self.query("report")["data"]
        self.assertFalse(tail["io"]["window_complete"])
        self.assertEqual(tail["io"]["window_end_ns"], 1_300_000_000)
        status = self.query("status")["data"]
        self.assertEqual(status["io"]["probe"]["pending"], 2)
        self.assertEqual(tail["io_health"], status["io"])
        self.assertEqual(status["completed_windows"], 0)

    def test_protocol_errors_fragmentation_and_disconnect(self):
        for command in ("", "unknown", "status extra", "status\r"):
            self.assertEqual(self.query(command), {"ok": False, "error": "unknown_command"})
        self.assertEqual(self.query("x" * 64), {"ok": False, "error": "request_too_long"})

        with self.connect_client() as connection:
            connection.sendall(b"sta")
            self.publish("busy")
            connection.sendall(b"tus\n")
            connection.shutdown(socket.SHUT_WR)
            self.assertEqual(self.receive_response(connection)["data"]["completed_windows"], 2)
        for partial_request in (b"", b"rep", b"report\n"):
            with self.connect_client() as connection:
                connection.sendall(partial_request)
        self.assertTrue(self.query("status")["ok"])

    def test_slow_clients_do_not_lock_snapshot_publication(self):
        """大快照可被客户端分段读完，慢客户端也不会阻止分析线程发布下一份快照。"""
        self.publish("large")
        with self.connect_client() as connection:
            connection.sendall(b"report\n")
            response = self.receive_response(connection)
            self.assertEqual(len(response["data"]["payload"]), 8 * 1024 * 1024)
        result = run_client("report", "--socket", self.socket_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), response)

        with self.connect_client() as slow_reader:
            slow_reader.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
            slow_reader.sendall(b"report\n")
            self.assertTrue(slow_reader.recv(1))  # 服务端已取得大快照，正在发送；此时发布新快照仍应立即完成。
            started = time.monotonic()
            self.publish("busy")
            self.publish("idle")
            self.assertLess(time.monotonic() - started, 0.8)
            self.assertEqual(self.query("status")["data"]["completed_windows"], 3)

        with self.connect_client() as idle_client:
            idle_client.sendall(b"sta")
            self.publish("busy")
            self.assertTrue(self.query("status")["ok"])

    def test_restart_after_sigkill(self):
        """强杀接待查询的实例，核对残留路径可恢复且客户端连到新进程。"""
        self.server_process.kill()
        self.server_process.wait(timeout=3)
        path = Path(self.socket_path)
        self.assertTrue(path.is_socket())
        inode = path.stat().st_ino
        # 另一个实例正在恢复时，竞争者必须先退出，不能提前删掉残留入口。
        with open(self.socket_path + ".lock", "rb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = subprocess.run([FIXTURE, path], input=b"stop\n", capture_output=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(path.stat().st_ino, inode)
        self.start_server()
        self.assertEqual(self.query("status")["data"]["pid"], self.server_process.pid)
        self.assertEqual(stat.S_IMODE(os.stat(self.socket_path).st_mode), 0o600)

    def test_foreign_socket_and_symlink_are_preserved(self):
        """模拟未使用项目锁的进程，绑定后和监听中均须保留入口，也不能删除符号链接。"""
        path = Path(self.directory.name) / "foreign.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other:
            other.bind(str(path))
            inode = path.stat().st_ino
            for listening in (False, True):
                if listening:
                    other.listen()
                result = subprocess.run([FIXTURE, path], input=b"stop\n", capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(path.stat().st_ino, inode)
        link = path.with_suffix(".link")
        link.symlink_to(path)
        result = subprocess.run([FIXTURE, link], input=b"stop\n", capture_output=True, timeout=3)
        self.assertEqual(result.returncode, 1)
        self.assertTrue(link.is_symlink())
        self.assertEqual(path.stat().st_ino, inode)

    def test_stop_preserves_replacement(self):
        """模拟运行中路径被其他进程替换，旧实例退出时不能误删新的监听入口。"""
        os.unlink(self.socket_path)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as other:
            other.bind(self.socket_path)
            other.listen()
            inode = os.stat(self.socket_path).st_ino
            self.server_process.stdin.write("stop\n")
            self.server_process.stdin.flush()
            self.assertEqual(self.server_process.wait(timeout=3), 0)
            self.assertEqual(os.stat(self.socket_path).st_ino, inode)

    def test_path_permissions_collision_and_cleanup(self):
        socket_mode = os.stat(self.socket_path).st_mode
        self.assertTrue(stat.S_ISSOCK(socket_mode))
        self.assertEqual(stat.S_IMODE(socket_mode), 0o600)
        collision = subprocess.run([FIXTURE, self.socket_path], capture_output=True, timeout=3)
        self.assertNotEqual(collision.returncode, 0)
        self.assertTrue(self.query("status")["ok"])

        occupied_path = Path(self.directory.name) / "ordinary-file"
        occupied_path.write_text("keep this file")
        collision = subprocess.run([FIXTURE, str(occupied_path)], capture_output=True, timeout=3)
        self.assertNotEqual(collision.returncode, 0)
        self.assertEqual(occupied_path.read_text(), "keep this file")

        with self.connect_client():
            self.server_process.stdin.write("stop\n")
            self.server_process.stdin.flush()
            self.server_process.wait(timeout=3)
        self.assertEqual(self.server_process.returncode, 0)
        self.assertFalse(Path(self.socket_path).exists())


class ClientErrorTest(unittest.TestCase):
    def test_help_and_invalid_arguments(self):
        """帮助无需建立连接，缺少命令或参数不合法时先报告用法错误。"""
        result = run_client("--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertIn("用法：", result.stdout)
        for field in ("kylinrca_client", "status", "top", "report", "--socket", "/run/kylinrca/kylinrca.sock"):
            self.assertIn(field, result.stdout)
        for args in ((), ("unknown",), ("status", "--socket"), ("status", "report"),
                     ("report", "--format"), ("report", "--format", "csv"),
                     ("top", "--format", "markdown"), ("report", "--format", "json", "--format", "markdown")):
            with self.subTest(args=args):
                result = run_client(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertIn("用法：", result.stderr)

    def test_missing_or_unavailable_socket(self):
        """路径不存在或 Socket 没有监听者时，客户端应提示路径和 daemon 状态。"""
        with tempfile.TemporaryDirectory(prefix="kylinrca-client-") as directory:
            path = str(Path(directory) / "daemon.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as inactive_socket:
                missing = run_client("--socket", path, "status")
                inactive_socket.bind(path)
                unavailable = run_client("--socket", path, "status")
            for result in (missing, unavailable):
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn(path, result.stderr)
                self.assertIn("is kylinrcad running?", result.stderr)

    def test_daemon_error_and_incomplete_response(self):
        """用临时 Socket 返回指定字节，检查 daemon 错误、半截响应和错误命令回显。"""
        cases = (
            (b'{"ok":false,"error":"unknown_command"}\n', "unknown_command"),
            (b'{"ok":true,"command":"status","data":{}}', "before sending a complete response"),
            (b'{"ok":true,"command":"top","data":{}}\n', "Unexpected response format"),
        )
        with tempfile.TemporaryDirectory(prefix="kylinrca-client-") as directory:
            path = str(Path(directory) / "daemon.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen()
                listener.settimeout(3)
                for response, message in cases:
                    with self.subTest(response=response), subprocess.Popen(
                        [CLIENT, "--socket", path, "status"], text=True,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    ) as client:
                        connection, _ = listener.accept()
                        with connection, connection.makefile("rb") as request:
                            connection.settimeout(3)
                            self.assertEqual(request.readline(), b"status\n")
                            connection.sendall(response)
                        stdout, stderr = client.communicate(timeout=5)
                        self.assertEqual(client.returncode, 1)
                        self.assertEqual(stdout, "")
                        self.assertIn(message, stderr)


def run_config_option(binary, args, success):
    """执行一次参数检查，核对退出状态；失败用例必须在挂载探针前给出配置错误。"""
    result = subprocess.run([binary, *args], text=True, capture_output=True, timeout=5)
    if (result.returncode == 0) != success:
        raise AssertionError(f"unexpected exit: {args}: {result.stderr}")
    if not success and ("[config]" not in result.stderr or "BPF probe attached" in result.stderr):
        raise AssertionError(f"did not fail during config parsing: {args}: {result.stderr}")
    return result



class DaemonPipelineTest(unittest.TestCase):
    def test_io_syscall_workload_compiles(self):
        # 实采时交给另一个 Python 进程执行，单独编译才能在无特权回归中发现字符串内部的语法错误。
        compile(SYSCALL_FAILURE_WORKLOAD, "I/O overlap Syscall workload", "exec")

    def test_queue_windows_final_flush_and_concurrent_snapshots(self):
        result = subprocess.run([FIXTURE, "--self-test"], text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_stdout_uses_one_report_shape_and_preserves_final_tail(self):
        result = subprocess.run([FIXTURE, "--report-stream"], text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual([row["type"] for row in rows], ["daemon_report"])
        final = rows[0]["data"]
        self.assertTrue(final["final"])
        self.assertEqual(final["snapshot_id"], 1)
        self.assertEqual(final["io_health"]["received"], 1)
        self.assertEqual(final["io_health"]["probe"]["pending"], 2)
        self.assertFalse(final["io"]["window_complete"])

    def test_module_config_options(self):
        binary = DAEMON
        help_text = run_config_option(binary, ["--help"], True).stdout
        for option in ("--config", "--cpu-config", "--lock-config", "--io-config", "--memory-config", "--syscall-config"):
            if option not in help_text:
                raise AssertionError("missing option in help: " + option)
        with tempfile.TemporaryDirectory(prefix="kylinrca-config-options-") as directory:
            root = Path(directory)
            empty = root / "empty.conf"
            empty.write_text("")
            for option in ("--cpu-config", "--lock-config", "--io-config", "--memory-config", "--syscall-config"):
                run_config_option(binary, [option], False)
                run_config_option(binary, [option, str(root / "missing.conf")], False)
                run_config_option(binary, [option, str(empty), option, str(empty)], False)
                invalid = root / "invalid.conf"
                invalid.write_text("window_ms=1000\n")
                run_config_option(binary, [option, str(invalid)], False)
            cpu = root / "cpu.conf"
            cpu.write_text("high_usage_threshold_percent=80.5\nrecovery_threshold_percent=50.25\n")
            lock = root / "lock.conf"
            lock.write_text("recovery_windows=1\n")
            syscall = Path(__file__).resolve().parents[1] / "config" / "syscall.conf.example"
            for text in ("min_samples=0\n", "error_rate_threshold_percent=0\n",
                         "error_rate_threshold_percent=101\n"):
                invalid = root / "invalid-syscall.conf"
                invalid.write_text(text)
                run_config_option(binary, ["--syscall-config", str(invalid)], False)
            # 最后故意放入未知选项，确保前面全部合法配置被读取，再在挂载前退出。
            result = run_config_option(binary, ["--lock-config", str(lock), "--io-config", str(empty),
                                  "--cpu-config", str(cpu), "--memory-config", str(empty),
                                  "--syscall-config", str(syscall),
                                  "--config", str(empty), "--unknown", "x"], False)
            if "unknown or duplicate option: --unknown" not in result.stderr:
                raise AssertionError(result.stderr)
            for field in ("high_usage_threshold_percent", "minimum_wait_us"):
                invalid = root / "public.conf"
                invalid.write_text(field + "=1\n")
                run_config_option(binary, ["--config", str(invalid)], False)


if __name__ == "__main__":
    unittest.main()
