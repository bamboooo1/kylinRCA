"""统一 daemon 回归：复用真实分析循环，检查五模块快照、队列、配置、Socket 和客户端查询。"""

import fcntl
import io
import json
import os
from pathlib import Path
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch


FIXTURE = sys.argv.pop(1)
DAEMON = sys.argv.pop(1)
CLIENT = sys.argv.pop(1)
BTF_STUB = sys.argv.pop(1)
CORE = sys.argv.pop(1) == "1"
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_daemon import SYSCALL_FAILURE_WORKLOAD, check_protocol
from check_fallback import check_running, rejected, samples_ready
from check_shutdown import check_shutdown_reports, run_shutdown
from validation_common import (QueryLog, QueryRecorder, check_report_pair, parse_markdown_report,
                               read_daemon_reports, start_daemon, stop_monitor, write_case_config)


def run_client(*args, stdout=subprocess.PIPE):
    """运行客户端，默认捕获输出，也可指定写入失败的目标。保留错误信息和退出码供断言。"""
    return subprocess.run([CLIENT, *args], text=True, stdout=stdout, stderr=subprocess.PIPE, timeout=5)


def replay_reports(phase):
    """让正式 worker 处理固定消息序列，逐行读取中间报告和尾窗，保留异常用例的丢弃证据。"""
    stream = subprocess.check_output([FIXTURE, "--report-stream", phase], text=True, timeout=5)
    return [json.loads(line)["data"] for line in stream.splitlines()]


class CapabilityTest(unittest.TestCase):
    def setUp(self):
        """所有子进程共用本轮临时路径，确保失败后能立即重启。"""
        tmp = tempfile.TemporaryDirectory(prefix="krca76-test-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sock = self.root / "daemon.sock"
        self.build = Path(DAEMON).parent

    def test_fallback_sampling_readiness(self):
        """复现 Pi 首窗已有 Memory 读数而 CPU 基线晚于窗末的情况，采样错误不能当成预热。"""
        status = dict(snapshot_id=1, modules=dict(cpu=True, memory=True, io=False),
                      sampling=dict(cpu="waiting_for_sample", io="disabled"),
                      memory=dict(state="waiting_for_sample", sample=dict(end_ns=101)))
        self.assertFalse(samples_ready(status))
        status["memory"]["state"] = "ok"
        self.assertFalse(samples_ready(status))
        status["sampling"]["cpu"] = "ok"
        self.assertTrue(samples_ready(status))
        status["sampling"]["cpu"] = "unavailable"
        with self.assertRaisesRegex(ValueError, "cpu"):
            samples_ready(status)
        status["sampling"]["cpu"] = "waiting_for_sample"
        status["sampling"]["io"] = "ok"
        with self.assertRaisesRegex(ValueError, "io"):
            samples_ready(status)

    def test_missing_btf(self):
        """同一内核输入覆盖默认严格、无剩余模块、降级实采和显式关闭。"""
        with patch.dict(os.environ, LD_PRELOAD=BTF_STUB, TEST_BTF="missing"):
            rejected(self.build, self.root / "strict", self.sock, ["cpu", "memory"],
                     "No runtime kernel BTF", allow=False)
            rejected(self.build, self.root / "none", self.sock, ["cpu"], "No usable modules")
            check_running(self.build, self.root / "fallback", self.sock, ["cpu", "memory", "syscall"],
                          {"cpu": "btf", "syscall": "btf"})
        log = (self.root / "fallback/daemon.log").read_text()
        self.assertIn("cpu=degraded", log)
        self.assertIn("io=off", log)
        self.assertIn("memory=enabled", log)

    def test_probe_omitted_or_incompatible(self):
        """核心构建先查构建路径，完整构建则遇到缺少 I/O 签名的类型表。"""
        with patch.dict(os.environ, LD_PRELOAD=BTF_STUB, TEST_BTF="signature"):
            marker = "Probe omitted" if CORE else "btf_trace_block_rq_issue"
            rejected(self.build, self.root / "strict", self.sock, ["io", "memory"],
                     marker, allow=False, code=2 if CORE else 1)
            check_running(self.build, self.root / "allowed", self.sock, ["io", "memory"],
                          {"io": "build" if CORE else "tracepoint"})

    def test_fallback_rejects_unconfirmed_errors(self):
        """预检权限、类型损坏、对象加载错误均不能以仅剩 Memory 的形式通过。"""
        for mode, marker in (("denied", "stage=btf error=-13"), ("broken", "stage=btf error=-22"),
                             ("load", "stage=load error=-22")):
            with self.subTest(mode=mode), patch.dict(os.environ, LD_PRELOAD=BTF_STUB, TEST_BTF=mode):
                rejected(self.build, self.root / mode, self.sock, ["syscall", "memory"], marker)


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
        """每次连接只允许一行 JSON。读到换行后继续核对 EOF，捕获多余响应或连接重置。"""
        chunks = []
        while chunk := connection.recv(65536):
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        raw_response = b"".join(chunks)
        self.assertTrue(raw_response.endswith(b"\n"))
        self.assertEqual(raw_response.count(b"\n"), 1)
        self.assertEqual(connection.recv(1), b"")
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

    def test_cli_output_failure(self):
        """让标准输出分别遇到空间不足和管道读端关闭，帮助、JSON 和 Markdown 都应报告失败。"""
        reader, writer = os.pipe()
        os.close(reader)
        with os.fdopen(writer, "wb") as broken_pipe, open("/dev/full", "wb") as full:
            for label, destination in (("管道已关闭", broken_pipe), ("空间不足", full)):
                for args in (("--help",), ("status",), ("report", "--format", "markdown")):
                    with self.subTest(output=label, args=args):
                        result = run_client("--socket", self.socket_path, *args, stdout=destination)
                        self.assertEqual(result.returncode, 1, result.stderr)
                        self.assertIn("标准输出", result.stderr)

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
                                     ("tick_catch_up", 1, 2)):
            with self.subTest(phase=phase):
                self.publish(phase)
                status = self.query("status")["data"]
                self.assertEqual(status["completed_windows"], ticks)
                self.assertEqual(status["pending_events"], self.query("report")["data"]["pending_events"])
                self.assertEqual(status["pending_events"]["depth"], (3 - ticks) * 3)
                self.assertEqual(status["pending_events"]["capacity_drops"], 0)
                top = self.query("top")["data"]
                end_ns = (window + 2) * 1_000_000_000
                self.assertEqual([item["pid"] for item in top["syscall"]["items"]], [300 + window])
                self.assertEqual(top["lock"]["window_end_ns"], end_ns)
                self.assertEqual(top["io"]["window_end_ns"], end_ns)
                self.assertEqual([item["lock_addr"] for item in top["lock"]["items"]],
                                 [hex(0xaaa + window)])
                self.assertEqual([item["dev_minor"] for item in top["io"]["items"]], [window])

    def test_multisample_aggregation_and_transient_diagnoses(self):
        """多个样本只发布一次。核对加权平均、调度证据、累计增量和窗内已恢复的异常。"""
        self.publish("multisample")
        status = self.query("status")["data"]
        self.assertEqual(status["snapshot_id"], 1)
        self.assertEqual(status["completed_windows"], 1)
        self.assertEqual(status["cpu_sample_interval_ms"], 1000)
        self.assertEqual(status["memory"]["sample_interval_ms"], 500)
        frame = self.check_fixed_report()
        cpu, memory = frame["cpu"], frame["memory"]
        self.assertEqual((cpu["sample_count"], memory["sample_count"]), (5, 10))
        self.assertEqual(frame["lock"]["thresholds"]["window_ns"], 5_000_000_000)
        for name in ("cpu", "memory", "lock", "io"):
            self.assertEqual(frame[name]["window_start_ns"], frame["window_start_ns"])
            self.assertEqual(frame[name]["window_end_ns"], frame["window_end_ns"])
        self.assertAlmostEqual(cpu["system_usage_percent"], 60)
        self.assertEqual(cpu["average_runqueue_delay_ns"], 4_000_000)
        self.assertEqual(cpu["max_runqueue_delay_ns"], 8_000_000)
        self.assertEqual(cpu["victim_tid"], 302)
        hot = self.query("top")["data"]["cpu"]["items"][0]
        self.assertAlmostEqual(hot["usage_percent"], 48)
        self.assertEqual(hot["runtime_ns"], 2_400_000_000)
        self.assertEqual(memory["min_available_percent"], 2)
        self.assertEqual(memory["min_available_ns"], 1_500_000_000)
        self.assertEqual(memory["direct_reclaim_scanned_pages_delta"], 4800)
        self.assertAlmostEqual(memory["direct_reclaim_scanned_pages_per_sec"], 4800 / 4.5)
        self.assertEqual(memory["oom_kills_delta"], 2)
        self.assertEqual(frame["diagnoses"], [])
        history = {row["type"]: row for row in frame["window_diagnoses"]}
        self.assertEqual(set(history), {"CPU_HIGH_USAGE", "MEMORY_PRESSURE", "MEMORY_RECLAIM_PRESSURE",
                                        "MEMORY_OOM_RISK"})
        self.assertEqual(history["MEMORY_OOM_RISK"]["evidence"]["oom_kills_delta"], 2)
        self.assertEqual(history["MEMORY_OOM_RISK"]["window"]["end_ns"], 2_000_000_000)
        self.assertEqual(history["CPU_HIGH_USAGE"]["window"]["end_ns"], 3_000_000_000)

    def test_delayed_tick_replays_only_real_evidence(self):
        """逐条检查 stdout 中所有补算结果，避免只验证最后一份快照。"""
        for phase in ("delayed", "exact_exit"):
            rows = replay_reports(phase)
            self.assertEqual(len(rows), 4 if phase == "delayed" else 3)
            for number, row in enumerate(rows, 1):
                self.assertEqual(row["snapshot_id"], number)
                self.assertEqual(row["completed_windows"], min(number, 3))
                self.assertEqual(row["window_complete"], number <= 3)
                self.assertEqual(row["window_start_ns"], (5 * number - 4) * 10**9)
                self.assertEqual(row["window_end_ns"], (5 * number + 1) * 10**9 if number <= 3 else 17_000_000_001)
                self.assertEqual(row["final"], number == len(rows))
                pids = [entry["pid"] for entry in row["syscall"]["processes"]]
                self.assertCountEqual(pids, list(range(100, 100 + number)) + ([999] if number == 4 else []))
                for module in ("cpu", "memory"):
                    if not row["final"]:
                        self.assertIsNone(row[module])
                    else:
                        self.assertEqual(row[module]["sample_count"], 1)
            self.assertEqual(rows[-1]["cpu"]["sample_start_ns"], 10**9)
            self.assertIsNone(rows[-1]["memory"]["oom_kills_delta"])
        self.publish("delayed")
        self.assertEqual(self.query("status")["data"]["late_syscalls"], 1)
        self.assertEqual([item["pid"] for item in self.query("top")["data"]["syscall"]["items"]], [103])

    def test_shutdown_drains_mixed_backlog_before_final_report(self):
        """用最终快照核对四类累计消费量，再逐行验证积压消息和尾窗在正式报告中的归属。"""
        self.publish("unified_backlog")
        status = self.query("status")["data"]
        self.assertEqual(status["processed_events"],
                         {"syscall": 30 + 1024, "cpu": 3 + 1024, "lock": 6 + 1024, "io": 3 + 1024})
        rows = replay_reports("unified_backlog")
        self.assertEqual([row["final"] for row in rows], [False] * 4 + [True])
        self.assertEqual([row["completed_windows"] for row in rows], [1, 2, 3, 4, 4])
        tail = rows[-1]
        self.assertEqual(tail, self.query("report")["data"])
        self.assertFalse(tail["window_complete"])
        self.assertIsNone(tail["memory"])
        self.assertEqual(tail["lock"]["processes"][0]["locks"][0]["event_count"], 1024)
        self.assertEqual(tail["io_health"]["received"], 1027)
        self.assertEqual(tail["io_health"]["probe"]["pending"], 2)
        self.assertEqual(tail["io"]["devices"][0]["sample_count"], 1024)
        process, = (p for p in tail["syscall"]["processes"] if p["pid"] == 700)
        call, = process["syscalls"]
        self.assertEqual((call["count"], call["error_count"]), (1024, 1024))
        for row in rows[-2:]:
            diagnoses = {d["type"]: d for d in row["diagnoses"]}
            self.assertNotIn("SYSCALL_ERROR_BURST", diagnoses)
            self.assertEqual(diagnoses["IO_LATENCY"]["evidence"]["recovery_windows"], 1)

    def test_empty_window_retains_only_active_evidence(self):
        """空窗和停机尾窗保留上次触发证据。读取失败撤下对应告警，正常恢复需要两次有效样本。"""
        rows = replay_reports("gap_final")
        active = rows[1]["diagnoses"]
        self.assertEqual({d["type"] for d in active}, {"CPU_HIGH_USAGE", "MEMORY_PRESSURE"})
        self.assertEqual([r["final"] for r in rows], [False, False, False, True])
        for row in rows[2:]:
            self.assertEqual(row["diagnoses"], active)
            self.assertEqual(row["window_diagnoses"], [])
            self.assertIsNone(row["cpu"])
            self.assertIsNone(row["memory"])
        self.publish("gap_final")
        self.assertEqual(self.check_fixed_report()["diagnoses"], active)
        status = self.query("status")["data"]
        self.assertEqual(status["sampling"]["cpu"], "waiting_for_sample")
        self.assertEqual(status["memory"]["state"], "waiting_for_sample")
        self.assertIsNone(status["memory"]["sample"])
        top = self.query("top")["data"]
        self.assertIsNone(top["cpu"])
        self.assertIsNone(top["memory"])

        self.publish("gap_failure")
        status = self.query("status")["data"]
        self.assertEqual(status["sampling"]["cpu"], "unavailable")
        self.assertEqual(status["memory"]["state"], "unavailable")
        self.assertEqual(self.check_fixed_report()["diagnoses"], [])
        recovered = replay_reports("gap_recovery")
        self.assertEqual([r["diagnoses"] for r in recovered], [[], active, active, active, active, []])

    def test_memory_samples_wait_for_public_window(self):
        """独立采样不发布，封窗后保留真实读数时间和同窗热点。"""
        self.publish("memory_before_boundary")
        previous = self.query("status")["data"]
        self.assertEqual(previous["snapshot_id"], 1)
        self.assertIsNone(previous["memory"]["sample"])
        self.assertEqual(self.query("top")["data"]["syscall"]["items"][0]["pid"], 9999)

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
        self.assertEqual(status["updated_ns"], 3_000_000_000)
        self.assertEqual(status["snapshot_id"], 2)
        self.assertEqual(status["completed_windows"], 2)
        result = run_client("--socket", self.socket_path, "report")
        self.assertEqual(result.returncode, 0, result.stderr)
        memory_diagnoses = [row for row in json.loads(result.stdout)["data"]["diagnoses"]
                            if row["type"].startswith("MEMORY_")]
        self.assertEqual(memory_diagnoses, [{
            "type": "MEMORY_PRESSURE", "target": {"kind": "system"},
            "window": {"start_ns": 2_250_000_000, "end_ns": 2_500_000_000},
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

    def check_fixed_report(self):
        """固定场景下对照两种 CLI 输出及原始 Socket 响应。两次请求之间不发布新快照，编号必须相同。"""
        frame = self.query("report")["data"]
        explicit_json = run_client("--socket", self.socket_path, "report", "--format", "json")
        self.assertEqual(explicit_json.returncode, 0, explicit_json.stderr)
        self.assertEqual(explicit_json.stderr, "")
        self.assertEqual(json.loads(explicit_json.stdout)["data"], frame)
        result = run_client("--socket", self.socket_path, "report", "--format", "markdown")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(self.query("report-markdown")["data"]["markdown"], result.stdout)
        rendered = parse_markdown_report(result.stdout)
        self.assertTrue(check_report_pair(frame, rendered), "固定快照的 JSON 和 Markdown 编号不同")
        return frame

    def test_unified_report_matches_markdown_and_retains_trigger_evidence(self):
        """在同一个批次核对五模块诊断，并观察停止负载后保留证据与清除告警。"""
        self.publish("unified_alert")
        frame = self.check_fixed_report()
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

        self.publish("unified_recovery")
        recovery = self.check_fixed_report()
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
        self.assertEqual(self.check_fixed_report()["diagnoses"], [])

    def test_report_crosses_snapshot(self):
        """先取空报告再触发五类告警。跨批只跳过比较，重新取到同批 JSON 后必须完全一致。"""
        initial = self.check_fixed_report()
        self.assertEqual(initial["diagnoses"], [])
        self.publish("unified_alert")
        rendered = parse_markdown_report(self.query("report-markdown")["data"]["markdown"])
        self.assertGreater(rendered["snapshot_id"], initial["snapshot_id"])
        self.assertFalse(check_report_pair(initial, rendered))
        self.assertTrue(check_report_pair(self.query("report")["data"], rendered))

    def test_report_mismatch_in_same_snapshot(self):
        """用真实输出逐项制造同批差异，确保标题相同、布尔值变成数字等错误都能定位。"""
        self.publish("unified_alert")
        report = self.query("report")["data"]
        markdown = self.query("report-markdown")["data"]["markdown"]
        for before, after, field in (
            ("**更新时间（纳秒）** 4000000000", "**更新时间（纳秒）** 4000000001", "updated_ns"),
            ("**是否为最终报告** 否", "**是否为最终报告** 是", "final"),
            ("SYSCALL_ERROR_BURST", "CPU_HIGH_USAGE", "type"),
            ("`pid=500`", "`pid=501`", "target"),
            ("3000000000 至", "3000000001 至", "window"),
            ("**置信度** high", "**置信度** low", "confidence"),
            ("`error_count` | `8`", "`error_count` | `9`", "evidence"),
            ("`runtime_valid` | `true`", "`runtime_valid` | `1`", "evidence"),
        ):
            with self.subTest(field=field, before=before):
                altered = parse_markdown_report(markdown.replace(before, after, 1))
                with self.assertRaisesRegex(ValueError, field):
                    check_report_pair(report, altered)

        row = "| `error_count` | `8` |\n"
        with self.assertRaisesRegex(ValueError, "证据字段重复"):
            parse_markdown_report(markdown.replace(row, row + row, 1))

    def test_empty_report_requires_explicit_message(self):
        """空报告必须明确显示无告警，也不能同时残留上一个窗口的诊断。"""
        empty = self.query("report-markdown")["data"]["markdown"]
        self.publish("unified_alert")
        alert = self.query("report-markdown")["data"]["markdown"]
        for invalid in (empty.replace("当前无告警。", ""), empty + alert[alert.index("## "):],
                        alert + "当前无告警。\n", empty.replace("快照编号", "编号")):
            with self.assertRaises(ValueError):
                parse_markdown_report(invalid)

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
        frame = self.check_fixed_report()
        cpu = next(row for row in frame["diagnoses"] if row["type"] == "CPU_HIGH_USAGE")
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
        frame = self.check_fixed_report()
        self.assertTrue(frame["final"])
        self.assertIsNone(frame["io"])
        lock_report = frame["lock"]
        self.assertEqual(lock_report["window_end_ns"], 1_300_000_000)
        self.assertEqual(lock_report["processes"][0]["locks"][0]["wait_count"], 1)

    def test_ipc_validation(self):
        """短跑压测入口，核对命令顺序和汇总。固定快照可通过查询检查，但不能通过事件增长检查。"""
        self.publish("unified_alert")
        script = Path(__file__).resolve().parents[1] / "scripts" / "check_ipc.py"
        for label, options in (("queries", []), ("stalled", ["--require-events", "syscall"])):
            with self.subTest(case=label):
                output = Path(self.directory.name) / label
                run = subprocess.run([sys.executable, "-B", script, "--socket", self.socket_path,
                                      "--client", CLIENT, "--rounds", "2", "--output", output, *options],
                                     text=True, capture_output=True, timeout=10)
                self.assertEqual(run.returncode, 1 if options else 0, run.stderr)
                result = json.loads((output / "results.json").read_text())
                rows = [json.loads(line) for line in (output / "queries.jsonl").read_text().splitlines()]
                self.assertEqual([row["seq"] for row in rows], list(range(1, 9)))
                self.assertEqual([row["command"] for row in rows],
                                 ["status", "top", "report", "report --format markdown"] * 2)
                self.assertTrue(all(row["exit_code"] == 0 and row["error"] is None for row in rows))
                self.assertEqual(result["success"], 8)
                self.assertEqual(result["passed"], not options)
                self.assertEqual(bool(result["progress_errors"]), bool(options))

    def test_live_validation_query_recorder(self):
        """固定快照连续查询时保留每次响应，JSONL 中只有首份报告携带完整内容。"""
        self.publish("busy")
        output_path = Path(self.directory.name) / "queries.jsonl"
        with QueryRecorder(self.socket_path, output_path) as recorder:
            deadline = time.monotonic() + 3
            while len(recorder.replies) < 6 and time.monotonic() < deadline:
                time.sleep(0.02)
        self.assertGreaterEqual(len(recorder.replies), 6)
        self.assertEqual({frame["command"] for frame in recorder.replies}, {"status", "top", "report"})
        rows = [json.loads(line) for line in output_path.read_text().splitlines()]
        self.assertEqual(len(rows), len(recorder.replies))
        self.assertTrue(all(row["response"]["ok"] for row in rows))
        self.assertEqual(rows[:3], recorder.replies[:3])
        for index, row in enumerate(rows[3:], 3):
            if row["command"] == "report":
                self.assertEqual(row["response"]["report_ref"], 3)
                self.assertEqual(row["response"]["data"],
                                 {"snapshot_id": rows[2]["response"]["data"]["snapshot_id"]})
                self.assertIs(recorder.replies[index]["response"], recorder.replies[2]["response"])
            else:
                self.assertEqual(row, recorder.replies[index])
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

    def test_fragmented_commands(self):
        """在同一快照上对比整行请求和分段请求，尤其检查 report 前缀不会提前触发响应。"""
        self.publish("unified_alert")
        for prefix, suffix in (("sta", "tus"), ("to", "p"), ("report", ""), ("report", "-markdown")):
            command = prefix + suffix
            with self.subTest(command=command), self.connect_client() as connection:
                connection.sendall(prefix.encode())
                self.assertEqual(select.select([connection], [], [], 0.05)[0], [])
                connection.sendall((suffix + "\n").encode())
                reply = self.receive_response(connection)
                self.assertTrue(reply["ok"])
                self.assertEqual(reply["command"], command)
                self.assertEqual(reply, self.query(command))

    def test_request_byte_limit(self):
        """上限包含 LF，63 字节正文仍可解析，64 字节正文即使未发 LF 也已超限。"""
        unknown = {"ok": False, "error": "unknown_command"}
        too_long = {"ok": False, "error": "request_too_long"}
        for body in ("x" * 63, "测" * 21):
            with self.subTest(body=body):
                self.assertEqual(self.query(body), unknown)
                self.assertEqual(self.query(body + "x"), too_long)
        with self.connect_client() as connection:
            connection.sendall(b"x" * 64)
            self.assertEqual(self.receive_response(connection), too_long)
        self.assertTrue(self.query("status")["ok"])

    def test_first_line_only(self):
        """同一连接后续内容不参与首行的命令匹配和长度判断，也不能产生第二个响应。"""
        for first, extra in (("status", "top"), ("report", "x" * 8192), ("unknown", "status")):
            with self.subTest(first=first):
                self.assertEqual(self.query(first + "\n" + extra), self.query(first))

    def test_protocol_errors_fragmentation_and_disconnect(self):
        """验证非法命令、接收期间更新快照和客户端半关闭写端后的正常响应。"""
        for command in ("", "unknown", "STATUS", "status extra", "status\r", "status\x00"):
            self.assertEqual(self.query(command), {"ok": False, "error": "unknown_command"})

        with self.connect_client() as connection:
            connection.sendall(b"sta")
            self.publish("busy")
            connection.sendall(b"tus\n")
            connection.shutdown(socket.SHUT_WR)
            self.assertEqual(self.receive_response(connection)["data"]["completed_windows"], 2)

    def test_early_disconnect(self):
        """分别在空连接、请求中途、发完命令和接收大报告时断开，每次都能继续查询同一进程。"""
        self.publish("large")
        for request, read_first in ((b"", False), (b"rep", False), (b"report\n", False), (b"report\n", True)):
            with self.subTest(request=request, read_first=read_first):
                with self.connect_client() as connection:
                    connection.sendall(request)
                    if read_first:
                        self.assertTrue(connection.recv(1))
                self.assertEqual(self.query("status")["data"]["pid"], self.server_process.pid)

    def test_formatted_report(self):
        """查询含排版换行的快照，线协议只留末尾 LF，字符串里的转义换行应原样保留。"""
        self.publish("formatted")
        self.assertEqual(self.query("report")["data"], {"payload": "a\nb"})

    def test_large_response(self):
        """正常读取时，原始连接和正式客户端都要收到完整的 8 MiB 报告。"""
        self.publish("large")
        with self.connect_client() as connection:
            connection.sendall(b"report\n")
            response = self.receive_response(connection)
            self.assertEqual(response["data"]["payload"], "x" * (8 * 1024 * 1024))
        result = run_client("report", "--socket", self.socket_path)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), response)

    def query_behind_slow_client(self, slow, mode):
        """在慢连接后排入一次 status，按场景间歇收发，服务端结束慢连接后返回查询结果。"""
        with self.connect_client() as queued:
            queued.sendall(b"status\n")
            if mode in ("持续慢发", "持续慢读"):
                # 每 220 ms 推进一次，最多等约 2 秒，避免旧实现因反复重置超时而卡住测试。
                for _ in range(9):
                    if select.select([queued], [], [], 0.22)[0]:
                        break
                    if mode == "持续慢发":
                        try:
                            slow.sendall(b"x")
                        except BrokenPipeError:
                            break
                    elif not slow.recv(256 * 1024):
                        break
            return self.receive_response(queued)["data"]

    def test_slow_clients_do_not_lock_snapshot_publication(self):
        """慢连接保持打开，验证快照及时发布，排队的 status 在收发期限后取得最新窗口。"""
        for mode in ("请求未写完", "不读响应", "持续慢发", "持续慢读"):
            reading = mode in ("不读响应", "持续慢读")
            self.publish("large" if reading else "initial")
            with self.subTest(mode=mode), self.connect_client() as slow:
                if reading:
                    slow.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024)
                    slow.sendall(b"report\n")
                    # 只窥看首字节，确认服务端已开始发大报告，保留接收队列里的全部数据。
                    self.assertTrue(slow.recv(1, socket.MSG_PEEK))
                else:
                    slow.sendall(b"sta")

                started = time.monotonic()
                self.publish("busy")
                self.publish("idle")
                published = time.monotonic() - started
                self.assertLess(published, 0.8)

                status = self.query_behind_slow_client(slow, mode)
                elapsed = time.monotonic() - started
                print(f"{mode}：发布两次快照 {published * 1000:.1f} ms，至 status 完成 {elapsed:.3f} s")
                self.assertGreaterEqual(elapsed, 0.8)
                self.assertLess(elapsed, 1.8)
                self.assertEqual(status["state"], "running")
                self.assertEqual(status["pid"], self.server_process.pid)
                self.assertEqual(status["completed_windows"], 3)
                if reading:
                    # 发送超时后允许保留已写入的部分，不能出现表示完整报告的 LF。
                    with slow.makefile("rb") as remaining:
                        self.assertNotIn(b"\n", remaining.read())
                else:
                    self.assertEqual(slow.recv(1), b"")

    def test_stop_while_sending_large_report(self):
        """确认 8 MiB 报告已经开始发送后停止服务，慢读端应在发送期限前收到截断和 EOF。"""
        self.publish("large")
        with self.connect_client() as slow:
            slow.sendall(b"report\n")
            self.assertTrue(slow.recv(1, socket.MSG_PEEK))
            started = time.monotonic()
            self.server_process.stdin.write("stop\n")
            self.server_process.stdin.flush()
            self.assertEqual(self.server_process.wait(timeout=3), 0)
            self.assertLess(time.monotonic() - started, 0.8)
            self.assertFalse(Path(self.socket_path).exists())
            with slow.makefile("rb") as remaining:
                self.assertNotIn(b"\n", remaining.read())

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
        for field in ("kylinrca_client", "status", "top", "RSS", "report", "--socket", "/run/kylinrca/kylinrca.sock"):
            self.assertIn(field, result.stdout)
        for args in ((), ("unknown",), ("status", "--socket"), ("status", "report"),
                     ("--socket", "", "top"), ("--socket", "测" * 36, "status"),
                     ("status", "--socket", "first", "--socket", "second"),
                     ("report", "--format"), ("report", "--format", "csv"),
                     ("top", "--format", "markdown"), ("report", "--format", "json", "--format", "markdown")):
            with self.subTest(args=args):
                result = run_client(*args)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stdout, "")
                self.assertTrue(result.stderr.startswith("kylinrca_client: "))
                self.assertIn("用法：", result.stderr)

    def test_missing_or_unavailable_socket(self):
        """路径不存在或 Socket 没有监听者时，客户端应提示路径和 daemon 状态。"""
        with tempfile.TemporaryDirectory(prefix="kylinrca-client-") as directory:
            # Linux 文件路径最多容纳 107 字节，边界上的合法路径仍应进入连接流程。
            path = str(Path(directory) / "daemon.sock")
            path += "x" * (107 - len(os.fsencode(path)))
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as inactive_socket:
                missing = run_client("--socket", path, "status")
                inactive_socket.bind(path)
                unavailable = run_client("--socket", path, "status")
            for result in (missing, unavailable):
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")
                self.assertIn(path, result.stderr)
                self.assertIn("请确认 kylinrcad 是否正在运行", result.stderr)

    def test_daemon_error_and_incomplete_response(self):
        """用临时 Socket 模拟异常响应，确保客户端只向标准错误报告原因，不输出半截结果。"""
        status = ("status",)
        markdown = ("report", "--format", "markdown")
        cases = (
            (status, b'{"ok":false,"error":"unknown_command"}\n', "unknown_command"),
            (markdown, b'{"ok":false,"error":"request_too_long"}\n', "request_too_long"),
            (status, b'{"ok":true,"command":"status","data":{}}', "服务端在发送完整响应前关闭了连接"),
            (status, b'{"ok":true,"command":"status","data":{\n', "响应格式不符合预期"),
            (status, b'{"ok":true,"command":"top","data":{}}\n', "服务端返回的响应格式不符合预期"),
            (status, b'\n', "响应格式不符合预期"),
            (markdown, b'{"ok":true,"command":"report-markdown","data":{}}\n', "Markdown 响应格式"),
            (markdown, b'{"ok":true,"command":"report-markdown","data":{"markdown":"abc\\q"}}\n',
             "不支持的转义序列"),
            (status, None, "等待服务端响应超时"),
        )
        with tempfile.TemporaryDirectory(prefix="kylinrca-client-") as directory:
            path = str(Path(directory) / "daemon.sock")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                listener.bind(path)
                listener.listen()
                listener.settimeout(3)
                for args, response, message in cases:
                    with self.subTest(response=response), subprocess.Popen(
                        [CLIENT, "--socket", path, *args], text=True,
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    ) as client:
                        connection, _ = listener.accept()
                        with connection, connection.makefile("rb") as request:
                            connection.settimeout(5)
                            self.assertEqual(request.readline(), b"status\n" if args == status else b"report-markdown\n")
                            if response is None:
                                # 持有连接但不回答，等待客户端自身的 3 秒超时触发并关闭连接。
                                self.assertEqual(request.read(1), b"")
                            else:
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
    def test_validation_configs_explicitly_select_modules(self):
        """三模块和仅 I/O 场景都要显式关闭 Memory。用真实 daemon 确认全关配置在挂载前被拒绝。"""
        with tempfile.TemporaryDirectory(prefix="krca-modules-") as name:
            path = Path(name) / "daemon.conf"
            for enabled in (("syscall", "cpu", "lock"), ("syscall", "lock"), ("io",), ("memory",), ()):
                expected = {key: key in enabled for key in ("syscall", "cpu", "lock", "io", "memory")}
                modules = write_case_config(path, enabled, socket_path=Path(name) / "daemon.sock", window_ms=500)
                self.assertEqual(modules, expected)
                flags = [line for line in path.read_text().splitlines() if line.startswith("enable_")]
                self.assertCountEqual(flags, [f"enable_{key}={str(on).lower()}" for key, on in expected.items()])
                if not enabled:
                    result = subprocess.run([DAEMON, "--config", path], capture_output=True, text=True, timeout=3)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertIn("Enable at least one", result.stderr)

    def test_query_log_keeps_phase_and_snapshot_boundaries(self):
        """即使跨过验收阶段，重复报告仍指向同文件首份原文。新快照和新日志独立记录。"""
        output = io.StringIO()
        log = QueryLog(output)
        first = {"ok": True, "command": "report", "data": {"snapshot_id": 0, "diagnoses": []}}
        second = {"ok": True, "command": "report", "data": {"snapshot_id": 1, "diagnoses": []}}
        for phase, reply in (("idle", first), ("load", first), ("load", second), ("recovered", second)):
            self.assertEqual(log.write(reply, phase=phase), reply)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([row["phase"] for row in rows], ["idle", "load", "load", "recovered"])
        self.assertEqual([row["response"].get("report_ref") for row in rows], [None, 1, None, 3])
        self.assertEqual(rows[0]["response"], first)
        self.assertEqual(rows[2]["response"], second)

        # Pi CLI 日志直接存放响应，错误信息也应完整保留。
        output = io.StringIO()
        log = QueryLog(output)
        failure = {"ok": False, "error": "broken"}
        for reply in (second, failure, second):
            log.write(reply)
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual(rows[:2], [second, failure])
        self.assertEqual(rows[2]["report_ref"], 1)

    def test_query_log_rejects_inconsistent_snapshot(self):
        """同编号的布尔证据变成数字时，保留两份报告并明确失败。"""
        output = io.StringIO()
        log = QueryLog(output)
        log.write({"ok": True, "command": "report", "data": {"snapshot_id": 3, "final": False}})
        with self.assertRaisesRegex(ValueError, "报告内容不一致"):
            log.write({"ok": True, "command": "report", "data": {"snapshot_id": 3, "final": 0}})
        rows = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertIs(rows[0]["data"]["final"], False)
        self.assertIs(type(rows[1]["data"]["final"]), int)

    def test_cpu_startup_requires_real_overlap(self):
        """基线在首窗末端或更晚时，差分和告警进入下一窗。重叠 1ns 仍按原期限结算。"""
        for phase, baseline in (("cpu_late_start", 214_718_171), ("cpu_boundary_start", 200_000_000),
                                ("cpu_partial_start", 199_999_999)):
            with self.subTest(phase=phase):
                first, second = replay_reports(phase)
                self.assertEqual(first["window_end_ns"], 1_200_000_000)
                self.assertEqual(second["window_start_ns"], first["window_end_ns"])
                if baseline >= 200_000_000:
                    self.assertIsNone(first["cpu"])
                    self.assertEqual(first["diagnoses"], [])
                    self.assertEqual(first["window_diagnoses"], [])
                    self.assertEqual(second["cpu"]["sample_count"], 2)
                    owner = second
                else:
                    self.assertEqual(first["cpu"]["sample_count"], 1)
                    self.assertEqual(second["cpu"]["sample_count"], 1)
                    owner = first
                self.assertEqual(owner["cpu"]["sample_start_ns"], 10**9 + baseline)
                self.assertEqual(owner["window_diagnoses"][0]["window"],
                                 {"start_ns": 10**9 + baseline, "end_ns": 1_261_201_888})
                self.assertEqual(second["cpu"]["sample_end_ns"], 1_428_048_440)
                self.assertEqual(sum(row["cpu"]["valid_duration_ns"] for row in (first, second) if row["cpu"]),
                                 428_048_440 - baseline)

    def test_final_cutoff_includes_same_timestamp_once(self):
        """整窗仍排除右端点，截止同刻的三类完成事件只进入唯一的最终尾窗。"""
        for phase, cutoff, completed in (("cutoff_exact", 2_000_000_000, 1),
                                          ("cutoff_tail", 1_500_000_000, 0)):
            with self.subTest(phase=phase):
                rows = replay_reports(phase)
                self.assertEqual([r["final"] for r in rows], [False] * completed + [True])
                if completed:
                    first = rows[0]
                    self.assertTrue(first["window_complete"])
                    self.assertEqual(first["window_end_ns"], cutoff)
                    self.assertEqual(first["syscall"]["processes"][0]["syscalls"][0]["count"], 1)
                    self.assertEqual(first["lock"]["received_events"], 0)
                    self.assertEqual(first["io"]["devices"], [])
                tail = rows[-1]
                self.assertFalse(tail["window_complete"])
                self.assertEqual(tail["completed_windows"], completed)
                self.assertEqual(tail["window_start_ns"], (completed + 1) * 10**9)
                self.assertEqual(tail["window_end_ns"], cutoff + 1)
                self.assertEqual(tail["pending_events"]["depth"], 0)
                self.assertEqual(tail["syscall"]["processes"][0]["syscalls"][0]["count"], 2)
                self.assertEqual(tail["lock"]["received_events"], 1)
                self.assertEqual(tail["lock"]["processes"][0]["locks"][0]["wait_count"], 1)
                self.assertEqual(tail["io"]["devices"][0]["sample_count"], 1)
                self.assertEqual(tail["io_health"]["received"], 1)
                self.assertIsNotNone(tail["io_health"]["probe"])

    def test_pending_capacity_is_shared_and_reusable(self):
        """跨窗总量有界，丢弃新到事件有记录，已暂存事件和本窗事件仍能完整结算。"""
        first, second, final = replay_reports("pending_limit")
        limit = first["pending_events"]["capacity"]
        self.assertEqual([r["pending_events"]["depth"] for r in (first, second, final)],
                         [limit, limit // 2 + 1, 0])
        for row in (first, second, final):
            self.assertEqual(row["pending_events"]["peak"], limit)
            self.assertEqual(row["pending_events"]["capacity_drops"], 1)
        self.assertEqual(first["syscall"]["processes"][0]["syscalls"][0]["count"], 1)
        self.assertEqual(final["syscall"]["processes"][0]["syscalls"][0]["count"], limit + 1)
        self.assertEqual(final["io_health"]["received"], 1)
        self.assertEqual(final["io_health"]["capacity_drops"], 0)
        self.assertTrue(final["final"])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "daemon.json"
            path.write_text(json.dumps({"type": "daemon_report", "data": final}) + "\n")
            with self.assertRaisesRegex(ValueError, "跨窗暂存容量不足"):
                read_daemon_reports(path)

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

    def test_shutdown_evidence_rejects_damaged_reports(self):
        """用正式报告流检查截断、粘行、重复结算、队列丢失、暂存残留和 I/O 数量不符。"""
        stream = subprocess.check_output([FIXTURE, "--report-stream", "unified_backlog"], text=True, timeout=5)
        rows = [json.loads(line) for line in stream.splitlines()]
        health = rows[-1]["data"]["io_health"]
        health["probe"]["emitted"] = health["received"]
        lines = [json.dumps(row) + "\n" for row in rows]
        valid = "".join(lines)
        with tempfile.TemporaryDirectory(prefix="krca-evidence-") as name:
            directory = Path(name)
            output = directory / "daemon.json"
            result = {"mode": "full", "workload_pids": [700]}
            output.write_text(valid)
            check_shutdown_reports(directory, result)
            for damaged in (valid[:-1], valid.replace("\n", "", 1), valid + lines[-1], stream):
                output.write_text(damaged)
                with self.assertRaises(ValueError):
                    check_shutdown_reports(directory, result)
            pending = rows[-1]["data"]["pending_events"]
            for change in ({"queue_dropped": 1}, {"pending_events": {**pending, "depth": 1}}):
                final = json.loads(lines[-1])
                final["data"].update(change)
                output.write_text("".join(lines[:-1]) + json.dumps(final) + "\n")
                with self.assertRaises(ValueError):
                    check_shutdown_reports(directory, result)

    def test_real_shutdown_and_restart(self):
        """无需 BPF 权限，复用实采脚本验证资源等待、空闲、半条请求、重复信号和冲突后的重启。"""
        with tempfile.TemporaryDirectory(prefix="krca-stop-") as name:
            results = run_shutdown(Path(DAEMON).parent, Path(name) / "shutdown", with_probes=False)
            self.assertEqual(len(results), 8)

    def test_shutdown_with_stderr_pipe(self):
        """报告写普通文件，Ready 后断开或填满日志管道，停机必须独立完成并保留唯一尾窗。"""
        for mode in ("closed", "full", "normal"):
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(mode=mode, signal=sig.name), tempfile.TemporaryDirectory() as name:
                    directory = Path(name)
                    sock = directory / "daemon.sock"
                    config = directory / "daemon.conf"
                    write_case_config(config, ["memory"], socket_path=sock, window_ms=60000,
                                      enable_resource_monitor="true", resource_interval_ms=60000,
                                      resource_output_path=directory / "resources.ndjson")
                    read_fd, write_fd = os.pipe()
                    with os.fdopen(read_fd, "rb") as reader, os.fdopen(write_fd, "wb") as writer, \
                            (directory / "daemon.json").open("wb") as reports:
                        daemon = subprocess.Popen([DAEMON, "--config", config], stdout=reports, stderr=writer)
                        try:
                            self.assertTrue(select.select([reader], [], [], 5)[0])
                            self.assertIn(b"[daemon] Ready", reader.readline())
                            self.assertTrue(sock.is_socket())
                            self.assertTrue(os.get_blocking(write_fd))
                            if mode == "closed":
                                reader.close()
                            elif mode == "full":
                                # 读完 Ready 后管道为空。保持读端打开，直到子进程退出都不再读取。
                                capacity = fcntl.fcntl(write_fd, fcntl.F_GETPIPE_SZ)
                                self.assertEqual(os.write(write_fd, b"x" * capacity), capacity)
                            writer.close()
                            daemon.send_signal(sig)
                            self.assertEqual(daemon.wait(timeout=3), 0)
                            self.assertFalse(sock.exists())
                            check_shutdown_reports(directory, {"mode": "resource"})
                            if mode == "normal":
                                self.assertEqual(reader.read().count(b"[daemon] Stopping"), 1)
                        finally:
                            reader.close()
                            stop_monitor(daemon)

    def test_report_write_failure_returns_error_after_cleanup(self):
        """让最终 NDJSON 刷盘失败，验证主线程已经清理 Socket，且不会把报告丢失判为成功。"""
        with tempfile.TemporaryDirectory(prefix="krca-output-") as name:
            directory = Path(name)
            path = directory / "daemon.sock"
            write_case_config(directory / "daemon.conf", ["memory"], socket_path=path, window_ms=60000,
                              enable_resource_monitor="true", resource_output_path=directory / "resources.ndjson")
            daemon = start_daemon(Path(DAEMON).parent, directory, reports_name="/dev/full")
            try:
                daemon.terminate()
                self.assertEqual(daemon.wait(timeout=3), 1)
                self.assertFalse(path.exists())
                self.assertIn("Cannot write daemon reports", (directory / "daemon.log").read_text())
            finally:
                stop_monitor(daemon)

    def test_real_slow_memory_does_not_republish_old_samples(self):
        """真实主循环以 100ms 封窗、250ms 采样，检查跨窗基线、空窗和 SIGINT 排空。"""
        with tempfile.TemporaryDirectory(prefix="krca-slow-") as name:
            directory = Path(name)
            socket_path = directory / "daemon.sock"
            (directory / "daemon.conf").write_text(
                f"socket_path={socket_path}\nwindow_ms=100\nenable_memory=true\nenable_cpu=false\n"
                "enable_lock=false\nenable_io=false\nenable_syscall=false\n")
            rules = directory / "memory.conf"
            rules.write_text("sample_interval_ms=250\n")
            daemon = start_daemon(Path(DAEMON).parent, directory, options=["--memory-config", str(rules)])
            try:
                until = time.monotonic() + 5
                while time.monotonic() < until:
                    result = run_client("--socket", str(socket_path), "status")
                    self.assertEqual(result.returncode, 0, result.stderr)
                    status = json.loads(result.stdout)["data"]
                    self.assertFalse(status["allow_module_fallback"])
                    self.assertEqual(status["requested_modules"], status["modules"])
                    self.assertEqual(status["degraded_modules"], {})
                    self.assertEqual(status["completed_windows"], status["snapshot_id"])
                    if status["completed_windows"] >= 8:
                        break
                    time.sleep(.05)
                self.assertGreaterEqual(status["completed_windows"], 8)
                daemon.send_signal(signal.SIGINT)
                self.assertEqual(daemon.wait(timeout=5), 0)
            finally:
                stop_monitor(daemon)
            self.assertFalse(socket_path.exists())
            reports = read_daemon_reports(directory / "daemon.json")
            self.assertEqual([row["final"] for row in reports], [False] * (len(reports) - 1) + [True])
            self.assertTrue(all(row["cpu"] is None and row["io"] is None for row in reports))
            samples = []
            for index, row in enumerate(reports, 1):
                self.assertEqual(row["completed_windows"], index if row["window_complete"] else index - 1)
                if row["window_complete"]:
                    self.assertEqual(row["window_end_ns"], status["started_ns"] + index * 100_000_000)
                if row["memory"]:
                    samples.append(row["memory"])
                    self.assertEqual(samples[-1]["sample_count"], 1)
            self.assertGreaterEqual(len(samples), 2)
            self.assertLess(len(samples), status["completed_windows"])
            self.assertIsNone(samples[0]["oom_kills_delta"])
            for previous, current in zip(samples, samples[1:]):
                self.assertEqual(previous["sample_end_ns"], current["sample_start_ns"])
                self.assertGreater(current["sample_end_ns"], current["sample_start_ns"])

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
            # 即使公共配置允许启动探针，非法模块字段也必须在挂载之前定位到文件、行和键。
            for option, key, value in (("--config", "profile", "unknown"),
                                       ("--config", "resource_interval_ms", "999"),
                                       ("--memory-config", "sample_interval_ms", "bad"),
                                       ("--lock-config", "target_pid", "-1"),
                                       ("--lock-config", "start_map_entries", "65537")):
                invalid.write_text(f"# 测试\n{key}={value}\n")
                result = run_config_option(binary, [option, str(invalid)], False)
                self.assertEqual(result.returncode, 2)
                for detail in (str(invalid), "line 2", key):
                    self.assertIn(detail, result.stderr)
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
