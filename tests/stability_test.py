"""不用启动服务，用可控的时间线检查长稳验收能否识别异常。"""

import io
import json
from tempfile import TemporaryDirectory
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_stability as checks
import check_pi_endurance as endurance


class StabilityTest(unittest.TestCase):
    def setUp(self):
        """每个用例从独立的两个空闲区间开始，五秒一条，首尾都留出不足一个周期的时间。"""
        self.phases = [dict(phase=name, start_ns=i * 10 * checks.NS, end_ns=(i+1) * 10 * checks.NS)
                       for i, name in enumerate(("warmup", "baseline", "end_idle"))]
        self.rows = [dict(monotonic_ns=t * checks.NS, rss_kib=1024+t, fd_count=8, threads=4,
                          cpu_percent=0, events_per_sec=dict(cpu=0, syscall=0, lock=0, io=0),
                          queue_dropped=0, pending_dropped=0) for t in range(2, 30, 5)]

    def test_idle(self):
        """真实零值不能当作缺样，中位数差只使用基线和末段。"""
        result = checks.summarize(self.rows, self.phases, 0, 30 * checks.NS)
        self.assertEqual((result["missing"], result["invalid"], result["rss_delta_kib"]), (0, 0, 10))

    def test_gap(self):
        """删去一条记录后，间隔应反映一个丢失的周期。"""
        del self.rows[2]
        result = checks.summarize(self.rows, self.phases, 0, 30 * checks.NS)
        self.assertEqual(result["missing"], 1)

    def test_missing_reading(self):
        """缺失 RSS 或事件速率必须留下异常计数，不能按零参与趋势统计。"""
        self.rows[2]["rss_kib"] = None
        self.rows[3]["events_per_sec"]["cpu"] = None
        result = checks.summarize(self.rows, self.phases, 0, 30 * checks.NS)
        self.assertEqual(result["invalid"], 2)
        self.assertNotIn("rss_delta_kib", result)

    def test_replacement(self):
        """模拟 systemd 重启、同 PID 不同启动时间和错误 Socket，检查现场先于失败写入。"""
        unit = dict(ActiveState="active", MainPID="5", NRestarts="0")
        status = dict(pid=5, started_ns=10, state="running")
        for state, data in ((dict(unit, NRestarts="1"), status), (unit, dict(status, started_ns=11)),
                            (unit, dict(status, pid=6)), (dict(unit, MainPID="7"), status)):
            log = io.StringIO()
            with patch.object(checks, "service", return_value=state), patch.object(checks, "cli", return_value=data):
                with self.assertRaisesRegex(ValueError, "实例变化"):
                    checks.checkpoint(log, (5, 10), "baseline")
                self.assertIn("baseline", log.getvalue())


class PiEnduranceTest(unittest.TestCase):
    def test_target_sha(self):
        """从真实命令行入口核对默认 W7 和指定候选版本。安装前模拟中止，不接触宿主服务。"""
        for override, expected in (([], endurance.W7_SHA), (["--target-sha", "a" * 40], "a" * 40)):
            with TemporaryDirectory() as tmp:
                out = Path(tmp) / "run"
                argv = ["check_pi_endurance.py", "--build", tmp, "--output", str(out), "--preflight", *override]
                space = SimpleNamespace(free=2**31)
                with patch.object(sys, "argv", argv), patch.object(endurance.signal, "signal"), \
                        patch.object(endurance.shutil, "disk_usage", return_value=space), \
                        patch.object(endurance, "configured", side_effect=RuntimeError("停止试装")) as start:
                    with self.assertRaisesRegex(RuntimeError, "停止试装"):
                        endurance.main()
                self.assertEqual(start.call_args.args[0].target_sha, expected)
                result = json.loads((out / "results.json").read_text())
                self.assertEqual(result["target_sha"], expected)
                self.assertFalse(result["passed"])

    def setUp(self):
        """为每次验收准备独立的报告文件与双空闲区间，避免依赖真实设备和 root 权限。"""
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.output = Path(folder.name)
        self.path = self.output / "diagnoses.ndjson"
        self.instance = dict(pid=10, started_ns=5, baseline=dict(modules={"cpu": True}))

    def report(self, number):
        """构造本实例的一条完整报告，便于模拟分段写入和文件改名。"""
        row = dict(syscall=dict(since_ns=5), snapshot_id=number, completed_windows=number,
                   window_complete=True, updated_ns=number, queue_dropped=0, pending_events={}, final=False)
        return json.dumps(dict(type="daemon_report", data=row)) + "\n"

    def test_concurrent_rotation(self):
        """读取旧归档第一行时再次轮转，验证已打开的后续文件不会随路径改变而重复读取。"""
        self.path.write_text("旧实例\n")
        log = endurance.ReportLog(self.path)
        with self.path.open("a") as stream:
            stream.write(self.report(1))
        archive = self.output / "diagnoses.ndjson.1"
        self.path.rename(archive)
        self.path.write_text(self.report(2))
        loads = json.loads

        def rotate(line):
            """模拟轮转与解析并发，第三个窗口先只写半行，下轮补齐后才应被计入。"""
            if not log.rows:
                archive.rename(self.output / "diagnoses.ndjson.2")
                self.path.rename(archive)
                self.path.write_text(self.report(3)[:10])
            return loads(line)

        with patch.object(json, "loads", side_effect=rotate):
            log.collect(self.instance, io.StringIO(), self.output)
        log.collect(self.instance, io.StringIO(), self.output)
        self.assertEqual(len(log.rows), 2)
        with self.path.open("a") as stream:
            stream.write(self.report(3)[10:])
        log.collect(self.instance, io.StringIO(), self.output)
        self.assertEqual([r["snapshot_id"] for r in log.rows], [1, 2, 3])
        self.assertEqual(log.rotations, 2)

    def test_invalid_reports(self):
        """全新安装没有历史文件时仍需检查首窗和实例，不能把重启或丢窗当成新起点。"""
        log = endurance.ReportLog(self.path)
        self.path.write_text(self.report(2))
        with self.assertRaisesRegex(ValueError, "丢窗"):
            log.collect(self.instance, io.StringIO(), self.output)
        with self.assertRaisesRegex(ValueError, "实例变化"):
            log.collect(dict(started_ns=6), io.StringIO(), self.output)

    def test_endurance_limits(self):
        """短测只验证流程，不能充当四小时结果。缺样、服务被替换和容量丢弃均需报错。"""
        ns = checks.NS
        result = dict(instance=self.instance, start_ns=0, end_ns=40 * ns, period_ms=5000, preflight=True,
                      phases=[dict(phase="baseline", start_ns=0, end_ns=15 * ns),
                              dict(phase="end_idle", start_ns=25 * ns, end_ns=40 * ns)])
        rows = [dict(pid=10, started_ns=5, monotonic_ns=t*ns, queue_sampled_ns=t*ns,
                     snapshot_id=t, snapshot_ns=t*ns, published_ns=t*ns, rss_kib=1024+t,
                     threads=4, fd_count=8, cpu_percent=0, queue_depth=0, total_enqueued=t,
                     total_dequeued=t, queued_ticks=0, queue_peak_depth=2, pending_depth=0,
                     pending_peak=1, queue_dropped=0, pending_dropped=0, enqueue_rate=1,
                     dequeue_rate=1, events_per_sec={"cpu": 1}) for t in range(2, 40, 5)]

        def analyze(samples):
            """按安装版格式写入本轮增量，直接调用正式统计逻辑复核判定。"""
            (self.output / "resources.ndjson").write_text("".join(json.dumps(r) + "\n" for r in samples))
            endurance.analyze(result, self.output)

        analyze(rows)
        self.assertEqual(result["rss_delta_kib"], 25)
        with self.assertRaisesRegex(ValueError, "缺口"):
            analyze(rows[:4] + rows[5:])
        with self.assertRaisesRegex(ValueError, "其他实例"):
            analyze(rows[:-1] + [dict(rows[-1], started_ns=6)])
        with self.assertRaisesRegex(ValueError, "容量丢弃"):
            analyze(rows[:-1] + [dict(rows[-1], pending_dropped=1)])
        result["preflight"] = False
        with self.assertRaisesRegex(ValueError, "不足四小时"):
            analyze(rows)


if __name__ == "__main__":
    unittest.main()
