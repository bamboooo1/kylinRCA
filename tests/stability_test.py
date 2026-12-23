"""不用启动服务，用可控的时间线检查长稳验收能否识别异常。"""

import io
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_stability as checks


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


if __name__ == "__main__":
    unittest.main()
