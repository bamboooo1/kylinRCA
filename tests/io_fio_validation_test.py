#!/usr/bin/env python3
"""用构造的数据验证验收规则，不需要 root、fio 或真实块设备。"""
import copy
from pathlib import Path
import unittest
import sys

# 导入被测脚本时不生成 __pycache__，保持工作目录整洁。
sys.dont_write_bytecode = True

# 直接使用 daemon I/O 验收调用的核对逻辑。
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import io_validation as check


class ValidationTest(unittest.TestCase):
    def setUp(self):
        """每个测试开始前，重建一组能够通过验收的基准数据。"""
        # 十个窗口中第三至第五个存在负载，其余为空闲；末尾满足恢复要求。
        # deepcopy 让各窗口的数据独立，修改一个窗口不会影响其他窗口。
        empty = {"devices": [], "diagnoses": [], "window_complete": True,
                 "alert_consecutive_windows": 3, "recovery_consecutive_windows": 3,
                 "invalid_events": 0, "capacity_drops": 0, "late_events": 0}
        self.rows = [dict(copy.deepcopy(empty), window_start_ns=i, window_end_ns=i + 1)
                     for i in range(10)]
        for index in (2, 3, 4):
            self.rows[index]["devices"] = [{"device": "7:0", "sample_count": 20, "bytes": 40960,
                "avg_duration_ns": 150000, "p95_duration_ns": 200000, "p99_duration_ns": 300000,
                "window_abnormal": True}]
            if index < 4:
                self.rows[index]["devices"][0]["abnormal_windows"] = index - 1
        for index in (4, 5, 6):
            self.rows[index]["diagnoses"] = [{
                "type": "IO_LATENCY",
                "target": {"kind": "device", "dev_major": 7, "dev_minor": 0},
                "window": {"start_ns": 4, "end_ns": 5},
                "confidence": "high",
                "evidence": {"sample_count": 20, "p95_duration_ns": 200000, "p99_duration_ns": 300000,
                             "invalid_events": 0, "late_events": 0, "capacity_drops": 0,
                             "abnormal_windows": 3 if index == 4 else 0, "recovery_windows": index - 4},
            }]
        self.health = dict(received=60, invalid=0, reads=0, writes=60, bytes=122880,
                           probe=dict.fromkeys(check.ZERO_STATS, 0))
        self.health["probe"].update(emitted=60, pending=0)
        self.fio = {"jobs": [{"error": 0, "write": {"io_bytes": 122880}}]}

    def validate(self):
        """统一使用设备 7:0、100 微秒阈值和 10 个样本的门槛。"""
        return check.validate(self.rows, self.health, self.fio, "7:0", 100, 10)

    def test_valid(self):
        """完整且一致的基准数据应通过。"""
        self.assertTrue(self.validate()["passed"])

    def test_probe_failure_or_missing_counter(self):
        """探针出现丢失，或缺少必须的健康计数时，应拒绝通过。"""
        for replacement in (1, None):
            with self.subTest(replacement=replacement):
                if replacement is None:
                    self.health["probe"].pop("ringbuf_drop")
                else:
                    self.health["probe"]["ringbuf_drop"] = replacement
                with self.assertRaises(ValueError):
                    self.validate()
                self.setUp()

    def test_missing_summary(self):
        """缺少用户态接收汇总时，无法核对数据完整性。"""
        del self.health["received"]
        with self.assertRaises(ValueError):
            self.validate()

    def test_wrong_device_or_threshold(self):
        """逐项破坏设备归属、延迟门槛、样本门槛或诊断结果。"""
        for key, value in (("device", "8:0"), ("p95_duration_ns", 99999),
                           ("sample_count", 9), ("abnormal_windows", 3)):
            with self.subTest(key=key):
                self.rows[3]["devices"][0][key] = value
                with self.assertRaises(ValueError):
                    self.validate()
                self.setUp()  # 恢复基准数据，避免影响下一个子场景。

    def test_idle_alert(self):
        """负载结束后仍有设备记录，说明尚未满足空闲恢复要求。"""
        self.rows[-1] = copy.deepcopy(self.rows[3])
        with self.assertRaises(ValueError):
            self.validate()

    def test_analyzer_loss(self):
        """Analyzer 拒绝非法事件或因容量不足丢弃事件时，应失败。"""
        for key in ("invalid_events", "capacity_drops"):
            with self.subTest(key=key):
                self.rows[0][key] = 1
                with self.assertRaises(ValueError):
                    self.validate()
                self.setUp()  # 恢复基准数据，避免影响下一个子场景。

    def test_explicit_late_accounting(self):
        """迟到事件必须能与探针和接收计数对应，不能重复或漏计。"""
        self.rows[4]["late_events"] = 1
        for row in self.rows[4:7]:
            diagnosis = row["diagnoses"][0]
            diagnosis["evidence"]["late_events"] = 1
            diagnosis["confidence"] = "medium"
        with self.assertRaises(ValueError):
            self.validate()
        # 补齐第 61 条接收事件和对应 bytes 后，一条显式迟到才应被接受。
        self.health["probe"]["emitted"] = 61
        self.health.update(received=61, bytes=126976)
        self.assertEqual(self.validate()["late_events"], 1)

    def test_consumer_loss_or_pending(self):
        """两侧计数不符、仍有未完成请求或 bytes 不符时，应失败。"""
        for key, value in (("emitted", 61), ("pending", 1), ("invalid", 1), ("bytes", 122881)):
            with self.subTest(key=key):
                target = self.health["probe"] if key in ("emitted", "pending") else self.health
                target[key] = value
                with self.assertRaises(ValueError):
                    self.validate()
                self.setUp()

    def test_premature_alert_or_recovery(self):
        """第一、二次异常不能提前触发，恢复期也不能提前清空告警。"""
        for index in (2, 3):
            self.rows[index]["diagnoses"] = copy.deepcopy(self.rows[4]["diagnoses"])
            with self.assertRaises(ValueError):
                self.validate()
            self.setUp()
        self.rows[5]["diagnoses"] = []
        with self.assertRaises(ValueError):
            self.validate()

    def test_fio_error_or_no_write(self):
        """fio 失败、未写入数据或没有任务结果时，应失败。"""
        for jobs in ([{"error": 1, "write": {"io_bytes": 40960}}],
                     [{"error": 0, "write": {"io_bytes": 0}}], []):
            with self.subTest(jobs=jobs):
                self.fio["jobs"] = jobs
                with self.assertRaises(ValueError):
                    self.validate()


if __name__ == "__main__":
    unittest.main()
