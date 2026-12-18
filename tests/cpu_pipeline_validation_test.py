"""用同批 Socket 响应验证负载期的 CPU 健康、归因和恢复。"""
import copy
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_cpu_pipeline import validate_cpu_queries


SECOND_NS = 1_000_000_000
STARTED_NS = 4 * SECOND_NS
STOPPED_NS = 8 * SECOND_NS


def responses(oversubscribed=False):
    """构造空闲窗、负载窗和完全位于停载之后的恢复窗。"""
    rows = []
    for index in range(12):
        busy = 4 <= index < 7
        start_ns, end_ns = index * SECOND_NS, (index + 1) * SECOND_NS
        items = [dict(pid=21, tid=22, usage_percent=90, runtime_valid=True, runtime_ns=900_000_000,
                      runtime_window_ns=SECOND_NS, runtime_uncertainty_ns=100)] if busy else []
        diagnoses = [{
            "type": "CPU_RUNQUEUE_PRESSURE" if oversubscribed else "CPU_HIGH_USAGE",
            "target": {"kind": "thread", "pid": 21, "tid": 22},
            "window": {"start_ns": start_ns, "end_ns": end_ns},
            "evidence": {"scheduling_evidence_valid": True, "max_runqueue_delay_ns": 250_000},
        }] if busy else []
        interval = {"window_start_ns": start_ns, "window_end_ns": end_ns,
                    "sample_start_ns": start_ns, "sample_end_ns": end_ns}
        data = {
            "status": {"sampling": {"cpu": "ok"}, "cpu_scheduling_evidence_valid": True},
            "report": {"diagnoses": diagnoses,
                       "cpu": {**interval, "thresholds": {"runqueue_delay_threshold_ns": 100_000}}},
            "top": {"cpu": {**interval, "items": items}},
        }
        rows.extend({"response": {"command": command,
                                 "data": {"snapshot_id": index, "updated_ns": end_ns + 1, **value}}}
                    for command, value in data.items())
    return rows


def data_at(rows, snapshot_id, command):
    """从固定夹具取某一批次的响应，方便单独改变一项证据。"""
    return next(row["response"]["data"] for row in rows if row["response"]["command"] == command
                and row["response"]["data"]["snapshot_id"] == snapshot_id)


class CpuPipelineValidationTest(unittest.TestCase):
    def validate(self, rows, oversubscribed=False, started=STARTED_NS, stopped=STOPPED_NS):
        return validate_cpu_queries(rows, {21: {22}}, started, stopped, oversubscribed)

    def test_high_and_pressure(self):
        for oversubscribed in (False, True):
            with self.subTest(oversubscribed=oversubscribed):
                report = self.validate(responses(oversubscribed), oversubscribed)
                self.assertTrue(report["passed"])
                self.assertEqual(report["health_windows"], 6)

    def test_rejects_cpu_samples_outside_public_window(self):
        """在 [1s, 2s) 窗口中插入过期、边界相接和未来差分，验收必须失败。"""
        for first, last in ((0, 1), (2, 3), (3, 4)):
            with self.subTest(first=first, last=last):
                rows = responses()
                data_at(rows, 1, "report")["cpu"].update(
                    sample_start_ns=first * SECOND_NS, sample_end_ns=last * SECOND_NS)
                with self.assertRaisesRegex(ValueError, "无重叠"):
                    self.validate(rows)

    def test_rejects_bad_identity_runtime_and_procfs_difference(self):
        for changes in ({"tid": 99}, {"runtime_valid": False}, {"runtime_ns": SECOND_NS + 101},
                        {"runtime_ns": 700_000_000}):
            with self.subTest(changes=changes):
                rows = responses()
                data_at(rows, 4, "top")["cpu"]["items"][0].update(changes)
                with self.assertRaises(ValueError):
                    self.validate(rows)

    def test_rejects_false_alarm_and_false_recovery(self):
        for index in (1, 11):
            rows = responses()
            data_at(rows, index, "report")["diagnoses"] = copy.deepcopy(data_at(rows, 4, "report")["diagnoses"])
            with self.assertRaisesRegex(ValueError, "idle/recovery"):
                self.validate(rows)
        rows = responses(True)
        data_at(rows, 11, "status")["cpu_scheduling_evidence_valid"] = False
        with self.assertRaisesRegex(ValueError, "idle/recovery unavailable"):
            self.validate(rows, True)

    def test_rejects_pressure_health_failure_and_missing_status(self):
        for index, value in ((5, False), (7, None)):
            rows = responses(True)
            data_at(rows, index, "status")["cpu_scheduling_evidence_valid"] = value
            with self.assertRaisesRegex(ValueError, "scheduling evidence"):
                self.validate(rows, True)
        rows = responses(True)
        rows.remove({"response": {"command": "status", "data": data_at(rows, 5, "status")}})
        with self.assertRaisesRegex(ValueError, "missing CPU status snapshot"):
            self.validate(rows, True)

    def test_unrelated_early_alert_cannot_cover_late_target_or_old_evidence(self):
        rows = responses()
        data_at(rows, 4, "report")["diagnoses"][0]["target"]["pid"] = 99
        for index in (5, 6):
            data_at(rows, index, "report")["updated_ns"] += 10 * SECOND_NS
        with self.assertRaisesRegex(ValueError, "attributed to a workload"):
            self.validate(rows)
        rows = responses()
        for index in range(4, 7):
            data_at(rows, index, "report")["diagnoses"][0]["window"] = {
                "start_ns": SECOND_NS, "end_ns": 2 * SECOND_NS,
            }
        with self.assertRaisesRegex(ValueError, "attributed to a workload"):
            self.validate(rows)

    def test_recovery_windows_must_begin_after_load(self):
        for key in ("window_start_ns", "sample_start_ns"):
            with self.subTest(key=key):
                rows = responses()
                for index in (8, 9):
                    data_at(rows, index, "report")["cpu"][key] = STOPPED_NS - 1
                with self.assertRaisesRegex(ValueError, "idle/recovery windows"):
                    self.validate(rows)


if __name__ == "__main__":
    unittest.main()
