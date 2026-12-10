"""用同批 Socket 响应验证 CPU 验收规则，覆盖无法进行 BPF 实采的环境。"""
import copy
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from check_cpu_pipeline import validate_cpu_queries


SECOND_NS = 1_000_000_000


def responses(oversubscribed=False):
    """构造三个空闲窗、三个负载窗及三个恢复窗，负载包含有效 runtime 和线程归因。"""
    rows = []
    for index in range(9):
        busy = 3 <= index <= 5
        items = [dict(pid=21, tid=22, usage_percent=90, runtime_valid=True, runtime_ns=900_000_000,
                      runtime_window_ns=SECOND_NS, runtime_uncertainty_ns=100)] if busy else []
        diagnoses = [{
            "type": "CPU_RUNQUEUE_PRESSURE" if oversubscribed else "CPU_HIGH_USAGE",
            "target": {"kind": "thread", "pid": 21, "tid": 22},
            "evidence": {"scheduling_evidence_valid": True, "max_runqueue_delay_ns": 250_000},
        }] if busy else []
        data = {
            "status": {"sampling": {"cpu": "ok"}},
            "report": {"diagnoses": diagnoses, "updated_ns": (index + 1) * SECOND_NS,
                       "cpu": {"thresholds": {"runqueue_delay_threshold_ns": 100_000}}},
            "top": {"cpu": {"items": items}},
        }
        rows.extend({"response": {"command": command, "data": {"snapshot_id": index, **value}}}
                    for command, value in data.items())
    return rows


class CpuPipelineValidationTest(unittest.TestCase):
    def test_high_and_pressure(self):
        for oversubscribed in (False, True):
            with self.subTest(oversubscribed=oversubscribed):
                self.assertTrue(validate_cpu_queries(responses(oversubscribed), {21: {22}},
                                                     3 * SECOND_NS, oversubscribed)["passed"])

    def test_rejects_bad_identity_runtime_and_procfs_difference(self):
        for changes in ({"tid": 99}, {"runtime_valid": False}, {"runtime_ns": SECOND_NS + 101},
                        {"runtime_ns": 700_000_000}):
            with self.subTest(changes=changes):
                rows = responses()
                rows[11]["response"]["data"]["cpu"]["items"][0].update(changes)
                with self.assertRaises(ValueError):
                    validate_cpu_queries(rows, {21: {22}}, 3 * SECOND_NS, False)

    def test_rejects_early_alert_and_false_recovery(self):
        for index, reason in ((1, "within 10 seconds"), (25, "idle/recovery")):
            rows = responses()
            rows[index]["response"]["data"]["diagnoses"] = copy.deepcopy(rows[10]["response"]["data"]["diagnoses"])
            with self.assertRaisesRegex(ValueError, reason):
                validate_cpu_queries(rows, {21: {22}}, 3 * SECOND_NS, False)


if __name__ == "__main__":
    unittest.main()
