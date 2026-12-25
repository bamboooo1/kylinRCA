"""#74 非特权回归。固定时间线核对归窗和身份，临时目录验证清理，正式 daemon 只开 Memory。"""

from configparser import ConfigParser
from copy import deepcopy
from pathlib import Path
import json
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

BUILD = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import benchmark as bench
import benchmark_compare as compare
import benchmark_matrix as matrix
from benchmark_metrics import NS, check_samples, summarize_phase
from pi_scenarios import light_io_command


def sample(i):
    """生成三个时钟略微错开的读数，第一条不能参与速率计算。"""
    return dict(pid=10, started_ns=1, monotonic_ns=i * NS + 100, queue_sampled_ns=i * NS + 50,
                snapshot_ns=i * NS, snapshot_id=i, published_ns=i * NS + 5, queue_depth=1, queued_ticks=1,
                total_enqueued=i, total_dequeued=i, queue_dropped=i, pending_dropped=i, pending_depth=0,
                queue_peak_depth=1, pending_peak=0,
                cpu_percent=i * 10 if i else None, threads=4, fd_count=20, rss_kib=200 + i,
                enqueue_rate=1, dequeue_rate=1, events_per_sec={"cpu": i * 20})


class MetricsTest(unittest.TestCase):
    def test_kernel_ownership(self):
        """本进程多个程序共用一张表，同名外部程序不得混入。"""
        programs = [dict(id=i, name="handle_sched_switch", map_ids=[10 if i < 3 else 11])
                    for i in (1, 2, 3)]
        maps = [dict(id=i, name="events") for i in (10, 11)]
        owned = bench.kernel_metrics.owned_maps([1, 2], programs, maps)
        self.assertEqual(owned["maps"], [dict(id=10, name="events", module="cpu")])
        with self.assertRaises(ValueError):
            bench.kernel_metrics.owned_maps([1, 2], programs, maps[1:])

    def test_kernel_delta(self):
        """分开统计上报和损失，无表的旧版本不能记成零。"""
        first = dict(begin_ns=NS, modules=dict(syscall={}, lock=dict(wait_exit=10, ringbuf_drop=2,
                                                                      bad_timestamp=0)))
        last = deepcopy(first)
        last["begin_ns"] += 2 * NS
        last["modules"]["lock"].update(wait_exit=18, ringbuf_drop=3, bad_timestamp=1)
        result = bench.kernel_metrics.summarize(dict(first=first, last=last))
        self.assertEqual(result["lock"]["emitted_per_sec"], 3)
        self.assertIsNone(result["syscall"]["emitted_per_sec"])
        last["modules"]["lock"]["ringbuf_drop"] = 1
        with self.assertRaises(ValueError):
            bench.kernel_metrics.summarize(dict(first=first, last=last))


    def test_time_domains(self):
        rows = [sample(i) for i in range(5)]
        check_samples(rows, rows[0])
        data = summarize_phase(rows, NS + 80, 4 * NS + 80, 1000, {"cpu": True})
        self.assertEqual(data["samples"], 3)
        self.assertEqual(data["cpu_percent"]["mean"], 25)
        self.assertEqual(data["events_per_sec"]["cpu"]["mean"], 70)
        self.assertEqual(data["rss_growth_kib"], 2)
        self.assertEqual(data["queue_dropped"], 2)
        self.assertEqual(data["pending_dropped"], 2)
        self.assertNotIn("memory", data["events_per_sec"])

    def test_missing_and_repeated(self):
        rows = [sample(i) for i in (0, 1, 3)]
        rows[0]["cpu_percent_reason"] = "no_baseline"
        rows[1].update(snapshot_ns=0, snapshot_id=0, cpu_percent=None,
                       events_per_sec={"cpu": None, "cpu_reason": "repeated_snapshot"})
        data = summarize_phase(rows, 0, 4 * NS, 1000, {"cpu": True})
        self.assertEqual(data["cpu_percent"]["mean"], 30)
        self.assertEqual(data["invalid_reasons"], {"no_baseline": 1, "repeated_snapshot": 1})
        self.assertEqual(data["missing_estimate"], 1)
        self.assertEqual(data["repeated_snapshots"], 1)
        empty = summarize_phase(rows, 5 * NS, 6 * NS, 1000, {})
        self.assertIsNone(empty["cpu_percent"]["mean"])
        self.assertIsNone(empty["pending_dropped"])

    def test_invalid_reasons_follow_metric_clocks(self):
        # 同一行的窗口、队列和进程读数分别落在三个连续阶段，边界归入右侧。
        row = dict(sample(1), cpu_percent_reason="read_failed", enqueue_rate_reason="counter_reset",
                   dequeue_rate_reason="counter_reset", events_per_sec={"cpu_reason": "repeated_snapshot"})
        for start, expected in ((NS, {"repeated_snapshot": 1}), (NS + 50, {"counter_reset": 2}),
                                (NS + 100, {"read_failed": 1})):
            with self.subTest(start=start):
                stats = summarize_phase([row], start, start + 50, 1000, {"cpu": True})
                self.assertEqual(stats["invalid_reasons"], expected)

    def test_invalid_sequences(self):
        for change in (dict(pid=11), dict(started_ns=3), dict(queue_depth=3),
                       dict(monotonic_ns=0), dict(queue_dropped=0)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                check_samples([sample(1), dict(sample(2), **change)], sample(1))

    def test_ipc_percentiles_include_failures(self):
        rows = [dict(command=cmd, elapsed_ms=i, error="timeout" if i == 100 else None)
                for i in range(100, 0, -1) for cmd in bench.check_ipc.COMMANDS]
        for stats in bench.check_ipc.summarize(rows).values():
            self.assertEqual([stats[k] for k in ("success", "failed", "p50_ms", "p95_ms", "p99_ms", "max_ms")],
                             [99, 1, 50, 95, 99, 100])


class ComparisonTest(unittest.TestCase):
    def test_rotation_and_cleanup(self):
        """各组轮换首中末位置。失败留档后可以继续，未回收负载时必须中断。"""
        order = [group for _, group in matrix.plan()]
        for i in range(3):
            self.assertCountEqual(order[i * 3:i * 3 + 3], matrix.GROUPS.keys())
            self.assertCountEqual(order[i::3], matrix.GROUPS.keys())
        rows = [dict(outcome="passed", cleanup=dict(daemon_exit=0, socket_removed=True)) for _ in bench.CASES]
        rows[1]["outcome"] = "failed"
        rows[3]["outcome"] = "skipped"
        self.assertTrue(matrix.can_continue(rows))
        self.assertFalse(matrix.can_continue(rows[:-1]))
        rows[1]["cleanup"]["child_reaped"] = False
        self.assertFalse(matrix.can_continue(rows))

    def test_range_and_zero(self):
        """中位数下降但波动重叠时不作确认，零基数和轮数不足分别处理。"""
        base = compare.spread([2, 4, 3])
        self.assertEqual(base, dict(n=3, median=3, low=2, high=4))
        self.assertFalse(compare.change(base, compare.spread([1, 1, 2]))["lower"])
        zero = compare.spread([0, 0, 0])
        self.assertEqual(compare.change(base, zero), dict(delta=-3, percent=-100, lower=True))
        self.assertIsNone(compare.change(zero, base)["percent"])
        self.assertIsNone(compare.change(base, compare.spread([1, None, 1])))
        self.assertIsNone(compare.spread([None]))

    def test_partial_diagnosis(self):
        """失败进入诊断分母，跳过单列。丢弃仍可复查，缺测的其他模块不得补零。"""
        rows = [dict(name="lock", outcome="passed", hit=True, recovered=True, values=dict(trigger_ms=85)),
                dict(name="lock", outcome="failed", hit=False, recovered=False),
                dict(name="lock", outcome="skipped")]
        summary = compare.aggregate(rows)
        self.assertEqual((summary["hit_percent"], summary["skipped"], summary["failed"]), (50, 1, 1))
        self.assertEqual(summary["metrics"]["trigger_ms"]["n"], 1)
        case = dict(kernel=dict(summary=dict(cpu=dict(delta=dict(ringbuf_drop=3, emitted=4)),
                                             syscall=dict(delta={}))))
        self.assertEqual(compare.losses(case), {"cpu_ringbuf_drop": 3})

    def test_memory_windows(self):
        """只按完整负载窗的定时读数计数，排除跨边界的窗口与尾窗。"""
        reports = [dict(window_complete=True, final=i == 3, window_start_ns=i * NS,
                        window_end_ns=(i + 1) * NS, memory=dict(sample_count=i)) for i in range(5)]
        task = dict(started_ns=1, stopped_ns=5 * NS - 1)
        self.assertEqual(compare.memory_samples(reports, task), (3, 2))
        reports[2]["memory"] = None
        self.assertEqual(compare.memory_samples(reports, task), (None, 2))

    def test_mismatched_run(self):
        """可异地复核原机目录，但不接受改动后的参数、目标提交或缺少的场景。"""
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "01-full"
            path.mkdir()
            (path / "CMakeCache.txt").write_text("CMAKE_CXX_FLAGS:STRING=-O2\n")
            env = dict(source="/src/w7", arguments=matrix.arguments(Path("/src"), Path("/out/01-full"), "full"),
                       build_mode="full", btf_sha256="btf", target_sha=matrix.W7, tool_sha=matrix.W7,
                       target_status="", tool_status="")
            result = dict(mode="isolated", target_sha=matrix.W7,
                          cases=[dict(name=n, outcome="skipped") for n in bench.CASES])
            compare.verify_run(path, "full", env, result)
            with self.assertRaises(ValueError):
                compare.verify_run(path, "full", dict(env, target_sha=matrix.W6), result)
            with self.assertRaises(ValueError):
                compare.verify_run(path, "full", dict(env, arguments=env["arguments"][1:]), result)
            with self.assertRaises(ValueError):
                compare.verify_run(path, "full", env, dict(result, cases=result["cases"][:-1]))


class ScenarioTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.args = SimpleNamespace(build=BUILD, mode="smoke", service_identity=None, duration=3, recovery=8,
                                    profile=None, window_ms=None, memory_ms=None, cpu_ms=None, queue_capacity=None,
                                    timeout=15, cooldown=1, warmup=1, poll_ms=250, ipc_rounds=32,
                                    ipc_interval_ms=100, socket=self.root / "s", io_mib=32)

    def test_idle_requires_publication_before_recovery(self):
        case = dict(name="idle", instance=dict(pid=10, started_ns=1, baseline=dict(modules={})),
                    warmup_ns=0, target=dict(started_ns=NS, stopped_ns=4 * NS), end_ns=5 * NS,
                    resource_interval_ms=1000, before=dict(snapshot_id=1))
        rows = [dict(sample(i), snapshot_id=1, snapshot_ns=0, published_ns=5) for i in range(4)]
        # 恢复期才发布延迟的窗口，窗口结束时间虽在空闲期，也不能作为推进证据。
        rows.append(dict(sample(4), snapshot_id=2, snapshot_ns=3 * NS, published_ns=4 * NS))
        path = self.root / "resources.ndjson"
        path.write_text("\n".join(map(json.dumps, rows)))
        with self.assertRaisesRegex(ValueError, "空闲"):
            bench.resources(self.root, case)
        rows[-2] = dict(sample(3), snapshot_id=2, snapshot_ns=2 * NS, published_ns=2 * NS + 5)
        rows[-1] = sample(4)
        path.write_text("\n".join(map(json.dumps, rows)))
        bench.resources(self.root, case)

    def test_profile_overrides(self):
        self.args.profile = "embedded"
        self.args.cpu_ms = 1000
        self.args.memory_ms = 500
        self.args.queue_capacity = 2048
        rules = self.root / "cpu.conf"
        rules.write_text("alert_consecutive_samples=1\n")
        options = ["--cpu-config", str(rules)]
        case = dict(name="cpu")
        bench.configure_candidate(self.args, self.root, case, options, bench.MODULES, self.args.socket)
        config = bench.read_settings(self.root / "daemon.conf")
        self.assertNotIn("window_ms", config)
        self.assertEqual(config["event_queue_capacity"], "2048")
        self.assertEqual(options.count("--cpu-config"), 1)
        self.assertEqual(bench.read_settings(rules), dict(alert_consecutive_samples="1", sample_interval_ms="1000"))
        self.assertEqual(bench.read_settings(self.root / "memory.conf")["sample_interval_ms"], "500")
        status = dict(window_ms=2000, cpu_sample_interval_ms=1000, modules={"lock": True})
        (self.root / "daemon.log").write_text("profile=embedded window_ms=2000 sample_interval_ms=500 "
                                              "event_queue_capacity=2048 resource_interval_ms=1000\n"
                                              "[lock] start_map requested=4096 actual=4096\n")
        bench.check_effective(self.args, self.root, case, status)
        status["window_ms"] = 1000
        with self.assertRaises(ValueError):
            bench.check_effective(self.args, self.root, case, status)

    def test_churn_requires_every_process(self):
        case = dict(target=dict(pids=[10, 20], stopped_ns=90))
        processes = [dict(pid=10, syscalls=[dict(count=3)])]
        report = dict(snapshot_id=2, window_complete=True, window_start_ns=100, syscall=dict(processes=processes))
        with self.assertRaises(ValueError):
            bench.check_churn(case, [report])
        self.assertEqual(case["churn"]["missing"], [20])
        processes.append(dict(pid=20, syscalls=[dict(count=5)]))
        bench.check_churn(case, [report])
        self.assertEqual(case["churn"]["calls"], 8)

    def test_installed_only_appends(self):
        path = self.root / "old.ndjson"
        path.write_text("previous\n")
        self.args.mode = "installed"
        instance = dict(pid=1, started_ns=2, baseline={})
        case = dict(cleanup={})
        with patch.object(bench.service, "running_instance", return_value=instance), \
                patch.object(bench, "installed_settings", return_value=(path, "full", 1000)), \
                patch.object(bench.service, "check_identity") as verify, \
                patch.object(bench.service, "unit_state"), patch.object(bench.service, "cli"), \
                patch.object(bench, "start_daemon") as start:
            with bench.target(self.args, self.root, case, [], None, bench.MODULES):
                with path.open("a") as stream:
                    stream.write("new\n")
            start.assert_not_called()
            verify.assert_called_once()
            self.assertTrue(case["cleanup"]["service_unchanged"])
        self.assertEqual((self.root / "resources.ndjson").read_text(), "new\n")

    def test_mixed_frame_and_wrong_pid(self):
        status = dict(snapshot_id=1, pid=2, started_ns=3, state="running", completed_windows=1,
                      modules=dict.fromkeys(bench.MODULES, True),
                      processed_events=dict.fromkeys(bench.check_ipc.EVENT_MODULES, 5))
        instance = dict(baseline=deepcopy(status))
        with patch.object(bench.service, "cli", side_effect=[status, dict(snapshot_id=1), dict(snapshot_id=2)]):
            self.assertIsNone(bench.read_frame(None, None, None, instance, "load"))
        status.update(pid=3, snapshot_id=2)
        with patch.object(bench.service, "cli", return_value=status), self.assertRaises(ValueError):
            bench.read_frame(None, None, None, instance, "load")

    def test_lock_after_exit(self):
        burst = dict(pid=2, started_ns=100, stopped_ns=150)
        case = dict(name="lock", target=dict(started_ns=100, stopped_ns=150, bursts=[burst]),
                    before=dict(processed_events={"lock": 0}))
        frame = dict(status=dict(window_start_ns=50, window_end_ns=200, snapshot_id=2,
                                 sampling={"lock": "ok"}, processed_events={"lock": 1}),
                     top={"lock": None}, report=dict(lock=None, diagnoses=[dict(type="LOCK_CONTENTION", evidence={"wait_count": 2},
                            target=dict(kind="lock", pid=3, lock_addr="0x10"), window=dict(start_ns=50, end_ns=200))]))
        bench.observe_load(case, frame, 205)
        self.assertNotIn("diagnosis", case)
        # 本轮有等待明细，但后台进程赢得了唯一主诊断，二者不能合并成一次命中。
        frame["report"]["lock"] = dict(processes=[dict(pid=2, locks=[dict(wait_count=4)])])
        bench.observe_load(case, frame, 206)
        self.assertEqual(case["evidence"]["pid"], 2)
        self.assertNotIn("diagnosis", case)
        frame["report"]["lock"] = None
        frame["report"]["diagnoses"][0]["target"]["pid"] = 2
        bench.observe_load(case, frame, 210)
        self.assertEqual(case["diagnosis_snapshot"], 2)
        self.assertFalse(bench.recovered(case, frame))
        frame["status"]["window_start_ns"] = 200
        self.assertFalse(bench.recovered(case, frame))
        frame["report"]["diagnoses"].clear()
        self.assertTrue(bench.recovered(case, frame))

    def test_memory_warmup_between_samples(self):
        # 500 ms 公共窗、1000 ms 采样，预热结束落在第七窗，必须用第八窗的有效基线。
        self.args.warmup = self.args.poll_ms = 0
        initial = dict(modules={"memory": True}, window_ms=500, completed_windows=1)
        empty = dict(completed_windows=7, memory=dict(state="waiting_for_sample", sample=None))
        ready = dict(completed_windows=8, memory=dict(state="ok", sample=dict(mem_available_percent=69)))
        case = dict(name="memory", target={})
        frames = [dict(status=s, report=dict(diagnoses=[])) for s in (empty, ready)]
        with patch.object(bench, "read_frame", side_effect=frames), \
                patch.object(bench, "exercise", side_effect=StopIteration), self.assertRaises(StopIteration):
            bench.measure(self.args, self.root, case, None, None, dict(baseline=initial), None)
        self.assertIs(case["before"], ready)
        empty["memory"]["state"] = "unavailable"
        with patch.object(bench, "read_frame", return_value=frames[0]), \
                self.assertRaisesRegex(ValueError, "基线采样不可用"):
            bench.measure(self.args, self.root, case, None, None, dict(baseline=initial), None)

    def test_no_false_memory_recovery(self):
        case = dict(name="memory", target=dict(stopped_ns=200, recovery_percent=35))
        memory = dict(state="unavailable", sample=dict(start_ns=199, mem_available_percent=38))
        frame = dict(status=dict(window_start_ns=210, memory=memory), report=dict(diagnoses=[]))
        self.assertFalse(bench.recovered(case, frame))
        memory["state"] = "ok"
        self.assertFalse(bench.recovered(case, frame))
        self.assertNotIn("recovery_max_percent", case)
        memory["sample"]["start_ns"] = 201
        memory["sample"]["mem_available_percent"] = 34
        self.assertFalse(bench.recovered(case, frame))
        self.assertEqual(case["recovery_max_percent"], 34)
        memory["sample"]["mem_available_percent"] = 38
        frame["report"]["diagnoses"] = [dict(type="MEMORY_PRESSURE")]
        self.assertFalse(bench.recovered(case, frame))
        frame["report"]["diagnoses"].clear()
        self.assertTrue(bench.recovered(case, frame))

    def test_light_io_job(self):
        self.args.duration = 8
        task = dict(loop="/dev/loop8")
        command = light_io_command(self.args, self.root, task["loop"])
        job = ConfigParser()
        job.read(command[1])
        options = dict(job["global"])
        self.assertEqual([options[k] for k in ("filename", "runtime", "size", "iodepth", "rate", "time_based")],
                         [task["loop"], "8", "32m", "4", "4m", "1"])
        write = dict(io_bytes=33554432, runtime=8001)
        result = {"global options": options, "jobs": [dict(error=0, write=write)]}
        bench.check_io_result(self.args, task, result)
        write["runtime"] = 4001
        with self.assertRaisesRegex(ValueError, "4001 ms"):
            bench.check_io_result(self.args, task, result)
        options["iodepth"] = "64"
        with self.assertRaisesRegex(ValueError, "iodepth"):
            bench.check_io_result(self.args, task, result)

    def test_light_io_rate(self):
        self.args.duration = 8
        task = dict(loop="/dev/loop8")
        write = {}
        result = {"global options": bench.light_io_options(self.args, task["loop"]),
                  "jobs": [dict(error=0, write=write)]}
        for size, runtime in ((128 * 1024, 8001), (32 * bench.MIB, 16000), (36 * bench.MIB, 8000)):
            with self.subTest(size=size, runtime=runtime):
                write.update(io_bytes=size, runtime=runtime)
                with self.assertRaisesRegex(ValueError, "MiB/s"):
                    bench.check_io_result(self.args, task, result)
                self.assertAlmostEqual(task["write_mib_per_sec"], size * 1000 / runtime / bench.MIB)
        for size in (36, 44):
            write.update(io_bytes=size * bench.MIB, runtime=10000)
            bench.check_io_result(self.args, task, result)

    def test_foreign_loop_and_cleanup(self):
        task = dict(image="local", loop="/dev/loop8")
        with patch.object(bench, "run", return_value="/dev/loop9"), self.assertRaises(ValueError):
            bench.verify_loop(task)
        case = dict(name="io", target={}, cleanup={})
        with patch.object(bench, "check_support"), patch.object(bench, "run", side_effect=RuntimeError("setup")), \
                patch.object(bench, "detach_loop_image") as detach, self.assertRaises(RuntimeError):
            with bench.workload(self.args, self.root, case):
                self.fail("不得执行 fio")
        image = Path(case["target"]["image"])
        detach.assert_called_once_with(image)
        image.unlink()
        image.parent.rmdir()

    def test_interrupt_reaps_load(self):
        task = dict(command=[sys.executable, "-c", "import time; time.sleep(30)"])
        case = dict(name="cpu", target=task, cleanup={})
        def interrupt(phase):
            raise KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            bench.exercise(self.args, self.root, case, interrupt)
        self.assertTrue(case["cleanup"]["child_reaped"])
        self.assertFalse(Path(f"/proc/{task['pid']}").exists())

    def test_skip(self):
        case = bench.run_case(self.args, self.root / "lock", "lock", ("memory",))
        self.assertEqual(case["outcome"], "skipped")
        self.assertNotIn("daemon_pid", case)

    def test_live_ipc(self):
        directory = self.root / "ipc"
        case = bench.run_case(self.args, directory, "ipc", ("memory",))
        self.assertEqual(case["outcome"], "passed", case.get("reason"))
        self.assertEqual(case["ipc"]["success"], 128)
        self.assertTrue(case["cleanup"]["socket_removed"])
        self.assertEqual(case["cleanup"]["daemon_exit"], 0)
        self.assertGreater(case["metrics"]["ipc"]["cpu_percent"]["n"], 0)
        self.assertEqual(len((directory / "ipc" / "queries.jsonl").read_text().splitlines()), 128)


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, bench.timed_out)
    unittest.main()
