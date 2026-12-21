"""安装版验收的非特权回归。仅操作临时目录，用固定窗口和离线安装器覆盖判定与清理。"""

from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

BUILD = Path(sys.argv.pop(1)).resolve()
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import check_pi_service as pi


def sample(index=2):
    """模拟 CPU 热点、累计 write 和当窗 close 告警。第 4 窗才完整位于两项负载结束之后。"""
    start, end = index * 100, (index + 1) * 100
    window = dict(window_start_ns=start, window_end_ns=end)
    common = dict(snapshot_id=index, updated_ns=end)
    status = dict(**common, **window, state="running", pid=111, started_ns=100, completed_windows=index,
                  modules=dict.fromkeys(pi.MODULES, False), processed_events=dict(cpu=50, syscall=60, lock=0, io=0),
                  sampling={"cpu": "ok", "syscall": "ok"}, queue_dropped=0, pending_events={"capacity_drops": 0},
                  cpu_scheduling_evidence_valid=True)
    status["modules"].update(cpu=True, syscall=True)
    hot = dict(pid=221, tid=221, usage_percent=91, runtime_valid=True, runtime_ns=90)
    top = dict(**common, limit=10, cpu=dict(**window, sample_start_ns=start, sample_end_ns=end, items=[hot]),
               syscall=dict(**window, items=[]), lock=None, io=None, memory=None)
    call = dict(name="write", count=52, avg_duration_ns=20, max_duration_ns=30, error_count=0)
    alert = dict(type="SYSCALL_ERROR_BURST", target=dict(kind="process", pid=222),
                 window=dict(start_ns=start, end_ns=end), evidence=dict(syscall_name="close", error_count=46))
    report = dict(**common, **window, final=False, window_complete=True, diagnoses=[alert], cpu={},
                  syscall=dict(since_ns=100, processes=[dict(pid=222, syscalls=[call])]))
    return dict(status=status, top=top, report=report)


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.frame = sample()
        self.state = dict(ActiveState="active", MainPID="111", InvocationID="abc", NRestarts="0")
        self.result = dict(baseline=dict(cpu=0, syscall=0), evidence={},
                           workloads={name: dict(pid=pid, started_ns=150, stopped_ns=350)
                                      for name, pid in (("cpu", 221), ("syscall", 222))})

    def test_identity(self):
        """PID、启动时间、单元调用标识和重启计数的任一变化都使本次采集失败。"""
        status = self.frame["status"]
        first = dict(**pi.check_identity(self.state, status), baseline=status)
        pi.check_identity(self.state, status, first)
        for change in (dict(MainPID="999"), dict(InvocationID="next"), dict(NRestarts="1"), dict(ActiveState="failed")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                pi.check_identity({**self.state, **change}, status, first)
        with self.assertRaises(ValueError):
            pi.check_identity(self.state, dict(status, started_ns=101), first)

    def test_recovery(self):
        """不得将仍覆盖负载的窗口、证据缺失或目标告警仍在的窗口记为恢复。"""
        self.assertFalse(pi.record_window(self.frame, self.result))
        self.assertEqual(set(self.result["evidence"]), {"cpu", "syscall"})
        for index in (3, 4):
            frame = sample(index)
            self.assertFalse(pi.record_window(frame, self.result))
            frame["top"]["cpu"]["items"].clear()
            self.assertFalse(pi.record_window(frame, self.result))
            frame["report"]["diagnoses"].clear()
            self.assertEqual(pi.record_window(frame, self.result), index == 4)

    def test_reject_unrelated_or_invalid_evidence(self):
        """同机其他 PID、无效 runtime、错窗和累计数据都不能独立证明当轮实采。"""
        for change in (dict(pid=555), dict(tid=555), dict(usage_percent=0), dict(runtime_valid=False), dict(runtime_ns=0)):
            frame = deepcopy(self.frame)
            frame["top"]["cpu"]["items"][0].update(change)
            pi.record_window(frame, self.result)
            self.assertNotIn("cpu", self.result["evidence"])
        for key in ("write", "failed_write", "close", "pid", "window"):
            result = deepcopy(self.result)
            result["evidence"].clear()
            frame = sample()
            alert = frame["report"]["diagnoses"][0]
            if key == "write":
                frame["report"]["syscall"]["processes"].clear()
            elif key == "failed_write":
                frame["report"]["syscall"]["processes"][0]["syscalls"][0]["error_count"] = 52
            elif key == "close":
                alert["evidence"]["syscall_name"] = "read"
            elif key == "pid":
                alert["target"]["pid"] = 333
            else:
                alert["window"] = dict(start_ns=100, end_ns=200)
            pi.record_window(frame, result)
            self.assertNotIn("syscall", result["evidence"])

    def test_mixed_snapshots_and_drops(self):
        """跨快照结果留待下一轮判断，发现容量丢弃直接失败。"""
        self.frame["top"]["snapshot_id"] += 1
        self.assertFalse(pi.record_window(self.frame, self.result))
        self.assertFalse(self.result["evidence"])
        frame = sample()
        frame["status"]["queue_dropped"] = 1
        with self.assertRaises(ValueError):
            pi.record_window(frame, self.result)

    def test_interrupt_reaps_children(self):
        """真实启动两个短负载，在首次轮询模拟中断，确认回收并保留身份。"""
        state = self.frame["status"]
        instance = dict(**pi.check_identity(self.state, state), baseline=state, socket="/unused")
        with tempfile.TemporaryDirectory() as tmp, patch.object(pi, "unit_state", return_value=self.state), \
                patch.object(pi, "cli", side_effect=[state, KeyboardInterrupt()]):
            with self.assertRaises(KeyboardInterrupt):
                pi.collect(instance, Path(tmp), None, 6, self.result)
        self.assertTrue(self.result["workloads_reaped"])
        for task in self.result["workloads"].values():
            self.assertLess(task["started_ns"], task["stopped_ns"])
            self.assertFalse(Path(f"/proc/{task['pid']}").exists())


class InstallationTest(unittest.TestCase):
    def setUp(self):
        """将正式安装器指向离线根，屏蔽宿主机的 service 和 journal 操作。"""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "evidence"
        self.out.mkdir()
        paths = {key: self.root / getattr(pi, key).relative_to("/") for key in
                 ("DAEMON", "CLIENT", "SOCKET", "COMMON", "PROBES", "REPORTS", "RESOURCES")}
        fields = patch.multiple(pi, ROOT=self.root, **paths)
        fields.start()
        self.addCleanup(fields.stop)
        state = patch.object(pi, "unit_state", return_value=dict(LoadState="not-found", ActiveState="inactive"))
        self.state = state.start()
        self.addCleanup(state.stop)
        self.result = dict(instances=[])

    def test_existing_unit(self):
        """已有服务时连安装器也不能调用。"""
        self.state.return_value["LoadState"] = "loaded"
        with patch.object(pi.service, "manage") as manage, self.assertRaises(ValueError):
            with pi.installation(BUILD, self.out, self.result):
                self.fail()
        manage.assert_not_called()

    def test_failed_reload(self):
        """模拟清单已发布而 daemon-reload 失败，仍须清除本轮安装项。"""
        manage = pi.service.manage

        def fail_reload(root, build):
            """保留正式安装和卸载流程，仅首次安装完成后模拟重载异常。"""
            manage(root, build)
            if build:
                raise RuntimeError("模拟重载失败")

        with patch.object(pi.service, "manage", side_effect=fail_reload), self.assertRaisesRegex(RuntimeError, "重载"):
            with pi.installation(BUILD, self.out, self.result):
                self.fail()
        self.assertFalse(pi.DAEMON.exists())
        self.assertFalse((self.root / pi.service.MANIFEST).exists())

    def test_offline_lifecycle(self):
        """真实离线安装两次，用两代模拟服务验证操作顺序、配置切换、日志分组与卸载。"""
        actions = []
        run = pi.run
        pi.REPORTS.parent.mkdir(parents=True)
        pi.REPORTS.write_text("旧记录\n")

        def command(args):
            """代替宿主机管理命令，文件校验仍走真实命令。"""
            if args[0] == "journalctl":
                self.assertIn("_SYSTEMD_INVOCATION_ID=" + str(len(actions) - 1), args)
                return "[daemon] Ready\n[daemon] Stopping"
            if args[0] != "systemctl":
                return run(args)
            actions.append(args[1])
            if args[1] == "stop":
                self.state.return_value = dict(ActiveState="inactive", MainPID="0", LoadState="not-found",
                                               Result="success", ExecMainStatus="0")

        def instance(sock, queries, expected):
            """为本次启动写入一个完整窗、一个尾窗和一条资源记录。"""
            self.assertEqual(sock, pi.SOCKET)
            self.assertTrue(pi.DAEMON.exists())
            self.assertIn(f"window_ms={expected['window_ms']}\n", pi.COMMON.read_text())
            generation = len(actions)
            pid, start = 100 + generation, 1000 * generation
            self.state.return_value = dict(ActiveState="active", MainPID=str(pid),
                                           InvocationID=str(generation), NRestarts="0")
            status = dict(sample()["status"], pid=pid, started_ns=start, **expected)
            with pi.REPORTS.open("a") as stream:
                for index in (1, 2):
                    data = dict(snapshot_id=index, completed_windows=1, window_complete=index == 1,
                                final=index == 2, syscall=dict(since_ns=start), queue_dropped=0,
                                pending_events=dict(capacity_drops=0, depth=0))
                    print(json.dumps(dict(type="daemon_report", data=data)), file=stream)
            with pi.RESOURCES.open("a") as stream:
                print(json.dumps(dict(pid=pid, started_ns=start, rss_kib=20, threads=4, fd_count=5)), file=stream)
            return dict(**pi.check_identity(self.state.return_value, status), threads=[], programs=[pid],
                        baseline=status)

        with patch.object(pi, "run", side_effect=command), patch.object(pi, "collect") as collect, \
                patch.object(pi, "running_instance", side_effect=instance), patch.object(pi, "check_program_release"):
            pi.lifecycle(BUILD, self.out, None, 8, self.result)
        self.assertEqual(actions, ["start", "restart", "stop"])
        self.assertTrue(self.result["uninstalled"] and self.result["reinstall_preserved"])
        self.assertEqual(collect.call_args.args[0]["pid"], 102)
        instances = self.result["instances"]
        self.assertEqual([i["baseline"]["window_ms"] for i in instances], [2000, 1000])
        self.assertEqual([i["final_reports"] for i in instances], [1, 1])
        reports = self.out / pi.REPORTS.name
        with reports.open("a") as stream:
            print(reports.read_text().splitlines()[-1], file=stream)
        with self.assertRaisesRegex(ValueError, "唯一"):
            pi.check_outputs(self.out, instances)

    def test_restore_on_failure(self):
        """实采抛出异常后原配置逐字节恢复，离线安装的程序与清单均已移除。"""
        pi.COMMON.parent.mkdir(parents=True)
        pi.COMMON.write_text("# 已有配置\nwindow_ms=1300\n")
        with self.assertRaisesRegex(RuntimeError, "模拟失败"):
            with pi.installation(BUILD, self.out, self.result):
                self.assertTrue(pi.DAEMON.is_file())
                pi.COMMON.write_text("window_ms=500\n")
                raise RuntimeError("模拟失败")
        self.assertTrue(self.result["uninstalled"])
        self.assertFalse(pi.DAEMON.exists())
        self.assertEqual(pi.COMMON.read_text(), "# 已有配置\nwindow_ms=1300\n")

    def test_rotated_log(self):
        """从轮转前的偏移开始收集，排除旧行并保留各文件先后关系。"""
        log = self.root / "test.log"
        log.write_bytes(b"old\n")
        cursor = pi.log_cursor(log)
        with log.open("ab") as stream:
            stream.write(b"first\n")
        log.rename(self.root / "test.log.1")
        log.write_bytes(b"second\n")
        pi.copy_appended(log, cursor, self.out / "log")
        self.assertEqual((self.out / "log").read_bytes(), b"first\nsecond\n")


if __name__ == "__main__":
    unittest.main()
