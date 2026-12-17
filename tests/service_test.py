"""CTest 在临时目录试装当前构建，不调用宿主 systemd，也不需要 BPF 权限。"""

from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BUILD = Path(sys.argv.pop(1))
CORE = sys.argv.pop(1) == "ON"
SCRIPT = Path(__file__).resolve().parents[1] / "scripts/service.py"


class ServiceTest(unittest.TestCase):
    def setUp(self):
        """每个测试独占一个空目录，所有文件只在该目录中创建并随测试清理。"""
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.config = self.root / "etc/kylinrca/kylinrca.conf"
        self.daemon = self.root / "usr/local/sbin/kylinrcad"
        self.probes = self.root / "usr/local/lib/kylinrca/bpf"

    def manage(self, *args, success=True):
        """测试从其他工作目录调用正式管理入口，返回输出供失败用例核对原因。"""
        result = subprocess.run([sys.executable, SCRIPT, *args, "--root", self.root],
                                cwd="/", text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        return result

    def test_install_update_uninstall(self):
        """核对产物、权限和初始开关，重装和卸载均须保留用户配置、额外探针和目录内的其他文件。"""
        self.manage("install", BUILD)
        expected = {"cpu.bpf.o", "syscall.bpf.o"}
        if not CORE:
            expected.update(("io.bpf.o", "lock.bpf.o"))
        self.assertEqual({p.name for p in self.probes.iterdir()}, expected)
        self.assertEqual(self.daemon.stat().st_mode & 0o777, 0o755)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
        self.assertEqual(len(list(self.config.parent.glob("*.conf"))), 6)
        for module in ("lock", "io"):
            self.assertIn(f"enable_{module}={'false' if CORE else 'true'}", self.config.read_text())
        reports = self.root / "var/log/kylinrca/diagnoses.ndjson"
        self.assertEqual(reports.stat().st_mode & 0o777, 0o640)
        reports.write_text("{}")
        custom = self.config.read_text().replace("window_ms=1000", "window_ms=321")
        self.config.write_text(custom)
        other = self.probes / "user.bpf.o"
        other.write_text("保留")
        self.manage("install", BUILD)
        self.assertEqual(self.config.read_text(), custom)
        self.manage("uninstall")
        self.manage("uninstall")
        self.assertEqual(reports.read_text(), "{}")
        self.assertFalse(self.daemon.exists())
        self.assertFalse((self.root / "etc/systemd/system/kylinrcad.service").exists())
        self.assertEqual(list(self.probes.iterdir()), [other])
        self.assertEqual(self.config.read_text(), custom)

    def assert_conflict(self, path, expected, actual):
        """用正式安装入口触发预设冲突，检查退出码、占用路径、类型和恢复指引，防止无关错误让测试误通过。"""
        result = self.manage("install", BUILD, success=False)
        self.assertEqual(result.returncode, 1)
        for detail in (f"冲突路径：{path}", f"期望类型：{expected}", f"实际类型：{actual}",
                       "核对来源", "备份", "重新执行"):
            self.assertIn(detail, result.stderr)

    def test_retry_after_config_conflict(self):
        """在配置目录位置放置普通文件，确认发布前停止，移走冲突后可直接重装和卸载。"""
        self.config.parent.parent.mkdir()
        self.config.parent.write_text("用户文件")
        self.assert_conflict(self.config.parent, "目录", "普通文件")
        self.assertEqual(self.config.parent.read_text(), "用户文件")
        self.assertFalse(self.daemon.exists())
        self.assertFalse((self.root / "var/log/kylinrca/diagnoses.ndjson").exists())
        self.config.parent.unlink()
        self.config.mkdir(parents=True)
        self.assert_conflict(self.config, "普通文件", "目录")
        self.assertFalse(self.daemon.exists())
        self.config.rmdir()
        self.manage("install", BUILD)
        self.assertTrue(self.daemon.is_file())
        self.manage("uninstall")
        self.assertFalse(self.daemon.exists())

    def test_retry_after_manifest_failure(self):
        """让清单发布失败，验证新文件全部回滚，原有配置与历史报告仍可用于重装。"""
        service = runpy.run_path(str(SCRIPT))
        report = self.root / "var/log/kylinrca/diagnoses.ndjson"
        for path in (self.config, report):
            path.parent.mkdir(parents=True)
            path.write_text("保留")
        replace = Path.replace

        def fail_manifest(source, target):
            """替代本次安装的 Path.replace，仅在写清单时模拟磁盘写入失败，其余文件正常发布。"""
            if target == self.root / service["MANIFEST"]:
                self.assertTrue(self.daemon.is_file())
                raise OSError("清单发布失败")
            return replace(source, target)

        with patch.object(Path, "replace", fail_manifest):
            with self.assertRaisesRegex(OSError, "清单发布失败"):
                service["manage"](self.root, BUILD)
        self.assertEqual({p for p in self.root.rglob("*") if p.is_file()}, {self.config, report})
        self.manage("install", BUILD)
        self.manage("uninstall")
        for path in (self.config, report):
            self.assertEqual(path.read_text(), "保留")

    def test_refuse_conflict(self):
        """未登记的同名文件不属于本次安装，安装和卸载都不得替换它。"""
        self.daemon.parent.mkdir(parents=True)
        self.daemon.write_text("已有程序")
        self.assert_conflict(self.daemon, "空闲路径", "普通文件")
        self.manage("uninstall")
        self.assertEqual(self.daemon.read_text(), "已有程序")

    def test_report_conflicts(self):
        """依次模拟报告上级目录被占用及报告路径指向其他文件，检查定位准确且不改动链接与目标。"""
        parent = self.root / "var"
        parent.write_text("保留")
        self.assert_conflict(parent, "目录", "普通文件")
        backup = self.root / "backup"
        parent.rename(backup)
        report = parent / "log/kylinrca/diagnoses.ndjson"
        report.parent.mkdir(parents=True)
        report.symlink_to(backup)
        self.assert_conflict(report, "普通文件", "符号链接")
        self.assertTrue(report.is_symlink())
        self.assertEqual(backup.read_text(), "保留")
        self.assertFalse(self.daemon.exists())

    def test_offline_boundary(self):
        """离线根目录内的链接指向外部时，安装必须在复制任何文件前停止。"""
        with tempfile.TemporaryDirectory() as other:
            (self.root / "usr").symlink_to(other)
            self.manage("install", BUILD, success=False)
            self.assertEqual(list(Path(other).iterdir()), [])

    def test_probe_path(self):
        """检查目录参数和缺失对象的错误路径，核心构建即使有残留对象也不能启用可选模块。"""
        self.manage("install", BUILD)
        for args in (["--bpf-dir"], ["--bpf-dir", "relative"], ["--bpf-dir", "/", "--bpf-dir", "/"]):
            result = subprocess.run([self.daemon, *args], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 2)
        self.config.write_text("enable_cpu=false\nenable_lock=false\nenable_io=false\n")
        missing = self.probes / "syscall.bpf.o"
        missing.unlink()
        command = [self.daemon, "--config", self.config, "--bpf-dir", self.probes]
        result = subprocess.run(command, text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn("[syscall] Cannot open BPF object: " + str(missing), result.stderr)
        if CORE:
            for module in ("lock", "io"):
                (self.probes / f"{module}.bpf.o").touch()
                self.config.write_text(f"enable_{module}=true\nenable_{'lock' if module == 'io' else 'io'}=false\n")
                result = subprocess.run(command, text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 2)
                self.assertIn(f"[{module}] Probe omitted by core-only build", result.stderr)


if __name__ == "__main__":
    unittest.main()
