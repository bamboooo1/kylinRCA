"""用真实 daemon 和临时追加文件验证服务诊断轮转，无需 systemd 或探针权限。"""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def exercise(root):
    """构造接近阈值的旧报告，检查同进程切换、重启追加、归档淘汰及故障退出。"""
    path = root / "diagnoses.ndjson"
    config = root / "daemon.conf"
    config.write_text(f"socket_path={root}/s\nwindow_ms=30\nenable_syscall=false\n"
                      "enable_cpu=false\nenable_io=false\nenable_lock=false\n")
    env = dict(os.environ, KYLINRCA_DIAGNOSES_PATH=str(path))
    old = b'{"old":"' + b'x' * (8 * 1024 * 1024 - 64) + b'"}\n'
    path.write_bytes(old)
    path.chmod(0o640)
    for i in range(1, 8):
        (root / f"diagnoses.ndjson.{i}").write_text(json.dumps(i) + "\n")

    def launch(target, expected=0):
        """将追加描述符交给子进程，正常时等待首次写入再请求尾窗，错误时检查退出码。"""
        before = path.stat().st_size
        with target.open("ab") as stream:
            proc = subprocess.Popen([sys.argv[1], "--config", config], stdout=stream,
                                    stderr=subprocess.PIPE, env=env)
            try:
                if not expected:
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        try:
                            if path.stat().st_size not in (0, before):
                                break
                        except FileNotFoundError:
                            # 旧文件已归档，新文件尚未创建。
                            pass
                        time.sleep(.01)
                    else:
                        raise AssertionError("未写入诊断报告")
                    proc.terminate()
                stderr = proc.communicate(timeout=3)[1]
                assert proc.returncode == expected, stderr
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    launch(path)
    assert (root / "diagnoses.ndjson.1").read_bytes() == old
    assert [json.loads((root / f"diagnoses.ndjson.{i}").read_text())
            for i in range(2, 8)] == list(range(1, 7))
    assert len(list(root.glob("diagnoses.ndjson.*"))) == 7
    assert path.stat().st_mode & 0o777 == 0o640
    first = path.read_bytes()
    launch(path)
    assert path.read_bytes().startswith(first)
    rows = [json.loads(line)["data"] for line in path.read_bytes().splitlines()]
    assert len(rows) >= 4 and rows[-1]["final"] and sum(row["final"] for row in rows) == 2
    launch(root / "wrong", 2)
    # 普通命令行重定向没有轮转回调。首次写入失败后应自动停止，不能等外部信号才检查。
    direct_env = os.environ.copy()
    direct_env.pop("KYLINRCA_DIAGNOSES_PATH", None)
    with open("/dev/full", "wb") as full:
        result = subprocess.run([sys.argv[1], "--config", config], stdout=full,
                                stderr=subprocess.PIPE, env=direct_env, timeout=3)
    assert result.returncode == 1 and b"Cannot write daemon reports" in result.stderr, result.stderr
    assert not (root / "s").exists()
    # 归档目标为目录时禁止继续无限追加，原活动文件仍可恢复。
    (root / "diagnoses.ndjson.7").unlink()
    (root / "diagnoses.ndjson.7").mkdir()
    path.write_bytes(old)
    launch(path, 1)
    assert path.read_bytes() == old


with tempfile.TemporaryDirectory() as directory:
    exercise(Path(directory))
