"""#74 三轮交叉对照。只编排固定版本的 benchmark.py，逐场证据和清理由其负责。"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

W6 = "0b3fbec93fcca2a5a4a0c70bdf4bdfb704f998a1"
W7 = "24098f1327693058008abfdab20f62c31decdfae"
GROUPS = {"w6": ("w6", W6, "full"), "full": ("w7", W7, "full"), "embedded": ("w7", W7, "embedded")}
# 固定三种采样周期。两种预设各自决定公共窗口、普通队列和内核表容量。
COMMON = ["--mode", "isolated", "--kernel-metrics", "--duration", "10", "--warmup", "4",
          "--cooldown", "6", "--recovery", "30", "--cpu-ms", "1000", "--memory-ms", "1000",
          "--memory-mib", "128", "--poll-ms", "400", "--ipc-rounds", "250", "--ipc-interval-ms", "100"]


def plan():
    """每轮每组出现一次，三组各在首、中、末位置运行一次，避免始终由同一组承担冷启动。"""
    groups = list(GROUPS)
    for i in range(len(groups)):
        for group in groups[i:] + groups[:i]:
            yield f"{i + 1:02}-{group}", group


def arguments(root, output, group):
    """生成本组采集参数。两份目标独立构建，基线也由 W7 的同一份工具驱动。"""
    source, sha, profile = GROUPS[group]
    return [*COMMON, "--build", str(root / source / "build"), "--target-sha", sha,
            "--profile", profile, "--output", str(output)]


def preflight(root):
    """两份源码、工具提交及编译选项均需匹配，启动第一组前就拒绝错误目录或旧配置。"""
    for source, sha in (("w6", W6), ("w7", W7)):
        path = root / source
        git = ["git", "-c", f"safe.directory={path}", "-C", path]
        if (subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip() != sha
                or subprocess.check_output([*git, "status", "--porcelain"])):
            raise ValueError(f"{path} 提交不符或工作区不干净")
        cache = (path / "build/CMakeCache.txt").read_text().splitlines()
        if not {f"CMAKE_HOME_DIRECTORY:INTERNAL={path}", "CMAKE_CXX_FLAGS:STRING=-O2",
                "KYLINRCA_CORE_ONLY:BOOL=OFF"}.issubset(cache):
            raise ValueError(f"{path} 需要独立的 -O2 完整构建")
        for name in ("kylinrcad", "kylinrca_client", "kylinrca_lock_test"):
            if not os.access(path / "build" / name, os.X_OK):
                raise ValueError(f"{path} 尚未构建 {name}")


def can_continue(rows):
    """完整跑完七场且已回收本组资源才可换组。诊断未命中、内核丢弃等失败仍原样计入结果。"""
    if len(rows) != 7:
        return False
    for row in rows:
        if row.get("interrupted"):
            return False
        if row["outcome"] == "skipped":
            continue
        cleanup = row["cleanup"]
        if not cleanup.get("socket_removed") or cleanup.get("daemon_exit") != 0:
            return False
        if not cleanup.get("child_reaped", True) or not cleanup.get("image_removed", True):
            return False
    return True


def main():
    """只写新目录。完整采集后保留失败和跳过，清理失败、中断或未跑完一组时停止。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="含 w6 和 w7 干净检出的父目录")
    parser.add_argument("output", type=Path, help="新建证据目录")
    parser.add_argument("--check", action="store_true", help="仅检查构建和顺序，不加载探针")
    args = parser.parse_args()
    root, output = args.root.resolve(), args.output.resolve()
    preflight(root)
    if args.check:
        print("构建预检通过", *dict(plan()))
        return 0
    if os.geteuid():
        parser.error("真实采集需要 BPF 权限，请使用 sudo")
    os.umask(0o077)
    output.mkdir(parents=True)
    print("验收记录", output, flush=True)
    record = dict(matrix_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), runs={})
    for name, group in plan():
        directory = output / name
        cmd = [sys.executable, "-B", str(root / "w7/scripts/benchmark.py"), *arguments(root, directory, group)]
        print(name, flush=True)
        code = subprocess.run(cmd).returncode
        record["runs"][name] = code
        (output / "matrix.json").write_text(json.dumps(record, indent=2) + "\n")
        if not (directory / "results.json").is_file():
            return 1
        rows = json.loads((directory / "results.json").read_text())["cases"]
        if not can_continue(rows):
            return 1
    codes = set(record["runs"].values())
    return 1 if codes - {0, 2} else max(codes)


if __name__ == "__main__":
    raise SystemExit(main())
