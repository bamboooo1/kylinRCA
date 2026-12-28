"""从项目根目录或其他工作目录安装、更新、卸载 kylinrcad。指定 --root 可离线检查文件布局。"""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid

PROJECT = Path(__file__).resolve().parents[1]
UNIT = "kylinrcad.service"
SHARE = Path("usr/local/share/kylinrca")
MANIFEST = SHARE / "installed.txt"
BPF = Path("usr/local/lib/kylinrca/bpf")
CONFIG = Path("etc/kylinrca")
REPORTS = Path("var/log/kylinrca")
MODULES = ("syscall", "cpu", "lock", "io", "memory")


def files(build, core):
    """安装与卸载共用此清单。按构建模式返回目标、来源及权限，正式配置单独初始化并永久保留。"""
    managed = {
        Path("usr/local/sbin/kylinrcad"): (build / "kylinrcad", 0o755),
        Path("usr/local/bin/kylinrca_client"): (build / "kylinrca_client", 0o755),
        Path("etc/systemd/system") / UNIT: (PROJECT / "packaging" / UNIT, 0o644),
        Path("etc/systemd/journald@kylinrca.conf"): (PROJECT / "packaging/journald@kylinrca.conf", 0o644),
    }
    for module in ("syscall", "cpu") if core else ("syscall", "cpu", "lock", "io"):
        name = module + ".bpf.o"
        managed[BPF / name] = (build / name, 0o644)
    for module in ("kylinrca", *MODULES, "memory-only"):
        name = module + ".conf.example"
        managed[SHARE / "examples" / name] = (PROJECT / "config" / name, 0o644)
    return managed


def publish(path, content, mode):
    """安装时在已准备好的父目录写临时文件，关闭成功后设置权限并原子替换目标，失败时清理临时文件。"""
    out = tempfile.NamedTemporaryFile(dir=path.parent, delete=False)
    temporary = Path(out.name)
    try:
        with out:
            out.write(content)
        temporary.chmod(mode)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def path_conflict(path, purpose, expected):
    """预检查出冲突时，根据占用路径、用途和预期类型生成异常。优先识别链接，避免误导用户移动链接目标。"""
    if path.is_symlink():
        actual = "符号链接"
    elif path.is_dir():
        actual = "目录"
    elif path.is_file():
        actual = "普通文件"
    else:
        actual = "特殊文件"
    return ValueError(
        f"{purpose}路径冲突。\n冲突路径：{path}\n期望类型：{expected}\n实际类型：{actual}\n"
        "请先核对来源和用途，确认可以移动后，将冲突项移至其他路径备份，再重新执行原命令。"
    )


def restore(backup, path):
    """回滚栈用旧硬链接恢复目标。替换失败则保留备份，异常中包含两个路径。"""
    backup.replace(path)
    # 若尚未更新，两个名字仍指向同一 inode，replace 不会移走备份名。
    backup.unlink(missing_ok=True)


def manage(root, build):
    """命令入口传入目标根目录和可选构建目录。先检查来源和已登记文件，再更新或停服卸载，离线时不操作宿主服务。"""
    live = root == Path("/")
    manifest = root / MANIFEST
    previous = set()
    # 离线操作不能越过指定目录。安装时逐级检查，报出真正被占用的父路径。
    directories = {p.parent for p in files(PROJECT, False)} | {SHARE, CONFIG, REPORTS}
    for directory in sorted(directories):
        if not live:
            (root / directory).resolve().relative_to(root)
        if build:
            path = root
            for part in directory.parts:
                path /= part
                if os.path.lexists(path) and not path.is_dir():
                    purpose = "配置目录" if path == root / CONFIG else "安装目录"
                    raise path_conflict(path, purpose, "目录")
    if manifest.is_symlink() or (manifest.exists() and not manifest.is_file()):
        raise path_conflict(manifest, "安装清单", "普通文件")
    if manifest.exists():
        previous = {Path(line) for line in manifest.read_text().splitlines()}
        if not previous or not previous.issubset(files(PROJECT, False)):
            raise ValueError(f"安装清单无效，已停止操作：{manifest}")

    current = {}
    if build:
        cache = (build / "CMakeCache.txt").read_text().splitlines()
        mode = next((line.split("=", 1)[1].upper() for line in cache
                     if line.startswith("KYLINRCA_CORE_ONLY:BOOL=")), "")
        if mode not in ("ON", "OFF", "TRUE", "FALSE", "YES", "NO", "1", "0"):
            raise ValueError("请用 -DKYLINRCA_CORE_ONLY=ON 或 OFF 重新配置并构建")
        core = mode in ("ON", "TRUE", "YES", "1")
        current = files(build, core)
        for target, (source, _) in current.items():
            if not source.is_file():
                raise ValueError(f"缺少安装来源：{source}")
            path = root / target
            if os.path.lexists(path) and target not in previous:
                raise path_conflict(path, "未登记文件", "空闲路径（禁止覆盖未登记文件）")
        # 降级时要移除的探针也要检查，避免备份意外出现的链接。
        for target in previous:
            path = root / target
            if os.path.lexists(path) and (path.is_symlink() or not path.is_file()):
                raise path_conflict(path, "已登记文件", "普通文件")
        configs = [root / CONFIG / (module + ".conf") for module in ("kylinrca", *MODULES)]
        for config in configs:
            if os.path.lexists(config) and not config.is_file():
                raise path_conflict(config, "配置文件", "普通文件")
        report = root / REPORTS / "diagnoses.ndjson"
        if os.path.lexists(report) and (report.is_symlink() or not report.is_file()):
            raise path_conflict(report, "诊断报告", "普通文件")
        # 所有路径检查通过后再创建目录。systemd 启动前还需准备好标准输出文件。
        for directory in directories - {REPORTS}:
            (root / directory).mkdir(parents=True, exist_ok=True)
        report.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    elif not previous:
        print("未找到安装清单，未删除任何文件")
        return
    elif live:
        subprocess.run(["systemctl", "stop", UNIT], check=True)
        subprocess.run(["systemctl", "disable", UNIT], check=True)

    # 先在旧文件所在目录建立硬链接，允许 /etc 与 /usr 位于不同的文件系统。
    backups = {}
    with ExitStack() as rollback:
        if build:
            for target in sorted(previous):
                path = root / target
                if not path.exists():
                    continue
                backup = path.with_name(f".{path.name}.{uuid.uuid4().hex}.bak")
                os.link(path, backup)
                backups[target] = backup
                rollback.callback(restore, backup, path)

            if not os.path.lexists(report):
                report.touch(mode=0o640, exist_ok=False)
                rollback.callback(report.unlink, missing_ok=True)
            for target, (source, permissions) in current.items():
                path = root / target
                publish(path, source.read_bytes(), permissions)
                # 旧清单登记过但更新前已经缺失的文件也要恢复为空闲路径。
                if target not in backups:
                    rollback.callback(path.unlink, missing_ok=True)
            for config in configs:
                if os.path.lexists(config):
                    continue
                contents = (root / SHARE / "examples" / (config.name + ".example")).read_bytes()
                if core and config.name == "kylinrca.conf":
                    contents = contents.replace(b"enable_lock=true", b"enable_lock=false")
                    contents = contents.replace(b"enable_io=true", b"enable_io=false")
                publish(config, contents, 0o640)
                rollback.callback(config.unlink, missing_ok=True)

        # 降级到核心构建时只移除旧清单登记过的可选探针，卸载同样不扫描目录删除文件。
        for target in previous.difference(current):
            (root / target).unlink(missing_ok=True)
        if build:
            publish(manifest, "".join(f"{path}\n" for path in sorted(current)).encode(), 0o644)
            rollback.pop_all()
            # 清单已提交，备份清理失败不能再触发回滚。
            for backup in backups.values():
                try:
                    backup.unlink()
                except OSError as error:
                    print(f"更新已提交，旧备份清理失败：{error}", file=sys.stderr)
        else:
            manifest.unlink()
    if live:
        subprocess.run(["systemctl", "daemon-reload"], check=True)
    print("安装完成，已有配置保留，启动或更新运行中的服务请执行 systemctl restart kylinrcad"
          if build else "卸载完成，用户配置和诊断记录已保留")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "uninstall"))
    parser.add_argument("build", type=Path, nargs="?", help="安装时指定 CMake 构建目录")
    parser.add_argument("--root", type=Path, help="离线目标目录，不能为 /")
    args = parser.parse_args()
    if (args.action == "install") != (args.build is not None):
        parser.error("install 需要构建目录，uninstall 不接收构建目录")
    if args.root is not None and args.root.resolve() == Path("/"):
        parser.error("离线目录不能是 /")
    if args.root is None and os.geteuid() != 0:
        parser.error("操作本机服务需要 root 权限，离线试装请指定 --root")
    if args.root is None and (not shutil.which("systemctl") or not Path("/run/systemd/system").is_dir()):
        parser.error("本机安装或卸载需要 systemd 和 systemctl，离线试装请指定 --root")
    try:
        manage(args.root.resolve() if args.root else Path("/"), args.build)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"操作失败：{error}\n")
