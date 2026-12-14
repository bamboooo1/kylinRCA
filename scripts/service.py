"""从项目根目录或其他工作目录安装、更新、卸载 kylinrcad。指定 --root 可离线检查文件布局。"""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

PROJECT = Path(__file__).resolve().parents[1]
UNIT = "kylinrcad.service"
SHARE = Path("usr/local/share/kylinrca")
MANIFEST = SHARE / "installed.txt"
BPF = Path("usr/local/lib/kylinrca/bpf")
CONFIG = Path("etc/kylinrca")
MODULES = ("syscall", "cpu", "lock", "io", "memory")


def files(build, core):
    """安装与卸载共用此清单。按构建模式返回目标、来源及权限，正式配置单独初始化并永久保留。"""
    managed = {
        Path("usr/local/sbin/kylinrcad"): (build / "kylinrcad", 0o755),
        Path("usr/local/bin/kylinrca_client"): (build / "kylinrca_client", 0o755),
        Path("etc/systemd/system") / UNIT: (PROJECT / "packaging" / UNIT, 0o644),
    }
    for module in ("syscall", "cpu") if core else ("syscall", "cpu", "lock", "io"):
        name = module + ".bpf.o"
        managed[BPF / name] = (build / name, 0o644)
    for module in ("kylinrca", *MODULES, "memory-only"):
        name = module + ".conf.example"
        managed[SHARE / "examples" / name] = (PROJECT / "config" / name, 0o644)
    return managed


def publish(path, content, mode):
    """安装时把内容写到目标目录下的临时文件，再原子替换，避免覆盖正在运行的可执行文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        temporary = Path(out.name)
        try:
            out.write(content)
            out.flush()
            temporary.chmod(mode)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def manage(root, build):
    """命令入口传入目标根目录和可选构建目录。先检查来源和已登记文件，再更新或停服卸载，离线时不操作宿主服务。"""
    live = root == Path("/")
    manifest = root / MANIFEST
    previous = set()
    # 离线根目录也可能已有符号链接，写入和卸载都不能越过指定目录。
    if not live:
        for directory in {p.parent for p in files(PROJECT, False)} | {SHARE, CONFIG, Path("var/log/kylinrca")}:
            (root / directory).resolve().relative_to(root)
    if manifest.is_symlink():
        raise ValueError(f"安装清单不能是符号链接：{manifest}")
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
            if target not in previous and os.path.lexists(root / target):
                raise ValueError(f"已有未登记文件，请先核对：{root / target}")
        # systemd 在创建 LogsDirectory 之前就可能打开标准输出，首次启动前须先备好报告目录。
        reports = root / "var/log/kylinrca"
        reports.mkdir(mode=0o750, parents=True, exist_ok=True)
        report = reports / "diagnoses.ndjson"
        if not os.path.lexists(report):
            report.touch(mode=0o640, exist_ok=False)
        elif report.is_symlink() or not report.is_file():
            raise ValueError(f"诊断输出必须是普通文件：{report}")
        for target, (source, permissions) in current.items():
            publish(root / target, source.read_bytes(), permissions)
        for module in ("kylinrca", *MODULES):
            config = root / CONFIG / (module + ".conf")
            if os.path.lexists(config):
                continue
            contents = (root / SHARE / "examples" / (config.name + ".example")).read_bytes()
            if core and module == "kylinrca":
                contents = contents.replace(b"enable_lock=true", b"enable_lock=false")
                contents = contents.replace(b"enable_io=true", b"enable_io=false")
            publish(config, contents, 0o640)
    elif not previous:
        print("未找到安装清单，未删除任何文件")
        return
    elif live:
        subprocess.run(["systemctl", "stop", UNIT], check=True)
        subprocess.run(["systemctl", "disable", UNIT], check=True)

    # 降级到核心构建时只移除旧清单登记过的可选探针，卸载同样不扫描目录删除文件。
    for target in previous.difference(current):
        (root / target).unlink(missing_ok=True)
    if build:
        publish(manifest, "".join(f"{path}\n" for path in sorted(current)).encode(), 0o644)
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
    try:
        manage(args.root.resolve() if args.root else Path("/"), args.build)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"操作失败：{error}\n")
