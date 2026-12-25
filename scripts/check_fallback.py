"""同一完整构建的双内核对照。只启动临时实例，不更改内核、安装目录或系统服务。"""

import argparse
import json
from pathlib import Path
import platform
import subprocess
import tempfile
import time

from check_ipc import check_top
from check_pi_service import cli
from check_shutdown import check_program_release, process_resources
from validation_common import (MODULES, QueryLog, read_daemon_reports, require, run, save,
                               start_daemon, stop_monitor, write_case_config, write_rules)


def rejected(build, directory, sock, enabled, marker, *, allow=True, options=(), code=1):
    """验证失败发生在预期阶段，保留退出码和日志，禁止错误配置意外进入服务状态。"""
    directory.mkdir()
    config = directory / "daemon.conf"
    settings = {"allow_module_fallback": "true"} if allow else {}
    write_case_config(config, enabled, socket_path=sock, **settings)
    result = subprocess.run([build / "kylinrcad", "--config", config, *options],
                            text=True, capture_output=True, timeout=15)
    (directory / "daemon.log").write_text(result.stderr)
    save(directory / "results.json", dict(daemon_exit=result.returncode, socket_removed=not sock.exists()))
    require(result.returncode == code and marker in result.stderr and "[daemon] Ready" not in result.stderr
            and not sock.exists(), f"启动失败阶段或清理不符合预期，见 {directory}/daemon.log")


def samples_ready(status):
    """按实际开关检查各模块。首窗可能已有 Memory 读数但 CPU 尚无差分，仅等待明确的待采样状态。"""
    ready = True
    for name, enabled in status["modules"].items():
        state = status["memory"]["state"] if name == "memory" else status["sampling"][name]
        if enabled and state == "waiting_for_sample":
            ready = False
        else:
            require(state == ("ok" if enabled else "disabled"),
                    f"快照 {status['snapshot_id']} 的 {name} 采样状态异常 {state}")
    if ready:
        require(status["memory"]["sample"] is not None, "Memory 已就绪但缺少样本")
    return ready


def check_running(build, directory, sock, enabled, stages):
    """使用真实 CLI 检查请求与实际开关。取得两个有新样本和测试诊断的完整窗口，最后核对尾窗。"""
    directory.mkdir()
    requested = write_case_config(directory / "daemon.conf", enabled, socket_path=sock,
                                  window_ms=500, allow_module_fallback="true")
    active = {name: on and name not in stages for name, on in requested.items()}
    rules = directory / "memory.conf"
    # 只验证降级后的诊断通路，不在小内存机器上人为制造内存耗尽。
    write_rules(rules, dict(sample_interval_ms=150, available_trigger_percent=99.99,
                            available_recovery_percent=100, trigger_samples=1))
    daemon = start_daemon(build, directory, options=["--memory-config", rules])
    result = dict(pid=daemon.pid, samples=[], passed=False)
    try:
        with (directory / "cli-queries.jsonl").open("w") as stream:
            queries = QueryLog(stream)
            deadline = time.monotonic() + 10
            while len(result["samples"]) < 2:
                require(time.monotonic() < deadline, "未取得两次同批的完整窗口")
                status = cli(sock, "status", queries, client=build / "kylinrca_client")
                require(status["pid"] == daemon.pid and status["allow_module_fallback"] is True
                        and status["requested_modules"] == requested and status["modules"] == active,
                        "请求、实际启用或进程身份不符")
                reasons = status["degraded_modules"]
                require(set(reasons) == set(stages), "降级模块范围不符")
                for name, stage in stages.items():
                    item = reasons[name]
                    require(item["stage"] == stage and item["reason"] and
                            item["status"] == ("not_built" if stage == "build" else "unsupported"),
                            f"{name} 降级原因不符")
                sample = status["memory"]["sample"]
                if not samples_ready(status) or (result["samples"] and sample["end_ns"] <= result["samples"][-1]):
                    time.sleep(.08)
                    continue
                top, report = [cli(sock, cmd, queries, client=build / "kylinrca_client")
                               for cmd in ("top", "report")]
                if not status["snapshot_id"] == top["snapshot_id"] == report["snapshot_id"]:
                    continue
                require(report["window_complete"] and not report["final"], "未取得完整业务窗口")
                check_top(top, status)
                for name, on in active.items():
                    require((report[name] is not None) == on,
                            f"快照 {status['snapshot_id']} 的 {name} 报告与实际开关不符")
                require(any(d["type"] == "MEMORY_PRESSURE" for d in report["diagnoses"]),
                        "未观察到测试阈值触发的 Memory 诊断")
                result["samples"].append(sample["end_ns"])
                result.update(modules=active, degraded_modules=reasons)
        if active["syscall"]:
            result["resources"] = process_resources(daemon.pid)
            require(result["resources"]["programs"], "未找到已加载的程序")
    finally:
        stop_monitor(daemon)
        result.update(daemon_exit=daemon.returncode, socket_removed=not sock.exists())
        save(directory / "results.json", result)
    require(result["daemon_exit"] == 0 and result["socket_removed"], "退出或 Socket 清理失败")
    rows = read_daemon_reports(directory / "daemon.json")
    require(rows and rows[-1]["final"] and sum(row["final"] for row in rows) == 1, "尾窗不唯一")
    require(all(row[name] is None for row in rows for name, on in active.items() if not on),
            "停用模块产生了窗口数据")
    if active["syscall"]:
        check_program_release(result["resources"]["programs"])
    result["passed"] = True
    save(directory / "results.json", result)


def bpf_ids():
    """在独立验收设备上比较故障注入前后的内核对象 ID，检查程序、映射和挂载残留。"""
    return {kind: sorted(item["id"] for item in json.loads(run(["bpftool", "-j", kind, "show"])))
            for kind in ("prog", "map", "link")}


def partial_failure(build, directory, sock):
    """复用进程内 FD 回归，再令实际 daemon 挂载 Syscall 后打开损坏的 CPU 对象。"""
    before = bpf_ids()
    with (directory / "live.log").open("w") as log:
        subprocess.run([build / "kylinrca_capability_test", "--live"], stdout=log,
                       stderr=subprocess.STDOUT, check=True, timeout=30)
    probes = directory / "invalid"
    probes.mkdir()
    (probes / "syscall.bpf.o").symlink_to(build / "syscall.bpf.o")
    (probes / "cpu.bpf.o").write_bytes(b"invalid ELF")
    failed = directory / "partial"
    rejected(build, failed, sock, MODULES, "[cpu] Cannot open BPF object", options=["--bpf-dir", probes])
    require("[syscall] BPF probe attached" in (failed / "daemon.log").read_text(), "未完成首个探针挂载")
    deadline = time.monotonic() + 5
    while True:
        after = bpf_ids()
        added = {k: sorted(set(after[k]) - set(before[k])) for k in before}
        if not any(added.values()) or time.monotonic() >= deadline:
            break
        time.sleep(.2)
    save(failed / "objects.json", dict(before=before, after=after, added=added))
    require(not any(added.values()), f"故障测试后仍有新增内核对象 {added}")


def main():
    """原厂内核先保存缺 BTF 证据，恢复后比对相同构建的校验和，再验证全部请求重新生效。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--phase", choices=("stock", "recovered"), required=True)
    args = parser.parse_args()
    build = args.build.resolve()
    directory = args.output.resolve() / args.phase
    directory.mkdir(parents=True, mode=0o700)
    print("验收记录", directory, flush=True)
    btf = Path("/sys/kernel/btf/vmlinux")
    binaries = ["kylinrcad", "kylinrca_client", "kylinrca_capability_test",
                "syscall.bpf.o", "cpu.bpf.o", "lock.bpf.o", "io.bpf.o"]
    checksums = run(["sha256sum", *(build / name for name in binaries)]).splitlines()
    result = dict(passed=False, kernel=platform.release(), architecture=platform.machine(),
                  btf=run(["sha256sum", btf]) if btf.exists() else None, checksums=checksums)
    save(directory / "results.json", result)
    with tempfile.TemporaryDirectory(prefix="krca76-") as tmp:
        sock = Path(tmp) / "daemon.sock"
        if args.phase == "stock":
            require(not result["btf"], "当前内核已有标准 BTF，请核对启动内核")
            rejected(build, directory / "strict", sock, MODULES, "No runtime kernel BTF", allow=False)
            probes = [name for name in MODULES if name != "memory"]
            rejected(build, directory / "none", sock, probes, "No usable modules")
            check_running(build, directory / "fallback", sock, MODULES, dict.fromkeys(probes, "btf"))
        else:
            stock = json.loads((directory.parent / "stock/results.json").read_text())
            require(result["btf"] and stock["passed"] and stock["checksums"] == checksums
                    and stock["architecture"] == result["architecture"] and stock["kernel"] != result["kernel"],
                    "内核未切换、原厂对照未通过或构建产物已变化")
            partial_failure(build, directory, sock)
            check_running(build, directory / "restored", sock, MODULES, {})
    result["passed"] = True
    save(directory / "results.json", result)
    print("PASS", args.phase)


if __name__ == "__main__":
    main()
