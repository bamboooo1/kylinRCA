"""离线复核 #74 单个平台的三轮记录，按场景生成资源、诊断、IPC 和内核对照。"""

import argparse
from collections import Counter
import json
from pathlib import Path
from statistics import median

import benchmark as bench
import benchmark_matrix as matrix
from check_ipc import COMMANDS, EVENT_MODULES
from validation_common import MODULES, read_daemon_reports, require, save


def spread(values):
    """取每轮统计量的中位数和极值，不把缺测当零，也不按轮内样本数加权。"""
    valid = [v for v in values if v is not None]
    if not valid:
        return None
    return dict(n=len(valid), median=median(valid), low=min(valid), high=max(valid))


def change(before, after):
    """仅比较两组三次均有效的指标。基数为零只报绝对差，范围接触也不确认下降。"""
    if not before or not after or before["n"] != 3 or after["n"] != 3:
        return None
    delta = after["median"] - before["median"]
    return dict(delta=delta, percent=100 * delta / before["median"] if before["median"] else None,
                lower=after["high"] < before["low"])


def verify_run(path, group, env, result):
    """使用原机路径复核参数，允许整包异地分析。拒绝换版、改参数、缺场或记录顺序不符。"""
    _, sha, profile = matrix.GROUPS[group]
    output = Path(env["arguments"][-1])
    expected = matrix.arguments(Path(env["source"]).parent, output, group)
    require(env["target_sha"] == result["target_sha"] == sha and env["tool_sha"] == matrix.W7
            and not env["target_status"] and not env["tool_status"], f"{path} 版本不符")
    require(env["build_mode"] == "full" and env["btf_sha256"] and result["mode"] == "isolated"
            and output.name == path.name and env["arguments"] == expected
            and "CMAKE_CXX_FLAGS:STRING=-O2" in (path / "CMakeCache.txt").read_text().splitlines(),
            f"{path} 构建或参数不符")
    require(tuple(c["name"] for c in result["cases"]) == bench.CASES, f"{path} 场景不完整")
    for case in result["cases"]:
        if case["outcome"] != "passed":
            continue
        preset = (2000, 4096) if profile == "embedded" else (1000, 16384)
        require(case["profile"] == profile and (case["window_ms"], case["queue_capacity"]) == preset
                and case["cpu_ms"] == case["memory_ms"] == case["resource_interval_ms"] == 1000
                and case["enabled_modules"] == dict.fromkeys(MODULES, True), f"{path} 实际配置不符")


def memory_samples(reports, task):
    """仅累计完全落入负载区间的完整公共窗，返回定时读数与覆盖秒数，缺窗时不推算读数。"""
    windows = [r for r in reports if r["window_complete"] and not r["final"]
               and task["started_ns"] <= r["window_start_ns"] < r["window_end_ns"] <= task["stopped_ns"]]
    count = sum(r["memory"]["sample_count"] for r in windows) if windows and all(
        r["memory"] is not None for r in windows) else None
    return count, sum(r["window_end_ns"] - r["window_start_ns"] for r in windows) / bench.NS


def measurements(path, case):
    """重读同实例采样与主阶段端点，沿用采集器统计口径。内核与窗口使用不同的时钟，分别输出。"""
    name, task = case["name"], case["target"]
    rows = [json.loads(line) for line in (path / "resources.ndjson").read_text().splitlines()]
    bench.check_samples(rows, case["instance"])
    phase = name if name in ("idle", "ipc") else "load"
    stats = bench.summarize_phase(rows, task["started_ns"], task["stopped_ns"],
                                  case["resource_interval_ms"], case["enabled_modules"])
    require(stats == case["metrics"][phase] and not stats["missing_estimate"], f"{path} 资源记录不符")
    values = {key: stats[key] for key in ("duration_s", "rss_growth_kib", "queue_dropped", "pending_dropped",
                                          "samples", "max_gap_ms", "repeated_snapshots")}
    for field in ("cpu_percent", "rss_kib", "threads", "fd_count", "queue_depth", "pending_depth"):
        for metric in ("mean", "p95" if field == "cpu_percent" else "peak"):
            values[f"{field}_{metric}"] = stats[field][metric]
    for key, peak in case["instance_peaks"].items():
        values[f"instance_{key}"] = peak
    reports = read_daemon_reports(path / "diagnoses.ndjson")
    values["memory_samples"], values["memory_seconds"] = memory_samples(reports, task)
    kernel = case["kernel"]
    counts = bench.kernel_metrics.summarize(kernel)
    require(counts == kernel["summary"], f"{path} 内核统计不符")
    maps = kernel["maps"]
    values["map_bytes"] = (sum(m["bytes_memlock"] for m in maps)
                           if maps and all("bytes_memlock" in m for m in maps) else None)
    for module in EVENT_MODULES:
        values[f"{module}_consumed_s"] = stats["events_per_sec"][module]["mean"]
        values[f"{module}_emitted_s"] = counts[module]["emitted_per_sec"]
        for key, value in counts[module]["delta"].items():
            values[f"{module}_{key}"] = value
    if name in MODULES:
        require(case.get("evidence") and case.get("diagnosis") and case.get("recovery"),
                f"{path} 缺少目标、诊断或恢复记录")
        values.update(trigger_ms=case["trigger_ms"], recovery_ms=case["recovery"]["elapsed_ms"])
    elif name == "ipc":
        queries = [json.loads(line) for line in (path / "ipc/queries.jsonl").read_text().splitlines()]
        commands = bench.check_ipc.summarize(queries)
        require(commands == case["ipc"]["commands"] and all(c["success"] == 250 and not c["failed"]
                                                           for c in commands.values()), f"{path} IPC 记录不符")
        for command, data in commands.items():
            for key, value in data.items():
                values[f"{command}_{key}"] = value
    return dict(values=values, first_cpu_reason=rows[0].get("cpu_percent_reason"),
                invalid_reasons=stats["invalid_reasons"])


def aggregate(rows):
    """同组同场景先计通过、失败、跳过。命中率以未跳过的模块场次为分母，性能只统计通过场次。"""
    counts = Counter(r["outcome"] for r in rows)
    valid = [r["values"] for r in rows if r["outcome"] == "passed"]
    keys = sorted(set().union(*valid))
    result = dict(passed=counts["passed"], failed=counts["failed"], skipped=counts["skipped"],
                  metrics={k: spread(v.get(k) for v in valid) for k in keys})
    if rows[0]["name"] in MODULES:
        attempted = [r for r in rows if r["outcome"] != "skipped"]
        hits = sum(r["hit"] for r in attempted)
        result.update(hits=hits, attempts=len(attempted), recovered=sum(r["recovered"] for r in attempted),
                      hit_percent=100 * hits / len(attempted) if attempted else None)
    return result


def losses(case):
    """保留每场可观测的损失，包括因丢弃判失败的场次。缺少任一端点时不推断差值。"""
    data = {}
    if "before" in case and "after" in case:
        before, after = case["before"], case["after"]
        data["queue"] = after["queue_dropped"] - before["queue_dropped"]
        data["pending"] = after["pending_events"]["capacity_drops"] - before["pending_events"]["capacity_drops"]
    for module, stats in case.get("kernel", {}).get("summary", {}).items():
        for key, count in stats["delta"].items():
            if key.endswith(("update_fail", "delete_fail", "ringbuf_drop")):
                data[f"{module}_{key}"] = count
    return data


def compare(root):
    """按清单复核每组来源。异常场景原样保留，拒绝拼接不同平台或同一提交的不同制品。"""
    manifest = json.loads((root / "matrix.json").read_text())
    require(manifest["matrix_sha256"] == bench.digest(Path(matrix.__file__))
            and list(manifest["runs"]) == list(dict(matrix.plan())), "编排脚本不符或九组未完成")
    platform, artifacts, rows = {}, {}, []
    for run, group in matrix.plan():
        path = root / run
        env = json.loads((path / "environment.json").read_text())
        result = json.loads((path / "results.json").read_text())
        verify_run(path, group, env, result)
        source_root = str(Path(env["arguments"][-1]).parent)
        require(platform.setdefault("evidence", source_root) == source_root, f"{run} 原始目录不符")
        for key in ("arch", "kernel", "os", "python", "cpus", "btf_sha256", "versions", "tool_files", "build_type"):
            require(platform.setdefault(key, env[key]) == env[key], f"{run} 环境变化 {key}")
        sha = env["target_sha"]
        require(artifacts.setdefault(sha, env["artifacts"]) == env["artifacts"], f"{run} 制品变化")
        outcomes = {c["outcome"] for c in result["cases"]}
        code = 1 if "failed" in outcomes else 2 if "skipped" in outcomes else 0
        require(manifest["runs"][run] == code and result["complete"] == (code == 0), f"{run} 退出状态不符")
        for c in result["cases"]:
            directory = path / c["directory"]
            require(c == json.loads((directory / "result.json").read_text()), f"{directory} 分场记录不符")
            row = dict(run=run, group=group, name=c["name"], outcome=c["outcome"], reason=c.get("reason"),
                       hit=bool(c.get("evidence") and c.get("diagnosis")), recovered=bool(c.get("recovery")),
                       cleanup=c["cleanup"], losses=losses(c), path=str(directory.relative_to(root)))
            if c["outcome"] == "passed":
                require(not any(row["losses"].values()), f"{directory} 通过场次存在损失")
                row.update(measurements(directory, c))
            rows.append(row)
    groups = {g: {name: aggregate([r for r in rows if r["group"] == g and r["name"] == name])
                  for name in bench.CASES} for g in matrix.GROUPS}
    changes = {}
    for old, new in (("w6", "full"), ("full", "embedded")):
        changes[f"{old}-{new}"] = {}
        for name in bench.CASES:
            a, b = (groups[g][name]["metrics"] for g in (old, new))
            changes[f"{old}-{new}"][name] = {k: change(a.get(k), b.get(k))
                                            for k in ("cpu_percent_mean", "rss_kib_mean")}
    return dict(root=str(root), platform=platform, artifacts=artifacts, manifest=manifest,
                rows=rows, groups=groups, changes=changes)


def interval(stat):
    """每个单元格展示有效轮次的中位数及范围，少于三轮时显式提示样本数。"""
    if not stat:
        return "—"
    suffix = f" n={stat['n']}" if stat["n"] < 3 else ""
    return f"{stat['median']:.2f} [{stat['low']:.2f}, {stat['high']:.2f}]{suffix}"


def difference(value):
    """显示候选减基准的绝对值和相对变化，保留零基数的不可比标记。"""
    if not value:
        return "不足三轮"
    percent = value["percent"]
    return f"{value['delta']:+.2f} / " + ("—" if percent is None else f"{percent:+.2f}%")


def report(result):
    """按单一平台整理交接表，保留异常路径。所有指标均可回查对应场次，避免跨场景平均。"""
    platform = result["platform"]
    lines = ["# W7 性能对照", "", f"{platform['arch']} · {platform['kernel']} · `{platform['evidence']}`",
             "", f"W6 {matrix.W6} · W7 与采集工具 {matrix.W7}", "",
             f"运行内核 BTF SHA-256 `{platform['btf_sha256']}`", "",
             "表中为中位数 [最小值, 最大值]。— 表示缺测或无定义。只用通过场次计算性能，失败另列。",
             "差值取后组减前组。CPU 差为百分点，RSS 差为 KiB。两项均有三轮且范围严格分离才标记同降。"]
    if "microsoft" in platform["kernel"].lower():
        lines += ["", "WSL 对照受宿主机调度、虚拟化及缓存影响，不能推断原生 Ubuntu 表现。"]

    def table(title, headers):
        """为每类指标生成有相同列数的 Markdown 表头。"""
        lines.extend(["", f"## {title}", "", "| " + " | ".join(headers) + " |", "|" + "---|" * len(headers)])

    def add(*cells):
        """按表头顺序追加一行，保留数字零与缺测标记的区别。"""
        lines.append("| " + " | ".join(map(str, cells)) + " |")

    table("同场景变化", ["对照", "场景", "CPU 均值差 / 变化", "RSS 均值差 / 变化", "同降"])
    for pair, cases in result["changes"].items():
        for name, values in cases.items():
            cpu, rss = values["cpu_percent_mean"], values["rss_kib_mean"]
            both = all(v and v["lower"] for v in (cpu, rss))
            add(pair, name, difference(cpu), difference(rss), "是" if both else "未确认")

    entries = [(g, n, data) for g, cases in result["groups"].items() for n, data in cases.items()]
    table("执行与诊断", ["组", "场景", "通过/失败/跳过", "命中/未跳过", "恢复次数", "触发 ms", "恢复 ms"])
    for group, name, data in entries:
        counts = "/".join(str(data[k]) for k in ("passed", "failed", "skipped"))
        hit = f"{data['hits']}/{data['attempts']}" if name in MODULES else "—"
        add(group, name, counts, hit, data.get("recovered", "—"),
            interval(data["metrics"].get("trigger_ms")), interval(data["metrics"].get("recovery_ms")))

    for title, fields in (
        ("进程资源", {"CPU %": "cpu_percent_mean", "CPU P95 %": "cpu_percent_p95",
                      "RSS KiB": "rss_kib_mean", "RSS 峰值": "rss_kib_peak", "RSS 增长": "rss_growth_kib",
                      "线程峰值": "threads_peak", "FD 峰值": "fd_count_peak"}),
        ("队列与暂存", {"队列均值": "queue_depth_mean", "暂存均值": "pending_depth_mean",
                        "实例队列峰值": "instance_queue", "实例暂存峰值": "instance_pending",
                        "队列丢弃": "queue_dropped", "暂存丢弃": "pending_dropped"}),
        ("用户态消费与定时读数", {**{f"{m}/s": f"{m}_consumed_s" for m in EVENT_MODULES},
                                  "Memory 次数": "memory_samples", "完整窗秒数": "memory_seconds"}),
        ("内核上报量与 Map 计费", {**{m: f"{m}_emitted" for m in EVENT_MODULES}, "Map 字节": "map_bytes"}),
        ("主阶段采样", {"秒数": "duration_s", "样本": "samples", "最大间隔 ms": "max_gap_ms",
                        "缺样估计": "missing_estimate", "重复快照": "repeated_snapshots"}),
    ):
        table(title, ["组", "场景", *fields])
        for group, name, data in entries:
            add(group, name, *(interval(data["metrics"].get(key)) for key in fields.values()))

    table("IPC 端到端耗时", ["组", "命令", "P50 ms", "P95 ms", "P99 ms"])
    for group, cases in result["groups"].items():
        for cmd in COMMANDS:
            add(group, cmd, *(interval(cases["ipc"]["metrics"].get(f"{cmd}_p{p}_ms")) for p in (50, 95, 99)))

    valid = [r for r in result["rows"] if r["outcome"] == "passed"]
    first = sum(r["first_cpu_reason"] == "no_baseline" for r in valid)
    lines += ["", "## 证据与异常", "",
              f"通过场次中有 {first}/{len(valid)} 场首样 CPU 无基线。逐场原因、丢弃与清理见 comparison.json 的 rows。",
              "W6 的 Syscall 缺少内核统计表。通过场次可观测的环预留、表更新及删除失败均为 0。", ""]
    for row in result["rows"]:
        if row["outcome"] != "passed":
            lost = "、".join(f"{k}={v}" for k, v in row["losses"].items() if v)
            lines.append(f"- `{row['path']}` {row['outcome']} {row['reason']}。{lost}")
    return "\n".join(lines).rstrip() + "\n"


def main():
    """只读原始目录，另建汇总目录。保留失败和跳过的结果并以非零状态提示复查。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    result = compare(args.root.resolve())
    args.output.mkdir(parents=True, mode=0o700)
    save(args.output / "comparison.json", result)
    (args.output / "comparison.md").write_text(report(result))
    print(args.output / "comparison.md")
    return int(any(r["outcome"] != "passed" for r in result["rows"]))


if __name__ == "__main__":
    raise SystemExit(main())
