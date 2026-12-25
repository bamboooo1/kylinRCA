"""#74 基准统计。分别使用进程、队列、公共窗口时钟归属样本，保留无效原因与原始文件。"""

from collections import Counter
from statistics import fmean

from check_ipc import EVENT_MODULES, percentile
from validation_common import require

NS = 1_000_000_000


def distribution(values):
    """统计可用读数，数量为零时不生成虚假的均值和峰值。"""
    valid = sorted(v for v in values if v is not None)
    return dict(n=len(valid), mean=fmean(valid) if valid else None,
                p95=percentile(valid, 95), peak=valid[-1] if valid else None)


def check_samples(rows, identity):
    """只接受同一实例顺序追加的资源记录，拒绝跨重启、倒序和计数回退。"""
    previous = None
    for row in rows:
        require((row["pid"], row["started_ns"]) == (identity["pid"], identity["started_ns"]),
                "资源文件混入其他实例")
        require(row["queue_depth"] == row["total_enqueued"] - row["total_dequeued"] + row["queued_ticks"],
                "队列计数与深度不符")
        if previous:
            require(row["monotonic_ns"] > previous["monotonic_ns"] and
                    row["queue_sampled_ns"] > previous["queue_sampled_ns"], "采样时间倒退")
            for key in ("snapshot_id", "snapshot_ns", "total_enqueued", "total_dequeued",
                        "queue_dropped", "pending_dropped"):
                require(row[key] >= previous[key], f"资源计数回退 {key}")
        previous = row


def summarize_phase(rows, start, end, interval_ms, modules):
    """按左闭右开区间取瞬时值。差分的两个端点须同时落在阶段内，重复窗口不参与业务速率。"""
    def group(key):
        return [r for r in rows if start <= r[key] < end]

    process = group("monotonic_ns")
    queue = group("queue_sampled_ns")
    windows = group("snapshot_ns")
    # 保留窗口首次出现的读数，避免重复采样把有效速率覆盖成 repeated_snapshot。
    unique = {}
    for row in windows:
        unique.setdefault(row["snapshot_id"], row)
    snapshots = list(unique.values())
    times = [start, *(r["monotonic_ns"] for r in process), end]
    period = interval_ms * 1_000_000
    gaps = [b - a for a, b in zip(times, times[1:])]
    # 无效原因沿用各自指标的时钟。窗口去重前统计，保留每次重复采样的原因。
    reasons = Counter()
    for samples, fields in ((process, ("cpu_percent", "rss_kib", "threads", "fd_count")),
                            (queue, ("enqueue_rate", "dequeue_rate"))):
        for row in samples:
            for field in fields:
                if reason := row.get(f"{field}_reason"):
                    reasons[reason] += 1
    reasons.update(reason for row in windows for key, reason in row["events_per_sec"].items()
                   if key.endswith("_reason"))
    result = dict(samples=len(process), duration_s=(end - start) / NS, max_gap_ms=max(gaps) / 1e6,
                  missing_estimate=sum(max(0, round(gap / period) - 1) for gap in gaps),
                  invalid_reasons=dict(reasons), repeated_snapshots=len(windows) - len(snapshots))
    for key in ("rss_kib", "threads", "fd_count"):
        result[key] = distribution(r[key] for r in process)
    rss = [r["rss_kib"] for r in process if r["rss_kib"] is not None]
    result["rss_growth_kib"] = rss[-1] - rss[0] if len(rss) > 1 else None
    result["cpu_percent"] = distribution(r["cpu_percent"] for r in process[1:])
    for key in ("enqueue_rate", "dequeue_rate"):
        result[key] = distribution(r[key] for r in queue[1:])
    for group_rows, prefix in ((queue, "queue"), (snapshots, "pending")):
        key = prefix + "_dropped"
        result[key] = group_rows[-1][key] - group_rows[0][key] if len(group_rows) > 1 else None
        result[prefix + "_depth"] = distribution(r[prefix + "_depth"] for r in group_rows)
    result["events_per_sec"] = {m: distribution(r["events_per_sec"][m] for r in snapshots[1:])
                                for m in EVENT_MODULES if modules.get(m)}
    result["publish_ms"] = distribution((r["published_ns"] - r["snapshot_ns"]) / 1e6
                                        for r in snapshots if r["snapshot_id"])
    return result


def write_table(output, result):
    """每轮更新一份交接表，失败或跳过仍保留场景路径和原因，明细见同目录 JSON。"""
    lines = ["# 基准采集记录", "", f"目标 {result.get('target_sha', '未知')} · {result['mode']}",
             "", result.get("platform", ""), "",
             "| 轮次与场景 | 结果 | 阶段 | 样本 | CPU 均值 % | CPU P95 % | RSS 峰值 KiB | 入口/跨窗丢弃 |",
             "|---|---|---|---:|---:|---:|---:|---:|"]
    diagnoses = []
    ipc = []
    pipeline = []
    kernel_rows = []
    for case in result["cases"]:
        name = case["directory"]
        for phase, stats in case.get("metrics", {}).items():
            cpu = stats["cpu_percent"]
            values = (cpu["mean"], cpu["p95"], stats["rss_kib"]["peak"])
            columns = " | ".join("—" if v is None else f"{v:.2f}" for v in values)
            drops = "/".join(str(stats[k]) if stats[k] is not None else "—"
                             for k in ("queue_dropped", "pending_dropped"))
            lines.append(f"| [{name}]({name}/result.json) | {case['outcome']} | {phase} | {stats['samples']} | "
                         f"{columns} | {drops} |")
        if not case.get("metrics") or case.get("reason"):
            reason = case.get("reason", "").replace("\n", " ").replace("|", "/")[:200]
            lines.append(f"| [{name}]({name}/result.json) | {case['outcome']} | {reason} | | | | | |")
        if "diagnosis" in case:
            alert = case["diagnosis"]
            recovery = case.get("recovery", {}).get("elapsed_ms")
            delay = "—" if recovery is None else f"{recovery:.1f}"
            diagnoses.append(f"| {name} | {alert['type']} | {alert['target']} | {case['diagnosis_snapshot']} | "
                             f"{case['trigger_ms']:.1f} | {delay} |")
        if "report_bytes" in case and "instance_peaks" in case:
            main = case["metrics"].get("load", case["metrics"].get(case["name"]))
            rate = main["events_per_sec"].get("syscall", {}).get("mean")
            displayed = "—" if rate is None else f"{rate:.1f}"
            peaks = case["instance_peaks"]
            pipeline.append(f"| {name} | {case['profile']} | {case['window_ms']}/{case['cpu_ms']}/{case['memory_ms']} "
                            f"| {case['queue_capacity']} | {case.get('lock_start_map_entries', '—')} "
                            f"| {peaks['queue']}/{peaks['pending']} | {displayed} | {case['report_bytes']['peak']} |")
        kernel = case.get("kernel", {})
        for module, stats in kernel.get("summary", {}).items():
            sizes = [row.get("bytes_memlock") for row in kernel["maps"] if row["module"] == module]
            memlock = sum(sizes) if sizes and None not in sizes else "—"
            delta = stats["delta"]
            rate = stats["emitted_per_sec"]
            emitted = "—" if rate is None else f"{rate:.1f}"
            updates = [v for key, v in delta.items() if key.endswith("update_fail")]
            kernel_rows.append(f"| {name} | {module} | {memlock} | {emitted} | "
                               f"{sum(updates) if updates else '—'} | {delta.get('ringbuf_drop', '—')} |")
        for command, stats in case.get("ipc", {}).get("commands", {}).items():
            ipc.append(f"| {name} | {command} | {stats['success']} | {stats['failed']} | "
                       f"{stats['p50_ms']:.3f} | {stats['p95_ms']:.3f} | {stats['p99_ms']:.3f} |")
    if pipeline:
        lines.extend(["", "| 场景 | 预设 | 窗口/CPU/Memory ms | 队列容量 | Lock Map | 队列/暂存峰值 "
                      "| 主阶段 Syscall 消费条/s | 最大报告字节 |",
                      "|---|---|---:|---:|---:|---:|---:|---:|", *pipeline])
    if kernel_rows:
        lines.extend(["", "| 场景 | 模块 | Map memlock 字节 | 主阶段上报条/s | 更新失败 | 环预留失败 |",
                      "|---|---|---:|---:|---:|---:|", *kernel_rows])
    if diagnoses:
        lines.extend(["", "| 场景 | 诊断 | 目标 | 首次命中快照 | 触发 ms | 恢复 ms |",
                      "|---|---|---|---:|---:|---:|", *diagnoses])
    if ipc:
        lines.extend(["", "| 轮次 | 命令 | 成功 | 失败 | P50 ms | P95 ms | P99 ms |",
                      "|---|---|---:|---:|---:|---:|---:|", *ipc])
    (output / "summary.md").write_text("\n".join(lines) + "\n")
