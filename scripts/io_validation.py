"""核对 daemon 的 I/O 窗口、探针健康数据与真实 fio 结果。"""
import time

from validation_common import require, run


# 这些探针错误计数必须存在且为零，才能通过验收。
ZERO_STATS = ("ringbuf_drop", "map_update_fail", "map_delete_fail",
              "bad_timestamp", "read_fail")


def detach_loop_image(image):
    """按本轮镜像查找关联，解除 loop 后再删镜像；解除失败时保留镜像用于排查。"""
    for row in run(["losetup", "--associated", str(image)]).splitlines():
        run(["losetup", "--detach", row.split(":", 1)[0]])
    for _ in range(50):
        if not run(["losetup", "--associated", str(image)]):
            image.unlink()
            image.parent.rmdir()
            return
        time.sleep(.1)
    raise RuntimeError(f"loop 仍关联镜像，已保留 {image}")


def validate(rows, health, fio, device, threshold_us, min_samples):
    """核对窗口报告、探针日志与 fio 结果，全部通过后返回汇总。

    rows 是各时间窗口的 JSON 报告；health 是最终报告中的 I/O 健康对象。
    device 是目标设备编号；threshold_us 和 min_samples 是诊断门槛。
    """
    require(len(rows) >= 8, "too few report windows")
    # 一个窗口可能包含多个设备，先展开，再核对设备归属和统计指标。
    devices = [d for row in rows for d in row["devices"]]
    require(devices and all(d["device"] == device for d in devices),
            "missing block events or wrong device")
    for d in devices:
        require(d["sample_count"] > 0 and d["bytes"] > 0
                and d["avg_duration_ns"] > 0
                and d["p99_duration_ns"] >= d["p95_duration_ns"] > 0,
                "invalid device metrics")
    # 独立重放设备状态，检查第三次才触发、第三次正常才恢复。
    states = {}
    alerts = []
    for row in rows:
        require(row["alert_consecutive_windows"] == 3 and row["recovery_consecutive_windows"] == 3,
                "unexpected consecutive-window configuration")
        current = {d["device"]: d for d in row["devices"]}
        if row["window_complete"]:
            for key in set(states) | set(current):
                d = current.get(key)
                abnormal = d is not None and d["sample_count"] >= min_samples and d["p95_duration_ns"] >= threshold_us * 1000
                state = states.setdefault(key, {"active": False, "abnormal": 0, "recovery": 0})
                if abnormal:
                    state["abnormal"] = min(state["abnormal"] + 1, 3)
                    state["recovery"] = 0
                    state["active"] = state["active"] or state["abnormal"] == 3
                    if state["active"]:
                        missing = {k: row[k] for k in ("invalid_events", "late_events", "capacity_drops")}
                        major, minor = map(int, key.split(":"))
                        state["trigger"] = {
                            "type": "IO_LATENCY",
                            "target": {"kind": "device", "dev_major": major, "dev_minor": minor},
                            "window": {"start_ns": row["window_start_ns"], "end_ns": row["window_end_ns"]},
                            "confidence": "medium" if any(missing.values()) else "high",
                            "evidence": {**missing, **{k: d[k] for k in (
                                "sample_count", "p95_duration_ns", "p99_duration_ns")}},
                        }
                else:
                    state["abnormal"] = 0
                    if state["active"]:
                        state["recovery"] += 1
                        state["active"] = state["recovery"] < 3
                if not state["active"] and not state["abnormal"]:
                    del states[key]
        expected = [
            {**state["trigger"], "evidence": {**state["trigger"]["evidence"],
                                             "abnormal_windows": state["abnormal"],
                                             "recovery_windows": state["recovery"]}}
            for state in states.values() if state["active"]
        ]
        require(len(row["diagnoses"]) == len(expected) and all(d in row["diagnoses"] for d in expected),
                "persistent diagnosis or recovery sequence differs")
        for key, d in current.items():
            state = states.get(key, {"active": False, "abnormal": 0})
            abnormal = d["sample_count"] >= min_samples and d["p95_duration_ns"] >= threshold_us * 1000
            require(d["window_abnormal"] == abnormal and
                    d.get("abnormal_windows") == (None if state["active"] else state["abnormal"]),
                    "device state differs")
            if state["active"]:
                alerts.append(d)
    require(alerts, "fio did not trigger confirmed IO_LATENCY")
    # 空闲末尾不仅没有新样本，持续告警也必须已经解除。
    require(all(not r["devices"] and not r["diagnoses"] for r in rows[-3:]),
            "idle tail retains events/alerts")
    require(all(r[k] == 0 for r in rows
                for k in ("invalid_events", "capacity_drops")),
            "analyzer rejected or dropped events")
    # 最终健康对象同时保留探针和用户态计数，用相同记录核对传输与收尾。
    require(isinstance(health, dict) and all(type(health.get(key)) is int
            for key in ("received", "invalid", "reads", "writes", "bytes")), "missing consumer summary")
    stats = health.get("probe")
    require(isinstance(stats, dict) and all(stats.get(k) == 0 for k in ZERO_STATS),
            "missing/nonzero probe health counter")
    received, writes, byte_count = (health[key] for key in ("received", "writes", "bytes"))
    require(received > 0 and received == stats.get("emitted") and health["invalid"] == stats.get("pending") == 0,
            "consumer loss, invalid record or pending request")
    # 已关闭窗口的迟到事件不会重新聚合，但必须计入接收总数。
    late = sum(r["late_events"] for r in rows)
    accepted = sum(d["sample_count"] for d in devices)
    accepted_bytes = sum(d["bytes"] for d in devices)
    require(accepted + late == received and writes > 0,
            "accepted + explicitly late events differ from consumer total")
    # 迟到事件未计入设备 bytes，存在迟到时两侧 bytes 不一定相等。
    require(0 < accepted_bytes <= byte_count and (late > 0 or accepted_bytes == byte_count),
            "report/consumer bytes differ without late events")
    require(not rows[0]["devices"], "idle baseline contains events")
    # 同时检查负载自身的执行结果，避免将 fio 启动失败当成正常对照。
    jobs = fio["jobs"]
    require(jobs and all(j["error"] == 0 for j in jobs)
            and sum(j["write"]["io_bytes"] for j in jobs) > 0,
            "fio failed or wrote no data")
    return {"passed": True, "device": device, "windows": len(rows),
            "alert_device_windows": len(alerts), "idle_tail_windows": 3,
            "threshold_ns": threshold_us * 1000, "min_samples": min_samples,
            "received": received, "bytes": byte_count, "accepted_samples": accepted,
            "late_events": late, "accepted_bytes": accepted_bytes, "probe_stats": stats,
            "example_alert": alerts[0]}
