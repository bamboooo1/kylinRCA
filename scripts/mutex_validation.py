"""核对 pthread 负载记录与内核原始等待事件。"""


def evaluate(scenario, ready, workers, summary, observed, counters):
    errors = []
    pid = int(ready["pid"])
    count = int(ready["threads"])
    base = int(ready["mutex_addr"], 0)
    size = int(ready["mutex_size"])
    mutex_count = int(ready["mutex_count"])
    worker_by_tid = {int(worker["tid"]): worker for worker in workers}
    expected_mutex_count = 1 if scenario == "contention" else count
    if (count < 2 or size <= 0 or mutex_count != expected_mutex_count or
            ready["scenario"] != scenario):
        errors.append("invalid scenario or mutex layout")
    if len(workers) != count or len(worker_by_tid) != count:
        errors.append("worker thread records were missing or duplicated")
    if (summary.get("passed") != "1" or int(summary.get("counter", -1)) != count or
            int(summary.get("acquisitions", -1)) != count):
        errors.append("pthread mutex acquisitions or protected counter were incorrect")

    for worker in workers:
        address = int(worker["mutex_addr"], 0)
        if (int(worker["pid"]) != pid or int(worker["lock_ret"]) != 0 or
                int(worker["unlock_ret"]) != 0 or
                not base <= address < base + size * mutex_count or
                int(worker["mutex_size"]) != size):
            errors.append("invalid worker identity, mutex address or return value")
        if scenario == "contention" and address != base:
            errors.append("workers did not contend for the same mutex")
    if scenario == "uncontended" and len({worker["mutex_addr"] for worker in workers}) != count:
        errors.append("control workers did not use independent mutexes")

    matched = []
    long_waiters = set()
    minimum = int(ready["hold_ms"]) * 500_000
    for event in observed:
        if int(event["pid"]) != pid:
            errors.append("PID filtering failed")
        address = int(event["lock_addr"], 0)
        worker = worker_by_tid.get(int(event["tid"]))
        if worker is None:
            continue
        worker_base = int(worker["mutex_addr"], 0)
        if not worker_base <= address < worker_base + size:
            continue
        matched.append(event)
        duration = int(event["duration_ns"])
        timestamp = int(event["timestamp_ns"])
        if (duration < 0 or timestamp - duration < int(worker["wait_start_ns"]) or
                timestamp > int(worker["acquired_ns"])):
            errors.append("BPF wait was outside the pthread_mutex_lock interval")
        command = int(event["futex_op"]) & ~(128 | 256)
        if command not in (0, 9):
            errors.append("non-wait futex operation was emitted")
        if int(event["ret"]) == 0 and duration >= minimum:
            long_waiters.add(int(event["tid"]))

    addresses = sorted({event["lock_addr"] for event in matched})
    if scenario == "contention":
        if long_waiters != set(worker_by_tid) or not matched:
            errors.append("not every worker had a successful BPF wait of at least half the hold time")
        if len(addresses) != 1:
            errors.append("contention events did not identify one shared futex word")
    elif matched:
        errors.append("uncontended mutexes unexpectedly produced futex wait events")

    for key in ("start_update_fail", "start_miss", "delete_fail", "ringbuf_drop",
                "bad_timestamp", "rejected"):
        if counters.get(key) != 0:
            errors.append(f"{key} was nonzero or missing")
    if (counters.get("wait_exit") != counters.get("received") or
            counters.get("received") != len(observed)):
        errors.append("completed waits, received events and output records did not match")
    return {
        "passed": not errors,
        "scenario": scenario,
        "pid": pid,
        "threads": count,
        "worker_tids": sorted(worker_by_tid),
        "hold_ms": int(ready["hold_ms"]),
        "minimum_wait_ns": minimum,
        "mutex_addr": ready["mutex_addr"],
        "mutex_size": size,
        "mutex_count": mutex_count,
        "matched_events": len(matched),
        "long_waiters": len(long_waiters),
        "futex_addresses": addresses,
        "max_duration_ns": max((int(event["duration_ns"]) for event in matched), default=0),
        "counters": counters,
        "errors": sorted(set(errors)),
    }
