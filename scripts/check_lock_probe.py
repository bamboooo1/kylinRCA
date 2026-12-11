"""在 futex 专项负载上核对操作、返回值、原始事件身份与探针计数。"""
import collections
import signal

from check_lock_rca import parse_probe
from validation_common import CapturedProcess, fields, save


# 提取五个用于匹配的字段；int(..., 0) 同时支持十进制编号和十六进制地址。
def identity(record):
    return tuple(int(record[key], 0) for key in ("pid", "tid", "lock_addr", "futex_op", "ret"))


def run_lock_probe(build, output):
    """放行精确 futex 用例，核对同批原始事件，任何失败都保留原始日志。"""
    output.mkdir()
    workload = probe = None
    try:
        workload = CapturedProcess([str(build / "kylinrca_lock_wait_workload"), "--iterations", "1"],
                                   "[WORKLOAD] ready")
        ready = workload.wait_ready()
        pid = workload.process.pid
        probe = CapturedProcess([str(build / "kylinrca_probe_capture"), "lock", "--pid", str(pid),
                                 "--seconds", "20"], "[LOCK PROBE] ready")
        if int(probe.wait_ready()["target_pid"]) != pid:
            raise ValueError("Probe target PID did not match the workload")
        workload.process.stdin.write("start\n")
        workload.process.stdin.close()
        workload_code = workload.wait()
        probe.process.send_signal(signal.SIGINT)
        probe_code = probe.wait()
        expected = [fields(line) for line in workload.lines if line.startswith("[EXPECT]")]
        observed, _, counters = parse_probe(probe.lines)

        # Counter 同时比较记录内容和出现次数，避免重复或丢失事件被忽略。
        wanted = collections.Counter(identity(record) for record in expected)
        address = int(ready["lock_addr"], 0)
        # 仅匹配主线程在指定地址上的测试等待，排除线程退出同步等额外事件。
        matched = [record for record in observed
                   if int(record["lock_addr"], 0) == address
                   and int(record["tid"]) == pid]
        actual = collections.Counter(identity(record) for record in matched)
        # 逐项收集失败原因，任一检查失败都会影响最终 passed 结果。
        errors = []
        if workload_code or probe_code:
            errors.append("workload or probe failed")
        # 一轮应产生六条预期记录，实际匹配内容和次数必须完全一致。
        if len(expected) != 6 or wanted != actual:
            errors.append("WAIT, WAIT_BITSET, PRIVATE or return-value records did not match")
        # 所有收到的事件都应属于指定测试进程。
        if any(int(record["pid"]) != pid for record in observed):
            errors.append("PID filtering failed")
        # 检查最低耗时要求，以及结束时间戳不能小于本次经过时间。
        for record in expected:
            matching = [event for event in matched if identity(event) == identity(record)]
            if any(int(event["duration_ns"]) < int(record["min_duration_ns"])
                   or int(event["timestamp_ns"]) < int(event["duration_ns"])
                   for event in matching):
                errors.append("invalid wait duration or timestamp")
        # 关键错误计数必须存在且为 0。
        for key in ("start_update_fail", "delete_fail", "ringbuf_drop", "bad_timestamp", "rejected"):
            if counters.get(key) != 0:
                errors.append(f"{key} was nonzero or missing")
        # 完成的等待数应等于最终接收到的有效事件数。
        if counters.get("wait_exit") != counters.get("received") or counters.get("received") != len(observed):
            errors.append("completed waits and received events did not match")

        # 输出机器可读的验收结果；失败时同时打印原始记录帮助排查。
        report = {
            "passed": not errors,
            "expected_events": len(expected),
            "matched_events": len(matched),
            "counters": counters,
            "errors": errors,
        }
        save(output / "results.json", report)
        return report
    finally:
        for name, process in (("probe", probe), ("workload", workload)):
            if process is not None:
                process.stop()
                (output / f"{name}.log").write_text("".join(process.lines))
