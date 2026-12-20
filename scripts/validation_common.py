"""实采和回归用例共用的进程、Socket 和报告校验。"""
import json
import re
import socket
import subprocess
import threading
import time


MODULES = ("cpu", "syscall", "memory", "lock", "io")


def write_rules(path, settings):
    """把场景专用参数写入独立配置文件，供本轮 daemon 读取和归档。"""
    path.write_text("".join(f"{key}={value}\n" for key, value in settings.items()))


def write_case_config(path, enabled, **settings):
    """显式写全五个模块开关，避免产品默认值改变验收范围。返回预期的 status.modules。"""
    modules = {name: name in enabled for name in MODULES}
    write_rules(path, {**settings, **{f"enable_{name}": str(on).lower() for name, on in modules.items()}})
    return modules


def run(args):
    """执行外部命令并返回文本；命令失败或超时则抛出异常。"""
    return subprocess.run(args, check=True, text=True, capture_output=True,
                          timeout=30).stdout.strip()


def require(condition, message):
    """条件不满足时终止验收；与 assert 不同，不受 Python 优化选项影响。"""
    if not condition:
        raise ValueError(message)


def save(path, value):
    """将记录保存为带缩进的 JSON，便于人工复查。"""
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def stop_monitor(process):
    """优先请求监控程序正常退出；超时后强制结束并回收子进程。"""
    if process is not None and process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def wait_for_log(process, log_path, marker):
    """等待就绪标记；提前退出时同时报告退出码和日志，负退出码代表信号。"""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        text = log_path.read_text()
        exit_code = process.poll()
        if exit_code is not None:
            raise RuntimeError(f"Process exited during startup (returncode={exit_code}): {log_path}\n{text}")
        if marker in text:
            return
        time.sleep(0.05)
    raise RuntimeError(f"Readiness timeout: {log_path}")


def start_daemon(build, directory, label="daemon", options=(), reports_name=None, on_start=None):
    """按本轮配置启动 daemon，先通知调用者记录 PID，再等待 Ready；失败或中断时回收进程。"""
    log_path = directory / (label + ".log")
    command = [str(build / "kylinrcad"), "--config", str(directory / "daemon.conf"), *options]
    with (directory / (reports_name or label + ".json")).open("w") as reports, log_path.open("w") as log:
        process = subprocess.Popen(command, stdout=reports, stderr=log)
    try:
        if on_start is not None:
            on_start(process)
        wait_for_log(process, log_path, "[daemon] Ready")
        return process
    except BaseException:
        stop_monitor(process)
        raise


def query(socket_path, command):
    """连接本轮 daemon，发送一个 LF 结尾的请求并读取单行 JSON；连接或协议错误直接抛出。"""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(3)
        connection.connect(str(socket_path))
        connection.sendall((command + "\n").encode())
        with connection.makefile("rb") as response:
            line = response.readline()
            if not line.endswith(b"\n"):
                raise ValueError("response has no final newline")
            return json.loads(line)


def read_documents(path):
    """解析标准输出中的连续 JSON 文档；尚未写完的文档由调用方决定是否稍后重试。"""
    text = path.read_text()
    decoder = json.JSONDecoder()
    documents = []
    while text.strip():
        text = text.lstrip()
        document, end = decoder.raw_decode(text)
        documents.append(document)
        text = text[end:]
    return documents


def read_daemon_reports(path):
    """读取逐窗报告。实采期间若跨窗暂存丢失事件，不能按完整证据通过验收。"""
    documents = read_documents(path)
    require(all(row["type"] == "daemon_report" for row in documents), "unexpected daemon stdout record")
    reports = [row["data"] for row in documents]
    for report in reports:
        require(report["pending_events"]["capacity_drops"] == 0,
                f"快照 {report['snapshot_id']} 检测到跨窗暂存容量不足，见 {path}")
    return reports


def parse_markdown_report(markdown):
    """从 CLI 正文还原快照信息和诊断列表。空报告必须明确说明无告警，缺行或字段重复时拒绝验收。"""
    title, metadata, body = markdown.split("\n\n", 2)
    require(title == "# 服务端诊断报告", "Markdown 报告标题错误")
    header = re.fullmatch(
        r"- \*\*快照编号\*\* (\d+)\n"
        r"- \*\*更新时间（纳秒）\*\* (\d+)\n"
        r"- \*\*是否为最终报告\*\* (是|否)", metadata)
    require(header, "Markdown 快照编号、更新时间或最终报告标记缺失或格式错误")
    report = {"snapshot_id": int(header[1]), "updated_ns": int(header[2]),
              "final": header[3] == "是", "diagnoses": []}
    if body.rstrip("\n") == "当前无告警。":
        return report

    no_active = body.startswith("当前无告警。\n")
    if no_active:
        body = body.split("\n", 1)[1]
    require(body.startswith("## "), "Markdown 缺少告警或无告警说明")
    for section in body[3:].split("\n## "):
        diagnosis_type, details, table = section.rstrip("\n").split("\n\n")
        target_line, window_line, confidence_line = details.splitlines()
        target = re.fullmatch(r"- \*\*诊断对象\*\* `(.+)`", target_line)
        window = re.fullmatch(r"- \*\*证据窗口（纳秒）\*\* (\d+) 至 (\d+)", window_line)
        confidence = re.fullmatch(r"- \*\*置信度\*\* (low|medium|high)", confidence_line)
        require(target and window and confidence, f"{diagnosis_type} 的对象、证据窗口或置信度格式错误")
        kind, *fields = target[1].split("` `")
        identity = {"kind": kind}
        for field in fields:
            name, value = field.split("=", 1)
            require(name not in identity, f"Markdown 诊断对象字段重复 {name}")
            identity[name] = json.loads(value)
        rows = table.splitlines()
        require(rows[:2] == ["| 证据字段 | 值 |", "| --- | --- |"], f"{diagnosis_type} 缺少证据表")
        evidence = {}
        for line in rows[2:]:
            row = re.fullmatch(r"\| `([^`]+)` \| `([^`]+)` \|", line)
            require(row, f"Markdown 证据行格式错误 {line}")
            require(row[1] not in evidence, f"Markdown 证据字段重复 {row[1]}")
            evidence[row[1]] = json.loads(row[2])
        key = "diagnoses"
        if diagnosis_type.startswith("窗内确认 · "):
            key = "window_diagnoses"
            diagnosis_type = diagnosis_type[len("窗内确认 · "):]
        report.setdefault(key, []).append({
            "type": diagnosis_type, "target": identity,
            "window": {"start_ns": int(window[1]), "end_ns": int(window[2])},
            "confidence": confidence[1], "evidence": evidence,
        })
    require(no_active == (not report["diagnoses"]), "Markdown 当前告警与无告警说明矛盾")
    return report


def check_report_pair(report, rendered):
    """对照 JSON 的 data 与解析后的 Markdown。跨快照返回 False，同批差异抛出异常，完全一致返回 True。"""
    snapshot_id = report["snapshot_id"]
    if snapshot_id != rendered["snapshot_id"]:
        return False
    for field in ("updated_ns", "final"):
        require(json.dumps(report[field]) == json.dumps(rendered[field]), f"快照 {snapshot_id} 的 {field} 不一致")
    for key in ("diagnoses", "window_diagnoses"):
        diagnoses = report[key] if key == "diagnoses" else report.get(key, [])
        parsed = rendered.get(key, [])
        require(isinstance(diagnoses, list), f"快照 {snapshot_id} 的 {key} 必须是数组")
        require(len(diagnoses) == len(parsed), f"快照 {snapshot_id} 的告警数量不一致 ({key})")
        for index, (expected, actual) in enumerate(zip(diagnoses, parsed), 1):
            # Python 的 True 和 1 相等，转回 JSON 后比较才能发现布尔证据被误写成数字。
            require(expected.keys() == actual.keys(), f"快照 {snapshot_id} 第 {index} 条告警的字段不一致")
            for field in actual:
                require(json.dumps(expected[field], sort_keys=True) == json.dumps(actual[field], sort_keys=True),
                        f"快照 {snapshot_id} 第 {index} 条告警的 {field} 不一致")
    return True


class QueryLog:
    """每个验收实例独占一份 JSONL。保留每次查询，同一快照的完整报告只写一次。"""

    def __init__(self, output):
        """接收已打开的空日志流，行号从 1 开始，只需记住最近一份报告。"""
        self.output = output
        self.line = 0
        self.report = None
        self.report_line = 0
        self.report_json = None

    def write(self, response, **metadata):
        """写入 CLI 响应和可选的命令或阶段。返回完整响应，供后台验收复用同一份报告。"""
        self.line += 1
        entry = response
        conflict = False
        if response.get("ok") is True and response["command"] == "report":
            snapshot_id = response["data"]["snapshot_id"]
            # 按 JSON 比较，避免 Python 把布尔值与数字视为相同证据。
            encoded = json.dumps(response, separators=(",", ":"))
            if self.report is None or snapshot_id != self.report["data"]["snapshot_id"]:
                self.report = response
                self.report_json = encoded
                self.report_line = self.line
            elif encoded == self.report_json:
                entry = {"ok": True, "command": "report", "data": {"snapshot_id": snapshot_id},
                         "report_ref": self.report_line}
                response = self.report
            else:
                # 同批内容改变时保留两份原文，不能用引用掩盖异常。
                conflict = True
        row = {**metadata, "response": entry} if metadata else entry
        self.output.write(json.dumps(row, separators=(",", ":")) + "\n")
        if conflict:
            raise ValueError(f"快照 {snapshot_id} 的报告内容不一致，见日志第 {self.report_line} 和 {self.line} 行")
        return response


class QueryRecorder:
    """负载期间定期记录三个真实查询；退出上下文时回收线程并报告查询错误，不吞掉用例异常。"""

    def __init__(self, socket_path, output_path):
        """记录本轮 Socket 与日志路径，创建尚未启动的采样线程。"""
        self.socket_path = socket_path
        self.output_path = output_path
        self.replies = []
        self.stopped = threading.Event()
        self.error = None
        self.worker = threading.Thread(target=self.capture, daemon=True)

    def __enter__(self):
        """daemon 已就绪后进入，启动采样线程并返回可读取响应的记录器。"""
        self.worker.start()
        return self

    def capture(self):
        """继续逐次查询和校验，内存中的重复报告共享原文。查询或写入失败时结束采样。"""
        try:
            with self.output_path.open("w") as output:
                log = QueryLog(output)
                while not self.stopped.is_set():
                    for command in ("status", "top", "report"):
                        reply = query(self.socket_path, command)
                        if not reply["ok"] or reply["command"] != command:
                            raise ValueError(str(reply))
                        self.replies.append({"command": command, "response": log.write(reply, command=command)})
                    self.stopped.wait(0.2)
        except Exception as error:
            self.error = error

    def __exit__(self, exception_type, exception, traceback):
        """停止并等待采样；用例本身成功时，将采样异常传给调用方判定失败。"""
        self.stopped.set()
        self.worker.join(timeout=5)
        if exception_type is None:
            if self.worker.is_alive():
                raise RuntimeError("query recorder did not stop")
            if self.error is not None:
                raise RuntimeError("query recorder failed: " + str(self.error)) from self.error


def fields(line):
    """解析原始事件和负载日志中的 key=value 字段。"""
    return dict(token.split("=", 1) for token in line.split() if "=" in token)


class CapturedProcess:
    """并发保存负载或探针输出，提供就绪确认与有界回收。"""

    def __init__(self, command, prefix):
        self.lines = []
        self.prefix = prefix
        self.ready_line = None
        self.ready = threading.Event()
        self.finished = threading.Event()
        self.process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1,
        )
        self.reader = threading.Thread(target=self.read_output, daemon=True)
        self.reader.start()

    def read_output(self):
        try:
            for line in self.process.stdout:
                self.lines.append(line)
                if line.startswith(self.prefix):
                    self.ready_line = line
                    self.ready.set()
        finally:
            self.finished.set()

    def wait_ready(self):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if self.ready.wait(0.05):
                return fields(self.ready_line)
            if self.finished.is_set():
                break
        raise RuntimeError(f"{self.prefix} was not received; see the saved process log")

    def wait(self, timeout=10):
        result = self.process.wait(timeout=timeout)
        self.reader.join(timeout=5)
        if self.reader.is_alive():
            raise RuntimeError("process output did not close")
        return result

    def stop(self):
        stop_monitor(self.process)
        self.reader.join(timeout=5)
        for pipe in (self.process.stdin, self.process.stdout):
            try:
                pipe.close()
            except OSError:
                pass
