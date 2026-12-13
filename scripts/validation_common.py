"""实采用例共用的进程、Socket 和报告文件操作。"""
import json
import socket
import subprocess
import threading
import time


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
    """读取统一报告流，校验 stdout 只包含 daemon_report 并返回各批次的数据。"""
    documents = read_documents(path)
    require(all(row["type"] == "daemon_report" for row in documents), "unexpected daemon stdout record")
    return [row["data"] for row in documents]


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
        """每次保存完整响应及命令；出现连接、解码或错误响应时记录失败并结束采样。"""
        try:
            with self.output_path.open("w") as output:
                while not self.stopped.is_set():
                    for command in ("status", "top", "report"):
                        reply = query(self.socket_path, command)
                        if not reply["ok"]:
                            raise ValueError(str(reply))
                        frame = {"command": command, "response": reply}
                        self.replies.append(frame)
                        output.write(json.dumps(frame) + "\n")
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
