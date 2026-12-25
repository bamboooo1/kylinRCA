#include "bpf_probe.h"
#include "bpf_abi/syscall.h"
#include <bpf/bpf.h>
#include "tracer_bpf_config.h"
#include "syscall/collector.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <iostream>
#include <thread>
#include <vector>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// 用真实系统调用的返回值和时间范围，识别测试产生的事件。
struct ExpectedCall {
    uint64_t before_ns = 0;
    uint64_t after_ns = 0;
    long syscall_id = 0;
    long result = 0;
    uint32_t pid = 0;
    uint32_t tid = 0;
    bool collect = true;
    unsigned seen = 0;
    bool correct = true;
};

struct Capture {
    std::vector<ExpectedCall> calls;
    unsigned invalid = 0;
};

uint64_t now_ns()
{
    timespec now {};
    clock_gettime(CLOCK_MONOTONIC, &now);
    return static_cast<uint64_t>(now.tv_sec) * 1000000000ULL + now.tv_nsec;
}

ExpectedCall record_call(long id, uint32_t pid, uint32_t tid, bool collect)
{
    ExpectedCall call;
    call.syscall_id = id;
    call.pid = pid;
    call.tid = tid;
    call.collect = collect;
    call.before_ns = now_ns();
    call.result = syscall(id);
    call.after_ns = now_ns();
    return call;
}

// 公共队列已校验事件头，专项只接受 Syscall 并按调用区间归对 PID、TID 和持续时间。
void receive(Capture& capture, const QueuedEvent& message)
{
    if (!std::holds_alternative<syscall_event>(message)) {
        ++capture.invalid;
        return;
    }
    const auto& event = std::get<syscall_event>(message);
    for (auto& call : capture.calls) {
        if (event.syscall_id != call.syscall_id || event.ret != call.result ||
            event.header.timestamp_ns < call.before_ns || event.header.timestamp_ns > call.after_ns)
            continue;
        ++call.seen;
        // 使用同一单调时钟核对探针耗时，要求它为正且落在用户态包围调用的区间内。
        call.correct = call.correct && event.header.pid == call.pid && event.header.tid == call.tid &&
                       event.duration_ns > 0 && event.duration_ns <= call.after_ns - call.before_ns;
        std::cout << "[SYSCALL PID] expected_pid=" << call.pid << " expected_tid=" << call.tid
                  << " event_pid=" << event.header.pid << " event_tid=" << event.header.tid
                  << " syscall_id=" << event.syscall_id << " duration_ns=" << event.duration_ns << " ret=" << event.ret << '\n';
    }
}

// 工作线程与主线程属于同一进程，但 TID 不同，可以检查是否混淆了两种编号。
void record_thread_calls(Capture& capture, bool collect)
{
    std::thread worker([&] {
        const uint32_t pid = getpid();
        const uint32_t tid = syscall(SYS_gettid);
        for (int i = 0; i < 3; ++i) {
            capture.calls.push_back(record_call(SYS_getpid, pid, tid, collect));
            capture.calls.push_back(record_call(SYS_gettid, pid, tid, collect));
        }
    });
    worker.join();
}

// 自过滤开启后，让另一个进程继续产生事件，防止把“全部没采到”误判为成功。
bool record_child_calls(Capture& capture)
{
    int fds[2];
    if (pipe(fds) != 0)
        return false;
    const pid_t child = fork();
    if (child < 0) {
        close(fds[0]);
        close(fds[1]);
        return false;
    }
    if (child == 0) {
        close(fds[0]);
        const uint32_t pid = getpid();
        const uint32_t tid = syscall(SYS_gettid);
        const std::array<ExpectedCall, 2> calls {
            record_call(SYS_getpid, pid, tid, true),
            record_call(SYS_gettid, pid, tid, true)
        };
        ssize_t written;
        do {
            written = write(fds[1], calls.data(), sizeof(calls));
        } while (written < 0 && errno == EINTR);
        _exit(written == static_cast<ssize_t>(sizeof(calls)) ? 0 : 1);
    }
    close(fds[1]);
    std::array<ExpectedCall, 2> calls {};
    size_t received = 0;
    while (received < sizeof(calls)) {
        const ssize_t count = read(fds[0], reinterpret_cast<char*>(calls.data()) + received,
                                   sizeof(calls) - received);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            break;
        received += count;
    }
    close(fds[0]);
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || received != sizeof(calls))
        return false;
    capture.calls.insert(capture.calls.end(), calls.begin(), calls.end());
    return true;
}

bool validate(RingBufferConsumer& consumer, EventQueue& queue, Capture& capture)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    do {
        const int result = consumer.poll(100);
        if (result < 0 && result != -EINTR)
            return false;
        while (auto message = queue.try_pop())
            receive(capture, *message);
    } while (std::chrono::steady_clock::now() < deadline);

    bool passed = capture.invalid == 0 && consumer.rejected() == 0;
    for (const auto& call : capture.calls) {
        const long expected_result = call.syscall_id == SYS_getpid ? call.pid : call.tid;
        if (call.result != expected_result || !call.correct || call.seen != (call.collect ? 1U : 0U)) {
            std::cerr << "[SYSCALL PID] failed pid=" << call.pid << " tid=" << call.tid
                      << " expected_events=" << call.collect << " received=" << call.seen << '\n';
            passed = false;
        }
    }
    return passed;
}

// 两阶段实采结束并解除挂载后检查冻结在当前状态的起点表。只匹配本轮已退出的
// 工作线程和子进程，其他进程可能仍有阻塞中的调用。读表出错或找到残留均判失败。
bool check_exit_cleanup(bpf_object* object, uint32_t worker_tid, uint32_t child_pid)
{
    const int fd = bpf_object__find_map_fd_by_name(object, "start_map");
    if (fd < 0)
        return false;
    __u64 key;
    const __u64* previous = nullptr;
    while (bpf_map_get_next_key(fd, previous, &key) == 0) {
        syscall_start start{};
        if (bpf_map_lookup_elem(fd, &key, &start) != 0)
            return false;
        if ((start.pid == static_cast<uint32_t>(getpid()) && start.tid == worker_tid) ||
            start.pid == child_pid) {
            std::cerr << "[SYSCALL PID] stale start pid=" << start.pid << " tid=" << start.tid
                      << " syscall_id=" << start.syscall_id << '\n';
            return false;
        }
        previous = &key;
    }
    return errno == ENOENT;
}

// --burst 专项模拟主线程忙于采样。先连续执行 6000 次调用，再解除挂载并排空。
// 分开核对目标调用和全机预留失败，不能拿后台进程的记录补足本线程的缺口。
static bool burst(bool embedded)
{
    EventQueue queue(0);
    BpfProbe probe;
    RingBufferConsumer consumer(queue);
    kylinrca::Logger log;
    const auto pid = getpid();
    const auto configure = [](bpf_object* object) {
        return configure_syscall_namespace(object) && configure_tracer_pid(object, 0);
    };
    if (!probe.start("syscall", KYLINRCA_SYSCALL_BPF_OBJECT, configure, consumer, log,
                     {{"events", syscall_ring_bytes(embedded)}}))
        return false;
    constexpr int calls = 6000;
    const auto start = now_ns();
    for (int i = 0; i < calls; ++i)
        syscall(SYS_getpid);
    const auto end = now_ns();
    probe.detach();
    if (consumer.drain() < 0 || consumer.rejected())
        return false;
    int matched = 0;
    while (auto message = queue.try_pop()) {
        const auto& event = std::get<syscall_event>(*message);
        if (event.header.pid == static_cast<uint32_t>(pid) && event.header.tid == event.header.pid &&
            event.syscall_id == SYS_getpid && event.ret == pid &&
            event.header.timestamp_ns >= start && event.header.timestamp_ns <= end)
            ++matched;
    }
    const int cpus = libbpf_num_possible_cpus();
    if (cpus <= 0)
        return false;
    std::vector<__u64> drops(cpus);
    const __u32 key = SYSCALL_STAT_RINGBUF_DROP;
    const int fd = bpf_object__find_map_fd_by_name(probe.object(), "syscall_stats");
    if (bpf_map_lookup_elem(fd, &key, drops.data()))
        return false;
    __u64 total = 0;
    for (auto n : drops)
        total += n;
    std::cout << "ring_bytes=" << syscall_ring_bytes(embedded) << " matched=" << matched
              << " calls=" << calls << " ringbuf_drop=" << total << '\n';
    // 对照组故意不消费，验证饱和时确实计入损失。扩大后的环必须完整接收目标调用。
    return embedded ? matched == calls && total == 0 :
                      matched > 0 && matched < calls && total >= static_cast<unsigned>(calls - matched);
}

int main(int argc, char** argv)
{
    if (argc == 2 && std::strcmp(argv[1], "--burst") == 0)
        return burst(false) && burst(true) ? 0 : 1;
    if (argc > 2 || (argc == 2 && std::strcmp(argv[1], "--help") == 0)) {
        std::cout << "Usage: " << argv[0] << " [syscall.bpf.o | --burst]\nRequires BPF privileges.\n";
        return argc == 2 ? 0 : 1;
    }
    const char* path = argc == 2 ? argv[1] : KYLINRCA_SYSCALL_BPF_OBJECT;
    Capture capture;
    EventQueue queue(0); // 原始专项由同一线程先接收再排空，保留全部原始记录。
    BpfProbe probe;
    RingBufferConsumer consumer(queue);
    kylinrca::Logger log;
    const auto configure = [](bpf_object* object) {
        return configure_syscall_namespace(object) && configure_tracer_pid(object, 0);
    };
    if (!probe.start("syscall", path, configure, consumer, log))
        return 1;

    // 第一阶段允许采集自身，核对工作线程的 PID 和 TID。
    record_thread_calls(capture, true);
    const auto worker_tid = capture.calls.front().tid;
    if (!validate(consumer, queue, capture))
        return 1;
    std::cout << "[SYSCALL PID] identity=PASS matched_calls=6\n";

    // 第二阶段排除自身：本进程所有线程均不应出现，子进程应正常出现。
    if (!configure_tracer_pid(probe.object()))
        return 1;
    capture.calls.clear();
    record_thread_calls(capture, false);
    if (!record_child_calls(capture) || !validate(consumer, queue, capture))
        return 1;
    std::cout << "[SYSCALL PID] self_filter=PASS excluded_calls=6 child_calls=2\n";

    // 第一阶段的线程执行 exit，第二阶段的子进程执行 exit_group，两者都已由主线程回收。
    probe.detach();
    if (!check_exit_cleanup(probe.object(), worker_tid, capture.calls.back().pid))
        return 1;
    std::cout << "[SYSCALL PID] exit_cleanup=PASS\n";
    return 0;
}
