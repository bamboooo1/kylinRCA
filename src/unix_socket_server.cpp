/*利用 Linux 提供的本机通信功能，
    开一个接收查询的入口，再用独立线程接收命令、读取快照、发送答案。*/
#include "unix_socket_server.h"
#include "diagnosis_reporter.h"

#include <algorithm>
#include <string_view>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <sstream>
#include <stdexcept>
#include <system_error>
#include <utility>

#include <fcntl.h>
#include <poll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

namespace {

constexpr std::size_t request_limit = 64;
constexpr auto client_timeout = std::chrono::seconds(1);
constexpr auto stop_check_interval = std::chrono::milliseconds(100);

// 启动恢复和停服清理共用。只删除与先前记录一致的 Socket，路径消失或被替换时保持原状。
bool remove_same_socket(const std::string& path, const struct stat& expected)
{
    struct stat current{};
    return lstat(path.c_str(), &current) == 0 && S_ISSOCK(current.st_mode) &&
           current.st_dev == expected.st_dev && current.st_ino == expected.st_ino &&
           unlink(path.c_str()) == 0;
}

// start 持锁且首次绑定冲突时调用。Linux 上用数据报探测避免向流式服务投递连接：
// 已绑定的流式端点即使还未 listen 也会返回 EPROTOTYPE。只有内核找不到端点、
// 返回 ECONNREFUSED 且文件仍属于当前用户时，才清理残留路径并允许重试绑定。
bool remove_stale_socket(const std::string& path, const sockaddr_un& address)
{
    struct stat existing{};
    if (lstat(path.c_str(), &existing) < 0 || !S_ISSOCK(existing.st_mode) ||
        existing.st_uid != geteuid())
        return false;

    const int probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (probe < 0)
        throw std::system_error(errno, std::generic_category(), "Probe " + path);
    const bool stale = connect(probe, reinterpret_cast<const sockaddr*>(&address),
                               sizeof(address)) < 0 && errno == ECONNREFUSED;
    close(probe);
    return stale && remove_same_socket(path, existing);
}

// 每次收发前等待连接可读或可写。同一阶段的所有分段共用截止时间，
// 信号中断后按剩余时间重试。超时、停服或连接故障时返回 false，结束本次接待。
bool wait_for_client(int client_fd, short events, std::chrono::steady_clock::time_point deadline,
                     const std::atomic<bool>& stopping)
{
    pollfd pending{client_fd, events, 0};
    while (!stopping.load()) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0)
            return false;
        const auto wait = std::min(remaining, stop_check_interval);
        const int ready = poll(&pending, 1, static_cast<int>(wait.count()));
        if (ready < 0 && errno != EINTR)
            return false;
        if (ready > 0)
            return (pending.revents & events) && std::chrono::steady_clock::now() < deadline;
    }
    return false;
}

// 接待线程传入协议头、只读快照正文和结尾。所有片段共用发送期限，短写只移动本地游标。
// 调用方在本函数返回前持有快照，分段发送期间无需锁住仓库。超时、停机或断连立即放弃剩余字节。
void send_response(int client_fd, const std::atomic<bool>& stopping, std::string_view prefix,
                   std::string_view body = {}, std::string_view suffix = {})
{
    const auto deadline = std::chrono::steady_clock::now() + client_timeout;
    iovec parts[3];
    msghdr message{};
    message.msg_iov = parts;
    for (auto part : {prefix, body, suffix}) {
        // sendmsg 只读取缓冲区，iovec 与接收接口共用，基址类型为 void*。
        if (!part.empty())
            parts[message.msg_iovlen++] = {const_cast<char*>(part.data()), part.size()};
    }
    while (message.msg_iovlen && wait_for_client(client_fd, POLLOUT, deadline, stopping)) {
        const auto written = sendmsg(client_fd, &message, MSG_NOSIGNAL);
        if (written < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (written <= 0)
            return;
        auto consumed = static_cast<std::size_t>(written);
        while (consumed) {
            auto& part = *message.msg_iov;
            if (consumed < part.iov_len) {
                part.iov_base = static_cast<char*>(part.iov_base) + consumed;
                part.iov_len -= consumed;
                break;
            }
            consumed -= part.iov_len;
            ++message.msg_iov;
            --message.msg_iovlen;
        }
    }
}

} // 本文件发送辅助函数命名空间结束

/*记住“窗口地址”和“快照仓库”。*/
UnixSocketServer::UnixSocketServer(std::string socket_path, const SnapshotStore& snapshots)
    : socket_path_(std::move(socket_path)), snapshots_(snapshots)
{
}

UnixSocketServer::~UnixSocketServer()
{
    stop();
}

void UnixSocketServer::start()
{
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (socket_path_.size() >= sizeof(address.sun_path))
        throw std::invalid_argument("Socket path is too long");
    std::memcpy(address.sun_path, socket_path_.c_str(), socket_path_.size() + 1);
    std::filesystem::create_directories(std::filesystem::path(socket_path_).parent_path());
    // 同一路径的实例共用锁文件，锁从检查前一直持有到停服清理结束。
    // 锁文件保留供下次复用，进程被强杀时内核也会释放文件锁。
    const auto lock_path = socket_path_ + ".lock";
    lock_fd_ = open(lock_path.c_str(), O_CREAT | O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600);
    if (lock_fd_ < 0)
        throw std::system_error(errno, std::generic_category(), "Open " + lock_path);
    try {
        struct stat lock_info{};
        if (fstat(lock_fd_, &lock_info) < 0)
            throw std::system_error(errno, std::generic_category(), "Stat " + lock_path);
        if (!S_ISREG(lock_info.st_mode) || lock_info.st_uid != geteuid())
            throw std::runtime_error("Invalid socket lock " + lock_path);
        if (flock(lock_fd_, LOCK_EX | LOCK_NB) < 0)
            throw std::system_error(errno, std::generic_category(), "Lock " + lock_path);

        listener_fd_ = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        if (listener_fd_ < 0)
            throw std::system_error(errno, std::generic_category(), "Create Unix socket");

        const auto* endpoint = reinterpret_cast<const sockaddr*>(&address);
        if (bind(listener_fd_, endpoint, sizeof(address)) < 0) {
            const int error = errno;
            if (error != EADDRINUSE || !remove_stale_socket(socket_path_, address))
                throw std::system_error(error, std::generic_category(), "Bind " + socket_path_);
            if (bind(listener_fd_, endpoint, sizeof(address)) < 0)
                throw std::system_error(errno, std::generic_category(), "Bind " + socket_path_);
        }
        if (lstat(socket_path_.c_str(), &bound_socket_) < 0)
            throw std::system_error(errno, std::generic_category(), "Stat " + socket_path_);
        // 只允许拥有者查询，监听队列最多暂存 8 个待接入的请求。
        if (chmod(socket_path_.c_str(), 0600) < 0 || listen(listener_fd_, 8) < 0)
            throw std::system_error(errno, std::generic_category(), "Listen on " + socket_path_);
        stopping_.store(false); //false 表示现在还不停止。这个标志可以由不同线程安全地读取或更新。

        //创建一个独立线程，专门接收客户端连接、读取快照、发送答案
        /*这里的 this 指向 run() 中创建的 query_server 对象：
            UnixSocketServer query_server(config.socket_path, snapshots);
            query_server.start();
        即创建一个新线程，让它执行 query_server 这个对象的 serve() 方法。*/
        server_thread_ = std::thread(&UnixSocketServer::serve, this);
    } catch (...) {
        stop();
        throw; //把try中出现的异常继续交给调用者
    }
}

// 退出和启动失败共用清理流程，最后释放路径锁，避免新实例与旧实例同时操作入口。
void UnixSocketServer::stop()
{
    stopping_.store(true); //接待线程UnixSocketServer::serve下次检查这个标志时，就会退出循环
    /*如果这个线程对象还关联着一个需要收尾的线程，就调用 join() 等待并收尾。*/
    if (server_thread_.joinable())
        server_thread_.join();
    if (S_ISSOCK(bound_socket_.st_mode)) {
        remove_same_socket(socket_path_, bound_socket_);
        bound_socket_ = {};
    }
    if (listener_fd_ >= 0) {
        close(listener_fd_);
        listener_fd_ = -1;
    }
    if (lock_fd_ >= 0) {
        close(lock_fd_);
        lock_fd_ = -1;
    }
}

/*serve() 的工作是：等待客户端连接，接通一个客户端，处理它的查询
    再关闭这次连接，然后继续等下一位。*/
void UnixSocketServer::serve()
{
    while (!stopping_.load()) {
        pollfd pending{listener_fd_, POLLIN, 0};//pollfd{fd，events, revents} 是系统提供的结构体，{监听的入口，希望等待客户端连接接通，revents稍后填写}
        const int ready_count = poll(&pending, 1, stop_check_interval.count());
        if (ready_count < 0 && errno == EINTR) //失败原因是等待被信号打断。
            continue;
        if (ready_count < 0 || (pending.revents & (POLLERR | POLLHUP | POLLNVAL)))
            return; //失败原因是等待过程中发生错误，或者入口被关闭、挂起或无效。
        if (!(pending.revents & POLLIN)) //如果没有客户端连接等待接通，就开始下一轮等待。
            continue;

        // 收发只在 poll 中等待，避免一次阻塞的 recv 或 send 超过整条消息的期限。
        const int client_fd = accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (client_fd < 0)
            continue;
        handle_client(client_fd);

        // 首行之后或超限时可能还有未读数据，直接关闭会让客户端在响应后收到 ECONNRESET。
        // 先停止接收客户端的新数据，再丢弃已排队的字节，不等待客户端主动断开。
        if (shutdown(client_fd, SHUT_RD) == 0) {
            char discarded[4096]; // 临时存放需要丢弃的数据
            while (!stopping_.load()) {
                const auto count = recv(client_fd, discarded, sizeof(discarded), 0);
                if (count == 0 || (count < 0 && errno != EINTR))
                    break;
            }
        }
        close(client_fd);
    }
}

// 接通后限时读取一条命令，未收齐就断开。收到 LF 后才取只读快照，组装单行 JSON 响应。
void UnixSocketServer::handle_client(int client_fd)
{
    const auto deadline = std::chrono::steady_clock::now() + client_timeout;
    std::string request;
    char received[request_limit];
    while (wait_for_client(client_fd, POLLIN, deadline, stopping_)) {
        const auto received_bytes = recv(client_fd, received, sizeof(received), 0);
        if (received_bytes < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
            continue;
        if (received_bytes <= 0)
            return;
        request.append(received, static_cast<std::size_t>(received_bytes));
        const auto newline = request.find('\n');//找到换行字符'\n'时，`newline` 保存它的位置
        // 还没找到换行，但已经收到至少 64 字节||找到了换行，但位置已经达到 64 或更大
        if ((newline == std::string::npos && request.size() >= request_limit) ||
            (newline != std::string::npos && newline >= request_limit)) {
            send_response(client_fd, stopping_, "{\"ok\":false,\"error\":\"request_too_long\"}\n");
            return;
        }
        if (newline == std::string::npos)
            continue;
        request.resize(newline); //保留换行前面的命令。

        const auto captured_snapshot = snapshots_.read();
        const std::string* payload = nullptr; //准备一个指针，用来指向选中的答案。
        if (request == "status")
            payload = &captured_snapshot->status_json;
        else if (request == "top")
            payload = &captured_snapshot->top_json;
        else if (request == "report")
            payload = &captured_snapshot->report_json;
        else if (request == "report-markdown") {
            std::ostringstream response;
            response << "{\"ok\":true,\"command\":\"report-markdown\",\"data\":{\"markdown\":";
            write_json_string(response, diagnosis_markdown(captured_snapshot->diagnosis_report));
            response << "}}\n";
            send_response(client_fd, stopping_, response.str());
            return;
        } else {
            send_response(client_fd, stopping_, "{\"ok\":false,\"error\":\"unknown_command\"}\n");
            return;
        }
        // 正常快照已经是单行 JSON，直接引用正文。仅有排版换行时才创建副本，保留字符串里的转义序列。
        const auto prefix = "{\"ok\":true,\"command\":\"" + request + "\",\"data\":";
        std::string compact;
        if (payload->find('\n') != std::string::npos) {
            compact = *payload;
            compact.erase(std::remove(compact.begin(), compact.end(), '\n'), compact.end());
            payload = &compact;
        }
        send_response(client_fd, stopping_, prefix, *payload, "}\n");
        return;
    }
}
