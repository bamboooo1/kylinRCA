/*利用 Linux 提供的本机通信功能，
    开一个接收查询的入口，再用独立线程接收命令、读取快照、发送答案。*/
#include "unix_socket_server.h"
#include "diagnosis_reporter.h"

#include <algorithm>
#include <cerrno>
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

void send_response(int client_fd, const std::string& response,
                   const std::atomic<bool>& stopping)
{
    std::size_t sent_bytes = 0;//表示这份答案已经成功发送了多少字节。
    while (sent_bytes < response.size() && !stopping.load()) {
        const auto written = send(client_fd, response.data() + sent_bytes,
                                  response.size() - sent_bytes, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
            return;
        sent_bytes += static_cast<std::size_t>(written);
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
        const int ready_count = poll(&pending, 1, 100);//poll把登记表交给系统，等待事件。poll完成时会填写revents，并返回一个数给ready_count ，大于 0：有入口报告了事件。等于 0：等待超时。小于 0：等待过程中发生错误。
        if (ready_count < 0 && errno == EINTR) //失败原因是等待被信号打断。
            continue;
        if (ready_count < 0 || (pending.revents & (POLLERR | POLLHUP | POLLNVAL)))
            return; //失败原因是等待过程中发生错误，或者入口被关闭、挂起或无效。
        if (!(pending.revents & POLLIN)) //如果没有客户端连接等待接通，就开始下一轮等待。
            continue;

        // 从listener_fd_接通客户端，不需要取得客户端地址，不需要接收地址长度，	执行其他程序时自动关闭这个连接编号
        const int client_fd = accept4(listener_fd_, nullptr, nullptr, SOCK_CLOEXEC);
        if (client_fd < 0)
            continue;
        // 准备一个 1 秒的超时设置
        const timeval timeout{1, 0};

        //设置接收和发送的等待超时。setsockopt() 表示“设置 Socket 的选项”，它的五个参数是：
        // 1. socket 文件描述符
        // 2. socket 层级（SOL_SOCKET）
        // 3. 选项名称（SO_RCVTIMEO 或 SO_SNDTIMEO）接收超时或发送超时
        // 4. 超时值的指针
        // 5. 超时值这份设置占多少字节
        if (setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
            setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0)
            handle_client(client_fd); //读取命令、取得快照、选择答案并发送。
        close(client_fd);
    }
}

// 接待线程读取一条命令并持有对应的只读快照。Markdown 也通过单行 JSON 封装，避免把换行当响应边界。
void UnixSocketServer::handle_client(int client_fd)
{
    std::string request;
    char received[request_limit];
    while (!stopping_.load()) {
        const auto received_bytes = recv(client_fd, received, sizeof(received), 0);
        if (received_bytes < 0 && errno == EINTR)
            continue;
        if (received_bytes <= 0)
            return;
        request.append(received, static_cast<std::size_t>(received_bytes));
        const auto newline = request.find('\n');//找到换行字符'\n'时，`newline` 保存它的位置
        // 还没找到换行，但已经收到至少 64 字节||找到了换行，但位置已经达到 64 或更大
        if ((newline == std::string::npos && request.size() >= request_limit) ||
            (newline != std::string::npos && newline >= request_limit)) {
            send_response(client_fd, "{\"ok\":false,\"error\":\"request_too_long\"}\n", stopping_);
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
            send_response(client_fd, response.str(), stopping_);
            return;
        } else {
            send_response(client_fd, "{\"ok\":false,\"error\":\"unknown_command\"}\n", stopping_);
            return;
        }
        /*假设命令为 "top"，选中的答案暂时简化为 {"limit":10}，拼出来就是：
            {"ok":true,"command":"top","data":{"limit":10}}*/
        std::string response = "{\"ok\":true,\"command\":\"" + request + "\",\"data\":" + *payload + '}';
        //删除响应内部用于排版的换行
        auto new_end = std::remove(response.begin(), response.end(), '\n');
        response.erase(new_end, response.end());
        //在整个响应末尾加一个换行。以判断答案接收完整。
        response += '\n';
        send_response(client_fd, response, stopping_);
        return;
    }
}
