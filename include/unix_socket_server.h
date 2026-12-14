#ifndef KYLINRCA_UNIX_SOCKET_SERVER_H
#define KYLINRCA_UNIX_SOCKET_SERVER_H

#include "daemon_snapshot.h"

#include <atomic>
#include <string>
#include <thread>
#include <sys/stat.h>

class UnixSocketServer {
public:
    UnixSocketServer(std::string socket_path, const SnapshotStore& snapshots);
    ~UnixSocketServer();
    UnixSocketServer(const UnixSocketServer&) = delete;
    UnixSocketServer& operator=(const UnixSocketServer&) = delete;

    // 主线程用构造时指定的路径启动监听，持锁回收失效入口；遇到占用或无法确认时抛异常。
    void start();
    // 主线程停服或启动失败时调用，等待接待线程退出，只清理本实例绑定的入口并释放锁。
    void stop();

private:
    void serve();
    void handle_client(int client_fd);

    std::string socket_path_;
    const SnapshotStore& snapshots_;
    int listener_fd_ = -1;
    int lock_fd_ = -1;
    struct stat bound_socket_{}; // 绑定成功时记录文件身份，避免停服时删除后来替换的路径。
    std::atomic<bool> stopping_{false}; //是一个“是否该收工”的开关，用来通知 Socket 接待线程停止。false	继续接待查询
    std::thread server_thread_;
};

#endif
