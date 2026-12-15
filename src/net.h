#pragma once
// UDP socket 封装：sendto / recvfrom（带超时）/ poll。
#include "common.h"

// wait_io 返回值位掩码
constexpr int IO_TUN = 1;
constexpr int IO_UDP = 2;

// 等待 tun/udp 可读；返回 IO_TUN|IO_UDP 组合。tun_fd<=0 表示该平台无 poll 句柄
// （Windows wintun 走非阻塞轮询）。
int wait_io(io_fd_t tun_fd, io_fd_t udp_fd, int timeout_ms);

class UDPSocket {
public:
    UDPSocket();
    ~UDPSocket();
    // 绑定端口（可选，用于服务器；客户端传 0 让内核分配）
    bool bind(uint16_t port);
    // 关闭并重建 socket（完整重置时用于让 NAT 重新映射端口）
    bool rebind();
    // 本地地址
    SocketAddr local_addr() const;
    // 底层描述符（poll 用）
    io_fd_t raw_fd() const { return fd; }
    // 发送；返回字节数，出错返回 -1
    int send(const SocketAddr &dst, const Bytes &data);
    // 等待数据；timeout_ms<=0 表示阻塞。
    // 返回 1=收到, 0=超时, -1=错误
    int recv(SocketAddr &src, Bytes &data, int timeout_ms);

private:
    io_fd_t fd;
};
