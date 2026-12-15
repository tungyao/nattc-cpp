#include "net.h"
#include <cerrno>

#if defined(_WIN32)
static void ensure_wsa() {
    static bool init = [] {
        WSADATA d;
        return WSAStartup(MAKEWORD(2, 2), &d) == 0;
    }();
    (void)init;
}
#define CLOSE_SOCK closesocket
#else
#include <poll.h>
#define CLOSE_SOCK ::close
#endif

UDPSocket::UDPSocket() : fd(-1) {
#if defined(_WIN32)
    ensure_wsa();
#endif
    fd = socket(AF_INET, SOCK_DGRAM, 0);
}
UDPSocket::~UDPSocket() { if (fd != -1
#if defined(_WIN32)
    && fd != INVALID_SOCKET
#endif
    ) CLOSE_SOCK(fd); }

bool UDPSocket::bind(uint16_t port) {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_ANY);
    sa.sin_port = htons(port);
    return ::bind(fd, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) == 0;
}

bool UDPSocket::rebind() {
    if (fd != -1) CLOSE_SOCK(fd);
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd == -1) return false;
    return bind(0);
}

SocketAddr UDPSocket::local_addr() const {
    sockaddr_in sa{};
    socklen_type len = sizeof(sa);
    if (getsockname(fd, reinterpret_cast<sockaddr *>(&sa), &len) != 0) return SocketAddr{0, 0};
    return addr_from_sockaddr(&sa);
}

int UDPSocket::send(const SocketAddr &dst, const Bytes &data) {
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(dst.ip);
    sa.sin_port = htons(dst.port);
    return (int)sendto(fd, (const char *)data.data(), (int)data.size(), 0,
                       reinterpret_cast<sockaddr *>(&sa), sizeof(sa));
}

int UDPSocket::recv(SocketAddr &src, Bytes &data, int timeout_ms) {
    if (!(wait_io(0, fd, timeout_ms) & IO_UDP)) return 0;
    uint8_t buf[65536];
    sockaddr_in src_sa{};
    socklen_type len = sizeof(src_sa);
    int n = (int)recvfrom(fd, (char *)buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&src_sa), &len);
    if (n <= 0) return -1;
    data.assign(buf, buf + n);
    src = addr_from_sockaddr(&src_sa);
    return 1;
}

int wait_io(io_fd_t tun_fd, io_fd_t udp_fd, int timeout_ms) {
    int mask = 0;
#if defined(_WIN32)
    WSAPOLLFD pfd{(SOCKET)udp_fd, POLLRDNORM, 0};
    int r = WSAPoll(&pfd, 1, timeout_ms);
    if (r > 0 && (pfd.revents & POLLRDNORM)) mask |= IO_UDP;
    if (tun_fd <= 0) mask |= IO_TUN; // wintun：非阻塞轮询
#else
    pollfd fds[2] = {{(int)tun_fd, POLLIN, 0}, {(int)udp_fd, POLLIN, 0}};
    int base = tun_fd > 0 ? 0 : 1;
    int r = poll(fds + base, 2 - base, timeout_ms);
    if (r > 0) {
        if (tun_fd > 0 && (fds[0].revents & POLLIN)) mask |= IO_TUN;
        if (fds[1].revents & POLLIN) mask |= IO_UDP;
    }
#endif
    return mask;
}
