#include "tun.h"
#include "common.h"
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <net/route.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <cstring>

namespace {

int set_ifr_name(ifreq &ifr, const std::string &name) {
    if (name.size() >= IFNAMSIZ) return -1;
    std::memset(&ifr, 0, sizeof(ifr));
    std::strncpy(ifr.ifr_name, name.c_str(), IFNAMSIZ - 1);
    return 0;
}

class LinuxTun : public TunDevice {
public:
    LinuxTun(int fd, std::string name) : fd_(fd), name_(std::move(name)) {}
    ~LinuxTun() override {
        if (fd_ >= 0) ::close(fd_);
    }

    int read(uint8_t *buf, size_t len) override {
        // TUN 读取可能返回 EAGAIN（非阻塞）；调用方用 poll 等待可读。
        return (int)::read(fd_, buf, len);
    }
    int write(const uint8_t *buf, size_t len) override {
        return (int)::write(fd_, buf, len);
    }
    io_fd_t poll_fd() const override { return fd_; }

    bool add_route(uint32_t vip) override {
        rtentry rt{};
        sockaddr_in *dst = reinterpret_cast<sockaddr_in *>(&rt.rt_dst);
        dst->sin_family = AF_INET;
        dst->sin_addr.s_addr = htonl(vip);
        sockaddr_in mask{};
        mask.sin_family = AF_INET;
        mask.sin_addr.s_addr = htonl(0xFFFFFFFFu);
        std::memcpy(&rt.rt_genmask, &mask, sizeof(mask));
        rt.rt_flags = RTF_UP | RTF_HOST;
        rt.rt_dev = const_cast<char *>(name_.c_str());
        int s = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0) return false;
        int rc = ::ioctl(s, SIOCADDRT, &rt);
        ::close(s);
        return rc == 0;
    }

    void del_route(uint32_t vip) override {
        rtentry rt{};
        sockaddr_in *dst = reinterpret_cast<sockaddr_in *>(&rt.rt_dst);
        dst->sin_family = AF_INET;
        dst->sin_addr.s_addr = htonl(vip);
        sockaddr_in mask{};
        mask.sin_family = AF_INET;
        mask.sin_addr.s_addr = htonl(0xFFFFFFFFu);
        std::memcpy(&rt.rt_genmask, &mask, sizeof(mask));
        rt.rt_flags = RTF_UP | RTF_HOST;
        rt.rt_dev = const_cast<char *>(name_.c_str());
        int s = ::socket(AF_INET, SOCK_DGRAM, 0);
        if (s < 0) return;
        ::ioctl(s, SIOCDELRT, &rt);
        ::close(s);
    }

private:
    int fd_;
    std::string name_;
};

} // namespace

std::unique_ptr<TunDevice> TunDevice::create(const std::string &name, uint32_t vip, int mtu) {
    int fd = ::open("/dev/net/tun", O_RDWR | O_NONBLOCK);
    if (fd < 0) {
        std::perror("open /dev/net/tun");
        return nullptr;
    }
    ifreq ifr{};
    if (set_ifr_name(ifr, name) < 0) { ::close(fd); return nullptr; }
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        std::perror("TUNSETIFF");
        ::close(fd);
        return nullptr;
    }

    int s = ::socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { ::close(fd); return nullptr; }

    // 地址：vip/32（点对点 TUN；对端通过路由指定）
    ifreq addr{};
    set_ifr_name(addr, name);
    sockaddr_in *sin = reinterpret_cast<sockaddr_in *>(&addr.ifr_addr);
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = htonl(vip);
    if (::ioctl(s, SIOCSIFADDR, &addr) < 0) std::perror("SIOCSIFADDR");

    ifreq mask{};
    set_ifr_name(mask, name);
    sockaddr_in *msin = reinterpret_cast<sockaddr_in *>(&mask.ifr_addr);
    msin->sin_family = AF_INET;
    msin->sin_addr.s_addr = htonl(0xFFFFFFFFu);
    if (::ioctl(s, SIOCSIFNETMASK, &mask) < 0) std::perror("SIOCSIFNETMASK");

    ifreq mtu_ifr{};
    set_ifr_name(mtu_ifr, name);
    mtu_ifr.ifr_mtu = mtu;
    if (::ioctl(s, SIOCSIFMTU, &mtu_ifr) < 0) std::perror("SIOCSIFMTU");

    // 启动接口 + 点对点标志
    ifreq flags{};
    set_ifr_name(flags, name);
    if (::ioctl(s, SIOCGIFFLAGS, &flags) < 0) std::perror("SIOCGIFFLAGS");
    flags.ifr_flags |= IFF_UP | IFF_RUNNING | IFF_POINTOPOINT;
    if (::ioctl(s, SIOCSIFFLAGS, &flags) < 0) std::perror("SIOCSIFFLAGS");

    ::close(s);
    return std::make_unique<LinuxTun>(fd, name);
}
