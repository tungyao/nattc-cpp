#pragma once
#include "platform.h"
#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>

// 平台无关的 L3 TUN 设备抽象。
class TunDevice {
public:
    virtual ~TunDevice() = default;

    // 阻塞读取一个 IP 包；返回字节数，错误返回 -1。
    virtual int read(uint8_t *buf, size_t len) = 0;
    // 写入一个 IP 包；返回字节数，错误返回 -1。
    virtual int write(const uint8_t *buf, size_t len) = 0;

    // 是否有一个可以在 poll 中等待的句柄（Linux fd / Windows event）。
    virtual io_fd_t poll_fd() const = 0;

    // 为对端 VIP 添加/删除主机路由（走本 TUN）。
    virtual bool add_route(uint32_t vip) = 0;
    virtual void del_route(uint32_t vip) = 0;

    // 创建并配置 TUN：name 形如 tun_op / wintun 适配器名。
    static std::unique_ptr<TunDevice> create(const std::string &name, uint32_t vip, int mtu);
};
