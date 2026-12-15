#pragma once
// 基础工具：字节缓冲、整数编解码、字符串/IP/端口等。
#include "platform.h"
#include <cstdint>
#include <string>
#include <vector>

using Bytes = std::vector<uint8_t>;

// ---------------- 整数编解码（大端） ----------------
inline void put_u16(Bytes &b, uint16_t v) { b.push_back(uint8_t(v >> 8)); b.push_back(uint8_t(v)); }
inline void put_u32(Bytes &b, uint32_t v) { b.push_back(uint8_t(v >> 24)); b.push_back(uint8_t(v >> 16)); b.push_back(uint8_t(v >> 8)); b.push_back(uint8_t(v)); }
inline void put_u64(Bytes &b, uint64_t v) { for (int i = 0; i < 8; ++i) b.push_back(uint8_t((v >> (8 * (7 - i))) & 0xff)); }

inline uint16_t get_u16(const uint8_t *p) { return uint16_t((uint16_t(p[0]) << 8) | p[1]); }
inline uint32_t get_u32(const uint8_t *p) { return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | p[3]; }
inline uint64_t get_u64(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | p[i]; return v; }

// ---------------- 字符串与长度前缀 ----------------
// 格式：u16 len + 字符串字节
inline void put_str(Bytes &b, const std::string &s) { put_u16(b, uint16_t(s.size())); b.insert(b.end(), s.begin(), s.end()); }
inline bool get_str(const uint8_t *p, size_t avail, std::string &out) {
    if (avail < 2) return false;
    uint16_t n = get_u16(p);
    if (avail < 2 + (size_t)n) return false;
    out.assign(reinterpret_cast<const char*>(p + 2), n);
    return true;
}

// ---------------- IP / SocketAddr ----------------
struct SocketAddr {
    uint32_t ip;   // 网络字节顺序（如 inet_addr 的返回值）
    uint16_t port;
};
inline SocketAddr make_addr(uint32_t ip, uint16_t port) { return SocketAddr{ip, port}; }

// 从 sockaddr_in 填充
inline SocketAddr addr_from_sockaddr(const void *sa) {
    const sockaddr_in *s = static_cast<const sockaddr_in *>(sa);
    return make_addr(ntohl(s->sin_addr.s_addr), ntohs(s->sin_port));
}
inline bool addr_eq(const SocketAddr &a, const SocketAddr &b) { return a.ip == b.ip && a.port == b.port; }

// "a.b.c.d" -> 主机字节序 u32；失败返回 0。
inline uint32_t parse_ip(const char *s) {
    in_addr a{};
#if defined(_WIN32)
    if (InetPtonA(AF_INET, s, &a) != 1) return 0;
#else
    if (inet_aton(s, &a) == 0) return 0;
#endif
    return ntohl(a.s_addr);
}

// ---------------- 其它小工具 ----------------
