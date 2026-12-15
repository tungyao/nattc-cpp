#pragma once
#include "common.h"
#include <cstdint>
#include <vector>

// 帧版本
constexpr uint8_t FRAME_VERSION_CTL = 0x01;
constexpr uint8_t FRAME_VERSION_DATA = 0x02;

// 控制消息类型
enum CtlType : uint8_t {
    T_LOGIN = 0x01,
    T_LOGIN_OK = 0x02,
    T_PEER_JOIN = 0x03,
    T_PROBE = 0x04,
};

// 数据消息类型
constexpr uint8_t T_DATA = 0x01;

// 帧：version(1) type(1) payload_len(4) payload
std::vector<uint8_t> make_frame(uint8_t version, uint8_t type, const std::vector<uint8_t>& payload);
bool parse_frame(const uint8_t* data, size_t len, uint8_t& version, uint8_t& type, std::vector<uint8_t>& payload);

inline void put_addr(Bytes &b, const SocketAddr &a) { put_u32(b, a.ip); put_u16(b, a.port); }
inline bool get_addr(const uint8_t *p, size_t avail, SocketAddr &a) {
    if (avail < 6) return false;
    a.ip = get_u32(p); a.port = get_u16(p + 4);
    return true;
}

// ---------- LOGIN ----------
struct LoginMsg {
    std::string client_id;
    uint32_t vip = 0;
    std::vector<uint8_t> token;     // 空：未启用认证
    SocketAddr local_addr{0, 0};    // 客户端局域网地址（打洞辅助）
};
std::vector<uint8_t> encode_login(const LoginMsg& m);
bool decode_login(const uint8_t* p, size_t n, LoginMsg& m);

// ---------- LOGIN_OK ----------
struct LoginOkMsg {
    std::string client_id;
    SocketAddr observed{0, 0};      // 服务器看到的客户端公网地址
};
std::vector<uint8_t> encode_login_ok(const LoginOkMsg& m);
bool decode_login_ok(const uint8_t* p, size_t n, LoginOkMsg& m);

// ---------- PEER_JOIN ----------
struct PeerJoinMsg {
    std::string id;
    uint32_t vip = 0;
    SocketAddr addr{0, 0};          // 服务器看到的公网地址
    SocketAddr local_addr{0, 0};    // 对端局域网地址
};
std::vector<uint8_t> encode_peer_join(const PeerJoinMsg& m);
bool decode_peer_join(const uint8_t* p, size_t n, PeerJoinMsg& m);

// ---------- PROBE ----------
struct ProbeMsg {
    std::string from_id;
};
std::vector<uint8_t> encode_probe(const ProbeMsg& m);
bool decode_probe(const uint8_t* p, size_t n, ProbeMsg& m);

// ---------- DATA ----------
struct DataMsg {
    uint32_t session_id = 0;
    uint32_t epoch = 0;             // 连接代次（重连后窗口重置）
    uint32_t seq = 0;
    std::vector<uint8_t> ct;        // ciphertext || tag
};
std::vector<uint8_t> encode_data(const DataMsg& m);
bool decode_data(const uint8_t* p, size_t n, DataMsg& m);
