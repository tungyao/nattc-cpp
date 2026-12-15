#include "server.h"
#include "hmac.h"
#include <chrono>
#include <cstdio>
#include <cstring>

static uint64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

static std::string fmt_addr(const SocketAddr &a) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u",
             (a.ip >> 24) & 0xff, (a.ip >> 16) & 0xff, (a.ip >> 8) & 0xff, a.ip & 0xff, a.port);
    return buf;
}

SignalingServer::SignalingServer(uint16_t port, const std::vector<uint8_t> &secret, bool debug)
    : port(port), secret(secret), debug(debug) {}

bool SignalingServer::verify_token(const LoginMsg &m) const {
    if (secret.empty()) return true;
    std::vector<uint8_t> msg;
    put_str(msg, m.client_id);
    put_u32(msg, m.vip);
    std::vector<uint8_t> expected = hmac_sha256(secret, msg);
    if (expected.size() != m.token.size()) return false;
    // 恒定时间比较
    uint8_t diff = 0;
    for (size_t i = 0; i < expected.size(); ++i) diff |= expected[i] ^ m.token[i];
    return diff == 0;
}

void SignalingServer::send_peer_to(const SocketAddr &dst, const ServerClient &c) {
    PeerJoinMsg m;
    m.id = c.id;
    m.vip = c.vip;
    m.addr = c.addr;
    m.local_addr = c.local_addr;
    Bytes f = encode_peer_join(m);
    sock.send(dst, f);
}

void SignalingServer::notify_peers_about(const ServerClient &c, const SocketAddr &) {
    // 把 c 告诉其他所有客户端；同时把其他客户端告诉 c。
    for (auto &kv : clients) {
        if (kv.first == c.id) continue;
        send_peer_to(kv.second.addr, c);
        send_peer_to(c.addr, kv.second);
    }
}

void SignalingServer::handle_login(const SocketAddr &src, const LoginMsg &m) {
    if (!verify_token(m)) {
        if (debug) printf("LOGIN rejected for %s from %s (bad token)\n", m.client_id.c_str(), fmt_addr(src).c_str());
        return;
    }
    auto it = clients.find(m.client_id);
    bool is_new = (it == clients.end());
    ServerClient c;
    c.id = m.client_id;
    c.vip = m.vip;
    c.addr = src;
    c.local_addr = m.local_addr;
    c.last_seen_ms = now_ms();
    clients[m.client_id] = c;

    if (debug) printf("LOGIN %s from %s (local %s)%s\n", c.id.c_str(), fmt_addr(src).c_str(),
                     fmt_addr(m.local_addr).c_str(), is_new ? " [new]" : "");

    // 应答（同时把服务器观察到的地址告诉客户端，用于 NAT 重绑定检测）
    LoginOkMsg ok;
    ok.client_id = c.id;
    ok.observed = src;
    sock.send(src, encode_login_ok(ok));

    notify_peers_about(c, src);
}

// 客户端每 30 秒重登录一次；超过 120 秒没有任何消息视为离线。
void SignalingServer::prune_stale(uint64_t now) {
    for (auto it = clients.begin(); it != clients.end();) {
        if (now - it->second.last_seen_ms > 120000) {
            if (debug) printf("Client %s expired\n", it->first.c_str());
            it = clients.erase(it);
        } else {
            ++it;
        }
    }
}

void SignalingServer::handle_packet(const SocketAddr &src, const Bytes &pkt) {
    uint8_t version, type;
    std::vector<uint8_t> payload;
    if (!parse_frame(pkt.data(), pkt.size(), version, type, payload)) return;
    if (version != FRAME_VERSION_CTL) return; // 数据帧只走客户端之间
    switch (type) {
    case T_LOGIN: {
        LoginMsg m;
        if (decode_login(payload.data(), payload.size(), m)) handle_login(src, m);
        break;
    }
    default:
        break; // PROBE/DATA 不经服务器
    }
}

void SignalingServer::run() {
    if (!sock.bind(port)) {
        perror("bind");
        return;
    }
    setvbuf(stdout, nullptr, _IOLBF, 0);
    printf("p2p_server listening on UDP %u\n", port);
    fflush(stdout);
    uint64_t last_prune = now_ms();
    for (;;) {
        SocketAddr src;
        Bytes pkt;
        if (sock.recv(src, pkt, 1000) == 1) handle_packet(src, pkt);
        uint64_t now = now_ms();
        if (now - last_prune >= 1000) {
            last_prune = now;
            prune_stale(now);
        }
    }
}
