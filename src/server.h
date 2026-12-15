#pragma once
#include "net.h"
#include "proto.h"
#include <map>
#include <string>
#include <vector>

struct ServerClient {
    std::string id;
    uint32_t vip = 0;
    SocketAddr addr{0, 0};       // 服务器观察到的公网地址
    SocketAddr local_addr{0, 0};
    uint64_t last_seen_ms = 0;
};

class SignalingServer {
public:
    SignalingServer(uint16_t port, const std::vector<uint8_t> &secret, bool debug);
    void run();

private:
    void handle_packet(const SocketAddr &src, const Bytes &pkt);
    void prune_stale(uint64_t now);
    void handle_login(const SocketAddr &src, const LoginMsg &m);
    void notify_peers_about(const ServerClient &c, const SocketAddr &new_peer_top);
    void send_peer_to(const SocketAddr &dst, const ServerClient &c);
    bool verify_token(const LoginMsg &m) const;

    UDPSocket sock;
    uint16_t port;
    std::vector<uint8_t> secret;
    bool debug;
    std::map<std::string, ServerClient> clients;
};
