#pragma once
#include "net.h"
#include "proto.h"
#include "tun.h"
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

struct ClientConfig {
    std::string id;
    uint32_t vip = 0;
    SocketAddr server{0, 0};
    std::vector<uint8_t> secret;   // 空：不启用认证/使用全零密钥
    bool debug = false;
    int mtu = 1400;
};

struct Peer {
    std::string id;
    uint32_t vip = 0;
    SocketAddr signaled{0, 0};        // 服务器下发的公网地址
    SocketAddr local{0, 0};           // 对端局域网地址
    std::vector<SocketAddr> candidates;

    bool have_data_addr = false;
    SocketAddr data_addr{0, 0};       // 实际验证可达的数据地址

    bool connected = false;
    uint64_t punch_started_ms = 0;
    uint64_t last_probe_ms = 0;
    uint64_t last_reply_ms = 0;
    uint64_t last_rx_ms = 0;
    uint64_t connected_at_ms = 0;
    int fail_count = 0;

    uint32_t session = 0;
    std::vector<uint8_t> aead_key;    // 连接建立时派生一次并缓存
    uint32_t tx_epoch = 0;
    uint32_t tx_seq = 0;
    uint32_t rx_epoch = 0;

    bool rx_init = false;
    uint32_t rx_max = 0;
    uint64_t rx_bitmap = 0;

    uint64_t data_tx_since_rx = 0;
    uint64_t data_tx_since_rx_ms = 0;
};

class Client {
public:
    explicit Client(ClientConfig cfg);
    int run();

private:
    // ---- 事件处理 ----
    void handle_udp();
    void handle_tun();
    void handle_frame(const SocketAddr &src, const Bytes &pkt);
    void handle_login_ok(const LoginOkMsg &m);
    void handle_peer_join(const SocketAddr &src, const PeerJoinMsg &m);
    void handle_probe(const SocketAddr &src, const ProbeMsg &m);
    void handle_data(const SocketAddr &src, const DataMsg &m);

    // ---- 定时任务 ----
    void tick(uint64_t now);
    void tick_peer(Peer &p, uint64_t now);
    void tick_login(uint64_t now);

    // ---- 动作 ----
    void send_login(uint64_t now);
    void send_probe(Peer &p, const SocketAddr &dst, uint64_t now);
    void send_data(Peer &p, const uint8_t *pkt, size_t len, uint64_t now);
    void peer_failure(Peer &p, const char *why, uint64_t now);
    void full_reset(const char *why, uint64_t now);
    void mark_connected(Peer &p, const SocketAddr &src, uint64_t now);
    void add_candidate(Peer &p, const SocketAddr &a);
    Peer *peer_by_id(const std::string &id);
    Peer *peer_by_vip(uint32_t vip);
    Peer *peer_by_session(uint32_t session);

    ClientConfig cfg;
    UDPSocket udp;
    std::unique_ptr<TunDevice> tun;
    std::map<std::string, Peer> peers;
    SocketAddr local_addr{0, 0};

    bool any_connected() const;
    bool had_connected = false;
    bool logged_in = false;
    uint64_t last_login_sent_ms = 0;
    uint64_t last_login_ok_ms = 0;
    int login_retry_count = 0;
    bool have_observed = false;
    SocketAddr observed{0, 0};

    uint64_t last_full_reset_ms = 0;
    int full_resets = 0;
    uint64_t started_ms = 0;
};
