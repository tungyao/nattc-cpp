#include "client.h"
#include "log.h"
#include "crypto/aead.h"
#include "crypto/crypto.h"
#include "rng.h"
#include <algorithm>
#include <chrono>
#include <cstring>



namespace {

// ---- 节奏参数 ----
constexpr uint64_t LOGIN_INTERVAL_MS = 30000;             // 周期重登录（保活 + 刷新 NAT 映射）
constexpr uint64_t LOGIN_RETRY_MS = 5000;                 // 登录无应答重试间隔
constexpr int LOGIN_RETRIES_BEFORE_FULL_RESET = 3;        // 连续失败后完整重置
constexpr uint64_t SERVER_TIMEOUT_MS = 35000;             // 服务器无应答视为断线
constexpr uint64_t PUNCH_BURST_MS = 50;                   // 前 1 秒快速打洞
constexpr uint64_t PUNCH_NORMAL_MS = 250;
constexpr uint64_t PUNCH_BURST_WINDOW_MS = 1000;
constexpr uint64_t PUNCH_TIMEOUT_MS = 15000;              // 打洞超时
constexpr uint64_t PEER_KEEPALIVE_MS = 10000;             // 已连接时的保活 probe
constexpr uint64_t PEER_TIMEOUT_MS = 35000;               // 对端完全无包视为断线
constexpr uint64_t PROBE_REPLY_MIN_MS = 500;              // 防止 probe 乒乓风暴
constexpr uint64_t DATA_STALL_MS = 8000;                  // 数据面黑洞检测窗口
constexpr uint64_t DATA_STALL_MIN_TX = 3;
constexpr int PEER_FAILS_BEFORE_FULL_RESET = 3;
constexpr uint64_t FULL_RESET_MIN_INTERVAL_MS = 5000;

uint64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

std::string fmt_addr(const SocketAddr &a) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u",
             (a.ip >> 24) & 0xff, (a.ip >> 16) & 0xff, (a.ip >> 8) & 0xff, a.ip & 0xff, a.port);
    return buf;
}

// 数据面 nonce：方向(4) || session(4) || seq(8) || epoch(8)
void make_nonce(uint8_t nonce[24], uint32_t session, uint32_t seq, uint32_t epoch, bool sender_is_hi) {
    std::memset(nonce, 0, 24);
    nonce[0] = sender_is_hi ? 1 : 0;
    nonce[4] = uint8_t(session >> 24); nonce[5] = uint8_t(session >> 16);
    nonce[6] = uint8_t(session >> 8);  nonce[7] = uint8_t(session);
    for (int i = 0; i < 4; ++i) nonce[8 + i] = uint8_t(seq >> (24 - 8 * i));
    for (int i = 0; i < 4; ++i) nonce[16 + i] = uint8_t(epoch >> (24 - 8 * i));
}

uint32_t local_ip_toward(const SocketAddr &server) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return 0;
    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(server.ip);
    sa.sin_port = htons(server.port ? server.port : 9);
    uint32_t ip = 0;
    if (connect(fd, reinterpret_cast<sockaddr *>(&sa), sizeof(sa)) == 0) {
        sockaddr_in local{};
        socklen_type len = sizeof(local);
        if (getsockname(fd, reinterpret_cast<sockaddr *>(&local), &len) == 0)
            ip = ntohl(local.sin_addr.s_addr);
    }
#if defined(_WIN32)
    closesocket(fd);
#else
    close(fd);
#endif
    return ip;
}

} // namespace

Client::Client(ClientConfig cfg) : cfg(std::move(cfg)) {}

Peer *Client::peer_by_id(const std::string &id) {
    auto it = peers.find(id);
    return it == peers.end() ? nullptr : &it->second;
}
Peer *Client::peer_by_vip(uint32_t vip) {
    for (auto &kv : peers) if (kv.second.vip == vip) return &kv.second;
    return nullptr;
}
Peer *Client::peer_by_session(uint32_t session) {
    for (auto &kv : peers) {
        if (p2p_session_id(cfg.id, kv.second.id) == session) return &kv.second;
    }
    return nullptr;
}

void Client::add_candidate(Peer &p, const SocketAddr &a) {
    if (a.ip == 0 || a.port == 0) return;
    for (auto &c : p.candidates) if (addr_eq(c, a)) return;
    p.candidates.push_back(a);
}

void Client::send_login(uint64_t now) {
    LoginMsg m;
    m.client_id = cfg.id;
    m.vip = cfg.vip;
    if (!cfg.secret.empty()) {
        std::vector<uint8_t> msg;
        put_str(msg, cfg.id);
        put_u32(msg, cfg.vip);
        m.token = hmac_sha256(cfg.secret, msg);
    }
    m.local_addr = local_addr;
    udp.send(cfg.server, encode_login(m));
    last_login_sent_ms = now;
    LOG_DEBUG("LOGIN sent to %s (local %s)", fmt_addr(cfg.server).c_str(), fmt_addr(local_addr).c_str());
}

void Client::send_probe(Peer &p, const SocketAddr &dst, uint64_t now) {
    ProbeMsg m; m.from_id = cfg.id;
    udp.send(dst, encode_probe(m));
    p.last_probe_ms = now;
    LOG_DEBUG("PROBE -> %s peer=%s", fmt_addr(dst).c_str(), p.id.c_str());
}

void Client::begin_punch(Peer &p, uint64_t now) {
    p.connected = false;
    p.have_data_addr = false;
    p.punch_started_ms = now;
    p.last_probe_ms = 0;
    p.last_reply_ms = 0;
    p.punch_attempts++;
    punch_attempts++;
}

void Client::mark_connected(Peer &p, const SocketAddr &src, uint64_t now) {
    p.connected = true;
    p.have_data_addr = true;
    p.data_addr = src;
    p.last_rx_ms = now;
    p.connected_at_ms = now;
    p.session = p2p_session_id(cfg.id, p.id);
    {
        std::string lo = cfg.id < p.id ? cfg.id : p.id;
        std::string hi = cfg.id < p.id ? p.id : cfg.id;
        p.aead_key = derive_aead_key(cfg.secret, p.session, lo, hi);
    }
    p.tx_epoch = random_u32();
    p.tx_seq = 0;
    p.data_tx_since_rx = 0;
    punch_successes++;
    LOG_INFO("Peer %s CONNECTED via %s session=%08X", p.id.c_str(), fmt_addr(src).c_str(), p.session);
}

void Client::send_data(Peer &p, const uint8_t *pkt, size_t len, uint64_t now) {
    if (!p.connected || !p.have_data_addr) return;
    if (p.aead_key.empty()) return;
    bool self_is_lo = cfg.id < p.id;
    uint32_t session = p.session;
    uint32_t seq = ++p.tx_seq;
    uint8_t nonce[24];
    make_nonce(nonce, session, seq, p.tx_epoch, !self_is_lo);
    std::vector<uint8_t> ct;
    aead_xchacha20poly1305_seal(p.aead_key.data(), nonce, nullptr, 0, pkt, len, ct);
    DataMsg m;
    m.session_id = session;
    m.epoch = p.tx_epoch;
    m.seq = seq;
    m.ct = std::move(ct);
    if (udp.send(p.data_addr, encode_data(m)) >= 0) {
        tx_packets++;
        tx_bytes += len;
    }
    if (p.data_tx_since_rx == 0) p.data_tx_since_rx_ms = now;
    p.data_tx_since_rx++;
    LOG_DEBUG("DATA TX %zu bytes -> %s peer=%s seq=%u", len, fmt_addr(p.data_addr).c_str(), p.id.c_str(), seq);
}

void Client::peer_failure(Peer &p, const char *why, uint64_t now) {
    p.fail_count++;
    peer_failures++;
    LOG_INFO("Peer %s failure #%d/%d (%s)", p.id.c_str(), p.fail_count, PEER_FAILS_BEFORE_FULL_RESET, why);
    begin_punch(p, now);
    p.data_tx_since_rx = 0;
    if (p.fail_count >= PEER_FAILS_BEFORE_FULL_RESET) {
        full_reset("repeated peer failures", now);
    }
}

void Client::full_reset(const char *why, uint64_t now) {
    if (last_full_reset_ms != 0 && now - last_full_reset_ms < FULL_RESET_MIN_INTERVAL_MS) return;
    last_full_reset_ms = now;
    full_resets++;
    LOG_INFO("FULL RESET #%d (%s): clearing peers, rebinding UDP port, re-logging in", full_resets, why);
    for (auto &kv : peers) tun->del_route(kv.second.vip);
    peers.clear();
    udp.rebind();
    uint32_t lan_ip = local_addr.ip;
    local_addr = udp.local_addr();
    local_addr.ip = lan_ip;
    logged_in = false;
    login_retry_count = 0;
    last_login_sent_ms = 0;
    have_observed = false;
    LOG_INFO("New local UDP port: %u", local_addr.port);
    send_login(now);
}

void Client::handle_login_ok(const LoginOkMsg &m) {
    uint64_t now = now_ms();
    logged_in = true;
    last_login_ok_ms = now;
    login_retry_count = 0;
    LOG_DEBUG("LOGIN_OK from server, observed=%s", fmt_addr(m.observed).c_str());
    if (have_observed && !addr_eq(observed, m.observed)) {
        LOG_INFO("NAT mapping changed: %s -> %s; re-punching all peers",
                 fmt_addr(observed).c_str(), fmt_addr(m.observed).c_str());
        for (auto &kv : peers) {
            begin_punch(kv.second, now);
        }
    }
    observed = m.observed;
    have_observed = true;
}

void Client::handle_peer_join(const SocketAddr &, const PeerJoinMsg &m) {
    uint64_t now = now_ms();
    Peer *existing = peer_by_id(m.id);
    if (!existing) {
        Peer p;
        p.id = m.id;
        p.vip = m.vip;
        p.signaled = m.addr;
        p.local = m.local_addr;
        add_candidate(p, m.addr);
        add_candidate(p, m.local_addr);
        auto res = peers.emplace(m.id, std::move(p));
        Peer &np = res.first->second;
        begin_punch(np, now);
        if (m.vip) tun->add_route(m.vip);
        LOG_INFO("Peer %s joined: vip=%u.%u.%u.%u wan=%s lan=%s",
                 m.id.c_str(), (m.vip >> 24) & 0xff, (m.vip >> 16) & 0xff, (m.vip >> 8) & 0xff, m.vip & 0xff,
                 fmt_addr(m.addr).c_str(), fmt_addr(m.local_addr).c_str());
        // 立刻开打，不等 tick
        for (auto &c : np.candidates) send_probe(np, c, now);
        return;
    }
    bool changed = !addr_eq(existing->signaled, m.addr);
    existing->vip = m.vip;
    existing->signaled = m.addr;
    existing->local = m.local_addr;
    add_candidate(*existing, m.addr);
    add_candidate(*existing, m.local_addr);
    if (changed && (!existing->connected || now - existing->last_rx_ms > 5000)) {
        LOG_INFO("Peer %s signaled address changed -> %s, re-punching", m.id.c_str(), fmt_addr(m.addr).c_str());
        begin_punch(*existing, now);
    }
}

void Client::handle_probe(const SocketAddr &src, const ProbeMsg &m) {
    uint64_t now = now_ms();
    Peer *p = peer_by_id(m.from_id);
    if (!p) return;
    add_candidate(*p, src);
    p->last_rx_ms = now;
    if (!p->connected) {
        mark_connected(*p, src, now);
    } else if (!addr_eq(p->data_addr, src)) {
        LOG_DEBUG("Peer %s data address updated: %s -> %s", p->id.c_str(),
                  fmt_addr(p->data_addr).c_str(), fmt_addr(src).c_str());
        p->data_addr = src;
        p->have_data_addr = true;
    }
    if (now - p->last_reply_ms >= PROBE_REPLY_MIN_MS) {
        p->last_reply_ms = now;
        send_probe(*p, src, now);
    }
}

void Client::handle_data(const SocketAddr &src, const DataMsg &m) {
    uint64_t now = now_ms();
    Peer *p = peer_by_session(m.session_id);
    if (!p) {
        LOG_DEBUG("DATA RX dropped: unknown session %08X from %s", m.session_id, fmt_addr(src).c_str());
        return;
    }
    // 重放窗口（按 epoch 重置）
    if (!p->rx_init || p->rx_epoch != m.epoch) {
        p->rx_epoch = m.epoch;
        p->rx_max = m.seq;
        p->rx_bitmap = 1;
        p->rx_init = true;
    } else if (m.seq > p->rx_max) {
        uint32_t diff = m.seq - p->rx_max;
        p->rx_bitmap = diff >= 64 ? 1 : ((p->rx_bitmap << diff) | 1);
        p->rx_max = m.seq;
    } else {
        uint32_t diff = p->rx_max - m.seq;
        if (diff >= 64) { LOG_DEBUG("DATA RX dup/old seq=%u", m.seq); return; }
        uint64_t bit = 1ull << diff;
        if (p->rx_bitmap & bit) { LOG_DEBUG("DATA RX dup seq=%u", m.seq); return; }
        p->rx_bitmap |= bit;
    }

    if (p->aead_key.empty()) return;
    uint8_t nonce[24];
    // 方向位必须描述“发送方”：接收方收到的包来自对端。
    bool sender_is_hi = p->id > cfg.id;
    make_nonce(nonce, m.session_id, m.seq, m.epoch, sender_is_hi);
    std::vector<uint8_t> pt;
    if (!aead_xchacha20poly1305_open(p->aead_key.data(), nonce, nullptr, 0, m.ct.data(), m.ct.size(), pt)) {
        LOG_ERROR("DATA RX decrypt failed peer=%s seq=%u", p->id.c_str(), m.seq);
        return;
    }
    p->last_rx_ms = now;
    p->data_tx_since_rx = 0;
    if (!p->connected || !addr_eq(p->data_addr, src)) {
        p->connected = true;
        p->have_data_addr = true;
        p->data_addr = src;
    }
    tun->write(pt.data(), pt.size());
    rx_packets++;
    rx_bytes += pt.size();
    LOG_DEBUG("DATA RX %zu bytes from %s peer=%s seq=%u", pt.size(), fmt_addr(src).c_str(), p->id.c_str(), m.seq);
}

void Client::handle_frame(const SocketAddr &src, const Bytes &pkt) {
    uint8_t version, type;
    std::vector<uint8_t> payload;
    if (!parse_frame(pkt.data(), pkt.size(), version, type, payload)) return;
    if (version == FRAME_VERSION_CTL) {
        switch (type) {
        case T_LOGIN_OK: {
            LoginOkMsg m;
            if (decode_login_ok(payload.data(), payload.size(), m)) handle_login_ok(m);
            break;
        }
        case T_PEER_JOIN: {
            PeerJoinMsg m;
            if (decode_peer_join(payload.data(), payload.size(), m)) handle_peer_join(src, m);
            break;
        }
        case T_PROBE: {
            ProbeMsg m;
            if (decode_probe(payload.data(), payload.size(), m)) handle_probe(src, m);
            break;
        }
        default: break;
        }
    } else if (version == FRAME_VERSION_DATA) {
        if (type == T_DATA) {
            DataMsg m;
            if (decode_data(payload.data(), payload.size(), m)) handle_data(src, m);
        }
    }
}

void Client::handle_udp() {
    for (;;) {
        SocketAddr src;
        Bytes pkt;
        int r = udp.recv(src, pkt, 1);
        if (r != 1) break;
        handle_frame(src, pkt);
    }
}

void Client::handle_tun() {
    uint8_t buf[65536];
    for (int i = 0; i < 64; ++i) {
        int n = tun->read(buf, sizeof(buf));
        if (n <= 0) break;
        if (n < 20 || (buf[0] >> 4) != 4) continue;
        uint32_t dst = ((uint32_t)buf[16] << 24) | ((uint32_t)buf[17] << 16) | ((uint32_t)buf[18] << 8) | buf[19];
        if (dst == cfg.vip) { tun->write(buf, n); continue; }
        Peer *p = peer_by_vip(dst);
        if (!p) {
            tx_drops++;
            LOG_DEBUG("TUN TX dropped: no peer for %u.%u.%u.%u", (dst >> 24) & 0xff, (dst >> 16) & 0xff, (dst >> 8) & 0xff, dst & 0xff);
            continue;
        }
        if (!p->connected) {
            tx_drops++;
            LOG_DEBUG("TUN TX dropped: peer %s not connected", p->id.c_str());
            continue;
        }
        send_data(*p, buf, n, now_ms());
    }
}

void Client::tick_peer(Peer &p, uint64_t now) {
    if (!p.connected) {
        if (now - p.punch_started_ms > PUNCH_TIMEOUT_MS) {
            peer_failure(p, "punch timeout", now);
            return;
        }
        uint64_t interval = (now - p.punch_started_ms < PUNCH_BURST_WINDOW_MS) ? PUNCH_BURST_MS : PUNCH_NORMAL_MS;
        if (now - p.last_probe_ms >= interval) {
            for (auto &c : p.candidates) {
                ProbeMsg m; m.from_id = cfg.id;
                udp.send(c, encode_probe(m));
                LOG_DEBUG("PROBE -> %s peer=%s", fmt_addr(c).c_str(), p.id.c_str());
            }
            p.last_probe_ms = now;
        }
        return;
    }
    // 已连接：保活 + 超时 + 数据面黑洞检测
    if (now - p.last_probe_ms >= PEER_KEEPALIVE_MS) {
        send_probe(p, p.data_addr, now);
    }
    if (now - p.last_rx_ms > PEER_TIMEOUT_MS) {
        peer_failure(p, "peer timeout", now);
        return;
    }
    if (p.data_tx_since_rx >= DATA_STALL_MIN_TX && now - p.data_tx_since_rx_ms > DATA_STALL_MS) {
        peer_failure(p, "data path stall", now);
    }
}

bool Client::any_connected() const {
    for (auto &kv : peers) if (kv.second.connected) return true;
    return false;
}

void Client::tick_login(uint64_t now) {
    // 与服务器通信的唯一目的：协助打洞/重连。一旦至少一条 P2P 链路已建立，
    // 就完全静默（不发心跳、不重登录），服务器端过期条目也无所谓。
    bool need_server = !any_connected();

    if (logged_in && need_server && now - last_login_ok_ms > SERVER_TIMEOUT_MS) {
        LOG_INFO("Server unreachable for %llu ms, re-logging in", (unsigned long long)(now - last_login_ok_ms));
        logged_in = false;
        login_retry_count = 0;
        last_login_sent_ms = 0;
    }
    if (logged_in) {
        if (need_server && now - last_login_sent_ms >= LOGIN_INTERVAL_MS) send_login(now);
        return;
    }
    if (last_login_sent_ms == 0 || now - last_login_sent_ms >= LOGIN_RETRY_MS) {
        login_retry_count++;
        if (login_retry_count > LOGIN_RETRIES_BEFORE_FULL_RESET) {
            full_reset("login timeout", now);
        } else {
            LOG_INFO("Login retry %d/%d", login_retry_count, LOGIN_RETRIES_BEFORE_FULL_RESET);
            send_login(now);
        }
    }
}

void Client::tick(uint64_t now) {
    bool ac = any_connected();
    // 最后一条链路刚断开：尽快重新联系服务器，而不是等 30 秒周期。
    if (had_connected && !ac && logged_in && now - last_login_sent_ms >= LOGIN_RETRY_MS) {
        LOG_INFO("Last P2P link lost, contacting server again");
        send_login(now);
    }
    had_connected = ac;
    tick_login(now);
    for (auto &kv : peers) tick_peer(kv.second, now);
}

ClientSnapshot Client::make_snapshot(uint64_t now) const {
    ClientSnapshot s;
    s.id = cfg.id;
    s.vip = cfg.vip;
    s.server = cfg.server;
    s.local_addr = local_addr;
    s.logged_in = logged_in;
    s.any_connected = any_connected();
    s.have_observed = have_observed;
    s.observed = observed;
    s.uptime_ms = (started_ms != 0 && now >= started_ms) ? (now - started_ms) : 0;
    s.tx_bytes = tx_bytes;
    s.rx_bytes = rx_bytes;
    s.tx_packets = tx_packets;
    s.rx_packets = rx_packets;
    s.punch_attempts = punch_attempts;
    s.punch_successes = punch_successes;
    s.resets = (uint64_t)full_resets;
    s.timeouts = peer_failures;
    s.drops = tx_drops;
    for (auto &kv : peers) {
        const Peer &p = kv.second;
        ClientPeerSnapshot ps;
        ps.id = p.id;
        ps.vip = p.vip;
        ps.signaled = p.signaled;
        ps.local = p.local;
        ps.has_active = p.have_data_addr;
        ps.active = p.data_addr;
        ps.connected = p.connected;
        ps.encrypted = p.connected && !p.aead_key.empty();
        ps.has_last_rx = p.last_rx_ms != 0;
        ps.last_rx_age_ms = (p.last_rx_ms != 0 && now >= p.last_rx_ms) ? (now - p.last_rx_ms) : 0;
        ps.attempts = p.punch_attempts;
        s.peers.push_back(std::move(ps));
    }
    return s;
}

int Client::run() {
    return run(nullptr, {}, nullptr);
}

int Client::run(const std::atomic<bool> *run_flag, const ClientStatusCallback &on_status,
                std::string *error) {
    g_debug = cfg.debug;
    tun = TunDevice::create("tun_" + cfg.id, cfg.vip, cfg.mtu);
    if (!tun) {
        if (error) *error = "无法创建 TUN 适配器（请确认 wintun.dll 与 exe 同目录并以管理员身份运行）";
        return 1;
    }
    if (!udp.bind(0)) {
        if (error) *error = "无法绑定 UDP 套接字";
        LOG_ERROR("cannot bind UDP socket");
        return 1;
    }
    local_addr = udp.local_addr();
    local_addr.ip = local_ip_toward(cfg.server);
    LOG_INFO("Client %s VIP %u.%u.%u.%u local %s", cfg.id.c_str(),
             (cfg.vip >> 24) & 0xff, (cfg.vip >> 16) & 0xff, (cfg.vip >> 8) & 0xff, cfg.vip & 0xff,
             fmt_addr(local_addr).c_str());
    started_ms = now_ms();
    send_login(started_ms);

    auto keep_running = [&]() {
        return !run_flag || run_flag->load(std::memory_order_relaxed);
    };
    uint64_t last_cb = started_ms;
    if (on_status) on_status(make_snapshot(started_ms));
    while (keep_running()) {
        int mask = wait_io(tun->poll_fd(), udp.raw_fd(), 50);
        if (!keep_running()) break;
        if (mask & IO_UDP) handle_udp();
        if (mask & IO_TUN) handle_tun();
        uint64_t now = now_ms();
        tick(now);
        if (on_status && now - last_cb >= 250) {
            on_status(make_snapshot(now));
            last_cb = now;
        }
    }
    for (auto &kv : peers) tun->del_route(kv.second.vip);
    peers.clear();
    return 0;
}
