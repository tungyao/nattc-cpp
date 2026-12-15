#include "proto.h"
#include <cstring>

std::vector<uint8_t> make_frame(uint8_t version, uint8_t type, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> f;
    f.push_back(version);
    f.push_back(type);
    put_u32(f, (uint32_t)payload.size());
    f.insert(f.end(), payload.begin(), payload.end());
    return f;
}

bool parse_frame(const uint8_t* data, size_t len, uint8_t& version, uint8_t& type, std::vector<uint8_t>& payload) {
    if (len < 6) return false;
    version = data[0];
    type = data[1];
    uint32_t n = get_u32(data + 2);
    if (len < 6 + (size_t)n) return false;
    payload.assign(data + 6, data + 6 + n);
    return true;
}

// ---------- LOGIN ----------
std::vector<uint8_t> encode_login(const LoginMsg& m) {
    std::vector<uint8_t> p;
    put_str(p, m.client_id);
    put_u32(p, m.vip);
    put_u16(p, (uint16_t)m.token.size());
    p.insert(p.end(), m.token.begin(), m.token.end());
    put_addr(p, m.local_addr);
    return make_frame(FRAME_VERSION_CTL, T_LOGIN, p);
}
bool decode_login(const uint8_t* p, size_t n, LoginMsg& m) {
    size_t off = 0;
    std::string s;
    if (!get_str(p + off, n - off, s)) return false;
    m.client_id = s; off += 2 + s.size();
    if (n - off < 4 + 2) return false;
    m.vip = get_u32(p + off); off += 4;
    uint16_t tlen = get_u16(p + off); off += 2;
    if (n - off < tlen) return false;
    m.token.assign(p + off, p + off + tlen); off += tlen;
    return get_addr(p + off, n - off, m.local_addr);
}

// ---------- LOGIN_OK ----------
std::vector<uint8_t> encode_login_ok(const LoginOkMsg& m) {
    std::vector<uint8_t> p;
    put_str(p, m.client_id);
    put_addr(p, m.observed);
    return make_frame(FRAME_VERSION_CTL, T_LOGIN_OK, p);
}
bool decode_login_ok(const uint8_t* p, size_t n, LoginOkMsg& m) {
    std::string s;
    if (!get_str(p, n, s)) return false;
    m.client_id = s;
    size_t off = 2 + s.size();
    return get_addr(p + off, n - off, m.observed);
}

// ---------- PEER_JOIN ----------
std::vector<uint8_t> encode_peer_join(const PeerJoinMsg& m) {
    std::vector<uint8_t> p;
    put_str(p, m.id);
    put_u32(p, m.vip);
    put_addr(p, m.addr);
    put_addr(p, m.local_addr);
    return make_frame(FRAME_VERSION_CTL, T_PEER_JOIN, p);
}
bool decode_peer_join(const uint8_t* p, size_t n, PeerJoinMsg& m) {
    size_t off = 0;
    std::string s;
    if (!get_str(p + off, n - off, s)) return false;
    m.id = s; off += 2 + s.size();
    if (n - off < 4) return false;
    m.vip = get_u32(p + off); off += 4;
    if (!get_addr(p + off, n - off, m.addr)) return false;
    off += 6;
    return get_addr(p + off, n - off, m.local_addr);
}

// ---------- PROBE ----------
std::vector<uint8_t> encode_probe(const ProbeMsg& m) {
    std::vector<uint8_t> p;
    put_str(p, m.from_id);
    return make_frame(FRAME_VERSION_CTL, T_PROBE, p);
}
bool decode_probe(const uint8_t* p, size_t n, ProbeMsg& m) {
    std::string s;
    if (!get_str(p, n, s)) return false;
    m.from_id = s;
    return true;
}

// ---------- DATA ----------
std::vector<uint8_t> encode_data(const DataMsg& m) {
    std::vector<uint8_t> p;
    put_u32(p, m.session_id);
    put_u32(p, m.epoch);
    put_u32(p, m.seq);
    put_u32(p, (uint32_t)m.ct.size());
    p.insert(p.end(), m.ct.begin(), m.ct.end());
    return make_frame(FRAME_VERSION_DATA, T_DATA, p);
}
bool decode_data(const uint8_t* p, size_t n, DataMsg& m) {
    if (n < 16) return false;
    m.session_id = get_u32(p);
    m.epoch = get_u32(p + 4);
    m.seq = get_u32(p + 8);
    uint32_t len = get_u32(p + 12);
    if (n < 16 + (size_t)len) return false;
    m.ct.assign(p + 16, p + 16 + len);
    return true;
}
