#include "crypto.h"

uint32_t p2p_session_id(const std::string &a, const std::string &b) {
    std::string lo = a < b ? a : b;
    std::string hi = a < b ? b : a;
    uint32_t h = 2166136261u;
    auto mix = [&h](const std::string &s) {
        for (unsigned char c : s) { h ^= c; h *= 16777619u; }
        h ^= 0x1f; h *= 16777619u;
    };
    mix(lo);
    mix(hi);
    return h;
}

std::vector<uint8_t> derive_aead_key(const std::vector<uint8_t> &secret,
                                     uint32_t session,
                                     const std::string &id_lo,
                                     const std::string &id_hi) {
    std::vector<uint8_t> msg;
    const char *label = "nattc-p2p-v1";
    msg.insert(msg.end(), label, label + 12);
    msg.push_back(uint8_t(session >> 24));
    msg.push_back(uint8_t(session >> 16));
    msg.push_back(uint8_t(session >> 8));
    msg.push_back(uint8_t(session));
    for (char c : id_lo) msg.push_back(uint8_t(c));
    msg.push_back(0);
    for (char c : id_hi) msg.push_back(uint8_t(c));
    return hmac_sha256(secret, msg);
}
