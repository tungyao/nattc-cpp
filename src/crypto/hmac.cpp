#include "hmac.h"
#include <cstring>

std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t> &key, const std::vector<uint8_t> &data) {
    std::vector<uint8_t> k = key;
    if (k.size() > 64) k = sha256(k.data(), k.size());
    std::vector<uint8_t> ipad(64, 0x36), opad(64, 0x5c);
    for (size_t i = 0; i < k.size(); ++i) { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    std::vector<uint8_t> inner_input = ipad;
    inner_input.insert(inner_input.end(), data.begin(), data.end());
    std::vector<uint8_t> inner_hash = sha256(inner_input.data(), inner_input.size());
    std::vector<uint8_t> outer_input = opad;
    outer_input.insert(outer_input.end(), inner_hash.begin(), inner_hash.end());
    return sha256(outer_input.data(), outer_input.size());
}
