#pragma once
#include <cstdint>
#include <string>
#include <vector>
#include "hmac.h"

// 会话 id：由双方 id 排序后做 FNV-1a 得到（双方一致）。
uint32_t p2p_session_id(const std::string &a, const std::string &b);

// 派生 XChaCha20-Poly1305 密钥（32 字节）；id_lo < id_hi 字典序。
std::vector<uint8_t> derive_aead_key(const std::vector<uint8_t> &secret,
                                     uint32_t session,
                                     const std::string &id_lo,
                                     const std::string &id_hi);
