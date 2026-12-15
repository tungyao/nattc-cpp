#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
#include "chacha20poly1305.h"

// XChaCha20-Poly1305 AEAD（RFC 8439 扩展）。seal 返回 ciphertext || tag。
struct AeadXchacha20Poly1305 {
    chacha20poly1305_ctx ctx;
    AeadXchacha20Poly1305(const uint8_t *key, const uint8_t *nonce) {
        xchacha20poly1305_init(&ctx, const_cast<uint8_t*>(key), const_cast<uint8_t*>(nonce));
    }
    void auth(const uint8_t *in, size_t n) { chacha20poly1305_auth(&ctx, const_cast<uint8_t*>(in), n); }
    void encrypt(uint8_t *in, uint8_t *out, size_t n) { chacha20poly1305_encrypt(&ctx, in, out, n); }
    void decrypt(uint8_t *in, uint8_t *out, size_t n) { chacha20poly1305_decrypt(&ctx, in, out, n); }
    void finish(uint8_t *mac) { chacha20poly1305_finish(&ctx, mac); }
};

inline bool aead_xchacha20poly1305_seal(const uint8_t *key, const uint8_t *nonce,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t *pt, size_t pt_len,
                                        std::vector<uint8_t> &out) {
    AeadXchacha20Poly1305 aead(key, nonce);
    if (aad_len) aead.auth(aad, aad_len);
    std::vector<uint8_t> ct(pt_len);
    if (pt_len) aead.encrypt(const_cast<uint8_t*>(pt), ct.data(), pt_len);
    uint8_t tag[16];
    aead.finish(tag);
    out = ct;
    out.insert(out.end(), tag, tag + 16);
    return true;
}

inline bool aead_xchacha20poly1305_open(const uint8_t *key, const uint8_t *nonce,
                                        const uint8_t *aad, size_t aad_len,
                                        const uint8_t *ct, size_t ct_len,
                                        std::vector<uint8_t> &out) {
    if (ct_len < 16) return false;
    size_t pt_len = ct_len - 16;
    AeadXchacha20Poly1305 aead(key, nonce);
    if (aad_len) aead.auth(aad, aad_len);
    out.resize(pt_len);
    if (pt_len) aead.decrypt(const_cast<uint8_t*>(ct), out.data(), pt_len);
    uint8_t tag[16];
    aead.finish(tag);
    // tag 应等于密文尾部 16 字节
    for (int i = 0; i < 16; ++i) if (tag[i] != ct[ct_len - 16 + i]) return false;
    return true;
}
