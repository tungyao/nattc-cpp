#include "rng.h"
#include <cstdio>
#include <chrono>
#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#endif

uint32_t random_u32() {
    uint32_t v = 0;
#if defined(_WIN32)
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof(v),
                       BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) v = 0;
#else
    FILE *f = std::fopen("/dev/urandom", "rb");
    if (f) {
        if (std::fread(&v, sizeof(v), 1, f) != 1) v = 0;
        std::fclose(f);
    }
#endif
    if (v == 0) {
        auto now = std::chrono::steady_clock::now().time_since_epoch().count();
        v = uint32_t(now ^ (now >> 32)) ^ uint32_t(reinterpret_cast<uintptr_t>(&v));
        if (v == 0) v = 1;
    }
    return v;
}
