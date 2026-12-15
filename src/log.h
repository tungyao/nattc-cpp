#pragma once
#include <cstdio>
#include <chrono>
#include <ctime>

extern bool g_debug;

inline void log_prefix(std::FILE *f) {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto t = system_clock::to_time_t(now);
    auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    std::tm tmv{};
#if defined(_WIN32)
    localtime_s(&tmv, &t);
#else
    localtime_r(&t, &tmv);
#endif
    std::fprintf(f, "%02d:%02d:%02d.%03d ", tmv.tm_hour, tmv.tm_min, tmv.tm_sec, (int)ms.count());
}

#define LOG_INFO(...) do { log_prefix(stdout); std::printf(__VA_ARGS__); std::printf("\n"); std::fflush(stdout); } while (0)
#define LOG_DEBUG(...) do { if (g_debug) { log_prefix(stdout); std::printf("[DEBUG] "); std::printf(__VA_ARGS__); std::printf("\n"); std::fflush(stdout); } } while (0)
#define LOG_ERROR(...) do { log_prefix(stderr); std::fprintf(stderr, __VA_ARGS__); std::fprintf(stderr, "\n"); std::fflush(stderr); } while (0)
