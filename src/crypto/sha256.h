#pragma once
#include <cstdint>
#include <cstddef>
#include <vector>
std::vector<uint8_t> sha256(const uint8_t *data, size_t len);
