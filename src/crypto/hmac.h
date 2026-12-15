#pragma once
#include <vector>
#include "sha256.h"
std::vector<uint8_t> hmac_sha256(const std::vector<uint8_t> &key, const std::vector<uint8_t> &data);
