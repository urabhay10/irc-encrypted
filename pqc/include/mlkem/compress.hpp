#pragma once

#include <cstdint>
#include "params.hpp"

namespace mlkem {

int32_t compress_d(int32_t x, int d);
int32_t decompress_d(int32_t y, int d);

int32_t compress_d_u(int32_t x, int du);
int32_t compress_d_v(int32_t x, int dv);

} // namespace mlkem
