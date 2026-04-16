#pragma once

#include <cstdint>
#include "params.hpp"

namespace mlkem {

void ntt(int16_t f[N]);
void ntt_inv(int16_t f[N]);
void basemul(int16_t r[2], const int16_t a[2], const int16_t b[2], int16_t zeta);

extern const int16_t zetas[128];

} // namespace mlkem
