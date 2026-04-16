#pragma once

#include <cstdint>
#include "params.hpp"

namespace mlkem {

int16_t mod_reduce(int32_t a);
int16_t mod_add(int16_t a, int16_t b);
int16_t mod_sub(int16_t a, int16_t b);
int16_t mod_mul(int16_t a, int16_t b);
int16_t mont_mul(int16_t a, int16_t b);

int16_t to_mont(int16_t a);
int16_t from_mont(int16_t a);

static constexpr uint16_t Q_INV = 62209;  // q^-1 mod 2^16  (3329 * 62209 ≡ 1 mod 65536)
static constexpr int16_t  MONT  = 2285;   // 2^16 mod q

} // namespace mlkem
