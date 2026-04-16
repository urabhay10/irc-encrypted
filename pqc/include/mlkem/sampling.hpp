#pragma once

#include <cstdint>
#include "poly.hpp"

namespace mlkem {

// Sample a polynomial in NTT domain from a 34-byte seed (rho || j || i)
// per FIPS 203 Algorithm 7 (SampleNTT)
void sample_ntt(Poly &r, const uint8_t seed[34]);

} // namespace mlkem
