#include "cbd.hpp"

namespace mlkem {

void cbd_eta(Poly &r, const uint8_t *buf, int eta) {
    for (int i = 0; i < N; i++) {
        int32_t a = 0, b = 0;
        for (int j = 0; j < eta; j++) {
            int bit_idx = (i * eta + j);
            a += (buf[bit_idx / 8] >> (bit_idx % 8)) & 1;
        }
        for (int j = 0; j < eta; j++) {
            int bit_idx = (i * eta + j + N * eta);
            b += (buf[bit_idx / 8] >> (bit_idx % 8)) & 1;
        }
        r.coeffs[i] = static_cast<int16_t>(a - b);
    }
}

} // namespace mlkem
