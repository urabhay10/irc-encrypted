#include "sampling.hpp"
#include "symmetric.hpp"
#include "params.hpp"

namespace mlkem {

// SampleNTT — FIPS 203 Algorithm 7
// Samples a uniformly random polynomial in NTT domain from a 34-byte seed
// using SHAKE-128 rejection sampling. Each coefficient is drawn from [0, q).
void sample_ntt(Poly &r, const uint8_t seed[34]) {
    Shake128State xof;
    shake128_init(xof, seed, 34);

    // Buffer: squeeze in 168-byte blocks (one XOF rate at a time)
    uint8_t buf[168];
    shake128_squeeze(xof, buf, sizeof(buf));

    int buf_pos = 0;
    int i = 0;

    while (i < N) {
        // Refill if we don't have 3 bytes left
        if (buf_pos + 2 >= static_cast<int>(sizeof(buf))) {
            // Shift remaining bytes to front, squeeze the rest
            int remaining = static_cast<int>(sizeof(buf)) - buf_pos;
            for (int k = 0; k < remaining; ++k)
                buf[k] = buf[buf_pos + k];
            shake128_squeeze(xof, buf + remaining, sizeof(buf) - remaining);
            buf_pos = 0;
        }

        // Parse two 12-bit values from 3 bytes (little-endian bit packing)
        uint32_t d1 = (uint32_t)buf[buf_pos]
                    | (((uint32_t)buf[buf_pos + 1] & 0x0F) << 8);
        uint32_t d2 = ((uint32_t)buf[buf_pos + 1] >> 4)
                    | ((uint32_t)buf[buf_pos + 2] << 4);
        buf_pos += 3;

        if (d1 < static_cast<uint32_t>(Q) && i < N)
            r.coeffs[i++] = static_cast<int16_t>(d1);
        if (d2 < static_cast<uint32_t>(Q) && i < N)
            r.coeffs[i++] = static_cast<int16_t>(d2);
    }
}

} // namespace mlkem
