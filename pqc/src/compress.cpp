#include "compress.hpp"
#include "params.hpp"

namespace mlkem {

int32_t compress_d(int32_t x, int d) {
    int32_t mod_x = x % Q;
    if (mod_x < 0) mod_x += Q;
    // FIPS 203: compress_d(x) = round( (2^d * x) / q ) mod 2^d
    // round(a/b) = floor((a + b/2) / b) for positive values
    int64_t y = (static_cast<int64_t>(mod_x) << d) + Q / 2;
    int32_t result = static_cast<int32_t>(y / Q);
    return result & ((1 << d) - 1);
}

int32_t decompress_d(int32_t y, int d) {
    // FIPS 203: decompress_d(y) = round( (q * y) / 2^d )
    int64_t x = (static_cast<int64_t>(y) * Q + (1 << (d - 1))) >> d;
    return static_cast<int32_t>(x);
}

int32_t compress_d_u(int32_t x, int du) {
    return compress_d(x, du);
}

int32_t compress_d_v(int32_t x, int dv) {
    return compress_d(x, dv);
}

} // namespace mlkem
