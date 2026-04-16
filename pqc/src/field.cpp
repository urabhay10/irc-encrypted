#include "field.hpp"

namespace mlkem {

int16_t mod_reduce(int32_t a) {
    int32_t r = a % Q;
    return static_cast<int16_t>(r < 0 ? r + Q : r);
}

int16_t mod_add(int16_t a, int16_t b) {
    int16_t r = static_cast<int16_t>(a + b - Q);
    return r < 0 ? static_cast<int16_t>(r + Q) : r;
}

int16_t mod_sub(int16_t a, int16_t b) {
    int16_t r = static_cast<int16_t>(a - b);
    return r < 0 ? static_cast<int16_t>(r + Q) : r;
}

// Montgomery reduction: given t (= a*b in regular domain, represented as int32_t),
// returns a*b * R^-1 mod q  where R = 2^16.
// For use in NTT internal arithmetic where inputs are in Montgomery form.
static int16_t mont_reduce(int32_t t) {
    // m = t * Q_INV mod 2^16  (keeping only low 16 bits, treated as signed)
    uint16_t m_u = static_cast<uint16_t>(t) * Q_INV;
    int16_t m = static_cast<int16_t>(m_u);
    int32_t u = (t - static_cast<int32_t>(m) * Q) >> 16;
    if (u < 0) u += Q;
    return static_cast<int16_t>(u);
}

// Simple modular multiply: a * b mod q
int16_t mod_mul(int16_t a, int16_t b) {
    return static_cast<int16_t>(
        (static_cast<int32_t>(a) * static_cast<int32_t>(b)) % Q
    );
}

// Montgomery multiply: computes a*b*R^-1 mod q (where inputs are in Montgomery form)
int16_t mont_mul(int16_t a, int16_t b) {
    return mont_reduce(static_cast<int32_t>(a) * static_cast<int32_t>(b));
}

int16_t to_mont(int16_t a) {
    // a * R mod q where R = 2^16; MONT = 2^16 mod q
    return static_cast<int16_t>((static_cast<int32_t>(a) * MONT) % Q);
}

int16_t from_mont(int16_t a) {
    // a * R^-1 mod q — use mont_reduce with a*1
    int16_t r = mont_reduce(static_cast<int32_t>(a));
    if (r < 0) r = static_cast<int16_t>(r + Q);
    return r;
}

} // namespace mlkem
