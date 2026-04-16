#include "poly.hpp"
#include "field.hpp"

namespace mlkem {

void poly_add(Poly &r, const Poly &a, const Poly &b) {
    for (int i = 0; i < N; i++) {
        r.coeffs[i] = mod_add(a.coeffs[i], b.coeffs[i]);
    }
}

void poly_sub(Poly &r, const Poly &a, const Poly &b) {
    for (int i = 0; i < N; i++) {
        r.coeffs[i] = mod_sub(a.coeffs[i], b.coeffs[i]);
    }
}

void poly_reduce(Poly &r) {
    for (int i = 0; i < N; i++) {
        r.coeffs[i] = mod_reduce(r.coeffs[i]);
    }
}

void poly_to_ntt(Poly &r) {
    ntt(r.coeffs);
}

void poly_from_ntt(Poly &r) {
    ntt_inv(r.coeffs);
}

void poly_pointwise_mul(Poly &r, const Poly &a, const Poly &b) {
    for (int i = 0; i < N / 4; i++) {
        // Each zeta covers a pair of 2-element NTT leaves
        basemul(&r.coeffs[4 * i],     &a.coeffs[4 * i],     &b.coeffs[4 * i],      zetas[64 + i]);
        basemul(&r.coeffs[4 * i + 2], &a.coeffs[4 * i + 2], &b.coeffs[4 * i + 2], -zetas[64 + i]);
    }
}

} // namespace mlkem
