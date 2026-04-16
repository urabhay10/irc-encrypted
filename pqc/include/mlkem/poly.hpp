#pragma once

#include <cstdint>
#include "params.hpp"
#include "ntt.hpp"

namespace mlkem {

struct Poly {
    int16_t coeffs[N];

    Poly() {
        for (int i = 0; i < N; i++) coeffs[i] = 0;
    }
};

void poly_add(Poly &r, const Poly &a, const Poly &b);
void poly_sub(Poly &r, const Poly &a, const Poly &b);
void poly_reduce(Poly &r);
void poly_to_ntt(Poly &r);
void poly_from_ntt(Poly &r);
void poly_pointwise_mul(Poly &r, const Poly &a, const Poly &b);

} // namespace mlkem
