#pragma once

#include <cstdint>
#include "params.hpp"
#include "poly.hpp"
#include "compress.hpp"

namespace mlkem {

template<int K>
struct PolyVec {
    Poly vec[K];
};

template<int K>
void polyvec_add(PolyVec<K> &r, const PolyVec<K> &a, const PolyVec<K> &b) {
    for (int i = 0; i < K; i++) {
        poly_add(r.vec[i], a.vec[i], b.vec[i]);
    }
}

template<int K>
void polyvec_sub(PolyVec<K> &r, const PolyVec<K> &a, const PolyVec<K> &b) {
    for (int i = 0; i < K; i++) {
        poly_sub(r.vec[i], a.vec[i], b.vec[i]);
    }
}

template<int K>
void polyvec_reduce(PolyVec<K> &r) {
    for (int i = 0; i < K; i++) {
        poly_reduce(r.vec[i]);
    }
}

template<int K>
void polyvec_to_ntt(PolyVec<K> &r) {
    for (int i = 0; i < K; i++) {
        poly_to_ntt(r.vec[i]);
    }
}

template<int K>
void polyvec_from_ntt(PolyVec<K> &r) {
    for (int i = 0; i < K; i++) {
        poly_from_ntt(r.vec[i]);
    }
}

template<int K>
void polyvec_pointwise_mul(PolyVec<K> &r, const PolyVec<K> &a, const PolyVec<K> &b) {
    for (int i = 0; i < K; i++) {
        poly_pointwise_mul(r.vec[i], a.vec[i], b.vec[i]);
    }
}

template<int K>
void polyvec_pointwise_accum(Poly &r, const PolyVec<K> &a, const PolyVec<K> &b) {
    Poly tmp;
    r = Poly();
    for (int i = 0; i < K; i++) {
        poly_pointwise_mul(tmp, a.vec[i], b.vec[i]);
        poly_add(r, r, tmp);
    }
}

template<int K, int D>
void polyvec_compress(uint8_t *r, const PolyVec<K> &a) {
    int idx = 0;
    for (int i = 0; i < K; i++) {
        for (int j = 0; j < N; j++) {
            int32_t u = a.vec[i].coeffs[j];
            u = (u << D) + Q / 2;
            u = (u * 117429) >> 27;  // approximate division by Q
            u &= ((1 << D) - 1);
            
            for (int b = 0; b < D; b++) {
                int bit = (u >> b) & 1;
                r[idx / 8] |= (bit << (idx % 8));
                idx++;
            }
        }
    }
}

template<int K, int D>
void polyvec_decompress(PolyVec<K> &r, const uint8_t *a) {
    int idx = 0;
    for (int i = 0; i < K; i++) {
        for (int j = 0; j < N; j++) {
            int32_t u = 0;
            for (int b = 0; b < D; b++) {
                u |= ((a[idx / 8] >> (idx % 8)) & 1) << b;
                idx++;
            }
            r.vec[i].coeffs[j] = (static_cast<int64_t>(u) * Q + (1 << (D - 1))) >> D;
        }
    }
}

} // namespace mlkem
