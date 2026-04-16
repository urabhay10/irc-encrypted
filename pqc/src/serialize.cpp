#include "serialize.hpp"
#include <cstring>

namespace mlkem {

void poly_byte_encode(uint8_t *r, const Poly &a, int d) {
    int total_bits = N * d;
    int total_bytes = (total_bits + 7) / 8;
    memset(r, 0, total_bytes);
    int bit_pos = 0;
    for (int i = 0; i < N; i++) {
        int32_t val = a.coeffs[i] & ((1 << d) - 1);
        for (int b = 0; b < d; b++) {
            if ((val >> b) & 1) {
                r[bit_pos / 8] |= (1 << (bit_pos % 8));
            }
            bit_pos++;
        }
    }
}

void poly_byte_decode(Poly &r, const uint8_t *a, int d) {
    int bit_pos = 0;
    for (int i = 0; i < N; i++) {
        int32_t val = 0;
        for (int b = 0; b < d; b++) {
            if ((a[bit_pos / 8] >> (bit_pos % 8)) & 1) {
                val |= (1 << b);
            }
            bit_pos++;
        }
        r.coeffs[i] = static_cast<int16_t>(val);
    }
}

template<int K>
void polyvec_byte_encode_message(uint8_t *r, const PolyVec<K> &a) {
    int bit_pos = 0;
    for (int i = 0; i < K; i++) {
        for (int j = 0; j < N; j++) {
            if ((a.vec[i].coeffs[j] >> 12) & 1) {
                r[bit_pos / 8] |= (1 << (bit_pos % 8));
            }
            bit_pos++;
        }
    }
}

template<int K>
void polyvec_byte_decode_message(PolyVec<K> &r, const uint8_t *a) {
    int bit_pos = 0;
    for (int i = 0; i < K; i++) {
        for (int j = 0; j < N; j++) {
            int bit = (a[bit_pos / 8] >> (bit_pos % 8)) & 1;
            r.vec[i].coeffs[j] = static_cast<int16_t>(bit << 12);
            bit_pos++;
        }
    }
}

// Template instantiations
template void polyvec_byte_encode_message<2>(uint8_t *, const PolyVec<2> &);
template void polyvec_byte_decode_message<2>(PolyVec<2> &, const uint8_t *);
template void polyvec_byte_encode_message<3>(uint8_t *, const PolyVec<3> &);
template void polyvec_byte_decode_message<3>(PolyVec<3> &, const uint8_t *);
template void polyvec_byte_encode_message<4>(uint8_t *, const PolyVec<4> &);
template void polyvec_byte_decode_message<4>(PolyVec<4> &, const uint8_t *);

} // namespace mlkem
