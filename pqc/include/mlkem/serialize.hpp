#pragma once

#include <cstdint>
#include "poly.hpp"
#include "polyvec.hpp"

namespace mlkem {

void poly_byte_encode(uint8_t *r, const Poly &a, int d);
void poly_byte_decode(Poly &r, const uint8_t *a, int d);

template<int K>
void polyvec_byte_encode_message(uint8_t *r, const PolyVec<K> &a);

template<int K>
void polyvec_byte_decode_message(PolyVec<K> &r, const uint8_t *a);

} // namespace mlkem
