#include "polyvec.hpp"

namespace mlkem {

// Template instantiations
template void polyvec_add<2>(PolyVec<2> &, const PolyVec<2> &, const PolyVec<2> &);
template void polyvec_sub<2>(PolyVec<2> &, const PolyVec<2> &, const PolyVec<2> &);
template void polyvec_reduce<2>(PolyVec<2> &);
template void polyvec_to_ntt<2>(PolyVec<2> &);
template void polyvec_from_ntt<2>(PolyVec<2> &);
template void polyvec_pointwise_mul<2>(PolyVec<2> &, const PolyVec<2> &, const PolyVec<2> &);
template void polyvec_pointwise_accum<2>(Poly &, const PolyVec<2> &, const PolyVec<2> &);
template void polyvec_compress<2, 10>(uint8_t *, const PolyVec<2> &);
template void polyvec_decompress<2, 10>(PolyVec<2> &, const uint8_t *);

template void polyvec_add<3>(PolyVec<3> &, const PolyVec<3> &, const PolyVec<3> &);
template void polyvec_sub<3>(PolyVec<3> &, const PolyVec<3> &, const PolyVec<3> &);
template void polyvec_reduce<3>(PolyVec<3> &);
template void polyvec_to_ntt<3>(PolyVec<3> &);
template void polyvec_from_ntt<3>(PolyVec<3> &);
template void polyvec_pointwise_mul<3>(PolyVec<3> &, const PolyVec<3> &, const PolyVec<3> &);
template void polyvec_pointwise_accum<3>(Poly &, const PolyVec<3> &, const PolyVec<3> &);
template void polyvec_compress<3, 10>(uint8_t *, const PolyVec<3> &);
template void polyvec_decompress<3, 10>(PolyVec<3> &, const uint8_t *);

template void polyvec_add<4>(PolyVec<4> &, const PolyVec<4> &, const PolyVec<4> &);
template void polyvec_sub<4>(PolyVec<4> &, const PolyVec<4> &, const PolyVec<4> &);
template void polyvec_reduce<4>(PolyVec<4> &);
template void polyvec_to_ntt<4>(PolyVec<4> &);
template void polyvec_from_ntt<4>(PolyVec<4> &);
template void polyvec_pointwise_mul<4>(PolyVec<4> &, const PolyVec<4> &, const PolyVec<4> &);
template void polyvec_pointwise_accum<4>(Poly &, const PolyVec<4> &, const PolyVec<4> &);
template void polyvec_compress<4, 11>(uint8_t *, const PolyVec<4> &);
template void polyvec_decompress<4, 11>(PolyVec<4> &, const uint8_t *);

} // namespace mlkem
