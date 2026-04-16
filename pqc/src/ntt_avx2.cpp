/**
 * ntt_avx2.cpp — AVX2-accelerated forward NTT for ML-KEM.
 *
 * The forward NTT (ntt_avx2) uses AVX2 Montgomery butterfly for len>=16.
 * The inverse NTT (ntt_inv_avx2) delegates to scalar — a correctly
 * range-managed AVX2 GS butterfly is future work.
 * Runtime dispatch via cpu_has_avx2().
 */
#include "ntt_avx2.hpp"
#include "ntt.hpp"
#include "field.hpp"
#include "params.hpp"

#include <cpuid.h>
#include <cstring>

#ifdef __AVX2__
#include <immintrin.h>

namespace mlkem {

// Montgomery multiply in AVX2: result = (a*b)*R^-1 mod Q, R=2^16
static inline __m256i avx2_montmul(__m256i a, __m256i b,
                                   __m256i vQ, __m256i vQinv) {
    __m256i t_lo  = _mm256_mullo_epi16(a, b);
    __m256i t_hi  = _mm256_mulhi_epi16(a, b);
    __m256i m     = _mm256_mullo_epi16(t_lo, vQinv);
    __m256i mq_hi = _mm256_mulhi_epi16(m, vQ);
    return _mm256_sub_epi16(t_hi, mq_hi);
}

// Map x in (-2Q, 2Q) -> (0, 2Q) by adding Q where x < 0
static inline __m256i avx2_lazy_reduce(__m256i x, __m256i vQ) {
    __m256i mask = _mm256_cmpgt_epi16(_mm256_setzero_si256(), x);
    return _mm256_add_epi16(x, _mm256_and_si256(mask, vQ));
}

// ---------------------------------------------------------------------------
// Forward NTT — AVX2, Cooley-Tukey butterfly
// ---------------------------------------------------------------------------
void ntt_avx2(int16_t f[N]) {
    const __m256i vQ    = _mm256_set1_epi16(static_cast<int16_t>(Q));
    const __m256i vQinv = _mm256_set1_epi16(static_cast<int16_t>(Q_INV));
    unsigned int k = 1;

    // Vectorised levels: len = 128, 64, 32, 16
    for (unsigned int len = 128; len >= 16; len >>= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            int16_t zeta_val = zetas[k++];
            if (zeta_val < 0) zeta_val = static_cast<int16_t>(zeta_val + Q);
            const __m256i vZ = _mm256_set1_epi16(zeta_val);

            for (unsigned int j = start; j < start + len; j += 16) {
                __m256i fj    = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(&f[j]));
                __m256i fjlen = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(&f[j + len]));

                fj    = avx2_lazy_reduce(fj,    vQ);
                fjlen = avx2_lazy_reduce(fjlen,  vQ);

                __m256i t         = avx2_montmul(vZ, fjlen, vQ, vQinv);
                __m256i fj_new    = _mm256_add_epi16(fj, t);
                __m256i fjlen_new = _mm256_sub_epi16(fj, t);

                _mm256_storeu_si256(reinterpret_cast<__m256i*>(&f[j]),       fj_new);
                _mm256_storeu_si256(reinterpret_cast<__m256i*>(&f[j + len]), fjlen_new);
            }
        }
    }

    // Scalar for len = 8, 4, 2
    for (unsigned int len = 8; len >= 2; len >>= 1) {
        for (unsigned int start = 0; start < N; start += 2 * len) {
            int16_t zeta = zetas[k++];
            int16_t z    = zeta < 0 ? static_cast<int16_t>(zeta + Q) : zeta;
            for (unsigned int j = start; j < start + len; ++j) {
                int16_t t  = mont_mul(z, f[j + len]);
                f[j + len] = mod_sub(f[j], t);
                f[j]       = mod_add(f[j], t);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Inverse NTT — scalar delegate (AVX2 GS butterfly is future work)
// ---------------------------------------------------------------------------
void ntt_inv_avx2(int16_t f[N]) {
    ntt_inv(f);
}

} // namespace mlkem

#endif // __AVX2__

// ---------------------------------------------------------------------------
// CPU detection + dispatch (compiled without -mavx2)
// ---------------------------------------------------------------------------
namespace mlkem {

bool cpu_has_avx2() noexcept {
#if defined(MLKEM_ARCH_X86_64)
    unsigned int eax, ebx, ecx, edx;
    if (!__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx))
        return false;
    return (ebx & bit_AVX2) != 0;
#else
    return false;
#endif
}

void ntt_dispatch(int16_t f[N]) {
#ifdef __AVX2__
    static const bool use_avx2 = cpu_has_avx2();
    if (use_avx2) { ntt_avx2(f); return; }
#endif
    ntt(f);
}

void ntt_inv_dispatch(int16_t f[N]) {
    ntt_inv(f);   // scalar — always correct
}

} // namespace mlkem
