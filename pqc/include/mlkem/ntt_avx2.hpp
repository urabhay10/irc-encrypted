#pragma once
/**
 * ntt_avx2.hpp — AVX2-accelerated NTT with runtime CPU detection.
 *
 * Provides a drop-in replacement for ntt() / ntt_inv() that uses 256-bit
 * SIMD when AVX2 is available, falling back to the scalar path otherwise.
 * The dispatch happens once at first call (via a function pointer).
 */
#if defined(__x86_64__) || defined(_M_X64)
#  define MLKEM_ARCH_X86_64 1
#endif

#include <cstdint>
#include "params.hpp"

namespace mlkem {

// Returns true if the CPU supports AVX2
bool cpu_has_avx2() noexcept;

// AVX2 forward NTT (in-place): requires coeffs in [0, Q)
// Leaves coeffs in NTT domain, values may be in (-Q, 2Q)
void ntt_avx2(int16_t f[N]);

// AVX2 inverse NTT (in-place): input in NTT domain
void ntt_inv_avx2(int16_t f[N]);

// Dispatched wrappers — call avx2 or scalar based on CPU
// (These replace ntt() and ntt_inv() when the avx2 translation unit is linked)
void ntt_dispatch(int16_t f[N]);
void ntt_inv_dispatch(int16_t f[N]);

} // namespace mlkem
