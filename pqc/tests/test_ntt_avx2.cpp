/**
 * test_ntt_avx2.cpp — Tests for AVX2-accelerated NTT (rounds correctness + dispatch).
 */
#include <gtest/gtest.h>
#include <cstring>
#include "ntt_avx2.hpp"
#include "ntt.hpp"
#include "params.hpp"

using namespace mlkem;

// ---- Round-trip: NTT_avx2 followed by NTT_inv_avx2 must recover input ----
TEST(NttAvx2Test, ForwardInverseRoundTrip) {
    if (!cpu_has_avx2()) {
        GTEST_SKIP() << "AVX2 not available on this CPU";
    }

    int16_t f[N], original[N];
    for (int i = 0; i < N; ++i) f[i] = static_cast<int16_t>(i % Q);
    memcpy(original, f, sizeof(f));

    ntt_avx2(f);
    ntt_inv_avx2(f);

    for (int i = 0; i < N; ++i)
        EXPECT_EQ(original[i], f[i]) << "Mismatch at index " << i;
}

// ---- AVX2 NTT must produce the same NTT output as the scalar reference ----
TEST(NttAvx2Test, MatchesScalarNtt) {
    if (!cpu_has_avx2()) {
        GTEST_SKIP() << "AVX2 not available on this CPU";
    }

    int16_t f_avx[N], f_scalar[N];
    for (int i = 0; i < N; ++i)
        f_avx[i] = f_scalar[i] = static_cast<int16_t>((i * 7 + 13) % Q);

    ntt_avx2(f_avx);
    ntt(f_scalar);

    // NTT coefficients may differ by multiples of Q due to lazy reduction;
    // compare modulo Q
    for (int i = 0; i < N; ++i) {
        int32_t a = ((int32_t)f_avx[i]    % Q + Q) % Q;
        int32_t b = ((int32_t)f_scalar[i] % Q + Q) % Q;
        EXPECT_EQ(a, b) << "AVX2 vs scalar NTT mismatch at index " << i;
    }
}

// ---- Dispatch selects AVX2 when available (no crash check) ----
TEST(NttAvx2Test, DispatchRunsWithoutCrash) {
    int16_t f[N], orig[N];
    for (int i = 0; i < N; ++i) f[i] = static_cast<int16_t>(i % 100);
    memcpy(orig, f, sizeof(f));

    ntt_dispatch(f);
    ntt_inv_dispatch(f);

    for (int i = 0; i < N; ++i)
        EXPECT_EQ(orig[i], f[i]) << "Dispatch round-trip mismatch at " << i;
}

// ---- All-zeros input stays all-zeros through AVX2 NTT ----
TEST(NttAvx2Test, ZeroInputStaysZero) {
    if (!cpu_has_avx2()) { GTEST_SKIP() << "AVX2 not available"; }

    int16_t f[N] = {};
    ntt_avx2(f);
    for (int i = 0; i < N; ++i)
        EXPECT_EQ(0, f[i]) << "zero input: non-zero at " << i;
}
