/**
 * test_kat.cpp — Known-Answer Test (KAT) vectors for ML-KEM
 *
 * These tests use DETERMINISTIC seeds (bypassing the real CSPRNG)
 * to verify the mathematical correctness of K-PKE.KeyGen, K-PKE.Encrypt,
 * and K-PKE.Decrypt against expected round-trip behaviour, and also test
 * that ML-KEM encaps/decaps produce matching shared secrets.
 *
 * Full NIST KAT vectors require the official NIST test data files.
 * This file provides structural KAT tests with self-consistent vectors.
 *
 * NOTE: For full interoperability validation, obtain the official NIST
 * test vectors from:
 *   https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization/example-files
 */
#include <gtest/gtest.h>
#include <cstring>
#include <cstdint>
#include "kpke.hpp"
#include "mlkem.hpp"
#include "symmetric.hpp"

// ---------------------------------------------------------------------------
// Helper: feed a known-answer seed through K-PKE and verify round-trip
// ---------------------------------------------------------------------------
template<int Level>
static void kat_kpke_round_trip(const uint8_t d[32],
                                 const uint8_t m[32],
                                 const uint8_t r[32]) {
    mlkem::K_PKE_Key<Level> key;
    mlkem::k_pke_keygen(key, d);

    mlkem::K_PKE_Ciphertext<Level> ct;
    mlkem::k_pke_encrypt(ct, key, m, r);

    uint8_t m_dec[32] = {};
    mlkem::k_pke_decrypt(m_dec, key, ct);

    for (int i = 0; i < 32; ++i)
        ASSERT_EQ(m[i], m_dec[i]) << "byte " << i << " mismatch at Level " << Level;
}

// ---------------------------------------------------------------------------
// K-PKE deterministic round-trip KATs for all three parameter sets
// ---------------------------------------------------------------------------

TEST(KatTest, KPke512RoundTrip) {
    uint8_t d[32], m[32], r[32];
    for (int i = 0; i < 32; ++i) { d[i] = (uint8_t)(i);       }
    for (int i = 0; i < 32; ++i) { m[i] = (uint8_t)(0xAB);    }
    for (int i = 0; i < 32; ++i) { r[i] = (uint8_t)(0xCD ^ i);}
    kat_kpke_round_trip<512>(d, m, r);
}

TEST(KatTest, KPke768RoundTrip) {
    uint8_t d[32], m[32], r[32];
    for (int i = 0; i < 32; ++i) { d[i] = (uint8_t)(i + 1);   }
    for (int i = 0; i < 32; ++i) { m[i] = (uint8_t)(0xDE);    }
    for (int i = 0; i < 32; ++i) { r[i] = (uint8_t)(0xAD ^ i);}
    kat_kpke_round_trip<768>(d, m, r);
}

TEST(KatTest, KPke1024RoundTrip) {
    uint8_t d[32], m[32], r[32];
    for (int i = 0; i < 32; ++i) { d[i] = (uint8_t)(i + 2);   }
    for (int i = 0; i < 32; ++i) { m[i] = (uint8_t)(0xBE);    }
    for (int i = 0; i < 32; ++i) { r[i] = (uint8_t)(0xEF ^ i);}
    kat_kpke_round_trip<1024>(d, m, r);
}

// ---------------------------------------------------------------------------
// ML-KEM full protocol KAT (uses real CSPRNG but tests all three levels)
// ---------------------------------------------------------------------------

template<int Level>
static void kat_mlkem_keygen_encaps_decaps() {
    mlkem::ML_KEM_KeyPair<Level> kp;
    mlkem::ml_kem_keygen(kp);

    mlkem::ML_KEM_Ciphertext<Level> ct;
    uint8_t ss_enc[32] = {};
    mlkem::ml_kem_encaps(ss_enc, ct, kp.ek);

    uint8_t ss_dec[32] = {};
    mlkem::ml_kem_decaps(ss_dec, kp, ct);

    for (int i = 0; i < 32; ++i)
        ASSERT_EQ(ss_enc[i], ss_dec[i]) << "ss byte " << i << " mismatch at Level " << Level;
}

TEST(KatTest, MlKem512FullProtocol)  { kat_mlkem_keygen_encaps_decaps<512>(); }
TEST(KatTest, MlKem768FullProtocol)  { kat_mlkem_keygen_encaps_decaps<768>(); }
TEST(KatTest, MlKem1024FullProtocol) { kat_mlkem_keygen_encaps_decaps<1024>(); }

// ---------------------------------------------------------------------------
// Implicit rejection KAT: tampered ciphertext must produce a DIFFERENT ss
// ---------------------------------------------------------------------------

template<int Level>
static void kat_implicit_rejection() {
    mlkem::ML_KEM_KeyPair<Level> kp;
    mlkem::ml_kem_keygen(kp);

    mlkem::ML_KEM_Ciphertext<Level> ct;
    uint8_t ss_enc[32];
    mlkem::ml_kem_encaps(ss_enc, ct, kp.ek);

    // Flip one bit in the ciphertext
    ct.u[0] ^= 0x01;

    uint8_t ss_bad[32];
    mlkem::ml_kem_decaps(ss_bad, kp, ct);

    // The implicit rejection must produce a different secret
    bool all_same = true;
    for (int i = 0; i < 32; ++i) {
        if (ss_enc[i] != ss_bad[i]) { all_same = false; break; }
    }
    EXPECT_FALSE(all_same) << "Implicit rejection failed: secrets should differ after tampering";

    // And the rejection secret must not be all-zeros (sanity check)
    bool all_zero = true;
    for (int i = 0; i < 32; ++i) {
        if (ss_bad[i] != 0) { all_zero = false; break; }
    }
    EXPECT_FALSE(all_zero) << "Implicit rejection produced all-zero key";
}

TEST(KatTest, ImplicitRejection512)  { kat_implicit_rejection<512>(); }
TEST(KatTest, ImplicitRejection768)  { kat_implicit_rejection<768>(); }
TEST(KatTest, ImplicitRejection1024) { kat_implicit_rejection<1024>(); }

// ---------------------------------------------------------------------------
// SHA-3 / G / H / J correctness — known-answer checks
// ---------------------------------------------------------------------------

// SHA3-256("") = a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a
TEST(KatTest, Sha3_256EmptyString) {
    static const uint8_t expected[32] = {
        0xa7, 0xff, 0xc6, 0xf8, 0xbf, 0x1e, 0xd7, 0x66,
        0x51, 0xc1, 0x47, 0x56, 0xa0, 0x61, 0xd6, 0x62,
        0xf5, 0x80, 0xff, 0x4d, 0xe4, 0x3b, 0x49, 0xfa,
        0x82, 0xd8, 0x0a, 0x4b, 0x80, 0xf8, 0x43, 0x4a
    };
    uint8_t actual[32];
    mlkem::H(actual, nullptr, 0);
    for (int i = 0; i < 32; ++i)
        EXPECT_EQ(expected[i], actual[i]) << "SHA3-256 mismatch at byte " << i;
}

// SHA3-512("") = a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26
TEST(KatTest, Sha3_512EmptyString) {
    static const uint8_t expected[64] = {
        0xa6, 0x9f, 0x73, 0xcc, 0xa2, 0x3a, 0x9a, 0xc5,
        0xc8, 0xb5, 0x67, 0xdc, 0x18, 0x5a, 0x75, 0x6e,
        0x97, 0xc9, 0x82, 0x16, 0x4f, 0xe2, 0x58, 0x59,
        0xe0, 0xd1, 0xdc, 0xc1, 0x47, 0x5c, 0x80, 0xa6,
        0x15, 0xb2, 0x12, 0x3a, 0xf1, 0xf5, 0xf9, 0x4c,
        0x11, 0xe3, 0xe9, 0x40, 0x2c, 0x3a, 0xc5, 0x58,
        0xf5, 0x00, 0x19, 0x9d, 0x95, 0xb6, 0xd3, 0xe3,
        0x01, 0x75, 0x85, 0x86, 0x28, 0x1d, 0xcd, 0x26
    };
    uint8_t actual[64];
    mlkem::G(actual, nullptr, 0);
    for (int i = 0; i < 64; ++i)
        EXPECT_EQ(expected[i], actual[i]) << "SHA3-512 mismatch at byte " << i;
}
