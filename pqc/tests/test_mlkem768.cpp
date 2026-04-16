/**
 * test_mlkem768.cpp — Tests for the MLKEM768 OOP class wrapper.
 */
#include <gtest/gtest.h>
#include <cstring>
#include "mlkem768.hpp"

using namespace mlkem;

TEST(Mlkem768Test, GenerateProducesNonZeroPk) {
    auto kp = MLKEM768::generate();
    bool all_zero = true;
    for (size_t i = 0; i < PublicKey::SIZE; ++i)
        if (kp.pk.bytes[i] != 0) { all_zero = false; break; }
    EXPECT_FALSE(all_zero);
}

TEST(Mlkem768Test, EncapsDecapsProduceMatchingSecrets) {
    auto kp = MLKEM768::generate();
    auto [ss_enc, ct] = MLKEM768::encapsulate(kp.pk);
    auto ss_dec = MLKEM768::decapsulate(ct, kp.sk);

    for (size_t i = 0; i < Secret::SIZE; ++i)
        ASSERT_EQ(ss_enc.data()[i], ss_dec.data()[i]) << "ss mismatch at byte " << i;
}

TEST(Mlkem768Test, TwoEncapsProduceDifferentCt) {
    auto kp = MLKEM768::generate();
    auto [ss1, ct1] = MLKEM768::encapsulate(kp.pk);
    auto [ss2, ct2] = MLKEM768::encapsulate(kp.pk);

    // Ciphertexts should differ (different random m each time)
    bool same = true;
    for (size_t i = 0; i < Ciphertext::SIZE; ++i)
        if (ct1.bytes[i] != ct2.bytes[i]) { same = false; break; }
    EXPECT_FALSE(same);
}

TEST(Mlkem768Test, ImplicitRejectionOnTamper) {
    auto kp = MLKEM768::generate();
    auto [ss_good, ct] = MLKEM768::encapsulate(kp.pk);

    ct.bytes[0] ^= 0x01;  // tamper
    auto ss_bad = MLKEM768::decapsulate(ct, kp.sk);

    bool match = true;
    for (size_t i = 0; i < Secret::SIZE; ++i)
        if (ss_good.data()[i] != ss_bad.data()[i]) { match = false; break; }
    EXPECT_FALSE(match) << "Decaps should produce different secret on tampered ct";
}

TEST(Mlkem768Test, SizesAreCorrect) {
    EXPECT_EQ(PublicKey::SIZE,  1184u);
    EXPECT_EQ(PrivateKey::SIZE, 2400u);
    EXPECT_EQ(Ciphertext::SIZE, 1088u);
    EXPECT_EQ(Secret::SIZE,       32u);
}
