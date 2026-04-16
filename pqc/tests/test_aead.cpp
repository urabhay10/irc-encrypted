/**
 * test_aead.cpp — Unit tests for HKDF-SHA256 and AES-256-GCM.
 */
#include <gtest/gtest.h>
#include <cstring>
#include <string>
#include "aead.hpp"
#include "secure_buffer.hpp"

using namespace mlkem;

// ---------------------------------------------------------------------------
// HKDF-SHA256 tests
// ---------------------------------------------------------------------------

TEST(AeadTest, HkdfProducesNonZero) {
    SecureBuffer<32> ikm;
    for (size_t i = 0; i < 32; ++i) ikm[i] = static_cast<uint8_t>(i + 1);

    auto out = hkdf_sha256(ikm.data(), 32, "test-context");

    bool all_zero = true;
    for (size_t i = 0; i < 32; ++i)
        if (out[i] != 0) { all_zero = false; break; }
    EXPECT_FALSE(all_zero);
}

TEST(AeadTest, HkdfIsDeterministic) {
    SecureBuffer<32> ikm;
    for (size_t i = 0; i < 32; ++i) ikm[i] = static_cast<uint8_t>(i);

    auto out1 = hkdf_sha256(ikm.data(), 32, "label");
    auto out2 = hkdf_sha256(ikm.data(), 32, "label");

    for (size_t i = 0; i < 32; ++i)
        EXPECT_EQ(out1[i], out2[i]) << "HKDF not deterministic at byte " << i;
}

TEST(AeadTest, HkdfDifferentInfoGivesDifferentKey) {
    SecureBuffer<32> ikm;
    for (size_t i = 0; i < 32; ++i) ikm[i] = 0x42;

    auto key_a = hkdf_sha256(ikm.data(), 32, "label-a");
    auto key_b = hkdf_sha256(ikm.data(), 32, "label-b");

    bool same = true;
    for (size_t i = 0; i < 32; ++i)
        if (key_a[i] != key_b[i]) { same = false; break; }
    EXPECT_FALSE(same) << "Different info strings must produce different keys";
}

// ---------------------------------------------------------------------------
// AES-256-GCM tests
// ---------------------------------------------------------------------------

static SecureBuffer<32> make_test_key(uint8_t fill = 0xCA) {
    SecureBuffer<32> key;
    memset(key.data(), fill, 32);
    return key;
}

TEST(AeadTest, EncryptDecryptRoundTrip) {
    auto key = make_test_key();
    const std::string plaintext = "PQC is here — Hello from ML-KEM!";

    auto enc = aes256gcm_encrypt(key,
        reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size());

    ASSERT_EQ(enc.ciphertext.size(), plaintext.size());

    auto dec = aes256gcm_decrypt(key,
        enc.ciphertext.data(), enc.ciphertext.size(),
        enc.tag, enc.nonce);

    std::string recovered(reinterpret_cast<char*>(dec.data()), dec.size());
    EXPECT_EQ(plaintext, recovered);
}

TEST(AeadTest, EmptyMessageRoundTrip) {
    auto key = make_test_key(0);
    auto enc = aes256gcm_encrypt(key, nullptr, 0);
    EXPECT_EQ(enc.ciphertext.size(), 0u);
    auto dec = aes256gcm_decrypt(key, nullptr, 0, enc.tag, enc.nonce);
    EXPECT_EQ(dec.size(), 0u);
}

TEST(AeadTest, TamperedCiphertextThrows) {
    auto key = make_test_key();
    const std::string msg = "secret";
    auto enc = aes256gcm_encrypt(key,
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    // Flip one ciphertext bit
    enc.ciphertext[0] ^= 0xFF;
    EXPECT_THROW(
        aes256gcm_decrypt(key, enc.ciphertext.data(), enc.ciphertext.size(),
                          enc.tag, enc.nonce),
        std::runtime_error);
}

TEST(AeadTest, TamperedTagThrows) {
    auto key = make_test_key();
    const std::string msg = "tamper test";
    auto enc = aes256gcm_encrypt(key,
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    enc.tag[0] ^= 0x01;
    EXPECT_THROW(
        aes256gcm_decrypt(key, enc.ciphertext.data(), enc.ciphertext.size(),
                          enc.tag, enc.nonce),
        std::runtime_error);
}

TEST(AeadTest, FreshNonceEachEncrypt) {
    auto key = make_test_key();
    const std::string msg = "nonce test";
    auto enc1 = aes256gcm_encrypt(key,
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());
    auto enc2 = aes256gcm_encrypt(key,
        reinterpret_cast<const uint8_t*>(msg.data()), msg.size());

    // Nonces must differ (prob 1 - 1/2^96 of collision)
    EXPECT_NE(enc1.nonce, enc2.nonce);
}

TEST(AeadTest, HkdfPlusAeadEndToEnd) {
    // Simulate ML-KEM shared secret
    SecureBuffer<32> shared_secret;
    for (size_t i = 0; i < 32; ++i) shared_secret[i] = static_cast<uint8_t>(i);

    // Both sides derive the same session key
    auto key_sender   = hkdf_sha256(shared_secret.data(), 32, "mlkem-aes256gcm-session-v1");
    auto key_receiver = hkdf_sha256(shared_secret.data(), 32, "mlkem-aes256gcm-session-v1");

    const std::string message = "Post-quantum cryptography works!";
    auto enc = aes256gcm_encrypt(key_sender,
        reinterpret_cast<const uint8_t*>(message.data()), message.size());

    auto dec = aes256gcm_decrypt(key_receiver,
        enc.ciphertext.data(), enc.ciphertext.size(),
        enc.tag, enc.nonce);

    std::string result(reinterpret_cast<char*>(dec.data()), dec.size());
    EXPECT_EQ(message, result);
}
