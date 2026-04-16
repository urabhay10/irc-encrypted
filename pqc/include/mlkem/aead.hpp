#pragma once

// HKDF-SHA256 and AES-256-GCM helpers for the post-KEM symmetric channel.

#include <cstdint>
#include <cstddef>
#include <vector>
#include <string>
#include <stdexcept>
#include <array>
#include "secure_buffer.hpp"

namespace mlkem {

/**
 * hkdf_sha256 — Derive a 32-byte key from input key material.
 *
 * Follows RFC 5869 with SHA-256:
 *   - info:  context label (e.g. "mlkem-aes-key", "mlkem-iv")
 *   - salt:  optional; pass nullptr/0 for no salt
 *
 * Returns a SecureBuffer<32> with the derived material.
 * (Always produces up to 32 bytes for AES-256 compatibility.)
 */
SecureBuffer<32> hkdf_sha256(const uint8_t *ikm, size_t ikm_len,
                              const char    *info,
                              const uint8_t *salt     = nullptr,
                              size_t         salt_len  = 0);

static constexpr size_t AES256GCM_KEY_BYTES   = 32;
static constexpr size_t AES256GCM_NONCE_BYTES  = 12;  // 96-bit GCM nonce
static constexpr size_t AES256GCM_TAG_BYTES    = 16;  // 128-bit authentication tag

struct AEADResult {
    std::vector<uint8_t>              ciphertext;           // same length as plaintext
    std::array<uint8_t, AES256GCM_TAG_BYTES>   tag;        // 16-byte auth tag
    std::array<uint8_t, AES256GCM_NONCE_BYTES> nonce;      // 12-byte nonce (random)
};

/**
 * aes256gcm_encrypt — Encrypt plaintext with AES-256-GCM.
 *
 * A fresh random 96-bit nonce is generated for each call.
 * Returns {ciphertext, 128-bit tag, nonce}.
 *
 * Throws std::runtime_error on OpenSSL or CSPRNG failure.
 */
AEADResult aes256gcm_encrypt(const SecureBuffer<AES256GCM_KEY_BYTES> &key,
                              const uint8_t *plaintext, size_t pt_len,
                              const uint8_t *aad = nullptr, size_t aad_len = 0);

/**
 * aes256gcm_decrypt — Decrypt and authenticate.
 *
 * Returns decrypted plaintext, or throws std::runtime_error if authentication fails.
 */
std::vector<uint8_t>
aes256gcm_decrypt(const SecureBuffer<AES256GCM_KEY_BYTES> &key,
                  const uint8_t *ciphertext, size_t ct_len,
                  const std::array<uint8_t, AES256GCM_TAG_BYTES>   &tag,
                  const std::array<uint8_t, AES256GCM_NONCE_BYTES> &nonce,
                  const uint8_t *aad = nullptr, size_t aad_len = 0);

} // namespace mlkem
