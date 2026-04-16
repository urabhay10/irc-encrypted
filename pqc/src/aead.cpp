#include "aead.hpp"
#include "secure_buffer.hpp"

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/rand.h>
#include <cstring>
#include <stdexcept>

namespace mlkem {

// ---------------------------------------------------------------------------
// HKDF-SHA256
// ---------------------------------------------------------------------------

SecureBuffer<32> hkdf_sha256(const uint8_t *ikm,  size_t ikm_len,
                              const char    *info,
                              const uint8_t *salt,  size_t salt_len) {
    SecureBuffer<32> out;

    EVP_KDF       *kdf = EVP_KDF_fetch(nullptr, "HKDF", nullptr);
    if (!kdf)
        throw std::runtime_error("HKDF: EVP_KDF_fetch failed");

    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx)
        throw std::runtime_error("HKDF: EVP_KDF_CTX_new failed");

    const size_t info_len = info ? strlen(info) : 0;

    OSSL_PARAM params[6];
    int idx = 0;

    params[idx++] = OSSL_PARAM_construct_utf8_string(
        OSSL_KDF_PARAM_DIGEST, const_cast<char*>("SHA256"), 0);
    params[idx++] = OSSL_PARAM_construct_octet_string(
        OSSL_KDF_PARAM_KEY,
        const_cast<uint8_t*>(ikm), ikm_len);
    if (salt && salt_len > 0) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_SALT,
            const_cast<uint8_t*>(salt), salt_len);
    }
    if (info && info_len > 0) {
        params[idx++] = OSSL_PARAM_construct_octet_string(
            OSSL_KDF_PARAM_INFO,
            const_cast<char*>(info), info_len);
    }
    params[idx] = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(ctx, out.data(), out.size(), params) <= 0) {
        EVP_KDF_CTX_free(ctx);
        throw std::runtime_error("HKDF: EVP_KDF_derive failed");
    }
    EVP_KDF_CTX_free(ctx);
    return out;
}

// ---------------------------------------------------------------------------
// AES-256-GCM
// ---------------------------------------------------------------------------

static void getrandom_nonce(uint8_t *buf, size_t len) {
    if (RAND_bytes(buf, static_cast<int>(len)) != 1)
        throw std::runtime_error("AES-GCM: RAND_bytes failed (CSPRNG unavailable)");
}

AEADResult aes256gcm_encrypt(const SecureBuffer<AES256GCM_KEY_BYTES> &key,
                              const uint8_t *plaintext, size_t pt_len,
                              const uint8_t *aad,       size_t aad_len) {
    AEADResult result;
    result.ciphertext.resize(pt_len);

    // Generate a fresh random nonce
    getrandom_nonce(result.nonce.data(), AES256GCM_NONCE_BYTES);

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("AES-GCM: EVP_CIPHER_CTX_new failed");

    try {
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
            throw std::runtime_error("AES-GCM: EncryptInit failed");

        // Set 96-bit nonce (GCM standard)
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES256GCM_NONCE_BYTES, nullptr) != 1)
            throw std::runtime_error("AES-GCM: SET_IVLEN failed");

        if (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), result.nonce.data()) != 1)
            throw std::runtime_error("AES-GCM: EncryptInit (key+iv) failed");

        // Additional authenticated data (optional)
        if (aad && aad_len > 0) {
            int out_len = 0;
            if (EVP_EncryptUpdate(ctx, nullptr, &out_len,
                                  aad, static_cast<int>(aad_len)) != 1)
                throw std::runtime_error("AES-GCM: AAD update failed");
        }

        // Encrypt plaintext
        if (pt_len > 0) {
            int out_len = 0;
            if (EVP_EncryptUpdate(ctx, result.ciphertext.data(), &out_len,
                                  plaintext, static_cast<int>(pt_len)) != 1)
                throw std::runtime_error("AES-GCM: EncryptUpdate failed");
        }

        // Finalize
        int fin_len = 0;
        if (EVP_EncryptFinal_ex(ctx, result.ciphertext.data() + pt_len, &fin_len) != 1)
            throw std::runtime_error("AES-GCM: EncryptFinal failed");

        // Extract 128-bit authentication tag
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                                 AES256GCM_TAG_BYTES,
                                 result.tag.data()) != 1)
            throw std::runtime_error("AES-GCM: GET_TAG failed");

    } catch (...) {
        EVP_CIPHER_CTX_free(ctx);
        throw;
    }
    EVP_CIPHER_CTX_free(ctx);
    return result;
}

std::vector<uint8_t>
aes256gcm_decrypt(const SecureBuffer<AES256GCM_KEY_BYTES> &key,
                  const uint8_t *ciphertext, size_t ct_len,
                  const std::array<uint8_t, AES256GCM_TAG_BYTES>   &tag,
                  const std::array<uint8_t, AES256GCM_NONCE_BYTES> &nonce,
                  const uint8_t *aad, size_t aad_len) {
    // Allocate with extra headroom to avoid EVP over-writing past ct_len
    std::vector<uint8_t> plaintext(ct_len + EVP_MAX_BLOCK_LENGTH, 0);
    int total_written = 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("AES-GCM: EVP_CIPHER_CTX_new failed");

    auto cleanup = [&](const char *msg) {
        EVP_CIPHER_CTX_free(ctx);
        // Wipe partial plaintext before throwing
        if (!plaintext.empty())
            secure_zero(plaintext.data(), plaintext.size());
        throw std::runtime_error(msg);
    };

    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1)
        cleanup("AES-GCM: DecryptInit failed");

    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES256GCM_NONCE_BYTES, nullptr) != 1)
        cleanup("AES-GCM: SET_IVLEN failed");

    if (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data()) != 1)
        cleanup("AES-GCM: DecryptInit (key+iv) failed");

    // Set the expected tag before finalization
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AES256GCM_TAG_BYTES,
                             const_cast<uint8_t*>(tag.data())) != 1)
        cleanup("AES-GCM: SET_TAG failed");

    // AAD
    if (aad && aad_len > 0) {
        int out_len = 0;
        if (EVP_DecryptUpdate(ctx, nullptr, &out_len,
                              aad, static_cast<int>(aad_len)) != 1)
            cleanup("AES-GCM: AAD update failed");
    }

    // Decrypt
    if (ct_len > 0) {
        int out_len = 0;
        if (EVP_DecryptUpdate(ctx, plaintext.data(), &out_len,
                              ciphertext, static_cast<int>(ct_len)) != 1)
            cleanup("AES-GCM: DecryptUpdate failed");
        total_written += out_len;
    }

    // Finalize + verify authentication tag
    int fin_len = 0;
    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + total_written, &fin_len) <= 0) {
        EVP_CIPHER_CTX_free(ctx);
        secure_zero(plaintext.data(), plaintext.size());
        throw std::runtime_error("AES-GCM: Authentication FAILED — ciphertext tampered");
    }
    total_written += fin_len;

    EVP_CIPHER_CTX_free(ctx);
    plaintext.resize(static_cast<size_t>(total_written));
    return plaintext;
}

} // namespace mlkem
