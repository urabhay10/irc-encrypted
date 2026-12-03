// pqc_ffi.cpp — plain C API over the pqc/ ML-KEM-768 + HKDF + AES-256-GCM library,
// so the Python BLE mesh node can call it through ctypes.
// All functions return 0 on success, non-zero on failure.

#include "mlkem768.hpp"
#include "aead.hpp"
#include "symmetric.hpp"
#include <cstring>
#include <exception>

using namespace mlkem;

extern "C" {

int pqc_sizes(int *ek, int *dk, int *ct) {
    *ek = PublicKey::SIZE; *dk = PrivateKey::SIZE; *ct = Ciphertext::SIZE;
    return 0;
}

int pqc_keygen(uint8_t *ek, uint8_t *dk) {
    try {
        auto kp = MLKEM768::generate();
        std::memcpy(ek, kp.pk.bytes, PublicKey::SIZE);
        std::memcpy(dk, kp.sk.bytes.data(), PrivateKey::SIZE);
        return 0;
    } catch (const std::exception &) { return 1; }
}

// key_out = HKDF-SHA256(ML-KEM shared secret, info)
int pqc_encaps(const uint8_t *ek, uint8_t *ct, uint8_t *key_out, const char *info) {
    try {
        PublicKey pk;
        std::memcpy(pk.bytes, ek, PublicKey::SIZE);
        auto [ss, c] = MLKEM768::encapsulate(pk);
        std::memcpy(ct, c.bytes, Ciphertext::SIZE);
        auto k = hkdf_sha256(ss.data(), Secret::SIZE, info);
        std::memcpy(key_out, k.data(), 32);
        return 0;
    } catch (const std::exception &) { return 1; }
}

int pqc_decaps(const uint8_t *dk, const uint8_t *ct, uint8_t *key_out, const char *info) {
    try {
        PrivateKey sk;
        std::memcpy(sk.bytes.data(), dk, PrivateKey::SIZE);
        Ciphertext c;
        std::memcpy(c.bytes, ct, Ciphertext::SIZE);
        auto ss = MLKEM768::decapsulate(c, sk);
        auto k = hkdf_sha256(ss.data(), Secret::SIZE, info);
        std::memcpy(key_out, k.data(), 32);
        return 0;
    } catch (const std::exception &) { return 1; }
}

// out = nonce(12) | tag(16) | ciphertext(len)   (out must hold len + 28 bytes)
int pqc_seal(const uint8_t *key, const uint8_t *pt, int len, const uint8_t *aad, int aad_len, uint8_t *out) {
    try {
        SecureBuffer<32> k;
        std::memcpy(k.data(), key, 32);
        auto r = aes256gcm_encrypt(k, pt, len, aad, aad_len);
        std::memcpy(out, r.nonce.data(), 12);
        std::memcpy(out + 12, r.tag.data(), 16);
        if (len) std::memcpy(out + 28, r.ciphertext.data(), len);
        return 0;
    } catch (const std::exception &) { return 1; }
}

// in = nonce | tag | ciphertext (in_len >= 28); pt receives in_len - 28 bytes. Returns 2 on auth failure.
int pqc_open(const uint8_t *key, const uint8_t *in, int in_len, const uint8_t *aad, int aad_len, uint8_t *pt) {
    if (in_len < 28) return 1;
    try {
        SecureBuffer<32> k;
        std::memcpy(k.data(), key, 32);
        std::array<uint8_t, 12> nonce;
        std::array<uint8_t, 16> tag;
        std::memcpy(nonce.data(), in, 12);
        std::memcpy(tag.data(), in + 12, 16);
        auto p = aes256gcm_decrypt(k, in + 28, in_len - 28, tag, nonce, aad, aad_len);
        if (!p.empty()) std::memcpy(pt, p.data(), p.size());
        return 0;
    } catch (const std::exception &) { return 2; }
}

int pqc_sha3_256(const uint8_t *in, int len, uint8_t *out) {
    sha3_256(out, in, len);
    return 0;
}

}  // extern "C"
