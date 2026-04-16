#pragma once

// High-level ML-KEM-768 wrapper around the templated ml_kem_* API.
#include <cstdint>
#include <cstring>
#include <array>
#include "mlkem.hpp"
#include "secure_buffer.hpp"

namespace mlkem {

/// 1184-byte ML-KEM-768 public key (encapsulation key)
struct PublicKey {
    static constexpr size_t SIZE = ML_KEM_Sizes<768>::ek_bytes;
    uint8_t bytes[SIZE];
};

/// 2400-byte ML-KEM-768 private key (decapsulation key)
struct PrivateKey {
    static constexpr size_t SIZE = ML_KEM_Sizes<768>::dk_bytes;  // 2400
    SecureBuffer<SIZE> bytes;   // automatically zeroed on destruction
};

/// ML-KEM-768 ciphertext = compressed u (960 B) + compressed v (128 B) = 1088 B
struct Ciphertext {
    static constexpr size_t SIZE = ML_KEM_Sizes<768>::ct_bytes;
    uint8_t bytes[SIZE];
};

/// 32-byte shared secret — wrapped in SecureBuffer so it is wiped when done
struct Secret {
    static constexpr size_t SIZE = 32;
    SecureBuffer<SIZE> bytes;

    const uint8_t* data() const noexcept { return bytes.data(); }
};

/// Keypair: holds both the (public) encapsulation key and secret decaps key
struct KeyPair {
    PublicKey  pk;
    PrivateKey sk;
};

class MLKEM768 {
public:
    MLKEM768()  = default;
    ~MLKEM768() = default;

    // Non-copyable (would duplicate secret key material)
    MLKEM768(const MLKEM768&)            = delete;
    MLKEM768& operator=(const MLKEM768&) = delete;
    MLKEM768(MLKEM768&&)                 = default;
    MLKEM768& operator=(MLKEM768&&)      = default;

    /**
     * generate() — FIPS 203 Algorithm 16 (ML-KEM.KeyGen)
     *
     * Generates a fresh keypair using the OS CSPRNG.
     * Throws std::runtime_error if the CSPRNG fails.
     */
    [[nodiscard]] static KeyPair generate() {
        KeyPair kp;
        // Use the underlying raw KeyPair for keygen, then split
        ML_KEM_KeyPair<768> raw;
        ml_kem_keygen(raw);

        // Fill PublicKey (encapsulation key)
        memcpy(kp.pk.bytes, raw.ek, PublicKey::SIZE);

        // Fill PrivateKey (decapsulation key) into SecureBuffer
        memcpy(kp.sk.bytes.data(), raw.dk, PrivateKey::SIZE);

        // Wipe the raw stack keypair
        secure_zero(raw.ek, sizeof(raw.ek));
        secure_zero(raw.dk, sizeof(raw.dk));

        return kp;
    }

    /**
     * encapsulate(pk) — FIPS 203 Algorithm 17 (ML-KEM.Encaps)
     *
     * Uses the receiver's public key to encapsulate a fresh shared secret.
     * Returns {shared_secret, ciphertext}.
     * Throws std::runtime_error if the CSPRNG fails.
     */
    [[nodiscard]] static std::pair<Secret, Ciphertext>
    encapsulate(const PublicKey& pk) {
        Secret     ss;
        Ciphertext ct;
        ML_KEM_Ciphertext<768> raw_ct;

        ml_kem_encaps(ss.bytes.data(), raw_ct, pk.bytes);

        // Pack raw_ct into flat Ciphertext bytes
        constexpr size_t U_SIZE = 3 * 256 * 10 / 8;  // K=3, DU=10, N=256
        constexpr size_t V_SIZE = 256 * 4 / 8;         // DV=4, N=256
        static_assert(U_SIZE + V_SIZE == Ciphertext::SIZE);
        memcpy(ct.bytes,          raw_ct.u, U_SIZE);
        memcpy(ct.bytes + U_SIZE, raw_ct.v, V_SIZE);

        return {std::move(ss), ct};
    }

    /**
     * decapsulate(ct, sk) — FIPS 203 Algorithm 18 (ML-KEM.Decaps)
     *
     * Uses the private key to recover the shared secret.
     * Always returns 32 bytes — implicit rejection on tampered ciphertext.
     */
    [[nodiscard]] static Secret
    decapsulate(const Ciphertext& ct, const PrivateKey& sk) {
        Secret ss;

        // dk blob layout: dk_pke(1152) | ek(1184) | H(ek)(32) | z(32) = 2400 bytes
        constexpr size_t S_SIZE  = 3 * 256 * 12 / 8;       // 1152
        constexpr size_t EK_SIZE = 3 * 256 * 12 / 8 + 32;  // 1184

        ML_KEM_KeyPair<768> raw_kp;
        static_assert(sizeof(raw_kp.dk) == PrivateKey::SIZE,
                      "dk array size must match PrivateKey::SIZE");
        // Copy the full dk blob — ml_kem_decaps reads s|ek|H(ek)|z from dk
        memcpy(raw_kp.dk, sk.bytes.data(), PrivateKey::SIZE);
        // ml_kem_decaps also uses raw_kp.ek for re-encryption
        memcpy(raw_kp.ek, sk.bytes.data() + S_SIZE, EK_SIZE);

        // Unpack ciphertext
        ML_KEM_Ciphertext<768> raw_ct;
        constexpr size_t U_SIZE = 3 * 256 * 10 / 8;  // 960
        constexpr size_t V_SIZE = 256 * 4 / 8;        // 128
        memcpy(raw_ct.u, ct.bytes,          U_SIZE);
        memcpy(raw_ct.v, ct.bytes + U_SIZE, V_SIZE);

        ml_kem_decaps(ss.bytes.data(), raw_kp, raw_ct);

        secure_zero(raw_kp.dk, sizeof(raw_kp.dk));
        secure_zero(raw_kp.ek, sizeof(raw_kp.ek));
        return ss;
    }
};

} // namespace mlkem
