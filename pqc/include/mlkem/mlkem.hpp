#pragma once

#include <cstdint>
#include "params.hpp"
#include "kpke.hpp"
#include "secure_buffer.hpp"

namespace mlkem {

template<int SecurityLevel>
struct ML_KEM_KeyPair {
    static constexpr int    K       = Params<SecurityLevel>::k;
    static constexpr size_t EK_SIZE = K * N * 12 / 8 + 32;   // encapsulation key
    static constexpr size_t S_SIZE  = K * N * 12 / 8;         // encoded secret key
    uint8_t ek[EK_SIZE];
    // dk = dk_pke(S_SIZE) || ek(EK_SIZE) || H(ek)(32) || z(32)
    uint8_t dk[S_SIZE + EK_SIZE + 32 + 32];
};

template<int SecurityLevel>
struct ML_KEM_Ciphertext {
    static constexpr int K  = Params<SecurityLevel>::k;
    static constexpr int DU = Params<SecurityLevel>::du;
    static constexpr int DV = Params<SecurityLevel>::dv;
    uint8_t u[K * N * DU / 8];
    uint8_t v[N * DV / 8];
};

// --- Key sizes (useful for external tooling) ---
template<int SecurityLevel>
struct ML_KEM_Sizes {
    static constexpr size_t ek_bytes =
        Params<SecurityLevel>::k * N * 12 / 8 + 32;
    // dk = dk_pke || ek || H(ek) || z
    static constexpr size_t dk_bytes =
        Params<SecurityLevel>::k * N * 12 / 8   // dk_pke
        + ek_bytes                               // ek
        + 32 + 32;                               // H(ek) + z
    static constexpr size_t ct_bytes =
        Params<SecurityLevel>::k * N * Params<SecurityLevel>::du / 8 +
        N * Params<SecurityLevel>::dv / 8;
    static constexpr size_t ss_bytes = 32;
};

// --- ML-KEM public API ---

// Algorithm 16 — generates a fresh keypair using OS CSPRNG.
// Throws std::runtime_error if the CSPRNG fails.
template<int SecurityLevel>
void ml_kem_keygen(ML_KEM_KeyPair<SecurityLevel> &kp);

// Algorithm 17 — encapsulates a shared secret using the receiver's public key.
// ss receives 32 bytes of shared secret.  c receives the ciphertext.
// Throws std::runtime_error if the CSPRNG fails.
template<int SecurityLevel>
void ml_kem_encaps(uint8_t ss[32],
                   ML_KEM_Ciphertext<SecurityLevel> &c,
                   const uint8_t *ek);

// Algorithm 18 — decapsulates; always returns 32 bytes (implicit rejection on tamper).
template<int SecurityLevel>
void ml_kem_decaps(uint8_t ss[32],
                   const ML_KEM_KeyPair<SecurityLevel>      &kp,
                   const ML_KEM_Ciphertext<SecurityLevel>   &c);

} // namespace mlkem
