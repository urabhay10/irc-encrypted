#pragma once

#include <cstdint>
#include "params.hpp"
#include "poly.hpp"
#include "polyvec.hpp"

namespace mlkem {

template<int SecurityLevel>
struct K_PKE_Key {
    static constexpr int K = Params<SecurityLevel>::k;
    uint8_t ek[N * K * 12 / 8 + 32];  // t_hat encoded + rho
    uint8_t dk[N * K * 12 / 8];        // s encoded
};

template<int SecurityLevel>
struct K_PKE_Ciphertext {
    static constexpr int K = Params<SecurityLevel>::k;
    static constexpr int DU = Params<SecurityLevel>::du;
    static constexpr int DV = Params<SecurityLevel>::dv;
    uint8_t u[N * K * DU / 8];
    uint8_t v[N * DV / 8];
};

template<int SecurityLevel>
void k_pke_keygen(K_PKE_Key<SecurityLevel> &key, const uint8_t d[32]);

template<int SecurityLevel>
void k_pke_encrypt(K_PKE_Ciphertext<SecurityLevel> &c,
                   const K_PKE_Key<SecurityLevel> &key,
                   const uint8_t m[32],
                   const uint8_t r[32]);

template<int SecurityLevel>
void k_pke_decrypt(uint8_t m[32],
                   const K_PKE_Key<SecurityLevel> &key,
                   const K_PKE_Ciphertext<SecurityLevel> &c);

} // namespace mlkem
