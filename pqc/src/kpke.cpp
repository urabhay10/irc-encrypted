#include "kpke.hpp"
#include "sampling.hpp"
#include "cbd.hpp"
#include "symmetric.hpp"
#include "serialize.hpp"
#include "compress.hpp"
#include "secure_buffer.hpp"
#include <cstring>

namespace mlkem {

// ---------------------------------------------------------------------------
// K-PKE.KeyGen (FIPS 203 Algorithm 13)
// ---------------------------------------------------------------------------
template<int SecurityLevel>
void k_pke_keygen(K_PKE_Key<SecurityLevel> &key, const uint8_t d[32]) {
    constexpr int K    = Params<SecurityLevel>::k;
    constexpr int ETA1 = Params<SecurityLevel>::eta1;
    constexpr int PRF_BYTES_ETA1 = ETA1 * 64;  // eta1 * 64 bytes (max 192 for eta1=3)

    // G(d) → (rho || sigma)   [rho is public, sigma is secret]
    uint8_t g_out[64];
    G(g_out, d, 32);
    const uint8_t *rho   = g_out;
    const uint8_t *sigma = g_out + 32;  // secret seed

    // Sample s and e via PRF(sigma, ctr) → CBD(eta1)
    // s and e coefficients are small secrets — wipe PRF output after each use
    PolyVec<K> s, e;
    uint8_t N_ctr = 0;
    uint8_t prf_buf[PRF_BYTES_ETA1];

    for (int i = 0; i < K; ++i) {
        PRF(prf_buf, PRF_BYTES_ETA1, sigma, N_ctr++);
        cbd_eta(s.vec[i], prf_buf, ETA1);
        secure_zero(prf_buf, PRF_BYTES_ETA1);
    }
    for (int i = 0; i < K; ++i) {
        PRF(prf_buf, PRF_BYTES_ETA1, sigma, N_ctr++);
        cbd_eta(e.vec[i], prf_buf, ETA1);
        secure_zero(prf_buf, PRF_BYTES_ETA1);
    }
    // sigma is derived from d (which the caller already manages); wipe our copy.
    // Keep rho (g_out[0..32]): it is public and still needed for A^ and ek below.
    secure_zero(g_out + 32, 32);

    // NTT-encode s and e in place
    polyvec_to_ntt(s);
    polyvec_to_ntt(e);

    // Generate matrix A^ from rho and compute t^ = A^*s^ + e^
    PolyVec<K> t_hat;
    for (int i = 0; i < K; ++i) {
        Poly acc = {};
        for (int j = 0; j < K; ++j) {
            uint8_t xof_seed[34];
            memcpy(xof_seed, rho, 32);
            xof_seed[32] = static_cast<uint8_t>(j);  // A[i][j]: seed col || row
            xof_seed[33] = static_cast<uint8_t>(i);
            Poly a_ij;
            sample_ntt(a_ij, xof_seed);
            Poly tmp;
            poly_pointwise_mul(tmp, a_ij, s.vec[j]);
            poly_add(acc, acc, tmp);
        }
        poly_add(t_hat.vec[i], acc, e.vec[i]);
    }

    // Wipe e (error vector is secret) — s will be the dk, caller manages that
    secure_zero(&e, sizeof(e));

    // Encode t^ into ek: ByteEncode12(t^[0..K]) || rho
    memset(key.ek, 0, sizeof(key.ek));
    for (int i = 0; i < K; ++i)
        poly_byte_encode(key.ek + i * N * 12 / 8, t_hat.vec[i], 12);
    memcpy(key.ek + K * N * 12 / 8, rho, 32);

    // Encode s^ into dk: ByteEncode12(s^[0..K])
    memset(key.dk, 0, sizeof(key.dk));
    for (int i = 0; i < K; ++i)
        poly_byte_encode(key.dk + i * N * 12 / 8, s.vec[i], 12);

    // Wipe s coefficients (now serialised into dk)
    secure_zero(&s, sizeof(s));
}

// ---------------------------------------------------------------------------
// K-PKE.Encrypt (FIPS 203 Algorithm 14)
// ---------------------------------------------------------------------------
template<int SecurityLevel>
void k_pke_encrypt(K_PKE_Ciphertext<SecurityLevel> &c,
                   const K_PKE_Key<SecurityLevel>   &key,
                   const uint8_t m[32],
                   const uint8_t r_seed[32]) {
    constexpr int K    = Params<SecurityLevel>::k;
    constexpr int ETA1 = Params<SecurityLevel>::eta1;
    constexpr int ETA2 = Params<SecurityLevel>::eta2;
    constexpr int DU   = Params<SecurityLevel>::du;
    constexpr int DV   = Params<SecurityLevel>::dv;
    constexpr int PRF_BYTES_ETA1 = ETA1 * 64;
    constexpr int PRF_BYTES_ETA2 = ETA2 * 64;

    const uint8_t *rho = key.ek + K * N * 12 / 8;

    // Sample ephemeral r, e1, e2 — all are session-secret; wipe PRF buf each time
    PolyVec<K> r_vec, e1;
    Poly e2 = {};
    uint8_t N_ctr = 0;
    uint8_t prf_buf1[PRF_BYTES_ETA1];
    uint8_t prf_buf2[PRF_BYTES_ETA2];

    for (int i = 0; i < K; ++i) {
        PRF(prf_buf1, PRF_BYTES_ETA1, r_seed, N_ctr++);
        cbd_eta(r_vec.vec[i], prf_buf1, ETA1);
        secure_zero(prf_buf1, PRF_BYTES_ETA1);
    }
    for (int i = 0; i < K; ++i) {
        PRF(prf_buf2, PRF_BYTES_ETA2, r_seed, N_ctr++);
        cbd_eta(e1.vec[i], prf_buf2, ETA2);
        secure_zero(prf_buf2, PRF_BYTES_ETA2);
    }
    PRF(prf_buf2, PRF_BYTES_ETA2, r_seed, N_ctr++);
    cbd_eta(e2, prf_buf2, ETA2);
    secure_zero(prf_buf2, PRF_BYTES_ETA2);

    // NTT-encode ephemeral r
    polyvec_to_ntt(r_vec);

    // Decode t^ from ek (public)
    PolyVec<K> t_hat;
    for (int i = 0; i < K; ++i)
        poly_byte_decode(t_hat.vec[i], key.ek + i * N * 12 / 8, 12);

    // Compute u = NTT^-1(A^T * r^) + e1
    // A^T[i][j] = A[j][i]: sampled with seed (rho || i || j)
    PolyVec<K> u;
    for (int i = 0; i < K; ++i) {
        Poly acc = {};
        for (int j = 0; j < K; ++j) {
            uint8_t xof_seed[34];
            memcpy(xof_seed, rho, 32);
            xof_seed[32] = static_cast<uint8_t>(i);
            xof_seed[33] = static_cast<uint8_t>(j);
            Poly a_ji;
            sample_ntt(a_ji, xof_seed);
            Poly tmp;
            poly_pointwise_mul(tmp, a_ji, r_vec.vec[j]);
            poly_add(acc, acc, tmp);
        }
        poly_from_ntt(acc);
        poly_add(u.vec[i], acc, e1.vec[i]);
    }
    // Wipe e1 (added into u; no longer needed)
    secure_zero(&e1, sizeof(e1));

    // Compute v = NTT^-1(t^T * r^) + e2 + Decompress_1(m)
    Poly v = {};
    {
        Poly acc = {};
        for (int j = 0; j < K; ++j) {
            Poly tmp;
            poly_pointwise_mul(tmp, t_hat.vec[j], r_vec.vec[j]);
            poly_add(acc, acc, tmp);
        }
        poly_from_ntt(acc);
        poly_add(v, acc, e2);
    }
    // Wipe e2 and r (ephemeral, no longer needed)
    secure_zero(&e2, sizeof(e2));
    secure_zero(&r_vec, sizeof(r_vec));

    // Add Decompress_1(m): bit b → b * ⌊q/2⌋
    for (int i = 0; i < N; ++i) {
        int bit = (m[i / 8] >> (i % 8)) & 1;
        int16_t msg_coeff = static_cast<int16_t>(bit * ((Q + 1) / 2));
        int32_t sum = static_cast<int32_t>(v.coeffs[i]) + msg_coeff;
        sum %= Q;
        if (sum < 0) sum += Q;
        v.coeffs[i] = static_cast<int16_t>(sum);
    }

    // Compress and pack u (DU bits per coefficient)
    memset(c.u, 0, sizeof(c.u));
    {
        int bit_pos = 0;
        for (int i = 0; i < K; ++i) {
            for (int j = 0; j < N; ++j) {
                int32_t val = compress_d(u.vec[i].coeffs[j], DU);
                for (int b = 0; b < DU; ++b) {
                    if ((val >> b) & 1)
                        c.u[bit_pos / 8] |= static_cast<uint8_t>(1 << (bit_pos % 8));
                    ++bit_pos;
                }
            }
        }
    }

    // Compress and pack v (DV bits per coefficient)
    memset(c.v, 0, sizeof(c.v));
    {
        int bit_pos = 0;
        for (int j = 0; j < N; ++j) {
            int32_t val = compress_d(v.coeffs[j], DV);
            for (int b = 0; b < DV; ++b) {
                if ((val >> b) & 1)
                    c.v[bit_pos / 8] |= static_cast<uint8_t>(1 << (bit_pos % 8));
                ++bit_pos;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// K-PKE.Decrypt (FIPS 203 Algorithm 15)
// ---------------------------------------------------------------------------
template<int SecurityLevel>
void k_pke_decrypt(uint8_t m[32],
                   const K_PKE_Key<SecurityLevel>        &key,
                   const K_PKE_Ciphertext<SecurityLevel> &c) {
    constexpr int K  = Params<SecurityLevel>::k;
    constexpr int DU = Params<SecurityLevel>::du;
    constexpr int DV = Params<SecurityLevel>::dv;

    // Decompress u from ciphertext
    PolyVec<K> u = {};
    {
        int bit_pos = 0;
        for (int i = 0; i < K; ++i) {
            for (int j = 0; j < N; ++j) {
                int32_t val = 0;
                for (int b = 0; b < DU; ++b) {
                    if ((c.u[bit_pos / 8] >> (bit_pos % 8)) & 1)
                        val |= (1 << b);
                    ++bit_pos;
                }
                u.vec[i].coeffs[j] = static_cast<int16_t>(decompress_d(val, DU));
            }
        }
    }

    // Decompress v from ciphertext
    Poly v = {};
    {
        int bit_pos = 0;
        for (int j = 0; j < N; ++j) {
            int32_t val = 0;
            for (int b = 0; b < DV; ++b) {
                if ((c.v[bit_pos / 8] >> (bit_pos % 8)) & 1)
                    val |= (1 << b);
                ++bit_pos;
            }
            v.coeffs[j] = static_cast<int16_t>(decompress_d(val, DV));
        }
    }

    // Decode s^ from dk (secret)
    PolyVec<K> s_hat = {};
    for (int i = 0; i < K; ++i)
        poly_byte_decode(s_hat.vec[i], key.dk + i * N * 12 / 8, 12);

    // Compute w = v - NTT^-1(s^T * NTT(u))
    polyvec_to_ntt(u);
    Poly acc = {};
    for (int j = 0; j < K; ++j) {
        Poly tmp;
        poly_pointwise_mul(tmp, s_hat.vec[j], u.vec[j]);
        poly_add(acc, acc, tmp);
    }
    poly_from_ntt(acc);

    Poly w;
    poly_sub(w, v, acc);

    // Wipe s_hat and acc (contain secret key material)
    secure_zero(&s_hat, sizeof(s_hat));
    secure_zero(&acc,   sizeof(acc));

    // Compress_1(w): recover 1-bit message
    memset(m, 0, 32);
    for (int i = 0; i < N; ++i) {
        int32_t coeff = w.coeffs[i];
        if (coeff < 0) coeff += Q;
        int32_t bit = compress_d(coeff, 1) & 1;
        m[i / 8] |= static_cast<uint8_t>(bit << (i % 8));
    }
}

// ---------------------------------------------------------------------------
// Explicit template instantiations
// ---------------------------------------------------------------------------
template void k_pke_keygen<512>(K_PKE_Key<512> &, const uint8_t[32]);
template void k_pke_encrypt<512>(K_PKE_Ciphertext<512> &, const K_PKE_Key<512> &, const uint8_t[32], const uint8_t[32]);
template void k_pke_decrypt<512>(uint8_t[32], const K_PKE_Key<512> &, const K_PKE_Ciphertext<512> &);

template void k_pke_keygen<768>(K_PKE_Key<768> &, const uint8_t[32]);
template void k_pke_encrypt<768>(K_PKE_Ciphertext<768> &, const K_PKE_Key<768> &, const uint8_t[32], const uint8_t[32]);
template void k_pke_decrypt<768>(uint8_t[32], const K_PKE_Key<768> &, const K_PKE_Ciphertext<768> &);

template void k_pke_keygen<1024>(K_PKE_Key<1024> &, const uint8_t[32]);
template void k_pke_encrypt<1024>(K_PKE_Ciphertext<1024> &, const K_PKE_Key<1024> &, const uint8_t[32], const uint8_t[32]);
template void k_pke_decrypt<1024>(uint8_t[32], const K_PKE_Key<1024> &, const K_PKE_Ciphertext<1024> &);

} // namespace mlkem
