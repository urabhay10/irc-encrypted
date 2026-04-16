#include "mlkem.hpp"
#include "symmetric.hpp"
#include "kpke.hpp"
#include "secure_buffer.hpp"
#include <cstring>
#include <stdexcept>

// ---------------------------------------------------------------------------
// Cryptographically Secure Random Number Generator
// ---------------------------------------------------------------------------
// Uses getrandom(2) on Linux (kernel ≥ 3.17, glibc ≥ 2.25).
// Retries on EINTR. Throws on any unrecoverable error.
// Falls back to /dev/urandom on non-Linux POSIX systems.

#if defined(__linux__)
#  include <sys/random.h>
#  include <cerrno>
#  include <cstring>   // strerror

static void csprng_fill(uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t ret = getrandom(buf + done, len - done, 0);
        if (ret < 0) {
            if (errno == EINTR) continue;   // interrupted by signal, retry
            throw std::runtime_error(
                std::string("getrandom() failed: ") + strerror(errno));
        }
        if (ret == 0) {
            throw std::runtime_error("getrandom() returned 0 bytes");
        }
        done += static_cast<size_t>(ret);
    }
}

#else
#  include <cstdio>

static void csprng_fill(uint8_t *buf, size_t len) {
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f)
        throw std::runtime_error("Cannot open /dev/urandom");
    size_t n = fread(buf, 1, len, f);
    fclose(f);
    if (n != len)
        throw std::runtime_error("/dev/urandom: short read");
}
#endif

// ---------------------------------------------------------------------------
// Constant-time helpers (do NOT allow the compiler to turn these into branches)
// ---------------------------------------------------------------------------

// Returns 0 if a[0..len-1] == b[0..len-1], non-zero otherwise.
// Never short-circuits — safe against timing side-channels.
static uint8_t ct_neq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i)
        diff |= a[i] ^ b[i];
    return diff;
}

// Branchless select: returns a if mask==0x00, returns b if mask==0xFF.
static inline uint8_t ct_select(uint8_t a, uint8_t b, uint8_t mask) {
    return static_cast<uint8_t>(a ^ (mask & (a ^ b)));
}

namespace mlkem {

// ---------------------------------------------------------------------------
// ML-KEM.KeyGen (FIPS 203 Algorithm 16)
// ---------------------------------------------------------------------------
template<int SecurityLevel>
void ml_kem_keygen(ML_KEM_KeyPair<SecurityLevel> &kp) {
    constexpr int    K       = Params<SecurityLevel>::k;
    constexpr size_t EK_SIZE = K * N * 12 / 8 + 32;   // encapsulation key bytes
    constexpr size_t S_SIZE  = K * N * 12 / 8;         // encoded secret-key bytes

    // d and z are secret seeds — wrap in SecureBuffer so they are wiped
    // automatically even if an exception is thrown.
    SecureBuffer<32> d, z;
    csprng_fill(d.data(), 32);   // throws on failure
    csprng_fill(z.data(), 32);

    // (ek_pke, dk_pke) ← K-PKE.KeyGen(d)
    K_PKE_Key<SecurityLevel> pke_key;
    k_pke_keygen(pke_key, d.data());
    // d is no longer needed — zeroize now (SecureBuffer dtor also covers it)
    d.zeroize();

    // ek = ek_pke
    memcpy(kp.ek, pke_key.ek, EK_SIZE);

    // H(ek)
    uint8_t h_ek[32];
    H(h_ek, kp.ek, EK_SIZE);

    // dk = dk_pke || ek || H(ek) || z
    memcpy(kp.dk,                          pke_key.dk, S_SIZE);
    memcpy(kp.dk + S_SIZE,                 kp.ek,      EK_SIZE);
    memcpy(kp.dk + S_SIZE + EK_SIZE,       h_ek,       32);
    memcpy(kp.dk + S_SIZE + EK_SIZE + 32,  z.data(),   32);
    z.zeroize();

    // Zeroize the intermediate PKE key material
    mlkem::secure_zero(pke_key.dk, sizeof(pke_key.dk));

    // h_ek is public (it goes into dk as a hash), no need to wipe.
}

// ---------------------------------------------------------------------------
// ML-KEM.Encaps (FIPS 203 Algorithm 17)
// ---------------------------------------------------------------------------
template<int SecurityLevel>
void ml_kem_encaps(uint8_t ss[32],
                   ML_KEM_Ciphertext<SecurityLevel> &c,
                   const uint8_t *ek) {
    constexpr int    K       = Params<SecurityLevel>::k;
    constexpr size_t EK_SIZE = K * N * 12 / 8 + 32;

    // m is the secret ephemeral message — wipe after use
    SecureBuffer<32> m;
    csprng_fill(m.data(), 32);

    // H(ek)
    uint8_t h_ek[32];
    H(h_ek, ek, EK_SIZE);

    // (K_ss, r) = G(m || H(ek))
    uint8_t g_in[64];
    memcpy(g_in,      m.data(), 32);
    memcpy(g_in + 32, h_ek,    32);

    // g_out is secret (contains shared secret K and randomness r)
    SecureBuffer<64> g_out;
    G(g_out.data(), g_in, 64);
    mlkem::secure_zero(g_in, sizeof(g_in));   // contains m — wipe

    const uint8_t *K_ss = g_out.data();
    const uint8_t *r    = g_out.data() + 32;

    // c = K-PKE.Encrypt(ek, m, r)
    K_PKE_Key<SecurityLevel> pke_key;
    memcpy(pke_key.ek, ek, EK_SIZE);
    memset(pke_key.dk, 0, sizeof(pke_key.dk));  // not needed for encrypt

    K_PKE_Ciphertext<SecurityLevel> pke_ct;
    k_pke_encrypt(pke_ct, pke_key, m.data(), r);
    m.zeroize();

    memcpy(c.u, pke_ct.u, sizeof(c.u));
    memcpy(c.v, pke_ct.v, sizeof(c.v));

    // Output shared secret and wipe our copy immediately after
    memcpy(ss, K_ss, 32);
    // g_out zeroized by SecureBuffer dtor
}

// ---------------------------------------------------------------------------
// ML-KEM.Decaps (FIPS 203 Algorithm 18)
// ---------------------------------------------------------------------------
template<int SecurityLevel>
void ml_kem_decaps(uint8_t ss[32],
                   const ML_KEM_KeyPair<SecurityLevel>      &kp,
                   const ML_KEM_Ciphertext<SecurityLevel>   &c) {
    constexpr int    K       = Params<SecurityLevel>::k;
    constexpr size_t EK_SIZE = K * N * 12 / 8 + 32;
    constexpr size_t S_SIZE  = K * N * 12 / 8;
    constexpr size_t CT_SIZE = sizeof(c.u) + sizeof(c.v);

    // Parse dk: [dk_pke | ek | H(ek) | z]
    const uint8_t *s_bytes    = kp.dk;
    const uint8_t *ek_from_dk = kp.dk + S_SIZE;
    const uint8_t *h_ek       = kp.dk + S_SIZE + EK_SIZE;
    const uint8_t *z          = kp.dk + S_SIZE + EK_SIZE + 32;

    // Reconstruct pke_key
    K_PKE_Key<SecurityLevel> pke_key;
    memcpy(pke_key.dk, s_bytes,    S_SIZE);
    memcpy(pke_key.ek, ek_from_dk, EK_SIZE);

    // Copy ciphertext for re-encryption comparison
    K_PKE_Ciphertext<SecurityLevel> pke_ct;
    memcpy(pke_ct.u, c.u, sizeof(c.u));
    memcpy(pke_ct.v, c.v, sizeof(c.v));

    // m' = K-PKE.Decrypt(dk_pke, c) — secret, wipe after use
    SecureBuffer<32> m_prime;
    k_pke_decrypt(m_prime.data(), pke_key, pke_ct);

    // (K', r') = G(m' || H(ek)) — K' and r' are both secret
    uint8_t g_in[64];
    memcpy(g_in,      m_prime.data(), 32);
    memcpy(g_in + 32, h_ek,          32);
    SecureBuffer<64> g_out;
    G(g_out.data(), g_in, 64);
    mlkem::secure_zero(g_in, sizeof(g_in));

    const uint8_t *K_prime = g_out.data();
    const uint8_t *r_prime = g_out.data() + 32;

    // c' = K-PKE.Encrypt(ek, m', r') — re-encrypt to check consistency
    K_PKE_Ciphertext<SecurityLevel> pke_ct2;
    k_pke_encrypt(pke_ct2, pke_key, m_prime.data(), r_prime);
    m_prime.zeroize();

    // Constant-time ciphertext comparison: c == c' ?
    uint8_t diff = 0;
    diff |= ct_neq(c.u, pke_ct2.u, sizeof(c.u));
    diff |= ct_neq(c.v, pke_ct2.v, sizeof(c.v));
    // diff == 0  →  match  → mask = 0x00 → select K_prime
    // diff != 0  →  reject → mask = 0xFF → select K_reject
    uint8_t mask = static_cast<uint8_t>(-(static_cast<int16_t>(diff != 0)));

    // Implicit rejection: K_reject = J(z || c)   (all on the stack)
    uint8_t j_in[32 + CT_SIZE];
    memcpy(j_in,               z,    32);
    memcpy(j_in + 32,          c.u,  sizeof(c.u));
    memcpy(j_in + 32 + sizeof(c.u), c.v, sizeof(c.v));
    uint8_t K_reject[32];
    J(K_reject, 32, j_in, sizeof(j_in));
    mlkem::secure_zero(j_in, sizeof(j_in));

    // Constant-time select: no branch on secret data
    for (int i = 0; i < 32; ++i)
        ss[i] = ct_select(K_prime[i], K_reject[i], mask);

    // Wipe intermediate secrets from the stack
    mlkem::secure_zero(K_reject, 32);
    // g_out (contains K_prime and r_prime) wiped by SecureBuffer dtor
    // pke_key.dk contains s — wipe it
    mlkem::secure_zero(pke_key.dk, sizeof(pke_key.dk));
}

// ---------------------------------------------------------------------------
// Explicit template instantiations
// ---------------------------------------------------------------------------
template void ml_kem_keygen<512>(ML_KEM_KeyPair<512> &);
template void ml_kem_encaps<512>(uint8_t[32], ML_KEM_Ciphertext<512> &, const uint8_t *);
template void ml_kem_decaps<512>(uint8_t[32], const ML_KEM_KeyPair<512> &, const ML_KEM_Ciphertext<512> &);

template void ml_kem_keygen<768>(ML_KEM_KeyPair<768> &);
template void ml_kem_encaps<768>(uint8_t[32], ML_KEM_Ciphertext<768> &, const uint8_t *);
template void ml_kem_decaps<768>(uint8_t[32], const ML_KEM_KeyPair<768> &, const ML_KEM_Ciphertext<768> &);

template void ml_kem_keygen<1024>(ML_KEM_KeyPair<1024> &);
template void ml_kem_encaps<1024>(uint8_t[32], ML_KEM_Ciphertext<1024> &, const uint8_t *);
template void ml_kem_decaps<1024>(uint8_t[32], const ML_KEM_KeyPair<1024> &, const ML_KEM_Ciphertext<1024> &);

} // namespace mlkem
