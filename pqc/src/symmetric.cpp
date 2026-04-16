#include "symmetric.hpp"
#include <cstring>

// Self-contained Keccak-f[1600] / SHA-3 / SHAKE implementation.
// No global mutable state — all functions are thread-safe.
// Reference: NIST FIPS 202

namespace mlkem {

// ---------------------------------------------------------------------------
// Keccak-f[1600] permutation (24 rounds)
// ---------------------------------------------------------------------------

static const uint64_t kRoundConstants[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL,
    0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL,
    0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL,
    0x0000000080000001ULL, 0x8000000080008008ULL
};

static const int kRotOffsets[24] = {
     1,  3,  6, 10, 15, 21, 28, 36, 45, 55,
     2, 14, 27, 41, 56,  8, 25, 43, 62, 18,
    39, 61, 20, 44
};

static const int kPiLane[24] = {
    10,  7, 11, 17, 18,  3,  5, 16,  8, 21,
    24,  4, 15, 23, 19, 13, 12,  2, 20, 14,
    22,  9,  6,  1
};

static inline uint64_t rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

static void keccakf1600(uint64_t st[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t bc[5], t;

        // Theta
        for (int i = 0; i < 5; ++i)
            bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20];
        for (int i = 0; i < 5; ++i) {
            t = bc[(i+4)%5] ^ rotl64(bc[(i+1)%5], 1);
            for (int j = 0; j < 25; j += 5)
                st[j+i] ^= t;
        }

        // Rho + Pi
        t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = kPiLane[i];
            bc[0] = st[j];
            st[j] = rotl64(t, kRotOffsets[i]);
            t = bc[0];
        }

        // Chi
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) bc[i] = st[j+i];
            for (int i = 0; i < 5; ++i)
                st[j+i] ^= (~bc[(i+1)%5]) & bc[(i+2)%5];
        }

        // Iota
        st[0] ^= kRoundConstants[round];
    }
}

// ---------------------------------------------------------------------------
// Generic Keccak sponge (one-shot absorb + squeeze)
// ---------------------------------------------------------------------------

// rate_bytes: 136 for SHA3-256/SHAKE256, 72 for SHA3-512, 168 for SHAKE128
// delim: 0x06 for SHA-3, 0x1F for SHAKE
static void keccak_hash(uint8_t *out, size_t outlen,
                        const uint8_t *in, size_t inlen,
                        size_t rate_bytes, uint8_t delim) {
    uint64_t st[25];
    memset(st, 0, sizeof(st));

    // Absorb full blocks
    while (inlen >= rate_bytes) {
        for (size_t i = 0; i < rate_bytes / 8; ++i) {
            uint64_t w = 0;
            for (int j = 0; j < 8; ++j)
                w |= (uint64_t)in[i*8+j] << (8*j);
            st[i] ^= w;
        }
        keccakf1600(st);
        in     += rate_bytes;
        inlen  -= rate_bytes;
    }

    // Absorb final partial block + padding
    uint8_t last[200] = {};
    memcpy(last, in, inlen);
    last[inlen]           = delim;
    last[rate_bytes - 1] |= 0x80;
    for (size_t i = 0; i < rate_bytes / 8; ++i) {
        uint64_t w = 0;
        for (int j = 0; j < 8; ++j)
            w |= (uint64_t)last[i*8+j] << (8*j);
        st[i] ^= w;
    }
    keccakf1600(st);

    // Squeeze
    size_t squeezed = 0;
    while (squeezed < outlen) {
        // Extract current block
        size_t take = rate_bytes;
        if (take > outlen - squeezed) take = outlen - squeezed;
        for (size_t i = 0; i < take; ++i) {
            out[squeezed + i] = (uint8_t)(st[i/8] >> (8*(i%8)));
        }
        squeezed += take;
        if (squeezed < outlen) {
            keccakf1600(st);
        }
    }
}

// ---------------------------------------------------------------------------
// Public API — one-shot
// ---------------------------------------------------------------------------

void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen) {
    keccak_hash(out, 32, in, inlen, 136, 0x06);
}

void sha3_512(uint8_t *out, const uint8_t *in, size_t inlen) {
    keccak_hash(out, 64, in, inlen, 72, 0x06);
}

void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    keccak_hash(out, outlen, in, inlen, 168, 0x1F);
}

void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    keccak_hash(out, outlen, in, inlen, 136, 0x1F);
}

// ---------------------------------------------------------------------------
// Streaming SHAKE-128 (for SampleNTT rejection sampling)
// State lives on the caller's stack — fully thread-safe, no global state.
// ---------------------------------------------------------------------------

void shake128_init(Shake128State &state, const uint8_t *seed, size_t seedlen) {
    constexpr size_t RATE = 168;

    memset(state.st, 0, sizeof(state.st));
    memset(state.buf, 0, RATE);
    state.buf_ptr = RATE; // signal: output buffer is empty, need to squeeze

    // Absorb + finalize the seed (one-shot absorb since seed is always < rate)
    uint8_t last[168] = {};
    if (seedlen > RATE) seedlen = RATE;  // clamp (seed is always 34 bytes)
    memcpy(last, seed, seedlen);
    last[seedlen]     = 0x1F;           // SHAKE domain separator
    last[RATE - 1]   |= 0x80;           // multi-rate padding
    for (size_t i = 0; i < RATE / 8; ++i) {
        uint64_t w = 0;
        for (int j = 0; j < 8; ++j)
            w |= (uint64_t)last[i*8+j] << (8*j);
        state.st[i] ^= w;
    }
    keccakf1600(state.st);

    // Extract the first output block into buf
    for (size_t i = 0; i < RATE; ++i)
        state.buf[i] = (uint8_t)(state.st[i/8] >> (8*(i%8)));
    state.buf_ptr = 0;
}

void shake128_squeeze(Shake128State &state, uint8_t *out, size_t outlen) {
    constexpr size_t RATE = 168;
    size_t done = 0;
    while (done < outlen) {
        if (state.buf_ptr >= RATE) {
            // Squeeze another block
            keccakf1600(state.st);
            for (size_t i = 0; i < RATE; ++i)
                state.buf[i] = (uint8_t)(state.st[i/8] >> (8*(i%8)));
            state.buf_ptr = 0;
        }
        size_t take = RATE - state.buf_ptr;
        if (take > outlen - done) take = outlen - done;
        memcpy(out + done, state.buf + state.buf_ptr, take);
        state.buf_ptr += take;
        done          += take;
    }
}

// ---------------------------------------------------------------------------
// FIPS 203 named functions
// ---------------------------------------------------------------------------

void G(uint8_t out[64], const uint8_t *in, size_t inlen) {
    sha3_512(out, in, inlen);
}

void H(uint8_t out[32], const uint8_t *in, size_t inlen) {
    sha3_256(out, in, inlen);
}

void J(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    shake256(out, outlen, in, inlen);
}

// PRF: SHAKE-256(sigma || b, outlen) — used for CBD sampling
void PRF(uint8_t *out, size_t outlen, const uint8_t sigma[32], uint8_t b) {
    uint8_t in[33];
    memcpy(in, sigma, 32);
    in[32] = b;
    shake256(out, outlen, in, 33);
}

} // namespace mlkem
