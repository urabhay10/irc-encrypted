#pragma once

#include <cstdint>
#include <cstring>

namespace mlkem {

// --- SHA-3 / SHAKE primitives ---
// All functions are self-contained and stateless (no global mutable state).
// Thread-safe: each call operates on local KeccakState on the stack.

void sha3_256(uint8_t *out, const uint8_t *in, size_t inlen);
void sha3_512(uint8_t *out, const uint8_t *in, size_t inlen);

// XOF: absorb seed, then squeeze outlen bytes
void shake128(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
void shake256(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);

// Streaming SHAKE-128 state (for SampleNTT rejection sampling)
struct Shake128State {
    uint64_t st[25];
    uint8_t  buf[168];   // rate = 168 bytes for SHAKE-128
    size_t   buf_ptr;
};

void shake128_init(Shake128State &state, const uint8_t *seed, size_t seedlen);
void shake128_squeeze(Shake128State &state, uint8_t *out, size_t outlen);

// --- FIPS 203 named functions ---
// G: SHA3-512
void G(uint8_t out[64], const uint8_t *in, size_t inlen);
// H: SHA3-256
void H(uint8_t out[32], const uint8_t *in, size_t inlen);
// J: SHAKE-256
void J(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen);
// PRF: SHAKE-256(sigma || b, outlen)
void PRF(uint8_t *out, size_t outlen, const uint8_t sigma[32], uint8_t b);

} // namespace mlkem
