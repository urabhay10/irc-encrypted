# Project Structure and Implementation Guide

## What this repository does

This repository provides a C++20 implementation of **ML-KEM (FIPS 203)** for all three parameter sets:

- **ML-KEM-512**
- **ML-KEM-768**
- **ML-KEM-1024**

It also includes:

- an object-style ML-KEM-768 wrapper (`MLKEM768`)
- an AEAD layer (`HKDF-SHA256` + `AES-256-GCM`) built on OpenSSL
- CLI programs and an interactive demo
- unit tests and KAT-style checks
- optional benchmark and AVX2-accelerated NTT path

---

## Build system and targets

Build is managed with `CMakeLists.txt` and produces a static library plus optional executables/tests.

| Item | Purpose |
|---|---|
| `mlkem` (static lib) | Core crypto implementation in `src/*.cpp` |
| `mlkem_avx2` (static lib) | AVX2 NTT translation unit; linked into `mlkem` |
| `demo` | End-to-end interactive flow (KEM + HKDF + AES-GCM) |
| `kyber_sender` / `kyber_receiver` | Hex-based CLI examples for encaps/decaps |
| `bench_mlkem` | Optional microbenchmark for KeyGen/Encaps/Decaps |
| `test_*` binaries | Optional GoogleTest suite |

### CMake options

| Option | Default | Effect |
|---|---|---|
| `BUILD_TESTS` | `OFF` | Builds and runs unit/KAT tests |
| `BUILD_BENCHMARKS` | `OFF` | Builds benchmark executable |
| `ENABLE_SANITIZERS` | `OFF` | Adds ASan + UBSan flags |
| `ENABLE_AVX2` | `ON` | Builds AVX2 NTT object and enables dispatch macro |

### External dependency

- **OpenSSL 3.0+** is required (`find_package(OpenSSL 3.0 REQUIRED)`) because AEAD/HKDF code is always part of the library build.

---

## Repository layout

```text
pqc/
├── CMakeLists.txt
├── README.md
├── PROJECT_STRUCTURE.md
├── include/mlkem/
├── src/
├── tests/
├── apps/
├── benchmarks/
├── ntt_ref.c
└── zetas.txt
```

### Top-level non-directory files

| File | Role |
|---|---|
| `CMakeLists.txt` | Build graph, options, targets, install rules |
| `README.md` | Quick project overview and build/run instructions |
| `PROJECT_STRUCTURE.md` | Detailed architecture and file-by-file explanation |
| `ntt_ref.c` | Reference/auxiliary NTT-related C source |
| `zetas.txt` | Zeta constants reference data |

---

## Public API headers (`include/mlkem/`)

| File | Main responsibility |
|---|---|
| `params.hpp` | Shared constants (`N`, `Q`) and `Params<512/768/1024>` |
| `field.hpp` | Finite-field arithmetic mod `q=3329`, Montgomery helpers |
| `ntt.hpp` | Scalar NTT API (`ntt`, `ntt_inv`, `basemul`, `zetas`) |
| `ntt_avx2.hpp` | AVX2 NTT entry points + CPU feature dispatch helpers |
| `poly.hpp` | `Poly` type and polynomial arithmetic/NTT transforms |
| `polyvec.hpp` | `PolyVec<K>` template and vectorized polynomial ops |
| `cbd.hpp` | CBD sampling API (`cbd_eta`, templated `cbd<Eta>`) |
| `sampling.hpp` | Rejection sampling for `SampleNTT` |
| `compress.hpp` | Bit-width compression/decompression utilities |
| `serialize.hpp` | Byte encode/decode for polynomials and message packing |
| `symmetric.hpp` | SHA3/SHAKE primitives and FIPS helper functions (`G/H/J/PRF`) |
| `kpke.hpp` | Inner K-PKE key/ciphertext types and keygen/encrypt/decrypt |
| `mlkem.hpp` | Top-level ML-KEM key/ciphertext types and keygen/encaps/decaps |
| `mlkem768.hpp` | Class-based façade (`MLKEM768`) and concrete byte-container structs |
| `secure_buffer.hpp` | Auto-zeroing secret buffer (`SecureBuffer<N>`) + `secure_zero` |
| `aead.hpp` | HKDF-SHA256 and AES-256-GCM API (`AEADResult`, encrypt/decrypt) |

---

## Source implementation map (`src/`)

| File | Implements |
|---|---|
| `field.cpp` | Modular add/sub/mul, Montgomery reduce/mul, domain conversions |
| `ntt.cpp` | Scalar forward/inverse NTT, base multiplication, zeta table |
| `ntt_avx2.cpp` | AVX2 forward NTT path, CPU detection, dispatch wrappers |
| `poly.cpp` | Polynomial arithmetic and NTT wrapper functions |
| `polyvec.cpp` | Explicit template instantiations for K = 2/3/4 operations |
| `cbd.cpp` | Centered binomial sampling implementation |
| `sampling.cpp` | `SampleNTT` using SHAKE-128 rejection sampling |
| `compress.cpp` | Compression/decompression formulas used by ciphertext packing |
| `serialize.cpp` | Bit-level coefficient/message encode/decode helpers |
| `symmetric.cpp` | Self-contained Keccak-f[1600], SHA3, SHAKE, streaming SHAKE-128 |
| `kpke.cpp` | FIPS 203 Algorithms 13–15 (K-PKE) and template instantiations |
| `mlkem.cpp` | FIPS 203 Algorithms 16–18 (ML-KEM), CSPRNG use, implicit rejection |
| `aead.cpp` | OpenSSL-backed HKDF and AES-256-GCM implementation |
| `demo.cpp` | Interactive end-to-end user demo |

---

## Applications (`apps/`) and benchmark (`benchmarks/`)

| File | What it does |
|---|---|
| `apps/kyber_sender.cpp` | Reads recipient public key hex, runs encapsulation, prints shared secret + ciphertext hex |
| `apps/kyber_receiver.cpp` | Generates keypair, prints public key hex, reads ciphertext hex, decapsulates secret |
| `benchmarks/bench_mlkem.cpp` | Measures per-operation latency for 512/768/1024 parameter sets |

---

## Tests (`tests/`)

The suite covers arithmetic, transforms, serialization, protocol flows, AVX2 behavior, secure buffer behavior, and AEAD behavior.

| Test file | Coverage focus |
|---|---|
| `test_field.cpp` | Field arithmetic and Montgomery round-trip |
| `test_ntt.cpp` | Forward/inverse scalar NTT consistency |
| `test_ntt_avx2.cpp` | AVX2 path correctness vs scalar and dispatch safety |
| `test_poly.cpp` | Polynomial operations and NTT round-trip |
| `test_compress.cpp` | Compression/decompression properties |
| `test_serialize.cpp` | Encode/decode symmetry |
| `test_kpke.cpp` | K-PKE encrypt/decrypt round-trip |
| `test_mlkem.cpp` | ML-KEM keygen/encaps/decaps + tamper rejection |
| `test_mlkem768.cpp` | Wrapper-level behavior, size checks, tamper handling |
| `test_secure_buffer.cpp` | Zeroization/move semantics and memory behavior |
| `test_aead.cpp` | HKDF properties, AES-GCM integrity/authentication failures |
| `test_kat.cpp` | Cross-parameter-set protocol checks + SHA-3 vector checks |

---

## Cryptographic flow: how components connect

### 1. Key generation (`ml_kem_keygen`)

1. Generate random seeds (`d`, `z`) with OS CSPRNG.
2. Run `k_pke_keygen` to get inner key material.
3. Form public key `ek`.
4. Form secret key blob `dk = dk_pke || ek || H(ek) || z`.

### 2. Encapsulation (`ml_kem_encaps`)

1. Generate random ephemeral message `m`.
2. Compute `H(ek)`.
3. Derive `(K, r)` from `G(m || H(ek))`.
4. Encrypt `m` with `k_pke_encrypt(ek, m, r)` to produce ciphertext.
5. Output shared secret `K`.

### 3. Decapsulation (`ml_kem_decaps`)

1. Parse `dk` fields (`dk_pke`, `ek`, `H(ek)`, `z`).
2. Decrypt ciphertext with `k_pke_decrypt` to recover `m'`.
3. Recompute `(K', r') = G(m' || H(ek))`.
4. Re-encrypt and constant-time compare `c` vs `c'`.
5. If match: output `K'`; if mismatch: output rejection key `J(z || c)` (implicit rejection).

### 4. Optional symmetric channel

1. Derive session key from shared secret using `hkdf_sha256`.
2. Encrypt/decrypt payload with `aes256gcm_encrypt` / `aes256gcm_decrypt`.

---

## Security-relevant implementation notes

- Secret-bearing buffers use `SecureBuffer` and explicit zeroization in key paths.
- Decapsulation uses branchless constant-time helper functions (`ct_neq`, `ct_select`) for implicit rejection.
- CSPRNG uses `getrandom(2)` on Linux and `/dev/urandom` fallback on other POSIX targets.
- AVX2 is runtime-gated by CPU feature detection; scalar path remains available.

---

## Practical usage summary

- Use low-level templated API in `mlkem.hpp` for direct integration.
- Use `MLKEM768` in `mlkem768.hpp` if you want a simpler class-style interface.
- Use `aead.hpp` only when you want encrypted payload transport after key agreement.
- Use `demo`/`apps` as executable examples of expected data flow.
