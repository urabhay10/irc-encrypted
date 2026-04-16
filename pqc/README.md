# Kyber ML-KEM Messaging Stack

**FIPS 203 Compliant · MIT License · C++20**

A high-performance C++20 implementation of the ML-KEM-768 (FIPS 203) post-quantum key encapsulation mechanism, designed for secure messaging.

---

## Overview

ML-KEM (Module-Lattice-Based Key Encapsulation Mechanism) is standardized by NIST in FIPS 203. It supersedes the original "Kyber" algorithm and provides quantum-resistant cryptography at the AES-192 equivalent security level (ML-KEM-768).

This library implements:

- **All three parameter sets**: ML-KEM-512 (AES-128), ML-KEM-768 (AES-192), ML-KEM-1024 (AES-256)
- **Complete inner K-PKE**: Key generation, encryption, and decryption (Algorithms 13–15 of FIPS 203)
- **Full ML-KEM KEM**: KeyGen, Encaps, Decaps with Fujisaki-Okamoto transform (Algorithms 16–18)
- **Implicit rejection**: CCA-secure decapsulation with constant-time comparison

---

## Repository Structure

```
kyber/
├── apps/                   # CLI applications (sender, receiver)
│   ├── kyber_sender.cpp    # Alice: encapsulates a shared secret
│   └── kyber_receiver.cpp  # Bob: decapsulates to recover secret
├── benchmarks/             # Performance measurement suite
│   └── bench_mlkem.cpp     # KeyGen / Encaps / Decaps latency
├── include/mlkem/          # Public API headers
│   ├── params.hpp          # Compile-time parameter sets (512/768/1024)
│   ├── field.hpp           # Zq arithmetic (mod 3329), Montgomery/Barrett
│   ├── ntt.hpp             # NTT forward/inverse + basemul
│   ├── poly.hpp            # Polynomial type (256 coefficients)
│   ├── polyvec.hpp         # Vector of polynomials (k elements)
│   ├── cbd.hpp             # Centered Binomial Distribution sampling
│   ├── sampling.hpp        # SampleNTT (SHAKE-128 rejection sampling)
│   ├── compress.hpp        # Compress / Decompress (FIPS 203 §4.2)
│   ├── serialize.hpp       # ByteEncode / ByteDecode
│   ├── symmetric.hpp       # SHA3-256/512, SHAKE-128/256 wrappers (G, H, J, PRF)
│   ├── kpke.hpp            # Inner K-PKE (CPA-secure)
│   └── mlkem.hpp           # Top-level ML-KEM (CCA-secure KEM)
├── src/                    # Implementation files
│   ├── field.cpp
│   ├── ntt.cpp
│   ├── poly.cpp
│   ├── polyvec.cpp
│   ├── cbd.cpp
│   ├── sampling.cpp
│   ├── compress.cpp
│   ├── serialize.cpp
│   ├── symmetric.cpp       # Self-contained Keccak/SHA-3 (no external deps)
│   ├── kpke.cpp
│   ├── mlkem.cpp           # Uses getrandom(2) / /dev/urandom CSPRNG
│   └── demo.cpp            # Interactive demo
├── tests/                  # Unit test suite (Google Test)
│   ├── test_field.cpp
│   ├── test_ntt.cpp
│   ├── test_poly.cpp
│   ├── test_compress.cpp
│   ├── test_serialize.cpp
│   ├── test_kpke.cpp
│   ├── test_mlkem.cpp
│   └── test_kat.cpp        # KAT: all param sets + SHA-3 NIST vectors
├── CMakeLists.txt
└── README.md
```

---

## Prerequisites

| Tool | Version |
|---|---|
| C++ Compiler | GCC 11+ or Clang 13+ (C++20 required) |
| CMake | 3.14 or later |
| Build tool | Make, Ninja, or equivalent |

> **No external cryptographic dependencies.** The SHA-3 / SHAKE implementation is self-contained in `src/symmetric.cpp`.

---

## Building from Source

```bash
git clone https://github.com/your-org/kyber.git
cd kyber

# Standard build (library + demo + CLI apps)
mkdir build && cd build
cmake ..
make -j$(nproc)

# Build with tests
cmake .. -DBUILD_TESTS=ON
make -j$(nproc)
ctest --output-on-failure

# Build with benchmarks
cmake .. -DBUILD_BENCHMARKS=ON
make -j$(nproc)
./bench_mlkem

# Build with sanitizers (for debugging)
cmake .. -DBUILD_TESTS=ON -DENABLE_SANITIZERS=ON
make -j$(nproc)
ctest --output-on-failure
```

---

## Running the Demo

```bash
./demo
```

Expected output:
```
=== ML-KEM Message Sending Simulation ===

Who is the sender? Alice
Who is the receiver? Bob

[1] Bob is generating ML-KEM-768 keypair...
    Bob's Public Key (ek) (1184 bytes): f75424c5...
    Bob publishes the public key.

Alice, enter the message you want to send to Bob:
> PQC is here

[2] Alice encapsulates a shared secret using Bob's public key...
    Alice's Shared Secret (ss) (32 bytes): ...
[3] Alice encrypts the message using the shared secret...
[4] Bob receives the ML-KEM ciphertext and decapsulates it...
    SUCCESS: Shared secrets match!
[5] Bob decrypts the message using the shared secret...

=== RESULTS ===
Bob read the message: "PQC is here"
```

---

## Performance (Typical, unoptimized debug build)

| Operation | ML-KEM-512 | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|---|
| KeyGen | ~270 µs | ~393 µs | ~581 µs |
| Encaps | ~263 µs | ~421 µs | ~648 µs |
| Decaps | ~386 µs | ~651 µs | ~1004 µs |

> Measured on a typical Linux x86-64 machine. A release build with `-O3 -march=native` will be significantly faster.

---

## Security Architecture

### What this implementation provides

- **FIPS 203 compliance**: Follows the NTT domain conventions, zeta table, and algorithm numbering exactly.
- **OS CSPRNG**: Uses `getrandom(2)` on Linux for all secret randomness (`d`, `z`, `m`).
- **CCA security**: Full Fujisaki-Okamoto transform with implicit rejection.
- **Constant-time decapsulation**: Ciphertext comparison uses `ct_neq()` (bitwise OR, no early exit), and secret selection uses `ct_select()` (no branch on secret data).
- **No heap allocation in crypto paths**: All buffers are stack-allocated with `constexpr`-sized arrays.
- **Thread-safe**: No global mutable state in any crypto primitive (the old global SHAKE-128 state has been removed).
- **Self-contained SHA-3**: The Keccak permutation is implemented inline — verified against SHA3-256/SHA3-512 NIST test vectors.

### What this implementation does NOT (yet) provide

- AVX2/NEON hardware acceleration
- FIPS certification
- Side-channel resistance beyond constant-time select/compare (timing attacks from cache may still apply)
- TLS/network integration

---

## Test Suite

| Test | Coverage |
|---|---|
| `test_field` | Barrett/Montgomery reduction, add/sub/mul mod q |
| `test_ntt` | NTT(NTT⁻¹(f)) == f round-trip |
| `test_poly` | Polynomial add/sub, NTT domain multiply |
| `test_compress` | Compress/Decompress round-trip for all bit widths |
| `test_serialize` | ByteEncode(ByteDecode(x)) == x |
| `test_kpke` | K-PKE encrypt → decrypt recovers message |
| `test_mlkem` | Full KeyGen → Encaps → Decaps; implicit rejection on tamper |
| `test_kat` | KAT: all 3 param sets (K-PKE + ML-KEM), SHA3-256/512 NIST vectors, implicit rejection |

---

## License

MIT License. See [LICENSE](LICENSE) for details.

---

## References

- [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) — ML-KEM Standard
- [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/ipd) — Migration Guidance
- [CRYSTALS-Kyber](https://pq-crystals.org/kyber/) — Original specification
