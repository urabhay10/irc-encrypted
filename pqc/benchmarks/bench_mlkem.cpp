#include <chrono>
#include <cstdio>
#include <cstring>
#include "mlkem.hpp"

using Clock = std::chrono::high_resolution_clock;
using Us    = std::chrono::microseconds;

static long long elapsed_us(Clock::time_point start, Clock::time_point end) {
    return std::chrono::duration_cast<Us>(end - start).count();
}

template<int Level>
static void bench(const char *name, int iterations = 1000) {
    using KP = mlkem::ML_KEM_KeyPair<Level>;
    using CT = mlkem::ML_KEM_Ciphertext<Level>;

    KP kp;
    CT ct;
    uint8_t ss_enc[32], ss_dec[32];

    // Warm-up
    mlkem::ml_kem_keygen(kp);

    // KeyGen
    auto t0 = Clock::now();
    for (int i = 0; i < iterations; ++i)
        mlkem::ml_kem_keygen(kp);
    auto t1 = Clock::now();
    long long keygen_us = elapsed_us(t0, t1) / iterations;

    // Encaps
    t0 = Clock::now();
    for (int i = 0; i < iterations; ++i)
        mlkem::ml_kem_encaps(ss_enc, ct, kp.ek);
    t1 = Clock::now();
    long long encaps_us = elapsed_us(t0, t1) / iterations;

    // Decaps
    mlkem::ml_kem_encaps(ss_enc, ct, kp.ek);
    t0 = Clock::now();
    for (int i = 0; i < iterations; ++i)
        mlkem::ml_kem_decaps(ss_dec, kp, ct);
    t1 = Clock::now();
    long long decaps_us = elapsed_us(t0, t1) / iterations;

    // Verify correctness
    bool ok = (memcmp(ss_enc, ss_dec, 32) == 0);

    printf("%-15s | KeyGen: %4lld µs | Encaps: %4lld µs | Decaps: %4lld µs | %s\n",
           name, keygen_us, encaps_us, decaps_us,
           ok ? "OK" : "MISMATCH!");
}

int main() {
    printf("ML-KEM Performance Benchmark (%d iterations each)\n", 1000);
    printf("%-15s | %-20s | %-20s | %-20s |\n",
           "Parameter Set", "KeyGen", "Encaps", "Decaps");
    printf("%s\n", std::string(80, '-').c_str());

    bench<512> ("ML-KEM-512");
    bench<768> ("ML-KEM-768");
    bench<1024>("ML-KEM-1024");

    return 0;
}
