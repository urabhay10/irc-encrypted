// Benchmark: this repo's ML-KEM vs OpenSSL RSA-OAEP key transport.
// Both transport a fresh 32-byte secret; every operation is timed individually
// with CLOCK_MONOTONIC_RAW in the same process layout, one algorithm per process.
//
// usage: bench_pqc_vs_rsa <alg> <op_iters> <keygen_iters>
//   alg: mlkem512 | mlkem768 | mlkem1024 | rsa2048 | rsa3072 | rsa7680 | rsa15360 | aes256gcm
//   sizes: end-to-end time per message (sender + receiver) across message sizes
//   aes256gcm (repo AEAD layer): keygen = HKDF-SHA256 session-key derivation,
//             encaps = encrypt 256-byte message, decaps = decrypt + verify tag
// output: CSV rows  alg,op,n,min_us,median_us,mean_us,p95_us,max_us,stdev_us
//         plus      alg,meta,key=value...

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>
#include <ctime>
#include <sys/resource.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include "mlkem.hpp"
#include "aead.hpp"

static double now_us() {
    timespec ts; clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static void report(const char *alg, const char *op, std::vector<double> v) {
    std::sort(v.begin(), v.end());
    double sum = 0; for (double x : v) sum += x;
    double mean = sum / v.size(), var = 0;
    for (double x : v) var += (x - mean) * (x - mean);
    double sd = v.size() > 1 ? std::sqrt(var / (v.size() - 1)) : 0;
    auto pct = [&](double p) { return v[std::min(v.size() - 1, (size_t)(p * (v.size() - 1) + 0.5))]; };
    printf("%s,%s,%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n",
           alg, op, v.size(), v.front(), pct(0.5), mean, pct(0.95), v.back(), sd);
}

static std::vector<double> run(int n, const std::function<void()> &f) {
    std::vector<double> t; t.reserve(n);
    for (int i = 0; i < n; ++i) { double a = now_us(); f(); t.push_back(now_us() - a); }
    return t;
}

template <int L>
static void bench_mlkem(const char *alg, int iters, int kg_iters) {
    using S = mlkem::ML_KEM_Sizes<L>;
    mlkem::ML_KEM_KeyPair<L> kp; mlkem::ML_KEM_Ciphertext<L> ct;
    uint8_t ss_e[32], ss_d[32];
    for (int i = 0; i < 20; ++i) { mlkem::ml_kem_keygen(kp); mlkem::ml_kem_encaps(ss_e, ct, kp.ek); mlkem::ml_kem_decaps(ss_d, kp, ct); }

    report(alg, "keygen", run(kg_iters, [&] { mlkem::ml_kem_keygen(kp); }));
    report(alg, "encaps", run(iters, [&] { mlkem::ml_kem_encaps(ss_e, ct, kp.ek); }));
    report(alg, "decaps", run(iters, [&] { mlkem::ml_kem_decaps(ss_d, kp, ct); }));

    int bad = 0;                                             // correctness, untimed
    for (int i = 0; i < 200; ++i) {
        mlkem::ml_kem_encaps(ss_e, ct, kp.ek); mlkem::ml_kem_decaps(ss_d, kp, ct);
        bad += memcmp(ss_e, ss_d, 32) != 0;
    }
    printf("%s,meta,pk_bytes=%zu,sk_bytes=%zu,ct_bytes=%zu,mismatches=%d/200\n",
           alg, S::ek_bytes, S::dk_bytes, S::ct_bytes, bad);
}

static void ossl(int ok, const char *what) { if (ok <= 0) throw std::runtime_error(what); }

static EVP_PKEY *rsa_keygen(int bits) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    EVP_PKEY *k = nullptr;
    ossl(c != nullptr, "ctx"); ossl(EVP_PKEY_keygen_init(c), "kg init");
    ossl(EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits), "bits");    // e = 65537 (default)
    ossl(EVP_PKEY_keygen(c, &k), "keygen");
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY_CTX *oaep_ctx(EVP_PKEY *k, bool enc) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, nullptr);
    ossl(enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c), "init");
    ossl(EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING), "pad");
    ossl(EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()), "md");
    ossl(EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()), "mgf");
    return c;
}

static void bench_rsa(const char *alg, int bits, int iters, int kg_iters) {
    std::vector<double> kg; EVP_PKEY *k = nullptr;
    for (int i = 0; i < kg_iters; ++i) {
        double a = now_us(); EVP_PKEY *t = rsa_keygen(bits); kg.push_back(now_us() - a);
        if (k) EVP_PKEY_free(k);
        k = t;
    }
    EVP_PKEY_CTX *ec = oaep_ctx(k, true), *dc = oaep_ctx(k, false);
    std::vector<uint8_t> ct(bits / 8), pt(bits / 8);
    uint8_t secret[32];
    size_t ctlen = 0, ptlen = 0;
    // "encaps": fresh 32-byte secret + OAEP-encrypt   |   "decaps": OAEP-decrypt
    auto enc = [&] { ossl(RAND_bytes(secret, 32), "rand"); ctlen = ct.size();
                     ossl(EVP_PKEY_encrypt(ec, ct.data(), &ctlen, secret, 32), "enc"); };
    auto dec = [&] { ptlen = pt.size(); ossl(EVP_PKEY_decrypt(dc, pt.data(), &ptlen, ct.data(), ctlen), "dec"); };
    for (int i = 0; i < std::min(20, iters); ++i) { enc(); dec(); }

    report(alg, "keygen", kg);
    report(alg, "encaps", run(iters, enc));
    report(alg, "decaps", run(iters, dec));

    int bad = 0, checks = std::min(200, iters);
    for (int i = 0; i < checks; ++i) { enc(); dec(); bad += !(ptlen == 32 && memcmp(pt.data(), secret, 32) == 0); }
    int pk = i2d_PUBKEY(k, nullptr), sk = i2d_PrivateKey(k, nullptr);
    printf("%s,meta,pk_bytes=%d,sk_bytes=%d,ct_bytes=%zu,mismatches=%d/%d\n", alg, pk, sk, ctlen, bad, checks);
    EVP_PKEY_CTX_free(ec); EVP_PKEY_CTX_free(dc); EVP_PKEY_free(k);
}

static void bench_aes(const char *alg, int iters, int kg_iters) {
    uint8_t ss[32]; ossl(RAND_bytes(ss, 32), "rand");
    std::vector<uint8_t> msg(256); ossl(RAND_bytes(msg.data(), 256), "rand");
    auto key = mlkem::hkdf_sha256(ss, 32, "quantum-irc-v1");
    mlkem::AEADResult r = mlkem::aes256gcm_encrypt(key, msg.data(), msg.size());
    std::vector<uint8_t> out;
    for (int i = 0; i < 20; ++i) { auto k = mlkem::hkdf_sha256(ss, 32, "quantum-irc-v1"); r = mlkem::aes256gcm_encrypt(key, msg.data(), msg.size());
                                   out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce); }
    report(alg, "keygen", run(kg_iters, [&] { auto k = mlkem::hkdf_sha256(ss, 32, "quantum-irc-v1"); }));
    report(alg, "encaps", run(iters, [&] { r = mlkem::aes256gcm_encrypt(key, msg.data(), msg.size()); }));
    report(alg, "decaps", run(iters, [&] { out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce); }));
    int bad = 0, checks = std::min(200, iters);
    for (int i = 0; i < checks; ++i) {
        r = mlkem::aes256gcm_encrypt(key, msg.data(), msg.size());
        out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce);
        bad += out != msg;
    }
    printf("%s,meta,pk_bytes=n/a,sk_bytes=32,ct_bytes=%zu,mismatches=%d/%d\n", alg,
           r.ciphertext.size() + r.tag.size() + r.nonce.size(), bad, checks);
}

static double median_of(std::vector<double> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; }

// One message of L bytes, sender + receiver, keys already generated (keygen excluded).
static void bench_sizes() {
    const size_t sizes[] = {16, 64, 256, 1024, 4096, 16384, 65536, 262144, 1048576};
    mlkem::ML_KEM_KeyPair<768> kp; mlkem::ml_kem_keygen(kp);
    mlkem::ML_KEM_Ciphertext<768> kct; uint8_t ss_e[32], ss_d[32];
    EVP_PKEY *rk[3] = {rsa_keygen(2048), rsa_keygen(3072), rsa_keygen(7680)};
    const char *rn[3] = {"rsa2048+aes", "rsa3072+aes", "rsa7680+aes"};
    printf("size,scheme,n,median_us\n");
    for (size_t L : sizes) {
        std::vector<uint8_t> msg(L); ossl(RAND_bytes(msg.data(), (int)L), "rand");
        int n = (int)std::max<size_t>(10, std::min<size_t>(2000, 4000000 / (L + 256)));
        std::vector<uint8_t> out;
        auto aes_rt = [&](const mlkem::SecureBuffer<32> &key) {
            auto r = mlkem::aes256gcm_encrypt(key, msg.data(), L);
            out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce);
        };
        uint8_t ss[32]; ossl(RAND_bytes(ss, 32), "rand");
        auto fixed = mlkem::hkdf_sha256(ss, 32, "quantum-irc-v1");
        for (int i = 0; i < 5; ++i) aes_rt(fixed);
        printf("%zu,aes256gcm,%d,%.3f\n", L, n, median_of(run(n, [&] { aes_rt(fixed); })));
        if (out != msg) throw std::runtime_error("aes mismatch");

        auto mk = [&] {
            mlkem::ml_kem_encaps(ss_e, kct, kp.ek);
            auto ks = mlkem::hkdf_sha256(ss_e, 32, "quantum-irc-v1");
            auto r = mlkem::aes256gcm_encrypt(ks, msg.data(), L);
            mlkem::ml_kem_decaps(ss_d, kp, kct);
            auto kr = mlkem::hkdf_sha256(ss_d, 32, "quantum-irc-v1");
            out = mlkem::aes256gcm_decrypt(kr, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce);
        };
        for (int i = 0; i < 5; ++i) mk();
        printf("%zu,mlkem768+aes,%d,%.3f\n", L, n, median_of(run(n, mk)));
        if (out != msg) throw std::runtime_error("mlkem+aes mismatch");

        for (int k = 0; k < 3; ++k) {
            EVP_PKEY_CTX *ec = oaep_ctx(rk[k], true), *dc = oaep_ctx(rk[k], false);
            std::vector<uint8_t> ct(EVP_PKEY_get_size(rk[k])); uint8_t sec[32], got[1024];
            auto rs = [&] {
                ossl(RAND_bytes(sec, 32), "rand"); size_t cl = ct.size(), gl = sizeof got;
                ossl(EVP_PKEY_encrypt(ec, ct.data(), &cl, sec, 32), "enc");
                auto ks = mlkem::hkdf_sha256(sec, 32, "quantum-irc-v1");
                auto r = mlkem::aes256gcm_encrypt(ks, msg.data(), L);
                ossl(EVP_PKEY_decrypt(dc, got, &gl, ct.data(), cl), "dec");
                auto kr = mlkem::hkdf_sha256(got, 32, "quantum-irc-v1");
                out = mlkem::aes256gcm_decrypt(kr, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce);
            };
            int rn_n = k == 2 ? std::min(n, 15) : std::min(n, 500);
            for (int i = 0; i < 2; ++i) rs();
            printf("%zu,%s,%d,%.3f\n", L, rn[k], rn_n, median_of(run(rn_n, rs)));
            if (out != msg) throw std::runtime_error("rsa+aes mismatch");
            EVP_PKEY_CTX_free(ec); EVP_PKEY_CTX_free(dc);
        }

        if (L <= 65536) {   // RSA-2048 OAEP-SHA256 used directly: max 190-byte plaintext per block
            EVP_PKEY_CTX *ec = oaep_ctx(rk[0], true), *dc = oaep_ctx(rk[0], false);
            const size_t blk = 256 - 2 * 32 - 2;
            size_t chunks = (L + blk - 1) / blk;
            std::vector<uint8_t> ct(chunks * 256), rec(L); uint8_t got[256];
            auto direct = [&] {
                for (size_t c = 0; c < chunks; ++c) {
                    size_t len = std::min(blk, L - c * blk), cl = 256, gl = sizeof got;
                    ossl(EVP_PKEY_encrypt(ec, &ct[c * 256], &cl, &msg[c * blk], len), "enc");
                    ossl(EVP_PKEY_decrypt(dc, got, &gl, &ct[c * 256], 256), "dec");
                    memcpy(&rec[c * blk], got, gl);
                }
            };
            int dn = (int)std::max<size_t>(3, std::min<size_t>(200, 2000 / chunks));
            printf("%zu,rsa2048-direct,%d,%.3f\n", L, dn, median_of(run(dn, direct)));
            if (rec != msg) throw std::runtime_error("rsa direct mismatch");
            EVP_PKEY_CTX_free(ec); EVP_PKEY_CTX_free(dc);
        }
        fflush(stdout);
    }
    for (auto k : rk) EVP_PKEY_free(k);
}

int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "sizes") { bench_sizes(); return 0; }
    if (argc != 4) { fprintf(stderr, "usage: %s <alg> <op_iters> <keygen_iters>\n", argv[0]); return 2; }
    std::string a = argv[1]; int n = atoi(argv[2]), kn = atoi(argv[3]);
    timespec c0; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0); double w0 = now_us();
    if      (a == "mlkem512")  bench_mlkem<512>(a.c_str(), n, kn);
    else if (a == "mlkem768")  bench_mlkem<768>(a.c_str(), n, kn);
    else if (a == "mlkem1024") bench_mlkem<1024>(a.c_str(), n, kn);
    else if (a == "aes256gcm") bench_aes(a.c_str(), n, kn);
    else if (a.rfind("rsa", 0) == 0) bench_rsa(a.c_str(), atoi(a.c_str() + 3), n, kn);
    else { fprintf(stderr, "unknown alg\n"); return 2; }
    timespec c1; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1);
    rusage ru; getrusage(RUSAGE_SELF, &ru);
    printf("%s,meta,wall_s=%.3f,cpu_s=%.3f,peak_rss_kb=%ld,vol_ctxsw=%ld,invol_ctxsw=%ld\n", a.c_str(),
           (now_us() - w0) / 1e6, (c1.tv_sec - c0.tv_sec) + (c1.tv_nsec - c0.tv_nsec) / 1e9,
           ru.ru_maxrss, ru.ru_nvcsw, ru.ru_nivcsw);
}
