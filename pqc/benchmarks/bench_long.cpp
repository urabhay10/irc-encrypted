// Extended (long-run) benchmark: this repo's ML-KEM vs OpenSSL RSA-OAEP, ECDH (X25519, P-256, P-384),
// hybrid X25519+ML-KEM-768, and the AEADs (repo AES-256-GCM, EVP AES-256-GCM, ChaCha20-Poly1305).
// Every sample is timed individually with CLOCK_MONOTONIC_RAW. One mode/alg per process.
//
// modes:
//   ops <alg> <op_iters> <kg_iters> [pem]   per-operation latency (KEM view: keygen/encaps/decaps)
//   rsakg <bits> <count> <max_s>            RSA keygen samples only (one line per sample)
//   genpem <bits> <file>                    write an RSA key (untimed, for ops/sizes of big RSA)
//   sizes <keydir> <sizes,...>              one message end-to-end (sender+receiver), keys pre-generated
//   amort <keydir>                          per-message cost vs messages per session (static + ephemeral keys)
//   micro                                   ML-KEM component costs + scalar vs AVX2 NTT
//   ct <test> <n>                           dudect-style timing test (Welch t, interleaved random classes)
//   stress <level> <seconds>                correctness: encaps/decaps agreement + implicit rejection
//   selftest                                deterministic outputs hashed (compare compiler variants)
// output: CSV lines; first field is the mode.

#include <algorithm>
#include <array>
#include <memory>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <random>
#include <stdexcept>
#include <string>
#include <vector>
#include <ctime>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/core_names.h>

#include "mlkem.hpp"
#include "aead.hpp"
#include "kpke.hpp"
#include "ntt.hpp"
#include "ntt_avx2.hpp"
#include "poly.hpp"
#include "polyvec.hpp"
#include "sampling.hpp"
#include "cbd.hpp"
#include "symmetric.hpp"
#include "compress.hpp"

// ---------------------------------------------------------------- deterministic RNG hook (selftest only)
// The library calls getrandom(2); this definition in the executable interposes it. Pass-through by default.
static bool g_det = false;
static uint64_t g_det_ctr = 0;
extern "C" ssize_t getrandom(void *buf, size_t len, unsigned flags) {
    if (!g_det) return syscall(SYS_getrandom, buf, len, flags);
    uint8_t *p = (uint8_t *)buf;
    for (size_t off = 0; off < len; off += 32) {        // SHAKE256(counter) stream
        uint8_t blk[32], in[8]; memcpy(in, &g_det_ctr, 8); ++g_det_ctr;
        mlkem::shake256(blk, 32, in, 8);
        memcpy(p + off, blk, std::min<size_t>(32, len - off));
    }
    return (ssize_t)len;
}

static double now_us() { timespec ts; clock_gettime(CLOCK_MONOTONIC_RAW, &ts); return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3; }
static void ossl(int ok, const char *what) { if (ok <= 0) throw std::runtime_error(what); }

static void report1(const char *mode, const std::string &alg, const std::string &op, std::vector<double> v);
static std::vector<double> g_cyc, g_ghz;
static void report(const char *mode, const std::string &alg, const char *op, std::vector<double> v) {
    if (v.empty()) return;
    if (g_cyc.size() == v.size()) { auto c = g_cyc, g = g_ghz; report1(mode, alg, std::string(op) + "@kcyc", [&] { for (auto &x : c) x /= 1e3; return c; }());
        std::sort(g.begin(), g.end()); printf("ghz,%s,%s,%zu,%.3f,%.3f,%.3f\n", alg.c_str(), op, g.size(), g.front(), g[g.size() / 2], g.back()); }
    report1(mode, alg, op, v);
}
static void report1(const char *mode, const std::string &alg, const std::string &op, std::vector<double> v) {
    if (v.empty()) return;
    std::sort(v.begin(), v.end());
    double sum = 0; for (double x : v) sum += x;
    double mean = sum / v.size(), var = 0;
    for (double x : v) var += (x - mean) * (x - mean);
    double sd = v.size() > 1 ? std::sqrt(var / (v.size() - 1)) : 0;
    auto pct = [&](double p) { return v[std::min(v.size() - 1, (size_t)(p * (v.size() - 1) + 0.5))]; };
    printf("%s,%s,%s,%zu,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f,%.3f\n", mode, alg.c_str(), op.c_str(), v.size(),
           v.front(), pct(0.05), pct(0.25), pct(0.5), pct(0.75), pct(0.95), v.back(), mean, sd);
}
// ---- frequency normalisation. The CPU clock on this laptop swings 0.4-4.4 GHz with load/power limits.
// A latency-bound reference loop (dependent 64-bit multiply-add, ~4 cycles/iteration on Golden Cove/Gracemont)
// is timed next to every block of >=200 us of samples on the same core; each sample is also expressed as
// estimated cycles = t * REF_CYC / t_ref. g_cyc holds the normalised copy of the last run's samples.
static constexpr int REF_IT = 4096; static constexpr double REF_CYC = 4.0 * REF_IT;
static uint64_t g_sink = 1;
static double ref_us() { uint64_t x = g_sink; double a = now_us();
    for (int i = 0; i < REF_IT; ++i) { x = x * 0x9E3779B97F4A7C15ULL + (uint64_t)i; asm volatile("" : "+r"(x)); }
    double d = now_us() - a; g_sink = x; return d; }
template <class Stop>
static std::vector<double> run_norm(const std::function<void()> &f, Stop stop) {
    std::vector<double> t; g_cyc.clear(); g_ghz.clear();
    double r0 = std::min(ref_us(), ref_us()); size_t blk = 0; double bt = 0, spent = 0;
    while (!stop(t.size(), spent)) {
        double a = now_us(); f(); double d = now_us() - a; t.push_back(d); spent += d; bt += d;
        if (bt >= 200 || stop(t.size(), spent)) {
            double r1 = std::min(ref_us(), ref_us()), r = 0.5 * (r0 + r1);
            for (size_t i = blk; i < t.size(); ++i) g_cyc.push_back(t[i] * REF_CYC / r);
            g_ghz.push_back(REF_CYC / r / 1e3); r0 = r1; blk = t.size(); bt = 0;
        }
    }
    return t;
}
static std::vector<double> run(int n, const std::function<void()> &f) {
    return run_norm(f, [n](size_t k, double) { return (int)k >= n; });
}
// run until budget_us spent (at least lo, at most hi samples)
static std::vector<double> run_budget(double budget_us, int lo, int hi, const std::function<void()> &f) {
    return run_norm(f, [=](size_t k, double sp) { return (int)k >= hi || ((int)k >= lo && sp >= budget_us); });
}
static double median(std::vector<double> v) { std::sort(v.begin(), v.end()); return v[v.size() / 2]; }

// ---------------------------------------------------------------- generic KEM interface
struct Kem {
    std::string name; size_t pk = 0, sk = 0, ct = 0;
    std::function<void()> keygen;                    // fresh long-term keypair
    std::function<void(uint8_t ss[32])> encaps;      // sender: produce ct bytes + secret
    std::function<void(uint8_t ss[32])> decaps;      // receiver: recover secret from ct bytes
};

template <int L> static Kem make_mlkem() {
    struct St { mlkem::ML_KEM_KeyPair<L> kp; mlkem::ML_KEM_Ciphertext<L> c; };
    auto s = std::make_shared<St>(); mlkem::ml_kem_keygen(s->kp);
    using S = mlkem::ML_KEM_Sizes<L>;
    return {"mlkem" + std::to_string(L), S::ek_bytes, S::dk_bytes, S::ct_bytes,
            [s] { mlkem::ml_kem_keygen(s->kp); },
            [s](uint8_t ss[32]) { mlkem::ml_kem_encaps(ss, s->c, s->kp.ek); },
            [s](uint8_t ss[32]) { mlkem::ml_kem_decaps(ss, s->kp, s->c); }};
}

static EVP_PKEY *rsa_keygen(int bits) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr); EVP_PKEY *k = nullptr;
    ossl(c != nullptr, "ctx"); ossl(EVP_PKEY_keygen_init(c), "kg init");
    ossl(EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits), "bits");
    ossl(EVP_PKEY_keygen(c, &k), "keygen"); EVP_PKEY_CTX_free(c); return k;
}
static EVP_PKEY *load_pem(const std::string &f) {
    FILE *fp = fopen(f.c_str(), "r"); if (!fp) throw std::runtime_error("open " + f);
    EVP_PKEY *k = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr); fclose(fp);
    ossl(k != nullptr, "pem"); return k;
}
static EVP_PKEY_CTX *oaep_ctx(EVP_PKEY *k, bool enc) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(k, nullptr);
    ossl(enc ? EVP_PKEY_encrypt_init(c) : EVP_PKEY_decrypt_init(c), "init");
    ossl(EVP_PKEY_CTX_set_rsa_padding(c, RSA_PKCS1_OAEP_PADDING), "pad");
    ossl(EVP_PKEY_CTX_set_rsa_oaep_md(c, EVP_sha256()), "md");
    ossl(EVP_PKEY_CTX_set_rsa_mgf1_md(c, EVP_sha256()), "mgf");
    return c;
}
// RSA-OAEP(SHA-256) key transport of a fresh 32-byte secret. keygen is real unless pem given.
static Kem make_rsa(int bits, const std::string &pem) {
    struct St { EVP_PKEY *k = nullptr; EVP_PKEY_CTX *e = nullptr, *d = nullptr; std::vector<uint8_t> ct; size_t cl = 0; int bits;
                void set(EVP_PKEY *nk) { if (e) EVP_PKEY_CTX_free(e); if (d) EVP_PKEY_CTX_free(d); if (k) EVP_PKEY_free(k);
                                         k = nk; e = oaep_ctx(k, true); d = oaep_ctx(k, false); ct.resize(EVP_PKEY_get_size(k)); } };
    auto s = std::make_shared<St>(); s->bits = bits;
    s->set(pem.empty() ? rsa_keygen(bits) : load_pem(pem));
    int pk = i2d_PUBKEY(s->k, nullptr), sk = i2d_PrivateKey(s->k, nullptr);
    Kem K{"rsa" + std::to_string(bits), (size_t)pk, (size_t)sk, s->ct.size()};
    K.keygen = [s] { s->set(rsa_keygen(s->bits)); };
    K.encaps = [s](uint8_t ss[32]) { ossl(RAND_bytes(ss, 32), "rand"); s->cl = s->ct.size();
                                     ossl(EVP_PKEY_encrypt(s->e, s->ct.data(), &s->cl, ss, 32), "enc"); };
    K.decaps = [s](uint8_t ss[32]) { uint8_t buf[2048]; size_t n = sizeof buf;
                                     ossl(EVP_PKEY_decrypt(s->d, buf, &n, s->ct.data(), s->cl), "dec"); memcpy(ss, buf, 32); };
    return K;
}

// ECDH as a KEM (DHKEM shape, raw secret): encaps = ephemeral keygen + derive + export eph pub;
// decaps = import eph pub from bytes + derive. Long-term pub/priv also re-imported from bytes each time.
static EVP_PKEY *ec_gen(int nid) {
    EVP_PKEY *k = nullptr; EVP_PKEY_CTX *c;
    if (nid == NID_X25519) { c = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr); ossl(EVP_PKEY_keygen_init(c), "x kg"); }
    else { c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr); ossl(EVP_PKEY_keygen_init(c), "ec kg");
           ossl(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, nid), "curve"); }
    ossl(EVP_PKEY_keygen(c, &k), "ec keygen"); EVP_PKEY_CTX_free(c); return k;
}
static std::vector<uint8_t> ec_pub(EVP_PKEY *k, int nid) {
    std::vector<uint8_t> o(200); size_t n = o.size();
    if (nid == NID_X25519) ossl(EVP_PKEY_get_raw_public_key(k, o.data(), &n), "raw pub");
    else ossl(EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, o.data(), o.size(), &n), "enc pub");
    o.resize(n); return o;
}
static EVP_PKEY *ec_from_pub(const std::vector<uint8_t> &p, int nid) {
    if (nid == NID_X25519) return EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, p.data(), p.size());
    EVP_PKEY *k = EVP_PKEY_new(); EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY_paramgen_init(c); EVP_PKEY_CTX_set_ec_paramgen_curve_nid(c, nid);
    EVP_PKEY *params = nullptr; EVP_PKEY_paramgen(c, &params); EVP_PKEY_CTX_free(c); EVP_PKEY_free(k);
    k = EVP_PKEY_dup(params); EVP_PKEY_free(params);
    ossl(EVP_PKEY_set1_encoded_public_key(k, p.data(), p.size()), "set pub"); return k;
}
static void ec_derive(EVP_PKEY *priv, EVP_PKEY *peer, uint8_t *out, size_t *n) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new(priv, nullptr);
    ossl(EVP_PKEY_derive_init(c), "derive init"); ossl(EVP_PKEY_derive_set_peer(c, peer), "peer");
    ossl(EVP_PKEY_derive(c, out, n), "derive"); EVP_PKEY_CTX_free(c);
}
static Kem make_ecdh(int nid, const char *name) {
    struct St { EVP_PKEY *lt = nullptr; std::vector<uint8_t> lt_pub, eph_pub; int nid; };
    auto s = std::make_shared<St>(); s->nid = nid; s->lt = ec_gen(nid); s->lt_pub = ec_pub(s->lt, nid);
    int sk = i2d_PrivateKey(s->lt, nullptr);
    Kem K{name, s->lt_pub.size(), (size_t)sk, s->lt_pub.size()};
    K.keygen = [s] { EVP_PKEY_free(s->lt); s->lt = ec_gen(s->nid); s->lt_pub = ec_pub(s->lt, s->nid); };
    K.encaps = [s](uint8_t ss[32]) {
        EVP_PKEY *eph = ec_gen(s->nid), *peer = ec_from_pub(s->lt_pub, s->nid);
        uint8_t z[66]; size_t n = sizeof z; ec_derive(eph, peer, z, &n); memcpy(ss, z, 32);
        s->eph_pub = ec_pub(eph, s->nid); EVP_PKEY_free(eph); EVP_PKEY_free(peer); };
    K.decaps = [s](uint8_t ss[32]) {
        EVP_PKEY *peer = ec_from_pub(s->eph_pub, s->nid);
        uint8_t z[66]; size_t n = sizeof z; ec_derive(s->lt, peer, z, &n); memcpy(ss, z, 32); EVP_PKEY_free(peer); };
    return K;
}
// Hybrid: X25519 DHKEM + ML-KEM-768, session secret = HKDF-SHA256(ss_x || ss_m) (concatenation combiner).
static Kem make_hybrid() {
    auto x = std::make_shared<Kem>(make_ecdh(NID_X25519, "x25519"));
    auto m = std::make_shared<Kem>(make_mlkem<768>());
    Kem K{"hybrid768", x->pk + m->pk, x->sk + m->sk, x->ct + m->ct};
    K.keygen = [x, m] { x->keygen(); m->keygen(); };
    K.encaps = [x, m](uint8_t ss[32]) { uint8_t c[64]; x->encaps(c); m->encaps(c + 32);
                                        auto k = mlkem::hkdf_sha256(c, 64, "hybrid-x25519-mlkem768"); memcpy(ss, k.data(), 32); };
    K.decaps = [x, m](uint8_t ss[32]) { uint8_t c[64]; x->decaps(c); m->decaps(c + 32);
                                        auto k = mlkem::hkdf_sha256(c, 64, "hybrid-x25519-mlkem768"); memcpy(ss, k.data(), 32); };
    return K;
}
static Kem make_kem(const std::string &a, const std::string &pem) {
    if (a == "mlkem512") return make_mlkem<512>();
    if (a == "mlkem768") return make_mlkem<768>();
    if (a == "mlkem1024") return make_mlkem<1024>();
    if (a == "x25519") return make_ecdh(NID_X25519, "x25519");
    if (a == "p256") return make_ecdh(NID_X9_62_prime256v1, "p256");
    if (a == "p384") return make_ecdh(NID_secp384r1, "p384");
    if (a == "hybrid768") return make_hybrid();
    if (a.rfind("rsa", 0) == 0) return make_rsa(atoi(a.c_str() + 3), pem);
    throw std::runtime_error("unknown kem " + a);
}

// ---------------------------------------------------------------- AEADs (raw EVP, same API shape for both)
struct Aead { const EVP_CIPHER *c; EVP_CIPHER_CTX *e, *d; uint8_t key[32];
    explicit Aead(const EVP_CIPHER *ci) : c(ci), e(EVP_CIPHER_CTX_new()), d(EVP_CIPHER_CTX_new()) { RAND_bytes(key, 32); }
    void set_key(const uint8_t k[32]) { memcpy(key, k, 32); }
    // out = nonce(12) | tag(16) | ct
    void seal(const uint8_t *m, size_t n, std::vector<uint8_t> &out) {
        out.resize(28 + n); RAND_bytes(out.data(), 12); int l = 0;
        ossl(EVP_EncryptInit_ex(e, c, nullptr, key, out.data()), "ei");
        if (n) ossl(EVP_EncryptUpdate(e, out.data() + 28, &l, m, (int)n), "eu");
        ossl(EVP_EncryptFinal_ex(e, out.data() + 28 + l, &l), "ef");
        ossl(EVP_CIPHER_CTX_ctrl(e, EVP_CTRL_AEAD_GET_TAG, 16, out.data() + 12), "tag"); }
    bool open(const std::vector<uint8_t> &in, std::vector<uint8_t> &m) {
        size_t n = in.size() - 28; m.resize(n); int l = 0;
        ossl(EVP_DecryptInit_ex(d, c, nullptr, key, in.data()), "di");
        if (n) ossl(EVP_DecryptUpdate(d, m.data(), &l, in.data() + 28, (int)n), "du");
        ossl(EVP_CIPHER_CTX_ctrl(d, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in.data() + 12)), "st");
        return EVP_DecryptFinal_ex(d, m.data() + l, &l) > 0; }
};

// ---------------------------------------------------------------- ops
static void mode_ops(const std::string &a, int iters, int kg_iters, const std::string &pem) {
    uint8_t s1[32], s2[32]; int bad = 0, checks = 0;
    if (a == "aesgcm-repo" || a == "aesgcm-evp" || a == "chacha-evp") {
        // AEAD view: keygen = HKDF-SHA256 session key derivation, encaps = seal 256 B, decaps = open + verify
        std::vector<uint8_t> msg(256), ct, out; RAND_bytes(msg.data(), 256); uint8_t ikm[32]; RAND_bytes(ikm, 32);
        auto key = mlkem::hkdf_sha256(ikm, 32, "quantum-irc-v1");
        std::vector<double> kg = run(kg_iters, [&] { auto k = mlkem::hkdf_sha256(ikm, 32, "quantum-irc-v1"); });
        if (a == "aesgcm-repo") {
            mlkem::AEADResult r = mlkem::aes256gcm_encrypt(key, msg.data(), msg.size());
            for (int i = 0; i < 50; ++i) { r = mlkem::aes256gcm_encrypt(key, msg.data(), 256); out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), 256, r.tag, r.nonce); }
            report("ops", a, "keygen", kg);
            report("ops", a, "encaps", run(iters, [&] { r = mlkem::aes256gcm_encrypt(key, msg.data(), 256); }));
            report("ops", a, "decaps", run(iters, [&] { out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), 256, r.tag, r.nonce); }));
            for (checks = 0; checks < 1000; ++checks) { r = mlkem::aes256gcm_encrypt(key, msg.data(), 256);
                out = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), 256, r.tag, r.nonce); bad += out != msg; }
        } else {
            Aead A(a == "chacha-evp" ? EVP_chacha20_poly1305() : EVP_aes_256_gcm()); A.set_key(key.data());
            for (int i = 0; i < 50; ++i) { A.seal(msg.data(), 256, ct); A.open(ct, out); }
            report("ops", a, "keygen", kg);
            report("ops", a, "encaps", run(iters, [&] { A.seal(msg.data(), 256, ct); }));
            report("ops", a, "decaps", run(iters, [&] { A.open(ct, out); }));
            for (checks = 0; checks < 1000; ++checks) { A.seal(msg.data(), 256, ct); bad += !A.open(ct, out) || out != msg; }
        }
        printf("meta,%s,pk_bytes=0,sk_bytes=32,ct_bytes=%d,mismatches=%d/%d\n", a.c_str(), 256 + 28, bad, checks);
        return;
    }
    Kem K = make_kem(a, pem);
    std::vector<double> kg = run(kg_iters, K.keygen);          // rsa from pem: kg_iters normally 0
    for (int i = 0; i < std::min(50, iters); ++i) { K.encaps(s1); K.decaps(s2); }
    report("ops", a, "keygen", kg);
    report("ops", a, "encaps", run(iters, [&] { K.encaps(s1); }));
    report("ops", a, "decaps", run(iters, [&] { K.decaps(s2); }));
    for (checks = 0; checks < std::min(1000, std::max(iters, 5)); ++checks) { K.encaps(s1); K.decaps(s2); bad += memcmp(s1, s2, 32) != 0; }
    printf("meta,%s,pk_bytes=%zu,sk_bytes=%zu,ct_bytes=%zu,mismatches=%d/%d\n", a.c_str(), K.pk, K.sk, K.ct, bad, checks);
}

// ---------------------------------------------------------------- sizes
static std::vector<std::string> split(const std::string &s, char c) {
    std::vector<std::string> o; size_t p = 0, q;
    while ((q = s.find(c, p)) != std::string::npos) { o.push_back(s.substr(p, q - p)); p = q + 1; }
    o.push_back(s.substr(p)); return o;
}
static std::string pem_for(const std::string &dir, const std::string &a) { return dir + "/" + a + ".pem"; }
static const char *SZ_KEMS[] = {"mlkem512", "mlkem768", "mlkem1024", "x25519", "p256", "hybrid768",
                                "rsa2048", "rsa3072", "rsa7680", "rsa15360"};

// IRC client path, exactly as irc/crypto.hpp does it (hex wire format included).
static std::string to_hex(const uint8_t *d, size_t n) { static const char H[] = "0123456789abcdef"; std::string r; r.reserve(2 * n);
    for (size_t i = 0; i < n; ++i) { r += H[d[i] >> 4]; r += H[d[i] & 15]; } return r; }
static std::vector<uint8_t> from_hex(const std::string &h) { std::vector<uint8_t> r; r.reserve(h.size() / 2);
    auto nb = [](char c) -> uint8_t { return c <= '9' ? c - '0' : 10 + (c - 'a'); };
    for (size_t i = 0; i + 1 < h.size(); i += 2) r.push_back((nb(h[i]) << 4) | nb(h[i + 1])); return r; }

static void mode_sizes(const std::string &dir, const std::string &list, const std::string &only) {
    std::vector<size_t> sizes; for (auto &s : split(list, ',')) sizes.push_back(std::stoul(s));
    std::vector<Kem> kems;
    for (auto a : SZ_KEMS) { std::string n = a; if (!only.empty() && only.find(n) == std::string::npos) continue;
                             if (n.rfind("rsa", 0) == 0 && access(pem_for(dir, n).c_str(), R_OK) != 0) continue;   // key not generated
                             kems.push_back(make_kem(n, n.rfind("rsa", 0) == 0 ? pem_for(dir, n) : "")); }
    Aead G(EVP_aes_256_gcm()), C(EVP_chacha20_poly1305());
    EVP_PKEY *r2048 = load_pem(pem_for(dir, "rsa2048"));
    EVP_PKEY_CTX *de = oaep_ctx(r2048, true), *dd = oaep_ctx(r2048, false);
    for (size_t L : sizes) {
        std::vector<uint8_t> msg(L), ct, out; RAND_bytes(msg.data(), (int)std::max<size_t>(L, 1));
        const double B = 250e3;                              // 0.25 s budget per (size, scheme)
        auto emit = [&](const std::string &sch, std::vector<double> t, bool ok) {
            std::sort(t.begin(), t.end()); double mc = g_cyc.size() == t.size() ? median(g_cyc) / 1e3 : -1, mg = g_ghz.empty() ? -1 : median(g_ghz);
            printf("sizes,%zu,%s,%zu,%.3f,%.3f,%.3f,%d,%.3f,%.3f\n", L, sch.c_str(), t.size(), t[t.size() / 2], t.front(),
                   t[std::min(t.size() - 1, (size_t)(0.95 * (t.size() - 1) + 0.5))], ok ? 1 : 0, mc, mg); fflush(stdout); };
        int lo = 5, hi = 3000;
        // symmetric-only baselines (key already shared)
        auto key = mlkem::hkdf_sha256(G.key, 32, "quantum-irc-v1");
        { std::vector<uint8_t> o2; auto f = [&] { auto r = mlkem::aes256gcm_encrypt(key, msg.data(), L);
              o2 = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce); };
          for (int i = 0; i < 3; ++i) f(); auto t = run_budget(B, lo, hi, f); emit("aesgcm-repo", t, o2 == msg); }
        { auto f = [&] { G.seal(msg.data(), L, ct); G.open(ct, out); }; for (int i = 0; i < 3; ++i) f();
          auto t = run_budget(B, lo, hi, f); emit("aesgcm-evp", t, out == msg); }
        { auto f = [&] { C.seal(msg.data(), L, ct); C.open(ct, out); }; for (int i = 0; i < 3; ++i) f();
          auto t = run_budget(B, lo, hi, f); emit("chacha-evp", t, out == msg); }
        // KEM + HKDF + AEAD (one fresh session secret per message, static receiver key)
        for (auto &K : kems) {
            std::vector<uint8_t> o2;
            auto f = [&] { uint8_t a[32], b[32]; K.encaps(a); auto ks = mlkem::hkdf_sha256(a, 32, "quantum-irc-v1");
                           auto r = mlkem::aes256gcm_encrypt(ks, msg.data(), L);
                           K.decaps(b); auto kr = mlkem::hkdf_sha256(b, 32, "quantum-irc-v1");
                           o2 = mlkem::aes256gcm_decrypt(kr, r.ciphertext.data(), r.ciphertext.size(), r.tag, r.nonce); };
            f(); f(); auto t = run_budget(B, K.name == "rsa15360" ? 3 : lo, hi, f); emit(K.name + "+aes", t, o2 == msg);
        }
        // IRC client code path: hex(ct) on the wire, hex(nonce|tag|ct) message payload
        for (auto &K : kems) if (K.name == "mlkem768") {
            mlkem::ML_KEM_KeyPair<768> kp; mlkem::ml_kem_keygen(kp); mlkem::ML_KEM_Ciphertext<768> kc; std::string got;
            auto f = [&] {
                uint8_t a[32], b[32]; std::string ek_hex = to_hex(kp.ek, sizeof kp.ek);
                auto ek = from_hex(ek_hex); mlkem::ml_kem_encaps(a, kc, ek.data());
                std::string ct_hex = to_hex((const uint8_t *)&kc, sizeof kc);
                auto ks = mlkem::hkdf_sha256(a, 32, "quantum-irc-v1");
                auto r = mlkem::aes256gcm_encrypt(ks, msg.data(), L);
                std::vector<uint8_t> blob(r.nonce.begin(), r.nonce.end()); blob.insert(blob.end(), r.tag.begin(), r.tag.end());
                blob.insert(blob.end(), r.ciphertext.begin(), r.ciphertext.end());
                std::string wire = to_hex(blob.data(), blob.size());
                auto cb = from_hex(ct_hex); mlkem::ML_KEM_Ciphertext<768> rc; memcpy(&rc, cb.data(), sizeof rc);
                mlkem::ml_kem_decaps(b, kp, rc); auto kr = mlkem::hkdf_sha256(b, 32, "quantum-irc-v1");
                auto bl = from_hex(wire); std::array<uint8_t, 12> nn; std::array<uint8_t, 16> tg;
                memcpy(nn.data(), bl.data(), 12); memcpy(tg.data(), bl.data() + 12, 16);
                auto p = mlkem::aes256gcm_decrypt(kr, bl.data() + 28, bl.size() - 28, tg, nn); got.assign(p.begin(), p.end()); };
            f(); f(); auto t = run_budget(B, lo, hi, f);
            emit("irc-client-path", t, got == std::string(msg.begin(), msg.end()));
        }
        // RSA-2048 used directly on the message (190-byte OAEP blocks), up to 256 KiB
        if (L <= 262144 && L > 0) {
            const size_t blk = 190, chunks = (L + blk - 1) / blk; std::vector<uint8_t> c(chunks * 256), r(L);
            auto f = [&] { for (size_t i = 0; i < chunks; ++i) { size_t len = std::min(blk, L - i * blk), cl = 256, gl = 256; uint8_t g[256];
                               ossl(EVP_PKEY_encrypt(de, &c[i * 256], &cl, &msg[i * blk], len), "e");
                               ossl(EVP_PKEY_decrypt(dd, g, &gl, &c[i * 256], 256), "d"); memcpy(&r[i * blk], g, gl); } };
            f(); auto t = run_budget(B * 2, 3, hi, f); emit("rsa2048-direct", t, r == msg);
        }
    }
}

// ---------------------------------------------------------------- amortisation: messages per session
static void mode_amort(const std::string &dir) {
    const size_t L = 256; std::vector<uint8_t> msg(L); RAND_bytes(msg.data(), L);
    const int Ms[] = {1, 10, 100, 1000, 10000};
    const char *names[] = {"mlkem512", "mlkem768", "mlkem1024", "x25519", "p256", "hybrid768", "rsa2048", "rsa3072", "rsa7680"};
    for (auto nm : names) {
        std::string n = nm; bool rsa = n.rfind("rsa", 0) == 0;
        if (rsa && access(pem_for(dir, n).c_str(), R_OK) != 0) continue;
        Kem K = make_kem(n, rsa ? pem_for(dir, n) : "");
        for (int eph = 0; eph < 2; ++eph) {
            if (eph && rsa && n != "rsa2048") continue;      // RSA-3072/7680 ephemeral keygen: use ops/rsakg data instead
            for (int M : Ms) {
                bool ok = true;
                auto f = [&] { uint8_t a[32], b[32]; if (eph) K.keygen(); K.encaps(a); K.decaps(b);
                               auto ks = mlkem::hkdf_sha256(a, 32, "quantum-irc-v1"), kr = mlkem::hkdf_sha256(b, 32, "quantum-irc-v1");
                               for (int i = 0; i < M; ++i) { auto r = mlkem::aes256gcm_encrypt(ks, msg.data(), L);
                                   auto o = mlkem::aes256gcm_decrypt(kr, r.ciphertext.data(), L, r.tag, r.nonce); ok &= o == msg; } };
                f(); auto t = run_budget(eph && rsa ? 3e6 : 0.4e6, 5, 2000, f);
                double m = median(t), mc = median(g_cyc) / 1e3;
                printf("amort,%s,%s,%d,%zu,%.3f,%.4f,%d,%.3f,%.4f,%.3f\n", n.c_str(), eph ? "ephemeral" : "static", M, t.size(), m, m / M, ok,
                       mc, mc / M, median(g_ghz));
                fflush(stdout);
            }
        }
    }
}

// ---------------------------------------------------------------- micro: where ML-KEM time goes
template <int L> static void micro_level() {
    using namespace mlkem; std::string lv = "L" + std::to_string(L);
    K_PKE_Key<L> key; K_PKE_Ciphertext<L> c; uint8_t d[32], m[32], r[32], m2[32];
    RAND_bytes(d, 32); RAND_bytes(m, 32); RAND_bytes(r, 32);
    report("micro", lv, "kpke_keygen", run_budget(1e6, 200, 5000, [&] { k_pke_keygen(key, d); }));
    report("micro", lv, "kpke_encrypt", run_budget(1e6, 200, 5000, [&] { k_pke_encrypt(c, key, m, r); }));
    report("micro", lv, "kpke_decrypt", run_budget(1e6, 200, 5000, [&] { k_pke_decrypt(m2, key, c); }));
    printf("micro_check,%s,kpke_roundtrip,%d\n", lv.c_str(), memcmp(m, m2, 32) == 0);
}
static void mode_micro() {
    using namespace mlkem;
    int16_t f[N], g[N], h[N]; std::mt19937 rng(72);
    for (int i = 0; i < N; ++i) f[i] = (int16_t)(rng() % Q);
    const int R = 200000;
    memcpy(g, f, sizeof f); report("micro", "prim", "ntt_scalar", run(R, [&] { memcpy(g, f, sizeof f); ntt(g); }));
    const bool avx2 = cpu_has_avx2();
    if (avx2) report("micro", "prim", "ntt_avx2", run(R, [&] { memcpy(h, f, sizeof f); ntt_avx2(h); }));
    report("micro", "prim", "ntt_inv", run(R, [&] { memcpy(g, f, sizeof f); ntt_inv(g); }));
    report("micro", "prim", "memcpy512B", run(R, [&] { memcpy(g, f, sizeof f); asm volatile("" ::: "memory"); }));
    // equivalence of AVX2 vs scalar NTT (after canonical reduction mod q)
    int diff = 0, trials = avx2 ? 2000 : 0;
    for (int t = 0; t < trials; ++t) {
        for (int i = 0; i < N; ++i) f[i] = (int16_t)(rng() % Q);
        memcpy(g, f, sizeof f); memcpy(h, f, sizeof f); ntt(g); ntt_avx2(h);
        for (int i = 0; i < N; ++i) { int a = ((g[i] % Q) + Q) % Q, b = ((h[i] % Q) + Q) % Q; if (a != b) { ++diff; break; } }
    }
    printf("micro_check,prim,ntt_avx2_equals_scalar,%d/%d_differ\n", diff, trials);
    { long out_s = 0, out_a = 0, tot = 0; int lo_s = 1 << 20, hi_s = -(1 << 20), lo_a = 1 << 20, hi_a = -(1 << 20);
      for (int t = 0; t < trials; ++t) { for (int i = 0; i < N; ++i) f[i] = (int16_t)(rng() % Q);
        memcpy(g, f, sizeof f); memcpy(h, f, sizeof f); ntt(g); ntt_avx2(h);
        for (int i = 0; i < N; ++i) { ++tot; out_s += g[i] < 0 || g[i] >= Q; out_a += h[i] < 0 || h[i] >= Q;
          lo_s = std::min(lo_s, (int)g[i]); hi_s = std::max(hi_s, (int)g[i]); lo_a = std::min(lo_a, (int)h[i]); hi_a = std::max(hi_a, (int)h[i]); } }
      printf("micro_check,prim,ntt_output_range,scalar=[%d..%d]_outside_0..q-1=%ld/%ld,avx2=[%d..%d]_outside=%ld/%ld\n",
             lo_s, hi_s, out_s, tot, lo_a, hi_a, out_a, tot); }
    Poly pa, pb, pc; for (int i = 0; i < N; ++i) { pa.coeffs[i] = rng() % Q; pb.coeffs[i] = rng() % Q; }
    report("micro", "prim", "poly_pointwise_mul", run(R, [&] { poly_pointwise_mul(pc, pa, pb); }));
    uint8_t seed[34]; RAND_bytes(seed, 34);
    report("micro", "prim", "sample_ntt(SHAKE128 rejection)", run(R / 4, [&] { sample_ntt(pc, seed); }));
    uint8_t prf[192]; uint8_t sig[32]; RAND_bytes(sig, 32);
    report("micro", "prim", "PRF_SHAKE256_128B", run(R, [&] { PRF(prf, 128, sig, 1); }));
    report("micro", "prim", "cbd_eta2", run(R, [&] { cbd_eta(pc, prf, 2); }));
    std::vector<uint8_t> ek(1184); RAND_bytes(ek.data(), 1184); uint8_t o[64];
    report("micro", "prim", "H_SHA3-256_1184B", run(R / 4, [&] { H(o, ek.data(), 1184); }));
    report("micro", "prim", "G_SHA3-512_64B", run(R, [&] { G(o, ek.data(), 64); }));
    std::vector<uint8_t> j(1120); RAND_bytes(j.data(), 1120);
    report("micro", "prim", "J_SHAKE256_1120B", run(R / 4, [&] { J(o, 32, j.data(), 1120); }));
    uint8_t ikm[32]; RAND_bytes(ikm, 32);
    report("micro", "prim", "HKDF-SHA256", run(R, [&] { auto k = hkdf_sha256(ikm, 32, "quantum-irc-v1"); }));
    uint8_t rb[64]; report("micro", "prim", "getrandom_32B", run(R, [&] { syscall(SYS_getrandom, rb, 32, 0); }));
    micro_level<512>(); micro_level<768>(); micro_level<1024>();
}

// ---------------------------------------------------------------- ct: dudect-style timing leakage test
static void welch(const char *test, const std::vector<double> &x, const std::vector<int> &cls) {
    std::vector<double> all = x; std::sort(all.begin(), all.end());
    for (double crop : {1.0, 0.99, 0.95, 0.90, 0.75, 0.50}) {
        double thr = all[std::min(all.size() - 1, (size_t)(crop * (all.size() - 1)))];
        double n[2] = {0, 0}, mu[2] = {0, 0}, m2[2] = {0, 0};
        for (size_t i = 0; i < x.size(); ++i) { if (x[i] > thr) continue; int c = cls[i];
            n[c] += 1; double dl = x[i] - mu[c]; mu[c] += dl / n[c]; m2[c] += dl * (x[i] - mu[c]); }
        double v0 = m2[0] / (n[0] - 1), v1 = m2[1] / (n[1] - 1);
        double t = (mu[0] - mu[1]) / std::sqrt(v0 / n[0] + v1 / n[1]);
        printf("ct,%s,crop=%.2f,n0=%.0f,n1=%.0f,mean0_us=%.4f,mean1_us=%.4f,t=%.3f\n", test, crop, n[0], n[1], mu[0], mu[1], t);
    }
    fflush(stdout);
}
static void mode_ct(const std::string &test, int n) {
    std::mt19937_64 rng(72); std::vector<double> x(n); std::vector<int> cls(n);
    for (int i = 0; i < n; ++i) cls[i] = rng() & 1;
    if (test == "mlkem768-decaps-fixed-vs-fixedcopies") {     // control: same bytes, 512 different addresses
        mlkem::ML_KEM_KeyPair<768> kp; mlkem::ml_kem_keygen(kp); uint8_t ss[32];
        const int P = 512; mlkem::ML_KEM_Ciphertext<768> fixed; mlkem::ml_kem_encaps(ss, fixed, kp.ek);
        std::vector<mlkem::ML_KEM_Ciphertext<768>> pool(P, fixed);
        for (int i = 0; i < 200; ++i) mlkem::ml_kem_decaps(ss, kp, pool[i % P]);
        for (int i = 0; i < n; ++i) { const auto &c = cls[i] ? pool[i % P] : fixed;
            double a = now_us(); mlkem::ml_kem_decaps(ss, kp, c); x[i] = now_us() - a; }
    } else if (test == "mlkem768-decaps-valid-vs-tampered" || test == "mlkem768-decaps-fixed-vs-random") {
        mlkem::ML_KEM_KeyPair<768> kp; mlkem::ml_kem_keygen(kp); uint8_t ss[32];
        bool fixed_mode = test.find("fixed") != std::string::npos;
        const int P = 512; std::vector<mlkem::ML_KEM_Ciphertext<768>> pool(P), bad(P);  // pre-generated, untimed
        mlkem::ML_KEM_Ciphertext<768> fixed; mlkem::ml_kem_encaps(ss, fixed, kp.ek);
        for (int i = 0; i < P; ++i) { mlkem::ml_kem_encaps(ss, pool[i], kp.ek); bad[i] = pool[i];
            ((uint8_t *)&bad[i])[rng() % sizeof bad[i]] ^= (uint8_t)(1u << (rng() % 8)); }
        for (int i = 0; i < 200; ++i) mlkem::ml_kem_decaps(ss, kp, pool[i % P]);
        for (int i = 0; i < n; ++i) {
            const auto &c = fixed_mode ? (cls[i] ? pool[i % P] : fixed) : (cls[i] ? bad[i % P] : pool[i % P]);
            double a = now_us(); mlkem::ml_kem_decaps(ss, kp, c); x[i] = now_us() - a; }
    } else if (test == "rsa2048-oaep-decrypt-valid-vs-invalid") {
        EVP_PKEY *k = rsa_keygen(2048); EVP_PKEY_CTX *e = oaep_ctx(k, true), *d = oaep_ctx(k, false);
        const int P = 256; std::vector<std::vector<uint8_t>> good(P, std::vector<uint8_t>(256)), bad(P);
        uint8_t m[32]; for (int i = 0; i < P; ++i) { RAND_bytes(m, 32); size_t cl = 256; ossl(EVP_PKEY_encrypt(e, good[i].data(), &cl, m, 32), "e");
            bad[i] = good[i]; bad[i][rng() % 256] ^= 1; }
        uint8_t out[256];
        for (int i = 0; i < n; ++i) { const auto &c = cls[i] ? bad[i % P] : good[i % P]; size_t ol = 256;
            double a = now_us(); EVP_PKEY_decrypt(d, out, &ol, c.data(), 256); x[i] = now_us() - a; }
    } else if (test == "aesgcm-repo-decrypt-valid-vs-badtag") {
        uint8_t ikm[32]; RAND_bytes(ikm, 32); auto key = mlkem::hkdf_sha256(ikm, 32, "k");
        std::vector<uint8_t> msg(256); RAND_bytes(msg.data(), 256); auto r = mlkem::aes256gcm_encrypt(key, msg.data(), 256);
        auto badtag = r.tag; badtag[5] ^= 1;
        for (int i = 0; i < n; ++i) { double a = now_us();
            try { auto o = mlkem::aes256gcm_decrypt(key, r.ciphertext.data(), 256, cls[i] ? badtag : r.tag, r.nonce); } catch (...) {}
            x[i] = now_us() - a; }
    } else throw std::runtime_error("unknown ct test");
    welch(test.c_str(), x, cls);
}

// ---------------------------------------------------------------- stress: correctness at scale
template <int L> static void stress(double seconds) {
    mlkem::ML_KEM_KeyPair<L> kp; mlkem::ML_KEM_Ciphertext<L> c, t; uint8_t a[32], b[32], b2[32], b3[32];
    std::mt19937_64 rng(L * 7919 + time(nullptr));
    long ex = 0, mism = 0, tamper = 0, tamper_eq = 0, tamper_nondet = 0, keys = 0; double t0 = now_us();
    while ((now_us() - t0) / 1e6 < seconds) {
        if (ex % 64 == 0) { mlkem::ml_kem_keygen(kp); ++keys; }
        mlkem::ml_kem_encaps(a, c, kp.ek); mlkem::ml_kem_decaps(b, kp, c); mism += memcmp(a, b, 32) != 0; ++ex;
        if (ex % 4 == 0) { t = c; ((uint8_t *)&t)[rng() % sizeof t] ^= (uint8_t)(1u << (rng() % 8));
            mlkem::ml_kem_decaps(b2, kp, t); mlkem::ml_kem_decaps(b3, kp, t); ++tamper;
            tamper_eq += memcmp(b2, a, 32) == 0; tamper_nondet += memcmp(b2, b3, 32) != 0; }
    }
    printf("stress,mlkem%d,seconds=%.0f,keypairs=%ld,exchanges=%ld,mismatches=%ld,tampered=%ld,tampered_gave_real_secret=%ld,"
           "tampered_nondeterministic=%ld\n", L, seconds, keys, ex, mism, tamper, tamper_eq, tamper_nondet);
}

// ---------------------------------------------------------------- selftest: deterministic digest of outputs
template <int L> static void selftest_level() {
    g_det = true; g_det_ctr = (uint64_t)L << 32;
    uint8_t acc[32] = {0}, tmp[64];
    for (int i = 0; i < 100; ++i) {
        mlkem::ML_KEM_KeyPair<L> kp; mlkem::ML_KEM_Ciphertext<L> c; uint8_t a[32], b[32];
        mlkem::ml_kem_keygen(kp); mlkem::ml_kem_encaps(a, c, kp.ek); mlkem::ml_kem_decaps(b, kp, c);
        std::vector<uint8_t> all(acc, acc + 32);
        all.insert(all.end(), kp.ek, kp.ek + sizeof kp.ek); all.insert(all.end(), kp.dk, kp.dk + sizeof kp.dk);
        all.insert(all.end(), (uint8_t *)&c, (uint8_t *)&c + sizeof c); all.insert(all.end(), a, a + 32); all.insert(all.end(), b, b + 32);
        mlkem::sha3_256(tmp, all.data(), all.size()); memcpy(acc, tmp, 32);
        if (memcmp(a, b, 32)) printf("selftest,mlkem%d,MISMATCH_at_%d\n", L, i);
    }
    printf("selftest,mlkem%d,digest=%s\n", L, to_hex(acc, 32).c_str()); g_det = false;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "see header for usage\n"); return 2; }
    std::string m = argv[1];
    timespec c0; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c0); double w0 = now_us();
    try {
        if (m == "ops") mode_ops(argv[2], atoi(argv[3]), atoi(argv[4]), argc > 5 ? argv[5] : "");
        else if (m == "rsakg") { int bits = atoi(argv[2]), cnt = atoi(argv[3]); double mx = atof(argv[4]), t0 = now_us();
            for (int i = 0; i < cnt && (now_us() - t0) / 1e6 < mx; ++i) { double a = now_us(); EVP_PKEY *k = rsa_keygen(bits);
                printf("rsakg,rsa%d,%d,%.3f\n", bits, i, now_us() - a); fflush(stdout); EVP_PKEY_free(k); } }
        else if (m == "genpem") { EVP_PKEY *k = rsa_keygen(atoi(argv[2])); FILE *f = fopen(argv[3], "w");
            PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr); fclose(f); }
        else if (m == "sizes") mode_sizes(argv[2], argv[3], argc > 4 ? argv[4] : "");
        else if (m == "amort") mode_amort(argv[2]);
        else if (m == "micro") mode_micro();
        else if (m == "ct") mode_ct(argv[2], atoi(argv[3]));
        else if (m == "stress") { int L = atoi(argv[2]); double s = atof(argv[3]);
            if (L == 512) stress<512>(s); else if (L == 768) stress<768>(s); else stress<1024>(s); }
        else if (m == "selftest") { selftest_level<512>(); selftest_level<768>(); selftest_level<1024>(); }
        else { fprintf(stderr, "unknown mode\n"); return 2; }
    } catch (const std::exception &e) { fprintf(stderr, "error: %s\n", e.what()); return 1; }
    timespec c1; clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c1); rusage ru; getrusage(RUSAGE_SELF, &ru);
    printf("proc,%s,%s,wall_s=%.3f,cpu_s=%.3f,peak_rss_kb=%ld,vol_ctxsw=%ld,invol_ctxsw=%ld\n", m.c_str(), argc > 2 ? argv[2] : "",
           (now_us() - w0) / 1e6, (c1.tv_sec - c0.tv_sec) + (c1.tv_nsec - c0.tv_nsec) / 1e9, ru.ru_maxrss, ru.ru_nvcsw, ru.ru_nivcsw);
}
