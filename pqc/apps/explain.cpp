// explain.cpp — explained, step-by-step ML-KEM-768 + HKDF + AES-256-GCM demo.
//
// Shows the actual numbers inside ML-KEM (small secrets s, e, r; the public
// matrix A; t = A·s + e; how message bits become 0 / 1665; how decryption
// rounds the noise away), not just hex. Every displayed value is checked
// against the library: our recomputed ciphertext must equal the bytes produced
// by k_pke_encrypt, and our decryption must equal the library's decapsulation.
//
// Usage: ./explain [--step] [--full] ["message"]
//   --step  pause (Enter) between steps        --full  print complete hex dumps

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <map>
#include <string>
#include <vector>
#include <sys/random.h>

#include "mlkem768.hpp"
#include "aead.hpp"
#include "symmetric.hpp"
#include "kpke.hpp"
#include "poly.hpp"
#include "polyvec.hpp"
#include "serialize.hpp"
#include "sampling.hpp"
#include "cbd.hpp"
#include "compress.hpp"

using namespace mlkem;

namespace c {
const char *R = "\033[0m", *B = "\033[1m", *DIM = "\033[2m";
const char *RED = "\033[31m", *GRN = "\033[32m", *YEL = "\033[33m";
const char *BLU = "\033[34m", *MAG = "\033[35m", *CYN = "\033[36m";
}

using P = Params<768>;
static constexpr int K = P::k;
static constexpr size_t EK = PublicKey::SIZE, DK = PrivateKey::SIZE, CT = Ciphertext::SIZE;
static constexpr size_t S_SIZE = K * N * 12 / 8;
static constexpr size_t U_SIZE = K * N * P::du / 8;
static constexpr int HALF_Q = (Q + 1) / 2;   // 1665

static bool g_step = false, g_full = false;

// ── printing helpers ─────────────────────────────────────────────────────────
static std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

static void dump(const char *label, const uint8_t *p, size_t n, const char *col) {
    if (g_full || n <= 32) {
        std::string h = hex(p, n);
        std::printf("    %-24s %s(%zu B)%s\n", label, c::DIM, n, c::R);
        for (size_t i = 0; i < h.size(); i += 64)
            std::printf("      %s%s%s\n", col, h.substr(i, 64).c_str(), c::R);
    } else {
        std::printf("    %-24s %s%s…%s%s %s(%zu B)%s\n", label, col, hex(p, 16).c_str(),
                    hex(p + n - 4, 4).c_str(), c::R, c::DIM, n, c::R);
    }
}

static void say(const char *s) { std::printf("    %s%s%s\n", c::DIM, s, c::R); }
static void line() { std::printf("\n"); }

static void step(int i, const char *who, const char *title, const char *plain) {
    if (g_step) {
        std::printf("\n%s  [Enter ↵ for next step]%s", c::DIM, c::R);
        std::fflush(stdout);
        std::string x; std::getline(std::cin, x);
    }
    std::printf("\n%s══ Step %d ═══ %s%s%s ═══ %s%s\n", c::B, i, c::CYN, who, c::R, c::B, title);
    std::printf("%s  ▶ %s%s\n\n", c::R, plain, c::R);
}

static void wire(const char *dir, const char *what, size_t n) {
    std::printf("\n    %s📡 SENT %s : %s (%zu B) — public, Eve can see this%s\n",
                c::MAG, dir, what, n, c::R);
}
static void secret(const char *what) {
    std::printf("    %s🔒 kept secret: %s%s\n", c::RED, what, c::R);
}
static void check(const char *what, bool ok) {
    std::printf("    %s%s %s%s\n", ok ? c::GRN : c::RED, ok ? "✔" : "✘", what, c::R);
}

// ── math helpers ─────────────────────────────────────────────────────────────
static int modq(int x) { x %= Q; return x < 0 ? x + Q : x; }
static int centered(int x) { x = modq(x); return x > Q / 2 ? x - Q : x; }

static void coeffs(const char *label, const Poly &p, int n, bool center, const char *col) {
    std::printf("    %-24s %s[", label, col);
    for (int i = 0; i < n; ++i)
        std::printf("%s%d", i ? ", " : "", center ? centered(p.coeffs[i]) : modq(p.coeffs[i]));
    std::printf(", …]%s\n", c::R);
}

template<int KK>
static void histogram(const char *label, const PolyVec<KK> &v) {
    std::map<int, int> h;
    for (int i = 0; i < KK; ++i)
        for (int j = 0; j < N; ++j) ++h[centered(v.vec[i].coeffs[j])];
    std::printf("    %-24s %s", label, c::DIM);
    for (auto [val, cnt] : h) std::printf("%+d:%d  ", val, cnt);
    std::printf("(all %d coefficients)%s\n", KK * N, c::R);
}

template<int KK>
static void range(const char *label, const PolyVec<KK> &v) {
    int lo = Q, hi = -1;
    for (int i = 0; i < KK; ++i)
        for (int j = 0; j < N; ++j) { int x = modq(v.vec[i].coeffs[j]); lo = std::min(lo, x); hi = std::max(hi, x); }
    std::printf("    %-24s %smin %d, max %d over %d coefficients → looks uniformly random in [0, %d]%s\n",
                label, c::DIM, lo, hi, KK * N, Q - 1, c::R);
}

static void A_hat(Poly &a, const uint8_t *rho, int i, int j) {  // Â[i][j]
    uint8_t seed[34];
    std::memcpy(seed, rho, 32);
    seed[32] = static_cast<uint8_t>(j);
    seed[33] = static_cast<uint8_t>(i);
    sample_ntt(a, seed);
}

static void sample_small(Poly &p, const uint8_t seed[32], uint8_t ctr, int eta) {
    uint8_t buf[3 * 64];
    PRF(buf, eta * 64, seed, ctr);
    cbd_eta(p, buf, eta);
}

static int bit(const uint8_t *m, int i) { return (m[i / 8] >> (i % 8)) & 1; }

// number line 0..q-1: '●' marks x, ':' marks the decision boundaries q/4, 3q/4
static std::string ruler(int x) {
    const int W = 48;
    std::string s;
    int pos = x * W / Q, b1 = (Q / 4) * W / Q, b2 = (3 * Q / 4) * W / Q, mid = HALF_Q * W / Q;
    for (int i = 0; i < W; ++i) s += (i == pos) ? "●" : (i == b1 || i == b2) ? ":" : (i == mid) ? "┆" : "─";
    return s;
}

int main(int argc, char **argv) {
    std::string msg;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--step")) g_step = true;
        else if (!std::strcmp(argv[i], "--full")) g_full = true;
        else msg = argv[i];
    }
    if (msg.empty()) {
        std::printf("Message Alice sends to Bob: ");
        std::getline(std::cin, msg);
        if (msg.empty()) msg = "Hello sir, this is post-quantum secure";
    }

    // ── Overview ────────────────────────────────────────────────────────────
    std::printf("\n%s  ML-KEM-768 (NIST FIPS 203) — how Alice and Bob agree on a key that a quantum computer can't steal%s\n\n", c::B, c::R);
    std::printf("        %sBob%s                                         %sAlice%s\n", c::CYN, c::R, c::CYN, c::R);
    std::printf("   1. KeyGen → public key ek ───────────────────────▶\n");
    std::printf("                                                    2. Encaps(ek) → secret K + ciphertext c\n");
    std::printf("      ◀──────────────────────────────────────── c\n");
    std::printf("   3. Decaps(dk, c) → same secret K\n");
    std::printf("   4–6. both turn K into an AES-256 key ═══ encrypted chat ═══▶\n\n");
    std::printf("  %sAll arithmetic is on polynomials with 256 coefficients, each a number mod q = %d.%s\n", c::DIM, Q, c::R);
    std::printf("  %sML-KEM-768: k = %d (3×3 matrix of polynomials), secrets are tiny (−%d…%d), ciphertext is compressed (u: %d bits, v: %d bits).%s\n",
                c::DIM, K, P::eta1, P::eta1, P::du, P::dv, c::R);
    std::printf("  %sSecurity rests on Module-LWE: recovering s from (A, A·s + e) — no known efficient classical or quantum algorithm.%s\n", c::DIM, c::R);

    // ── 1. Bob: KeyGen ──────────────────────────────────────────────────────
    step(1, "Bob", "KeyGen — make a public key that hides a secret",
         "Bob picks a SMALL secret s and SMALL noise e, a big random public matrix A, and publishes t = A·s + e.");
    auto kp = MLKEM768::generate();
    const uint8_t *dk = kp.sk.bytes.data();
    const uint8_t *rho = kp.pk.bytes + S_SIZE;

    PolyVec<K> s_hat, s, t_hat, t, e;
    for (int i = 0; i < K; ++i) {
        poly_byte_decode(s_hat.vec[i], dk + i * N * 12 / 8, 12);
        poly_byte_decode(t_hat.vec[i], kp.pk.bytes + i * N * 12 / 8, 12);
    }
    s = s_hat; polyvec_from_ntt(s);
    t = t_hat; polyvec_from_ntt(t);
    for (int i = 0; i < K; ++i) {          // e = t − A·s  (only Bob can compute this)
        Poly acc, a, tmp;
        for (int j = 0; j < K; ++j) { A_hat(a, rho, i, j); poly_pointwise_mul(tmp, a, s_hat.vec[j]); poly_add(acc, acc, tmp); }
        poly_sub(e.vec[i], t_hat.vec[i], acc);
        poly_from_ntt(e.vec[i]);
    }
    Poly a00; A_hat(a00, rho, 0, 0);

    dump("ρ  (32-byte seed)", rho, 32, c::GRN);
    coeffs("A[0][0] = expand(ρ)", a00, 10, false, c::GRN);
    say("  A is 3×3 polynomials, regenerated by anyone from ρ (so only 32 bytes are sent, not the matrix).");
    coeffs("s[0]  secret", s.vec[0], 16, true, c::RED);
    histogram("  all of s:", s);
    coeffs("e[0]  noise", e.vec[0], 16, true, c::RED);
    histogram("  all of e:", e);
    coeffs("t[0] = (A·s + e)[0]", t.vec[0], 10, false, c::GRN);
    range("  all of t:", t);
    line();
    say("Why this is safe: Eve sees A and t. Without e, solving A·s = t is school-level linear algebra.");
    say("The tiny noise e turns it into Module-LWE (768 unknowns) — the hard problem ML-KEM is built on.");
    line();
    dump("ek = encode(t) ‖ ρ", kp.pk.bytes, EK, c::GRN);
    dump("dk = s ‖ ek ‖ H(ek) ‖ z", dk, DK, c::RED);
    uint8_t h_ek[32];
    H(h_ek, kp.pk.bytes, EK);
    dump("H(ek) = SHA3-256(ek)", h_ek, 32, c::YEL);
    say("  H(ek) is a fingerprint of Bob's public key; it is mixed into K so K is bound to this exact key.");
    dump("z  (random 32 B)", dk + DK - 32, 32, c::RED);
    say("  z is a backup secret used only if someone tampers with a ciphertext (Step 7).");
    check("H(ek) stored inside dk equals SHA3-256(ek)", !std::memcmp(h_ek, dk + S_SIZE + EK, 32));
    secret("s, e, z (dk = 2400 B)");
    wire("Bob → Alice", "public key ek = t ‖ ρ", EK);

    // ── 2. Alice: Encaps ────────────────────────────────────────────────────
    step(2, "Alice", "Encaps — lock a random secret inside Bob's public key",
         "Alice picks a random 256-bit m, hides each bit as 0 or q/2 under noise, and derives K from m.");
    uint8_t m[32];
    if (getrandom(m, 32, 0) != 32) { std::perror("getrandom"); return 1; }
    std::string mbits;
    for (int i = 0; i < 32; ++i) mbits += char('0' + bit(m, i));
    dump("m  (random 32 B)", m, 32, c::RED);
    std::printf("    %-24s %s%s…%s  %s(256 bits, one per coefficient)%s\n", "m as bits", c::RED, mbits.c_str(), c::R, c::DIM, c::R);
    say("  Note: ML-KEM does not encrypt the chat text. It transports this random m; AES encrypts the text later.");
    line();
    uint8_t gin[64], g[64];
    std::memcpy(gin, m, 32); std::memcpy(gin + 32, h_ek, 32);
    G(g, gin, 64);
    std::printf("    %s(K, r_seed) = G(m ‖ H(ek)) = SHA3-512(…)%s\n", c::B, c::R);
    dump("K  = first 32 B", g, 32, c::RED);
    dump("r_seed = last 32 B", g + 32, 32, c::RED);
    say("  Everything below is derived deterministically from m — that lets Bob re-check it in Step 3.");
    line();

    PolyVec<K> r, e1, u;
    Poly e2, v;
    for (int i = 0; i < K; ++i) sample_small(r.vec[i], g + 32, i, P::eta1);
    for (int i = 0; i < K; ++i) sample_small(e1.vec[i], g + 32, K + i, P::eta2);
    sample_small(e2, g + 32, 2 * K, P::eta2);
    PolyVec<K> r_hat = r; polyvec_to_ntt(r_hat);
    for (int i = 0; i < K; ++i) {          // u = Aᵀ·r + e1
        Poly acc, a, tmp;
        for (int j = 0; j < K; ++j) { A_hat(a, rho, j, i); poly_pointwise_mul(tmp, a, r_hat.vec[j]); poly_add(acc, acc, tmp); }
        poly_from_ntt(acc);
        poly_add(u.vec[i], acc, e1.vec[i]);
    }
    Poly tr;                               // v = tᵀ·r + e2 + 1665·m
    { Poly tmp; for (int j = 0; j < K; ++j) { poly_pointwise_mul(tmp, t_hat.vec[j], r_hat.vec[j]); poly_add(tr, tr, tmp); } poly_from_ntt(tr); }
    for (int i = 0; i < N; ++i) v.coeffs[i] = static_cast<int16_t>(modq(tr.coeffs[i] + e2.coeffs[i] + bit(m, i) * HALF_Q));

    coeffs("r[0]  small (from r_seed)", r.vec[0], 16, true, c::RED);
    histogram("  all of r:", r);
    std::printf("    %su = Aᵀ·r + e1%s                %s(3 polynomials — a fresh LWE sample)%s\n", c::B, c::R, c::DIM, c::R);
    coeffs("u[0]", u.vec[0], 10, false, c::MAG);
    std::printf("    %sv = tᵀ·r + e2 + 1665·m%s       %s(the message bits ride on top of a big random mask)%s\n", c::B, c::R, c::DIM, c::R);
    std::printf("\n    %s  i   m_i   1665·m_i   mask tᵀr+e2      v_i%s\n", c::DIM, c::R);
    for (int i = 0; i < 8; ++i)
        std::printf("    %4d   %s%d%s   %8d   %11d   %s%6d%s\n", i, c::YEL, bit(m, i), c::R, bit(m, i) * HALF_Q,
                    modq(tr.coeffs[i] + e2.coeffs[i]), c::MAG, modq(v.coeffs[i]), c::R);
    say("  bit 0 → add 0, bit 1 → add 1665 (= q/2, the farthest point from 0). The mask makes v look random.");
    line();

    // compress exactly like the library, and compare to the library's ciphertext
    K_PKE_Key<768> pke;
    std::memcpy(pke.dk, dk, S_SIZE);
    std::memcpy(pke.ek, kp.pk.bytes, EK);
    K_PKE_Ciphertext<768> lib_ct;
    k_pke_encrypt<768>(lib_ct, pke, m, g + 32);
    uint8_t my_u[U_SIZE] = {}, my_v[CT - U_SIZE] = {};
    { int bp = 0; for (int i = 0; i < K; ++i) for (int j = 0; j < N; ++j) { int x = compress_d(modq(u.vec[i].coeffs[j]), P::du); for (int b = 0; b < P::du; ++b, ++bp) if ((x >> b) & 1) my_u[bp / 8] |= 1 << (bp % 8); } }
    { int bp = 0; for (int j = 0; j < N; ++j) { int x = compress_d(modq(v.coeffs[j]), P::dv); for (int b = 0; b < P::dv; ++b, ++bp) if ((x >> b) & 1) my_v[bp / 8] |= 1 << (bp % 8); } }
    std::printf("    %sCompress%s: u keeps the top %d of 12 bits, v keeps the top %d → ciphertext shrinks to %zu B (adds a little more noise)\n",
                c::B, c::R, P::du, P::dv, CT);
    Ciphertext ct;
    std::memcpy(ct.bytes, lib_ct.u, U_SIZE);
    std::memcpy(ct.bytes + U_SIZE, lib_ct.v, CT - U_SIZE);
    dump("c = compress(u) ‖ compress(v)", ct.bytes, CT, c::MAG);
    check("the numbers shown above compress to exactly the library's ciphertext bytes",
          !std::memcmp(my_u, lib_ct.u, U_SIZE) && !std::memcmp(my_v, lib_ct.v, CT - U_SIZE));
    secret("m, r, e1, e2, K");
    wire("Alice → Bob", "ciphertext c", CT);

    // ── 3. Bob: Decaps ──────────────────────────────────────────────────────
    step(3, "Bob", "Decaps — use s to strip the mask and read m",
         "w = v − sᵀ·u = 1665·m + (eᵀr + e2 − sᵀe1). The big terms cancel; only m plus SMALL noise remain.");
    PolyVec<K> ud;
    Poly vd, w;
    { int bp = 0; for (int i = 0; i < K; ++i) for (int j = 0; j < N; ++j) { int x = 0; for (int b = 0; b < P::du; ++b, ++bp) x |= ((ct.bytes[bp / 8] >> (bp % 8)) & 1) << b; ud.vec[i].coeffs[j] = decompress_d(x, P::du); } }
    { int bp = 0; for (int j = 0; j < N; ++j) { int x = 0; for (int b = 0; b < P::dv; ++b, ++bp) x |= ((ct.bytes[U_SIZE + bp / 8] >> (bp % 8)) & 1) << b; vd.coeffs[j] = decompress_d(x, P::dv); } }
    { PolyVec<K> uh = ud; polyvec_to_ntt(uh); Poly acc, tmp; for (int j = 0; j < K; ++j) { poly_pointwise_mul(tmp, s_hat.vec[j], uh.vec[j]); poly_add(acc, acc, tmp); } poly_from_ntt(acc); poly_sub(w, vd, acc); }

    std::printf("    %sRead each coefficient: near 0 (or q) → bit 0, near 1665 → bit 1.  Boundaries at 832 and 2497.%s\n\n", c::DIM, c::R);
    std::printf("    %s  i      w_i  noise   0 %s        832       1665       2497      3328%s\n", c::DIM, "", c::R);
    uint8_t m2[32] = {};
    int max_noise = 0;
    for (int i = 0; i < N; ++i) {
        int x = modq(w.coeffs[i]);
        int b = compress_d(x, 1) & 1;
        m2[i / 8] |= b << (i % 8);
        max_noise = std::max(max_noise, std::abs(centered(x - bit(m, i) * HALF_Q)));
        if (i < 12)
            std::printf("    %4d  %6d  %+5d   %s%s%s  → %s%d%s %s\n", i, x, centered(x - bit(m, i) * HALF_Q),
                        b ? c::YEL : c::BLU, ruler(x).c_str(), c::R, c::B, b, c::R,
                        b == bit(m, i) ? "✔" : "✘");
    }
    line();
    std::printf("    largest noise over all 256 coefficients: %s%d%s   vs   allowed before a bit flips: %s%d%s\n",
                c::B, max_noise, c::R, c::B, Q / 4, c::R);
    say("  (FIPS 203: probability of a wrong bit ≈ 2⁻¹⁶⁴ — practically never.)");
    uint8_t m_lib[32];
    k_pke_decrypt<768>(m_lib, pke, lib_ct);
    check("Bob recovered m' = m  (all 256 bits)", !std::memcmp(m2, m, 32));
    check("same as the library's K-PKE.Decrypt", !std::memcmp(m2, m_lib, 32));
    line();
    std::printf("    %sThen Bob redoes Alice's work to make sure c is genuine (Fujisaki–Okamoto check):%s\n", c::B, c::R);
    uint8_t g2[64];
    std::memcpy(gin, m2, 32);
    G(g2, gin, 64);
    K_PKE_Ciphertext<768> c2;
    k_pke_encrypt<768>(c2, pke, m2, g2 + 32);
    uint8_t h1[32], h2[32], cbytes2[CT];
    std::memcpy(cbytes2, c2.u, U_SIZE); std::memcpy(cbytes2 + U_SIZE, c2.v, CT - U_SIZE);
    sha3_256(h1, ct.bytes, CT); sha3_256(h2, cbytes2, CT);
    say("  (K', r') = G(m' ‖ H(ek));  c' = Encrypt(ek, m', r')");
    dump("SHA3-256(c)  received", h1, 32, c::YEL);
    dump("SHA3-256(c') rebuilt", h2, 32, c::YEL);
    check("c' == c → ciphertext is genuine, accept K'", !std::memcmp(h1, h2, 32));
    auto ss_bob = MLKEM768::decapsulate(ct, kp.sk);
    dump("K  (Alice)", g, 32, c::RED);
    dump("K' (Bob, library decaps)", ss_bob.data(), 32, c::RED);
    bool same = !std::memcmp(g, ss_bob.data(), 32);
    check("SAME 32-byte secret on both sides — and K was never sent", same);

    // ── 4. HKDF ─────────────────────────────────────────────────────────────
    step(4, "both", "turn K into an AES key",
         "HKDF-SHA256(K, label) — a standard key-derivation step; the label separates this use of K from any other.");
    auto key_a = hkdf_sha256(g, 32, "mlkem-aes256gcm-session-v1");
    auto key_b = hkdf_sha256(ss_bob.data(), 32, "mlkem-aes256gcm-session-v1");
    dump("AES-256 key (Alice)", key_a.data(), 32, c::RED);
    dump("AES-256 key (Bob)", key_b.data(), 32, c::RED);
    check("identical", !std::memcmp(key_a.data(), key_b.data(), 32));

    // ── 5. Alice encrypts ───────────────────────────────────────────────────
    step(5, "Alice", "encrypt the chat message with AES-256-GCM",
         "Fresh random nonce each message; GCM also produces a 16-byte tag that detects any change.");
    auto enc = aes256gcm_encrypt(key_a, reinterpret_cast<const uint8_t *>(msg.data()), msg.size());
    size_t show = std::min<size_t>(msg.size(), 16);
    std::printf("    %-10s", "text");
    for (size_t i = 0; i < show; ++i) std::printf("  %c", msg[i] == ' ' ? '_' : msg[i]);
    std::printf("%s\n    %-10s%s", show < msg.size() ? " …" : "", "bytes", c::GRN);
    for (size_t i = 0; i < show; ++i) std::printf(" %02x", (uint8_t)msg[i]);
    std::printf("%s\n    %-10s%s", c::R, "encrypted", c::MAG);
    for (size_t i = 0; i < show; ++i) std::printf(" %02x", enc.ciphertext[i]);
    std::printf("%s\n\n", c::R);
    dump("nonce (12 B, random)", enc.nonce.data(), 12, c::MAG);
    dump("tag (16 B)", enc.tag.data(), 16, c::MAG);
    wire("Alice → Bob", "nonce ‖ encrypted bytes ‖ tag", 12 + enc.ciphertext.size() + 16);

    // ── 6. Bob decrypts ─────────────────────────────────────────────────────
    step(6, "Bob", "decrypt and verify", "Bob checks the tag first; only if it matches does he get the text.");
    auto pt = aes256gcm_decrypt(key_b, enc.ciphertext.data(), enc.ciphertext.size(), enc.tag, enc.nonce);
    std::string got(pt.begin(), pt.end());
    std::printf("    Bob reads: %s%s\"%s\"%s\n", c::B, c::GRN, got.c_str(), c::R);
    check("tag valid, text identical", got == msg);

    // ── 7. Attacks ──────────────────────────────────────────────────────────
    step(7, "Eve", "what if an attacker changes the data in transit?",
         "Both layers detect it — and ML-KEM does so without telling the attacker anything.");
    Ciphertext bad = ct;
    bad.bytes[0] ^= 0x01;
    std::printf("    %s(a) Eve flips 1 bit of the KEM ciphertext c%s\n", c::B, c::R);
    K_PKE_Ciphertext<768> badp;
    std::memcpy(badp.u, bad.bytes, U_SIZE); std::memcpy(badp.v, bad.bytes + U_SIZE, CT - U_SIZE);
    uint8_t mb[32];
    k_pke_decrypt<768>(mb, pke, badp);
    int flipped = 0;
    for (int i = 0; i < N; ++i) flipped += bit(mb, i) != bit(m, i);
    std::printf("    m' bits changed by the flip: %d of 256  %s(noise tolerance absorbs small changes)%s\n", flipped, c::DIM, c::R);
    say("  But re-encrypting m' gives the ORIGINAL c, which ≠ tampered c → rejected.");
    auto ss_bad = MLKEM768::decapsulate(bad, kp.sk);
    uint8_t jin[32 + CT], kreject[32];
    std::memcpy(jin, dk + DK - 32, 32); std::memcpy(jin + 32, bad.bytes, CT);
    J(kreject, 32, jin, sizeof jin);
    dump("Bob's K now", ss_bad.data(), 32, c::RED);
    dump("J(z ‖ tampered c)", kreject, 32, c::YEL);
    check("implicit rejection: Bob silently uses K = J(z ‖ c), a key unrelated to the real one", !std::memcmp(ss_bad.data(), kreject, 32));
    say("  No error message is sent, so Eve can't learn anything by sending modified ciphertexts.");
    line();
    std::printf("    %s(b) Eve flips 1 bit of the AES-encrypted message%s\n", c::B, c::R);
    auto tampered = enc.ciphertext;
    if (!tampered.empty()) tampered[0] ^= 0x01;
    bool rejected = false;
    try { aes256gcm_decrypt(key_b, tampered.data(), tampered.size(), enc.tag, enc.nonce); }
    catch (const std::exception &ex) { rejected = true; std::printf("    %s%s%s\n", c::DIM, ex.what(), c::R); }
    check("GCM tag mismatch → message rejected", rejected);

    // ── Summary ─────────────────────────────────────────────────────────────
    if (g_step) { std::printf("\n%s  [Enter ↵ for summary]%s", c::DIM, c::R); std::fflush(stdout); std::string x; std::getline(std::cin, x); }
    std::printf("\n%s══ Who knows what ══%s\n\n", c::B, c::R);
    std::printf("    %-34s %-6s %-6s %-6s\n", "", "Bob", "Alice", "Eve");
    auto row = [](const char *what, bool b, bool a, bool e) {
        auto f = [](bool x) { return x ? "\033[32m  ✔   \033[0m" : "\033[31m  ✘   \033[0m"; };
        std::printf("    %-34s %s %s %s\n", what, f(b), f(a), f(e));
    };
    row("public key ek (A via ρ, t)", true, true, true);
    row("Bob's secret s, noise e, z", true, false, false);
    row("random m, r, e1, e2", true, true, false);
    row("ciphertext c (u, v)", true, true, true);
    row("shared secret K, AES key", true, true, false);
    row("nonce, encrypted text, tag", true, true, true);
    row("the chat message", true, true, false);
    std::printf("\n    Sent on the wire: ek %zu B + c %zu B once, then %zu B per message (text + 28 B).\n", EK, CT, 12 + enc.ciphertext.size() + 16);
    std::printf("    Eve's only path to K is solving Module-LWE — no known efficient quantum algorithm (Shor does not apply).\n\n");

    return (same && got == msg && rejected && !std::memcmp(m2, m, 32)) ? 0 : 1;
}
