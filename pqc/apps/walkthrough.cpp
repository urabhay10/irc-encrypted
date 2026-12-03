// walkthrough.cpp — step-by-step ML-KEM-768 + HKDF + AES-256-GCM trace for live demos.
//
// Prints every value that is generated, sent over the wire, or kept secret,
// and re-derives Bob's decapsulation by hand (K-PKE.Decrypt -> G -> re-encrypt
// -> compare) to show it agrees with the library.
//
// Usage: ./walkthrough [--step] [--full] ["message"]
//   --step  pause (Enter) between steps
//   --full  print complete hex of ek / dk / ct instead of head..tail

#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#include "mlkem768.hpp"
#include "aead.hpp"
#include "symmetric.hpp"
#include "kpke.hpp"

using namespace mlkem;

namespace c {
const char *R = "\033[0m", *B = "\033[1m", *DIM = "\033[2m";
const char *RED = "\033[31m", *GRN = "\033[32m", *YEL = "\033[33m";
const char *BLU = "\033[34m", *MAG = "\033[35m", *CYN = "\033[36m";
}

static bool g_step = false, g_full = false;

static std::string hex(const uint8_t *p, size_t n) {
    static const char *d = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) { s += d[p[i] >> 4]; s += d[p[i] & 15]; }
    return s;
}

// Long buffers: first 32 + last 16 bytes unless --full.
static void dump(const char *label, const uint8_t *p, size_t n, const char *col) {
    std::printf("    %s%-26s%s %s(%zu B)%s\n", c::B, label, c::R, c::DIM, n, c::R);
    if (g_full || n <= 48) {
        std::string h = hex(p, n);
        for (size_t i = 0; i < h.size(); i += 64)
            std::printf("      %s%s%s\n", col, h.substr(i, 64).c_str(), c::R);
    } else {
        std::printf("      %s%s%s\n", col, hex(p, 32).c_str(), c::R);
        std::printf("      %s… %zu bytes …%s\n", c::DIM, n - 48, c::R);
        std::printf("      %s%s%s\n", col, hex(p + n - 16, 16).c_str(), c::R);
    }
}

static void sha(const char *label, const uint8_t *p, size_t n) {
    uint8_t h[32];
    sha3_256(h, p, n);
    std::printf("    %s%-26s%s %s%s%s\n", c::DIM, label, c::R, c::YEL, hex(h, 32).c_str(), c::R);
}

static void step(int i, const char *who, const char *title) {
    if (g_step && i > 1) {
        std::printf("\n%s  [Enter ↵]%s", c::DIM, c::R);
        std::fflush(stdout);
        std::string x; std::getline(std::cin, x);
    }
    std::printf("\n%s━━ Step %d ━━ %s%s%s — %s%s\n", c::B, i, c::CYN, who, c::R, c::B, title);
    std::printf("%s", c::R);
}

static void wire(const char *dir, const char *what, size_t n) {
    std::printf("    %s📡 ON THE WIRE  %s : %s (%zu B) — PUBLIC, an eavesdropper sees this%s\n",
                c::MAG, dir, what, n, c::R);
}

static void secret(const char *what) {
    std::printf("    %s🔒 SECRET: %s — never leaves this machine%s\n", c::RED, what, c::R);
}

static void check(const char *what, bool ok) {
    std::printf("    %s%s %s%s\n", ok ? c::GRN : c::RED, ok ? "✔" : "✘", what, c::R);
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

    using P = Params<768>;
    constexpr size_t EK = PublicKey::SIZE, DK = PrivateKey::SIZE, CT = Ciphertext::SIZE;
    constexpr size_t S_SIZE = P::k * N * 12 / 8;
    constexpr size_t U_SIZE = P::k * N * P::du / 8;

    std::printf("%s\n  ML-KEM-768 (NIST FIPS 203) + HKDF-SHA256 + AES-256-GCM — full trace%s\n", c::B, c::R);
    std::printf("  params: n=%d  q=%d  k=%d  η1=%d  η2=%d  du=%d  dv=%d   (security ≈ AES-192, NIST level 3)\n",
                N, Q, P::k, P::eta1, P::eta2, P::du, P::dv);
    std::printf("  sizes : ek=%zu B   dk=%zu B   ct=%zu B   shared secret=32 B\n", EK, DK, CT);
    std::printf("  hashes: H=SHA3-256   G=SHA3-512   J=SHAKE-256   (all Keccak, implemented in src/symmetric.cpp)\n");

    // ── 1. Bob: KeyGen ──────────────────────────────────────────────────────
    step(1, "Bob", "ML-KEM.KeyGen()  (FIPS 203 Alg. 16)");
    auto kp = MLKEM768::generate();
    const uint8_t *dk = kp.sk.bytes.data();
    std::printf("    seeds d, z ← getrandom(); A = SampleNTT(ρ); s,e ← CBD_η1; t̂ = Â·ŝ + ê\n");
    dump("ek  = t̂ (1152) ‖ ρ (32)", kp.pk.bytes, EK, c::GRN);
    dump("ρ  (seed that expands A)", kp.pk.bytes + EK - 32, 32, c::GRN);
    dump("dk  (decapsulation key)", dk, DK, c::RED);
    std::printf("    %sdk layout: dk_pke=ŝ (%zu) ‖ ek (%zu) ‖ H(ek) (32) ‖ z (32)%s\n", c::DIM, S_SIZE, EK, c::R);
    uint8_t h_ek[32];
    H(h_ek, kp.pk.bytes, EK);
    dump("H(ek) = SHA3-256(ek)", h_ek, 32, c::YEL);
    check("H(ek) stored inside dk matches SHA3-256(ek)", !std::memcmp(h_ek, dk + S_SIZE + EK, 32));
    check("copy of ek inside dk matches ek", !std::memcmp(kp.pk.bytes, dk + S_SIZE, EK));
    dump("z  (implicit-rejection seed)", dk + DK - 32, 32, c::RED);
    secret("dk (ŝ, z)");
    wire("Bob → Alice", "ek", EK);

    // ── 2. Alice: Encaps ────────────────────────────────────────────────────
    step(2, "Alice", "ML-KEM.Encaps(ek)  (FIPS 203 Alg. 17)");
    std::printf("    m ← random 32 B;  (K, r) = G(m ‖ H(ek));  c = K-PKE.Encrypt(ek, m, r)\n");
    auto [ss_alice, ct] = MLKEM768::encapsulate(kp.pk);
    dump("c  = u (960) ‖ v (128)", ct.bytes, CT, c::MAG);
    dump("u  (compressed, du=10 bits)", ct.bytes, U_SIZE, c::MAG);
    dump("v  (compressed, dv=4 bits)", ct.bytes + U_SIZE, CT - U_SIZE, c::MAG);
    dump("K  = shared secret (Alice)", ss_alice.data(), 32, c::RED);
    secret("K, m, r");
    wire("Alice → Bob", "ciphertext c", CT);

    // ── 3. Bob: Decaps, traced by hand ──────────────────────────────────────
    step(3, "Bob", "ML-KEM.Decaps(dk, c)  (FIPS 203 Alg. 18) — traced");
    K_PKE_Key<768> pke;
    std::memcpy(pke.dk, dk, S_SIZE);
    std::memcpy(pke.ek, dk + S_SIZE, EK);
    K_PKE_Ciphertext<768> pc;
    std::memcpy(pc.u, ct.bytes, sizeof pc.u);
    std::memcpy(pc.v, ct.bytes + U_SIZE, sizeof pc.v);

    uint8_t m2[32];
    k_pke_decrypt<768>(m2, pke, pc);
    dump("m' = K-PKE.Decrypt(ŝ, c)", m2, 32, c::RED);
    std::printf("    %s(m' = Decompress(v − ŝᵀ·u): the noise cancels, each bit is rounded back)%s\n", c::DIM, c::R);
    uint8_t gin[64], gout[64];
    std::memcpy(gin, m2, 32);
    std::memcpy(gin + 32, h_ek, 32);
    G(gout, gin, 64);
    dump("K' = G(m' ‖ H(ek))[0:32]", gout, 32, c::RED);
    dump("r' = G(m' ‖ H(ek))[32:64]", gout + 32, 32, c::RED);
    K_PKE_Ciphertext<768> pc2;
    k_pke_encrypt<768>(pc2, pke, m2, gout + 32);
    bool reenc = !std::memcmp(pc.u, pc2.u, sizeof pc.u) && !std::memcmp(pc.v, pc2.v, sizeof pc.v);
    sha("SHA3-256(c)  received", ct.bytes, CT);
    uint8_t c2[CT];
    std::memcpy(c2, pc2.u, sizeof pc2.u);
    std::memcpy(c2 + U_SIZE, pc2.v, sizeof pc2.v);
    sha("SHA3-256(c') re-encrypted", c2, CT);
    check("re-encryption c' == c  →  accept K'  (Fujisaki–Okamoto check)", reenc);

    auto ss_bob = MLKEM768::decapsulate(ct, kp.sk);
    dump("K  = library decaps (Bob)", ss_bob.data(), 32, c::RED);
    check("hand-traced K' == library decaps", !std::memcmp(gout, ss_bob.data(), 32));
    bool same = !std::memcmp(ss_alice.data(), ss_bob.data(), 32);
    check("Alice's K == Bob's K   — SHARED SECRET ESTABLISHED", same);
    std::printf("    %sK itself was never transmitted.%s\n", c::DIM, c::R);

    // ── 4. HKDF ─────────────────────────────────────────────────────────────
    step(4, "both", "session key = HKDF-SHA256(K, \"mlkem-aes256gcm-session-v1\")");
    auto key_a = hkdf_sha256(ss_alice.data(), 32, "mlkem-aes256gcm-session-v1");
    auto key_b = hkdf_sha256(ss_bob.data(), 32, "mlkem-aes256gcm-session-v1");
    dump("AES-256 key (Alice)", key_a.data(), 32, c::RED);
    dump("AES-256 key (Bob)", key_b.data(), 32, c::RED);
    check("both sides hold the same AES key", !std::memcmp(key_a.data(), key_b.data(), 32));
    secret("AES session key");

    // ── 5. Alice encrypts ───────────────────────────────────────────────────
    step(5, "Alice", "AES-256-GCM encrypt");
    std::printf("    plaintext: %s\"%s\"%s  (%zu B)\n", c::GRN, msg.c_str(), c::R, msg.size());
    dump("plaintext bytes", reinterpret_cast<const uint8_t *>(msg.data()), msg.size(), c::GRN);
    auto enc = aes256gcm_encrypt(key_a, reinterpret_cast<const uint8_t *>(msg.data()), msg.size());
    dump("nonce (random 96-bit)", enc.nonce.data(), enc.nonce.size(), c::MAG);
    dump("ciphertext", enc.ciphertext.data(), enc.ciphertext.size(), c::MAG);
    dump("GCM auth tag (128-bit)", enc.tag.data(), enc.tag.size(), c::MAG);
    wire("Alice → Bob", "nonce ‖ ciphertext ‖ tag", 12 + enc.ciphertext.size() + 16);

    // ── 6. Bob decrypts ─────────────────────────────────────────────────────
    step(6, "Bob", "AES-256-GCM decrypt + verify tag");
    auto pt = aes256gcm_decrypt(key_b, enc.ciphertext.data(), enc.ciphertext.size(), enc.tag, enc.nonce);
    std::string got(pt.begin(), pt.end());
    std::printf("    Bob reads: %s%s\"%s\"%s\n", c::B, c::GRN, got.c_str(), c::R);
    check("tag verified, message intact", got == msg);

    // ── 7. Attacks ──────────────────────────────────────────────────────────
    step(7, "Eve", "tampering tests");
    Ciphertext bad = ct;
    bad.bytes[0] ^= 0x01;
    std::printf("    (a) flip 1 bit of the KEM ciphertext c, give it to Bob\n");
    auto ss_bad = MLKEM768::decapsulate(bad, kp.sk);
    uint8_t jin[32 + CT], kreject[32];
    std::memcpy(jin, dk + DK - 32, 32);
    std::memcpy(jin + 32, bad.bytes, CT);
    J(kreject, 32, jin, sizeof jin);
    dump("Bob's K on tampered c", ss_bad.data(), 32, c::RED);
    dump("J(z ‖ c_tampered)", kreject, 32, c::YEL);
    check("re-encryption mismatch → implicit rejection: K = J(z‖c), a random-looking key",
          !std::memcmp(ss_bad.data(), kreject, 32));
    check("rejected key ≠ real K (no error leaked, Eve learns nothing)",
          std::memcmp(ss_bad.data(), ss_alice.data(), 32) != 0);

    std::printf("    (b) flip 1 bit of the AES ciphertext\n");
    auto tampered = enc.ciphertext;
    if (!tampered.empty()) tampered[0] ^= 0x01;
    bool rejected = false;
    try { aes256gcm_decrypt(key_b, tampered.data(), tampered.size(), enc.tag, enc.nonce); }
    catch (const std::exception &e) { rejected = true; std::printf("    %sdecrypt threw: %s%s\n", c::DIM, e.what(), c::R); }
    check("GCM tag check fails → message rejected", rejected);

    // ── Summary ─────────────────────────────────────────────────────────────
    std::printf("\n%s━━ Summary ━━%s\n", c::B, c::R);
    std::printf("  %sSent (public):%s ek %zu B, c %zu B, nonce 12 B, AES ct %zu B, tag 16 B\n",
                c::MAG, c::R, EK, CT, enc.ciphertext.size());
    std::printf("  %sNever sent   :%s dk (ŝ, z), m, r, shared K, AES key\n", c::RED, c::R);
    std::printf("  %sShared result:%s both sides derived the same 32-byte K → same AES-256 key\n", c::GRN, c::R);
    std::printf("  Security: recovering K from (ek, c) = solving Module-LWE — no known efficient quantum algorithm.\n\n");
    return (same && reenc && got == msg && rejected) ? 0 : 1;
}
