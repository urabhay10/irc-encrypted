#pragma once
// =============================================================================
//  crypto.hpp — ML-KEM-768 + AES-256-GCM for Quantum IRC
//
//  Included by client.cpp only. The server never touches crypto — it is a
//  blind relay that only forwards opaque hex blobs.
//
//  Key sizes (ML-KEM-768):
//    Public key (ek):  1184 bytes → 2368 hex chars
//    Secret key (dk):  2400 bytes → 4800 hex chars
//    KEM ciphertext:   1088 bytes → 2176 hex chars
//    Shared secret:      32 bytes
//
//  Wire format for encrypted messages:
//    hex( nonce[12] || tag[16] || ciphertext[N] )
// =============================================================================

#include "mlkem768.hpp"
#include "aead.hpp"

#include <string>
#include <vector>
#include <algorithm>
#include <array>
#include <fstream>
#include <filesystem>
#include <stdexcept>
#include <cstdint>
#include <cstring>
#include <chrono>
#include <thread>

namespace crypto {

// ── Hex utilities ─────────────────────────────────────────────────────────────

inline std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char H[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out += H[data[i] >> 4];
        out += H[data[i] & 0xf];
    }
    return out;
}

inline std::string to_hex(const std::vector<uint8_t>& v) { return to_hex(v.data(), v.size()); }

template<size_t N>
inline std::string to_hex(const std::array<uint8_t, N>& a) { return to_hex(a.data(), N); }

inline std::vector<uint8_t> from_hex(const std::string& hex) {
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        auto nibble = [](char c) -> uint8_t {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
            if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
            return 0;
        };
        out.push_back((nibble(hex[i]) << 4) | nibble(hex[i+1]));
    }
    return out;
}

// ── Keypair persistence ───────────────────────────────────────────────────────
//
//  File: ~/.quantumirc/<username>.keypair  (mode 0600)
//  Contents (two lines):
//    <ek_hex>\n
//    <dk_hex>\n

inline std::filesystem::path keypair_dir() {
    const char* home = std::getenv("HOME");
    auto dir = std::filesystem::path(home ? home : ".") / ".quantumirc";
    std::filesystem::create_directories(dir);
    std::filesystem::permissions(dir,
        std::filesystem::perms::owner_all,
        std::filesystem::perm_options::replace);
    return dir;
}

inline std::filesystem::path keypair_path(const std::string& username) {
    return keypair_dir() / (username + ".keypair");
}

inline bool keypair_exists(const std::string& username) {
    std::error_code ec;
    return std::filesystem::exists(keypair_path(username), ec);
}

inline void save_keypair(const std::string& username, const mlkem::KeyPair& kp) {
    auto path = keypair_path(username);
    std::ofstream f(path, std::ios::trunc | std::ios::binary);
    if (!f) throw std::runtime_error("Cannot write keypair: " + path.string());
    f << to_hex(kp.pk.bytes, mlkem::PublicKey::SIZE) << "\n";
    f << to_hex(kp.sk.bytes.data(), mlkem::PrivateKey::SIZE) << "\n";
    f.close();
    std::filesystem::permissions(path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);
}

inline mlkem::KeyPair load_keypair(const std::string& username) {
    auto path = keypair_path(username);
    std::ifstream f(path);
    if (!f) throw std::runtime_error(
        "Keypair not found: " + path.string() + "\nHave you registered yet?");

    std::string ek_hex, dk_hex;
    std::getline(f, ek_hex);
    std::getline(f, dk_hex);

    auto ek_bytes = from_hex(ek_hex);
    auto dk_bytes = from_hex(dk_hex);
    if (ek_bytes.size() != mlkem::PublicKey::SIZE)
        throw std::runtime_error("Corrupt keypair: wrong ek size");
    if (dk_bytes.size() != mlkem::PrivateKey::SIZE)
        throw std::runtime_error("Corrupt keypair: wrong dk size");

    mlkem::KeyPair kp;
    std::memcpy(kp.pk.bytes, ek_bytes.data(), mlkem::PublicKey::SIZE);
    std::memcpy(kp.sk.bytes.data(), dk_bytes.data(), mlkem::PrivateKey::SIZE);
    return kp;
}

// ── Public key hex ────────────────────────────────────────────────────────────

inline std::string pk_to_hex(const mlkem::PublicKey& pk) {
    return to_hex(pk.bytes, mlkem::PublicKey::SIZE);
}

inline mlkem::PublicKey pk_from_hex(const std::string& hex) {
    mlkem::PublicKey pk;
    auto b = from_hex(hex);
    if (b.size() != mlkem::PublicKey::SIZE)
        throw std::runtime_error("Bad public key length");
    std::memcpy(pk.bytes, b.data(), mlkem::PublicKey::SIZE);
    return pk;
}

// ── Key Encapsulation (Alice side) ────────────────────────────────────────────
//
//  Generates a fresh 32-byte shared secret using Bob's public key.
//  Returns: (session_key, kem_ct_hex_to_send_to_Bob)
//  The session key is derived as HKDF-SHA256(shared_secret, "quantum-irc-v1").

inline std::pair<mlkem::SecureBuffer<32>, std::string>
encapsulate(const mlkem::PublicKey& pk) {
    auto [ss, ct] = mlkem::MLKEM768::encapsulate(pk);
    auto sk = mlkem::hkdf_sha256(ss.data(), mlkem::Secret::SIZE, "quantum-irc-v1");
    return {std::move(sk), to_hex(ct.bytes, mlkem::Ciphertext::SIZE)};
}

// ── Key Decapsulation (Bob side) ─────────────────────────────────────────────
//
//  Recovers the shared secret from Alice's KEM ciphertext using our secret key.
//  Returns: session_key (same value as Alice's).

inline mlkem::SecureBuffer<32>
decapsulate(const std::string& ct_hex, const mlkem::PrivateKey& sk) {
    mlkem::Ciphertext ct;
    auto b = from_hex(ct_hex);
    if (b.size() != mlkem::Ciphertext::SIZE)
        throw std::runtime_error("Bad KEM ciphertext length (expected " +
            std::to_string(mlkem::Ciphertext::SIZE * 2) + " hex chars, got " +
            std::to_string(ct_hex.size()) + ")");
    std::memcpy(ct.bytes, b.data(), mlkem::Ciphertext::SIZE);
    auto ss = mlkem::MLKEM768::decapsulate(ct, sk);
    return mlkem::hkdf_sha256(ss.data(), mlkem::Secret::SIZE, "quantum-irc-v1");
}

// ── Message encryption/decryption ────────────────────────────────────────────
//
//  Wire payload format: hex( nonce[12] || tag[16] || ciphertext[N] )
//  A fresh random nonce is generated on every encrypt call.

inline std::string
msg_encrypt(const std::string& plaintext, const mlkem::SecureBuffer<32>& session_key) {
    auto r = mlkem::aes256gcm_encrypt(session_key,
        reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size());

    std::vector<uint8_t> blob;
    blob.reserve(12 + 16 + r.ciphertext.size());
    blob.insert(blob.end(), r.nonce.begin(), r.nonce.end());       // 12 bytes
    blob.insert(blob.end(), r.tag.begin(), r.tag.end());           // 16 bytes
    blob.insert(blob.end(), r.ciphertext.begin(), r.ciphertext.end());
    return to_hex(blob.data(), blob.size());
}

inline std::string
msg_decrypt(const std::string& payload_hex, const mlkem::SecureBuffer<32>& session_key) {
    auto blob = from_hex(payload_hex);
    if (blob.size() < 28)
        throw std::runtime_error("Encrypted payload too short");

    std::array<uint8_t, 12> nonce;
    std::array<uint8_t, 16> tag;
    std::memcpy(nonce.data(), blob.data(),      12);
    std::memcpy(tag.data(),   blob.data() + 12, 16);

    auto plain = mlkem::aes256gcm_decrypt(session_key,
        blob.data() + 28, blob.size() - 28, tag, nonce);
    return std::string(plain.begin(), plain.end());
}

// ── Traffic-analysis & timing hardening ──────────────────────────────────────
//
//  pad_msg   : every message becomes exactly FRAME_BYTES before AES-GCM, so
//              every ciphertext on the wire has the same size whatever the
//              text. Longer text is split (split_msg) into several frames.
//              Layout: len_hi | len_lo | text | zero padding.
//  hold_until: release a reply at a FIXED time after the request arrived,
//              whatever the crypto took (hides data-dependent processing time,
//              e.g. ML-KEM decaps varying with the ciphertext). Returns the
//              real work time in ms.

inline constexpr size_t FRAME_BYTES       = 512;
inline constexpr size_t MAX_CHUNK         = FRAME_BYTES - 2;
inline constexpr double FIXED_KEM_MS      = 5.0;   // handshake reply
inline constexpr double FIXED_MSG_MS      = 2.0;   // message receipt

inline std::string pad_msg(const std::string& m) {
    if (m.size() > MAX_CHUNK) throw std::runtime_error("chunk too long");
    size_t total = FRAME_BYTES;
    std::string p;
    p.reserve(total);
    p.push_back(static_cast<char>(m.size() >> 8));
    p.push_back(static_cast<char>(m.size() & 0xFF));
    p += m;
    p.resize(total, '\0');
    return p;
}

inline std::string unpad_msg(const std::string& p) {
    if (p.size() < 2) throw std::runtime_error("bad padding");
    size_t len = (static_cast<uint8_t>(p[0]) << 8) | static_cast<uint8_t>(p[1]);
    if (len + 2 > p.size()) throw std::runtime_error("bad padding");
    return p.substr(2, len);
}

// Split text into chunks of at most MAX_CHUNK bytes without cutting a UTF-8 character.
inline std::vector<std::string> split_msg(const std::string& m) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < m.size() || out.empty()) {
        size_t end = std::min(m.size(), i + MAX_CHUNK);
        while (end < m.size() && end > i && (static_cast<uint8_t>(m[end]) & 0xC0) == 0x80) --end;
        out.push_back(m.substr(i, end - i));
        i = end;
    }
    return out;
}

inline double hold_until(std::chrono::steady_clock::time_point t0, double fixed_ms) {
    using namespace std::chrono;
    double work = duration<double, std::milli>(steady_clock::now() - t0).count();
    auto deadline = t0 + microseconds(static_cast<long>(fixed_ms * 1000));
    std::this_thread::sleep_until(deadline - microseconds(300));   // coarse sleep...
    while (steady_clock::now() < deadline) {}                      // ...then precise spin
    return work;
}

} // namespace crypto
