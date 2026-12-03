// =============================================================================
//  bitchat.cpp — serverless, internet-free chat over Bluetooth (RFCOMM),
//  secured with ML-KEM-768 + HKDF-SHA256 + AES-256-GCM (same pqc library).
//
//  No server, no Wi-Fi, no accounts: two laptops talk directly over Bluetooth.
//  Every session uses a fresh ML-KEM keypair (forward secrecy), and both sides
//  show a short "safety code" to compare in person (detects a man-in-the-middle).
//
//  Usage:
//    ./bitchat scan                         list nearby Bluetooth devices
//    ./bitchat host [nick]                  wait for a peer (prints this MAC)
//    ./bitchat join <MAC> [nick]            connect to a host
//    ./bitchat host --tcp [nick]            same over TCP (fallback / testing)
//    ./bitchat join --tcp <ip> [nick]
// =============================================================================

#include "crypto.hpp"
#include "symmetric.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <chrono>
#include <deque>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

#include <bluetooth/bluetooth.h>
#include <bluetooth/hci.h>
#include <bluetooth/hci_lib.h>
#include <bluetooth/rfcomm.h>

static constexpr uint8_t RFCOMM_CHANNEL = 12;
static constexpr int TCP_PORT = 6670;

namespace col {
const char *R = "\033[0m", *B = "\033[1m", *DIM = "\033[2m", *RED = "\033[31m",
           *GRN = "\033[32m", *YEL = "\033[33m", *BLU = "\033[34m", *MAG = "\033[35m", *CYN = "\033[36m";
}

using Clock = std::chrono::steady_clock;
static double ms_since(Clock::time_point t) { return std::chrono::duration<double, std::milli>(Clock::now() - t).count(); }
static std::string fmt(double v, const char *u) { char b[32]; std::snprintf(b, sizeof b, v < 10 ? "%.2f %s" : "%.1f %s", v, u); return b; }
static std::string stat(const std::string &s) { return std::string("\033[2m  ⏱ ") + s + "\033[0m\n"; }
static std::mutex g_ack_mtx;
static std::deque<Clock::time_point> g_pending;

static std::mutex g_out;
static std::atomic<bool> g_running{true};

static void say(const std::string &s) {
    std::lock_guard<std::mutex> lk(g_out);
    std::cout << s << std::flush;
}

// ── line-based socket I/O ────────────────────────────────────────────────────
static std::mutex g_send_mtx;
static bool send_line(int fd, const std::string &s) {
    std::lock_guard<std::mutex> lk(g_send_mtx);
    std::string d = s + "\n";
    size_t off = 0;
    while (off < d.size()) {
        ssize_t n = ::send(fd, d.data() + off, d.size() - off, MSG_NOSIGNAL);
        if (n <= 0) return false;
        off += n;
    }
    return true;
}

static std::string g_buf;
static bool recv_line(int fd, std::string &out) {
    char tmp[4096];
    while (true) {
        size_t p = g_buf.find('\n');
        if (p != std::string::npos) { out = g_buf.substr(0, p); g_buf.erase(0, p + 1); return true; }
        ssize_t n = ::recv(fd, tmp, sizeof tmp, 0);
        if (n <= 0) return false;
        g_buf.append(tmp, n);
    }
}

// ── Bluetooth helpers ────────────────────────────────────────────────────────
static std::string local_mac() {
    int dev = hci_get_route(nullptr);
    bdaddr_t a;
    char s[19] = "??";
    if (dev >= 0 && hci_devba(dev, &a) == 0) ba2str(&a, s);
    return s;
}

static int scan() {
    int dev = hci_get_route(nullptr), sock = hci_open_dev(dev);
    if (dev < 0 || sock < 0) { perror("no Bluetooth adapter"); return 1; }
    say(std::string(col::CYN) + "  Scanning ~8 s for nearby Bluetooth devices...\n" + col::R);
    inquiry_info *ii = nullptr;
    int n = hci_inquiry(dev, 6, 255, nullptr, &ii, IREQ_CACHE_FLUSH);
    for (int i = 0; i < n; ++i) {
        char mac[19], name[248] = "(unknown)";
        ba2str(&ii[i].bdaddr, mac);
        hci_read_remote_name(sock, &ii[i].bdaddr, sizeof name, name, 0);
        std::printf("    %s%s%s  %s\n", col::B, mac, col::R, name);
    }
    if (n <= 0) say("    nothing found (is the other laptop discoverable? `bluetoothctl discoverable on`)\n");
    free(ii);
    close(sock);
    return 0;
}

static int bt_listen() {
    int s = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    if (s < 0) { perror("socket(RFCOMM)"); return -1; }
    sockaddr_rc a{};
    a.rc_family = AF_BLUETOOTH;
    bdaddr_t any{};               // BDADDR_ANY
    a.rc_bdaddr = any;
    a.rc_channel = RFCOMM_CHANNEL;
    if (bind(s, (sockaddr *)&a, sizeof a) < 0) { perror("bind(RFCOMM)"); return -1; }
    listen(s, 1);
    say(std::string(col::CYN) + "  Waiting on Bluetooth " + col::B + local_mac() + col::R + col::CYN +
        " (RFCOMM channel " + std::to_string(RFCOMM_CHANNEL) + ")...\n" + col::R);
    sockaddr_rc peer{};
    socklen_t len = sizeof peer;
    int c = accept(s, (sockaddr *)&peer, &len);
    char mac[19]; ba2str(&peer.rc_bdaddr, mac);
    if (c >= 0) say(std::string(col::GRN) + "  ✓ Bluetooth link from " + mac + "\n" + col::R);
    close(s);
    return c;
}

static int bt_connect(const std::string &mac) {
    int s = socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM);
    sockaddr_rc a{};
    a.rc_family = AF_BLUETOOTH;
    a.rc_channel = RFCOMM_CHANNEL;
    if (str2ba(mac.c_str(), &a.rc_bdaddr) < 0) { std::cerr << "bad MAC\n"; return -1; }
    say(std::string(col::CYN) + "  Connecting over Bluetooth to " + mac + "...\n" + col::R);
    if (connect(s, (sockaddr *)&a, sizeof a) < 0) { perror("connect(RFCOMM)"); return -1; }
    say(std::string(col::GRN) + "  ✓ Bluetooth link up\n" + col::R);
    return s;
}

static int tcp_listen() {
    int s = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET; a.sin_port = htons(TCP_PORT); a.sin_addr.s_addr = INADDR_ANY;
    if (bind(s, (sockaddr *)&a, sizeof a) < 0) { perror("bind"); return -1; }
    listen(s, 1);
    say(std::string(col::CYN) + "  Waiting on TCP port " + std::to_string(TCP_PORT) + "...\n" + col::R);
    int c = accept(s, nullptr, nullptr);
    close(s);
    if (c >= 0) setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);   // no Nagle batching
    return c;
}

static int tcp_connect(const std::string &ip) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in a{};
    a.sin_family = AF_INET; a.sin_port = htons(TCP_PORT);
    inet_pton(AF_INET, ip.c_str(), &a.sin_addr);
    if (connect(s, (sockaddr *)&a, sizeof a) < 0) { perror("connect"); return -1; }
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);   // no Nagle batching
    return s;
}

// ── main ─────────────────────────────────────────────────────────────────────
static void usage() {
    std::cerr << "usage: bitchat scan | host [--tcp] [nick] | join [--tcp] <MAC|ip> [nick]\n";
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 1; }
    std::string mode = argv[1];
    if (mode == "scan") return scan();
    if (mode != "host" && mode != "join") { usage(); return 1; }

    int ai = 2;
    bool tcp = false;
    if (ai < argc && std::string(argv[ai]) == "--tcp") { tcp = true; ++ai; }
    std::string target;
    if (mode == "join") { if (ai >= argc) { usage(); return 1; } target = argv[ai++]; }
    std::string nick = ai < argc ? argv[ai] : (mode == "host" ? "host" : "guest");

    std::cout << "\n" << col::B << col::BLU
              << "  ╔══════════════════════════════════════════════╗\n"
              << "  ║  bitchat — Bluetooth, no server, no internet ║\n"
              << "  ║  ML-KEM-768 + AES-256-GCM · fresh key/session║\n"
              << "  ╚══════════════════════════════════════════════╝\n" << col::R;

    int fd = mode == "host" ? (tcp ? tcp_listen() : bt_listen())
                            : (tcp ? tcp_connect(target) : bt_connect(target));
    if (fd < 0) return 1;

    // ── ML-KEM handshake: host = Bob (keypair), joiner = Alice (encaps) ─────
    std::string peer, line, ek_hex, ct_hex;
    mlkem::SecureBuffer<32> key;
    {   // silent warm-up so timings show steady-state speed, not one-time init
        auto w = mlkem::MLKEM768::generate();
        auto [wk, wct] = crypto::encapsulate(w.pk);
        (void)crypto::decapsulate(wct, w.sk);
        (void)crypto::msg_decrypt(crypto::msg_encrypt("w", wk), wk);
    }
    auto t_hs = Clock::now();
    try {
        if (mode == "host") {
            say(std::string(col::CYN) + "  Generating fresh ML-KEM-768 keypair for this session...\n" + col::R);
            auto t0 = Clock::now();
            auto kp = mlkem::MLKEM768::generate();
            say(stat("KeyGen " + fmt(ms_since(t0), "ms") + " · ek " + std::to_string(mlkem::PublicKey::SIZE)
                + " B public · dk " + std::to_string(mlkem::PrivateKey::SIZE) + " B never leaves this laptop"));
            ek_hex = crypto::pk_to_hex(kp.pk);
            send_line(fd, "HELLO " + nick + " " + ek_hex);
            say(std::string(col::DIM) + "  → sent public key ek (" + std::to_string(mlkem::PublicKey::SIZE) +
                " B): " + ek_hex.substr(0, 32) + "...\n" + col::R);
            if (!recv_line(fd, line)) { std::cerr << "peer left\n"; return 1; }
            std::istringstream is(line); std::string cmd; is >> cmd >> peer >> ct_hex;
            if (cmd != "KEM") throw std::runtime_error("expected KEM, got " + cmd);
            say(std::string(col::DIM) + "  ← got ciphertext c (" + std::to_string(mlkem::Ciphertext::SIZE) +
                " B): " + ct_hex.substr(0, 32) + "...\n" + col::R);
            say(std::string(col::CYN) + "  Decapsulating...\n" + col::R);
            auto t1 = Clock::now();
            key = crypto::decapsulate(ct_hex, kp.sk);
            double dec_ms = crypto::hold_until(t1, crypto::FIXED_KEM_MS);
            send_line(fd, "READY");
            say(stat("Decaps+HKDF " + fmt(dec_ms, "ms") + " → reply at fixed " + fmt(crypto::FIXED_KEM_MS, "ms")
                + " · handshake " + fmt(ms_since(t_hs), "ms")
                + " incl. " + std::string(tcp ? "TCP" : "Bluetooth") + " transfer of " + std::to_string((ek_hex.size() + ct_hex.size()) / 2) + " B"));
        } else {
            if (!recv_line(fd, line)) { std::cerr << "peer left\n"; return 1; }
            std::istringstream is(line); std::string cmd; is >> cmd >> peer >> ek_hex;
            if (cmd != "HELLO") throw std::runtime_error("expected HELLO, got " + cmd);
            say(std::string(col::DIM) + "  ← got public key ek (" + std::to_string(mlkem::PublicKey::SIZE) +
                " B): " + ek_hex.substr(0, 32) + "...\n" + col::R);
            say(std::string(col::CYN) + "  Encapsulating a fresh shared secret...\n" + col::R);
            auto t1 = Clock::now();
            auto [k, ct] = crypto::encapsulate(crypto::pk_from_hex(ek_hex));
            key = std::move(k);
            ct_hex = ct;
            double enc_ms = crypto::hold_until(t1, crypto::FIXED_KEM_MS);
            say(stat("Encaps+HKDF " + fmt(enc_ms, "ms") + " → sent at fixed " + fmt(crypto::FIXED_KEM_MS, "ms")
                + " · new 32-byte secret, only c is sent"));
            send_line(fd, "KEM " + nick + " " + ct_hex);
            say(std::string(col::DIM) + "  → sent ciphertext c (" + std::to_string(mlkem::Ciphertext::SIZE) +
                " B): " + ct_hex.substr(0, 32) + "...\n" + col::R);
        }
    } catch (const std::exception &e) {
        std::cerr << col::RED << "  handshake failed: " << e.what() << col::R << "\n";
        return 1;
    }

    // safety code = SHA3-256(ek ‖ c), first 3 bytes as 6 digits: compare aloud
    std::string transcript = ek_hex + ct_hex;
    uint8_t h[32];
    mlkem::sha3_256(h, reinterpret_cast<const uint8_t *>(transcript.data()), transcript.size());
    char code[16];
    std::snprintf(code, sizeof code, "%03u %03u", ((h[0] << 8) | h[1]) % 1000, ((h[2] << 8) | h[3]) % 1000);

    say(std::string(col::GRN) + col::B +
        "  ╔════════════════════════════════════════════╗\n"
        "  ║  Secure session with " + peer + "\n"
        "  ║  ML-KEM-768 → HKDF-SHA256 → AES-256-GCM\n"
        "  ║  Safety code: " + code + "  (must match on both screens)\n"
        "  ╚════════════════════════════════════════════╝\n" + col::R +
        col::DIM + "  type a message and press Enter · /quit to leave\n\n" + col::R);

    // ── receive thread ──────────────────────────────────────────────────────
    std::thread rx([&] {
        std::string l;
        while (g_running && recv_line(fd, l)) {
            std::istringstream is(l); std::string cmd, payload; is >> cmd >> payload;
            if (cmd == "BYE") break;
            if (cmd == "ACK") {   // "ACK <peer reply ms>"
                double peer_ms = payload.empty() ? 0 : std::stod(payload);
                double rtt = -1;
                { std::lock_guard<std::mutex> lk(g_ack_mtx); if (!g_pending.empty()) { rtt = ms_since(g_pending.front()); g_pending.pop_front(); } }
                if (rtt >= 0) say(std::string("\r\033[2K") + stat("✓ delivered & decrypted by " + peer + " · round trip " + fmt(rtt, "ms")
                    + " = peer reply " + fmt(peer_ms, "ms") + " (fixed) + link " + fmt(rtt - peer_ms, "ms") + " (radio/network, carries no secret)") + col::DIM + "  you> " + col::R);
                continue;
            }
            if (cmd != "MSG") continue;
            std::string plain;
            auto t0 = Clock::now();
            try {
                plain = crypto::unpad_msg(crypto::msg_decrypt(payload, key));
                double us = crypto::hold_until(t0, crypto::FIXED_MSG_MS) * 1000;
                char held[32]; std::snprintf(held, sizeof held, "ACK %.3f", ms_since(t0));
                send_line(fd, held);
                plain += std::string(col::DIM) + "   (AES-GCM verify+decrypt " + fmt(us, "µs") + " → receipt at fixed "
                       + fmt(crypto::FIXED_MSG_MS, "ms") + ", " + std::to_string(payload.size() / 2) + " B received)" + col::R;
            }
            catch (const std::exception &e) {
                crypto::hold_until(t0, crypto::FIXED_MSG_MS);
                plain = std::string("[rejected: ") + e.what() + "]";
            }
            say(std::string("\r\033[2K") + col::MAG + "  [" + peer + "] over the air: " + payload.substr(0, 40) + "...\n" + col::R +
                col::CYN + col::B + "  [" + peer + "] " + col::R + plain + "\n" + col::DIM + "  you> " + col::R);
        }
        if (g_running) say(std::string("\n") + col::YEL + "  ★ " + peer + " left / link lost.\n" + col::R);
        g_running = false;
        ::shutdown(fd, SHUT_RDWR);
    });

    // ── send loop ───────────────────────────────────────────────────────────
    std::string in;
    say(std::string(col::DIM) + "  you> " + col::R);
    while (g_running && std::getline(std::cin, in)) {
        if (in == "/quit") break;
        if (in.empty()) { say(std::string(col::DIM) + "  you> " + col::R); continue; }
        for (const std::string& part : crypto::split_msg(in)) {
            auto t0 = Clock::now();
            std::string ct = crypto::msg_encrypt(crypto::pad_msg(part), key);
            double enc_us = ms_since(t0) * 1000;
            { std::lock_guard<std::mutex> lk(g_ack_mtx); g_pending.push_back(Clock::now()); }
            if (!send_line(fd, "MSG " + ct)) { g_running = false; break; }
            say(std::string("\033[1A\033[2K") + col::MAG + "  [you] over the air: " + ct.substr(0, 40) + "...\n" + col::R +
                col::GRN + col::B + "  [you] " + col::R + part + col::DIM + "   (AES-GCM encrypt " + fmt(enc_us, "µs") + ", "
                + std::to_string(ct.size() / 2) + " B on air: 12 nonce + 16 tag + " + std::to_string(ct.size() / 2 - 28)
                + " padded — every frame is this exact size)\n" + col::R
                + col::DIM + "  you> " + col::R);
        }
    }
    g_running = false;
    send_line(fd, "BYE");
    ::shutdown(fd, SHUT_RDWR);
    rx.join();
    close(fd);
    say("\n  bye.\n");
    return 0;
}
