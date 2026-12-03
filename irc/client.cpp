// =============================================================================
//  client.cpp — Quantum IRC Client (Production)
//
//  Compile:  see CMakeLists.txt  (requires pqc library + OpenSSL)
//  Run:      ./client <server_ip> [port]
//
//  First-time flow:
//    1. Connect to server
//    2. Choose [R]egister or [L]ogin
//       Register: generates ML-KEM-768 keypair, saves to ~/.quantumirc/<user>.keypair
//    3. After login: /list to see online users, /chat <user> to start a session
//    4. KEM handshake runs automatically (ML-KEM.Encaps / ML-KEM.Decaps)
//    5. All messages encrypted with AES-256-GCM using HKDF-derived session key
// =============================================================================

#include "crypto.hpp"   // ML-KEM-768 + AES-256-GCM wrapper (pqc library)

#include <iostream>
#include <string>
#include <sstream>
#include <thread>
#include <mutex>
#include <atomic>
#include <memory>
#include <optional>
#include <cstring>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <termios.h>

static constexpr int DEFAULT_PORT = 6667;
static constexpr int RECV_BUF     = 8192;

// ── live stats (timings shown in the chat) ───────────────────────────────────
#include <chrono>
#include <deque>
#include <cstdio>
using Clock = std::chrono::steady_clock;
static double ms_since(Clock::time_point t0) {
    return std::chrono::duration<double, std::milli>(Clock::now() - t0).count();
}
static std::string fmt(double v, const char* unit) {
    char b[32]; std::snprintf(b, sizeof b, v < 10 ? "%.2f %s" : "%.1f %s", v, unit); return b;
}
static std::string stat_line(const std::string& s) { return "\033[2m  ⏱ " + s + "\033[0m\n"; }
static Clock::time_point        g_chat_t0;          // /chat issued
static std::mutex               g_ack_mtx;
static std::deque<Clock::time_point> g_pending;     // send times awaiting delivery ack
static const std::string        ACK_TAG = "\x06" "ack"; // encrypted delivery receipt

// =============================================================================
//  Terminal helpers
// =============================================================================

static std::string read_password(const std::string& prompt) {
    std::cout << prompt << std::flush;
    termios oldt, newt;
    ::tcgetattr(STDIN_FILENO, &oldt);
    newt = oldt;
    newt.c_lflag &= ~ECHO;
    ::tcsetattr(STDIN_FILENO, TCSANOW, &newt);
    std::string pass;
    std::getline(std::cin, pass);
    ::tcsetattr(STDIN_FILENO, TCSANOW, &oldt);
    std::cout << "\n";
    return pass;
}

namespace color {
    constexpr const char* RESET   = "\033[0m";
    constexpr const char* BOLD    = "\033[1m";
    constexpr const char* DIM     = "\033[2m";
    constexpr const char* RED     = "\033[31m";
    constexpr const char* GREEN   = "\033[32m";
    constexpr const char* YELLOW  = "\033[33m";
    constexpr const char* CYAN    = "\033[36m";
    constexpr const char* MAGENTA = "\033[35m";
    constexpr const char* WHITE   = "\033[37m";
}

static std::mutex g_print_mtx;

static void print(const std::string& msg) {
    std::lock_guard<std::mutex> lk(g_print_mtx);
    std::cout << msg << std::flush;
}

// Reprint the input prompt (called by recv thread after printing a message).
// Only prints when a chat session is active.
static void reprint_prompt();  // defined after globals

// =============================================================================
//  Globals
// =============================================================================

static std::atomic<bool>        g_running{true};
static std::atomic<bool>        g_in_chat{false};
static std::string              g_username;
static std::string              g_chat_peer;
static mlkem::KeyPair*          g_keypair_ptr = nullptr;  // set after login
static int                      g_server_fd   = -1;

// Session key: valid when g_in_chat == true.
// Protected by g_session_mtx.
static std::mutex               g_session_mtx;
static std::unique_ptr<mlkem::SecureBuffer<32>> g_session_key;

static std::mutex g_send_mtx;   // recv thread (KEM, delivery receipts) and main thread both send
static bool send_line(int fd, const std::string& msg) {
    std::lock_guard<std::mutex> lk(g_send_mtx);
    std::string line = msg + "\n";
    ssize_t sent = ::send(fd, line.c_str(), line.size(), MSG_NOSIGNAL);
    return sent == (ssize_t)line.size();
}

static void reprint_prompt() {
    if (g_in_chat) {
        std::lock_guard<std::mutex> lk(g_print_mtx);
        std::cout << color::DIM << "  you: " << color::RESET << std::flush;
    }
}

// =============================================================================
//  Session management (called from recv thread)
// =============================================================================

static void set_session(mlkem::SecureBuffer<32>&& key, const std::string& peer) {
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        g_session_key = std::make_unique<mlkem::SecureBuffer<32>>(std::move(key));
        g_chat_peer   = peer;
    }
    g_in_chat = true;
}

static void clear_session() {
    g_in_chat = false;
    {
        std::lock_guard<std::mutex> lk(g_session_mtx);
        g_session_key.reset();
        g_chat_peer.clear();
    }
}

// =============================================================================
//  Receive thread — reads server messages and drives the KEM handshake
// =============================================================================

static void recv_loop(int fd) {
    char buf[RECV_BUF];
    std::string leftover;

    while (g_running) {
        ssize_t n = ::recv(fd, buf, sizeof(buf)-1, 0);
        if (n <= 0) {
            if (g_running)
                print(std::string(color::RED) + "\n  [!] Disconnected from server.\n" + color::RESET);
            g_running = false;
            return;
        }
        buf[n] = '\0';
        leftover += buf;

        size_t pos;
        while ((pos = leftover.find('\n')) != std::string::npos) {
            std::string line = leftover.substr(0, pos);
            leftover.erase(0, pos+1);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.empty()) continue;

            std::istringstream iss(line);
            std::string cmd; iss >> cmd;

            // ── SERVER <announcement> ─────────────────────────────────────────
            if (cmd == "SERVER") {
                std::string rest; std::getline(iss >> std::ws, rest);
                print(std::string(color::YELLOW) + "  ★ " + rest + color::RESET + "\n");
                reprint_prompt();

            // ── USERS <u1> <u2> ... ───────────────────────────────────────────
            } else if (cmd == "USERS") {
                std::string rest; std::getline(iss >> std::ws, rest);
                print(std::string(color::CYAN)
                    + "  Online users: " + color::WHITE + color::BOLD + rest
                    + color::RESET + "\n");
                reprint_prompt();

            // ── CHAT_REQUEST <peer> — someone wants to chat with us ───────────
            } else if (cmd == "CHAT_REQUEST") {
                std::string peer; iss >> peer;
                print(std::string(color::YELLOW) + color::BOLD
                    + "\n  ★ " + peer + " is starting a secure session with you...\n"
                    + color::RESET);
                reprint_prompt();

            // ── CHAT_KEY <peer> <ek_hex> — Alice encapsulates Bob's key ───────
            } else if (cmd == "CHAT_KEY") {
                std::string peer, ek_hex; iss >> peer >> ek_hex;
                print(std::string(color::CYAN)
                    + "  Performing ML-KEM-768 encapsulation for " + peer + "...\n"
                    + color::RESET);
                try {
                    auto t0 = Clock::now();
                    auto pk = crypto::pk_from_hex(ek_hex);
                    auto [sk, ct_hex] = crypto::encapsulate(pk);
                    set_session(std::move(sk), peer);
                    double enc_ms = crypto::hold_until(t0, crypto::FIXED_KEM_MS);
                    send_line(fd, "KEM " + peer + " " + ct_hex);
                    print(stat_line("↓ " + peer + "'s public key ek " + std::to_string(ek_hex.size() / 2)
                        + " B · Encaps+HKDF " + fmt(enc_ms, "ms") + " → sent at fixed " + fmt(crypto::FIXED_KEM_MS, "ms") + " · ↑ ciphertext c "
                        + std::to_string(ct_hex.size() / 2) + " B"));
                    print(std::string(color::GREEN) + color::BOLD
                        + "  ✓ KEM sent. Waiting for " + peer + " to acknowledge...\n"
                        + color::RESET);
                } catch (const std::exception& e) {
                    print(std::string(color::RED) + "  [!] KEM encapsulation failed: "
                        + e.what() + color::RESET + "\n");
                }

            // ── KEM <from> <ct_hex> — Bob decapsulates Alice's ciphertext ─────
            } else if (cmd == "KEM") {
                std::string from, ct_hex; iss >> from >> ct_hex;
                print(std::string(color::CYAN)
                    + "  Performing ML-KEM-768 decapsulation (KEM from " + from + ")...\n"
                    + color::RESET);
                try {
                    if (!g_keypair_ptr)
                        throw std::runtime_error("keypair not loaded");
                    auto t0 = Clock::now();
                    auto sk = crypto::decapsulate(ct_hex, g_keypair_ptr->sk);
                    set_session(std::move(sk), from);
                    double dec_ms = crypto::hold_until(t0, crypto::FIXED_KEM_MS);
                    send_line(fd, "KEM_ACK " + from);
                    print(stat_line("↓ ciphertext c " + std::to_string(ct_hex.size() / 2)
                        + " B · Decaps+HKDF " + fmt(dec_ms, "ms") + " → reply at fixed " + fmt(crypto::FIXED_KEM_MS, "ms") + " · same 32-byte key as " + from
                        + ", key itself never sent"));
                    print(std::string(color::GREEN) + color::BOLD
                        + "\n  ╔════════════════════════════════════════╗\n"
                        + "  ║  Session established with " + from + "\n"
                        + "  ║  ML-KEM-768 + HKDF-SHA256 + AES-256-GCM\n"
                        + "  ╚════════════════════════════════════════╝\n"
                        + color::RESET);
                    reprint_prompt();
                } catch (const std::exception& e) {
                    print(std::string(color::RED) + "  [!] KEM decapsulation failed: "
                        + e.what() + color::RESET + "\n");
                }

            // ── KEM_ACK <from> — peer confirmed session (Alice's side) ────────
            } else if (cmd == "KEM_ACK") {
                std::string from; iss >> from;
                print(stat_line("PQ handshake with " + from + " complete in " + fmt(ms_since(g_chat_t0), "ms")
                    + " end-to-end (2 hops via server)"));
                print(std::string(color::GREEN) + color::BOLD
                    + "\n  ╔════════════════════════════════════════╗\n"
                    + "  ║  Session established with " + from + "\n"
                    + "  ║  ML-KEM-768 + HKDF-SHA256 + AES-256-GCM\n"
                    + "  ╚════════════════════════════════════════╝\n"
                    + color::RESET);
                reprint_prompt();

            // ── MSG <from> <payload_hex> — incoming encrypted message ─────────
            } else if (cmd == "MSG") {
                std::string from, payload; iss >> from >> payload;

                std::string plain;
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lk(g_session_mtx);
                    if (g_session_key) {
                        try {
                            auto t0 = Clock::now();
                            plain = crypto::unpad_msg(crypto::msg_decrypt(payload, *g_session_key));
                            ok = true;
                            if (plain.rfind(ACK_TAG, 0) == 0) {   // delivery receipt: "<tag> <peer reply ms>"
                                double peer_ms = plain.size() > ACK_TAG.size() ? std::stod(plain.substr(ACK_TAG.size() + 1)) : 0;
                                double rtt = -1;
                                {
                                    std::lock_guard<std::mutex> ak(g_ack_mtx);
                                    if (!g_pending.empty()) { rtt = ms_since(g_pending.front()); g_pending.pop_front(); }
                                }
                                if (rtt >= 0) { print(stat_line("✓ delivered & decrypted by " + from + " · round trip " + fmt(rtt, "ms")
                    + " = peer reply " + fmt(peer_ms, "ms") + " (fixed) + link " + fmt(rtt - peer_ms, "ms") + " (radio/network, carries no secret)")); reprint_prompt(); }
                                continue;
                            }
                            double us = crypto::hold_until(t0, crypto::FIXED_MSG_MS) * 1000;
                            char held[32]; std::snprintf(held, sizeof held, " %.3f", ms_since(t0));
                            send_line(fd, "MSG " + from + " " + crypto::msg_encrypt(crypto::pad_msg(ACK_TAG + held), *g_session_key));
                            plain += "\033[2m   (AES-GCM verify+decrypt " + fmt(us, "µs") + " → receipt at fixed "
                                   + fmt(crypto::FIXED_MSG_MS, "ms") + ", " + std::to_string(payload.size() / 2) + " B received)\033[0m";
                        } catch (const std::exception& e) {
                            plain = std::string("[decryption failed: ") + e.what() + "]";
                            crypto::hold_until(Clock::now(), crypto::FIXED_MSG_MS);
                        }
                    }
                }

                if (!ok && plain.empty()) plain = "[no session key — cannot decrypt]";

                print(
                    std::string("\n")
                    + color::CYAN + color::BOLD + "  [" + from + "]" + color::RESET
                    + color::DIM  + " encrypted : " + color::RESET
                    + color::MAGENTA + payload.substr(0, 40) + "..." + color::RESET + "\n"
                    + color::CYAN + color::BOLD + "  [" + from + "]" + color::RESET
                    + color::GREEN + " decrypted : " + color::RESET
                    + color::WHITE + color::BOLD + plain + color::RESET + "\n"
                );
                reprint_prompt();

            // ── CHAT_END <user> — chat partner disconnected ───────────────────
            } else if (cmd == "CHAT_END") {
                std::string who; iss >> who;
                clear_session();
                print(std::string(color::YELLOW) + color::BOLD
                    + "\n  ★ " + who + " disconnected. Session ended.\n"
                    + "  Use /chat <user> to start a new session.\n"
                    + color::RESET);

            // ── ERROR <reason> ────────────────────────────────────────────────
            } else if (cmd == "ERROR") {
                std::string reason; std::getline(iss >> std::ws, reason);
                print(std::string(color::RED) + "  [!] " + reason + color::RESET + "\n");
                reprint_prompt();

            // ── AUTH_OK / AUTH_FAIL / REGISTER_OK / REGISTER_FAIL ────────────
            //    Handled synchronously in main() before recv thread starts.
            //    Ignore here.
            } else if (cmd == "AUTH_OK"     || cmd == "AUTH_FAIL"     ||
                       cmd == "REGISTER_OK" || cmd == "REGISTER_FAIL" ||
                       cmd == "CHAT_KEY") {
                // no-op: already consumed or handled

            } else {
                print(std::string(color::DIM) + "  " + line + color::RESET + "\n");
                reprint_prompt();
            }
        }
    }
}

// =============================================================================
//  Synchronous line reader (used before the recv thread starts)
// =============================================================================

static std::string await_line(int fd) {
    char buf[RECV_BUF];
    std::string leftover;
    while (true) {
        ssize_t n = ::recv(fd, buf, sizeof(buf)-1, 0);
        if (n <= 0) return "";
        buf[n] = '\0';
        leftover += buf;
        size_t pos = leftover.find('\n');
        if (pos != std::string::npos) {
            std::string line = leftover.substr(0, pos);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return line;
        }
    }
}

// =============================================================================
//  main
// =============================================================================

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <server_ip> [port]\n";
        return 1;
    }
    std::string server_ip = argv[1];
    int port = (argc >= 3) ? std::stoi(argv[2]) : DEFAULT_PORT;

    std::cout << "\n" << color::CYAN << color::BOLD
              << "  ╔══════════════════════════════════════════╗\n"
              << "  ║    Quantum IRC Client (Production)       ║\n"
              << "  ║    ML-KEM-768 / AES-256-GCM              ║\n"
              << "  ╚══════════════════════════════════════════╝\n"
              << color::RESET
              << "  Connecting to " << server_ip << ":" << port << " ...\n\n";

    // ── Connect ───────────────────────────────────────────────────────────────
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) { perror("socket"); return 1; }

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons((uint16_t)port);
    if (::inet_pton(AF_INET, server_ip.c_str(), &addr.sin_addr) <= 0) {
        std::cerr << "  [!] Invalid server IP: " << server_ip << "\n"; return 1;
    }
    if (::connect(fd, (sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("connect"); return 1;
    }
    g_server_fd = fd;

    // Discard the server welcome line
    std::string welcome = await_line(fd);
    if (welcome.size() > 7)
        std::cout << color::YELLOW << "  " << welcome.substr(7) << color::RESET << "\n\n";

    // ── Register or Login ─────────────────────────────────────────────────────
    std::cout << color::BOLD << "  [R]egister new account  or  [L]ogin: " << color::RESET;
    std::string choice;
    std::getline(std::cin, choice);
    bool is_register = (!choice.empty() && (choice[0]=='R'||choice[0]=='r'));

    std::string password;
    mlkem::KeyPair keypair;

    if (is_register) {
        // ── Registration flow ─────────────────────────────────────────────────
        std::cout << color::BOLD << "  Username: " << color::RESET;
        std::getline(std::cin, g_username);
        password = read_password("  Password (min 8 chars): ");
        std::string confirm = read_password("  Confirm password: ");
        if (password != confirm) {
            std::cerr << "  [!] Passwords do not match.\n"; return 1;
        }

        // Generate or reuse keypair
        if (crypto::keypair_exists(g_username)) {
            std::cout << color::DIM
                << "  Found existing keypair for " << g_username
                << ". Reusing it.\n" << color::RESET;
            try { keypair = crypto::load_keypair(g_username); }
            catch (const std::exception& e) {
                std::cerr << "  [!] " << e.what() << "\n"; return 1;
            }
        } else {
            std::cout << color::CYAN << "  Generating ML-KEM-768 keypair...\n" << color::RESET;
            auto t0 = Clock::now();
            keypair = mlkem::MLKEM768::generate();
            std::cout << stat_line("ML-KEM-768 KeyGen " + fmt(ms_since(t0), "ms")
                + " · public ek " + std::to_string(mlkem::PublicKey::SIZE) + " B · secret dk "
                + std::to_string(mlkem::PrivateKey::SIZE) + " B (stays on this laptop)");
            try { crypto::save_keypair(g_username, keypair); }
            catch (const std::exception& e) {
                std::cerr << "  [!] " << e.what() << "\n"; return 1;
            }
            std::cout << color::GREEN << "  ✓ Keypair saved to ~/.quantumirc/"
                      << g_username << ".keypair\n" << color::RESET;
        }

        std::cout << color::CYAN << "  Registering account...\n" << color::RESET;
        std::string ek_hex = crypto::pk_to_hex(keypair.pk);
        send_line(fd, "REGISTER " + g_username + " " + password + " " + ek_hex);
        std::cout << stat_line("↑ published public key ek (" + std::to_string(ek_hex.size() / 2)
            + " B) to the server's directory");

        std::string resp = await_line(fd);
        if (resp != "REGISTER_OK") {
            std::string reason = resp.size() > 13 ? resp.substr(13) : resp;
            std::cerr << color::RED << "  [!] Registration failed: " << reason << color::RESET << "\n";
            return 1;
        }
        std::cout << color::GREEN << color::BOLD
                  << "  ✓ Account created! Now logging in...\n" << color::RESET;

        // Fall through to AUTH
        send_line(fd, "AUTH " + g_username + " " + password);
        std::string auth_resp = await_line(fd);
        if (auth_resp != "AUTH_OK") {
            std::cerr << color::RED << "  [!] Auto-login failed after registration.\n" << color::RESET;
            return 1;
        }

    } else {
        // ── Login flow ────────────────────────────────────────────────────────
        bool authenticated = false;
        while (!authenticated) {
            std::cout << color::BOLD << "  Username: " << color::RESET;
            std::getline(std::cin, g_username);
            password = read_password("  Password: ");

            // Load keypair before sending AUTH
            try { keypair = crypto::load_keypair(g_username); }
            catch (const std::exception& e) {
                std::cerr << color::RED << "  [!] " << e.what() << color::RESET << "\n\n";
                continue;
            }

            send_line(fd, "AUTH " + g_username + " " + password);
            std::string resp = await_line(fd);
            if (resp == "AUTH_OK") {
                authenticated = true;
            } else {
                std::string reason = resp.size() > 10 ? resp.substr(10) : resp;
                std::cout << color::RED << "  [!] " << reason << color::RESET << "\n\n";
            }
        }
    }

    g_keypair_ptr = &keypair;

    std::cout << color::GREEN << color::BOLD
              << "\n  ✓ Authenticated as " << g_username << "\n" << color::RESET;
    std::cout << color::DIM
              << "  Public key: " << crypto::pk_to_hex(keypair.pk).substr(0, 32) << "...\n"
              << color::RESET << "\n";

    std::cout << color::DIM
              << "  ─────────────────────────────────────────────────────\n"
              << "  /list          — see online users\n"
              << "  /chat <user>   — start encrypted session with a user\n"
              << "  /quit          — disconnect\n"
              << "  (type message) — send when session is active\n"
              << "  ─────────────────────────────────────────────────────\n\n"
              << color::RESET;

    // Warm-up (silent): first OpenSSL / ML-KEM calls pay one-time init costs,
    // so the live timings shown during the chat reflect steady-state speed.
    try {
        auto [wk, wct] = crypto::encapsulate(keypair.pk);
        (void)crypto::decapsulate(wct, keypair.sk);
        (void)crypto::msg_decrypt(crypto::msg_encrypt("warmup", wk), wk);
    } catch (...) {}

    // ── Start receive thread ──────────────────────────────────────────────────
    std::thread receiver(recv_loop, fd);

    // ── Send loop (main thread) ───────────────────────────────────────────────
    while (g_running) {
        // Show prompt only when in an active chat
        if (g_in_chat) {
            std::lock_guard<std::mutex> lk(g_print_mtx);
            std::cout << color::DIM << "  you: " << color::RESET << std::flush;
        }

        std::string input;
        if (!std::getline(std::cin, input)) {
            g_running = false; break;
        }
        if (input.empty()) continue;

        // ── /quit ─────────────────────────────────────────────────────────────
        if (input == "/quit" || input == "/exit") {
            send_line(fd, "QUIT");
            g_running = false;
            break;
        }

        // ── /list ─────────────────────────────────────────────────────────────
        if (input == "/list") {
            send_line(fd, "LIST");
            continue;
        }

        // ── /chat <user> ──────────────────────────────────────────────────────
        if (input.rfind("/chat ", 0) == 0) {
            std::string target = input.substr(6);
            // trim whitespace
            while (!target.empty() && isspace((unsigned char)target.back())) target.pop_back();
            if (target.empty()) {
                print(std::string(color::RED) + "  Usage: /chat <username>\n" + color::RESET);
                continue;
            }
            if (g_in_chat) {
                print(std::string(color::RED)
                    + "  [!] Already in a session with " + g_chat_peer
                    + ". /quit to disconnect first.\n" + color::RESET);
                continue;
            }
            print(std::string(color::CYAN) + "  Requesting " + target
                + "'s public key from server...\n" + color::RESET);
            g_chat_t0 = Clock::now();
            send_line(fd, "CHAT " + target);
            continue;
        }

        // ── Encrypted message (only when session is active) ───────────────────
        if (!g_in_chat) {
            print(std::string(color::DIM)
                + "  Not in a session. Use /chat <user> to start one.\n"
                + color::RESET);
            continue;
        }

        for (const std::string& part : crypto::split_msg(input)) {
            std::string payload;
            std::string peer_copy;
            double enc_us = 0;
            {
                std::lock_guard<std::mutex> lk(g_session_mtx);
                if (!g_session_key) {
                    print(std::string(color::RED)
                        + "  [!] Session key not ready yet.\n" + color::RESET);
                    continue;
                }
                peer_copy = g_chat_peer;
                try {
                    auto t0 = Clock::now();
                    payload = crypto::msg_encrypt(crypto::pad_msg(part), *g_session_key);
                    enc_us = ms_since(t0) * 1000;
                } catch (const std::exception& e) {
                    print(std::string(color::RED) + "  [!] Encryption failed: "
                        + e.what() + color::RESET + "\n");
                    continue;
                }
            }

            // Show own message locally
            {
                std::lock_guard<std::mutex> lk(g_print_mtx);
                std::cout << "\033[1A\033[2K"   // erase "you: " prompt line
                    << color::CYAN << color::BOLD << "  [you]" << color::RESET
                    << color::DIM  << " encrypted : " << color::RESET
                    << color::MAGENTA << payload.substr(0, 40) << "..." << color::RESET << "\n"
                    << color::CYAN << color::BOLD << "  [you]" << color::RESET
                    << color::GREEN << " decrypted : " << color::RESET
                    << color::WHITE << color::BOLD << part << color::RESET
                    << "\033[2m   (AES-GCM encrypt " << fmt(enc_us, "µs") << ", " << payload.size() / 2
                    << " B on wire: 12 nonce + 16 tag + " << payload.size() / 2 - 28 << " padded — every message frame is this exact size)\033[0m\n";
            }

            {
                std::lock_guard<std::mutex> ak(g_ack_mtx);
                g_pending.push_back(Clock::now());
            }
            send_line(fd, "MSG " + peer_copy + " " + payload);
        }
    }

    g_running = false;
    ::shutdown(fd, SHUT_RDWR);
    ::close(fd);

    if (receiver.joinable()) receiver.join();

    std::cout << color::YELLOW << "\n  Disconnected. Goodbye.\n" << color::RESET;
    return 0;
}
