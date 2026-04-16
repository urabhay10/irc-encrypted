// =============================================================================
//  server.cpp — Quantum IRC Server (Production)
//
//  Compile:  see CMakeLists.txt  (requires OpenSSL for PBKDF2)
//  Run:      ./server [port] [users.json]     (defaults: 6667, ./users.json)
//
//  The server is a BLIND RELAY. It never decrypts messages. Its only jobs are:
//    1. Register users (PBKDF2-hashed passwords stored in users.json)
//    2. Authenticate users
//    3. Route encrypted messages and KEM blobs between pairs of users
//
//  Protocol — Client → Server:
//    REGISTER <user> <pass> <ek_hex>    create account (ek = ML-KEM-768 public key)
//    AUTH     <user> <pass>             login
//    LIST                               list online users (excluding self)
//    CHAT     <target>                  request target's public key to start KEM
//    KEM      <target> <ct_hex>         relay KEM ciphertext to target
//    KEM_ACK  <target>                  relay KEM acknowledgement to target
//    MSG      <target> <payload_hex>    relay encrypted message to target
//    QUIT
//
//  Protocol — Server → Client:
//    REGISTER_OK
//    REGISTER_FAIL <reason>
//    AUTH_OK
//    AUTH_FAIL <reason>
//    USERS <u1> <u2> ...
//    CHAT_KEY     <user> <ek_hex>       target's public key (reply to CHAT)
//    CHAT_REQUEST <user>                notification: someone wants to chat
//    CHAT_END     <user>                notification: chat partner disconnected
//    KEM          <from> <ct_hex>       forwarded KEM ciphertext
//    KEM_ACK      <from>                forwarded KEM acknowledgement
//    MSG          <from> <payload_hex>  forwarded encrypted message
//    SERVER       <text>                server announcements
//    ERROR        <reason>
// =============================================================================

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <map>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <cstring>
#include <ctime>
#include <cctype>
#include <stdexcept>

#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/rand.h>

static constexpr int DEFAULT_PORT   = 6667;
static constexpr int MAX_CLIENTS    = 64;
static constexpr int RECV_BUF       = 8192;
static constexpr int PBKDF2_ITERS   = 100000;
static constexpr size_t EK_HEX_LEN  = 2368;   // ML-KEM-768 public key: 1184 bytes

// =============================================================================
//  Hex helpers
// =============================================================================

static std::string to_hex(const uint8_t* d, size_t n) {
    static const char H[] = "0123456789abcdef";
    std::string r; r.reserve(n * 2);
    for (size_t i = 0; i < n; i++) { r += H[d[i]>>4]; r += H[d[i]&0xf]; }
    return r;
}

static std::vector<uint8_t> from_hex(const std::string& h) {
    std::vector<uint8_t> r; r.reserve(h.size() / 2);
    auto nib = [](char c) -> uint8_t {
        if (c>='0'&&c<='9') return c-'0';
        if (c>='a'&&c<='f') return 10+(c-'a');
        if (c>='A'&&c<='F') return 10+(c-'A');
        return 0;
    };
    for (size_t i = 0; i+1 < h.size(); i += 2)
        r.push_back((nib(h[i])<<4)|nib(h[i+1]));
    return r;
}

// =============================================================================
//  Password hashing: PBKDF2-SHA256
// =============================================================================

static std::pair<std::string, std::string> hash_password(const std::string& pw) {
    uint8_t salt[16];
    if (RAND_bytes(salt, 16) != 1) throw std::runtime_error("RAND_bytes failed");
    uint8_t hash[32];
    PKCS5_PBKDF2_HMAC(pw.c_str(), (int)pw.size(),
                       salt, 16, PBKDF2_ITERS, EVP_sha256(), 32, hash);
    return {to_hex(salt, 16), to_hex(hash, 32)};
}

static bool verify_password(const std::string& pw,
                              const std::string& salt_hex,
                              const std::string& hash_hex) {
    auto salt = from_hex(salt_hex);
    uint8_t hash[32];
    PKCS5_PBKDF2_HMAC(pw.c_str(), (int)pw.size(),
                       salt.data(), (int)salt.size(),
                       PBKDF2_ITERS, EVP_sha256(), 32, hash);
    auto expected = from_hex(hash_hex);
    if (expected.size() != 32) return false;
    int diff = 0;
    for (int i = 0; i < 32; i++) diff |= hash[i] ^ expected[i];
    return diff == 0;
}

// =============================================================================
//  User database (users.json)
// =============================================================================

struct UserRecord { std::string salt, hash, ek; };
using UsersDB = std::map<std::string, UserRecord>;

static UsersDB      g_users;
static std::mutex   g_users_mtx;
static std::string  g_users_file = "users.json";

// ── Minimal JSON parser (handles our specific schema only) ───────────────────

static size_t skip_ws(const std::string& s, size_t p) {
    while (p < s.size() && isspace((unsigned char)s[p])) p++;
    return p;
}

static std::string parse_jstr(const std::string& s, size_t& p) {
    p = skip_ws(s, p);
    if (p >= s.size() || s[p] != '"') return {};
    p++;
    std::string r;
    while (p < s.size() && s[p] != '"') {
        if (s[p] == '\\' && p+1 < s.size()) { p++; r += s[p]; }
        else r += s[p];
        p++;
    }
    if (p < s.size()) p++;
    return r;
}

static void load_users_db() {
    std::ifstream f(g_users_file);
    if (!f) return;
    std::string json((std::istreambuf_iterator<char>(f)), {});

    size_t p = skip_ws(json, 0);
    if (p >= json.size() || json[p] != '{') return;
    p++;

    while (p < json.size()) {
        p = skip_ws(json, p);
        if (p >= json.size() || json[p] == '}') break;
        if (json[p] == ',') { p++; continue; }
        if (json[p] != '"') { p++; continue; }

        std::string uname = parse_jstr(json, p);
        p = skip_ws(json, p);
        if (p >= json.size() || json[p] != ':') continue;
        p++;
        p = skip_ws(json, p);
        if (p >= json.size() || json[p] != '{') continue;
        p++;

        UserRecord rec;
        while (p < json.size()) {
            p = skip_ws(json, p);
            if (p >= json.size() || json[p] == '}') break;
            if (json[p] == ',') { p++; continue; }
            if (json[p] != '"') { p++; continue; }
            std::string key = parse_jstr(json, p);
            p = skip_ws(json, p);
            if (p >= json.size() || json[p] != ':') continue;
            p++;
            std::string val = parse_jstr(json, p);
            if      (key == "salt") rec.salt = val;
            else if (key == "hash") rec.hash = val;
            else if (key == "ek")   rec.ek   = val;
        }
        if (p < json.size()) p++;
        if (!uname.empty()) g_users[uname] = std::move(rec);
    }
}

static void save_users_db() {  // must be called with g_users_mtx held
    std::ofstream f(g_users_file, std::ios::trunc);
    if (!f) { std::cerr << "WARNING: cannot write " << g_users_file << "\n"; return; }
    f << "{\n";
    bool first = true;
    for (auto& [u, r] : g_users) {
        if (!first) f << ",\n";
        first = false;
        f << "  \"" << u << "\": {\n"
          << "    \"salt\": \"" << r.salt << "\",\n"
          << "    \"hash\": \"" << r.hash << "\",\n"
          << "    \"ek\": \""   << r.ek   << "\"\n"
          << "  }";
    }
    f << "\n}\n";
}

// =============================================================================
//  Connected clients
// =============================================================================

struct Client {
    int         fd;
    std::string username;
    std::string ip;
    std::string ek_hex;         // ML-KEM-768 public key (loaded at auth time)
    std::string chat_peer;      // current chat partner (for CHAT_END on disconnect)
    bool        authenticated = false;
};

static std::map<int, Client>  g_clients;
static std::mutex              g_clients_mtx;
static std::atomic<bool>       g_running{true};

// =============================================================================
//  Helpers
// =============================================================================

static std::string timestamp() {
    std::time_t t = std::time(nullptr);
    char buf[16];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", std::localtime(&t));
    return buf;
}

static void log(const std::string& msg) {
    std::cout << "[" << timestamp() << "] " << msg << "\n" << std::flush;
}

static bool send_line(int fd, const std::string& msg) {
    std::string line = msg + "\n";
    ssize_t sent = ::send(fd, line.c_str(), line.size(), MSG_NOSIGNAL);
    return sent == (ssize_t)line.size();
}

// Find fd by username. Caller MUST hold g_clients_mtx.
static int find_fd(const std::string& username) {
    for (auto& [fd, c] : g_clients)
        if (c.authenticated && c.username == username) return fd;
    return -1;
}

static bool valid_username(const std::string& u) {
    if (u.size() < 3 || u.size() > 32) return false;
    for (char c : u)
        if (!isalnum((unsigned char)c) && c != '_') return false;
    return true;
}

static bool valid_password(const std::string& pw) {
    return pw.size() >= 8;
}

// =============================================================================
//  Per-client handler thread
// =============================================================================

static void handle_client(int fd, std::string ip) {
    char buf[RECV_BUF];
    std::string leftover;

    {
        std::lock_guard<std::mutex> lk(g_clients_mtx);
        g_clients[fd] = {fd, "", ip, "", "", false};
    }
    send_line(fd, "SERVER Welcome. Use REGISTER <user> <pass> <ek_hex> or AUTH <user> <pass>");

    // Removes this client from g_clients, closes fd, notifies chat partner if any.
    auto remove_client = [&](const std::string& reason) {
        std::string username, chat_peer;
        int peer_fd = -1;
        {
            std::lock_guard<std::mutex> lk(g_clients_mtx);
            auto it = g_clients.find(fd);
            if (it != g_clients.end()) {
                username  = it->second.username;
                chat_peer = it->second.chat_peer;
                g_clients.erase(it);
                if (!chat_peer.empty()) {
                    peer_fd = find_fd(chat_peer);
                    if (peer_fd >= 0) g_clients[peer_fd].chat_peer = "";
                }
            }
        }
        ::close(fd);
        if (!username.empty()) {
            log(username + " disconnected (" + reason + ")");
            if (peer_fd >= 0) send_line(peer_fd, "CHAT_END " + username);
        } else {
            log(ip + " disconnected before auth (" + reason + ")");
        }
    };

    while (g_running) {
        ssize_t n = ::recv(fd, buf, sizeof(buf)-1, 0);
        if (n <= 0) { remove_client(n==0 ? "closed" : "recv error"); return; }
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

            // ── REGISTER <user> <pass> <ek_hex> ──────────────────────────────
            if (cmd == "REGISTER") {
                std::string uname, pass, ek_hex;
                iss >> uname >> pass >> ek_hex;

                if (!valid_username(uname)) {
                    send_line(fd, "REGISTER_FAIL Username must be 3-32 alphanumeric chars.");
                    continue;
                }
                if (!valid_password(pass)) {
                    send_line(fd, "REGISTER_FAIL Password must be at least 8 characters.");
                    continue;
                }
                if (ek_hex.size() != EK_HEX_LEN) {
                    send_line(fd, "REGISTER_FAIL Invalid public key length.");
                    continue;
                }

                std::lock_guard<std::mutex> lk(g_users_mtx);
                if (g_users.count(uname)) {
                    send_line(fd, "REGISTER_FAIL Username already taken.");
                    continue;
                }
                auto [salt, hash] = hash_password(pass);
                g_users[uname] = {salt, hash, ek_hex};
                save_users_db();
                send_line(fd, "REGISTER_OK");
                log("Registered: " + uname + " from " + ip);

            // ── AUTH <user> <pass> ────────────────────────────────────────────
            } else if (cmd == "AUTH") {
                std::string uname, pass;
                iss >> uname >> pass;

                std::string ek_hex;
                bool ok = false;
                {
                    std::lock_guard<std::mutex> lk(g_users_mtx);
                    auto it = g_users.find(uname);
                    if (it != g_users.end()) {
                        ok = verify_password(pass, it->second.salt, it->second.hash);
                        if (ok) ek_hex = it->second.ek;
                    }
                }
                if (!ok) {
                    send_line(fd, "AUTH_FAIL Bad username or password.");
                    log("Failed auth: \"" + uname + "\" from " + ip);
                    continue;
                }

                bool dup = false;
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    for (auto& [ofd, oc] : g_clients)
                        if (ofd != fd && oc.authenticated && oc.username == uname)
                            { dup = true; break; }
                }
                if (dup) {
                    send_line(fd, "AUTH_FAIL Already logged in from another session.");
                    continue;
                }
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    g_clients[fd].username      = uname;
                    g_clients[fd].ek_hex        = ek_hex;
                    g_clients[fd].authenticated = true;
                }
                send_line(fd, "AUTH_OK");
                log(uname + " authenticated from " + ip);

            // ── LIST — who else is online ─────────────────────────────────────
            } else if (cmd == "LIST") {
                std::string my_name, who;
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    auto it = g_clients.find(fd);
                    if (!it->second.authenticated) {
                        send_line(fd, "ERROR Not authenticated."); continue;
                    }
                    my_name = it->second.username;
                    for (auto& [ofd, oc] : g_clients)
                        if (oc.authenticated && oc.username != my_name)
                            { if (!who.empty()) who += " "; who += oc.username; }
                }
                send_line(fd, "USERS " + (who.empty() ? "(nobody else online)" : who));

            // ── CHAT <target> — get target's public key ───────────────────────
            } else if (cmd == "CHAT") {
                std::string target;
                iss >> target;

                std::string my_name, target_ek, err;
                int target_fd = -1;
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    auto& c = g_clients[fd];
                    if (!c.authenticated)       err = "ERROR Not authenticated.";
                    else if (target == c.username) err = "ERROR Cannot chat with yourself.";
                    else {
                        target_fd = find_fd(target);
                        if (target_fd < 0) err = "ERROR " + target + " is not online.";
                        else {
                            my_name   = c.username;
                            target_ek = g_clients[target_fd].ek_hex;
                        }
                    }
                }
                if (!err.empty()) { send_line(fd, err); continue; }
                send_line(fd, "CHAT_KEY " + target + " " + target_ek);
                send_line(target_fd, "CHAT_REQUEST " + my_name);
                log(my_name + " → CHAT request → " + target);

            // ── KEM <target> <ct_hex> — relay KEM ciphertext ─────────────────
            } else if (cmd == "KEM") {
                std::string target, ct_hex;
                iss >> target >> ct_hex;

                std::string my_name, err;
                int target_fd = -1;
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    auto& c = g_clients[fd];
                    if (!c.authenticated) { err = "ERROR Not authenticated."; }
                    else {
                        my_name   = c.username;
                        target_fd = find_fd(target);
                        if (target_fd < 0) err = "ERROR " + target + " went offline.";
                        else {
                            c.chat_peer = target;
                            g_clients[target_fd].chat_peer = my_name;
                        }
                    }
                }
                if (!err.empty()) { send_line(fd, err); continue; }
                send_line(target_fd, "KEM " + my_name + " " + ct_hex);
                log(my_name + " → KEM → " + target);

            // ── KEM_ACK <target> — relay acknowledgement ──────────────────────
            } else if (cmd == "KEM_ACK") {
                std::string target;
                iss >> target;

                std::string my_name, err;
                int target_fd = -1;
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    auto& c = g_clients[fd];
                    if (!c.authenticated) { err = "ERROR Not authenticated."; }
                    else {
                        my_name   = c.username;
                        target_fd = find_fd(target);
                    }
                }
                if (!err.empty()) { send_line(fd, err); continue; }
                if (target_fd >= 0) send_line(target_fd, "KEM_ACK " + my_name);
                log(my_name + " ↔ session established with " + target);

            // ── MSG <target> <payload_hex> — relay encrypted message ──────────
            } else if (cmd == "MSG") {
                std::string target, payload;
                iss >> target >> payload;

                std::string my_name, err;
                int target_fd = -1;
                {
                    std::lock_guard<std::mutex> lk(g_clients_mtx);
                    auto& c = g_clients[fd];
                    if (!c.authenticated) { err = "ERROR Not authenticated."; }
                    else {
                        my_name   = c.username;
                        target_fd = find_fd(target);
                        if (target_fd < 0) err = "ERROR " + target + " is offline.";
                    }
                }
                if (!err.empty()) { send_line(fd, err); continue; }
                send_line(target_fd, "MSG " + my_name + " " + payload);
                log("[ENCRYPTED] " + my_name + " → " + target);

            // ── QUIT ──────────────────────────────────────────────────────────
            } else if (cmd == "QUIT") {
                remove_client("QUIT");
                return;

            } else {
                send_line(fd, "ERROR Unknown command: " + cmd);
            }
        }
    }
    remove_client("server shutdown");
}

// =============================================================================
//  main
// =============================================================================

int main(int argc, char* argv[]) {
    int port = DEFAULT_PORT;
    if (argc >= 2) {
        try { port = std::stoi(argv[1]); }
        catch (...) { std::cerr << "Invalid port, using " << DEFAULT_PORT << "\n"; }
    }
    if (argc >= 3) g_users_file = argv[2];

    load_users_db();

    std::cout << "╔══════════════════════════════════════════╗\n"
              << "║    Quantum IRC Server (Production)       ║\n"
              << "║    ML-KEM-768 / AES-256-GCM              ║\n"
              << "╚══════════════════════════════════════════╝\n"
              << "  Port:     " << port << "\n"
              << "  Users DB: " << g_users_file
              << " (" << g_users.size() << " registered accounts)\n\n";

    int srv = ::socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) { perror("socket"); return 1; }

    int opt = 1;
    ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons((uint16_t)port);

    if (::bind(srv, (sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (::listen(srv, MAX_CLIENTS) < 0) { perror("listen"); return 1; }

    while (g_running) {
        sockaddr_in ca{}; socklen_t cl = sizeof(ca);
        int cfd = ::accept(srv, (sockaddr*)&ca, &cl);
        if (cfd < 0) { if (g_running) perror("accept"); continue; }
        std::string cip = ::inet_ntoa(ca.sin_addr);
        log("New connection from " + cip);
        std::thread(handle_client, cfd, cip).detach();
    }

    ::close(srv);
    return 0;
}
