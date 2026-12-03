// Headless end-to-end benchmark against the real Quantum IRC server (irc/server.cpp, unmodified).
// Uses the client's own crypto path (crypto.hpp): ML-KEM-768 keys, hex wire format, HKDF, AES-256-GCM.
//
// usage: bench_irc <port> <mode> [args]
//   auth      <n>                       REGISTER (server PBKDF2 100k) and AUTH latency
//   handshake <n>                       CHAT -> CHAT_KEY -> encaps -> KEM -> decaps -> KEM_ACK, alice-side latency
//   rtt       <sizes,...> <seconds>     encrypted echo round trip per message size (alice->bob->alice)
//   tput      <sizes,...> <count>       one-way pipelined burst: msgs/s and plaintext MB/s
//   conc      <pairs,...> <seconds>     P concurrent pairs doing echo; aggregate msgs/s + latency
#include "crypto.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sstream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

static double now_us() { timespec ts; clock_gettime(CLOCK_MONOTONIC_RAW, &ts); return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3; }
static int g_port; static std::atomic<int> g_uid{0};

struct Conn {
    int fd = -1; std::string buf, name; mlkem::KeyPair kp; std::unique_ptr<mlkem::SecureBuffer<32>> key;
    void connect_() {
        fd = socket(AF_INET, SOCK_STREAM, 0); sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(g_port);
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (::connect(fd, (sockaddr *)&a, sizeof a) < 0) throw std::runtime_error("connect");
        const char *nd = getenv("BENCH_NODELAY");   // default 0 = same socket options as client.cpp
        if (nd && *nd == '1') { int one = 1; setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one); }
    }
    void send(const std::string &l) { std::string s = l + "\n"; size_t o = 0;
        while (o < s.size()) { ssize_t n = ::send(fd, s.data() + o, s.size() - o, MSG_NOSIGNAL); if (n <= 0) throw std::runtime_error("send"); o += n; } }
    std::string line() { size_t p; char tmp[65536];
        while ((p = buf.find('\n')) == std::string::npos) { ssize_t n = ::recv(fd, tmp, sizeof tmp, 0); if (n <= 0) throw std::runtime_error("recv"); buf.append(tmp, n); }
        std::string l = buf.substr(0, p); buf.erase(0, p + 1); return l; }
    std::string expect(const std::string &cmd) { for (;;) { auto l = line(); if (l.rfind(cmd, 0) == 0) return l;
        if (l.rfind("ERROR", 0) == 0 || l.find("FAIL") != std::string::npos) throw std::runtime_error(l); } }
};
static std::unique_ptr<Conn> login(double *reg_us = nullptr, double *auth_us = nullptr) {
    auto c = std::make_unique<Conn>(); c->name = "u" + std::to_string(getpid()) + "x" + std::to_string(g_uid++);
    c->kp = mlkem::MLKEM768::generate(); c->connect_();
    double a = now_us(); c->send("REGISTER " + c->name + " benchpassword " + crypto::pk_to_hex(c->kp.pk)); c->expect("REGISTER_OK");
    double b = now_us(); c->send("AUTH " + c->name + " benchpassword"); c->expect("AUTH_OK"); double d = now_us();
    if (reg_us) *reg_us = b - a; if (auth_us) *auth_us = d - b; return c;
}
// Bob side of a handshake: KEM -> decaps -> KEM_ACK
static void bob_accept(Conn &bob) {
    for (;;) { auto l = bob.line(); std::istringstream is(l); std::string cmd, from, ct; is >> cmd >> from >> ct;
        if (cmd == "KEM") { bob.key = std::make_unique<mlkem::SecureBuffer<32>>(crypto::decapsulate(ct, bob.kp.sk)); bob.send("KEM_ACK " + from); return; } }
}
static void alice_open(Conn &al, const std::string &peer) {
    al.send("CHAT " + peer); auto l = al.expect("CHAT_KEY"); std::istringstream is(l); std::string c, p, ek; is >> c >> p >> ek;
    auto [k, ct] = crypto::encapsulate(crypto::pk_from_hex(ek)); al.key = std::make_unique<mlkem::SecureBuffer<32>>(std::move(k));
    al.send("KEM " + peer + " " + ct); al.expect("KEM_ACK");
}
static void stats(const char *mode, const std::string &tag, std::vector<double> v, const std::string &extra = "") {
    std::sort(v.begin(), v.end()); auto P = [&](double p) { return v[std::min(v.size() - 1, (size_t)(p * (v.size() - 1) + .5))]; };
    double s = 0; for (double x : v) s += x;
    printf("%s,%s,%zu,%.1f,%.1f,%.1f,%.1f,%.1f%s\n", mode, tag.c_str(), v.size(), v.front(), P(.5), P(.95), P(.99), s / v.size(), extra.c_str()); fflush(stdout);
}
static std::vector<size_t> parse(const std::string &s) { std::vector<size_t> o; std::stringstream ss(s); std::string x;
    while (std::getline(ss, x, ',')) o.push_back(std::stoul(x)); return o; }

// echo responder thread for bob
static void echo_loop(Conn *bob, std::atomic<bool> *stop) {
    try { while (!*stop) { auto l = bob->line(); std::istringstream is(l); std::string cmd, from, pl; is >> cmd >> from >> pl;
        if (cmd == "MSG") { auto m = crypto::msg_decrypt(pl, *bob->key); bob->send("MSG " + from + " " + crypto::msg_encrypt(m, *bob->key)); } } }
    catch (...) {}
}
static double echo_once(Conn &al, const std::string &peer, const std::string &m) {
    double a = now_us(); al.send("MSG " + peer + " " + crypto::msg_encrypt(m, *al.key));
    auto l = al.expect("MSG"); std::istringstream is(l); std::string c, f, pl; is >> c >> f >> pl;
    if (crypto::msg_decrypt(pl, *al.key) != m) throw std::runtime_error("echo mismatch"); return now_us() - a;
}

int main(int argc, char **argv) {
    g_port = atoi(argv[1]); std::string mode = argv[2];
    try {
    if (mode == "auth") { int n = atoi(argv[3]); std::vector<double> r, a; std::vector<std::unique_ptr<Conn>> keep;
        for (int i = 0; i < n; ++i) { double x, y; keep.push_back(login(&x, &y)); r.push_back(x); a.push_back(y);
            if (keep.size() > 40) keep.clear(); }
        stats("e2e_auth", "register", r); stats("e2e_auth", "auth", a); }
    else if (mode == "handshake") { int n = atoi(argv[3]); auto al = login(), bob = login(); std::vector<double> t;
        for (int i = 0; i < n; ++i) { std::thread b(bob_accept, std::ref(*bob)); double a = now_us(); alice_open(*al, bob->name);
            t.push_back(now_us() - a); b.join(); }
        stats("e2e_handshake", "mlkem768", t); }
    else if (mode == "rtt") { auto sizes = parse(argv[3]); double secs = atof(argv[4]);
        auto al = login(), bob = login(); std::thread b(bob_accept, std::ref(*bob)); alice_open(*al, bob->name); b.join();
        std::atomic<bool> stop{false}; std::thread e(echo_loop, bob.get(), &stop);
        for (size_t L : sizes) { std::string m(L, 'a'); for (auto &ch : m) ch = 'a' + rand() % 26;   // client sends text lines
            for (int i = 0; i < 5; ++i) echo_once(*al, bob->name, m);
            std::vector<double> t; double t0 = now_us();
            while (t.size() < 5 || (now_us() - t0 < secs * 1e6 && t.size() < 20000)) t.push_back(echo_once(*al, bob->name, m));
            stats("e2e_rtt", std::to_string(L), t, ",wire_hex_bytes=" + std::to_string(2 * (L + 28))); }
        stop = true; ::shutdown(bob->fd, SHUT_RDWR); e.join(); }
    else if (mode == "tput") { auto sizes = parse(argv[3]); int count = atoi(argv[4]);
        auto al = login(), bob = login(); std::thread b(bob_accept, std::ref(*bob)); alice_open(*al, bob->name); b.join();
        for (size_t L : sizes) { std::string m(L, 'q'); int cnt = std::max(20, (int)std::min<size_t>(count, 400000000 / (L + 64)));
            std::atomic<int> got{0}; bool ok = true;
            std::thread rx([&] { for (int i = 0; i < cnt; ++i) { auto l = bob->expect("MSG"); auto sp = l.rfind(' ');
                ok &= crypto::msg_decrypt(l.substr(sp + 1), *bob->key) == m; ++got; } });
            double a = now_us(); for (int i = 0; i < cnt; ++i) al->send("MSG " + bob->name + " " + crypto::msg_encrypt(m, *al->key));
            rx.join(); double d = (now_us() - a) / 1e6;
            printf("e2e_tput,%zu,%d,%.3f,%.1f,%.3f,%d\n", L, cnt, d, cnt / d, cnt * (double)L / d / 1e6, ok); fflush(stdout); } }
    else if (mode == "conc") { auto pairs = parse(argv[3]); double secs = atof(argv[4]);
        for (size_t P : pairs) {
            std::vector<std::unique_ptr<Conn>> A, B; for (size_t i = 0; i < P; ++i) { A.push_back(login()); B.push_back(login()); }
            for (size_t i = 0; i < P; ++i) { std::thread b(bob_accept, std::ref(*B[i])); alice_open(*A[i], B[i]->name); b.join(); }
            std::atomic<bool> stop{false}; std::vector<std::thread> echo, drv; std::vector<std::vector<double>> lat(P);
            for (size_t i = 0; i < P; ++i) echo.emplace_back(echo_loop, B[i].get(), &stop);
            std::string m(256, 'z'); double t0 = now_us();
            for (size_t i = 0; i < P; ++i) drv.emplace_back([&, i] { while (now_us() - t0 < secs * 1e6) lat[i].push_back(echo_once(*A[i], B[i]->name, m)); });
            for (auto &t : drv) t.join(); double d = (now_us() - t0) / 1e6; stop = true;
            for (auto &b : B) ::shutdown(b->fd, SHUT_RDWR); for (auto &t : echo) t.join();
            std::vector<double> all; for (auto &v : lat) all.insert(all.end(), v.begin(), v.end());
            stats("e2e_conc", std::to_string(P), all, ",echo_per_s=" + std::to_string(all.size() / d));
            for (auto &a : A) close(a->fd); for (auto &b : B) close(b->fd);
            std::this_thread::sleep_for(std::chrono::milliseconds(300)); } }
    } catch (const std::exception &e) { fprintf(stderr, "error: %s\n", e.what()); return 1; }
}
