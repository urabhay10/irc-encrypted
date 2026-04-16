# CLAUDE.md — Quantum IRC

> Context file for Claude. Read this before touching any file in this repo.

---

## What this project is

A terminal IRC chat system built in C++20 over raw TCP sockets. One person runs
the server; everyone else connects as clients. All messages are encrypted before
sending and decrypted on receipt. The crypto layer is intentionally swappable —
currently a dummy XOR cipher, will be replaced with ML-KEM-768 (FIPS 203).

This is a research demo for a quantum computing group. The goals are:
1. Working IRC-style chatroom over TCP
2. Visible encrypt → transmit → decrypt flow in the terminal
3. A clean seam where Kyber drops in with zero changes to server/client code

---

## File map

```
irc/
├── crypto.hpp     — ONLY file that changes when swapping in Kyber
├── server.cpp     — TCP server: auth, broadcast, logging
├── client.cpp     — Terminal client: login, send/receive, display
└── CMakeLists.txt — Build config (C++20, pthreads, no external deps)
```

---

## Build

```bash
# Direct
g++ -std=c++20 -pthread -O2 -o server server.cpp
g++ -std=c++20 -pthread -O2 -o client client.cpp

# Or via CMake
mkdir build && cd build
cmake ..
make -j$(nproc)
```

**Requirements:** GCC 11+ or Clang 13+, CMake 3.14+, Linux (uses `pthreads`,
`POSIX sockets`, `termios`). No external libraries.

---

## Run

```bash
# Machine A — start server (default port 6667)
./server
./server 9000          # custom port

# Machine B/C/D — connect
./client 192.168.x.x
./client 192.168.x.x 9000
```

---

## Wire protocol

All messages are newline-terminated UTF-8 strings over TCP.

| Direction       | Format                          | Meaning                        |
|-----------------|---------------------------------|--------------------------------|
| Client → Server | `AUTH <user> <pass>`            | Login                          |
| Client → Server | `MSG <hex>`                     | Send encrypted message         |
| Client → Server | `QUIT`                          | Disconnect cleanly             |
| Server → Client | `AUTH_OK`                       | Login accepted                 |
| Server → Client | `AUTH_FAIL <reason>`            | Login rejected                 |
| Server → Client | `MSG <user> <hex>`              | Relayed message from other user|
| Server → Client | `SERVER <text>`                 | Join/leave/info announcements  |
| Server → Client | `ERROR <reason>`                | Protocol error                 |

`<hex>` is the encrypted ciphertext encoded as a lowercase hex string.

---

## Crypto interface (the Kyber seam)

**Everything crypto lives in `crypto.hpp`. Nothing else needs to change.**

```cpp
// 1. Derive (or receive) a key
std::vector<uint8_t> key = crypto::derive_key(password);

// 2. Encrypt before sending
std::vector<uint8_t> cipher = crypto::encrypt(plaintext, key);

// 3. Decrypt on receipt
std::string plain = crypto::decrypt(cipher, key);

// 4. Hex encode for wire / display
std::string hex = crypto::to_hex(cipher);
```

### Swapping in ML-KEM-768

Replace `derive_key()` with the Kyber KEM flow:

```
Alice side:  (ek, dk) = ML-KEM.KeyGen()
             publish ek
             (K, c)   = ML-KEM.Encaps(ek)   → send c over wire, use K as key

Bob side:    K        = ML-KEM.Decaps(dk, c) → use K as key
```

`K` is the 32-byte shared secret `ss`. Pass it directly into `encrypt()` /
`decrypt()`. The rest of the codebase is unchanged.

---

## User accounts

Hardcoded in `server.cpp` → `USER_DB`. Edit to add users.

```cpp
static const std::unordered_map<std::string, std::string> USER_DB = {
    {"alice",   "password123"},
    {"bob",     "qwerty456"},
    {"charlie", "hunter2"},
    {"dave",    "letmein"},
};
```

Passwords are plaintext (demo only). For production: hash with argon2/bcrypt.

---

## Architecture notes

- **Server** is single-process, one `std::thread` per client, shared state
  protected by `g_clients_mtx`.
- **Client** is two threads: main thread reads stdin and sends; `recv_loop`
  thread reads from the socket and prints. A `g_print_mtx` prevents garbled
  output.
- **No heap allocation** in crypto paths — all buffers are stack or
  `std::vector` with deterministic sizing.
- **Implicit rejection / CCA security** will come from the Kyber layer, not
  from this IRC code. The IRC layer is transport only.

---

## Known limitations (intentional for demo)

| Limitation | Reason |
|---|---|
| XOR cipher | Placeholder — Kyber drops in here |
| Plaintext passwords in USER_DB | Demo simplicity |
| No TLS on the TCP channel | Kyber handles key agreement; TLS is separate concern |
| Same key for all sessions | Kyber will give per-session keys via Encaps |
| No message history / persistence | Out of scope for demo |
| Linux only | Uses `getrandom(2)` and `termios`; matches Kyber codebase target |

---

## What NOT to change

- `server.cpp` and `client.cpp` wire protocol — changing the `MSG <hex>`
  format breaks both sides.
- The `crypto::encrypt` / `crypto::decrypt` function signatures — client and
  server both call these directly.
- Port default `6667` — standard IRC, easy to remember; override via argv.

---

## Integration checklist (when Kyber is ready)

- [ ] Include `mlkem.hpp` in `crypto.hpp`
- [ ] Replace `derive_key()` with `ML-KEM.KeyGen()` + `ML-KEM.Encaps/Decaps()`
- [ ] Thread the Kyber public key exchange through the AUTH handshake or a new
      `KYBER_HELLO` message before AUTH
- [ ] Update `USER_DB` auth to validate identity separately from key agreement
- [ ] Run `test_mlkem` KAT vectors to confirm the shared secret matches on both ends
- [ ] Remove this checklist item
