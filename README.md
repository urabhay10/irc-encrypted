# Quantum IRC — Post-Quantum Encrypted 1-to-1 Chat

A terminal-based secure messaging system combining **IRC-style chat over TCP** with **ML-KEM-768 (FIPS 203) post-quantum encryption**. Messages are end-to-end encrypted using a full post-quantum key exchange, making them resistant to both classical and quantum adversaries.

---

## How It Works

```
Alice                          Server                          Bob
  |                              |                              |
  |── REGISTER / AUTH ──────────>|<──────── REGISTER / AUTH ───|
  |                              |                              |
  |── CHAT bob ─────────────────>|                              |
  |<─ CHAT_KEY bob <ek_hex> ─────|── CHAT_REQUEST alice ───────>|
  |                              |                              |
  | [ML-KEM.Encaps(bob_ek)]      |              [receives KEM] |
  |── KEM bob <ct_hex> ─────────>|── KEM alice <ct_hex> ──────>|
  |                              |         [ML-KEM.Decaps(ct)] |
  |                              |<─── KEM_ACK alice ──────────|
  |<─ KEM_ACK bob ───────────────|                              |
  |                              |                              |
  | shared_secret = HKDF(ss)     |          shared_secret = HKDF(ss)
  |                              |                              |
  |── MSG bob <AES-GCM blob> ───>|── MSG alice <AES-GCM blob> >|
  |<─ MSG bob <AES-GCM blob> ────|<── MSG alice <AES-GCM blob> |
```

**The server is a blind relay.** It never sees plaintext or session keys. All encryption and decryption happen exclusively on the client.

### Cryptographic Stack

| Layer | Algorithm | Purpose |
|---|---|---|
| Key Encapsulation | ML-KEM-768 (FIPS 203) | Post-quantum key exchange |
| Key Derivation | HKDF-SHA256 | Derive session key from KEM shared secret |
| Message Encryption | AES-256-GCM | Authenticated symmetric encryption |
| Password Hashing | PBKDF2-SHA256 (100k iterations) | Secure credential storage |

### Security Properties

- **Post-quantum safe**: ML-KEM-768 provides AES-192 equivalent security against quantum attackers (NIST Level 3).
- **End-to-end encrypted**: The server forwards opaque ciphertext blobs. It cannot read messages.
- **Per-session keys**: A fresh ML-KEM encapsulation is performed for every chat session. Session keys are never reused.
- **Authenticated encryption**: AES-256-GCM provides both confidentiality and integrity. Tampered messages are rejected.
- **Implicit rejection**: CCA-secure decapsulation — a tampered KEM ciphertext produces a random-looking key, never an error.
- **Secret key protection**: Private keys stored at `~/.quantumirc/<username>.keypair` with mode `0600`.
- **Fixed-size frames**: every message is padded to one 512-byte frame (540 B on the wire) before AES-GCM; longer text is split into several frames of the same size, so ciphertext length never reveals message length.
- **Fixed-time replies**: KEM replies leave exactly 5 ms and delivery receipts exactly 2 ms after the request arrives, whatever the crypto took, so processing time (e.g. ML-KEM decapsulation, which our benchmarks show varies with the ciphertext) is not observable over the network.

---

## Project Structure

```
ssproj/
├── pqc/                    ← ML-KEM-768 library (Abhay Upadhyay, Rupak Gupta)
│   ├── include/mlkem/
│   │   ├── mlkem.hpp       ← Low-level ML-KEM template API
│   │   ├── mlkem768.hpp    ← High-level ML-KEM-768 class wrapper
│   │   ├── aead.hpp        ← HKDF-SHA256 + AES-256-GCM (OpenSSL-backed)
│   │   └── ...
│   └── src/                ← FIPS 203 implementation (self-contained SHA-3, NTT, etc.)
│
├── bitchat/                ← Serverless Bluetooth chat, same crypto (see "bitchat" below)
├── blemesh/                ← BLE mesh (multi-hop) chat, same crypto (see "blemesh" below)
│
└── irc/                    ← IRC chat system (Ghruank Kothare)
    ├── crypto.hpp          ← Thin wrapper: encapsulate / decapsulate / encrypt / decrypt
    ├── server.cpp          ← Blind relay server: auth, routing, users.json persistence
    ├── client.cpp          ← Terminal client: registration, KEM handshake, messaging
    └── CMakeLists.txt      ← Build config (links pqc as a subdirectory)
```

---

## Prerequisites

| Dependency | Version | Notes |
|---|---|---|
| C++ Compiler | GCC 11+ or Clang 13+ | C++20 required |
| CMake | 3.14+ | |
| OpenSSL | 3.0+ | For AEAD (AES-GCM, HKDF) and PBKDF2 |
| Linux | — | Uses `getrandom(2)`, `termios`, POSIX sockets |

**No other external libraries.** SHA-3/SHAKE is self-contained in the pqc library.

---

## Building

```bash
# Clone / navigate to the project root
cd ssproj/irc

# Create build directory
mkdir build && cd build

# Configure (standard systems)
cmake .. -DCMAKE_BUILD_TYPE=Release

# On NixOS or systems where OpenSSL is not in the default search path,
# point CMake to your OpenSSL installation explicitly:
cmake .. -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR=/path/to/openssl \
  -DOPENSSL_INCLUDE_DIR=/path/to/openssl/include \
  -DOPENSSL_CRYPTO_LIBRARY=/path/to/openssl/lib/libcrypto.so

# Build
make -j$(nproc)
```

This produces two binaries in `irc/build/`:
- `server` — the relay server
- `client` — the terminal client

---

## Running

### 1. Start the server

```bash
# From irc/build/
./server                    # listens on default port 6667
./server 9000               # custom port
./server 9000 /path/to/users.json   # custom port + custom DB path
```

The server creates `users.json` in its working directory on first run.

### 2. Connect clients

Run the client on any machine that can reach the server:

```bash
./client <server_ip>           # port 6667
./client <server_ip> 9000      # custom port
```

---

## First-Time Setup (per user)

When you connect for the first time, you must register an account.

### Register

```
  [R]egister new account  or  [L]ogin: R
  Username: alice
  Password (min 8 chars): ••••••••••
  Confirm password: ••••••••••
  Generating ML-KEM-768 keypair...
  ✓ Keypair saved to ~/.quantumirc/alice.keypair
  ✓ Account created! Now logging in...
  ✓ Authenticated as alice
```

Your ML-KEM-768 keypair (1184-byte public key + 2400-byte private key) is generated locally and saved at:

```
~/.quantumirc/<username>.keypair   (chmod 600 — readable only by you)
```

The **private key never leaves your machine**. Only the public key is uploaded to the server during registration.

### Login (subsequent sessions)

```
  [R]egister new account  or  [L]ogin: L
  Username: alice
  Password: ••••••••••
  ✓ Authenticated as alice
```

---

## Starting a Conversation

After logging in, you have three commands available:

| Command | Description |
|---|---|
| `/list` | Show other online users |
| `/chat <username>` | Start an encrypted session with a user |
| `/quit` | Disconnect |

### Example session

```
  /list
  Online users: bob

  /chat bob
  Requesting bob's public key from server...
  Performing ML-KEM-768 encapsulation for bob...
  ✓ KEM sent. Waiting for bob to acknowledge...

  ╔════════════════════════════════════════╗
  ║  Session established with bob          ║
  ║  ML-KEM-768 + HKDF-SHA256 + AES-256-GCM
  ╚════════════════════════════════════════╝

  you: hello there
  [you] encrypted : a3f0c29d1b7e82...
  [you] decrypted : hello there

  [bob] encrypted : 5c8f14d2a09b3e...
  [bob] decrypted : hey! connection is secure
```

---

## Wire Protocol Reference

All messages are newline-terminated UTF-8 strings over TCP.

| Direction | Message | Description |
|---|---|---|
| C → S | `REGISTER <user> <pass> <ek_hex>` | Create account (ek = 2368 hex chars) |
| C → S | `AUTH <user> <pass>` | Login |
| C → S | `LIST` | List other online users |
| C → S | `CHAT <target>` | Request target's public key |
| C → S | `KEM <target> <ct_hex>` | Send KEM ciphertext to target |
| C → S | `KEM_ACK <target>` | Acknowledge KEM receipt |
| C → S | `MSG <target> <payload>` | Send encrypted message |
| C → S | `QUIT` | Disconnect |
| S → C | `REGISTER_OK / REGISTER_FAIL` | Registration result |
| S → C | `AUTH_OK / AUTH_FAIL` | Login result |
| S → C | `USERS <u1> <u2> ...` | Online user list |
| S → C | `CHAT_KEY <user> <ek_hex>` | Target's public key |
| S → C | `CHAT_REQUEST <user>` | Incoming session notification |
| S → C | `KEM <from> <ct_hex>` | Forwarded KEM ciphertext |
| S → C | `KEM_ACK <from>` | Forwarded acknowledgement |
| S → C | `MSG <from> <payload>` | Forwarded encrypted message |
| S → C | `CHAT_END <user>` | Chat partner disconnected |
| S → C | `ERROR <reason>` | Protocol error |

**Encrypted message payload format:** `hex( nonce[12 bytes] || tag[16 bytes] || ciphertext[N bytes] )`

---

## bitchat — Bluetooth Mode (no server, no internet)

`bitchat/` is a second front-end on the same `pqc/` library: two laptops chat **directly over Bluetooth Classic (RFCOMM)** — no server, no Wi-Fi, no accounts.

```
Host (Bob)                                   Joiner (Alice)
  KeyGen → fresh (ek, dk) for this session
  ── HELLO <nick> <ek> ─────────────────────────▶
                                               Encaps(ek) → (K, c)
  ◀──────────────────────────── KEM <nick> <c> ──
  Decaps(dk, c) → K          (reply at fixed 5 ms)
  ── READY ─────────────────────────────────────▶
  both: key = HKDF-SHA256(K) → AES-256-GCM, 540-byte frames, receipts at fixed 2 ms
```

- **Fresh keypair every session**: forward secrecy; nothing is stored on disk.
- **Safety code**: both screens show a 6-digit code = SHA3-256(ek ‖ c). Read it aloud; a mismatch means a man-in-the-middle.
- **Live stats**: KeyGen / Encaps / Decaps times, handshake time, per-message AES-GCM time, and each delivery's round trip split into the peer's fixed reply time and the radio/network time.

### Build

```bash
sudo apt install -y g++ cmake libssl-dev libbluetooth-dev
cd bitchat && mkdir -p build && cd build && cmake .. && make -j4
```

### Run

```bash
# both laptops: Bluetooth on and visible
bluetoothctl power on; bluetoothctl discoverable on; bluetoothctl pairable on

# pair once (from the joining laptop)
bluetoothctl   # then: scan on → pair <HOST_MAC> → trust <HOST_MAC> → quit

./bitchat host <nick>               # laptop A: prints its Bluetooth MAC and waits
./bitchat join <HOST_MAC> <nick>    # laptop B
./bitchat scan                      # list nearby Bluetooth devices
```

Type messages; `/quit` to leave. To prove no internet is used, turn Wi-Fi off on both laptops (`nmcli radio wifi off`) before chatting.

Fallback over Wi-Fi/LAN with identical crypto (TCP port 6670): `./bitchat host --tcp <nick>` / `./bitchat join --tcp <ip> <nick>`.

### Latency notes

- Crypto per message is ~0.05 ms; the 2 ms reply window is deliberate (timing hardening).
- Bluetooth adds ~15–20 ms each way, mostly **sniff mode** (radio power-saving wake-up interval) and Wi-Fi/Bluetooth sharing one 2.4 GHz chip. To reduce it: `sudo hcitool lp <PEER_MAC> RSWITCH`, `sudo hciconfig hci0 lp RSWITCH`, and turn Wi-Fi off.
- Over `--tcp`, Nagle buffering is disabled (`TCP_NODELAY`).

| Symptom | Fix |
|---|---|
| `connect(RFCOMM): Host is down` | Host not running yet, or Bluetooth off on the host |
| `Permission denied` / `Connection refused` | Pair and trust the devices with `bluetoothctl` |
| `scan` finds nothing | `bluetoothctl discoverable on` on the other laptop |

Limits: 1-to-1 only (no multi-hop mesh relay), Linux only (BlueZ).

---

## blemesh — BLE Mesh (multi-hop, bitchat-style)

`blemesh/` takes the idea further: laptops form a **Bluetooth Low Energy mesh** where messages hop
through other nodes (TTL 7, duplicate suppression, 180-byte fragments), still end-to-end ML-KEM-768 +
AES-256-GCM so relays see only ciphertext. Python (bleak/bless over BlueZ) calling our C++ library via `ctypes`.

```bash
cd blemesh && ./setup.sh && ./blemesh.sh --nick abhay
```
Full details, 3-laptop relay demo and a no-Bluetooth simulation: [`blemesh/README.md`](blemesh/README.md).

---

## Known Limitations

| Limitation | Notes |
|---|---|
| 1-to-1 only | No group rooms; each session is strictly between two users |
| No message history | Messages are not stored anywhere — if you're offline, you miss them |
| No TLS on the transport | The KEM provides key agreement; the channel itself is unencrypted at the TCP level |
| Linux only | Uses `getrandom(2)`, POSIX sockets, `termios` |
| Static identity keys | Same keypair across sessions; no forward secrecy between sessions |

---

## Credits

| Contributor | Role |
|---|---|
| **Abhay Upadhyay** | ML-KEM-768 (FIPS 203) cryptographic library — `pqc/` |
| **Rupak Gupta** | ML-KEM-768 (FIPS 203) cryptographic library — `pqc/` |
| **Ghruank Kothare** | IRC protocol, server, client, integration — `irc/` |
| **Claude Code** | Integration architecture, production rewrite, and implementation assistance |

---

## References

- [NIST FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) — ML-KEM Standard
- [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180) — Hybrid Public Key Encryption
- [RFC 5869](https://www.rfc-editor.org/rfc/rfc5869) — HKDF
- [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/ipd) — Post-Quantum Migration Guidance
