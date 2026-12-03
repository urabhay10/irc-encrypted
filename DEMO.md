# FYP demo — 3 Dec 2026

Binaries are already built in `irc/build/`. This PC's LAN IP: `192.168.0.128` (check again with `ip -4 addr`).

## A. Post-quantum terminal chat (2 machines)

**This PC: server + client 1**
```bash
cd ~/repos/irc-encrypted/irc/build
./server                       # port 6667; terminal 1, leave running (shows the relay log)
./client 127.0.0.1             # terminal 2 → R (register) → username/password (≥8 chars)
```

**Other PC (Linux / WSL Ubuntu): build once, then connect**
```bash
sudo apt install -y g++ cmake libssl-dev git
# copy the repo (USB / scp / git clone), then:
cd irc-encrypted/irc && mkdir -p build && cd build && cmake .. && make -j4 client
./client 192.168.0.128         # → R → register second user
```
Then in either client: `/list` → `/chat <other user>` → type messages. Each side prints
`encrypted : <hex>` and `decrypted : <text>`; the server only logs `[ENCRYPTED] a → b` (blind relay).

No second PC? Open 3 terminals here: `./server`, `./client 127.0.0.1`, `./client 127.0.0.1`.
Both PCs must be on the same Wi-Fi/hotspot. If the other PC can't connect, college Wi-Fi is probably
isolating clients: use a phone hotspot.

## B. ML-KEM-768 step-by-step trace (single machine)

```bash
cd ~/repos/irc-encrypted/irc/build
./pqc_build/explain --step "Hello sir"         # EXPLAINED version: real numbers (s, e, A, t, u, v),
                                               # bits → 0/1665, decryption number line, who-knows-what table
./pqc_build/walkthrough --step "Hello sir"     # hex trace version, pauses at each step, press Enter
./pqc_build/walkthrough --full "Hello sir"     # prints the complete ek / dk / ct hex
```
Steps shown: KeyGen (ek, ρ, dk layout, H(ek), z) → ek on the wire → Encaps (c = u‖v, K) →
Decaps traced by hand (m', K' r' = G(m'‖H(ek)), re-encrypt, SHA3 of c vs c') → HKDF session key →
AES-256-GCM (nonce, ciphertext, tag) → decrypt → tamper tests (implicit rejection K = J(z‖c), GCM tag fail).

Other options: `./pqc_build/demo` (the original short demo), `./pqc_build/kyber_receiver` + `./pqc_build/kyber_sender`
(copy-paste key exchange across two terminals).

## Rebuild if anything changes
```bash
cd ~/repos/irc-encrypted/irc/build && cmake .. && make -j4
```
