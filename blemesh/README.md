# blemesh — bitchat-style BLE mesh, post-quantum end-to-end

Laptops form a **Bluetooth Low Energy mesh**: no server, no Wi-Fi, no accounts. Messages hop
through other nodes (up to 7 hops), like bitchat, but end-to-end encrypted with **ML-KEM-768 +
HKDF-SHA256 + AES-256-GCM** from our `pqc/` library. Relays forward only ciphertext.

## How it works
- Every node is both a BLE **peripheral** (GATT server advertising service `7d1e0000-…`) and a
  **central** (scans for that service, connects, writes packets).
- **Flooding with TTL**: every packet has a TTL (7) and a message id. Nodes drop duplicates and
  relay the rest with TTL−1, so packets reach peers out of direct range.
- **Fragmentation**: BLE writes are small, so packets are cut into 180-byte fragments. An ML-KEM
  public key (1184 B) or ciphertext (1088 B) travels as 7 fragments and is reassembled at the receiver.
- **Keys**: each node makes a fresh ML-KEM-768 keypair at start and floods an ANNOUNCE (nick + public key).
  To message a peer: Encaps to their key → send the 1088 B ciphertext (KEM packet) → both derive the
  same AES-256 key. The key itself never travels.
- **Hardening**: messages are fixed 256-byte frames (284 B sealed), AES-GCM binds message id and sender
  as associated data, and delivery receipts leave exactly 2.00 ms after arrival.

Packet header (37 B): `ver | type | ttl | frag_idx | frag_cnt | msg_id(8) | sender(8) | recipient(8) | via(8)`
Types: ANNOUNCE (broadcast), KEM, MSG, ACK.

## Setup (each Linux laptop)
```bash
sudo apt install -y g++ cmake libssl-dev python3-venv bluez
cd irc-encrypted/blemesh && ./setup.sh
```

## Run
```bash
./blemesh.sh --nick abhay
```
Nodes find each other automatically (`⇄ BLE link up`, then `◆ <nick> joined · N hops away`).
Type to message the current peer; `/to <nick>` switches peer, `/peers` lists peers and hop counts.

### Showing a real relay with 3 laptops in one room
All three are in radio range, so force the hop: Alice and Carol never link to each other (MAC) and
ignore each other's packets (nick). Some laptop chips stop advertising once they hold a BLE
connection, so a useless Alice–Carol link would also hide them from Bob. A node's MAC is printed at start.
```bash
./blemesh.sh --nick alice --block carol --block <CAROL_MAC>   # laptop 1
./blemesh.sh --nick bob                                       # laptop 2 (relay)
./blemesh.sh --nick carol --block alice --block <ALICE_MAC>   # laptop 3
```
Alice sees `carol joined · 2 hops away`; Bob prints `↪ relayed MSG … alice → carol · only ciphertext seen`.

### Test without Bluetooth (simulated radio over localhost UDP)
```bash
.venv/bin/python blemesh.py --nick alice --sim 9001 --link 9002
.venv/bin/python blemesh.py --nick bob   --sim 9002 --link 9001 --link 9003
.venv/bin/python blemesh.py --nick carol --sim 9003 --link 9002
```

## Troubleshooting
| Symptom | Fix |
|---|---|
| no `BLE link up` after ~20 s | `bluetoothctl power on` on all laptops; keep them within a few metres |
| link up then `connect … failed` / drops | the laptops are paired over Bluetooth Classic (from bitchat): `bluetoothctl remove <MAC>` on both, then retry |
| `Not authorized` / D-Bus errors | run as a normal desktop user (not over SSH), BlueZ ≥ 5.50 |

## vs. the real bitchat
Same idea (BLE GATT, TTL flooding, dedup, fragmentation, ephemeral ids). Differences: our crypto is
post-quantum (ML-KEM-768) instead of X25519 Noise; no public broadcast room, store-and-forward cache
or iOS/Android app; dedup is a set, not a Bloom filter. Not wire-compatible with bitchat.
