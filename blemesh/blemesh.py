#!/usr/bin/env python3
"""
blemesh — bitchat-style BLE mesh chat with post-quantum end-to-end encryption.

  * Every node is BLE peripheral (GATT server, advertises SERVICE_UUID) AND
    central (scans for SERVICE_UUID, connects, writes packets).
  * Store-and-forward flooding: each packet carries a TTL (max 7 hops) and a
    message id; nodes drop duplicates and relay the rest, so messages reach
    peers that are out of direct radio range.
  * Each node announces an ephemeral ML-KEM-768 public key (1184 B, sent as
    BLE-sized fragments). Direct messages use ML-KEM encapsulation to the
    recipient's key -> HKDF-SHA256 -> AES-256-GCM. Relays only ever see
    ciphertext.
  * Same hardening as the IRC/bitchat demos: fixed 256-byte message frames,
    receipts released at a fixed 2 ms after arrival.

Usage:
  blemesh.py --nick abhay                          real Bluetooth LE
  blemesh.py --nick a --sim 9001 --link 9002       simulated radio (UDP, for testing)
  options:  --block <nick>   ignore packets transmitted directly by <nick>
                             (forces traffic through a relay when all are in range)
"""
import argparse
import asyncio
import os
import random
import warnings
import socket
import struct
import sys
import time

import pqc

warnings.filterwarnings("ignore", message="Using default MTU")

SERVICE_UUID = "7d1e0000-6b8a-4c51-9a3d-2f5e6c7b8a90"
CHAR_UUID = "7d1e0001-6b8a-4c51-9a3d-2f5e6c7b8a90"

MAX_TTL = 7
FRAG_PAYLOAD = 180                     # bytes of data per BLE write (fits common ATT MTUs)
FRAME = 256                            # fixed plaintext frame for chat messages
FIXED_RECEIPT_MS = 2.0
ANNOUNCE_EVERY = 8.0
BROADCAST = b"\xff" * 8

T_ANNOUNCE, T_KEM, T_MSG, T_ACK = 1, 2, 3, 4
TNAME = {T_ANNOUNCE: "ANNOUNCE", T_KEM: "KEM", T_MSG: "MSG", T_ACK: "ACK"}
# header: ver type ttl frag_idx frag_cnt | msg_id(8) sender(8) recipient(8) via(8)
HDR = struct.Struct("!BBBBB8s8s8s8s")

DIM, R, B = "\033[2m", "\033[0m", "\033[1m"
GRN, CYN, MAG, YEL, RED = "\033[32m", "\033[36m", "\033[35m", "\033[33m", "\033[31m"


def ms(t0):
    return (time.perf_counter() - t0) * 1000


def stat(s):
    out(f"{DIM}  ⏱ {s}{R}")


def out(s):
    sys.stdout.write("\r\033[2K" + s + "\n" + f"{DIM}  you> {R}")
    sys.stdout.flush()


def short(node_id: bytes) -> str:
    return node_id.hex()[:6]


def pad(text: str) -> bytes:
    raw = text.encode()[: FRAME - 2]
    return struct.pack("!H", len(raw)) + raw + b"\0" * (FRAME - 2 - len(raw))


def unpad(frame: bytes) -> str:
    n = struct.unpack("!H", frame[:2])[0]
    return frame[2 : 2 + n].decode(errors="replace")


# ── radios ───────────────────────────────────────────────────────────────────
class SimRadio:
    """UDP on localhost standing in for BLE: each --link port is a 'peer in range'."""

    def __init__(self, port, links):
        self.port, self.links = port, links

    async def start(self, on_rx):
        loop = asyncio.get_running_loop()

        class P(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                on_rx(data)

        self.tr, _ = await loop.create_datagram_endpoint(P, local_addr=("127.0.0.1", self.port))
        return f"simulated radio on udp/{self.port}, in range of {self.links}"

    def peers(self):
        return len(self.links)

    async def send(self, data):
        for p in self.links:
            self.tr.sendto(data, ("127.0.0.1", p))


class BleRadio:
    """BLE: GATT server (bless) to receive, scanning central (bleak) to send."""

    def __init__(self):
        self.clients = {}            # address -> BleakClient
        self.connecting = set()
        self.retry_at = {}           # address -> earliest next connect attempt
        self.hinted = set()

    async def start(self, on_rx):
        from bless import BlessServer, GATTCharacteristicProperties as P, GATTAttributePermissions as A

        self.server = BlessServer(name=socket.gethostname())
        self.server.write_request_func = lambda ch, value, **kw: on_rx(bytes(value))
        await self.server.add_new_service(SERVICE_UUID)
        await self.server.add_new_characteristic(
            SERVICE_UUID, CHAR_UUID, P.write | P.write_without_response, None, A.writeable)
        await self.server.start()
        asyncio.create_task(self._scan_loop())
        return f"BLE: advertising service {SERVICE_UUID[:8]}…, scanning for peers"

    async def _scan_loop(self):
        from bleak import BleakScanner
        while True:
            try:
                found = await BleakScanner.discover(timeout=4.0, service_uuids=[SERVICE_UUID])
                for d in found:
                    if (d.address not in self.clients and d.address not in self.connecting
                            and time.time() >= self.retry_at.get(d.address, 0)):
                        asyncio.create_task(self._connect(d))
            except Exception as e:
                out(f"{DIM}  (scan error: {e}){R}")
            await asyncio.sleep(2.0)

    async def _connect(self, dev):
        from bleak import BleakClient
        self.connecting.add(dev.address)
        try:
            await asyncio.sleep(random.uniform(0, 3))       # avoid both sides dialling at once
            if dev.address in self.clients:
                return
            c = BleakClient(dev, disconnected_callback=lambda _c: self._gone(dev.address))
            await c.connect(timeout=15.0)
            self.clients[dev.address] = c
            out(f"{CYN}  ⇄ BLE link up: {dev.address} ({dev.name or '?'}) · MTU {c.mtu_size}{R}")
        except Exception as e:
            self.retry_at[dev.address] = time.time() + random.uniform(8, 15)
            msg = str(e) or type(e).__name__
            out(f"{DIM}  (connect {dev.address} failed: {msg}; retrying in ~10 s){R}")
            if ("key-missing" in msg or "Authentication" in msg or "discover services" in msg) \
                    and dev.address not in self.hinted:
                self.hinted.add(dev.address)
                out(f"{YEL}  hint: old Bluetooth pairing with {dev.address}? run on BOTH laptops: "
                    f"bluetoothctl remove <other laptop's MAC>, then restart blemesh{R}")
        finally:
            self.connecting.discard(dev.address)

    def _gone(self, addr):
        self.retry_at[addr] = time.time() + random.uniform(3, 6)
        if self.clients.pop(addr, None) is not None:
            out(f"{YEL}  ⇄ BLE link down: {addr}{R}")

    def peers(self):
        return len(self.clients)

    async def send(self, data):
        for addr, c in list(self.clients.items()):
            try:
                await c.write_gatt_char(CHAR_UUID, data, response=True)
            except Exception:
                self._gone(addr)


# ── mesh node ────────────────────────────────────────────────────────────────
class Node:
    def __init__(self, nick, radio, block):
        self.nick, self.radio, self.block = nick, radio, set(block)
        self.blocked_ids = set()       # node ids whose direct transmissions we ignore
        self.id = os.urandom(8)
        self.seen = {}                 # (msg_id, frag_idx) -> time
        self.frags = {}                # msg_id -> {idx: data}
        self.peers = {}                # id -> {"nick", "ek", "hops"}
        self.out_keys = {}             # id -> key for messages we send to them
        self.in_keys = {}              # id -> key for messages they send to us
        self.pending = {}              # msg_id -> send time (awaiting receipt)
        self.target = None
        self.relayed = 0

    # wire ----------------------------------------------------------------
    async def emit(self, ptype, recipient, payload, msg_id=None):
        msg_id = msg_id or os.urandom(8)
        chunks = [payload[i:i + FRAG_PAYLOAD] for i in range(0, len(payload), FRAG_PAYLOAD)] or [b""]
        for i, ch in enumerate(chunks):
            pkt = HDR.pack(1, ptype, MAX_TTL, i, len(chunks), msg_id, self.id, recipient, self.id) + ch
            self.seen[(msg_id, i)] = time.time()
            await self.radio.send(pkt)
        return msg_id, len(chunks)

    def on_rx(self, data):
        asyncio.get_running_loop().create_task(self._handle(data))

    async def _handle(self, data):
        if len(data) < HDR.size:
            return
        ver, ptype, ttl, idx, cnt, msg_id, sender, recipient, via = HDR.unpack(data[:HDR.size])
        body = data[HDR.size:]
        if sender == self.id or (msg_id, idx) in self.seen:
            return
        if via in self.blocked_ids:
            return
        if self.block and ptype == T_ANNOUNCE and idx == 0 and sender == via:
            if body[1:1 + body[0]].decode(errors="replace") in self.block:
                self.blocked_ids.add(via)          # heard directly from a blocked nick
                return
        self.seen[(msg_id, idx)] = time.time()

        # relay: anything not addressed only to us goes back out with TTL-1
        if recipient != self.id and ttl > 1:
            fwd = HDR.pack(ver, ptype, ttl - 1, idx, cnt, msg_id, sender, recipient, self.id) + body
            await self.radio.send(fwd)
            if idx == 0 and ptype != T_ANNOUNCE:
                self.relayed += 1
                frm = self.peers.get(sender, {}).get("nick", short(sender))
                to = self.peers.get(recipient, {}).get("nick", short(recipient))
                out(f"{YEL}  ↪ relayed {TNAME[ptype]} {msg_id.hex()[:4]} {frm} → {to} "
                    f"({cnt} fragment{'s' * (cnt > 1)}, ttl {ttl}→{ttl - 1}) · only ciphertext seen{R}")
        if recipient not in (self.id, BROADCAST):
            return

        parts = self.frags.setdefault(msg_id, {})
        parts[idx] = body
        if len(parts) < cnt:
            return
        payload = b"".join(parts[i] for i in range(cnt))
        del self.frags[msg_id]
        hops = MAX_TTL - ttl + 1
        await self.deliver(ptype, sender, payload, hops, cnt, msg_id)

    async def deliver(self, ptype, sender, payload, hops, cnt, msg_id):
        t0 = time.perf_counter()
        if ptype == T_ANNOUNCE:
            nlen = payload[0]
            nick, ek = payload[1:1 + nlen].decode(), payload[1 + nlen:]
            new = sender not in self.peers
            self.peers[sender] = {"nick": nick, "ek": ek, "hops": hops}
            if new:
                fp = pqc.sha3(ek).hex()[:12]
                out(f"{GRN}  ◆ {nick} ({short(sender)}) joined · {hops} hop{'s' * (hops > 1)} away · "
                    f"ML-KEM key {len(ek)} B in {cnt} BLE fragments · fingerprint {fp}{R}")
                if self.target is None:
                    self.target = sender
                    out(f"{DIM}  (messages now go to {nick}; /to <nick> to change){R}")
                await self.announce()
        elif ptype == T_KEM:
            if sender not in self.peers:
                return
            key = pqc.decaps(self.dk, payload)
            self.in_keys[sender] = key
            stat(f"↓ KEM from {self.peers[sender]['nick']}: c {len(payload)} B ({cnt} fragments, {hops} hop"
                 f"{'s' * (hops > 1)}) · Decaps+HKDF {ms(t0):.2f} ms · AES-256 key agreed")
        elif ptype == T_MSG:
            key = self.in_keys.get(sender)
            who = self.peers.get(sender, {}).get("nick", short(sender))
            if key is None:
                out(f"{RED}  [{who}] message before key exchange — dropped{R}")
                return
            try:
                text = unpad(pqc.open_(key, payload, msg_id + sender))
            except ValueError as e:
                await self._hold(t0)
                out(f"{RED}  [{who}] rejected: {e}{R}")
                return
            dec_us = ms(t0) * 1000
            await self._hold(t0)
            held = ms(t0)
            receipt = pqc.seal(key, struct.pack("!8sd", msg_id, held), sender + self.id)
            await self.emit(T_ACK, sender, receipt)
            out(f"{CYN}{B}  [{who}]{R} {text}   {DIM}({hops} hop{'s' * (hops > 1)} · AES-GCM verify+decrypt "
                f"{dec_us:.0f} µs → receipt at fixed {FIXED_RECEIPT_MS:.2f} ms · {len(payload)} B){R}")
        elif ptype == T_ACK:
            key = self.out_keys.get(sender)
            if key is None:
                return
            try:
                acked, peer_ms = struct.unpack("!8sd", pqc.open_(key, payload, self.id + sender))
            except ValueError:
                return
            t_sent = self.pending.pop(acked, None)
            if t_sent is not None:
                rtt = ms(t_sent)
                stat(f"✓ delivered to {self.peers[sender]['nick']} ({hops} hop{'s' * (hops > 1)}) · round trip "
                     f"{rtt:.1f} ms = peer reply {peer_ms:.2f} ms (fixed) + mesh {rtt - peer_ms:.1f} ms")

    async def _hold(self, t0):
        # busy-wait (asyncio.sleep can overshoot by ~1 ms, which would leak timing)
        while time.perf_counter() - t0 < FIXED_RECEIPT_MS / 1000:
            pass

    # actions -------------------------------------------------------------
    async def announce(self):
        nk = self.nick.encode()[:32]
        await self.emit(T_ANNOUNCE, BROADCAST, bytes([len(nk)]) + nk + self.ek)

    async def send_text(self, text):
        if self.target is None:
            out(f"{DIM}  no peers yet — waiting for announcements{R}")
            return
        peer = self.peers[self.target]
        if self.target not in self.out_keys:
            t0 = time.perf_counter()
            ct, key = pqc.encaps(peer["ek"])
            enc_ms = ms(t0)
            _, n = await self.emit(T_KEM, self.target, ct)
            self.out_keys[self.target] = key
            stat(f"Encaps+HKDF {enc_ms:.2f} ms · ↑ KEM c {len(ct)} B to {peer['nick']} in {n} BLE fragments "
                 f"(shared key never transmitted)")
            await asyncio.sleep(0.3)
        msg_id = os.urandom(8)
        t0 = time.perf_counter()
        blob = pqc.seal(self.out_keys[self.target], pad(text), msg_id + self.id)
        enc_us = ms(t0) * 1000
        self.pending[msg_id] = time.perf_counter()
        _, n = await self.emit(T_MSG, self.target, blob, msg_id)
        out(f"{GRN}{B}  [you → {peer['nick']}]{R} {text}   {DIM}(AES-GCM encrypt {enc_us:.0f} µs · "
            f"{len(blob)} B fixed frame · {n} BLE fragments){R}")

    async def command(self, line):
        line = line.strip()
        if not line:
            return
        if line == "/quit":
            raise SystemExit
        if line == "/peers":
            rows = [f"{p['nick']} ({short(i)}, {p['hops']} hop{'s' * (p['hops'] > 1)})" for i, p in self.peers.items()]
            out(f"{DIM}  peers: {', '.join(rows) or 'none'} · radio links: {self.radio.peers()} · relayed: {self.relayed}{R}")
            return
        if line.startswith("/to "):
            name = line[4:].strip()
            for i, p in self.peers.items():
                if p["nick"] == name:
                    self.target = i
                    out(f"{DIM}  messages now go to {name}{R}")
                    return
            out(f"{RED}  no peer named {name} (try /peers){R}")
            return
        await self.send_text(line)

    async def run(self):
        print(f"\n{B}{MAG}  ╔═══════════════════════════════════════════════════╗\n"
              f"  ║  blemesh — BLE mesh chat, post-quantum end-to-end ║\n"
              f"  ║  ML-KEM-768 + AES-256-GCM · TTL {MAX_TTL} flood relay       ║\n"
              f"  ╚═══════════════════════════════════════════════════╝{R}")
        _ek, _dk = pqc.keygen()                      # silent warm-up: one-time init costs
        _c, _k = pqc.encaps(_ek)
        pqc.open_(pqc.decaps(_dk, _c), pqc.seal(_k, pad("w")))
        t0 = time.perf_counter()
        self.ek, self.dk = pqc.keygen()
        print(f"{DIM}  ⏱ ML-KEM-768 KeyGen {ms(t0):.2f} ms · node id {short(self.id)} · ek {len(self.ek)} B "
              f"(fingerprint {pqc.sha3(self.ek).hex()[:12]}) · dk stays here{R}")
        if self.block:
            print(f"{YEL}  ignoring direct radio from: {', '.join(self.block)} (forces relay){R}")
        print(f"{CYN}  {await self.radio.start(self.on_rx)}{R}")
        print(f"{DIM}  commands: /peers  /to <nick>  /quit  · anything else is sent to the current peer{R}")

        loop = asyncio.get_running_loop()
        q = asyncio.Queue()
        loop.add_reader(sys.stdin, lambda: q.put_nowait(sys.stdin.readline()))

        async def announcer():
            while True:
                await self.announce()
                await asyncio.sleep(ANNOUNCE_EVERY)

        asyncio.create_task(announcer())
        sys.stdout.write(f"{DIM}  you> {R}")
        sys.stdout.flush()
        while True:
            line = await q.get()
            if line == "":
                await asyncio.sleep(3600)        # stdin closed (scripted run): keep relaying
            try:
                await self.command(line)
            except SystemExit:
                return


def main():
    ap = argparse.ArgumentParser(description="bitchat-style BLE mesh with ML-KEM-768")
    ap.add_argument("--nick", required=True)
    ap.add_argument("--sim", type=int, help="simulated radio: this node's UDP port")
    ap.add_argument("--link", type=int, action="append", default=[], help="simulated: port of a peer in range")
    ap.add_argument("--block", action="append", default=[], help="ignore packets transmitted directly by this nick")
    a = ap.parse_args()
    radio = SimRadio(a.sim, a.link) if a.sim else BleRadio()
    try:
        asyncio.run(Node(a.nick, radio, a.block).run())
    except KeyboardInterrupt:
        pass
    print("\n  bye.")


if __name__ == "__main__":
    main()
