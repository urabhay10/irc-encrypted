# bitchat — PQC chat over Bluetooth (no server, no internet)

Two laptops talk directly over Bluetooth RFCOMM. Each session: fresh ML-KEM-768 keypair →
encapsulate → HKDF-SHA256 → AES-256-GCM. Both screens show a 6-digit safety code; read it aloud
to rule out a man-in-the-middle.

## Run
```bash
cd ~/repos/irc-encrypted/bitchat/build
./bitchat host abhay                 # laptop A: prints its Bluetooth MAC, waits
./bitchat join <MAC-of-A> soham      # laptop B
./bitchat scan                       # list nearby devices (other side: bluetoothctl discoverable on)
```
Other laptop (Linux): `sudo apt install -y g++ cmake libssl-dev libbluetooth-dev`, then
`cd bitchat && mkdir -p build && cd build && cmake .. && make -j4 bitchat`.

If connect fails ("Permission denied" / "Host is down"): pair once with
`bluetoothctl` → `scan on` → `pair <MAC>` → `trust <MAC>`, and make sure BT is on on both.
Fallback over Wi-Fi with the same crypto: `./bitchat host --tcp abhay` / `./bitchat join --tcp <ip> soham`.

Hide this module: `bitchat-hide` · bring it back: `bitchat-unhide`.
