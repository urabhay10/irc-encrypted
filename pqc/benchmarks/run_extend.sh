#!/usr/bin/env bash
# Phase 2 (after run_long.sh): same ops/sizes on CPU 4 with no co-running benchmark lanes.
# Results go to results_long/phase2/ so phase-1 (co-run) and phase-2 (solo) numbers stay separate.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD; B=$ROOT/build-variants/O2/bench_long; OUT=$ROOT/benchmarks/results_long; K=$OUT/keys; P=$OUT/phase2
until [ -f "$OUT/.done" ]; do sleep 30; done
mkdir -p "$P"; rm -f "$OUT/.done"; "$ROOT/benchmarks/monitor.sh" &   # monitor keeps writing monitor.csv
log() { echo "[$(date +%T)] $*" | tee -a "$OUT/progress.log"; }
log "P2 solo ops rounds (15)"
OPS=("mlkem512 2000 300" "mlkem768 2000 300" "mlkem1024 2000 300" "x25519 2000 300" "p256 2000 300" "p384 300 60"
     "hybrid768 2000 300" "aesgcm-repo 10000 2000" "aesgcm-evp 10000 2000" "chacha-evp 10000 2000"
     "rsa2048 1000 10" "rsa3072 400 3" "rsa7680 40 0 $K/rsa7680.pem" "rsa15360 6 0 $K/rsa15360.pem")
for r in $(seq 1 15); do echo "p2ops_r$r,$(date +%s),$(cut -d' ' -f1 /proc/loadavg)" >> "$OUT/rounds.csv"
  for i in $(seq 0 $((${#OPS[@]}-1)) | shuf); do taskset -c 4 "$B" ops ${OPS[$i]} | sed "s/^/$r,/" >> "$P/ops_raw.csv"; done
  [ $((r % 5)) = 0 ] && log "P2 ops round $r/15"; done
log "P2 solo size sweep (4 rounds)"
for r in 1 2 3 4; do taskset -c 4 "$B" sizes "$K" 1,16,64,256,1024,4096,16384,65536,262144,1048576,16777216 | sed "s/^/$r,/" >> "$P/sizes_raw.csv"; done
touch "$OUT/.done"; log "P2 DONE"
