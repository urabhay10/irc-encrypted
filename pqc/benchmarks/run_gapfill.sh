#!/usr/bin/env bash
# Uses CPU 4 while lane B (RSA-15360 keygen on CPU 6) is still running: same co-run condition as phase 1.
cd "$(dirname "$0")/.."
ROOT=$PWD; B=$ROOT/build-variants/O2/bench_long; B2=$ROOT/build-variants/O2/bench_long_v2; OUT=$ROOT/benchmarks/results_long; K=$OUT/keys
log() { echo "[$(date +%T)] $*" | tee -a "$OUT/progress.log"; }
log "G ct control fixed-vs-fixedcopies + repeat fixed-vs-random"
taskset -c 4 "$B2" ct mlkem768-decaps-fixed-vs-fixedcopies 150000 >> "$OUT/ct/ct.csv"
taskset -c 4 "$B2" ct mlkem768-decaps-fixed-vs-random 150000 | sed 's/fixed-vs-random/fixed-vs-random-repeat/' >> "$OUT/ct/ct.csv"
OPS=("mlkem512 2000 300" "mlkem768 2000 300" "mlkem1024 2000 300" "x25519 2000 300" "p256 2000 300" "p384 300 60"
     "hybrid768 2000 300" "aesgcm-repo 10000 2000" "aesgcm-evp 10000 2000" "chacha-evp 10000 2000"
     "rsa2048 1000 10" "rsa3072 400 3" "rsa7680 40 0 $K/rsa7680.pem" "rsa15360 6 0 $K/rsa15360.pem")
r=26; log "G extra co-run ops rounds from 26 until lane B ends"
while ! grep -q "B done" "$OUT/progress.log"; do echo "ops_r$r,$(date +%s),$(cut -d' ' -f1 /proc/loadavg)" >> "$OUT/rounds.csv"
  for i in $(seq 0 $((${#OPS[@]}-1)) | shuf); do taskset -c 4 "$B" ops ${OPS[$i]} | sed "s/^/$r,/" >> "$OUT/ops/raw.csv"; done
  r=$((r+1)); done
log "G done (last round $((r-1)))"
