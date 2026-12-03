#!/usr/bin/env bash
# Runs bench_pqc_vs_rsa under identical conditions and writes raw CSV + environment record.
# All algorithms: same binary, same flags, same pinned P-core, one process per run, sequential.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN=build/bench_pqc_vs_rsa
OUT=benchmarks/results; mkdir -p "$OUT"
CORE=${CORE:-4}            # P-core (i5-1240P: CPUs 0-7 are P-core threads)

{
  echo "date=$(date -Is)"
  echo "kernel=$(uname -r)"
  echo "cpu=$(lscpu | sed -n 's/^Model name: *//p')"
  echo "pinned_cpu=$CORE"
  echo "governor=$(cat /sys/devices/system/cpu/cpu$CORE/cpufreq/scaling_governor)"
  echo "epp=$(cat /sys/devices/system/cpu/cpu$CORE/cpufreq/energy_performance_preference)"
  echo "no_turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)"
  echo "ac_online=$(cat /sys/class/power_supply/ACAD/online)"
  echo "battery=$(cat /sys/class/power_supply/BAT1/status)"
  echo "loadavg_start=$(cut -d' ' -f1-3 /proc/loadavg)"
  echo "compiler=$(g++ --version | head -1)"
  echo "openssl=$(openssl version)"
  echo "aes_ni=$(grep -qw aes /proc/cpuinfo && echo yes || echo no)"
  echo "mem_total=$(free -h | awk '/Mem:/{print $2}')"
} > "$OUT/env.txt"

# alg op_iters keygen_iters runs
PLAN=(
  "mlkem512   5000 1000 3"
  "mlkem768   5000 1000 3"
  "mlkem1024  5000 1000 3"
  "rsa2048    3000   30 3"
  "rsa3072    1000   15 2"
  "rsa7680      30    3 1"
  "aes256gcm 20000 5000 3"
)
: > "$OUT/raw.csv"
for row in "${PLAN[@]}"; do
  read -r alg n kn runs <<<"$row"
  for r in $(seq 1 "$runs"); do
    echo "[$(date +%T)] $alg run $r/$runs" >&2
    taskset -c "$CORE" "$BIN" "$alg" "$n" "$kn" | sed "s/^/$r,/" >> "$OUT/raw.csv"
  done
done
echo "[$(date +%T)] message-size sweep" >&2
taskset -c "$CORE" "$BIN" sizes > "$OUT/sizes.csv"
echo "loadavg_end=$(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/env.txt"
echo "ac_online_end=$(cat /sys/class/power_supply/ACAD/online)" >> "$OUT/env.txt"
python3 benchmarks/summarize_pqc_vs_rsa.py
