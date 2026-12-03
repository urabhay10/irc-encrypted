#!/usr/bin/env bash
# Long (~2.2 h) benchmark campaign. Lanes A and B run concurrently for the whole timing phase, so every
# timing measurement shares the same co-running condition. Lane C runs afterwards: this laptop is
# package-power-limited (busy P-cores drop to ~400 MHz when 8 cores are loaded), so it must not overlap timing.
#   lane A  CPU 4  (P-core 2)  timing: variants, interleaved ops rounds, message sizes, amortisation,
#                              constant-time tests, then the IRC end-to-end tests (server CPU 2, harness CPUs 4,5)
#   lane B  CPU 6  (P-core 3)  RSA key generation sampling (2048 .. 15360)
#   lane C  after A+B, all free CPUs   correctness stress + quantum simulations (not timing-sensitive)
#   monitor every 10 s: loadavg, CPU busy per CPU, freq of CPUs 4/6, AC state, temperature
# Against background load: pinning, randomised interleaved rounds (drift hits all algorithms equally),
# per-round medians with across-round CIs, monitor log to flag noisy rounds.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD; V=$ROOT/build-variants; B=$V/O2/bench_long
OUT=$ROOT/benchmarks/results_long; K=$OUT/keys; mkdir -p "$OUT"/{ops,variants,sizes,amort,ct,micro,rsakg,stress,quantum,e2e}
QS=$ROOT/../quantum_sim; PY=$QS/.venv/bin/python3
log() { echo "[$(date +%T)] $*" | tee -a "$OUT/progress.log"; }
A=4; BC=6

{ echo "date=$(date -Is)"; echo "kernel=$(uname -r)"; echo "cpu=$(lscpu | sed -n 's/^Model name: *//p')"
  echo "laneA_cpu=$A laneB_cpu=$BC laneC=after_timing_phase(nice10) shell_nice=$(ps -o ni= -p $$)"
  echo "governor=$(cat /sys/devices/system/cpu/cpu$A/cpufreq/scaling_governor)"
  echo "epp=$(cat /sys/devices/system/cpu/cpu$A/cpufreq/energy_performance_preference)"
  echo "no_turbo=$(cat /sys/devices/system/cpu/intel_pstate/no_turbo)"
  echo "ac_online=$(cat /sys/class/power_supply/ACAD/online) battery=$(cat /sys/class/power_supply/BAT1/status) $(cat /sys/class/power_supply/BAT1/capacity)%"
  echo "loadavg_start=$(cut -d' ' -f1-3 /proc/loadavg)"
  echo "compiler=$(g++ --version | head -1)"; echo "openssl=$(openssl version)"
  echo "aes_ni=$(grep -qw aes /proc/cpuinfo && echo yes || echo no) avx2=$(grep -qw avx2 /proc/cpuinfo && echo yes || echo no)"
  echo "mem_total=$(free -h | awk '/Mem:/{print $2}')"; } > "$OUT/env.txt"

# ---------------------------------------------------------------- monitor
"$ROOT/benchmarks/monitor.sh" &

# ---------------------------------------------------------------- lane B: RSA keygen
( for spec in "2048 200 480" "3072 100 480" "4096 60 600" "7680 1000 1800" "15360 100 2400"; do
    read -r bits n mx <<<"$spec"; log "B rsakg $bits (max ${mx}s)"
    taskset -c $BC "$B" rsakg $bits $n $mx >> "$OUT/rsakg/rsakg.csv"
  done; log "B done" ) &
LB=$!

# ---------------------------------------------------------------- lane A
rA() { taskset -c $A "$@"; }
snap() { echo "$1,$(date +%s),$(cut -d' ' -f1 /proc/loadavg)" >> "$OUT/rounds.csv"; }

log "A1 compiler variants (3 interleaved rounds) + micro x2"
for v in O2 O3 O3native O2avx2ntt; do rA "$V/$v/bench_long" selftest > "$OUT/variants/selftest_$v.csv"; done
for r in $(seq 1 3); do snap "variants_r$r"
  for job in $(for v in O2 O3 O3native O2avx2ntt; do for a in mlkem512 mlkem768 mlkem1024; do echo "$v:$a"; done; done | shuf); do
    v=${job%%:*}; a=${job#*:}; rA "$V/$v/bench_long" ops $a 2000 300 | sed "s/^/$r,$v,/" >> "$OUT/variants/ops.csv"; done; done
for r in 1 2; do rA "$B" micro | sed "s/^/$r,/" >> "$OUT/micro/micro.csv"; done

log "A2 interleaved ops rounds (25)"
OPS=("mlkem512 2000 300" "mlkem768 2000 300" "mlkem1024 2000 300" "x25519 2000 300" "p256 2000 300" "p384 300 60"
     "hybrid768 2000 300" "aesgcm-repo 10000 2000" "aesgcm-evp 10000 2000" "chacha-evp 10000 2000"
     "rsa2048 1000 10" "rsa3072 400 3" "rsa7680 40 0 $K/rsa7680.pem" "rsa15360 6 0 $K/rsa15360.pem")
for r in $(seq 1 25); do snap "ops_r$r"
  for i in $(seq 0 $((${#OPS[@]}-1)) | shuf); do
    rA "$B" ops ${OPS[$i]} | sed "s/^/$r,/" >> "$OUT/ops/raw.csv"; done
  [ $((r % 5)) = 0 ] && log "A2 round $r/25"; done

log "A3 message-size sweep (6 rounds)"
SIZES=1,16,64,128,256,512,1024,1400,4096,16384,65536,262144,1048576,4194304,16777216
for r in $(seq 1 6); do snap "sizes_r$r"; rA "$B" sizes "$K" $SIZES | sed "s/^/$r,/" >> "$OUT/sizes/raw.csv"; log "A3 round $r/6"; done

log "A4 amortisation (2 rounds)"
for r in 1 2; do snap "amort_r$r"; rA "$B" amort "$K" | sed "s/^/$r,/" >> "$OUT/amort/raw.csv"; done

log "A5 constant-time tests"
rA "$B" ct mlkem768-decaps-valid-vs-tampered 150000 >> "$OUT/ct/ct.csv"
rA "$B" ct mlkem768-decaps-fixed-vs-random 150000 >> "$OUT/ct/ct.csv"
rA "$B" ct rsa2048-oaep-decrypt-valid-vs-invalid 60000 >> "$OUT/ct/ct.csv"
rA "$B" ct aesgcm-repo-decrypt-valid-vs-badtag 1000000 >> "$OUT/ct/ct.csv"

log "A6 IRC end-to-end (real server), 2 socket configs"
for cfg in default nodelay; do for rep in 1; do
  D=$(mktemp -d); port=$((7400 + RANDOM % 500))
  if [ $cfg = nodelay ]; then pre="LD_PRELOAD=$V/O2/nodelay_shim.so"; nd=1; else pre=""; nd=0; fi
  ( cd "$D" && env $pre taskset -c 2 "$V/O2/irc_server" $port "$D/users.json" > /dev/null 2>&1 ) & SP=$!
  sleep 1; H="env BENCH_NODELAY=$nd taskset -c 4,5 $V/O2/bench_irc $port"; tag="$cfg,$rep"
  $H auth 20 | sed "s/^/$tag,/" >> "$OUT/e2e/e2e.csv"
  $H handshake 200 | sed "s/^/$tag,/" >> "$OUT/e2e/e2e.csv"
  $H rtt 1,16,64,256,1024,4096,16384,65536,262144,1048576 3 | sed "s/^/$tag,/" >> "$OUT/e2e/e2e.csv"
  $H tput 16,256,4096,65536,1048576 20000 | sed "s/^/$tag,/" >> "$OUT/e2e/e2e.csv"
  $H conc 1,2,4,8,16,31 6 | sed "s/^/$tag,/" >> "$OUT/e2e/e2e.csv"
  pkill -P $SP 2>/dev/null; kill $SP 2>/dev/null; pkill -f "irc_server $port" 2>/dev/null; rm -rf "$D"; sleep 1
done; done

log "A7 drift check: variants O2 again (2 rounds)"
for r in 6 7; do snap "variants_r$r"; for a in mlkem512 mlkem768 mlkem1024; do
  rA "$V/O2/bench_long" ops $a 2000 300 | sed "s/^/$r,O2,/" >> "$OUT/variants/ops.csv"; done; done
log "A done; waiting for lane B"
wait $LB
# ---------------------------------------------------------------- lane C (after timing phase)
log "C correctness stress + quantum simulations (parallel, nice 10)"
CP=()
for L in 512 768 1024; do c=$((L==512?8:L==768?9:10))
  taskset -c $c nice -n 10 "$B" stress $L 1500 > "$OUT/stress/stress$L.csv" & CP+=($!); done
cd "$QS"; export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
for spec in "lwe:5:2 1500 11" "lwe:4:3 1500 12" "lwe:3:2 1400 13" "lwe:4:2 1400 14" "lwe:3:3 1400 15" "shor 400 4" "grover 1100 6"; do
  read -r part s c <<<"$spec"; f=${part//:/_}
  taskset -c $c nice -n 10 "$PY" extended.py $part $s "$OUT/quantum/$f.json" > "$OUT/quantum/$f.log" 2>&1 & CP+=($!)
done
wait "${CP[@]}"; cd "$ROOT"; log "C done"
echo "loadavg_end=$(cut -d' ' -f1-3 /proc/loadavg)" >> "$OUT/env.txt"
echo "ac_online_end=$(cat /sys/class/power_supply/ACAD/online)" >> "$OUT/env.txt"
touch "$OUT/.done"; log "ALL DONE"
