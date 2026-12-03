#!/usr/bin/env bash
# Extra message sizes (in-between points + 32-256 MiB), 3 rounds, CPU 4, nothing else of ours running.
cd "$(dirname "$0")/.."
B=$PWD/build-variants/O2/bench_long; OUT=$PWD/benchmarks/results_long; K=$OUT/keys
echo "[$(date +%T)] X extra sizes start" >> "$OUT/progress.log"
for r in 1 2 3; do
  taskset -c 4 "$B" sizes "$K" 2,4,8,32,2048,8192,32768,131072,524288,2097152,8388608,33554432,67108864,134217728,268435456 \
    | sed "s/^/x$r,/" >> "$OUT/sizes/raw_ext.csv"
  echo "[$(date +%T)] X round $r/3" >> "$OUT/progress.log"
done
echo "[$(date +%T)] X DONE" >> "$OUT/progress.log"
