#!/usr/bin/env bash
# Builds bench_long against the repo's ML-KEM sources under several compiler settings.
#   O2        = the repo's own library flags (-O2; AVX2 NTT compiled but not called)  <- baseline
#   O3        = -O3
#   O3native  = -O3 -march=native
#   O2avx2ntt = -O2, but poly_to_ntt calls ntt_dispatch (the repo's AVX2 NTT); what-if, not shipped
# The bench file itself is always -O2 so only the library code changes between variants.
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=(field ntt poly polyvec cbd sampling compress serialize symmetric kpke mlkem aead)
build() {
  local name=$1 flags=$2 polyflags=${3:-}
  local out=build-variants/$name; mkdir -p "$out"
  for s in "${SRC[@]}"; do
    local extra=""; [ "$s" = poly ] && extra="$polyflags"
    g++ -std=c++20 $flags $extra -Iinclude/mlkem -c src/$s.cpp -o $out/$s.o &
  done
  g++ -std=c++20 -O3 -mavx2 -Iinclude/mlkem -c src/ntt_avx2.cpp -o $out/ntt_avx2.o &
  g++ -std=c++20 -O2 -Iinclude/mlkem -c benchmarks/bench_long.cpp -o $out/bench_long.o &
  wait
  g++ -o $out/bench_long $out/*.o -lcrypto
  echo "built $out/bench_long"
}
build O2        "-O2"
build O3        "-O3"
build O3native  "-O3 -march=native"
build O2avx2ntt "-O2" "-Dntt=ntt_dispatch -include ntt_avx2.hpp"
