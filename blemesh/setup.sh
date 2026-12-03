#!/bin/sh
# One-time setup: build the ML-KEM C library for Python and create the venv.
set -e
cd "$(dirname "$0")"
mkdir -p ffi/build && (cd ffi/build && cmake .. >/dev/null && make -j4 pqc_ffi)
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q bleak bless
echo "ready: ./blemesh.sh --nick <name>"
