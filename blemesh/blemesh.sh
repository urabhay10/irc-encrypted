#!/bin/sh
# Run a blemesh node with the project venv:  ./blemesh.sh --nick abhay [--block <nick>]
cd "$(dirname "$0")" && exec .venv/bin/python -u blemesh.py "$@"
