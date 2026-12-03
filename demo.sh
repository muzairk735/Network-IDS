#!/usr/bin/env bash
# LayerGuard one-command demo.
#   ./demo.sh                 replay mixed.pcap at 4x speed with the live dashboard
#   ./demo.sh --speed 7       faster replay
#   ./demo.sh --help          all options
# Stop with Ctrl+C.
set -e
cd "$(dirname "$0")"     # always run from the project folder
if [ ! -x .venv/bin/python ]; then
    echo "No virtual environment found. Install first:"
    echo "  python3 -m venv .venv && .venv/bin/pip install -r requirements.txt"
    exit 1
fi
exec .venv/bin/python -m layerguard.demo "$@"
