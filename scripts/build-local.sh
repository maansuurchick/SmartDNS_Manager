#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
command -v python3 >/dev/null
exec python3 scripts/build-local.py "${1:-all}"
