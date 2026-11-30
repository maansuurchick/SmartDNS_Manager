#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
python3 scripts/test-native-manager.py
python3 scripts/test-qemu.py
if [ -x work/native-core-test ]; then python3 scripts/test-core-architectures.py; fi
