#!/bin/sh
set -eu
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
cd "$HERE"
sha256sum -c SHA256SUMS >/dev/null || { echo 'Пакет повреждён' >&2; exit 1; }
PLATFORM=$(awk '{print $1}' platform.txt)
chmod 755 bin/smartdns-manager
mode=install
if [ "${1:-}" = --update ]; then mode=update; shift; fi
exec "$HERE/bin/smartdns-manager" "$mode" --package "$HERE" --platform "$PLATFORM" "$@"
