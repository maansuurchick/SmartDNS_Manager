#!/bin/sh
set -eu
if [ -f /etc/openwrt_release ]; then bin=/usr/sbin/smartdns-manager
else bin=/opt/sbin/smartdns-manager; fi
exec "$bin" uninstall --yes "$@"
