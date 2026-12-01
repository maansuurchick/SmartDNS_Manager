#!/bin/sh
# Offline kit: selects a local package; never downloads executables.
set -eu
here=$(CDPATH='' cd -- "$(dirname "$0")" && pwd)
check=0
update=0
if [ "${1:-}" = --update ]; then update=1; shift; fi
if [ "${1:-}" = --check ]; then check=1; shift; fi
[ "$#" -le 1 ] || { echo 'Usage: sh install-local.sh [--check|--update] [LAN_IPV4]' >&2; exit 2; }
for cmd in uname sha256sum tar mktemp awk; do command -v "$cmd" >/dev/null || { echo "Missing: $cmd" >&2; exit 1; }; done
if [ -f /etc/openwrt_release ]; then platform=openwrt
elif [ -f /opt/etc/init.d/rc.func ]; then platform=keenetic
else echo 'Нужен OpenWrt или Keenetic/Netcraze с Entware' >&2; exit 1; fi
case "$(uname -m)" in
 aarch64|arm64) arch=arm64;;
 armv7l|armv7*) arch=armv7;;
 x86_64|amd64) arch=amd64;;
 mips|mipsel|mipsle)
  # ELF EI_DATA is byte 5. BusyBox od -b prints the offset and then octal bytes.
  endian=$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null | od -b | awk 'NR == 1 {print $2}')
  case "$endian" in 001) arch=mipsle;; 002) arch=mips;; *) echo 'Не определён порядок байтов MIPS'; exit 1;; esac;;
 *) echo 'Архитектура не поддерживается' >&2; exit 1;;
esac
rel=packages/smartdns-manager-v0.7.4-$platform-$arch.tar.gz
archive=$here/$rel
expected=$(awk -v f="$rel" '$2==f {print $1}' "$here/SHA256SUMS")
[ "${#expected}" = 64 ] && [ -f "$archive" ] || { echo 'Нет пакета для этой платформы/архитектуры'; exit 1; }
actual=$(sha256sum "$archive" | awk '{print $1}')
[ "$actual" = "$expected" ] || { echo 'Пакет повреждён'; exit 1; }
temp=$(mktemp -d /tmp/smartdns-local.XXXXXX)
trap 'rm -rf -- "$temp"' EXIT
trap 'exit 1' HUP INT TERM
tar -xzf "$archive" -C "$temp"
(cd "$temp" && sha256sum -c SHA256SUMS >/dev/null)
[ "$(cat "$temp/platform.txt")" = "$platform $arch" ] || exit 1
"$temp/bin/smartdns-manager" -version | grep 'SmartDNS Manager 0.7.4' >/dev/null
if [ "$check" = 1 ]; then echo "Пакет проверен: $platform / $arch. Установка не выполнялась."; exit 0; fi
[ "$(id -u)" = 0 ] || { echo 'Запустите от root'; exit 1; }
if [ "$update" = 1 ]; then
 [ "$#" = 0 ] || { echo 'Для обновления LAN IPv4 не нужен'; exit 2; }
 sh "$temp/install.sh" --update
elif [ "$platform" = keenetic ]; then
 [ "$#" = 1 ] || { echo 'Укажите LAN IPv4: sh install-local.sh 192.168.1.1'; exit 2; }
 sh "$temp/install.sh" --lan-ip "$1"
else
 [ "$#" = 0 ] || { echo 'Для OpenWrt LAN IPv4 не нужен'; exit 2; }
 sh "$temp/install.sh"
fi
