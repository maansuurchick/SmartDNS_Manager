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
else echo 'РќСѓР¶РµРЅ OpenWrt РёР»Рё Keenetic/Netcraze СЃ Entware' >&2; exit 1; fi
case "$(uname -m)" in
 aarch64|arm64) arch=arm64;;
 armv7l|armv7*) arch=armv7;;
 x86_64|amd64) arch=amd64;;
 mips|mipsel|mipsle)
  command -v dd >/dev/null 2>&1 || { echo 'Нужна команда dd' >&2; exit 1; }
  # ELF EI_DATA is byte 5. Compare the raw byte using the shell's printf.
  endian=$(dd if=/bin/sh bs=1 skip=5 count=1 2>/dev/null) || { echo 'Не удалось прочитать заголовок /bin/sh' >&2; exit 1; }
  case "$endian" in
   "$(printf '\001')") arch=mipsle;;
   "$(printf '\002')") arch=mips;;
   *) echo 'Не определён порядок байтов MIPS' >&2; exit 1;;
  esac;;
 *) echo 'РђСЂС…РёС‚РµРєС‚СѓСЂР° РЅРµ РїРѕРґРґРµСЂР¶РёРІР°РµС‚СЃСЏ' >&2; exit 1;;
esac
version=$(cat "$here/VERSION")
rel=packages/smartdns-manager-v$version-$platform-$arch.tar.gz
archive=$here/$rel
expected=$(awk -v f="$rel" '$2==f {print $1}' "$here/SHA256SUMS")
[ "${#expected}" = 64 ] && [ -f "$archive" ] || { echo 'РќРµС‚ РїР°РєРµС‚Р° РґР»СЏ СЌС‚РѕР№ РїР»Р°С‚С„РѕСЂРјС‹/Р°СЂС…РёС‚РµРєС‚СѓСЂС‹'; exit 1; }
actual=$(sha256sum "$archive" | awk '{print $1}')
[ "$actual" = "$expected" ] || { echo 'РџР°РєРµС‚ РїРѕРІСЂРµР¶РґС‘РЅ'; exit 1; }
temp=$(mktemp -d /tmp/smartdns-local.XXXXXX)
trap 'rm -rf -- "$temp"' EXIT
trap 'exit 1' HUP INT TERM
tar -xzf "$archive" -C "$temp"
(cd "$temp" && sha256sum -c SHA256SUMS >/dev/null)
[ "$(cat "$temp/platform.txt")" = "$platform $arch" ] || exit 1
[ "$(cat "$temp/version.txt")" = "$version" ] || exit 1
[ "$("$temp/bin/smartdns-manager" -version)" = "SmartDNS Manager $version" ] || exit 1
if [ "$check" = 1 ]; then echo "РџР°РєРµС‚ РїСЂРѕРІРµСЂРµРЅ: $platform / $arch. РЈСЃС‚Р°РЅРѕРІРєР° РЅРµ РІС‹РїРѕР»РЅСЏР»Р°СЃСЊ."; exit 0; fi
[ "$(id -u)" = 0 ] || { echo 'Р—Р°РїСѓСЃС‚РёС‚Рµ РѕС‚ root'; exit 1; }
if [ "$update" = 1 ]; then
 [ "$#" = 0 ] || { echo 'Р”Р»СЏ РѕР±РЅРѕРІР»РµРЅРёСЏ LAN IPv4 РЅРµ РЅСѓР¶РµРЅ'; exit 2; }
 sh "$temp/install.sh" --update
elif [ "$platform" = keenetic ]; then
 [ "$#" = 1 ] || { echo 'РЈРєР°Р¶РёС‚Рµ LAN IPv4: sh install-local.sh 192.168.1.1'; exit 2; }
 sh "$temp/install.sh" --lan-ip "$1"
else
 [ "$#" = 0 ] || { echo 'Р”Р»СЏ OpenWrt LAN IPv4 РЅРµ РЅСѓР¶РµРЅ'; exit 2; }
 sh "$temp/install.sh"
fi
