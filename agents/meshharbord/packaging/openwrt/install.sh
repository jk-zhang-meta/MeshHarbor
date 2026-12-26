#!/bin/sh
# Installs (or updates) MeshHarbor on a router that keeps its persistent files in
# /data. Run it from the unpacked package directory, as root, on the router.
# An existing identity and config are kept.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
BASE=/data/meshharbor

[ "$(id -u)" = 0 ] || { echo "run this as root"; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo "this package is for arm64 routers"; exit 1; }
[ -d /data ] && [ -x /sbin/procd ] && command -v uci >/dev/null && command -v unxz >/dev/null ||
	{ echo "this router is not supported: it needs /data, procd, uci and unxz"; exit 1; }
(cd "$HERE" && sha256sum -c program.sha256 >/dev/null) || { echo "the package is damaged"; exit 1; }

# 2 MiB stay free: a full /data stops the router's own settings from saving.
kib() { [ -e "$1" ] && du -k "$1" | cut -f1 || echo 0; }
need=$(( $(kib "$HERE/meshharbord.xz") + 2048 ))
have=$(df -k /data | tail -1 | awk '{print $4}')
old=$(kib "$BASE/meshharbord.xz")
[ $(( have + old )) -ge "$need" ] ||
	{ echo "/data has $(( have + old )) KiB for this; $need KiB are needed"; exit 1; }

umask 077
mkdir -p "$BASE"
# No room for both programs: the old one goes first. The running daemon is in
# RAM, and a write cut short is caught by the checksum at the next boot.
[ "$have" -ge "$need" ] || rm -f "$BASE/meshharbord.xz"
for f in meshharbord.xz program.sha256 meshharbord.init boot.sh mh uninstall.sh rollback-watchdog.sh meshharbor-watchdog.init; do
	[ -e "$HERE/$f" ] || continue
	cp "$HERE/$f" "$BASE/.$f.new"
	mv "$BASE/.$f.new" "$BASE/$f"
done
chmod 700 "$BASE/boot.sh" "$BASE/mh" "$BASE/uninstall.sh"
[ -f "$BASE/rollback-watchdog.sh" ] && chmod 700 "$BASE/rollback-watchdog.sh"
[ -f "$BASE/meshharbor-watchdog.init" ] && chmod 755 "$BASE/meshharbor-watchdog.init"
(cd "$BASE" && sha256sum -c program.sha256 >/dev/null) || { echo "writing to /data failed"; exit 1; }

uci -q batch <<'U'
set firewall.meshharbor=include
set firewall.meshharbor.type='script'
set firewall.meshharbor.path='/data/meshharbor/boot.sh'
set firewall.meshharbor.reload='1'
set firewall.meshharbor.enabled='1'
commit firewall
U

# An update replaces the program in RAM too.
[ -x /etc/init.d/meshharbord ] && /etc/init.d/meshharbord stop || true
rm -f /tmp/meshharbor/meshharbord
sync
"$BASE/boot.sh"
echo "installed in $BASE"
