#!/bin/sh
# Removes MeshHarbor from the router. `--keep-identity` leaves the config.
set -u
BASE=/data/meshharbor
[ -x /etc/init.d/meshharbord ] && /etc/init.d/meshharbord stop
rm -f /etc/init.d/meshharbord /etc/rc.d/*meshharbord
iptables -D forwarding_rule -i meshharbor0 -o br-lan -j ACCEPT 2>/dev/null
uci -q delete firewall.meshharbor && uci commit firewall
rm -rf /tmp/meshharbor
if [ "${1:-}" = --keep-identity ]; then
	rm -f "$BASE/meshharbord.xz" "$BASE/program.sha256"
else
	rm -rf "$BASE"
fi
echo "removed"
