#!/bin/sh
# Removes MeshHarbor from the router. `--keep-identity` leaves the config.
set -u
BASE=/data/meshharbor
[ -x /etc/init.d/meshharbord ] && /etc/init.d/meshharbord stop
[ -x /etc/init.d/meshharbor-watchdog ] && /etc/init.d/meshharbor-watchdog stop
[ -x /etc/init.d/meshharbor-watchdog ] && /etc/init.d/meshharbor-watchdog disable 2>/dev/null || true
# AvailabilityFirst cleanup: guarantee no Smart VPN transparent-gateway chains
# or policy-routing rules remain after uninstall.
[ -x /tmp/meshharbor/gateway-cleanup.sh ] && /tmp/meshharbor/gateway-cleanup.sh >/dev/null 2>&1 || true
iptables -t nat -D PREROUTING -j mh_vpn_tcp 2>/dev/null || true
iptables -t nat -D PREROUTING -j mh_vpn_dns 2>/dev/null || true
iptables -t nat -F mh_vpn_tcp 2>/dev/null || true
iptables -t nat -X mh_vpn_tcp 2>/dev/null || true
iptables -t nat -F mh_vpn_dns 2>/dev/null || true
iptables -t nat -X mh_vpn_dns 2>/dev/null || true
if iptables -t mangle -L mh_vpn_udp >/dev/null 2>&1; then
	iptables -t mangle -D PREROUTING -j mh_vpn_udp 2>/dev/null || true
	iptables -t mangle -F mh_vpn_udp 2>/dev/null || true
	iptables -t mangle -X mh_vpn_udp 2>/dev/null || true
	ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true
	if ! ip route show table 100 2>/dev/null | grep -q .; then
		while ip rule del fwmark 0x1ed4/0x1ed4 table 100 2>/dev/null; do :; done
	fi
fi
ipset destroy mh_cn_ip 2>/dev/null || true
rm -f /etc/init.d/meshharbord /etc/rc.d/*meshharbord \
	/etc/init.d/meshharbor-watchdog /etc/rc.d/*meshharbor-watchdog
rm -rf /var/run/meshharbor-watchdog
uci -q delete firewall.meshharbor && uci commit firewall
rm -rf /tmp/meshharbor
if [ "${1:-}" = --keep-identity ]; then
	rm -f "$BASE/meshharbord.xz" "$BASE/program.sha256"
else
	rm -rf "$BASE"
fi
echo "removed"
