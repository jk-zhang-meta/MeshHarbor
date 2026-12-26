#!/bin/sh
# Brings MeshHarbor up after a boot. fw3 runs this as a script include at every
# boot and firewall reload; it can be run by hand at any time and does nothing
# that is already done.
#
# Flash holds the compressed program, the identity and the config. The program
# itself runs from RAM, and so do its logs.

BASE=/data/meshharbor
RUN=/tmp/meshharbor

start_daemon() {
	if [ -e "$BASE/disabled" ]; then
		[ -x "$RUN/gateway-cleanup.sh" ] && "$RUN/gateway-cleanup.sh"
		return 0
	fi
	mkdir "$RUN.lock" 2>/dev/null || return 0
	trap 'rmdir "$RUN.lock" 2>/dev/null' EXIT INT TERM
	umask 077
	# fw3 reload flushes PREROUTING jumps while meshharbord is already running:
	# reconcile Smart VPN Mix chains immediately WITHOUT mutating any runtime
	# or VPN storage directories underneath the live daemon.
	if pidof meshharbord >/dev/null; then
		if [ -x "$RUN/gateway-reconcile.sh" ]; then
			"$RUN/gateway-reconcile.sh" || logger -t meshharbor 'gateway-reconcile.sh failed on firewall reload'
		fi
		return 0
	fi
	mkdir -p "$RUN/home"
	if [ ! -x "$RUN/meshharbord" ]; then
		if ! (cd "$BASE" && sha256sum -c program.sha256 >/dev/null 2>&1); then
			logger -t meshharbor 'the stored program is damaged; not starting it'
			[ -x "$RUN/gateway-cleanup.sh" ] && "$RUN/gateway-cleanup.sh"
			return 1
		fi
		unxz -c "$BASE/meshharbord.xz" >"$RUN/meshharbord.new" &&
			chmod 700 "$RUN/meshharbord.new" &&
			mv "$RUN/meshharbord.new" "$RUN/meshharbord" || return 1
	fi
	# The daemon rewrites its netmap cache often, next to the config. Keep that
	# off the flash; the server sends a new netmap after a reboot.
	if [ ! -L "$BASE/overlay" ]; then
		rm -rf "$BASE/overlay"
		ln -s "$RUN/overlay" "$BASE/overlay"
	fi
	mkdir -p "$RUN/overlay"
	# For absent VPN core/geodata paths on low-flash routers, link them to RAM
	# tmpfs ONLY when persistent storage has < 160 MiB free AND /tmp has >= 160 MiB
	# free and target creation succeeds. NEVER delete existing real directories.
	mkdir -p "$BASE/vpn"
	_base_free_kb="$(df -k "$BASE" 2>/dev/null | awk 'NR==2{print $4}')"
	case "$_base_free_kb" in
		''|*[!0-9]*) _base_free_kb=0 ;;
	esac
	_tmp_free_kb="$(df -k /tmp 2>/dev/null | awk 'NR==2{print $4}')"
	case "$_tmp_free_kb" in
		''|*[!0-9]*) _tmp_free_kb=0 ;;
	esac
	if [ "$_base_free_kb" -lt 163840 ] && [ "$_tmp_free_kb" -ge 163840 ] && mkdir -p "$RUN/vpn/cores" "$RUN/vpn/mihomo-home" 2>/dev/null; then
		for _vdir in cores mihomo-home; do
			if [ ! -e "$BASE/vpn/$_vdir" ] && [ ! -L "$BASE/vpn/$_vdir" ]; then
				ln -s "$RUN/vpn/$_vdir" "$BASE/vpn/$_vdir"
			fi
		done
	fi
	if [ -x "$BASE/rollback-watchdog.sh" ]; then
		MESHHARBOR_WATCHDOG_DIR="$BASE/watchdog" \
			MESHHARBOR_WATCHDOG_RUN_DIR="/var/run/meshharbor-watchdog" \
			"$BASE/rollback-watchdog.sh" boot-recover >/dev/null 2>&1 ||
			logger -t meshharbor 'rollback-watchdog boot-recover failed; armed state retained for supervisor retry'
		if [ -f "$BASE/meshharbor-watchdog.init" ]; then
			cp "$BASE/meshharbor-watchdog.init" /etc/init.d/meshharbor-watchdog
			chmod 755 /etc/init.d/meshharbor-watchdog
			/etc/init.d/meshharbor-watchdog start >/dev/null 2>&1 || true
		fi
	fi
	cp "$BASE/meshharbord.init" /etc/init.d/meshharbord
	chmod 755 /etc/init.d/meshharbord
	if [ ! -s "$BASE/config.toml" ]; then
		[ -x "$RUN/gateway-cleanup.sh" ] && "$RUN/gateway-cleanup.sh"
		return 0
	fi
	/etc/init.d/meshharbord start
}

start_daemon >/dev/null 2>&1 &
