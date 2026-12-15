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
	cp "$BASE/meshharbord.init" /etc/init.d/meshharbord
	chmod 755 /etc/init.d/meshharbord
	if [ ! -s "$BASE/config.toml" ]; then
		[ -x "$RUN/gateway-cleanup.sh" ] && "$RUN/gateway-cleanup.sh"
		return 0
	fi
	# fw3 reload flushes PREROUTING jumps while meshharbord is already running:
	# re-apply Smart VPN Mix chains idempotently (serialized by gateway-fw.lock).
	if pidof meshharbord >/dev/null; then
		if [ -x "$RUN/gateway-reconcile.sh" ]; then
			"$RUN/gateway-reconcile.sh" || logger -t meshharbor 'gateway-reconcile.sh failed on firewall reload'
		fi
	else
		/etc/init.d/meshharbord start
	fi
}

start_daemon >/dev/null 2>&1 &
