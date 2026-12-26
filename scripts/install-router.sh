#!/bin/sh
# MeshHarbor Router One-Line Installer (OpenWrt / Xiaomi / ImmortalWrt / iStoreOS, arm64 musl)
#
# Usage (install or in-place upgrade):
#   curl -fsSL https://www.itachi.fans/meshharbor/api/setup/install-router.sh | sh -s -- \
#       --token '<ENROLL_JWT>' [--name '<ROUTER_NAME>']
#
#   wget -qO- https://www.itachi.fans/meshharbor/api/setup/install-router.sh | sh -s -- \
#       --token '<ENROLL_JWT>' [--name '<ROUTER_NAME>']
#
# Re-running without --token performs a lossless in-place upgrade when
# config.toml already exists (keeps identity, keys, and custom settings).
#
# Options:
#   --server URL           MeshHarbor API base URL (default: server that served this script)
#   --token JWT|-          Enrollment JWT (or '-' / --credentials-stdin to read from stdin)
#   --credentials-stdin    Read enrollment JWT from stdin (avoids exposing token in argv)
#   --name NAME            Friendly device name (default: UCI hostname or uname -n)
#   --replace              Re-bind existing enrollment when --token is also supplied
#   --no-enroll            Install/upgrade files only; do not enroll or start if unenrolled
#   --version TAG          Pin a specific release tag (default: latest)
#   --layout auto|data|openwrt
#                          Storage layout:
#                            auto    = /data/meshharbor if persistent /data exists, else /opt/meshharbor
#                            data    = Xiaomi/Redmi OpenWrt (/data flash + fw3/fw4 boot hook)
#                            openwrt = Standard OpenWrt/ImmortalWrt (/opt/meshharbor + procd init.d)
#   --dir PATH             Custom persistent install directory (implies openwrt layout unless /data/*)
#   --mode userspace|tun   Network mode on fresh enroll (default: userspace — zero TUN/route/firewall
#                          conflicts with home internet or CrashCore/ShellCrash)
#   --socks-port PORT      Local SOCKS5 port for userspace mode (default: 19080)
#   --ssh                  Enable MeshHarbor SSH server in config.toml on fresh enroll
#   --exec                 Enable Fleet remote exec in config.toml on fresh enroll
#   --local-bundle PATH    Install from a local meshharbor-router-*.tar.gz (no network download)
#   --local-sha256 HEX     Expected SHA-256 hex of --local-bundle (recommended with --local-bundle)
#   --insecure             Allow HTTPS download without CA verification (ONLY for old firmware lacking ca-bundle)
#   --uninstall            Stop service and remove MeshHarbor cleanly from the router
#   --keep-identity        With --uninstall: preserve config.toml and peer-auth/
#   -h, --help             Show this help

set -eu

SERVER="https://www.itachi.fans/meshharbor"
TOKEN=""
CREDENTIALS_STDIN=0
NAME=""
REPLACE=0
NO_ENROLL=0
VERSION="latest"
LAYOUT="auto"
CUSTOM_DIR=""
NET_MODE="userspace"
SOCKS_PORT="19080"
ENABLE_SSH=0
ENABLE_EXEC=0
LOCAL_BUNDLE=""
LOCAL_SHA256=""
INSECURE=0
UNINSTALL=0
KEEP_IDENTITY=0
RUN_DIR="/tmp/meshharbor"

say()  { printf '[meshharbor-router] %s\n' "$*"; }
warn() { printf '[meshharbor-router] WARN: %s\n' "$*" >&2; }
die()  { printf '[meshharbor-router] ERROR: %s\n' "$*" >&2; exit 1; }

usage() {
    sed -n '2,38p' "$0" 2>/dev/null || cat <<'EOF'
Usage:
  curl -fsSL https://www.itachi.fans/meshharbor/api/setup/install-router.sh | sh -s -- \
      --token '<ENROLL_JWT>' [--name '<ROUTER_NAME>']

Re-running on an already enrolled router upgrades in place without needing --token.
Pass --uninstall [--keep-identity] to remove MeshHarbor cleanly.
EOF
    exit 1
}

while [ $# -gt 0 ]; do
    case "$1" in
        --server)            [ $# -ge 2 ] || die "--server requires a value"; SERVER="$2"; shift 2 ;;
        --token)             [ $# -ge 2 ] || die "--token requires a value"; TOKEN="$2"; shift 2 ;;
        --credentials-stdin) CREDENTIALS_STDIN=1; shift ;;
        --name)              [ $# -ge 2 ] || die "--name requires a value"; NAME="$2"; shift 2 ;;
        --replace)           REPLACE=1; shift ;;
        --no-enroll)         NO_ENROLL=1; shift ;;
        --version)           [ $# -ge 2 ] || die "--version requires a value"; VERSION="$2"; shift 2 ;;
        --layout)            [ $# -ge 2 ] || die "--layout requires a value"; LAYOUT="$2"; shift 2 ;;
        --dir)               [ $# -ge 2 ] || die "--dir requires a value"; CUSTOM_DIR="$2"; shift 2 ;;
        --mode)              [ $# -ge 2 ] || die "--mode requires a value"; NET_MODE="$2"; shift 2 ;;
        --socks-port)        [ $# -ge 2 ] || die "--socks-port requires a value"; SOCKS_PORT="$2"; shift 2 ;;
        --ssh)               ENABLE_SSH=1; shift ;;
        --exec)              ENABLE_EXEC=1; shift ;;
        --local-bundle)      [ $# -ge 2 ] || die "--local-bundle requires a value"; LOCAL_BUNDLE="$2"; shift 2 ;;
        --local-sha256)      [ $# -ge 2 ] || die "--local-sha256 requires a value"; LOCAL_SHA256="$2"; shift 2 ;;
        --insecure)          INSECURE=1; shift ;;
        --uninstall)         UNINSTALL=1; shift ;;
        --keep-identity)     KEEP_IDENTITY=1; shift ;;
        -h|--help)           usage ;;
        *)                   die "unknown option: $1 (run with --help)" ;;
    esac
done

[ "$(id -u)" = "0" ] || die "must run as root"

case "$LAYOUT" in
    auto|data|openwrt) ;;
    *) die "invalid --layout '$LAYOUT' (expected auto|data|openwrt)" ;;
esac

case "$NET_MODE" in
    userspace|tun) ;;
    *) die "invalid --mode '$NET_MODE' (expected userspace|tun)" ;;
esac

case "$SOCKS_PORT" in
    ''|*[!0-9]*) die "invalid --socks-port '$SOCKS_PORT'" ;;
    *) [ "$SOCKS_PORT" -ge 1 ] && [ "$SOCKS_PORT" -le 65535 ] || die "--socks-port out of range (1..65535)" ;;
esac

if [ "$CREDENTIALS_STDIN" = "1" ] || [ "$TOKEN" = "-" ]; then
    [ "$UNINSTALL" = "0" ] || die "cannot combine --uninstall with stdin credentials"
    unset TOKEN
    TOKEN=""
    IFS= read -r TOKEN || die "failed to read enrollment token from stdin"
    [ -n "$TOKEN" ] || die "empty enrollment token on stdin"
fi

# Strip trailing slashes from SERVER.
SERVER="$(printf '%s' "$SERVER" | sed 's:/*$::')"

# Detect whether a path resides on persistent flash (not tmpfs/ramfs).
is_persistent_dir() {
    dir="$1"
    [ -d "$dir" ] || return 1
    fstype="$(df -T "$dir" 2>/dev/null | awk 'NR==2 {print $2}' || true)"
    case "$fstype" in
        tmpfs|ramfs) return 1 ;;
    esac
    # BusyBox df without -T fallback: check /proc/mounts for exact /data tmpfs.
    if [ -z "$fstype" ] && [ -r /proc/mounts ]; then
        if awk -v d="$dir" '$2 == d && ($3 == "tmpfs" || $3 == "ramfs") { found=1 } END { exit !found }' /proc/mounts 2>/dev/null; then
            return 1
        fi
    fi
    return 0
}

resolve_layout() {
    if [ -n "$CUSTOM_DIR" ]; then
        BASE="$CUSTOM_DIR"
        case "$BASE" in
            /data/*|/data) RESOLVED_LAYOUT="data" ;;
            *)             RESOLVED_LAYOUT="openwrt" ;;
        esac
        return 0
    fi

    if [ "$LAYOUT" = "data" ]; then
        BASE="/data/meshharbor"
        RESOLVED_LAYOUT="data"
        return 0
    fi
    if [ "$LAYOUT" = "openwrt" ]; then
        BASE="/opt/meshharbor"
        RESOLVED_LAYOUT="openwrt"
        return 0
    fi

    # auto: prefer existing install first so upgrades never split directories!
    if [ -f /data/meshharbor/config.toml ] || [ -f /data/meshharbor/meshharbord.xz ]; then
        BASE="/data/meshharbor"
        RESOLVED_LAYOUT="data"
    elif [ -f /opt/meshharbor/config.toml ] || [ -f /opt/meshharbor/meshharbord.xz ]; then
        BASE="/opt/meshharbor"
        RESOLVED_LAYOUT="openwrt"
    elif is_persistent_dir /data; then
        BASE="/data/meshharbor"
        RESOLVED_LAYOUT="data"
    else
        BASE="/opt/meshharbor"
        RESOLVED_LAYOUT="openwrt"
    fi
}

resolve_layout

# Normalize repeated/trailing slashes before validation (never allow empty or `/`).
while :; do
    case "$BASE" in
        *//*) BASE="${BASE%%//*}/${BASE#*//}" ;;
        */)   [ "$BASE" = "/" ] && break; BASE="${BASE%/}" ;;
        *)    break ;;
    esac
done

case "$BASE" in
    /*) ;;
    *)  die "--dir must be an absolute path (got '$BASE')" ;;
esac
case "$BASE" in
    *..*|*[!A-Za-z0-9._/-]*) die "invalid characters in install path '$BASE'" ;;
esac

check_protected_path_literal() {
    _cand="$1"
    # Reject root, top-level OS/mount roots, and ANY ancestor/descendant overlapping ShellCrash!
    case "$_cand" in
        ''|/|/bin|/sbin|/usr|/etc|/var|/tmp|/dev|/proc|/sys|/lib|/lib64|/root|/home|/data|/opt|/userdisk|/overlay|/mnt|/www)
            die "refusing protected system/mount root as install path: '$_cand'"
            ;;
        /data/ShellCrash|/data/ShellCrash/*|/userdisk/ShellCrash|/userdisk/ShellCrash/*|/etc/ShellCrash|/etc/ShellCrash/*|/opt/ShellCrash|/opt/ShellCrash/*)
            die "refusing ShellCrash-protected path (zero CrashCore interference): '$_cand'"
            ;;
    esac
    _lower="$(printf '%s' "$_cand" | tr 'A-Z' 'a-z')"
    case "$_lower" in
        */shellcrash|*/shellcrash/*|*/crashcore|*/crashcore/*)
            die "refusing ShellCrash/CrashCore-protected path: '$_cand'"
            ;;
    esac
}

resolve_canonical_path_fail_closed() {
    _orig="$1"
    _probe="$_orig"
    _tail=""
    # Walk up to nearest existing ancestor using POSIX `cd -P` + `pwd -P` (zero external
    # tool dependency, fails closed if canonicalization fails even when target does not exist yet!).
    while [ ! -e "$_probe" ]; do
        _base="${_probe##*/}"
        _parent="${_probe%/*}"
        [ -n "$_parent" ] || _parent="/"
        _tail="/${_base}${_tail}"
        if [ "$_parent" = "$_probe" ]; then
            die "cannot canonicalize install path '$_orig'"
        fi
        _probe="$_parent"
    done
    if [ -L "$_probe" ]; then
        die "refusing symlinked install path or ancestor: '$_probe' (from '$_orig')"
    fi
    if [ -d "$_probe" ]; then
        _phys="$(cd -P -- "$_probe" 2>/dev/null && pwd -P)" || die "failed to resolve physical path for '$_orig'"
    else
        die "install path ancestor '$_probe' is not a directory"
    fi
    [ -n "$_phys" ] || die "empty canonical path for '$_orig'"
    if [ "$_phys" = "/" ]; then
        printf '%s' "${_tail:-/}"
    else
        printf '%s' "${_phys%/}${_tail}"
    fi
}

validate_safe_install_path() {
    _p="$1"
    check_protected_path_literal "$_p"
    # Reject symlinks at the target itself or any existing ancestor component.
    _walk="$_p"
    while [ "$_walk" != "/" ] && [ -n "$_walk" ]; do
        if [ -L "$_walk" ]; then
            die "refusing symlinked component '$_walk' in install path '$_p'"
        fi
        _next="${_walk%/*}"
        [ -n "$_next" ] || _next="/"
        [ "$_next" = "$_walk" ] && break
        _walk="$_next"
    done
    _real="$(resolve_canonical_path_fail_closed "$_p")"
    check_protected_path_literal "$_real"
}

is_regular_non_symlink() {
    [ ! -L "$1" ] && [ -f "$1" ]
}

verify_meshharbor_ownership_for_rm() {
    _dir="$1"
    [ -e "$_dir" ] || return 0
    [ -d "$_dir" ] && [ ! -L "$_dir" ] || die "refusing recursive delete of non-directory or symlink '$_dir'"
    # Fail closed if recursive traversal fails OR detects ANY nested ShellCrash/CrashCore entry!
    _sc_hits="$(find "$_dir" \( -iname '*shellcrash*' -o -iname '*crashcore*' \) 2>/dev/null)" \
        || die "refusing recursive delete of '$_dir': recursive ShellCrash safety scan failed"
    if [ -n "$_sc_hits" ]; then
        die "refusing recursive delete of '$_dir': detected nested ShellCrash/CrashCore entry"
    fi
    if [ -f "$_dir/yamls/others.yaml" ] || [ -f "$_dir/starts/clash_modify.sh" ]; then
        die "refusing recursive delete of '$_dir': detected ShellCrash config layout"
    fi
    # Require at least one genuine MeshHarbor-specific regular (non-symlink) marker file
    # (never accept generic `config.toml` or `boot.sh` alone!).
    if ! is_regular_non_symlink "$_dir/meshharbord.xz" && \
       ! is_regular_non_symlink "$_dir/meshharbord.init" && \
       ! is_regular_non_symlink "$_dir/rollback-watchdog.sh" && \
       ! is_regular_non_symlink "$_dir/meshharbor-watchdog.init"; then
        die "refusing recursive delete of '$_dir': missing genuine MeshHarbor-owned marker files"
    fi
}

validate_safe_install_path "$BASE"

# ─── Uninstall path ───────────────────────────────────────────────────────────
if [ "$UNINSTALL" = "1" ]; then
    say "uninstalling MeshHarbor from $BASE (layout=$RESOLVED_LAYOUT, keep_identity=$KEEP_IDENTITY)"
    if [ -x /etc/init.d/meshharbord ]; then
        /etc/init.d/meshharbord stop 2>/dev/null || true
        /etc/init.d/meshharbord disable 2>/dev/null || true
    fi
    if [ -x /etc/init.d/meshharbor-watchdog ]; then
        /etc/init.d/meshharbor-watchdog stop 2>/dev/null || true
        /etc/init.d/meshharbor-watchdog disable 2>/dev/null || true
    fi
    if command -v uci >/dev/null 2>&1; then
        uci -q delete firewall.meshharbor 2>/dev/null || true
        uci -q commit firewall 2>/dev/null || true
    fi
    if [ -f /etc/rc.local ]; then
        sed -i '/meshharbor\/boot\.sh/d' /etc/rc.local 2>/dev/null || true
    fi
    rm -f /etc/init.d/meshharbord /etc/rc.d/*meshharbord \
          /etc/init.d/meshharbor-watchdog /etc/rc.d/*meshharbor-watchdog
    if [ -L /usr/bin/mh ]; then
        rm -f /usr/bin/mh
    fi
    rm -rf "$RUN_DIR" "$RUN_DIR.lock" /var/run/meshharbor-watchdog
    if [ "$KEEP_IDENTITY" = "1" ]; then
        rm -f "$BASE/meshharbord.xz" "$BASE/program.sha256" "$BASE/meshharbord.init" \
              "$BASE/meshharbor-watchdog.init" "$BASE/boot.sh" "$BASE/mh" \
              "$BASE/uninstall.sh" "$BASE/rollback-watchdog.sh" \
              "$BASE/overlay" "$BASE/disabled"
        [ -L "$BASE/vpn/cores" ] && rm -f "$BASE/vpn/cores"
        [ -L "$BASE/vpn/mihomo-home" ] && rm -f "$BASE/vpn/mihomo-home"
        say "removed binaries and service; preserved $BASE/config.toml and $BASE/peer-auth/"
    else
        verify_meshharbor_ownership_for_rm "$BASE"
        rm -rf "$BASE"
        say "removed $BASE completely"
    fi
    exit 0
fi

# ─── Pre-flight checks (fail cleanly before modifying flash or config) ────────
ARCH="$(uname -m 2>/dev/null || echo unknown)"
if [ "$ARCH" != "aarch64" ]; then
    if [ "$ARCH" = "x86_64" ]; then
        die "detected x86_64 host; this router package is arm64 (aarch64 musl). For x86_64 Linux soft-routers use: curl -fsSL ${SERVER}/api/setup/install.sh | sh -s -- --role daemon --system --no-desktop"
    fi
    die "unsupported router architecture '$ARCH' (this static router build requires aarch64 / arm64)"
fi

[ -x /sbin/procd ] || die "procd (/sbin/procd) not found — this installer targets OpenWrt/procd routers; for systemd Linux hosts use install.sh"
command -v tar >/dev/null 2>&1 || die "'tar' not found"
command -v sha256sum >/dev/null 2>&1 || die "'sha256sum' not found (install coreutils-sha256sum)"

UNXZ_CMD=""
if command -v unxz >/dev/null 2>&1; then
    UNXZ_CMD="unxz -c"
elif command -v xz >/dev/null 2>&1; then
    UNXZ_CMD="xz -dc"
elif command -v busybox >/dev/null 2>&1 && busybox unxz --help >/dev/null 2>&1; then
    UNXZ_CMD="busybox unxz -c"
else
    die "'unxz'/'xz' not found (on OpenWrt run: opkg update && opkg install xz-utils)"
fi

if [ "$RESOLVED_LAYOUT" = "data" ]; then
    [ -d /data ] || die "/data directory does not exist (re-run with --layout openwrt for standard OpenWrt)"
    command -v uci >/dev/null 2>&1 || warn "uci not found; will skip firewall include and use /etc/init.d/meshharbord"
fi

# RAM headroom check (meshharbord binary in RAM ~36 MiB + runtime ~55 MiB).
if [ -r /proc/meminfo ]; then
    avail_kb="$(awk '
        /^MemAvailable:/ { avail=$2 }
        /^MemFree:/      { free=$2 }
        /^Buffers:/      { buf=$2 }
        /^Cached:/       { cached=$2 }
        END {
            if (avail > 0) print avail;
            else print free + buf + cached;
        }
    ' /proc/meminfo 2>/dev/null || echo 0)"
    case "$avail_kb" in
        ''|*[!0-9]*) avail_kb=0 ;;
    esac
    if [ "$avail_kb" -gt 0 ] && [ "$avail_kb" -lt 65536 ]; then
        die "only $((avail_kb / 1024)) MiB RAM available (minimum 64 MiB required; ~100 MiB recommended)"
    elif [ "$avail_kb" -gt 0 ] && [ "$avail_kb" -lt 98304 ]; then
        warn "only $((avail_kb / 1024)) MiB RAM available (~100 MiB recommended; daemon runs with oom_score_adj=700 to protect router stability)"
    fi
fi

# Detect HTTP client (curl -> wget -> uclient-fetch).
HTTP_TOOL=""
if command -v curl >/dev/null 2>&1; then
    HTTP_TOOL="curl"
elif command -v wget >/dev/null 2>&1; then
    HTTP_TOOL="wget"
elif command -v uclient-fetch >/dev/null 2>&1; then
    HTTP_TOOL="uclient-fetch"
elif [ -z "$LOCAL_BUNDLE" ]; then
    die "no HTTP client found (need curl, wget, or uclient-fetch)"
fi

http_get_to_file() {
    url="$1"
    out="$2"
    case "$HTTP_TOOL" in
        curl)
            if [ "$INSECURE" = "1" ]; then
                curl -fsSLk --connect-timeout 15 --max-time 300 -o "$out" "$url"
            else
                curl -fsSL --connect-timeout 15 --max-time 300 -o "$out" "$url"
            fi
            ;;
        wget)
            if [ "$INSECURE" = "1" ]; then
                wget -q --no-check-certificate -O "$out" "$url"
            else
                wget -q -O "$out" "$url"
            fi
            ;;
        uclient-fetch)
            if [ "$INSECURE" = "1" ]; then
                uclient-fetch -q --no-check-certificate -O "$out" "$url"
            else
                uclient-fetch -q -O "$out" "$url"
            fi
            ;;
    esac
}

# Temp staging dir (cleaned automatically on exit/signal).
umask 077
STAGE="$(mktemp -d /tmp/mh-router-install.XXXXXX 2>/dev/null || echo "/tmp/mh-router-install.$$")"
mkdir -p "$STAGE"
chmod 700 "$STAGE"
cleanup() {
    rm -rf "$STAGE" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

# Check /tmp free space (need ~28 MiB for bundle + extraction; binary unpack adds ~36 MiB).
tmp_avail_kb="$(df -k /tmp 2>/dev/null | awk 'NR==2 {print $4}' || echo 0)"
case "$tmp_avail_kb" in
    ''|*[!0-9]*) tmp_avail_kb=0 ;;
esac
if [ "$tmp_avail_kb" -gt 0 ] && [ "$tmp_avail_kb" -lt 24576 ]; then
    die "/tmp has only $((tmp_avail_kb / 1024)) MiB free (need at least 24 MiB to stage router bundle)"
fi

# ─── Obtain & verify router bundle ────────────────────────────────────────────
BUNDLE_FILE="$STAGE/router-bundle.tar.gz"
EXPECTED_SHA256=""
RESOLVED_TAG=""

if [ -n "$LOCAL_BUNDLE" ]; then
    [ -r "$LOCAL_BUNDLE" ] || die "cannot read --local-bundle '$LOCAL_BUNDLE'"
    cp "$LOCAL_BUNDLE" "$BUNDLE_FILE"
    EXPECTED_SHA256="$(printf '%s' "$LOCAL_SHA256" | tr 'A-F' 'a-f' | sed 's/^sha256://')"
    RESOLVED_TAG="local"
else
    META_FILE="$STAGE/releases.json"
    say "querying latest router release from ${SERVER}/api/agent/latest-release ..."
    if ! http_get_to_file "${SERVER}/api/agent/latest-release" "$META_FILE" 2>"$STAGE/http.err"; then
        err_msg="$(cat "$STAGE/http.err" 2>/dev/null || true)"
        case "$err_msg" in
            *certificate*|*SSL*|*TLS*|*verify*|*ca-bundle*)
                die "HTTPS certificate verification failed (${err_msg}). Install CA certificates on OpenWrt: 'opkg update && opkg install ca-bundle' (or pass --insecure only if your firmware cannot install ca-bundle)."
                ;;
            *)
                die "failed to fetch release metadata from ${SERVER}/api/agent/latest-release: ${err_msg}"
                ;;
        esac
    fi

    # Pure POSIX/BusyBox awk JSON extractor (zero jq/python/GNU-sed dependency).
    # Splits each release/asset object cleanly using awk gsub (safe on BusyBox)
    # and selects meshharbor-router-*-aarch64-unknown-linux-musl.tar.gz.
    WANT_VER="$VERSION"
    case "$WANT_VER" in
        latest|agent-v*) ;;
        *) WANT_VER="agent-v${WANT_VER}" ;;
    esac

    ASSET_INFO="$(awk -v want="$WANT_VER" '
        function extract_str(line, key,    pat, rest, idx) {
            pat = "\"" key "\"[[:space:]]*:[[:space:]]*\""
            if (match(line, pat)) {
                rest = substr(line, RSTART + RLENGTH)
                idx = index(rest, "\"")
                if (idx > 0) return substr(rest, 1, idx - 1)
            }
            return ""
        }
        { buf = buf " " $0 }
        END {
            gsub(/\r/, " ", buf)
            gsub(/\}\,[[:space:]]*\{/, "}\n{", buf)
            gsub(/\[[[:space:]]*\{/, "\n{", buf)
            n = split(buf, lines, "\n")
            cur_tag = ""
            for (i = 1; i <= n; i++) {
                line = lines[i]
                t = extract_str(line, "tag_name")
                if (t != "") cur_tag = t
                if (want != "latest" && cur_tag != want) continue
                name = extract_str(line, "name")
                if (name ~ /^meshharbor-router-.*-aarch64-unknown-linux-musl\.tar\.gz$/) {
                    url = extract_str(line, "browser_download_url")
                    dig = extract_str(line, "digest")
                    if (url != "") {
                        print cur_tag "|" name "|" url "|" dig
                        exit 0
                    }
                }
            }
        }
    ' "$META_FILE")"

    [ -n "$ASSET_INFO" ] || die "no arm64 router bundle (meshharbor-router-*-aarch64-unknown-linux-musl.tar.gz) found for version='${VERSION}' on ${SERVER}"

    RESOLVED_TAG="$(printf '%s' "$ASSET_INFO" | cut -d'|' -f1)"
    ASSET_NAME="$(printf '%s' "$ASSET_INFO" | cut -d'|' -f2)"
    DOWNLOAD_URL="$(printf '%s' "$ASSET_INFO" | cut -d'|' -f3)"
    ASSET_DIGEST="$(printf '%s' "$ASSET_INFO" | cut -d'|' -f4)"
    EXPECTED_SHA256="$(printf '%s' "$ASSET_DIGEST" | sed 's/^sha256://' | tr 'A-F' 'a-f')"

    [ -n "$EXPECTED_SHA256" ] || die "server did not advertise a sha256 digest for ${ASSET_NAME}; refusing unverified install"
    say "downloading ${ASSET_NAME} (${RESOLVED_TAG}) ..."
    http_get_to_file "$DOWNLOAD_URL" "$BUNDLE_FILE" || die "download failed: ${DOWNLOAD_URL}"
fi

if [ -n "$EXPECTED_SHA256" ]; then
    ACTUAL_SHA256="$(sha256sum "$BUNDLE_FILE" | awk '{print tolower($1)}')"
    [ "$ACTUAL_SHA256" = "$EXPECTED_SHA256" ] || die "SHA-256 mismatch! expected=${EXPECTED_SHA256} actual=${ACTUAL_SHA256}"
    say "SHA-256 verified (${ACTUAL_SHA256})"
fi

PKG_DIR="$STAGE/pkg"
mkdir -p "$PKG_DIR"
tar -xzf "$BUNDLE_FILE" -C "$PKG_DIR" || die "failed to extract router bundle"
rm -f "$BUNDLE_FILE"

# Handle either flat bundle or single top-level directory inside tarball.
if [ ! -f "$PKG_DIR/meshharbord.xz" ]; then
    SUB="$(find "$PKG_DIR" -maxdepth 2 -name meshharbord.xz -print | head -n 1 || true)"
    [ -n "$SUB" ] || die "router bundle missing meshharbord.xz"
    PKG_DIR="$(dirname "$SUB")"
fi

for req in meshharbord.xz program.sha256 meshharbord.init boot.sh mh uninstall.sh; do
    [ -f "$PKG_DIR/$req" ] || die "router bundle missing required file: $req"
done

(cd "$PKG_DIR" && sha256sum -c program.sha256 >/dev/null 2>&1) || die "internal program.sha256 check failed"

# ─── Persistent storage headroom check (leave >= 2 MiB free on flash) ─────────
mkdir -p "$BASE" || die "cannot create persistent directory $BASE"
chmod 700 "$BASE"

kib() { [ -e "$1" ] && du -k "$1" | awk '{print $1}' || echo 0; }
need_kb=$(( $(kib "$PKG_DIR/meshharbord.xz") + 2048 ))
have_kb="$(df -k "$BASE" | awk 'NR==2 {print $4}')"
old_kb="$(kib "$BASE/meshharbord.xz")"
[ $((have_kb + old_kb)) -ge "$need_kb" ] || die "$BASE has only $((have_kb + old_kb)) KiB free; need at least ${need_kb} KiB (keeps 2 MiB safety margin)"

# ─── Patch BASE path in helper scripts if installing outside /data/meshharbor ─
patch_base_path() {
    src="$1"
    dst="$2"
    if [ "$BASE" = "/data/meshharbor" ]; then
        cp "$src" "$dst"
    else
        sed "s|BASE=/data/meshharbor|BASE=${BASE}|g" "$src" > "$dst"
    fi
}

# Support BusyBox xz -dc fallback inside boot.sh if `unxz` binary is absent.
patch_boot_unxz() {
    boot_file="$1"
    if ! command -v unxz >/dev/null 2>&1; then
        sed "s|unxz -c|${UNXZ_CMD}|g" "$boot_file" > "${boot_file}.tmp" && mv -f "${boot_file}.tmp" "$boot_file"
    fi
}

# Stop running daemon before replacing flash/RAM binary (preserves identity!).
WAS_RUNNING=0
if pidof meshharbord >/dev/null 2>&1; then
    WAS_RUNNING=1
fi
if [ -x /etc/init.d/meshharbord ]; then
    /etc/init.d/meshharbord stop 2>/dev/null || true
fi
rm -f "$RUN_DIR/meshharbord"

# If flash only fits one copy, remove previous meshharbord.xz before copying new one.
[ "$have_kb" -ge "$need_kb" ] || rm -f "$BASE/meshharbord.xz"

cp "$PKG_DIR/meshharbord.xz" "$BASE/.meshharbord.xz.new"
mv -f "$BASE/.meshharbord.xz.new" "$BASE/meshharbord.xz"
cp "$PKG_DIR/program.sha256" "$BASE/.program.sha256.new"
mv -f "$BASE/.program.sha256.new" "$BASE/program.sha256"

for f in meshharbord.init boot.sh mh uninstall.sh; do
    patch_base_path "$PKG_DIR/$f" "$BASE/.$f.new"
    [ "$f" = "boot.sh" ] && patch_boot_unxz "$BASE/.$f.new"
    mv -f "$BASE/.$f.new" "$BASE/$f"
done

# MeshHarbor 8.0.0: install independent POSIX rollback watchdog outside meshharbord
# (survives daemon crash & power loss; touches ONLY MeshHarbor-owned tables, never CrashCore).
if [ -f "$PKG_DIR/rollback-watchdog.sh" ]; then
    cp "$PKG_DIR/rollback-watchdog.sh" "$BASE/.rollback-watchdog.sh.new"
    chmod 700 "$BASE/.rollback-watchdog.sh.new"
    mv -f "$BASE/.rollback-watchdog.sh.new" "$BASE/rollback-watchdog.sh"
fi

# Generate/install independent OpenWrt procd watchdog init script (START=98, respawn).
install_watchdog_procd_init() {
    _iwpi_dst="$1"
    cat > "${_iwpi_dst}.new" <<WDEOF
#!/bin/sh /etc/rc.common
# Independent OpenWrt procd supervisor for MeshHarbor Rollback Watchdog.
# Starts BEFORE meshharbord (START=98 vs 99), runs startup boot-recover on any
# unconfirmed armed transaction after power loss, and enforces persisted deadlines.
# ZERO interference with ShellCrash / CrashCore.

START=98
STOP=10
USE_PROCD=1

BASE=${BASE}

start_service() {
    [ -x "\$BASE/rollback-watchdog.sh" ] || return 0
    procd_open_instance
    procd_set_param command "\$BASE/rollback-watchdog.sh" supervise
    procd_set_param env MESHHARBOR_WATCHDOG_DIR="\$BASE/watchdog" MESHHARBOR_WATCHDOG_RUN_DIR="/var/run/meshharbor-watchdog"
    procd_set_param respawn 3600 5 0
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

boot() {
    if [ -x "\$BASE/rollback-watchdog.sh" ]; then
        MESHHARBOR_WATCHDOG_DIR="\$BASE/watchdog" \\
            MESHHARBOR_WATCHDOG_RUN_DIR="/var/run/meshharbor-watchdog" \\
            "\$BASE/rollback-watchdog.sh" boot-recover >/dev/null 2>&1 || true
    fi
    start
}
WDEOF
    chmod 755 "${_iwpi_dst}.new"
    mv -f "${_iwpi_dst}.new" "$_iwpi_dst"
}

if [ -x "$BASE/rollback-watchdog.sh" ]; then
    if [ -f "$PKG_DIR/meshharbor-watchdog.init" ]; then
        patch_base_path "$PKG_DIR/meshharbor-watchdog.init" "$BASE/.meshharbor-watchdog.init.new"
        chmod 755 "$BASE/.meshharbor-watchdog.init.new"
        mv -f "$BASE/.meshharbor-watchdog.init.new" "$BASE/meshharbor-watchdog.init"
    else
        install_watchdog_procd_init "$BASE/meshharbor-watchdog.init"
    fi
fi

chmod 700 "$BASE/boot.sh" "$BASE/mh" "$BASE/uninstall.sh"
[ -f "$BASE/rollback-watchdog.sh" ] && chmod 700 "$BASE/rollback-watchdog.sh"
chmod 755 "$BASE/meshharbord.init"
[ -f "$BASE/meshharbor-watchdog.init" ] && chmod 755 "$BASE/meshharbor-watchdog.init"
(cd "$BASE" && sha256sum -c program.sha256 >/dev/null 2>&1) || die "flash verification failed after writing $BASE/meshharbord.xz"

# Convenient `mh` symlink when /usr/bin is writable (standard OpenWrt).
if [ -w /usr/bin ] && [ ! -e /usr/bin/mh ]; then
    ln -sf "$BASE/mh" /usr/bin/mh 2>/dev/null || true
fi

# ─── Register boot autostart (layout-aware, fw3 + fw4 compatible) ─────────────
if [ "$RESOLVED_LAYOUT" = "data" ]; then
    if command -v uci >/dev/null 2>&1; then
        uci -q batch <<U
set firewall.meshharbor=include
set firewall.meshharbor.type='script'
set firewall.meshharbor.path='${BASE}/boot.sh'
set firewall.meshharbor.reload='1'
set firewall.meshharbor.enabled='1'
commit firewall
U
    fi
    # On fw4 (OpenWrt 22.03+), firewall script includes may not run on boot;
    # also add an idempotent hook to /etc/rc.local if present and writable.
    if [ -x /sbin/fw4 ] && [ -w /etc/rc.local ]; then
        if ! grep -q "meshharbor/boot.sh" /etc/rc.local 2>/dev/null; then
            if grep -q '^exit 0' /etc/rc.local 2>/dev/null; then
                sed -i "s|^exit 0|${BASE}/boot.sh\nexit 0|" /etc/rc.local 2>/dev/null || true
            else
                printf '%s/boot.sh\n' "$BASE" >> /etc/rc.local 2>/dev/null || true
            fi
        fi
    fi
else
    # Standard OpenWrt/ImmortalWrt with persistent /etc/init.d:
    # Make procd start_service invoke boot-unpack automatically before launching meshharbord!
    cat > /etc/init.d/meshharbord <<INITEOF
#!/bin/sh /etc/rc.common
START=99
USE_PROCD=1

BASE=${BASE}
RUN=${RUN_DIR}

ensure_unpacked() {
    [ -e "\$BASE/disabled" ] && return 1
    umask 077
    mkdir -p "\$RUN/home" "\$RUN/overlay" "\$BASE/vpn"
    if [ ! -L "\$BASE/overlay" ]; then
        rm -rf "\$BASE/overlay"
        ln -s "\$RUN/overlay" "\$BASE/overlay"
    fi
    _base_free_kb="\$(df -k "\$BASE" 2>/dev/null | awk 'NR==2{print \$4}')"
    case "\$_base_free_kb" in
        ''|*[!0-9]*) _base_free_kb=0 ;;
    esac
    _tmp_free_kb="\$(df -k /tmp 2>/dev/null | awk 'NR==2{print \$4}')"
    case "\$_tmp_free_kb" in
        ''|*[!0-9]*) _tmp_free_kb=0 ;;
    esac
    if [ "\$_base_free_kb" -lt 163840 ] && [ "\$_tmp_free_kb" -ge 163840 ] && mkdir -p "\$RUN/vpn/cores" "\$RUN/vpn/mihomo-home" 2>/dev/null; then
        for _vdir in cores mihomo-home; do
            if [ ! -e "\$BASE/vpn/\$_vdir" ] && [ ! -L "\$BASE/vpn/\$_vdir" ]; then
                ln -s "\$RUN/vpn/\$_vdir" "\$BASE/vpn/\$_vdir"
            fi
        done
    fi
    if [ ! -x "\$RUN/meshharbord" ]; then
        (cd "\$BASE" && sha256sum -c program.sha256 >/dev/null 2>&1) || return 1
        ${UNXZ_CMD} "\$BASE/meshharbord.xz" > "\$RUN/meshharbord.new" &&
            chmod 700 "\$RUN/meshharbord.new" &&
            mv -f "\$RUN/meshharbord.new" "\$RUN/meshharbord" || return 1
    fi
}

start_service() {
    [ -s "\$BASE/config.toml" ] || return 0
    if [ -x "\$BASE/rollback-watchdog.sh" ]; then
        MESHHARBOR_WATCHDOG_DIR="\$BASE/watchdog" "\$BASE/rollback-watchdog.sh" boot-recover >/dev/null 2>&1 || true
    fi
    ensure_unpacked || return 1
    procd_open_instance
    procd_set_param command /bin/sh -c \\
        "echo 700 >/proc/self/oom_score_adj; exec \$RUN/meshharbord --config \$BASE/config.toml run"
    procd_set_param env HOME="\$RUN/home" RUST_LOG="meshharbord=info,warn" MESHHARBORD_PROCD="1"
    procd_set_param limits nofile="65535 65535"
    procd_set_param respawn 3600 10 0
    procd_set_param term_timeout 15
    procd_set_param file "\$BASE/config.toml"
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}

reload_service() {
    stop
    start
}

service_triggers() {
    procd_add_reload_trigger "network"
}

stop_service() {
    if [ -x "\$RUN/gateway-cleanup.sh" ]; then
        "\$RUN/gateway-cleanup.sh" >/dev/null 2>&1 || true
    fi
}
INITEOF
    chmod 755 /etc/init.d/meshharbord
    /etc/init.d/meshharbord enable 2>/dev/null || true
    if [ -x "$BASE/rollback-watchdog.sh" ] && [ -f "$BASE/meshharbor-watchdog.init" ]; then
        cp "$BASE/meshharbor-watchdog.init" /etc/init.d/meshharbor-watchdog
        chmod 755 /etc/init.d/meshharbor-watchdog
        /etc/init.d/meshharbor-watchdog enable 2>/dev/null || true
    fi
fi

# Unpack binary into RAM right now so we can enroll/start immediately.
mkdir -p "$RUN_DIR/home" "$RUN_DIR/overlay" "$BASE/vpn"
if [ ! -L "$BASE/overlay" ]; then
    rm -rf "$BASE/overlay"
    ln -s "$RUN_DIR/overlay" "$BASE/overlay"
fi
_base_free_kb="$(df -k "$BASE" 2>/dev/null | awk 'NR==2{print $4}')"
case "$_base_free_kb" in
    ''|*[!0-9]*) _base_free_kb=0 ;;
esac
_tmp_free_kb="$(df -k /tmp 2>/dev/null | awk 'NR==2{print $4}')"
case "$_tmp_free_kb" in
    ''|*[!0-9]*) _tmp_free_kb=0 ;;
esac
if [ "$_base_free_kb" -lt 163840 ] && [ "$_tmp_free_kb" -ge 163840 ] && mkdir -p "$RUN_DIR/vpn/cores" "$RUN_DIR/vpn/mihomo-home" 2>/dev/null; then
    for _vdir in cores mihomo-home; do
        if [ ! -e "$BASE/vpn/$_vdir" ] && [ ! -L "$BASE/vpn/$_vdir" ]; then
            ln -s "$RUN_DIR/vpn/$_vdir" "$BASE/vpn/$_vdir"
        fi
    done
fi
$UNXZ_CMD "$BASE/meshharbord.xz" > "$RUN_DIR/meshharbord.new" || die "failed to decompress meshharbord.xz into $RUN_DIR"
chmod 700 "$RUN_DIR/meshharbord.new"
mv -f "$RUN_DIR/meshharbord.new" "$RUN_DIR/meshharbord"
if [ "$RESOLVED_LAYOUT" = "data" ]; then
    cp "$BASE/meshharbord.init" /etc/init.d/meshharbord
    chmod 755 /etc/init.d/meshharbord
    if [ -x "$BASE/rollback-watchdog.sh" ] && [ -f "$BASE/meshharbor-watchdog.init" ]; then
        cp "$BASE/meshharbor-watchdog.init" /etc/init.d/meshharbor-watchdog
        chmod 755 /etc/init.d/meshharbor-watchdog
    fi
fi

NEW_VER="$("$RUN_DIR/meshharbord" --version 2>/dev/null || echo "$RESOLVED_TAG")"
say "installed ${NEW_VER} into ${BASE} (layout=${RESOLVED_LAYOUT})"

# ─── Helper: idempotently ensure top-level TOML key (never overwrites user edits) ─
ensure_toml_top_key() {
    cfg="$1"
    key="$2"
    val="$3"
    [ -f "$cfg" ] || return 0
    if grep -q "^[[:space:]]*${key}[[:space:]]*=" "$cfg" 2>/dev/null; then
        return 0
    fi
    # Prepend at top of config.toml so it is guaranteed top-level (before any [table]).
    {
        printf '%s = %s\n' "$key" "$val"
        cat "$cfg"
    } > "${cfg}.new"
    chmod 600 "${cfg}.new"
    mv -f "${cfg}.new" "$cfg"
}

# ─── Enroll (fresh) or upgrade (existing config.toml) ─────────────────────────
CFG="$BASE/config.toml"

if [ -s "$CFG" ] && [ -z "$TOKEN" ]; then
    say "existing enrollment found at $CFG — keeping identity & settings (in-place upgrade)"
    ensure_toml_top_key "$CFG" "auto_update" "false"
elif [ -n "$TOKEN" ]; then
    if [ -s "$CFG" ] && [ "$REPLACE" != "1" ]; then
        warn "$CFG already exists; pass --replace to re-bind identity (keeping existing config and restarting)"
    else
        if [ -z "$NAME" ]; then
            NAME="$(uci -q get system.@system[0].hostname 2>/dev/null || uname -n 2>/dev/null || echo openwrt-router)"
        fi
        say "enrolling router '${NAME}' against ${SERVER} ..."
        REPLACE_FLAG=""
        [ "$REPLACE" = "1" ] && REPLACE_FLAG="--replace"
        # Pass token on stdin so it never appears in ps/argv.
        printf '%s\n' "$TOKEN" | HOME="$RUN_DIR/home" "$RUN_DIR/meshharbord" \
            --config "$CFG" \
            enroll --server "$SERVER" --token - --name "$NAME" --overlay $REPLACE_FLAG \
            || die "enrollment failed"
        chmod 600 "$CFG"
        ensure_toml_top_key "$CFG" "auto_update" "false"
        if [ "$NET_MODE" = "userspace" ]; then
            ensure_toml_top_key "$CFG" "netstack_socks_port" "$SOCKS_PORT"
        fi
        [ "$ENABLE_SSH" = "1" ]  && ensure_toml_top_key "$CFG" "ssh_enabled" "true"
        [ "$ENABLE_EXEC" = "1" ] && ensure_toml_top_key "$CFG" "exec_enabled" "true"
    fi
elif [ "$NO_ENROLL" = "1" ]; then
    say "--no-enroll specified; files staged in $BASE. Enroll later with:"
    printf '  printf "%%s\\n" "<TOKEN>" | HOME=%s/home %s/meshharbord --config %s enroll --server %s --token - --name "<NAME>" --overlay\n' \
        "$RUN_DIR" "$RUN_DIR" "$CFG" "$SERVER"
    exit 0
else
    say "binary installed, but no --token was provided and $CFG does not exist yet."
    say "to finish enrollment and start the router daemon, re-run with --token:"
    printf '  curl -fsSL %s/api/setup/install-router.sh | sh -s -- --token "<ENROLL_JWT>" --name "%s"\n' \
        "$SERVER" "$(uci -q get system.@system[0].hostname 2>/dev/null || uname -n 2>/dev/null || echo openwrt-router)"
    exit 0
fi

# ─── Start service & verify ───────────────────────────────────────────────────
sync
if [ -x /etc/init.d/meshharbor-watchdog ]; then
    /etc/init.d/meshharbor-watchdog restart >/dev/null 2>&1 || /etc/init.d/meshharbor-watchdog start >/dev/null 2>&1 || warn "failed to start independent /etc/init.d/meshharbor-watchdog"
fi
/etc/init.d/meshharbord start || die "failed to start /etc/init.d/meshharbord"

i=0
while [ "$i" -lt 10 ]; do
    if pidof meshharbord >/dev/null 2>&1; then
        break
    fi
    sleep 1
    i=$((i + 1))
done

if pidof meshharbord >/dev/null 2>&1; then
    say "meshharbord is running (pid $(pidof meshharbord)). Status:"
    "$BASE/mh" status 2>/dev/null || true
    say "done! Manage anytime with: ${BASE}/mh status | ${BASE}/mh peers"
else
    die "meshharbord did not stay running; inspect logs with: logread | grep meshharbor"
fi
