#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
# Copyright (C) 2026 G ROX EOOD
#
# MeshHarbor 8.0.0 — Independent OpenWrt / Linux Router Rollback Watchdog
#
# Runtime requirements (OpenWrt / BusyBox / Linux):
#   - POSIX /bin/sh (BusyBox ash, dash, bash)
#   - `date +%s` returning Unix epoch seconds (supported by BusyBox date & GNU coreutils;
#     explicitly validated at runtime before any arithmetic)
#   - Standard BusyBox/POSIX utilities: awk, sed, grep, mkdir, mv, rm, cp, sync, sleep, kill
#   - Optional `flock` for kernel-reaped transaction serialization (automatically falls back
#     to an atomic `mkdir` mutex with stale-PID recovery when `flock` is absent)
#
# Architectural guarantees:
# - Runs OUTSIDE `meshharbord` (supervised by OpenWrt `procd` `/etc/init.d/meshharbor-watchdog`)
#   so it survives daemon crashes, OOM kills, and power loss.
# - Publishes immutable, synchronized versioned LKG snapshot generations under
#   `${STATE_DIR}/snapshots/gen-<epoch>-<seq>/` and never deletes the previous LKG before the
#   new generation is verified complete.
# - Symmetrically captures, restores, and verifies EVERY MeshHarbor-owned component:
#     * nftables (`fw4`): `inet meshharbor_vpn`, `ip meshharbor_vpn`, `inet meshharbor_lan`
#     * iptables & ip6tables custom chains (captured BEFORE flush; never deletes untracked chains)
#     * IPv4 AND IPv6 policy rules & route table `162`
#     * MeshHarbor-owned UCI `dhcp` keys and `${DNSMASQ_DIR}/meshharbor*.conf`
# - Aggregates ALL restore and verification errors and RETAINS `$ARM_FILE` on any failure so
#   reboot (`boot-recover`) or the `procd` supervisor (`supervise`) retries recovery.
# - Serializes `snapshot`, `arm`, `confirm`, `rollback`, `boot-recover`, and `check-deadline`
#   through ONE shared transaction lock with atomic state transitions so `confirm` cleanly wins
#   over any racing deadline timer.
# - ZERO interference with live ShellCrash / `CrashCore`: NEVER touches ShellCrash/CrashCore
#   tables, chains, routes, DNS configs, processes, or `/tmp/ShellCrash/config.yaml`.

set -eu

STATE_DIR="${MESHHARBOR_WATCHDOG_DIR:-/etc/meshharbor/watchdog}"
RUN_DIR="${MESHHARBOR_WATCHDOG_RUN_DIR:-/var/run/meshharbor-watchdog}"
DNSMASQ_DIR="${MESHHARBOR_DNSMASQ_DIR:-/etc/dnsmasq.d}"
SNAPSHOTS_DIR="${STATE_DIR}/snapshots"
LKG_LINK="${STATE_DIR}/lkg"
LKG_CURRENT_FILE="${STATE_DIR}/lkg.current"
ARM_FILE="${STATE_DIR}/armed.state"
PID_FILE="${RUN_DIR}/watchdog.pid"
BOOT_SENTINEL="${RUN_DIR}/boot-recovered"
LOCK_FILE="${RUN_DIR}/tx.lock"
LOCK_DIR="${RUN_DIR}/tx.lock.d"

DEFAULT_TIMEOUT_SECS=60
MIN_TIMEOUT_SECS=10
MAX_TIMEOUT_SECS=600
KEEP_GENERATIONS=3
SUPERVISE_POLL_SECS="${MESHHARBOR_WATCHDOG_POLL_SECS:-2}"

MH_FWMARK="0x162"
MH_MANAGED_FWMARKS="0x162 0x163 0x164"
MH_ROUTE_TABLE="162"
MH_NFT_TABLES="inet:meshharbor_vpn ip:meshharbor_vpn inet:meshharbor_lan"
MH_IPT_CHAINS="nat:MESHHARBOR_VPN_REDIR mangle:MESHHARBOR_VPN_TPROXY nat:mh_vpn_tcp nat:mh_vpn_dns mangle:mh_vpn_udp"

LOCK_MODE=""
RESTORE_ERRORS=0
RESTORE_ERROR_SUMMARY=""

log_msg() {
    if command -v logger >/dev/null 2>&1; then
        logger -t meshharbor-watchdog "$*" 2>/dev/null || true
    fi
    printf '%s [meshharbor-watchdog] %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || echo 'now')" "$*" >&2
}

# Pure POSIX decimal unsigned integer normalizer (no bash `10#` extension).
# Rejects empty strings or non-digits and strips leading zeros so values like
# `010` or `08` are never misinterpreted as octal in `$((...))`.
normalize_uint() {
    _nu_raw="$1"
    case "$_nu_raw" in
        ''|*[!0-9]*)
            return 1
            ;;
    esac
    _nu_stripped="${_nu_raw#"${_nu_raw%%[!0]*}"}"
    if [ -z "$_nu_stripped" ]; then
        printf '0\n'
    else
        printf '%s\n' "$_nu_stripped"
    fi
}

now_epoch() {
    _ne_raw="$(date +%s 2>/dev/null || true)"
    _ne_norm="$(normalize_uint "$_ne_raw" 2>/dev/null || true)"
    if [ -z "$_ne_norm" ]; then
        log_msg "ERROR: date +%s is unavailable or non-numeric (requires BusyBox/GNU date +%s)"
        exit 1
    fi
    printf '%s\n' "$_ne_norm"
}

ensure_dirs() {
    mkdir -p "$STATE_DIR" "$SNAPSHOTS_DIR" "$RUN_DIR"
    chmod 700 "$STATE_DIR" 2>/dev/null || true
    chmod 700 "$RUN_DIR" 2>/dev/null || true
}

# ─── Shared transaction lock (flock with atomic mkdir fallback) ───────────────

acquire_tx_lock() {
    ensure_dirs
    if command -v flock >/dev/null 2>&1; then
        exec 9>"$LOCK_FILE"
        flock 9
        LOCK_MODE="flock"
        return 0
    fi

    _atl_tries=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        if [ -f "${LOCK_DIR}/pid" ]; then
            _atl_owner="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
            if [ -n "$_atl_owner" ] && ! kill -0 "$_atl_owner" 2>/dev/null; then
                rm -rf "$LOCK_DIR" 2>/dev/null || true
                continue
            fi
        fi
        _atl_tries=$((_atl_tries + 1))
        if [ "$_atl_tries" -ge 30 ]; then
            log_msg "ERROR: timed out waiting for transaction lock ${LOCK_DIR}"
            exit 1
        fi
        sleep 1
    done
    printf '%s\n' "$$" >"${LOCK_DIR}/pid"
    LOCK_MODE="mkdir"
}

release_tx_lock() {
    if [ "$LOCK_MODE" = "flock" ]; then
        exec 9>&- 2>/dev/null || true
    elif [ "$LOCK_MODE" = "mkdir" ]; then
        rm -rf "$LOCK_DIR" 2>/dev/null || true
    fi
    LOCK_MODE=""
}

trap 'release_tx_lock' EXIT INT TERM

# ─── Armed state helpers ──────────────────────────────────────────────────────

read_arm_field() {
    _raf_key="$1"
    if [ ! -f "$ARM_FILE" ]; then
        return 0
    fi
    sed -n "s/^${_raf_key}=//p" "$ARM_FILE" 2>/dev/null | head -n 1 || true
}

write_arm_state_atomic() {
    _was_tx="$1"
    _was_gen="$2"
    _was_armed_at="$3"
    _was_deadline="$4"
    _was_timeout="$5"
    _was_attempts="$6"
    _was_err="$7"
    _was_tmp="${ARM_FILE}.tmp.$$"
    # Sanitize single-line error field so `sed` field reads stay exact.
    _was_clean_err="$(printf '%s' "$_was_err" | tr '\r\n' '  ')"
    {
        printf 'TX_ID=%s\n' "$_was_tx"
        printf 'GEN_ID=%s\n' "$_was_gen"
        printf 'ARMED_AT=%s\n' "$_was_armed_at"
        printf 'DEADLINE=%s\n' "$_was_deadline"
        printf 'TIMEOUT_SECS=%s\n' "$_was_timeout"
        printf 'ROLLBACK_ATTEMPTS=%s\n' "$_was_attempts"
        printf 'LAST_ROLLBACK_ERROR=%s\n' "$_was_clean_err"
    } >"$_was_tmp"
    chmod 600 "$_was_tmp" 2>/dev/null || true
    mv -f "$_was_tmp" "$ARM_FILE"
    sync 2>/dev/null || true
}

stop_existing_timer() {
    if [ -f "$PID_FILE" ]; then
        _set_pid="$(cat "$PID_FILE" 2>/dev/null || true)"
        case "$_set_pid" in
            ''|*[!0-9]*) _set_pid="" ;;
        esac
        if [ -n "$_set_pid" ] && [ "$_set_pid" != "$$" ] && kill -0 "$_set_pid" 2>/dev/null; then
            kill "$_set_pid" 2>/dev/null || true
        fi
        rm -f "$PID_FILE"
    fi
}

# ─── Snapshot generation verification & pointer helpers ──────────────────────

verify_generation_dir() {
    _vgd_dir="$1"
    [ -d "$_vgd_dir" ] || return 1
    [ -f "${_vgd_dir}/COMPLETE" ] || return 1
    [ -f "${_vgd_dir}/MANIFEST" ] || return 1
    _vgd_gid="$(sed -n 's/^GEN_ID=//p' "${_vgd_dir}/MANIFEST" 2>/dev/null | head -n 1 || true)"
    [ -n "$_vgd_gid" ] || return 1
    # Verify every tracked state marker declared in MANIFEST exists.
    _vgd_nft_flag="$(sed -n 's/^CAPTURED_NFT=//p' "${_vgd_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    if [ "$_vgd_nft_flag" = "1" ]; then
        for _vgd_spec in $MH_NFT_TABLES; do
            _vgd_fam="${_vgd_spec%%:*}"
            _vgd_tbl="${_vgd_spec#*:}"
            [ -f "${_vgd_dir}/nft_${_vgd_fam}_${_vgd_tbl}.state" ] || return 1
        done
    fi
    return 0
}

resolve_verified_lkg_id() {
    if [ -f "$LKG_CURRENT_FILE" ]; then
        _rvl_id="$(head -n 1 "$LKG_CURRENT_FILE" 2>/dev/null || true)"
        if [ -n "$_rvl_id" ] && verify_generation_dir "${SNAPSHOTS_DIR}/${_rvl_id}"; then
            printf '%s\n' "$_rvl_id"
            return 0
        fi
    fi
    # Fallback: pick newest complete verified generation directory.
    _rvl_best=""
    for _rvl_cand in "${SNAPSHOTS_DIR}"/gen-*; do
        [ -d "$_rvl_cand" ] || continue
        if verify_generation_dir "$_rvl_cand"; then
            _rvl_best="$(basename "$_rvl_cand")"
        fi
    done
    if [ -n "$_rvl_best" ]; then
        printf '%s\n' "$_rvl_best"
        return 0
    fi
    return 1
}

prune_old_generations() {
    _pog_keep_current="$1"
    _pog_keep_armed="$2"
    _pog_count=0
    # List generations newest-first (lexicographic reverse on gen-<epoch>-<seq>).
    _pog_list="$(
        for _pog_d in "${SNAPSHOTS_DIR}"/gen-*; do
            [ -d "$_pog_d" ] || continue
            basename "$_pog_d"
        done | sort -r
    )"
    for _pog_id in $_pog_list; do
        _pog_count=$((_pog_count + 1))
        if [ "$_pog_count" -le "$KEEP_GENERATIONS" ]; then
            continue
        fi
        if [ "$_pog_id" = "$_pog_keep_current" ] || [ "$_pog_id" = "$_pog_keep_armed" ]; then
            continue
        fi
        rm -rf "${SNAPSHOTS_DIR}/${_pog_id}" 2>/dev/null || true
    done
}

# ─── Component capture helpers (MeshHarbor-owned ONLY) ────────────────────────

# Distinguish "table absent" (exit 1) from "nft command failed" (exit 2).
nft_table_exists() {
    _nte_fam="$1"
    _nte_tbl="$2"
    _nte_out="${RUN_DIR}/.nft-tables-check.$$"
    if ! nft list tables "$_nte_fam" >"$_nte_out" 2>/dev/null; then
        rm -f "$_nte_out"
        return 2
    fi
    if awk -v f="$_nte_fam" -v t="$_nte_tbl" '
        $1 == "table" && $2 == f && $3 == t { found = 1 }
        END { exit !found }
    ' "$_nte_out"; then
        rm -f "$_nte_out"
        return 0
    fi
    rm -f "$_nte_out"
    return 1
}

capture_ipt_family() {
    _cif_tool="$1"
    _cif_dir="$2"
    for _cif_spec in $MH_IPT_CHAINS; do
        _cif_tbl="${_cif_spec%%:*}"
        _cif_chn="${_cif_spec#*:}"
        _cif_base="${_cif_dir}/${_cif_tool}_${_cif_tbl}_${_cif_chn}"
        if "$_cif_tool" -t "$_cif_tbl" -S "$_cif_chn" >"${_cif_base}.rules.raw" 2>/dev/null; then
            # Strip the `-N <chain>` declaration line; keep exact rules inside chain.
            grep -v "^-N ${_cif_chn}$" "${_cif_base}.rules.raw" >"${_cif_base}.rules" || true
            rm -f "${_cif_base}.rules.raw"
            # Capture exact PREROUTING jumps targeting this chain.
            "$_cif_tool" -t "$_cif_tbl" -S PREROUTING 2>/dev/null \
                | grep -E -- "-j[[:space:]]+${_cif_chn}([[:space:]]|$)" >"${_cif_base}.jumps" || true
            printf 'present\n' >"${_cif_base}.state"
        else
            rm -f "${_cif_base}.rules.raw" "${_cif_base}.rules" "${_cif_base}.jumps"
            printf 'absent\n' >"${_cif_base}.state"
        fi
    done
}

capture_ip_policy_family() {
    _cipf_af="$1"
    _cipf_dir="$2"
    _cipf_raw="${_cipf_dir}/ip${_cipf_af}_rules_raw.txt"
    _cipf_specs="${_cipf_dir}/ip${_cipf_af}_mh_rule_specs.txt"
    _cipf_routes="${_cipf_dir}/ip${_cipf_af}_route_table.txt"

    if ! ip "-${_cipf_af}" rule show >"$_cipf_raw" 2>/dev/null; then
        rm -f "$_cipf_raw"
        return 1
    fi

    # Extract ONLY rules referencing MeshHarbor's managed route table or fwmarks.
    awk -v tbl="$MH_ROUTE_TABLE" '
        {
            line = $0
            sub(/^[[:space:]]*[0-9]+:[[:space:]]*/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "") next
            is_mh = 0
            if (line ~ ("lookup[[:space:]]+" tbl "([[:space:]]|$)")) is_mh = 1
            if (line ~ /fwmark[[:space:]]+0x16[234](\/|([[:space:]]|$))/) is_mh = 1
            if (is_mh) print line
        }
    ' "$_cipf_raw" >"$_cipf_specs"

    # Empty route table may return non-zero on some iproute2 builds ("Dump terminated" /
    # "does not exist"); capture stderr separately so real binary errors are not masked.
    _cipf_rerr="${_cipf_dir}/ip${_cipf_af}_route.err"
    if ! ip "-${_cipf_af}" route show table "$MH_ROUTE_TABLE" >"$_cipf_routes" 2>"$_cipf_rerr"; then
        if grep -qiE 'does not exist|not found|empty' "$_cipf_rerr" 2>/dev/null || [ ! -s "$_cipf_rerr" ]; then
            : >"$_cipf_routes"
        else
            rm -f "$_cipf_rerr"
            return 1
        fi
    fi
    rm -f "$_cipf_rerr"
    return 0
}

capture_dns_state() {
    _cds_dir="$1"
    _cds_uci_ok=0
    if command -v uci >/dev/null 2>&1; then
        _cds_uci_out="${_cds_dir}/uci_dhcp_meshharbor.txt"
        if uci show dhcp >"${_cds_dir}/uci_dhcp_all.tmp" 2>/dev/null; then
            grep -E '^dhcp\.[^=]*meshharbor' "${_cds_dir}/uci_dhcp_all.tmp" | sort >"$_cds_uci_out" || true
            rm -f "${_cds_dir}/uci_dhcp_all.tmp"
            printf '1\n' >"${_cds_dir}/uci_dhcp.captured"
            _cds_uci_ok=1
        else
            rm -f "${_cds_dir}/uci_dhcp_all.tmp"
            return 1
        fi
    fi

    mkdir -p "${_cds_dir}/dnsmasq"
    : >"${_cds_dir}/dnsmasq_files.txt"
    if [ -d "$DNSMASQ_DIR" ]; then
        for _cds_f in "${DNSMASQ_DIR}"/meshharbor*.conf; do
            [ -f "$_cds_f" ] || continue
            _cds_bn="$(basename "$_cds_f")"
            cp "$_cds_f" "${_cds_dir}/dnsmasq/${_cds_bn}" || return 1
            printf '%s\n' "$_cds_bn" >>"${_cds_dir}/dnsmasq_files.txt"
        done
        sort -o "${_cds_dir}/dnsmasq_files.txt" "${_cds_dir}/dnsmasq_files.txt" 2>/dev/null || true
    fi
    printf '%s\n' "$_cds_uci_ok" >"${_cds_dir}/dns_uci_captured.flag"
    return 0
}

capture_snapshot_unlocked() {
    ensure_dirs
    _csu_ts="$(now_epoch)"
    _csu_seq=1
    while [ -e "${SNAPSHOTS_DIR}/gen-${_csu_ts}-${_csu_seq}" ]; do
        _csu_seq=$((_csu_seq + 1))
    done
    _csu_gen_id="gen-${_csu_ts}-${_csu_seq}"
    _csu_stage="${SNAPSHOTS_DIR}/.staging-${_csu_gen_id}-$$"
    _csu_final="${SNAPSHOTS_DIR}/${_csu_gen_id}"

    rm -rf "$_csu_stage"
    mkdir -p "$_csu_stage"
    chmod 700 "$_csu_stage" 2>/dev/null || true

    _csu_has_nft=0
    _csu_has_ipt4=0
    _csu_has_ipt6=0
    _csu_has_ip4=0
    _csu_has_ip6=0
    _csu_has_uci=0

    # 1. nftables (fw4)
    if command -v nft >/dev/null 2>&1; then
        _csu_has_nft=1
        for _csu_spec in $MH_NFT_TABLES; do
            _csu_fam="${_csu_spec%%:*}"
            _csu_tbl="${_csu_spec#*:}"
            _csu_nf="${_csu_stage}/nft_${_csu_fam}_${_csu_tbl}.nft"
            _csu_sf="${_csu_stage}/nft_${_csu_fam}_${_csu_tbl}.state"
            _csu_rc=0
            nft_table_exists "$_csu_fam" "$_csu_tbl" || _csu_rc=$?
            if [ "$_csu_rc" -eq 2 ]; then
                rm -rf "$_csu_stage"
                log_msg "ERROR: nft list tables ${_csu_fam} failed while capturing snapshot"
                return 1
            elif [ "$_csu_rc" -eq 0 ]; then
                if ! nft list table "$_csu_fam" "$_csu_tbl" >"$_csu_nf" 2>/dev/null || [ ! -s "$_csu_nf" ]; then
                    rm -rf "$_csu_stage"
                    log_msg "ERROR: failed to capture nft table ${_csu_fam} ${_csu_tbl}"
                    return 1
                fi
                printf 'present\n' >"$_csu_sf"
            else
                printf 'absent\n' >"$_csu_sf"
            fi
        done
    fi

    # 2. iptables & ip6tables custom chains (captured BEFORE any mutation/flush!)
    if command -v iptables >/dev/null 2>&1; then
        _csu_has_ipt4=1
        capture_ipt_family iptables "$_csu_stage"
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        _csu_has_ipt6=1
        capture_ipt_family ip6tables "$_csu_stage"
    fi

    # 3. IPv4 AND IPv6 policy rules + route table 162
    if command -v ip >/dev/null 2>&1; then
        if ! capture_ip_policy_family 4 "$_csu_stage"; then
            rm -rf "$_csu_stage"
            log_msg "ERROR: failed to capture IPv4 policy routing state"
            return 1
        fi
        _csu_has_ip4=1
        if capture_ip_policy_family 6 "$_csu_stage"; then
            _csu_has_ip6=1
        else
            # IPv6 may be compiled out of kernel; distinguish disabled vs error.
            if [ ! -e /proc/net/if_inet6 ]; then
                _csu_has_ip6=0
            else
                rm -rf "$_csu_stage"
                log_msg "ERROR: failed to capture IPv6 policy routing state"
                return 1
            fi
        fi
    fi

    # 4. MeshHarbor-owned DNS state (UCI dhcp + dnsmasq.d/meshharbor*.conf)
    if ! capture_dns_state "$_csu_stage"; then
        rm -rf "$_csu_stage"
        log_msg "ERROR: failed to capture MeshHarbor DNS state"
        return 1
    fi
    _csu_has_uci="$(cat "${_csu_stage}/dns_uci_captured.flag" 2>/dev/null || echo 0)"

    # 5. Write MANIFEST + COMPLETE marker, fsync, and publish atomically.
    {
        printf 'VERSION=2\n'
        printf 'GEN_ID=%s\n' "$_csu_gen_id"
        printf 'CAPTURED_AT=%s\n' "$_csu_ts"
        printf 'CAPTURED_NFT=%s\n' "$_csu_has_nft"
        printf 'CAPTURED_IPT4=%s\n' "$_csu_has_ipt4"
        printf 'CAPTURED_IPT6=%s\n' "$_csu_has_ipt6"
        printf 'CAPTURED_IP4=%s\n' "$_csu_has_ip4"
        printf 'CAPTURED_IP6=%s\n' "$_csu_has_ip6"
        printf 'CAPTURED_UCI_DHCP=%s\n' "$_csu_has_uci"
    } >"${_csu_stage}/MANIFEST"
    printf '%s\n' "$_csu_ts" >"${_csu_stage}/captured_at.epoch"
    printf '1\n' >"${_csu_stage}/COMPLETE"
    sync 2>/dev/null || true

    # Publish immutable generation directory without deleting previous LKG.
    mv "$_csu_stage" "$_csu_final"
    sync 2>/dev/null || true

    if ! verify_generation_dir "$_csu_final"; then
        rm -rf "$_csu_final" 2>/dev/null || true
        log_msg "ERROR: newly staged generation ${_csu_gen_id} failed self-verification"
        return 1
    fi

    # Atomically update LKG pointer file & compatibility symlink.
    _csu_ptr_tmp="${LKG_CURRENT_FILE}.tmp.$$"
    printf '%s\n' "$_csu_gen_id" >"$_csu_ptr_tmp"
    mv -f "$_csu_ptr_tmp" "$LKG_CURRENT_FILE"

    # Migrate legacy pre-8.0.0 real directory `${STATE_DIR}/lkg` safely only AFTER
    # the new verified generation is safely on disk.
    if [ -d "$LKG_LINK" ] && [ ! -L "$LKG_LINK" ]; then
        rm -rf "${LKG_LINK}.legacy.$$" 2>/dev/null || true
        mv "$LKG_LINK" "${LKG_LINK}.legacy.$$" 2>/dev/null || true
        rm -rf "${LKG_LINK}.legacy.$$" 2>/dev/null || true
    fi
    _csu_link_tmp="${STATE_DIR}/.lkg.link.$$"
    rm -f "$_csu_link_tmp"
    ln -s "snapshots/${_csu_gen_id}" "$_csu_link_tmp"
    mv -f "$_csu_link_tmp" "$LKG_LINK"
    sync 2>/dev/null || true

    _csu_armed_gen="$(read_arm_field GEN_ID)"
    prune_old_generations "$_csu_gen_id" "$_csu_armed_gen"

    CAPTURED_GEN_ID="$_csu_gen_id"
    log_msg "captured verified LKG generation ${_csu_gen_id} in ${_csu_final}"
    return 0
}

# ─── Symmetric component restore & post-restore verification ──────────────────

record_restore_error() {
    RESTORE_ERRORS=$((RESTORE_ERRORS + 1))
    if [ -z "$RESTORE_ERROR_SUMMARY" ]; then
        RESTORE_ERROR_SUMMARY="$1"
    else
        RESTORE_ERROR_SUMMARY="${RESTORE_ERROR_SUMMARY}; $1"
    fi
    log_msg "ROLLBACK ERROR: $1"
}

restore_nft_component() {
    _rnc_dir="$1"
    _rnc_cap="$(sed -n 's/^CAPTURED_NFT=//p' "${_rnc_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    [ "$_rnc_cap" = "1" ] || return 0
    if ! command -v nft >/dev/null 2>&1; then
        record_restore_error "nft binary missing during restore"
        return 0
    fi

    for _rnc_spec in $MH_NFT_TABLES; do
        _rnc_fam="${_rnc_spec%%:*}"
        _rnc_tbl="${_rnc_spec#*:}"
        _rnc_sf="${_rnc_dir}/nft_${_rnc_fam}_${_rnc_tbl}.state"
        _rnc_nf="${_rnc_dir}/nft_${_rnc_fam}_${_rnc_tbl}.nft"
        if [ ! -f "$_rnc_sf" ]; then
            record_restore_error "missing nft state marker for ${_rnc_fam} ${_rnc_tbl}"
            continue
        fi
        _rnc_want="$(head -n 1 "$_rnc_sf" 2>/dev/null || true)"
        _rnc_rc=0
        nft_table_exists "$_rnc_fam" "$_rnc_tbl" || _rnc_rc=$?
        if [ "$_rnc_rc" -eq 2 ]; then
            record_restore_error "nft list tables ${_rnc_fam} failed during restore"
            continue
        elif [ "$_rnc_rc" -eq 0 ]; then
            if ! nft delete table "$_rnc_fam" "$_rnc_tbl" 2>/dev/null; then
                record_restore_error "failed to delete nft table ${_rnc_fam} ${_rnc_tbl}"
                continue
            fi
        fi
        if [ "$_rnc_want" = "present" ]; then
            if [ ! -s "$_rnc_nf" ]; then
                record_restore_error "missing nft ruleset file for ${_rnc_fam} ${_rnc_tbl}"
                continue
            fi
            if ! nft -f "$_rnc_nf" 2>/dev/null; then
                record_restore_error "failed to apply nft table ${_rnc_fam} ${_rnc_tbl}"
            fi
        fi
    done
}

verify_nft_component() {
    _vnc_dir="$1"
    _vnc_cap="$(sed -n 's/^CAPTURED_NFT=//p' "${_vnc_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    [ "$_vnc_cap" = "1" ] || return 0
    command -v nft >/dev/null 2>&1 || return 0

    for _vnc_spec in $MH_NFT_TABLES; do
        _vnc_fam="${_vnc_spec%%:*}"
        _vnc_tbl="${_vnc_spec#*:}"
        _vnc_sf="${_vnc_dir}/nft_${_vnc_fam}_${_vnc_tbl}.state"
        [ -f "$_vnc_sf" ] || continue
        _vnc_want="$(head -n 1 "$_vnc_sf" 2>/dev/null || true)"
        _vnc_rc=0
        nft_table_exists "$_vnc_fam" "$_vnc_tbl" || _vnc_rc=$?
        if [ "$_vnc_rc" -eq 2 ]; then
            record_restore_error "verify failed: nft list tables ${_vnc_fam} failed"
        elif [ "$_vnc_want" = "present" ]; then
            if [ "$_vnc_rc" -ne 0 ]; then
                record_restore_error "verify failed: nft table ${_vnc_fam} ${_vnc_tbl} missing after restore"
            fi
        else
            if [ "$_vnc_rc" -eq 0 ]; then
                record_restore_error "verify failed: nft table ${_vnc_fam} ${_vnc_tbl} still present after restore"
            fi
        fi
    done
}

restore_ipt_family() {
    _rif_tool="$1"
    _rif_flag="$2"
    _rif_dir="$3"
    _rif_cap="$(sed -n "s/^${_rif_flag}=//p" "${_rif_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    [ "$_rif_cap" = "1" ] || return 0
    if ! command -v "$_rif_tool" >/dev/null 2>&1; then
        record_restore_error "${_rif_tool} binary missing during restore"
        return 0
    fi

    for _rif_spec in $MH_IPT_CHAINS; do
        _rif_tbl="${_rif_spec%%:*}"
        _rif_chn="${_rif_spec#*:}"
        _rif_base="${_rif_dir}/${_rif_tool}_${_rif_tbl}_${_rif_chn}"
        # CRITICAL: never touch chains not explicitly tracked by this generation!
        if [ ! -f "${_rif_base}.state" ]; then
            continue
        fi
        _rif_want="$(head -n 1 "${_rif_base}.state" 2>/dev/null || true)"

        # Remove current PREROUTING jumps referencing this chain.
        _rif_cur_jumps="$("$_rif_tool" -t "$_rif_tbl" -S PREROUTING 2>/dev/null \
            | grep -E -- "-j[[:space:]]+${_rif_chn}([[:space:]]|$)" || true)"
        if [ -n "$_rif_cur_jumps" ]; then
            _rif_jtmp="${RUN_DIR}/.ipt-jumps.$$"
            printf '%s\n' "$_rif_cur_jumps" >"$_rif_jtmp"
            while IFS= read -r _rif_jline; do
                [ -n "$_rif_jline" ] || continue
                _rif_del="$(printf '%s\n' "$_rif_jline" | sed 's/^-A /-D /')"
                # shellcheck disable=SC2086
                if ! "$_rif_tool" -t "$_rif_tbl" $_rif_del 2>/dev/null; then
                    record_restore_error "${_rif_tool} failed to delete jump in ${_rif_tbl} for ${_rif_chn}"
                fi
            done <"$_rif_jtmp"
            rm -f "$_rif_jtmp"
        fi

        # Flush and delete chain only if it currently exists.
        if "$_rif_tool" -t "$_rif_tbl" -S "$_rif_chn" >/dev/null 2>&1; then
            if ! "$_rif_tool" -t "$_rif_tbl" -F "$_rif_chn" 2>/dev/null; then
                record_restore_error "${_rif_tool} failed to flush ${_rif_tbl}/${_rif_chn}"
            fi
            if ! "$_rif_tool" -t "$_rif_tbl" -X "$_rif_chn" 2>/dev/null; then
                record_restore_error "${_rif_tool} failed to delete ${_rif_tbl}/${_rif_chn}"
            fi
        fi

        if [ "$_rif_want" = "present" ]; then
            if ! "$_rif_tool" -t "$_rif_tbl" -N "$_rif_chn" 2>/dev/null; then
                record_restore_error "${_rif_tool} failed to recreate ${_rif_tbl}/${_rif_chn}"
                continue
            fi
            if [ -f "${_rif_base}.rules" ]; then
                while IFS= read -r _rif_rline; do
                    [ -n "$_rif_rline" ] || continue
                    # shellcheck disable=SC2086
                    if ! "$_rif_tool" -t "$_rif_tbl" $_rif_rline 2>/dev/null; then
                        record_restore_error "${_rif_tool} failed to restore rule in ${_rif_tbl}/${_rif_chn}"
                    fi
                done <"${_rif_base}.rules"
            fi
            if [ -f "${_rif_base}.jumps" ]; then
                while IFS= read -r _rif_jline; do
                    [ -n "$_rif_jline" ] || continue
                    # shellcheck disable=SC2086
                    if ! "$_rif_tool" -t "$_rif_tbl" $_rif_jline 2>/dev/null; then
                        record_restore_error "${_rif_tool} failed to restore jump for ${_rif_tbl}/${_rif_chn}"
                    fi
                done <"${_rif_base}.jumps"
            fi
        fi
    done
}

verify_ipt_family() {
    _vif_tool="$1"
    _vif_flag="$2"
    _vif_dir="$3"
    _vif_cap="$(sed -n "s/^${_vif_flag}=//p" "${_vif_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    [ "$_vif_cap" = "1" ] || return 0
    command -v "$_vif_tool" >/dev/null 2>&1 || return 0

    for _vif_spec in $MH_IPT_CHAINS; do
        _vif_tbl="${_vif_spec%%:*}"
        _vif_chn="${_vif_spec#*:}"
        _vif_base="${_vif_dir}/${_vif_tool}_${_vif_tbl}_${_vif_chn}"
        [ -f "${_vif_base}.state" ] || continue
        _vif_want="$(head -n 1 "${_vif_base}.state" 2>/dev/null || true)"
        if [ "$_vif_want" = "present" ]; then
            if ! "$_vif_tool" -t "$_vif_tbl" -S "$_vif_chn" >/dev/null 2>&1; then
                record_restore_error "verify failed: ${_vif_tool} ${_vif_tbl}/${_vif_chn} missing after restore"
            fi
        else
            if "$_vif_tool" -t "$_vif_tbl" -S "$_vif_chn" >/dev/null 2>&1; then
                record_restore_error "verify failed: ${_vif_tool} ${_vif_tbl}/${_vif_chn} still present after restore"
            fi
        fi
    done
}

restore_ip_policy_family() {
    _ripf_af="$1"
    _ripf_flag="$2"
    _ripf_dir="$3"
    _ripf_cap="$(sed -n "s/^${_ripf_flag}=//p" "${_ripf_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    [ "$_ripf_cap" = "1" ] || return 0
    if ! command -v ip >/dev/null 2>&1; then
        record_restore_error "ip binary missing during IPv${_ripf_af} restore"
        return 0
    fi

    # 1. Remove any current MeshHarbor policy rules for table 162 / managed fwmarks.
    _ripf_raw_rules="${RUN_DIR}/.ip${_ripf_af}-raw-rules.$$"
    _ripf_cur_rules="${RUN_DIR}/.ip${_ripf_af}-cur-rules.$$"
    if ip "-${_ripf_af}" rule show >"$_ripf_raw_rules" 2>/dev/null; then
        awk -v tbl="$MH_ROUTE_TABLE" '
            {
                line = $0
                sub(/^[[:space:]]*[0-9]+:[[:space:]]*/, "", line)
                sub(/[[:space:]]+$/, "", line)
                if (line == "") next
                if (line ~ ("lookup[[:space:]]+" tbl "([[:space:]]|$)") || line ~ /fwmark[[:space:]]+0x16[234](\/|([[:space:]]|$))/) {
                    print line
                }
            }
        ' "$_ripf_raw_rules" >"$_ripf_cur_rules"
        while IFS= read -r _ripf_rline; do
            [ -n "$_ripf_rline" ] || continue
            # shellcheck disable=SC2086
            if ! ip "-${_ripf_af}" rule del $_ripf_rline 2>/dev/null; then
                # Fallback: delete by explicit fwmark/table pair if rule output had extra qualifiers.
                _ripf_deleted=0
                for _ripf_mk in $MH_MANAGED_FWMARKS; do
                    if ip "-${_ripf_af}" rule del fwmark "$_ripf_mk" lookup "$MH_ROUTE_TABLE" 2>/dev/null; then
                        _ripf_deleted=1
                        break
                    fi
                done
                if [ "$_ripf_deleted" = "0" ]; then
                    record_restore_error "ip -${_ripf_af} failed to delete rule: ${_ripf_rline}"
                fi
            fi
        done <"$_ripf_cur_rules"
    else
        record_restore_error "ip -${_ripf_af} rule show failed during restore"
    fi
    rm -f "$_ripf_raw_rules" "$_ripf_cur_rules"

    # 2. Flush MeshHarbor route table 162 if currently populated.
    if [ -n "$(ip "-${_ripf_af}" route show table "$MH_ROUTE_TABLE" 2>/dev/null || true)" ]; then
        if ! ip "-${_ripf_af}" route flush table "$MH_ROUTE_TABLE" 2>/dev/null; then
            record_restore_error "ip -${_ripf_af} route flush table ${MH_ROUTE_TABLE} failed"
        fi
    fi

    # 3. Restore captured routes into table 162.
    _ripf_routes="${_ripf_dir}/ip${_ripf_af}_route_table.txt"
    if [ -s "$_ripf_routes" ]; then
        while IFS= read -r _ripf_rt; do
            [ -n "$_ripf_rt" ] || continue
            # shellcheck disable=SC2086
            if ! ip "-${_ripf_af}" route replace $_ripf_rt table "$MH_ROUTE_TABLE" 2>/dev/null; then
                record_restore_error "ip -${_ripf_af} route replace failed: ${_ripf_rt}"
            fi
        done <"$_ripf_routes"
    fi

    # 4. Restore captured MeshHarbor policy rules.
    _ripf_specs="${_ripf_dir}/ip${_ripf_af}_mh_rule_specs.txt"
    if [ -s "$_ripf_specs" ]; then
        while IFS= read -r _ripf_spec; do
            [ -n "$_ripf_spec" ] || continue
            # shellcheck disable=SC2086
            if ! ip "-${_ripf_af}" rule add $_ripf_spec 2>/dev/null; then
                record_restore_error "ip -${_ripf_af} rule add failed: ${_ripf_spec}"
            fi
        done <"$_ripf_specs"
    fi
}

verify_ip_policy_family() {
    _vipf_af="$1"
    _vipf_flag="$2"
    _vipf_dir="$3"
    _vipf_cap="$(sed -n "s/^${_vipf_flag}=//p" "${_vipf_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    [ "$_vipf_cap" = "1" ] || return 0
    command -v ip >/dev/null 2>&1 || return 0

    _vipf_want_routes="${_vipf_dir}/ip${_vipf_af}_route_table.txt"
    _vipf_cur_routes="$(ip "-${_vipf_af}" route show table "$MH_ROUTE_TABLE" 2>/dev/null || true)"
    if [ -s "$_vipf_want_routes" ]; then
        if [ -z "$_vipf_cur_routes" ]; then
            record_restore_error "verify failed: ip -${_vipf_af} table ${MH_ROUTE_TABLE} empty after restore"
        fi
    else
        if [ -n "$_vipf_cur_routes" ]; then
            record_restore_error "verify failed: ip -${_vipf_af} table ${MH_ROUTE_TABLE} not empty after restore"
        fi
    fi

    _vipf_want_specs="${_vipf_dir}/ip${_vipf_af}_mh_rule_specs.txt"
    _vipf_cur_mh_rules="$(ip "-${_vipf_af}" rule show 2>/dev/null | awk -v tbl="$MH_ROUTE_TABLE" '
        {
            line = $0
            sub(/^[[:space:]]*[0-9]+:[[:space:]]*/, "", line)
            sub(/[[:space:]]+$/, "", line)
            if (line == "") next
            if (line ~ ("lookup[[:space:]]+" tbl "([[:space:]]|$)") || line ~ /fwmark[[:space:]]+0x16[234](\/|([[:space:]]|$))/) {
                print line
            }
        }
    ' || true)"
    if [ -s "$_vipf_want_specs" ]; then
        if [ -z "$_vipf_cur_mh_rules" ]; then
            record_restore_error "verify failed: ip -${_vipf_af} MeshHarbor policy rules missing after restore"
        fi
    else
        if [ -n "$_vipf_cur_mh_rules" ]; then
            record_restore_error "verify failed: stray ip -${_vipf_af} MeshHarbor policy rules remain after restore"
        fi
    fi
}

restore_dns_component() {
    _rdc_dir="$1"
    _rdc_changed=0

    # 1. UCI dhcp MeshHarbor-owned keys ONLY
    _rdc_uci_cap="$(sed -n 's/^CAPTURED_UCI_DHCP=//p' "${_rdc_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    if [ "$_rdc_uci_cap" = "1" ]; then
        if ! command -v uci >/dev/null 2>&1; then
            record_restore_error "uci binary missing during DNS restore"
        else
            _rdc_want_uci="${_rdc_dir}/uci_dhcp_meshharbor.txt"
            _rdc_raw_uci="${RUN_DIR}/.uci-dhcp-raw.$$"
            _rdc_cur_uci="${RUN_DIR}/.uci-dhcp-cur.$$"
            if uci show dhcp >"$_rdc_raw_uci" 2>/dev/null; then
                grep -E '^dhcp\.[^=]*meshharbor' "$_rdc_raw_uci" | sort >"$_rdc_cur_uci" || true
                if ! cmp -s "$_rdc_cur_uci" "$_rdc_want_uci" 2>/dev/null; then
                    _rdc_changed=1
                    # Delete current MeshHarbor dhcp keys/sections first.
                    while IFS= read -r _rdc_line; do
                        [ -n "$_rdc_line" ] || continue
                        _rdc_key="${_rdc_line%%=*}"
                        if ! uci -q delete "$_rdc_key" 2>/dev/null; then
                            # Key may already have been deleted with its parent section.
                            if uci -q get "$_rdc_key" >/dev/null 2>&1; then
                                record_restore_error "uci delete failed for ${_rdc_key}"
                            fi
                        fi
                    done <"$_rdc_cur_uci"

                    # Re-apply captured MeshHarbor dhcp keys (section declarations first, then options).
                    while IFS= read -r _rdc_line; do
                        [ -n "$_rdc_line" ] || continue
                        case "$_rdc_line" in
                            dhcp.*.*=*) continue ;;
                        esac
                        _rdc_key="${_rdc_line%%=*}"
                        _rdc_val="${_rdc_line#*=}"
                        _rdc_val="$(printf '%s' "$_rdc_val" | sed "s/^'//; s/'$//")"
                        if ! uci set "${_rdc_key}=${_rdc_val}" 2>/dev/null; then
                            record_restore_error "uci set failed for section ${_rdc_key}"
                        fi
                    done <"$_rdc_want_uci"

                    while IFS= read -r _rdc_line; do
                        [ -n "$_rdc_line" ] || continue
                        case "$_rdc_line" in
                            dhcp.*.*=*)
                                _rdc_key="${_rdc_line%%=*}"
                                _rdc_val="${_rdc_line#*=}"
                                _rdc_val="$(printf '%s' "$_rdc_val" | sed "s/^'//; s/'$//")"
                                if ! uci set "${_rdc_key}=${_rdc_val}" 2>/dev/null; then
                                    record_restore_error "uci set failed for option ${_rdc_key}"
                                fi
                                ;;
                        esac
                    done <"$_rdc_want_uci"

                    if ! uci commit dhcp 2>/dev/null; then
                        record_restore_error "uci commit dhcp failed"
                    fi
                fi
            else
                record_restore_error "uci show dhcp failed during DNS restore"
            fi
            rm -f "$_rdc_raw_uci" "$_rdc_cur_uci"
        fi
    fi

    # 2. ${DNSMASQ_DIR}/meshharbor*.conf drop-ins ONLY
    if [ -f "${_rdc_dir}/dnsmasq_files.txt" ]; then
        if [ -d "$DNSMASQ_DIR" ]; then
            for _rdc_cur_f in "${DNSMASQ_DIR}"/meshharbor*.conf; do
                [ -f "$_rdc_cur_f" ] || continue
                _rdc_bn="$(basename "$_rdc_cur_f")"
                if ! grep -Fxq "$_rdc_bn" "${_rdc_dir}/dnsmasq_files.txt" 2>/dev/null; then
                    _rdc_changed=1
                    if ! rm -f "$_rdc_cur_f" 2>/dev/null; then
                        record_restore_error "failed to remove stray dnsmasq drop-in ${_rdc_cur_f}"
                    fi
                fi
            done
        fi
        if [ -s "${_rdc_dir}/dnsmasq_files.txt" ]; then
            if ! mkdir -p "$DNSMASQ_DIR" 2>/dev/null; then
                record_restore_error "failed to ensure dnsmasq dir ${DNSMASQ_DIR}"
            else
                while IFS= read -r _rdc_bn; do
                    [ -n "$_rdc_bn" ] || continue
                    _rdc_src="${_rdc_dir}/dnsmasq/${_rdc_bn}"
                    _rdc_dst="${DNSMASQ_DIR}/${_rdc_bn}"
                    if [ ! -f "$_rdc_src" ]; then
                        record_restore_error "missing captured dnsmasq file ${_rdc_bn}"
                        continue
                    fi
                    if [ ! -f "$_rdc_dst" ] || ! cmp -s "$_rdc_src" "$_rdc_dst" 2>/dev/null; then
                        _rdc_changed=1
                        _rdc_tmp="${DNSMASQ_DIR}/.${_rdc_bn}.restore.$$"
                        if cp "$_rdc_src" "$_rdc_tmp" 2>/dev/null && mv -f "$_rdc_tmp" "$_rdc_dst" 2>/dev/null; then
                            :
                        else
                            rm -f "$_rdc_tmp" 2>/dev/null || true
                            record_restore_error "failed to restore dnsmasq file ${_rdc_dst}"
                        fi
                    fi
                done <"${_rdc_dir}/dnsmasq_files.txt"
            fi
        fi
    fi

    # Reload dnsmasq cleanly ONLY if MeshHarbor DNS state actually changed and init script exists.
    # Never touches CrashCore or ShellCrash.
    if [ "$_rdc_changed" = "1" ] && [ -x /etc/init.d/dnsmasq ]; then
        if ! /etc/init.d/dnsmasq reload >/dev/null 2>&1; then
            record_restore_error "dnsmasq reload failed after DNS restore"
        fi
    fi
}

verify_dns_component() {
    _vdc_dir="$1"
    _vdc_uci_cap="$(sed -n 's/^CAPTURED_UCI_DHCP=//p' "${_vdc_dir}/MANIFEST" 2>/dev/null | head -n 1 || echo 0)"
    if [ "$_vdc_uci_cap" = "1" ] && command -v uci >/dev/null 2>&1; then
        _vdc_raw="${RUN_DIR}/.uci-dhcp-verify-raw.$$"
        _vdc_cur="${RUN_DIR}/.uci-dhcp-verify.$$"
        if uci show dhcp >"$_vdc_raw" 2>/dev/null; then
            grep -E '^dhcp\.[^=]*meshharbor' "$_vdc_raw" | sort >"$_vdc_cur" || true
            if ! cmp -s "$_vdc_cur" "${_vdc_dir}/uci_dhcp_meshharbor.txt" 2>/dev/null; then
                record_restore_error "verify failed: UCI dhcp MeshHarbor keys mismatch after restore"
            fi
        else
            record_restore_error "verify failed: uci show dhcp failed"
        fi
        rm -f "$_vdc_raw" "$_vdc_cur"
    fi

    if [ -f "${_vdc_dir}/dnsmasq_files.txt" ]; then
        _vdc_cur_files="${RUN_DIR}/.dnsmasq-verify.$$"
        : >"$_vdc_cur_files"
        if [ -d "$DNSMASQ_DIR" ]; then
            for _vdc_f in "${DNSMASQ_DIR}"/meshharbor*.conf; do
                [ -f "$_vdc_f" ] || continue
                basename "$_vdc_f" >>"$_vdc_cur_files"
            done
            sort -o "$_vdc_cur_files" "$_vdc_cur_files" 2>/dev/null || true
        fi
        if ! cmp -s "$_vdc_cur_files" "${_vdc_dir}/dnsmasq_files.txt" 2>/dev/null; then
            record_restore_error "verify failed: dnsmasq drop-in file set mismatch after restore"
        fi
        rm -f "$_vdc_cur_files"
    fi
}

rollback_unlocked() {
    _ru_reason="$1"
    _ru_expected_tx="${2:-}"

    # If triggered by an automated deadline/timer, re-check inside the transaction lock so
    # `confirm` ALWAYS wins cleanly over a racing timer or supervisor poll.
    if [ -n "$_ru_expected_tx" ]; then
        if [ ! -f "$ARM_FILE" ]; then
            log_msg "rollback skipped (${_ru_reason}): transaction already confirmed/disarmed"
            return 0
        fi
        _ru_live_tx="$(read_arm_field TX_ID)"
        if [ "$_ru_live_tx" != "$_ru_expected_tx" ]; then
            log_msg "rollback skipped (${_ru_reason}): armed tx=${_ru_live_tx} != expected=${_ru_expected_tx}"
            return 0
        fi
    fi

    _ru_gen_id="$(read_arm_field GEN_ID)"
    if [ -z "$_ru_gen_id" ] || ! verify_generation_dir "${SNAPSHOTS_DIR}/${_ru_gen_id}"; then
        _ru_gen_id="$(resolve_verified_lkg_id || true)"
    fi

    RESTORE_ERRORS=0
    RESTORE_ERROR_SUMMARY=""

    if [ -z "$_ru_gen_id" ]; then
        record_restore_error "no verified LKG snapshot generation found in ${SNAPSHOTS_DIR}"
    else
        _ru_gen_dir="${SNAPSHOTS_DIR}/${_ru_gen_id}"
        log_msg "ROLLBACK triggered (reason=${_ru_reason}, gen=${_ru_gen_id}) — restoring verified LKG without touching CrashCore"

        # 1. Symmetrically restore every captured MeshHarbor-owned component.
        restore_nft_component "$_ru_gen_dir"
        restore_ipt_family iptables CAPTURED_IPT4 "$_ru_gen_dir"
        restore_ipt_family ip6tables CAPTURED_IPT6 "$_ru_gen_dir"
        restore_ip_policy_family 4 CAPTURED_IP4 "$_ru_gen_dir"
        restore_ip_policy_family 6 CAPTURED_IP6 "$_ru_gen_dir"
        restore_dns_component "$_ru_gen_dir"

        # 2. Independently verify the restored state matches the LKG generation.
        verify_nft_component "$_ru_gen_dir"
        verify_ipt_family iptables CAPTURED_IPT4 "$_ru_gen_dir"
        verify_ipt_family ip6tables CAPTURED_IPT6 "$_ru_gen_dir"
        verify_ip_policy_family 4 CAPTURED_IP4 "$_ru_gen_dir"
        verify_ip_policy_family 6 CAPTURED_IP6 "$_ru_gen_dir"
        verify_dns_component "$_ru_gen_dir"
    fi

    if [ "$RESTORE_ERRORS" -eq 0 ]; then
        rm -f "$ARM_FILE"
        stop_existing_timer
        sync 2>/dev/null || true
        log_msg "LKG rollback and verification completed cleanly (gen=${_ru_gen_id})"
        return 0
    fi

    # Restore failed: RETAIN `$ARM_FILE` with incremented attempt count and error detail
    # so reboot (`boot-recover`) or the `procd` supervisor (`supervise`) retries recovery.
    if [ -f "$ARM_FILE" ]; then
        _ru_tx="$(read_arm_field TX_ID)"
        _ru_armed_at="$(read_arm_field ARMED_AT)"
        _ru_deadline="$(read_arm_field DEADLINE)"
        _ru_timeout="$(read_arm_field TIMEOUT_SECS)"
        _ru_attempts_raw="$(read_arm_field ROLLBACK_ATTEMPTS)"
        _ru_attempts="$(normalize_uint "${_ru_attempts_raw:-0}" 2>/dev/null || echo 0)"
        _ru_attempts=$((_ru_attempts + 1))
        write_arm_state_atomic \
            "${_ru_tx:-unknown}" \
            "${_ru_gen_id:-missing}" \
            "${_ru_armed_at:-0}" \
            "${_ru_deadline:-0}" \
            "${_ru_timeout:-$DEFAULT_TIMEOUT_SECS}" \
            "$_ru_attempts" \
            "$RESTORE_ERROR_SUMMARY"
    fi
    log_msg "ROLLBACK INCOMPLETE (${RESTORE_ERRORS} errors) — retaining ${ARM_FILE} for retry: ${RESTORE_ERROR_SUMMARY}"
    return 1
}

# ─── Public CLI subcommands ──────────────────────────────────────────────────

cmd_snapshot() {
    acquire_tx_lock
    capture_snapshot_unlocked
    release_tx_lock
}

cmd_arm() {
    _ca_raw_timeout="${1:-$DEFAULT_TIMEOUT_SECS}"
    _ca_tx_id="${2:-}"

    _ca_timeout="$(normalize_uint "$_ca_raw_timeout" 2>/dev/null || true)"
    if [ -z "$_ca_timeout" ]; then
        echo "invalid timeout seconds: ${_ca_raw_timeout}" >&2
        exit 2
    fi
    if [ "$_ca_timeout" -lt "$MIN_TIMEOUT_SECS" ]; then
        _ca_timeout="$MIN_TIMEOUT_SECS"
    fi
    if [ "$_ca_timeout" -gt "$MAX_TIMEOUT_SECS" ]; then
        _ca_timeout="$MAX_TIMEOUT_SECS"
    fi

    acquire_tx_lock

    _ca_now="$(now_epoch)"
    if [ -z "$_ca_tx_id" ]; then
        _ca_tx_id="tx-${_ca_now}-$$"
    fi

    # Ensure a verified snapshot generation exists and bind the armed transaction to it.
    _ca_gen_id="$(resolve_verified_lkg_id || true)"
    if [ -z "$_ca_gen_id" ]; then
        if ! capture_snapshot_unlocked; then
            release_tx_lock
            log_msg "ERROR: refusing to arm rollback watchdog without a verified LKG snapshot"
            exit 1
        fi
        _ca_gen_id="$CAPTURED_GEN_ID"
    fi

    stop_existing_timer

    _ca_deadline=$((_ca_now + _ca_timeout))
    write_arm_state_atomic "$_ca_tx_id" "$_ca_gen_id" "$_ca_now" "$_ca_deadline" "$_ca_timeout" 0 ""

    # Release the transaction lock BEFORE spawning the helper sleep watcher so the child
    # never inherits the lock descriptor. The OpenWrt `procd` `supervise` daemon also
    # monitors `$ARM_FILE` independently even if this timer process is killed.
    release_tx_lock

    (
        sleep "$_ca_timeout"
        "$0" rollback-if-armed "$_ca_tx_id" "deadline_expired_${_ca_tx_id}"
    ) 9>&- </dev/null >/dev/null 2>&1 &
    _ca_watcher_pid=$!
    printf '%s\n' "$_ca_watcher_pid" >"$PID_FILE"
    log_msg "armed rollback watchdog tx=${_ca_tx_id} gen=${_ca_gen_id} timeout=${_ca_timeout}s deadline=${_ca_deadline} pid=${_ca_watcher_pid}"
}

cmd_confirm() {
    _cc_expected_tx="${1:-}"
    acquire_tx_lock
    if [ ! -f "$ARM_FILE" ]; then
        stop_existing_timer
        release_tx_lock
        log_msg "confirm: no pending armed transaction"
        return 0
    fi
    if [ -n "$_cc_expected_tx" ]; then
        _cc_current_tx="$(read_arm_field TX_ID)"
        if [ "$_cc_current_tx" != "$_cc_expected_tx" ]; then
            release_tx_lock
            echo "confirm mismatch: armed=${_cc_current_tx} expected=${_cc_expected_tx}" >&2
            exit 1
        fi
    fi
    rm -f "$ARM_FILE"
    stop_existing_timer
    sync 2>/dev/null || true
    release_tx_lock
    log_msg "confirmed transaction — rollback watchdog disarmed"
}

cmd_rollback() {
    _cr_reason="${1:-manual_rollback}"
    acquire_tx_lock
    if rollback_unlocked "$_cr_reason" ""; then
        release_tx_lock
        return 0
    fi
    release_tx_lock
    return 1
}

cmd_rollback_if_armed() {
    _cria_expected_tx="${1:-}"
    _cria_reason="${2:-deadline_expired}"
    if [ -z "$_cria_expected_tx" ]; then
        echo "rollback-if-armed requires <tx_id>" >&2
        exit 2
    fi
    acquire_tx_lock
    if rollback_unlocked "$_cria_reason" "$_cria_expected_tx"; then
        release_tx_lock
        return 0
    fi
    release_tx_lock
    return 1
}

cmd_boot_recover() {
    acquire_tx_lock
    if [ -f "$ARM_FILE" ]; then
        _cbr_tx="$(read_arm_field TX_ID)"
        log_msg "boot-recover detected unconfirmed armed transaction (${_cbr_tx:-unknown}) after power loss/reboot"
        if rollback_unlocked "power_loss_boot_recover_${_cbr_tx:-unknown}" "${_cbr_tx:-}"; then
            printf '%s\n' "$(now_epoch)" >"$BOOT_SENTINEL" 2>/dev/null || true
            release_tx_lock
            return 0
        fi
        release_tx_lock
        return 1
    fi
    printf '%s\n' "$(now_epoch)" >"$BOOT_SENTINEL" 2>/dev/null || true
    release_tx_lock
    return 0
}

cmd_check_deadline() {
    acquire_tx_lock
    if [ ! -f "$ARM_FILE" ]; then
        release_tx_lock
        return 0
    fi
    _ccd_now="$(now_epoch)"
    _ccd_dl_raw="$(read_arm_field DEADLINE)"
    _ccd_dl="$(normalize_uint "${_ccd_dl_raw:-0}" 2>/dev/null || echo 0)"
    _ccd_tx="$(read_arm_field TX_ID)"
    if [ "$_ccd_now" -ge "$_ccd_dl" ]; then
        if rollback_unlocked "supervisor_deadline_expired_${_ccd_tx:-unknown}" "${_ccd_tx:-}"; then
            release_tx_lock
            return 0
        fi
        release_tx_lock
        return 1
    fi
    release_tx_lock
    return 0
}

# Independently supervised OpenWrt `procd` loop:
# - Once per boot (tracked via volatile tmpfs `${BOOT_SENTINEL}`), runs `boot-recover`
#   immediately so any armed transaction left behind by a power loss is restored before
#   traffic stalls.
# - Continuously polls persisted `$ARM_FILE` deadlines so even if the background sleep
#   helper or `meshharbord` is OOM-killed, expired transactions still roll back and failed
#   rollbacks keep retrying until verified clean.
cmd_supervise() {
    _cs_poll="$(normalize_uint "$SUPERVISE_POLL_SECS" 2>/dev/null || echo 2)"
    if [ "$_cs_poll" -lt 1 ]; then
        _cs_poll=1
    fi
    ensure_dirs
    log_msg "starting independent rollback watchdog supervisor (state=${STATE_DIR}, poll=${_cs_poll}s)"
    while :; do
        if [ ! -f "$BOOT_SENTINEL" ]; then
            cmd_boot_recover || log_msg "supervisor: boot-recover failed; will retry in ${_cs_poll}s"
        else
            cmd_check_deadline || log_msg "supervisor: deadline rollback failed; will retry in ${_cs_poll}s"
        fi
        sleep "$_cs_poll"
    done
}

cmd_status() {
    _cst_lkg="$(resolve_verified_lkg_id || true)"
    if [ -f "$ARM_FILE" ]; then
        printf 'status=armed\n'
        printf 'LKG_GEN=%s\n' "${_cst_lkg:-none}"
        cat "$ARM_FILE"
    else
        printf 'status=idle\n'
        printf 'LKG_GEN=%s\n' "${_cst_lkg:-none}"
    fi
}

case "${1:-status}" in
    snapshot)
        cmd_snapshot
        ;;
    arm)
        shift
        cmd_arm "${1:-$DEFAULT_TIMEOUT_SECS}" "${2:-}"
        ;;
    confirm)
        shift
        cmd_confirm "${1:-}"
        ;;
    rollback)
        shift
        cmd_rollback "${1:-manual_rollback}"
        ;;
    rollback-if-armed)
        shift
        cmd_rollback_if_armed "${1:-}" "${2:-deadline_expired}"
        ;;
    boot-recover)
        cmd_boot_recover
        ;;
    check-deadline)
        cmd_check_deadline
        ;;
    supervise)
        cmd_supervise
        ;;
    status)
        cmd_status
        ;;
    *)
        echo "usage: $0 {snapshot|arm [secs] [tx_id]|confirm [tx_id]|rollback [reason]|rollback-if-armed <tx_id> [reason]|boot-recover|check-deadline|supervise|status}" >&2
        exit 2
        ;;
esac
