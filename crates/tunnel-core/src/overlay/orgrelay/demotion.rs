// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Layer 1 edge relay demotion: network-keyed exponential backoff with atomic
//! on-disk persistence and anti-lockout fallback.
//!
//! When a relay suffers sustained UDP loss (either passive WireGuard loss or
//! active MTU burst-probe loss), the local edge demotes that relay ONLY under
//! the current local network fingerprint (`network_key_hash`) along
//! [`DEMOTION_LADDER_SECS`]. Moving to another Wi-Fi/broadband/cellular network
//! changes the fingerprint and automatically clears stale demotions.
//!
//! When a demotion expires, the relay is NOT blindly re-exposed to user
//! traffic: it becomes due for a background short-burst UDP probe
//! ([`RelayDemotionBook::due_for_reprobe`]). Only a clean burst probe (or a
//! legacy relay returning `Unsupported`) clears the entry; a still-lossy burst
//! probe escalates the backoff ladder.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use meshharbor_id::ObjectId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Exponential backoff ladder in seconds: 10m -> 30m -> 2h -> 6h -> 24h.
pub const DEMOTION_LADDER_SECS: [u64; 5] = [600, 1800, 7200, 21600, 86400];

/// Burst UDP loss threshold (5.0%) that triggers local demotion or renewal.
pub const BURST_LOSS_FAIL_PERMILLE: u16 = 50;

/// Maximum burst UDP loss (<3% / <=3.0%) required for an expired demotion to
/// clear on background re-probe (hysteresis gap avoids flapping near 5%).
pub const BURST_RECOVERY_MAX_LOSS_PERMILLE: u16 = 30;

const PERSIST_VERSION: u32 = 1;
const MAX_ENTRIES: usize = 256;
const MAX_FUTURE_SECS: u64 = DEMOTION_LADDER_SECS[DEMOTION_LADDER_SECS.len() - 1];

/// Current wall-clock time as Unix seconds (0 if system clock predates epoch).
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0xC0) == 64
}

fn normalize_v4_prefix(ip: Ipv4Addr) -> Option<String> {
    if ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || is_cgnat_v4(ip)
    {
        return None;
    }
    let o = ip.octets();
    Some(format!("v4:{}.{}.{}.0/24", o[0], o[1], o[2]))
}

fn normalize_v6_prefix(ip: Ipv6Addr) -> Option<String> {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return normalize_v4_prefix(mapped);
    }
    let segs = ip.segments();
    let is_link_local = (segs[0] & 0xFFC0) == 0xFE80;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || is_link_local {
        return None;
    }
    Some(format!(
        "v6:{:04x}:{:04x}:{:04x}::/48",
        segs[0], segs[1], segs[2]
    ))
}

fn normalize_ip_prefix(ip: IpAddr) -> Option<String> {
    match ip {
        IpAddr::V4(v4) => normalize_v4_prefix(v4),
        IpAddr::V6(v6) => normalize_v6_prefix(v6),
    }
}

/// Deterministic, privacy-preserving 16-hex-char SHA-256 fingerprint of the
/// current local network derived solely from sorted local interface subnets
/// (IPv4 `/24`, IPv6 `/48`, excluding loopback, link-local, and CGNAT overlay
/// `100.64.0.0/10`) and sorted server-reflexive prefixes (IPv4 `/24`, IPv6 `/48`).
///
/// Never inspects or stores raw SSID, BSSID, MAC addresses, or host IPs.
/// Returns an empty string when neither input contains any usable prefix.
pub fn compute_network_key_hash(
    local_endpoints: &[SocketAddr],
    srflx_endpoints: &[SocketAddr],
) -> String {
    let local_prefixes: BTreeSet<String> = local_endpoints
        .iter()
        .filter_map(|sa| normalize_ip_prefix(sa.ip()))
        .collect();
    let srflx_prefixes: BTreeSet<String> = srflx_endpoints
        .iter()
        .filter_map(|sa| normalize_ip_prefix(sa.ip()))
        .collect();

    if local_prefixes.is_empty() && srflx_prefixes.is_empty() {
        return String::new();
    }

    let mut hasher = Sha256::new();
    hasher.update(b"meshharbor-netkey-v1\n");
    hasher.update(b"local:\n");
    for prefix in &local_prefixes {
        hasher.update(prefix.as_bytes());
        hasher.update(b"\n");
    }
    hasher.update(b"srflx:\n");
    for prefix in &srflx_prefixes {
        hasher.update(prefix.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

/// One locally demoted relay under the current network key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemotionEntry {
    pub strikes: u8,
    pub demoted_until_unix: u64,
    pub last_reason: String,
    pub last_loss_permille: u16,
    #[serde(default)]
    pub reprobe_pending: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedDemotionBook {
    version: u32,
    network_key_hash: String,
    entries: BTreeMap<String, DemotionEntry>,
}

/// Network-keyed local relay demotion book with optional atomic `0o600` disk
/// persistence.
#[derive(Debug, Clone)]
pub struct RelayDemotionBook {
    path: Option<PathBuf>,
    network_key_hash: String,
    entries: HashMap<ObjectId, DemotionEntry>,
}

impl RelayDemotionBook {
    /// Load persisted state from `path` if present and matching
    /// `network_key_hash`, or start empty. Clamps persisted timestamps against
    /// forward clock skew so a bad clock can never pin a relay beyond 24h.
    pub fn load_or_new(path: Option<PathBuf>, network_key_hash: String) -> Self {
        Self::load_or_new_at(path, network_key_hash, now_unix_secs())
    }

    /// Deterministic clock variant of [`Self::load_or_new`].
    pub fn load_or_new_at(path: Option<PathBuf>, network_key_hash: String, now_unix: u64) -> Self {
        let mut book = Self {
            path,
            network_key_hash,
            entries: HashMap::new(),
        };
        let Some(ref p) = book.path else {
            return book;
        };
        let Ok(raw) = std::fs::read_to_string(p) else {
            return book;
        };
        let Ok(persisted) = serde_json::from_str::<PersistedDemotionBook>(&raw) else {
            tracing::debug!(path = %p.display(), "org-relay demotion file unreadable; starting fresh");
            return book;
        };
        if persisted.version != PERSIST_VERSION {
            return book;
        }
        if !book.network_key_hash.is_empty()
            && !persisted.network_key_hash.is_empty()
            && book.network_key_hash != persisted.network_key_hash
        {
            // Booted on a different network than the persisted file: do not
            // carry over old-network demotions.
            return book;
        }
        if book.network_key_hash.is_empty() {
            book.network_key_hash = persisted.network_key_hash;
        }
        let max_until = now_unix.saturating_add(MAX_FUTURE_SECS);
        let max_strikes = DEMOTION_LADDER_SECS.len() as u8;
        for (hex_id, mut entry) in persisted.entries {
            if book.entries.len() >= MAX_ENTRIES {
                break;
            }
            let Ok(oid) = ObjectId::parse_str(&hex_id) else {
                continue;
            };
            entry.strikes = entry.strikes.clamp(1, max_strikes);
            entry.demoted_until_unix = entry.demoted_until_unix.min(max_until);
            // Any in-flight reprobe from a prior process is no longer running.
            entry.reprobe_pending = false;
            book.entries.insert(oid, entry);
        }
        book
    }

    pub fn network_key_hash(&self) -> &str {
        &self.network_key_hash
    }

    pub fn entry(&self, relay_node_id: ObjectId) -> Option<&DemotionEntry> {
        self.entries.get(&relay_node_id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Update the active network fingerprint. When `next_key` is non-empty and
    /// differs from the previous fingerprint, clears all demotions from the old
    /// network, persists atomically, and returns `true`.
    pub fn set_network_key(&mut self, next_key: String) -> bool {
        if next_key.is_empty() || next_key == self.network_key_hash {
            return false;
        }
        if !self.network_key_hash.is_empty() {
            self.entries.clear();
        }
        self.network_key_hash = next_key;
        self.persist();
        true
    }

    /// Record a loss event for `relay_node_id`, escalating strikes along
    /// [`DEMOTION_LADDER_SECS`], persisting atomically, and returning the
    /// applied backoff duration.
    pub fn record_loss(
        &mut self,
        relay_node_id: ObjectId,
        loss_permille: u16,
        reason: &str,
        now_unix: u64,
    ) -> Duration {
        let max_strikes = DEMOTION_LADDER_SECS.len() as u8;
        let strikes = self
            .entries
            .get(&relay_node_id)
            .map_or(1, |e| e.strikes.saturating_add(1))
            .min(max_strikes);
        let ttl_secs = DEMOTION_LADDER_SECS[usize::from(strikes - 1)];
        if !self.entries.contains_key(&relay_node_id)
            && self.entries.len() >= MAX_ENTRIES
            && let Some(evict_id) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.demoted_until_unix)
                .map(|(&id, _)| id)
        {
            self.entries.remove(&evict_id);
        }
        self.entries.insert(
            relay_node_id,
            DemotionEntry {
                strikes,
                demoted_until_unix: now_unix.saturating_add(ttl_secs),
                last_reason: reason.to_string(),
                last_loss_permille: loss_permille.min(1000),
                reprobe_pending: false,
            },
        );
        self.persist();
        Duration::from_secs(ttl_secs)
    }

    /// Remaining active demotion TTL in seconds, if `demoted_until_unix > now_unix`.
    pub fn remaining_secs(&self, relay_node_id: ObjectId, now_unix: u64) -> Option<u64> {
        let entry = self.entries.get(&relay_node_id)?;
        (entry.demoted_until_unix > now_unix).then(|| entry.demoted_until_unix - now_unix)
    }

    /// Demoted relays whose backoff TTL has expired (`demoted_until_unix <= now_unix`)
    /// and do not already have a background burst re-probe in flight.
    pub fn due_for_reprobe(&self, now_unix: u64) -> Vec<ObjectId> {
        let mut due: Vec<(u64, ObjectId)> = self
            .entries
            .iter()
            .filter(|(_, e)| e.demoted_until_unix <= now_unix && !e.reprobe_pending)
            .map(|(&id, e)| (e.demoted_until_unix, id))
            .collect();
        due.sort_by_key(|&(until, id)| (until, id));
        due.into_iter().map(|(_, id)| id).collect()
    }

    /// Mark an expired demotion as currently undergoing background burst
    /// verification so repeated ticks do not spawn duplicate probes.
    pub fn mark_reprobe_in_flight(&mut self, relay_node_id: ObjectId) {
        if let Some(entry) = self.entries.get_mut(&relay_node_id) {
            entry.reprobe_pending = true;
        }
    }

    /// Clear the in-flight marker without changing the demotion entry (e.g. if
    /// no endpoint could be probed).
    pub fn clear_reprobe_in_flight(&mut self, relay_node_id: ObjectId) {
        if let Some(entry) = self.entries.get_mut(&relay_node_id) {
            entry.reprobe_pending = false;
        }
    }

    /// Background burst re-probe passed: clear the demotion entry and persist.
    pub fn record_reprobe_passed(&mut self, relay_node_id: ObjectId) {
        if self.entries.remove(&relay_node_id).is_some() {
            self.persist();
        }
    }

    /// Background burst re-probe failed: escalate/renew backoff TTL and persist.
    pub fn record_reprobe_failed(
        &mut self,
        relay_node_id: ObjectId,
        loss_permille: u16,
        now_unix: u64,
    ) -> Duration {
        self.record_loss(relay_node_id, loss_permille, "burst_reprobe_loss", now_unix)
    }

    /// Legacy relay did not answer `KIND_BURST_PROBE`: gracefully clear its
    /// expired demotion entry so legacy relays are never permanently stranded.
    pub fn record_reprobe_unsupported(&mut self, relay_node_id: ObjectId) {
        if self.entries.remove(&relay_node_id).is_some() {
            self.persist();
        }
    }

    /// Anti-lockout relay filter: excludes actively demoted (or
    /// expired-but-unverified) relays ONLY when at least one non-demoted
    /// reachable relay exists. If ALL reachable relays are demoted, returns
    /// all of them sorted by earliest `demoted_until_unix` so the client can
    /// never lock itself out.
    pub fn select_preferred_relays(
        &self,
        reachable_relays: &[ObjectId],
        now_unix: u64,
    ) -> Vec<ObjectId> {
        let _ = now_unix;
        let preferred: Vec<ObjectId> = reachable_relays
            .iter()
            .copied()
            .filter(|id| !self.entries.contains_key(id))
            .collect();
        if !preferred.is_empty() {
            return preferred;
        }
        let mut fallback = reachable_relays.to_vec();
        fallback.sort_by_key(|id| self.entries.get(id).map_or(0, |e| e.demoted_until_unix));
        fallback
    }

    /// Atomically persist the demotion book to disk (`0o600` on Unix) via a
    /// sibling temp file + `sync_all` + rename. Best-effort: never panics.
    pub fn persist(&self) {
        let Some(ref path) = self.path else {
            return;
        };
        let payload = PersistedDemotionBook {
            version: PERSIST_VERSION,
            network_key_hash: self.network_key_hash.clone(),
            entries: self
                .entries
                .iter()
                .map(|(id, e)| (id.to_hex(), e.clone()))
                .collect(),
        };
        let Ok(bytes) = serde_json::to_vec_pretty(&payload) else {
            return;
        };
        if let Err(err) = write_private_atomic(path, &bytes) {
            tracing::debug!(path = %path.display(), error = %err, "org-relay demotion persist skipped");
        }
    }
}

fn write_private_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write as _;

    let dir = path
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", path.display()))?;
    std::fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;

    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("relay-demote"),
        std::process::id(),
        rand::random::<u32>()
    );
    let tmp = dir.join(tmp_name);
    let _ = std::fs::remove_file(&tmp);

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .map_err(|e| format!("opening {}: {e}", tmp.display()))?;
    let write_res = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("writing {}: {e}", tmp.display()));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "renaming {} -> {}: {e}",
            tmp.display(),
            path.display()
        ));
    }
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn temp_file_path(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "mh-demotion-test-{tag}-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        dir.join("relay-demote-test.json")
    }

    #[test]
    fn network_key_hash_is_deterministic_subnet_based_and_excludes_special_addrs() {
        let k1 = compute_network_key_hash(
            &[
                sa("192.168.10.5:51820"),
                sa("127.0.0.1:51820"),
                sa("169.254.1.2:51820"),
                sa("100.64.0.12:51820"),
                sa("100.127.255.1:51820"),
                sa("[fe80::1]:51820"),
                sa("[::1]:51820"),
            ],
            &[sa("198.51.100.42:40000")],
        );
        // Same /24 local & srflx subnets, different host octets and ports, reordered.
        let k2 = compute_network_key_hash(
            &[sa("192.168.10.200:41641")],
            &[sa("198.51.100.99:55555")],
        );
        assert_eq!(k1.len(), 16);
        assert!(k1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(k1, k2);

        // Switching to a different LAN or srflx /24 changes the fingerprint.
        let k3 = compute_network_key_hash(
            &[sa("192.168.11.5:51820")],
            &[sa("198.51.100.42:40000")],
        );
        assert_ne!(k1, k3);

        let k4 = compute_network_key_hash(
            &[sa("192.168.10.5:51820")],
            &[sa("203.0.113.42:40000")],
        );
        assert_ne!(k1, k4);

        // IPv6 /48 grouping: same /48 produces identical key, different /48 differs.
        let v6a = compute_network_key_hash(&[sa("[2001:db8:abcd:1::1]:51820")], &[]);
        let v6b = compute_network_key_hash(&[sa("[2001:db8:abcd:9::ffff]:4000")], &[]);
        let v6c = compute_network_key_hash(&[sa("[2001:db8:abce:1::1]:51820")], &[]);
        assert_eq!(v6a.len(), 16);
        assert_eq!(v6a, v6b);
        assert_ne!(v6a, v6c);

        // Only excluded ranges yields an empty string.
        assert!(
            compute_network_key_hash(
                &[sa("127.0.0.1:1"), sa("100.64.1.2:2"), sa("169.254.0.5:3")],
                &[],
            )
            .is_empty()
        );
    }

    #[test]
    fn backoff_ladder_escalates_10m_30m_2h_6h_24h_and_caps() {
        let mut book = RelayDemotionBook::load_or_new_at(None, "net1111222233334".into(), 1_000);
        let relay = ObjectId::new();
        let expected = [600u64, 1800, 7200, 21600, 86400, 86400];
        let mut now = 1_000u64;
        for (idx, &secs) in expected.iter().enumerate() {
            let dur = book.record_loss(relay, 120, "sustained_udp_loss", now);
            assert_eq!(dur, Duration::from_secs(secs), "strike {}", idx + 1);
            assert_eq!(book.remaining_secs(relay, now), Some(secs));
            let entry = book.entry(relay).unwrap();
            assert_eq!(entry.strikes as usize, (idx + 1).min(DEMOTION_LADDER_SECS.len()));
            assert!(!entry.reprobe_pending);
            now += 10;
        }
    }

    #[test]
    fn disk_persistence_roundtrips_with_0600_mode_and_clamps_clock_skew() {
        let path = temp_file_path("persist");
        let net_key = "abcd0123456789ef".to_string();
        let relay = ObjectId::new();
        let now = 1_700_000_000u64;

        {
            let mut book = RelayDemotionBook::load_or_new_at(Some(path.clone()), net_key.clone(), now);
            assert_eq!(
                book.record_loss(relay, 85, "sustained_udp_loss", now),
                Duration::from_secs(600)
            );
            assert_eq!(
                book.record_loss(relay, 95, "burst_probe_loss", now + 601),
                Duration::from_secs(1800)
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "demotion file must be owner-only 0600");
        }

        // Reload on same network preserves strikes and expiry.
        let reloaded = RelayDemotionBook::load_or_new_at(Some(path.clone()), net_key.clone(), now + 700);
        assert_eq!(reloaded.remaining_secs(relay, now + 700), Some(1701));
        assert_eq!(reloaded.entry(relay).unwrap().strikes, 2);

        // Reloading on a different network ignores old-network demotions.
        let other_net = RelayDemotionBook::load_or_new_at(
            Some(path.clone()),
            "fedc9876543210ab".into(),
            now + 700,
        );
        assert!(other_net.is_empty());

        // Forward clock skew in the persisted file is clamped to 86400s from now.
        let skewed = serde_json::json!({
            "version": 1,
            "network_key_hash": net_key,
            "entries": {
                relay.to_hex(): {
                    "strikes": 99,
                    "demoted_until_unix": now + 10_000_000,
                    "last_reason": "skew",
                    "last_loss_permille": 100,
                    "reprobe_pending": true
                }
            }
        });
        std::fs::write(&path, serde_json::to_vec(&skewed).unwrap()).unwrap();
        let clamped = RelayDemotionBook::load_or_new_at(Some(path.clone()), net_key, now);
        let e = clamped.entry(relay).expect("entry retained");
        assert_eq!(e.strikes, DEMOTION_LADDER_SECS.len() as u8);
        assert_eq!(e.demoted_until_unix, now + 86400);
        assert!(!e.reprobe_pending);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn network_key_change_auto_resets_and_persists() {
        let path = temp_file_path("netchange");
        let now = 2_000_000u64;
        let relay = ObjectId::new();
        let mut book =
            RelayDemotionBook::load_or_new_at(Some(path.clone()), "1111111111111111".into(), now);
        book.record_loss(relay, 100, "sustained_udp_loss", now);
        assert_eq!(book.len(), 1);

        // Empty or identical keys do not clear.
        assert!(!book.set_network_key(String::new()));
        assert!(!book.set_network_key("1111111111111111".into()));
        assert_eq!(book.len(), 1);

        // Changing to a new network key clears all demotions and persists.
        assert!(book.set_network_key("2222222222222222".into()));
        assert!(book.is_empty());

        let reloaded =
            RelayDemotionBook::load_or_new_at(Some(path.clone()), "2222222222222222".into(), now);
        assert!(reloaded.is_empty());
        assert_eq!(reloaded.network_key_hash(), "2222222222222222");

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn anti_lockout_excludes_demoted_unless_every_reachable_relay_is_demoted() {
        let now = 5_000u64;
        let r1 = ObjectId::new();
        let r2 = ObjectId::new();
        let r3 = ObjectId::new();
        let mut book = RelayDemotionBook::load_or_new_at(None, "aaaabbbbccccdddd".into(), now);

        // r1 actively demoted (+7200), r3 expired-but-unverified (+600 at t=4000 -> 4600 <= 5000).
        book.record_loss(r1, 80, "sustained_udp_loss", now);
        book.record_loss(r1, 80, "sustained_udp_loss", now);
        book.record_loss(r1, 80, "sustained_udp_loss", now); // 7200s -> 12200
        book.record_loss(r3, 80, "sustained_udp_loss", now - 1_000); // 600s -> 4600

        // Healthy r2 exists: both actively demoted r1 and unverified r3 are excluded.
        assert_eq!(book.select_preferred_relays(&[r1, r2, r3], now), vec![r2]);

        // Demote r2 as well (600s -> 5600): all reachable relays are demoted, so
        // anti-lockout returns ALL of them ordered by earliest demoted_until_unix: r3 (4600), r2 (5600), r1 (12200).
        book.record_loss(r2, 90, "burst_probe_loss", now);
        assert_eq!(
            book.select_preferred_relays(&[r1, r2, r3], now),
            vec![r3, r2, r1]
        );
    }

    #[test]
    fn expiry_reprobe_pass_clears_fail_escalates_and_unsupported_clears() {
        let now = 10_000u64;
        let r_pass = ObjectId::new();
        let r_fail = ObjectId::new();
        let r_legacy = ObjectId::new();
        let mut book = RelayDemotionBook::load_or_new_at(None, "0123456789abcdef".into(), now);

        book.record_loss(r_pass, 100, "sustained_udp_loss", now); // until 10600
        book.record_loss(r_fail, 100, "sustained_udp_loss", now); // until 10600
        book.record_loss(r_legacy, 100, "sustained_udp_loss", now); // until 10600

        // Not due before expiry.
        assert!(book.due_for_reprobe(now + 599).is_empty());

        // Due at expiry.
        let due = book.due_for_reprobe(now + 600);
        assert_eq!(due.len(), 3);
        assert!(due.contains(&r_pass));
        assert!(due.contains(&r_fail));
        assert!(due.contains(&r_legacy));

        // Marking in-flight prevents duplicate scheduling.
        book.mark_reprobe_in_flight(r_pass);
        assert!(!book.due_for_reprobe(now + 600).contains(&r_pass));

        // Pass clears entry completely.
        book.record_reprobe_passed(r_pass);
        assert!(book.entry(r_pass).is_none());
        assert_eq!(book.remaining_secs(r_pass, now + 600), None);

        // Fail escalates from strike 1 (600s) to strike 2 (1800s).
        let renewed = book.record_reprobe_failed(r_fail, 200, now + 600);
        assert_eq!(renewed, Duration::from_secs(1800));
        assert_eq!(book.entry(r_fail).unwrap().strikes, 2);
        assert_eq!(book.remaining_secs(r_fail, now + 600), Some(1800));
        assert!(!book.due_for_reprobe(now + 600).contains(&r_fail));

        // Unsupported legacy relay gracefully clears its expired entry.
        book.record_reprobe_unsupported(r_legacy);
        assert!(book.entry(r_legacy).is_none());
    }
}
