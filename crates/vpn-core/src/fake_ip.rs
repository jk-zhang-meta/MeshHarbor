//! Active-Pinned Fake-IP pool (`198.18.0.10..=198.19.255.254`).
//!
//! Reserves `198.18.0.2` for virtual DNS.
//!
//! **Codex P1 Invariant**: Active TCP/UDP connections pin their Fake-IP via
//! [`FakeIpPool::pin`] (or RAII [`FakeIpPinGuard`]). LRU eviction MUST skip
//! any entry with `refcount > 0`, ensuring live connections are never
//! invalidated by DNS churn under tight iOS `NEPacketTunnelProvider` or OpenWrt budgets.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use anyhow::{Result, bail};
use parking_lot::Mutex;

/// Reserved virtual DNS IP inside the RFC 2544 benchmark range.
pub const VIRTUAL_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
/// MeshHarbor overlay virtual DNS IP (also intercepted for Split-DNS).
pub const MESH_DNS_IPV4: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 53);

/// First allocatable Fake-IP address (`198.18.0.10`).
pub const FAKE_IP_START: u32 = u32::from_be_bytes([198, 18, 0, 10]);
/// Last allocatable Fake-IP address (`198.19.255.254`).
pub const FAKE_IP_END: u32 = u32::from_be_bytes([198, 19, 255, 254]);

/// Returns `true` if `ip` is one of the intercepted virtual DNS addresses.
pub fn is_virtual_dns_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if v4 == VIRTUAL_DNS_IPV4 || v4 == MESH_DNS_IPV4)
}

/// Returns `true` if `ip` falls inside the allocatable Fake-IP range (`198.18.0.10..=198.19.255.254`).
pub fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let raw = u32::from(ip);
    (FAKE_IP_START..=FAKE_IP_END).contains(&raw)
}

/// Returns `true` if `ip` is an IPv4 Fake-IP.
pub fn is_fake_ip(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(v4) if is_fake_ip_v4(v4))
}

#[derive(Debug, Clone)]
struct FakeIpEntry {
    domain: Arc<str>,
    refcount: u32,
    last_seq: u64,
}

struct FakeIpInner {
    capacity: usize,
    namespace_epoch: u64,
    seq: u64,
    next_cursor: u32,
    by_domain: HashMap<Arc<str>, Ipv4Addr>,
    by_ip: HashMap<Ipv4Addr, FakeIpEntry>,
    lru: VecDeque<(Ipv4Addr, u64)>,
}

impl FakeIpInner {
    fn new(capacity: usize) -> Self {
        let pool_size = (FAKE_IP_END - FAKE_IP_START + 1) as usize;
        let cap = capacity.clamp(1, pool_size);
        Self {
            capacity: cap,
            namespace_epoch: 1,
            seq: 0,
            next_cursor: FAKE_IP_START,
            by_domain: HashMap::with_capacity(cap.min(256)),
            by_ip: HashMap::with_capacity(cap.min(256)),
            lru: VecDeque::with_capacity(cap.min(256)),
        }
    }

    fn bump_seq(&mut self) -> u64 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    fn maybe_compact_lru(&mut self) {
        if self.lru.len() > self.capacity.saturating_mul(4).max(64) {
            let mut active: Vec<(Ipv4Addr, u64)> = self
                .by_ip
                .iter()
                .map(|(&ip, entry)| (ip, entry.last_seq))
                .collect();
            active.sort_unstable_by_key(|&(_, s)| s);
            self.lru = VecDeque::from(active);
        }
    }

    fn evict_one_unpinned(&mut self) -> Option<Ipv4Addr> {
        let mut skipped_pinned: Vec<(Ipv4Addr, u64)> = Vec::new();
        let mut evicted = None;

        while let Some((ip, seq)) = self.lru.pop_front() {
            match self.by_ip.get(&ip) {
                Some(entry) if entry.last_seq == seq => {
                    if entry.refcount > 0 {
                        skipped_pinned.push((ip, seq));
                    } else {
                        let removed = self.by_ip.remove(&ip).unwrap();
                        self.by_domain.remove(&removed.domain);
                        evicted = Some(ip);
                        break;
                    }
                }
                _ => {}
            }
        }

        for item in skipped_pinned.into_iter().rev() {
            self.lru.push_front(item);
        }

        if evicted.is_none() {
            let victim = self
                .by_ip
                .iter()
                .filter(|(_, e)| e.refcount == 0)
                .min_by_key(|(_, e)| e.last_seq)
                .map(|(&ip, _)| ip);
            if let Some(ip) = victim {
                if let Some(removed) = self.by_ip.remove(&ip) {
                    self.by_domain.remove(&removed.domain);
                    evicted = Some(ip);
                }
            }
        }

        evicted
    }

    fn next_free_ip(&mut self) -> Option<Ipv4Addr> {
        let total = FAKE_IP_END - FAKE_IP_START + 1;
        for _ in 0..total {
            let candidate = Ipv4Addr::from(self.next_cursor);
            self.next_cursor = if self.next_cursor >= FAKE_IP_END {
                FAKE_IP_START
            } else {
                self.next_cursor + 1
            };
            if !self.by_ip.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Thread-safe, memory-bounded, active-pinned Fake-IP allocator.
pub struct FakeIpPool {
    inner: Mutex<FakeIpInner>,
}

impl FakeIpPool {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(FakeIpInner::new(capacity)),
        })
    }

    pub fn normalize_domain(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn allocate(&self, domain: &str) -> Result<Ipv4Addr> {
        let key = Self::normalize_domain(domain);
        if key.is_empty() {
            bail!("cannot allocate Fake-IP for empty domain");
        }

        let mut g = self.inner.lock();
        if let Some(&existing_ip) = g.by_domain.get(key.as_str()) {
            let seq = g.bump_seq();
            if let Some(entry) = g.by_ip.get_mut(&existing_ip) {
                entry.last_seq = seq;
            }
            g.lru.push_back((existing_ip, seq));
            g.maybe_compact_lru();
            return Ok(existing_ip);
        }

        let reuse_ip = if g.by_ip.len() >= g.capacity {
            match g.evict_one_unpinned() {
                Some(evicted_ip) => Some(evicted_ip),
                None => bail!(
                    "Fake-IP pool exhausted: all {} entries are pinned by active connections",
                    g.capacity
                ),
            }
        } else {
            None
        };

        let ip = match g.next_free_ip().or(reuse_ip) {
            Some(ip) => ip,
            None => bail!("Fake-IP address space exhausted"),
        };

        let seq = g.bump_seq();
        let domain_arc: Arc<str> = Arc::from(key);
        g.by_domain.insert(Arc::clone(&domain_arc), ip);
        g.by_ip.insert(
            ip,
            FakeIpEntry {
                domain: domain_arc,
                refcount: 0,
                last_seq: seq,
            },
        );
        g.lru.push_back((ip, seq));
        g.maybe_compact_lru();
        Ok(ip)
    }

    pub fn lookup(&self, ip: Ipv4Addr) -> Option<String> {
        let mut g = self.inner.lock();
        let seq = g.bump_seq();
        let domain = {
            let entry = g.by_ip.get_mut(&ip)?;
            entry.last_seq = seq;
            entry.domain.to_string()
        };
        g.lru.push_back((ip, seq));
        g.maybe_compact_lru();
        Some(domain)
    }

    pub fn pin(&self, ip: Ipv4Addr) -> bool {
        let mut g = self.inner.lock();
        let seq = g.bump_seq();
        if let Some(entry) = g.by_ip.get_mut(&ip) {
            entry.refcount = entry.refcount.saturating_add(1);
            entry.last_seq = seq;
            g.lru.push_back((ip, seq));
            g.maybe_compact_lru();
            true
        } else {
            false
        }
    }

    pub fn unpin(&self, ip: Ipv4Addr) {
        let mut g = self.inner.lock();
        if let Some(entry) = g.by_ip.get_mut(&ip) {
            entry.refcount = entry.refcount.saturating_sub(1);
        }
    }

    pub fn pin_guard(self: &Arc<Self>, ip: Ipv4Addr) -> Option<(String, FakeIpPinGuard)> {
        let mut g = self.inner.lock();
        let epoch = g.namespace_epoch;
        let seq = g.bump_seq();
        let domain = {
            let entry = g.by_ip.get_mut(&ip)?;
            entry.refcount = entry.refcount.saturating_add(1);
            entry.last_seq = seq;
            entry.domain.to_string()
        };
        g.lru.push_back((ip, seq));
        g.maybe_compact_lru();
        Some((
            domain,
            FakeIpPinGuard {
                pool: Arc::clone(self),
                ip,
                epoch,
            },
        ))
    }

    /// Clear all Fake-IP mappings and release backing capacity while **preserving the
    /// rotating allocation cursor** and bumping `namespace_epoch` (CodexDesign-4 P0.1).
    ///
    /// Guarantees that after VPN stop/restart, recently issued `198.18.x.x` addresses
    /// still cached in OS/browser DNS caches are NEVER immediately recycled to a different
    /// domain!
    pub fn purge_mappings_preserving_cursor(&self) {
        let mut g = self.inner.lock();
        g.namespace_epoch = g.namespace_epoch.wrapping_add(1);
        g.seq = 0;
        // Intentionally preserve `g.next_cursor` so allocations continue rotating forward!
        g.by_domain.clear();
        g.by_domain.shrink_to_fit();
        g.by_ip.clear();
        g.by_ip.shrink_to_fit();
        g.lru.clear();
        g.lru.shrink_to_fit();
    }

    pub fn reset(&self) {
        let mut g = self.inner.lock();
        g.namespace_epoch = g.namespace_epoch.wrapping_add(1);
        g.seq = 0;
        g.next_cursor = FAKE_IP_START;
        g.by_domain.clear();
        g.by_ip.clear();
        g.lru.clear();
    }

    pub fn len(&self) -> usize {
        self.inner.lock().by_ip.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn capacity(&self) -> usize {
        self.inner.lock().capacity
    }

    pub fn pinned_count(&self) -> usize {
        self.inner
            .lock()
            .by_ip
            .values()
            .filter(|e| e.refcount > 0)
            .count()
    }

    pub fn namespace_epoch(&self) -> u64 {
        self.inner.lock().namespace_epoch
    }

    /// Current length of the internal lazy LRU queue (strictly bounded by `maybe_compact_lru`).
    pub fn lru_len(&self) -> usize {
        self.inner.lock().lru.len()
    }

    fn unpin_for_epoch(&self, ip: Ipv4Addr, epoch: u64) {
        let mut g = self.inner.lock();
        if g.namespace_epoch != epoch {
            return;
        }
        if let Some(entry) = g.by_ip.get_mut(&ip) {
            entry.refcount = entry.refcount.saturating_sub(1);
        }
    }
}

/// RAII pin guard keeping a Fake-IP mapping alive while a TCP/UDP flow is active.
pub struct FakeIpPinGuard {
    pool: Arc<FakeIpPool>,
    ip: Ipv4Addr,
    epoch: u64,
}

impl FakeIpPinGuard {
    pub fn ip(&self) -> Ipv4Addr {
        self.ip
    }
}

impl Drop for FakeIpPinGuard {
    fn drop(&mut self) {
        self.pool.unpin_for_epoch(self.ip, self.epoch);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_lookup_and_reserved_dns_exclusion() {
        let pool = FakeIpPool::new(16);
        let ip1 = pool.allocate("Example.COM.").unwrap();
        let ip2 = pool.allocate("example.com").unwrap();
        assert_eq!(ip1, ip2);
        assert!(is_fake_ip_v4(ip1));
        assert_ne!(ip1, VIRTUAL_DNS_IPV4);
        assert_eq!(pool.lookup(ip1).as_deref(), Some("example.com"));
        assert!(is_virtual_dns_ip(IpAddr::V4(VIRTUAL_DNS_IPV4)));
        assert!(is_virtual_dns_ip(IpAddr::V4(MESH_DNS_IPV4)));
        assert!(!is_fake_ip_v4(VIRTUAL_DNS_IPV4));
    }

    #[test]
    fn lru_eviction_skips_active_pinned_entries() {
        let pool = FakeIpPool::new(3);
        let ip_a = pool.allocate("a.test").unwrap();
        let ip_b = pool.allocate("b.test").unwrap();
        let ip_c = pool.allocate("c.test").unwrap();

        let (dom, guard_a) = pool.pin_guard(ip_a).unwrap();
        assert_eq!(dom, "a.test");
        assert_eq!(pool.pinned_count(), 1);

        let ip_d = pool.allocate("d.test").unwrap();
        assert_eq!(pool.lookup(ip_a).as_deref(), Some("a.test"));
        assert_eq!(pool.lookup(ip_b), None);
        assert_eq!(pool.lookup(ip_c).as_deref(), Some("c.test"));
        assert_eq!(pool.lookup(ip_d).as_deref(), Some("d.test"));

        let _guard_c = pool.pin_guard(ip_c).unwrap();
        let _guard_d = pool.pin_guard(ip_d).unwrap();
        assert_eq!(pool.pinned_count(), 3);
        assert!(pool.allocate("e.test").is_err());

        drop(guard_a);
        assert_eq!(pool.pinned_count(), 2);
        let ip_e = pool.allocate("e.test").unwrap();
        assert_eq!(pool.lookup(ip_e).as_deref(), Some("e.test"));
        assert_eq!(pool.lookup(ip_a), None);
    }

    #[test]
    fn namespace_reset_clears_and_ignores_stale_guards() {
        let pool = FakeIpPool::new(4);
        let ip1 = pool.allocate("old.test").unwrap();
        let (_dom, stale_guard) = pool.pin_guard(ip1).unwrap();
        let old_epoch = pool.namespace_epoch();

        pool.reset();
        assert!(pool.namespace_epoch() > old_epoch);
        assert_eq!(pool.len(), 0);

        let ip_new = pool.allocate("new.test").unwrap();
        assert_eq!(ip_new, ip1);
        assert!(pool.pin(ip_new));
        assert_eq!(pool.pinned_count(), 1);

        drop(stale_guard);
        assert_eq!(pool.pinned_count(), 1);
    }

    #[test]
    fn pin_guard_compacts_lru_and_prevents_unbounded_growth() {
        let pool = FakeIpPool::new(16);
        let ip = pool.allocate("quic.example.com").unwrap();
        for _ in 0..5_000 {
            let (_d, guard) = pool.pin_guard(ip).unwrap();
            drop(guard);
        }
        assert!(
            pool.lru_len() <= pool.capacity() * 4 + 64,
            "LRU queue grew unbounded: {}",
            pool.lru_len()
        );
    }

    #[test]
    fn purge_mappings_preserving_cursor_prevents_immediate_ip_reuse_and_ignores_stale_guards() {
        let pool = FakeIpPool::new(64);
        let ip_a = pool.allocate("alpha.example.com").unwrap();
        let ip_b = pool.allocate("beta.example.com").unwrap();
        let ip_c = pool.allocate("gamma.example.com").unwrap();
        let (_dom, stale_guard) = pool.pin_guard(ip_a).unwrap();
        let epoch_before = pool.namespace_epoch();

        // Purge mappings on VPN stop while keeping the rotating cursor advancing!
        pool.purge_mappings_preserving_cursor();
        assert!(pool.namespace_epoch() > epoch_before);
        assert_eq!(pool.len(), 0);
        assert!(pool.lookup(ip_a).is_none());
        assert!(pool.lookup(ip_b).is_none());
        assert!(pool.lookup(ip_c).is_none());

        // Post-restart allocations for new domains MUST NOT immediately recycle ip_a..ip_c!
        let ip_d = pool.allocate("delta.example.com").unwrap();
        let ip_e = pool.allocate("epsilon.example.com").unwrap();
        assert!(is_fake_ip_v4(ip_d));
        assert!(is_fake_ip_v4(ip_e));
        assert_ne!(ip_d, ip_a);
        assert_ne!(ip_d, ip_b);
        assert_ne!(ip_d, ip_c);
        assert_ne!(ip_e, ip_a);
        assert_ne!(ip_e, ip_b);
        assert_ne!(ip_e, ip_c);
        assert_ne!(ip_d, ip_e);

        // Dropping pre-purge guard must not corrupt post-purge pin counts.
        assert!(pool.pin(ip_d));
        assert_eq!(pool.pinned_count(), 1);
        drop(stale_guard);
        assert_eq!(pool.pinned_count(), 1);
    }
}
