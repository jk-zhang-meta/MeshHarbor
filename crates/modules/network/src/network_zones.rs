// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Logical Network Zones (`OverlayNetwork::zones` + `Agent::pinned_zone_id`).
//!
//! Single authoritative domain seam for:
//! - Deterministic device-to-zone resolution (`Pinned` -> `Auto` GeoIP -> `is_default` -> `UnresolvedStrict`)
//! - Symmetric pair transport strictness (`RouterOnly` / `UnresolvedStrict` -> `backbone_only = true`, DERP/TURN denied)
//! - Exact `OrgRelay` ingress/egress gateway sets (`gateway_relay_ids`)
//! - Zone-scoped STUN/TURN infrastructure countries (`auto_countries ∪ gateway router countries`)
//! - Revisioned Hub / cross-pod `RelayRegions` synchronization.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use meshharbor_core::business_authority::{AuthenticatedDevice, connection_zone};
use meshharbor_core::ice_zones::host_of;
use meshharbor_core::user_analytics::{GeoIp, canonical_public_ip};
use meshharbor_id::{ObjectId, now_ms_truncated};
use meshharbor_mod_fleet::hub::AgentZoneIcePolicy;
use meshharbor_mod_fleet::socket::{
    agent_effective_country, effective_country_from_sources, effective_peer_relay_serve_revision,
    physical_ip_country,
};
use meshharbor_remote_control::models::{
    Agent, CrossZoneMode, DeviceZoneInputs, DeviceZoneResolution, NetworkZone, NodeRef,
    OverlayNode, ZoneSource, resolve_device_zone, resolve_device_zone_with_source,
};
use meshharbor_services::dao::{agent::AgentZoneProjection, base::DaoError};
use tracing::warn;

use crate::NetworkState;

/// Drop any cached zone snapshot, overlay network, and projected agent zone
/// metadata for `tenant_id` on this server instance.
pub fn invalidate_tenant_cache(state: &NetworkState, tenant_id: ObjectId) {
    state.overlay_caches.zone_snapshot.invalidate(&tenant_id);
    state
        .core
        .control_cache
        .invalidate_tenant_overlay(tenant_id, None);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublishedRelayDirective {
    pub serve: bool,
    pub endpoints: Vec<String>,
    pub peer_relay_revision: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct CachedTenantRelayDirectives {
    pub zone_revision: u64,
    pub directives: HashMap<ObjectId, PublishedRelayDirective>,
    /// Relay recipients (both serving and disabled/withdrawn) whose latest
    /// directive delivery (local Hub enqueue, cross-pod Redis publish, or
    /// authoritative backbone probe refresh) failed and therefore must remain
    /// pending for retry — including when `net.zones` is empty.
    pub pending_recipients: HashSet<ObjectId>,
}

const MAX_CACHED_RELAY_DIRECTIVE_TENANTS: usize = 2048;
const MAX_CACHED_RELAYS_PER_TENANT: usize = 512;
const BACKBONE_DEBOUNCE_TRAILING: Duration = Duration::from_millis(500);
const BACKBONE_DEBOUNCE_MAX_DELAY: Duration = Duration::from_secs(2);
const BACKBONE_RETRY_BACKOFF_MS: [u64; 5] = [500, 1000, 2000, 4000, 8000];
const BACKBONE_MAX_CONSECUTIVE_FAILURES: usize = 6;

static LAST_PUBLISHED_RELAY_DIRECTIVES: std::sync::LazyLock<
    dashmap::DashMap<ObjectId, CachedTenantRelayDirectives>,
> = std::sync::LazyLock::new(dashmap::DashMap::new);

struct BackboneReconcileSlot {
    dirty_gen: AtomicU64,
    active: AtomicBool,
    first_dirty_at_ms: AtomicI64,
    last_dirty_at_ms: AtomicI64,
    notify: tokio::sync::Notify,
}

static BACKBONE_RECONCILE_SLOTS: std::sync::LazyLock<
    dashmap::DashMap<ObjectId, Arc<BackboneReconcileSlot>>,
> = std::sync::LazyLock::new(dashmap::DashMap::new);

fn backbone_now_ms() -> i64 {
    now_ms_truncated().timestamp_millis()
}

fn backbone_jitter_unit() -> f64 {
    use rand::Rng;
    rand::rng().random_range(0.0..1.0)
}

fn backbone_retry_delay_ms(attempt: usize, jitter_unit: f64) -> u64 {
    let base = BACKBONE_RETRY_BACKOFF_MS[attempt.min(BACKBONE_RETRY_BACKOFF_MS.len() - 1)];
    let clamped = jitter_unit.clamp(0.0, 1.0);
    let min_ms = (base / 2).max(100);
    min_ms + (((base - min_ms) as f64) * clamped) as u64
}

pub(crate) fn diff_published_directives_for_revision(
    cached: Option<&CachedTenantRelayDirectives>,
    current_zone_revision: u64,
    desired: &[(ObjectId, PublishedRelayDirective)],
) -> Vec<(ObjectId, PublishedRelayDirective)> {
    let valid_cache = cached.filter(|c| c.zone_revision == current_zone_revision);
    desired
        .iter()
        .filter(|(aid, dir)| {
            // Always re-deliver any pending failed recipient (serving OR withdrawal)
            // regardless of revision or current desired directive.
            if cached.is_some_and(|c| c.pending_recipients.contains(aid)) {
                return true;
            }
            match valid_cache {
                Some(c) => {
                    if dir.serve {
                        c.directives.get(aid) != Some(dir)
                    } else {
                        c.directives.get(aid).is_some_and(|prev| prev.serve)
                    }
                }
                // Cache absent OR DB `zone_revision` moved since this pod's last
                // commit (e.g. another pod published in between): treat cache as
                // stale and do NOT suppress.
                None => true,
            }
        })
        .cloned()
        .collect()
}

/// Apply one recipient's delivery outcome (local Hub enqueue AND cross-pod
/// Redis publish) to the tenant directive cache.
///
/// Only caches a directive (or prunes a disabled relay) when BOTH local and
/// remote deliveries succeeded; on ANY failure, unconditionally invalidates
/// any previously cached directive for `aid` and marks `aid` in
/// `pending_recipients` so reverting back to an earlier directive before retry
/// never suppresses the corrective delivery.
pub(crate) fn apply_directive_delivery_result(
    cache: &mut CachedTenantRelayDirectives,
    aid: ObjectId,
    dir: PublishedRelayDirective,
    local_ok: bool,
    remote_ok: bool,
) -> bool {
    if local_ok && remote_ok {
        if dir.serve {
            cache.directives.insert(aid, dir);
        } else {
            cache.directives.remove(&aid);
        }
        cache.pending_recipients.remove(&aid);
        true
    } else {
        cache.directives.remove(&aid);
        cache.pending_recipients.insert(aid);
        false
    }
}

/// Invalidate any cached clean directive for `aid` and mark it pending for
/// retry (used when post-delivery authoritative `backbone_probe_targets`
/// refresh fails locally or cross-pod).
fn mark_relay_directive_pending(tenant_id: ObjectId, aid: ObjectId) {
    LAST_PUBLISHED_RELAY_DIRECTIVES
        .entry(tenant_id)
        .and_modify(|entry| {
            entry.directives.remove(&aid);
            entry.pending_recipients.insert(aid);
        })
        .or_insert_with(|| {
            let mut pending = HashSet::new();
            pending.insert(aid);
            CachedTenantRelayDirectives {
                zone_revision: 0,
                directives: HashMap::new(),
                pending_recipients: pending,
            }
        });
}

/// Refresh authoritative `backbone_offers` and deliver a targeted full netmap
/// to a serving relay `aid` on whichever pod owns its socket (local pod directly
/// AND cross-pod via `overlay_policy_sync` with `reason = "backbone_probe_refresh"`).
async fn refresh_serving_relay_backbone_probes_checked(
    state: &NetworkState,
    tenant_id: ObjectId,
    aid: ObjectId,
    context: &'static str,
) -> bool {
    let local_ok =
        crate::overlay::repush_full_netmap_for_agent_checked(state, tenant_id, aid).await;
    if !local_ok {
        warn!(
            %tenant_id,
            agent = %aid,
            context,
            "network zones: local backbone_probe_targets refresh failed; retaining dirty state for retry"
        );
    }
    let remote_ok = match meshharbor_mod_fleet::ctrl::publish_rc_ctrl_checked(
        &state.fleet,
        "overlay_policy_sync",
        serde_json::json!({
            "db": state.core.db.name(),
            "tenant_id": tenant_id.to_hex(),
            "agent_id": aid.to_hex(),
            "reason": "backbone_probe_refresh",
        }),
    )
    .await
    {
        Ok(()) => true,
        Err(e) => {
            warn!(
                %tenant_id,
                agent = %aid,
                context,
                %e,
                "network zones: cross-pod backbone_probe_refresh publish failed; retaining dirty state for retry"
            );
            false
        }
    };
    local_ok && remote_ok
}

async fn deliver_peer_relay_serve_checked(
    state: &NetworkState,
    tenant_id: ObjectId,
    relay: &Agent,
    aid: ObjectId,
    dir: &PublishedRelayDirective,
    zone_rev: u64,
    context: &'static str,
) -> (bool, bool) {
    let rev = effective_peer_relay_serve_revision(zone_rev, dir.peer_relay_revision);
    let local_pushed = state.fleet.rc_hub.push_peer_relay_serve(
        tenant_id,
        aid,
        dir.serve,
        Some(rev),
        dir.endpoints.clone(),
    );
    let locally_connected = state.fleet.rc_hub.agent_org(aid) == Some(tenant_id);
    let local_expected = locally_connected
        && (relay
            .capabilities
            .has_rpc(meshharbor_remote_control::models::RpcCap::RelayControl)
            || state.fleet.rc_hub.agent_supports_relay_server(aid) == Some(true));
    let local_ok = local_pushed || !local_expected;
    if !local_ok {
        warn!(
            %tenant_id,
            agent = %aid,
            serve = dir.serve,
            revision = rev,
            context,
            "network zones: local Hub peer_relay_serve enqueue failed; retaining dirty state for retry"
        );
    }

    let ctrl_res = meshharbor_mod_fleet::ctrl::publish_rc_ctrl_checked(
        &state.fleet,
        "peer_relay_serve",
        serde_json::json!({
            "tenant_id": tenant_id.to_hex(),
            "agent_id": aid.to_hex(),
            "serve": dir.serve,
            "revision": rev,
            "backbone_endpoints": dir.endpoints,
        }),
    )
    .await;
    let remote_ok = match ctrl_res {
        Ok(()) => true,
        Err(e) => {
            warn!(
                %tenant_id,
                agent = %aid,
                serve = dir.serve,
                revision = rev,
                context,
                %e,
                "network zones: cross-pod peer_relay_serve publish failed; retaining dirty state for retry"
            );
            false
        }
    };
    (local_ok, remote_ok)
}

fn snapshot_published_directives(tenant_id: ObjectId) -> Option<CachedTenantRelayDirectives> {
    LAST_PUBLISHED_RELAY_DIRECTIVES
        .get(&tenant_id)
        .map(|entry| entry.value().clone())
}

fn store_published_directives(tenant_id: ObjectId, mut next: CachedTenantRelayDirectives) {
    if next.directives.len() > MAX_CACHED_RELAYS_PER_TENANT {
        let mut keys: Vec<ObjectId> = next.directives.keys().copied().collect();
        keys.sort_unstable();
        for k in keys.into_iter().skip(MAX_CACHED_RELAYS_PER_TENANT) {
            next.directives.remove(&k);
        }
    }
    if next.pending_recipients.len() > MAX_CACHED_RELAYS_PER_TENANT {
        let mut keys: Vec<ObjectId> = next.pending_recipients.iter().copied().collect();
        keys.sort_unstable();
        for k in keys.into_iter().skip(MAX_CACHED_RELAYS_PER_TENANT) {
            next.pending_recipients.remove(&k);
        }
    }
    if !LAST_PUBLISHED_RELAY_DIRECTIVES.contains_key(&tenant_id)
        && LAST_PUBLISHED_RELAY_DIRECTIVES.len() >= MAX_CACHED_RELAY_DIRECTIVE_TENANTS
    {
        LAST_PUBLISHED_RELAY_DIRECTIVES.clear();
    }
    if next.directives.is_empty() && next.pending_recipients.is_empty() {
        LAST_PUBLISHED_RELAY_DIRECTIVES.remove(&tenant_id);
    } else {
        LAST_PUBLISHED_RELAY_DIRECTIVES.insert(tenant_id, next);
    }
}

/// Clear cached last-published relay directives for `tenant_id`.
pub fn invalidate_relay_directive_cache(tenant_id: ObjectId) {
    LAST_PUBLISHED_RELAY_DIRECTIVES.remove(&tenant_id);
}

fn cleanup_backbone_reconcile_slot(tenant_id: ObjectId, slot: Arc<BackboneReconcileSlot>) {
    drop(slot);
    BACKBONE_RECONCILE_SLOTS.remove_if(&tenant_id, |_, existing| {
        Arc::strong_count(existing) == 1 && !existing.active.load(Ordering::Acquire)
    });
}

/// Schedule a per-tenant debounced (500 ms trailing, 2 s max delay), single-flight
/// dirty-generation backbone endpoint reconciliation off the caller's critical section.
pub fn schedule_relay_backbone_sync(state: &NetworkState, tenant_id: ObjectId) {
    let slot = BACKBONE_RECONCILE_SLOTS
        .entry(tenant_id)
        .or_insert_with(|| {
            Arc::new(BackboneReconcileSlot {
                dirty_gen: AtomicU64::new(0),
                active: AtomicBool::new(false),
                first_dirty_at_ms: AtomicI64::new(0),
                last_dirty_at_ms: AtomicI64::new(0),
                notify: tokio::sync::Notify::new(),
            })
        })
        .value()
        .clone();
    let now_ms = backbone_now_ms();
    slot.last_dirty_at_ms.store(now_ms, Ordering::Release);
    let _ = slot
        .first_dirty_at_ms
        .compare_exchange(0, now_ms, Ordering::AcqRel, Ordering::Acquire);
    slot.dirty_gen.fetch_add(1, Ordering::AcqRel);
    slot.notify.notify_one();

    if slot
        .active
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let st = state.clone();
    tokio::spawn(async move {
        let mut consecutive_failures = 0usize;
        loop {
            // Trailing debounce (500 ms) capped by max delay (2 s) from the
            // first dirty event in this burst.
            loop {
                let now_ms = backbone_now_ms();
                let last_ms = slot.last_dirty_at_ms.load(Ordering::Acquire);
                let first_ms = slot.first_dirty_at_ms.load(Ordering::Acquire);
                let trailing_due = last_ms.saturating_add(BACKBONE_DEBOUNCE_TRAILING.as_millis() as i64);
                let max_due = if first_ms > 0 {
                    first_ms.saturating_add(BACKBONE_DEBOUNCE_MAX_DELAY.as_millis() as i64)
                } else {
                    trailing_due
                };
                let target_ms = trailing_due.min(max_due);
                let remaining_ms = target_ms.saturating_sub(now_ms);
                if remaining_ms <= 0 {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(remaining_ms as u64)) => break,
                    _ = slot.notify.notified() => {}
                }
            }

            let seen_gen = slot.dirty_gen.load(Ordering::Acquire);
            slot.first_dirty_at_ms.store(0, Ordering::Release);

            match reconcile_relay_backbone_endpoints_if_changed(&st, tenant_id).await {
                Ok(_) => {
                    consecutive_failures = 0;
                    if slot.dirty_gen.load(Ordering::Acquire) != seen_gen {
                        continue;
                    }
                    slot.active.store(false, Ordering::Release);
                    if slot.dirty_gen.load(Ordering::Acquire) != seen_gen
                        && slot
                            .active
                            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                            .is_ok()
                    {
                        continue;
                    }
                    break;
                }
                Err(()) => {
                    if slot.dirty_gen.load(Ordering::Acquire) != seen_gen {
                        consecutive_failures = 0;
                        continue;
                    }
                    if consecutive_failures >= BACKBONE_MAX_CONSECUTIVE_FAILURES {
                        warn!(
                            %tenant_id,
                            attempts = consecutive_failures,
                            "network zones: backbone endpoint reconciliation failed repeatedly; deferring until next change"
                        );
                        slot.active.store(false, Ordering::Release);
                        if slot.dirty_gen.load(Ordering::Acquire) != seen_gen
                            && slot
                                .active
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                        {
                            consecutive_failures = 0;
                            continue;
                        }
                        break;
                    }
                    let delay_ms =
                        backbone_retry_delay_ms(consecutive_failures, backbone_jitter_unit());
                    consecutive_failures += 1;
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                        _ = slot.notify.notified() => {}
                    }
                }
            }
        }
        cleanup_backbone_reconcile_slot(tenant_id, slot);
    });
}

async fn load_consistent_relay_backbone_parts(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Option<(
    Option<meshharbor_remote_control::models::OverlayNetwork>,
    Vec<Agent>,
    Vec<Agent>,
    HashMap<ObjectId, OverlayNode>,
)> {
    for _ in 0..5 {
        let net_before = match state.overlay_networks.find_for_tenant(tenant_id).await {
            Ok(n) => n,
            Err(_) => return None,
        };
        let Ok(active_agents) = state
            .fleet
            .agents
            .list_all_active_for_tenant(tenant_id)
            .await
        else {
            return None;
        };
        let mut relays: Vec<Agent> = active_agents
            .iter()
            .filter(|a| a.peer_relay_policy.serve)
            .cloned()
            .collect();
        relays.sort_by_key(|a| a.id);
        let has_zones = net_before.as_ref().is_some_and(|n| !n.zones.is_empty());
        let mut live_nodes = HashMap::new();
        if has_zones {
            let machine_ids: Vec<String> = relays.iter().map(|p| p.machine_id.clone()).collect();
            let Ok(mut by_machine) = state
                .overlay_nodes
                .find_live_by_tenant_and_machines(tenant_id, &machine_ids)
                .await
            else {
                return None;
            };
            for peer in &relays {
                let Some(peer_aid) = peer.id else { continue };
                if let Some(node) = by_machine.remove(&peer.machine_id) {
                    live_nodes.insert(peer_aid, node);
                }
            }
        }
        let net_after = match state.overlay_networks.find_for_tenant(tenant_id).await {
            Ok(n) => n,
            Err(_) => return None,
        };
        let matched = match (&net_before, &net_after) {
            (None, None) => true,
            (Some(a), Some(b)) => a.zone_revision == b.zone_revision,
            _ => false,
        };
        if matched {
            return Some((net_before, active_agents, relays, live_nodes));
        }
    }
    None
}

/// Diff-suppressed dynamic backbone endpoint reconciliation for `tenant_id`.
///
/// Computes every relay's canonical effective `(serve, backbone_endpoints,
/// peer_relay_revision)` directive and compares against the bounded per-tenant
/// cache. If nothing changed, returns `Ok(false)` with ZERO `zone_revision` /
/// `auth_revision` bumps and ZERO `PeerRelayServe` pushes.
///
/// Only when a material diff exists does it atomically advance ONLY
/// `zone_revision` via CAS (`advance_backbone_generation_if_current`) and
/// publish `PeerRelayServe` exclusively to relays whose effective directive
/// changed.
pub async fn reconcile_relay_backbone_endpoints_if_changed(
    state: &NetworkState,
    tenant_id: ObjectId,
) -> Result<bool, ()> {
    let lock = tenant_zone_publish_lock(tenant_id);
    let _guard = lock.lock().await;

    let Some((net, active_agents, relays, live_nodes)) =
        load_consistent_relay_backbone_parts(state, tenant_id).await
    else {
        return Err(());
    };
    let Some(net) = net else {
        return Ok(false);
    };
    let cached = snapshot_published_directives(tenant_id);
    let has_pending = cached
        .as_ref()
        .is_some_and(|c| !c.pending_recipients.is_empty());
    let has_cached_serving = cached
        .as_ref()
        .is_some_and(|c| c.directives.values().any(|d| d.serve));
    if net.zones.is_empty() && !has_pending && !has_cached_serving {
        return Ok(false);
    }
    let zone_rev = net.zone_revision;
    let overlay_cidr = net.cidr.as_str();
    let snap = TenantZoneSnapshot::from_parts(state, zone_rev, net.zones.clone(), &active_agents);

    let active_agent_ids: HashSet<ObjectId> = active_agents.iter().filter_map(|a| a.id).collect();
    let mut targets: Vec<Agent> = if net.zones.is_empty() {
        Vec::new()
    } else {
        relays.clone()
    };
    // Preserve notifications for any previously published serving relay or
    // previously failed recipient (serving OR withdrawal) that is still active,
    // including when `net.zones` became empty.
    if let Some(prev) = cached.as_ref() {
        for (prev_aid, prev_dir) in &prev.directives {
            if prev_dir.serve
                && !targets.iter().any(|r| r.id == Some(*prev_aid))
                && let Some(row) = active_agents.iter().find(|a| a.id == Some(*prev_aid))
            {
                targets.push(row.clone());
            }
        }
        for pending_aid in &prev.pending_recipients {
            if !targets.iter().any(|r| r.id == Some(*pending_aid))
                && let Some(row) = active_agents.iter().find(|a| a.id == Some(*pending_aid))
            {
                targets.push(row.clone());
            }
        }
    }
    targets.sort_by_key(|a| a.id);

    let mut relay_by_id: HashMap<ObjectId, Agent> = HashMap::with_capacity(targets.len());
    let mut desired_by_id: HashMap<ObjectId, PublishedRelayDirective> =
        HashMap::with_capacity(targets.len());
    let mut desired_list: Vec<(ObjectId, PublishedRelayDirective)> =
        Vec::with_capacity(targets.len());
    for relay in &targets {
        let Some(aid) = relay.id else { continue };
        let endpoints = snap.effective_backbone_endpoints_from_consistent_parts(
            state,
            overlay_cidr,
            relay,
            &relays,
            &live_nodes,
        );
        let dir = PublishedRelayDirective {
            serve: relay.peer_relay_policy.serve,
            endpoints,
            peer_relay_revision: relay.peer_relay_revision,
        };
        relay_by_id.insert(aid, relay.clone());
        desired_by_id.insert(aid, dir.clone());
        desired_list.push((aid, dir));
    }

    let changed = diff_published_directives_for_revision(cached.as_ref(), zone_rev, &desired_list);
    if changed.is_empty() {
        return Ok(false);
    }

    // Reserve one new `zone_revision` ONLY (never `auth_revision`!) via CAS
    // BEFORE publishing any changed directive. A lost CAS or store error
    // returns `Err(())` without publishing a mismatched payload.
    let new_zone_rev = match state
        .overlay_networks
        .advance_backbone_generation_if_current(tenant_id, zone_rev)
        .await
    {
        Ok(Some(updated)) => {
            invalidate_tenant_cache(state, tenant_id);
            updated.zone_revision
        }
        Ok(None) => return Err(()),
        Err(e) => {
            warn!(%tenant_id, %e, "network zones: backbone generation CAS failed");
            return Err(());
        }
    };

    let mut next_cache = match cached {
        Some(mut prev) if prev.zone_revision == zone_rev => {
            prev.zone_revision = new_zone_rev;
            prev.directives.retain(|aid, _| desired_by_id.contains_key(aid));
            prev.pending_recipients
                .retain(|aid| active_agent_ids.contains(aid));
            prev
        }
        Some(mut stale) => {
            // Cache came from an older `zone_revision`: do not carry forward
            // unverified directives as clean, only retain still-active pending
            // recipients until redelivered.
            stale
                .pending_recipients
                .retain(|aid| active_agent_ids.contains(aid));
            CachedTenantRelayDirectives {
                zone_revision: new_zone_rev,
                directives: HashMap::new(),
                pending_recipients: stale.pending_recipients,
            }
        }
        None => CachedTenantRelayDirectives {
            zone_revision: new_zone_rev,
            directives: HashMap::new(),
            pending_recipients: HashSet::new(),
        },
    };
    // Pre-invalidate every changed recipient before advancing delivery so even
    // a mid-loop abort never retains stale cached directives under `new_zone_rev`.
    for (aid, _) in &changed {
        next_cache.directives.remove(aid);
        next_cache.pending_recipients.insert(*aid);
    }
    let mut any_failed = false;
    let mut refreshed_serving_relays: Vec<ObjectId> = Vec::new();

    for (aid, dir) in changed {
        let still_current = match state.overlay_networks.find_for_tenant(tenant_id).await {
            Ok(Some(cur)) => {
                cur.zone_revision <= new_zone_rev
                    && (!cur.zones.is_empty() || net.zones.is_empty())
            }
            _ => false,
        };
        if !still_current {
            store_published_directives(tenant_id, next_cache);
            return Err(());
        }
        let Some(relay) = relay_by_id.get(&aid) else {
            continue;
        };
        let (local_ok, remote_ok) = deliver_peer_relay_serve_checked(
            state,
            tenant_id,
            relay,
            aid,
            &dir,
            new_zone_rev,
            "reconcile",
        )
        .await;
        let is_serving = dir.serve;
        let delivered =
            apply_directive_delivery_result(&mut next_cache, aid, dir, local_ok, remote_ok);
        if !delivered {
            any_failed = true;
        } else if is_serving {
            refreshed_serving_relays.push(aid);
        }
    }
    store_published_directives(tenant_id, next_cache);
    drop(_guard);

    // P1-3: refresh server-side `backbone_offers` and push a targeted full
    // netmap on the socket-owning pod (local + cross-pod) for every serving
    // relay whose directive changed, retaining dirty state for retry on failure.
    let mut probe_failed_relays: Vec<ObjectId> = Vec::new();
    for aid in refreshed_serving_relays {
        if !refresh_serving_relay_backbone_probes_checked(state, tenant_id, aid, "reconcile").await
        {
            probe_failed_relays.push(aid);
            any_failed = true;
        }
    }
    if !probe_failed_relays.is_empty() {
        let _retry_guard = lock.lock().await;
        for aid in probe_failed_relays {
            mark_relay_directive_pending(tenant_id, aid);
        }
    }

    if any_failed {
        Err(())
    } else {
        Ok(true)
    }
}

fn tenant_zone_publish_lock(tenant_id: ObjectId) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: std::sync::OnceLock<dashmap::DashMap<ObjectId, Arc<tokio::sync::Mutex<()>>>> =
        std::sync::OnceLock::new();
    LOCKS
        .get_or_init(dashmap::DashMap::new)
        .entry(tenant_id)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .value()
        .clone()
}

#[derive(Clone, Debug)]
pub struct AgentZoneFacts {
    pub pinned_zone_id: Option<String>,
    pub country_code: Option<String>,
    pub physical_country: Option<String>,
    pub physical_seen_at_ms: Option<i64>,
    pub default_route_vpn: bool,
    pub last_clean_zone_id: Option<String>,
}

/// Immutable per-tenant snapshot of Logical Network Zones and active agent facts.
#[derive(Clone, Default)]
pub struct TenantZoneSnapshot {
    pub revision: u64,
    pub zones: Vec<NetworkZone>,
    /// True when reading `OverlayNetwork` or active `Agent` rows failed:
    /// new admissions fail closed; reconcile/DERP rebuild preserves live state.
    pub read_failed: bool,
    /// True when concurrent `zone_revision` bumps prevented a linearizable
    /// snapshot after bounded retries; never publishes stale Hub/WS state.
    pub superseded: bool,
    agents_loaded: bool,
    agents: HashMap<ObjectId, AgentZoneFacts>,
    /// Active approved (`serve == true`) gateway `agent_id`s per `zone.id` (preserving config order).
    zone_gateways_ordered: HashMap<String, Vec<ObjectId>>,
    zone_gateways: HashMap<String, HashSet<ObjectId>>,
    /// Uppercase ISO-3166-1 alpha-2 STUN/TURN countries permitted for `zone.id`.
    zone_infra_countries: HashMap<String, HashSet<String>>,
    /// FR-124 — per `zone.id`: may its devices relay through THIS server's
    /// `/derp` (the centre)? `true` for a zone that is not `RouterOnly`;
    /// for a strict zone, only when the centre's public host sits in the
    /// zone's countries. A missing entry is `false` (fail closed).
    zone_central_relay_ok: HashMap<String, bool>,
    geoip: Option<Arc<GeoIp>>,
    captured_at_ms: i64,
}

impl std::fmt::Debug for TenantZoneSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantZoneSnapshot")
            .field("revision", &self.revision)
            .field("zones", &self.zones)
            .field("read_failed", &self.read_failed)
            .field("superseded", &self.superseded)
            .finish_non_exhaustive()
    }
}

impl TenantZoneSnapshot {
    pub fn empty(revision: u64) -> Self {
        Self {
            revision,
            ..Self::default()
        }
    }

    pub fn failed() -> Self {
        Self {
            read_failed: true,
            ..Self::default()
        }
    }

    pub fn superseded() -> Self {
        Self {
            superseded: true,
            ..Self::default()
        }
    }

    pub fn has_zones(&self) -> bool {
        !self.zones.is_empty()
    }

    pub fn from_parts(
        state: &NetworkState,
        revision: u64,
        zones: Vec<NetworkZone>,
        active_agents: &[Agent],
    ) -> Self {
        let captured_at_ms = now_ms_truncated().timestamp_millis();
        let mut agents = HashMap::with_capacity(active_agents.len());
        let mut serving_countries: HashMap<ObjectId, Option<String>> = HashMap::new();
        for a in active_agents {
            let Some(aid) = a.id else { continue };
            let cc = agent_effective_country(&state.fleet, a);
            let phys_cc = physical_ip_country(&state.fleet, a.physical_public_ip.as_deref());
            if a.peer_relay_policy.serve {
                serving_countries.insert(aid, cc.clone());
            }
            agents.insert(
                aid,
                AgentZoneFacts {
                    pinned_zone_id: a.pinned_zone_id.clone(),
                    country_code: cc,
                    physical_country: phys_cc,
                    physical_seen_at_ms: a.physical_seen_at.map(|dt| dt.timestamp_millis()),
                    default_route_vpn: a.capabilities.default_route_vpn,
                    last_clean_zone_id: a.last_clean_zone_id.clone(),
                },
            );
        }
        Self::finish_from_maps(state, revision, zones, agents, serving_countries, captured_at_ms)
    }

    pub fn from_projections(
        state: &NetworkState,
        revision: u64,
        zones: Vec<NetworkZone>,
        active_agents: &[AgentZoneProjection],
    ) -> Self {
        let captured_at_ms = now_ms_truncated().timestamp_millis();
        let mut agents = HashMap::with_capacity(active_agents.len());
        let mut serving_countries: HashMap<ObjectId, Option<String>> = HashMap::new();
        for a in active_agents {
            let cc = effective_country_from_sources(
                &state.fleet,
                Some(a.id),
                a.public_ip.as_deref(),
                &a.peer_relay_static_endpoints,
            );
            let phys_cc = physical_ip_country(&state.fleet, a.physical_public_ip.as_deref());
            if a.peer_relay_serve {
                serving_countries.insert(a.id, cc.clone());
            }
            agents.insert(
                a.id,
                AgentZoneFacts {
                    pinned_zone_id: a.pinned_zone_id.clone(),
                    country_code: cc,
                    physical_country: phys_cc,
                    physical_seen_at_ms: a.physical_seen_at.map(|dt| dt.timestamp_millis()),
                    default_route_vpn: a.default_route_vpn,
                    last_clean_zone_id: a.last_clean_zone_id.clone(),
                },
            );
        }
        Self::finish_from_maps(state, revision, zones, agents, serving_countries, captured_at_ms)
    }

    fn finish_from_maps(
        state: &NetworkState,
        revision: u64,
        zones: Vec<NetworkZone>,
        agents: HashMap<ObjectId, AgentZoneFacts>,
        serving_countries: HashMap<ObjectId, Option<String>>,
        captured_at_ms: i64,
    ) -> Self {
        if zones.is_empty() {
            return Self {
                revision,
                zones,
                read_failed: false,
                superseded: false,
                agents_loaded: true,
                agents,
                zone_gateways_ordered: HashMap::new(),
                zone_gateways: HashMap::new(),
                zone_infra_countries: HashMap::new(),
                zone_central_relay_ok: HashMap::new(),
                geoip: Some(state.core.geoip.clone()),
                captured_at_ms,
            };
        }
        let central = central_relay_url(state);

        let mut zone_gateways_ordered = HashMap::with_capacity(zones.len());
        let mut zone_gateways = HashMap::with_capacity(zones.len());
        let mut zone_infra_countries = HashMap::with_capacity(zones.len());
        let mut zone_central_relay_ok = HashMap::with_capacity(zones.len());
        for z in &zones {
            let mut ordered = Vec::new();
            let mut set = HashSet::new();
            let mut gateway_countries = Vec::new();
            for gw_hex in &z.gateway_relay_ids {
                if let Ok(gw_id) = ObjectId::parse_str(gw_hex)
                    && let Some(gw_cc) = serving_countries.get(&gw_id)
                {
                    if set.insert(gw_id) {
                        ordered.push(gw_id);
                    }
                    if let Some(cc) = gw_cc {
                        gateway_countries.push(cc.clone());
                    }
                }
            }
            zone_gateways_ordered.insert(z.id.clone(), ordered);
            zone_gateways.insert(z.id.clone(), set);
            let infra = meshharbor_mod_fleet::hub::zone_infra_countries(
                &z.auto_countries,
                gateway_countries,
            );
            zone_central_relay_ok.insert(
                z.id.clone(),
                z.cross_zone_mode != CrossZoneMode::RouterOnly
                    || url_matches_countries(state, &central, &infra),
            );
            zone_infra_countries.insert(z.id.clone(), infra);
        }

        Self {
            revision,
            zones,
            read_failed: false,
            superseded: false,
            agents_loaded: true,
            agents,
            zone_gateways_ordered,
            zone_gateways,
            zone_infra_countries,
            zone_central_relay_ok,
            geoip: Some(state.core.geoip.clone()),
            captured_at_ms,
        }
    }

    /// Linearizable double-checked snapshot loader (`net1 -> projected_agents -> net2`
    /// with `net1.zone_revision == net2.zone_revision`, up to 5 attempts).
    /// Captures cache slot epochs BEFORE loading from DB and publishes via
    /// epoch-fenced, revision-monotonic `put_if_epoch_and` so a concurrent
    /// revision `R+1` write/invalidation can never be overwritten by revision `R` (`P1-21`).
    pub async fn load_consistent(state: &NetworkState, tenant_id: ObjectId) -> Self {
        for _ in 0..5 {
            let net_epoch = state
                .core
                .control_cache
                .overlay_network
                .capture_epoch(&tenant_id);
            let agents_epoch = state
                .core
                .control_cache
                .tenant_zone_agents
                .capture_epoch(&tenant_id);
            let snap_epoch = state
                .overlay_caches
                .zone_snapshot
                .capture_epoch(&tenant_id);

            let net1 = match state.overlay_networks.find_for_tenant(tenant_id).await {
                Ok(n) => n,
                Err(e) => {
                    warn!(%tenant_id, %e, "network zones: overlay_networks read failed");
                    return Self::failed();
                }
            };
            let active_agents = match state
                .fleet
                .agents
                .list_zone_projections_for_tenant(tenant_id)
                .await
            {
                Ok(rows) => Arc::new(rows),
                Err(e) => {
                    warn!(%tenant_id, %e, "network zones: active agent zone projections read failed");
                    return Self::failed();
                }
            };
            let net2 = match state.overlay_networks.find_for_tenant(tenant_id).await {
                Ok(n) => n,
                Err(e) => {
                    warn!(%tenant_id, %e, "network zones: overlay_networks confirm read failed");
                    return Self::failed();
                }
            };
            match (net1, net2) {
                (None, None) => {
                    let _ = state
                        .core
                        .control_cache
                        .tenant_zone_agents
                        .put_if_epoch(tenant_id, agents_epoch, Arc::clone(&active_agents));
                    let snap = Self::from_projections(state, 0, Vec::new(), &active_agents);
                    let _ = state.overlay_caches.zone_snapshot.put_if_epoch_and(
                        tenant_id,
                        snap_epoch,
                        Arc::new(snap.clone()),
                        |cur| cur.revision == 0,
                    );
                    return snap;
                }
                (Some(n1), Some(n2)) if n1.zone_revision == n2.zone_revision => {
                    let net_arc = Arc::new(n1);
                    let new_zone_rev = net_arc.zone_revision;
                    let new_auth_rev = net_arc.auth_revision;
                    let _ = state
                        .core
                        .control_cache
                        .overlay_network
                        .put_if_epoch_and(
                            tenant_id,
                            net_epoch,
                            Arc::clone(&net_arc),
                            |cur| {
                                new_zone_rev >= cur.zone_revision
                                    && new_auth_rev >= cur.auth_revision
                            },
                        );
                    let _ = state
                        .core
                        .control_cache
                        .tenant_zone_agents
                        .put_if_epoch(tenant_id, agents_epoch, Arc::clone(&active_agents));
                    state
                        .overlay_caches
                        .record_tenant_auth_rev(tenant_id, net_arc.auth_revision);
                    let snap = Self::from_projections(
                        state,
                        net_arc.zone_revision,
                        net_arc.zones.clone(),
                        &active_agents,
                    );
                    let _ = state.overlay_caches.zone_snapshot.put_if_epoch_and(
                        tenant_id,
                        snap_epoch,
                        Arc::new(snap.clone()),
                        |cur| snap.revision >= cur.revision,
                    );
                    return snap;
                }
                _ => continue,
            }
        }
        Self::superseded()
    }

    pub async fn load(state: &NetworkState, tenant_id: ObjectId) -> Self {
        if let Some(hit) = state.overlay_caches.zone_snapshot.get_cached(&tenant_id) {
            return (*hit).clone();
        }
        let snap_epoch = state
            .overlay_caches
            .zone_snapshot
            .capture_epoch(&tenant_id);
        let net_opt = match state
            .core
            .control_cache
            .overlay_network
            .get_or_load(&tenant_id, || async {
                match state.overlay_networks.find_for_tenant(tenant_id).await {
                    Ok(Some(net)) => Ok(Arc::new(net)),
                    Ok(None) => Err(DaoError::NotFound),
                    Err(e) => Err(e),
                }
            })
            .await
        {
            Ok(net) => Some(net),
            Err(DaoError::NotFound) => None,
            Err(e) => {
                warn!(%tenant_id, %e, "network zones: cached overlay_network load failed");
                return Self::failed();
            }
        };
        let active_agents = match state
            .core
            .control_cache
            .tenant_zone_agents
            .get_or_load(&tenant_id, || async {
                state
                    .fleet
                    .agents
                    .list_zone_projections_for_tenant(tenant_id)
                    .await
                    .map(Arc::new)
            })
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                warn!(%tenant_id, %e, "network zones: cached tenant_zone_agents load failed");
                return Self::failed();
            }
        };
        let (revision, zones) = match net_opt {
            Some(net) => {
                state
                    .overlay_caches
                    .record_tenant_auth_rev(tenant_id, net.auth_revision);
                (net.zone_revision, net.zones.clone())
            }
            None => (0, Vec::new()),
        };
        let snap = Self::from_projections(state, revision, zones, &active_agents);
        let _ = state.overlay_caches.zone_snapshot.put_if_epoch_and(
            tenant_id,
            snap_epoch,
            Arc::new(snap.clone()),
            |cur| snap.revision >= cur.revision,
        );
        snap
    }

    async fn is_still_current_for_publish(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
    ) -> bool {
        if self.read_failed || self.superseded {
            return false;
        }
        match state.overlay_networks.find_for_tenant(tenant_id).await {
            Ok(None) => self.revision == 0 && self.zones.is_empty(),
            Ok(Some(cur)) => {
                cur.zone_revision <= self.revision
                    && (!self.zones.is_empty() || cur.zones.is_empty())
            }
            Err(_) => false,
        }
    }

    pub fn resolve_agent_with_source_and_fallback_country(
        &self,
        agent_id: ObjectId,
        fallback_cc: Option<&str>,
    ) -> (DeviceZoneResolution<'_>, Option<ZoneSource>) {
        if self.read_failed || self.superseded {
            return (DeviceZoneResolution::UnresolvedStrict, None);
        }
        if !self.has_zones() {
            return (DeviceZoneResolution::Unconfigured, None);
        }
        let Some(facts) = self.agents.get(&agent_id) else {
            return (DeviceZoneResolution::UnresolvedStrict, None);
        };
        let cc = facts.country_code.as_deref().or(fallback_cc);
        let now_ms = if self.captured_at_ms > 0 {
            self.captured_at_ms
        } else {
            now_ms_truncated().timestamp_millis()
        };
        resolve_device_zone_with_source(
            &self.zones,
            &DeviceZoneInputs {
                pinned_zone_id: facts.pinned_zone_id.as_deref(),
                physical_country: facts.physical_country.as_deref(),
                physical_seen_at_ms: facts.physical_seen_at_ms,
                egress_country: cc,
                default_route_vpn: facts.default_route_vpn,
                last_clean_zone_id: facts.last_clean_zone_id.as_deref(),
                now_ms,
            },
        )
    }

    pub fn resolve_agent_with_source(
        &self,
        agent_id: ObjectId,
    ) -> (DeviceZoneResolution<'_>, Option<ZoneSource>) {
        self.resolve_agent_with_source_and_fallback_country(agent_id, None)
    }

    pub fn resolve_agent_with_fallback_country(
        &self,
        agent_id: ObjectId,
        fallback_cc: Option<&str>,
    ) -> DeviceZoneResolution<'_> {
        self.resolve_agent_with_source_and_fallback_country(agent_id, fallback_cc)
            .0
    }

    pub fn resolve_agent(&self, agent_id: ObjectId) -> DeviceZoneResolution<'_> {
        self.resolve_agent_with_fallback_country(agent_id, None)
    }

    pub fn resolve_node_sync<'a>(&'a self, node: &OverlayNode) -> DeviceZoneResolution<'a> {
        if self.read_failed || self.superseded {
            return DeviceZoneResolution::UnresolvedStrict;
        }
        if !self.has_zones() {
            return DeviceZoneResolution::Unconfigured;
        }
        let fallback_cc = self
            .geoip
            .as_deref()
            .and_then(|g| node_public_country_with_geoip(g, node));
        match &node.node_ref {
            NodeRef::Agent { agent_id } => {
                self.resolve_agent_with_fallback_country(*agent_id, fallback_cc.as_deref())
            }
            NodeRef::TunnelClient { .. } => {
                resolve_device_zone(&self.zones, None, fallback_cc.as_deref())
            }
        }
    }

    pub fn resolve_node<'a>(
        &'a self,
        _state: &NetworkState,
        node: &OverlayNode,
    ) -> DeviceZoneResolution<'a> {
        self.resolve_node_sync(node)
    }

    pub fn nodes_require_backbone_only_sync(&self, a: &OverlayNode, b: &OverlayNode) -> bool {
        Self::pair_requires_backbone_only(self.resolve_node_sync(a), self.resolve_node_sync(b))
    }

    pub async fn resolve_ref<'a>(
        &'a self,
        state: &NetworkState,
        tenant_id: ObjectId,
        node_ref: &NodeRef,
    ) -> DeviceZoneResolution<'a> {
        if self.read_failed || self.superseded {
            return DeviceZoneResolution::UnresolvedStrict;
        }
        if !self.has_zones() {
            return DeviceZoneResolution::Unconfigured;
        }
        match node_ref {
            NodeRef::Agent { agent_id } => self.resolve_agent(*agent_id),
            NodeRef::TunnelClient { tunnel_client_id } => {
                let cc = tunnel_client_country(state, tenant_id, *tunnel_client_id).await;
                resolve_device_zone(&self.zones, None, cc.as_deref())
            }
        }
    }

    /// Symmetric cross-zone strictness (Codex Invariant #5):
    /// - Legacy (`zones = []`): `false`
    /// - Same resolved zone (`za.id == zb.id`): `false`
    /// - Either endpoint `UnresolvedStrict` or `RouterOnly` across different zones: `true`
    /// - Different resolved zones where BOTH are `DirectPreferred`: `false`
    pub fn pair_requires_backbone_only(
        a: DeviceZoneResolution<'_>,
        b: DeviceZoneResolution<'_>,
    ) -> bool {
        match (a, b) {
            (DeviceZoneResolution::Unconfigured, DeviceZoneResolution::Unconfigured) => false,
            (DeviceZoneResolution::UnresolvedStrict, _)
            | (_, DeviceZoneResolution::UnresolvedStrict) => true,
            (DeviceZoneResolution::Resolved(za), DeviceZoneResolution::Resolved(zb)) => {
                if za.id == zb.id {
                    false
                } else {
                    za.cross_zone_mode == CrossZoneMode::RouterOnly
                        || zb.cross_zone_mode == CrossZoneMode::RouterOnly
                }
            }
            _ => true,
        }
    }

    /// FR-124 — may a device of this resolution relay through the centre's
    /// `/derp`? A zone is a boundary: a strict zone's device uses only relays
    /// inside its countries, and the centre is one relay among them. No zones:
    /// yes; unresolved (or unreadable) under zones: no.
    pub fn central_relay_allowed(&self, res: DeviceZoneResolution<'_>) -> bool {
        match res {
            DeviceZoneResolution::Unconfigured => true,
            DeviceZoneResolution::UnresolvedStrict => false,
            DeviceZoneResolution::Resolved(z) => self
                .zone_central_relay_ok
                .get(&z.id)
                .copied()
                .unwrap_or(false),
        }
    }

    pub fn node_central_relay_allowed_sync(&self, node: &OverlayNode) -> bool {
        self.central_relay_allowed(self.resolve_node_sync(node))
    }

    /// FR-124 — may a device of this resolution relay through the DERP at
    /// `url` (`None` = the centre's)? A regional relay is judged by its own
    /// host's country, as STUN and TURN are.
    pub fn derp_url_allowed(
        &self,
        state: &NetworkState,
        res: DeviceZoneResolution<'_>,
        url: Option<&str>,
    ) -> bool {
        let Some(url) = url else {
            return self.central_relay_allowed(res);
        };
        match res {
            DeviceZoneResolution::Unconfigured => true,
            DeviceZoneResolution::UnresolvedStrict => false,
            DeviceZoneResolution::Resolved(_) => {
                let policy = self.ice_policy_for(res);
                !policy.strict || url_matches_countries(state, url, &policy.allowed_countries)
            }
        }
    }

    pub fn nodes_require_backbone_only(
        &self,
        state: &NetworkState,
        a: &OverlayNode,
        b: &OverlayNode,
    ) -> bool {
        Self::pair_requires_backbone_only(self.resolve_node(state, a), self.resolve_node(state, b))
    }

    pub async fn refs_require_backbone_only(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
        a: &NodeRef,
        b: &NodeRef,
    ) -> bool {
        let ra = self.resolve_ref(state, tenant_id, a).await;
        let rb = self.resolve_ref(state, tenant_id, b).await;
        Self::pair_requires_backbone_only(ra, rb)
    }

    /// Exact gateway relay `agent_id` set for a device when `zones` is configured.
    /// `None` means `zones` is empty (`LegacyUnrestricted`).
    pub fn gateway_set_for(&self, res: DeviceZoneResolution<'_>) -> Option<HashSet<ObjectId>> {
        match res {
            DeviceZoneResolution::Unconfigured => None,
            DeviceZoneResolution::UnresolvedStrict => Some(HashSet::new()),
            DeviceZoneResolution::Resolved(z) => {
                Some(self.zone_gateways.get(&z.id).cloned().unwrap_or_default())
            }
        }
    }

    pub fn gateway_order_for(&self, res: DeviceZoneResolution<'_>) -> Option<&[ObjectId]> {
        match res {
            DeviceZoneResolution::Unconfigured => None,
            DeviceZoneResolution::UnresolvedStrict => Some(&[]),
            DeviceZoneResolution::Resolved(z) => Some(
                self.zone_gateways_ordered
                    .get(&z.id)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]),
            ),
        }
    }

    pub fn ice_policy_for(&self, res: DeviceZoneResolution<'_>) -> AgentZoneIcePolicy {
        let zones = self.zone_route_infos();
        match res {
            DeviceZoneResolution::Unconfigured => AgentZoneIcePolicy {
                policy_revision: self.revision,
                strict: false,
                allowed_countries: HashSet::new(),
                zone: None,
                zones: Arc::new(Vec::new()),
            },
            DeviceZoneResolution::UnresolvedStrict => AgentZoneIcePolicy {
                policy_revision: self.revision,
                strict: true,
                allowed_countries: HashSet::new(),
                zone: None,
                zones,
            },
            DeviceZoneResolution::Resolved(z) => AgentZoneIcePolicy {
                policy_revision: self.revision,
                strict: z.cross_zone_mode == CrossZoneMode::RouterOnly,
                allowed_countries: self
                    .zone_infra_countries
                    .get(&z.id)
                    .cloned()
                    .unwrap_or_default(),
                zone: Some(z.id.clone()),
                zones,
            },
        }
    }

    /// FR-121 — the tenant's zones as the hub routes a remote-desktop session.
    pub fn zone_route_infos(&self) -> Arc<Vec<meshharbor_mod_fleet::hub::ZoneRouteInfo>> {
        meshharbor_mod_fleet::hub::zone_route_infos(&self.zones)
    }

    /// Filter overlay `stun_urls` for `node` and return `(filtered_urls, strict_stun)`.
    pub fn filter_stun_urls_for_node(
        &self,
        state: &NetworkState,
        node: &OverlayNode,
        stun_urls: Vec<String>,
    ) -> (Vec<String>, bool) {
        if self.read_failed || self.superseded {
            return (Vec::new(), true);
        }
        if !self.has_zones() {
            return (stun_urls, false);
        }
        let policy = self.ice_policy_for(self.resolve_node(state, node));
        if !policy.strict {
            return (stun_urls, false);
        }
        let kept = stun_urls
            .into_iter()
            .filter(|u| url_matches_countries(state, u, &policy.allowed_countries))
            .collect();
        (kept, true)
    }

    async fn sync_hub_policy_for_agent_locked(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) {
        if !self.is_still_current_for_publish(state, tenant_id).await {
            return;
        }
        let policy = self.ice_policy_for(self.resolve_agent(agent_id));
        let countries_vec: Vec<String> = policy.allowed_countries.iter().cloned().collect();
        if state
            .fleet
            .rc_hub
            .set_agent_zone_ice_policy(agent_id, policy.clone())
        {
            state
                .fleet
                .rc_hub
                .push_relay_regions_for_agent(tenant_id, agent_id);
        }
        meshharbor_mod_fleet::ctrl::publish_rc_ctrl(
            &state.fleet,
            "zone_policy",
            serde_json::json!({
                "tenant_id": tenant_id.to_hex(),
                "agent_id": agent_id.to_hex(),
                "policy_revision": policy.policy_revision,
                "strict": policy.strict,
                "allowed_countries": countries_vec,
                "zone": policy.zone_json().0,
                "zones": policy.zone_json().1,
            }),
        )
        .await;
    }

    /// Push revisioned Hub ICE policy + `RelayRegions` to a single agent (local + cross-pod).
    pub async fn sync_hub_policy_for_agent(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
        agent_id: ObjectId,
    ) {
        if self.read_failed || self.superseded {
            return;
        }
        let lock = tenant_zone_publish_lock(tenant_id);
        let _guard = lock.lock().await;
        self.sync_hub_policy_for_agent_locked(state, tenant_id, agent_id)
            .await;
    }

    pub fn resolved_zone_id(&self, agent_id: ObjectId) -> Option<&str> {
        if !self.has_zones() || self.read_failed || self.superseded {
            return None;
        }
        self.resolve_agent(agent_id).resolved_zone_id()
    }

    pub fn same_resolved_zone(&self, agent_a: ObjectId, agent_b: ObjectId) -> bool {
        if !self.has_zones() || self.read_failed || self.superseded {
            return false;
        }
        matches!(
            (self.resolve_agent(agent_a), self.resolve_agent(agent_b)),
            (DeviceZoneResolution::Resolved(za), DeviceZoneResolution::Resolved(zb)) if za.id == zb.id
        )
    }

    /// FR-125 — does a link between relays `agent_a` and `agent_b` join
    /// exactly the zones `zone_x` and `zone_y`, in either direction? The one
    /// rule an automatic crossing obeys, checked when it is built
    /// (`path_candidate`) and again whenever the installed session is reused.
    pub fn link_joins_zones(
        &self,
        agent_a: ObjectId,
        agent_b: ObjectId,
        zone_x: &str,
        zone_y: &str,
    ) -> bool {
        if !self.has_zones() || self.read_failed || self.superseded {
            return false;
        }
        let (DeviceZoneResolution::Resolved(za), DeviceZoneResolution::Resolved(zb)) =
            (self.resolve_agent(agent_a), self.resolve_agent(agent_b))
        else {
            return false;
        };
        (za.id == zone_x && zb.id == zone_y) || (za.id == zone_y && zb.id == zone_x)
    }

    /// Compute effective `backbone_endpoints` for serving relay `agent` (explicit
    /// `approved_backbone_edges` plus synthesized same-zone router endpoints when
    /// `OverlayNetwork.zones` is non-empty).
    pub async fn effective_backbone_endpoints_for_relay(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
        agent: &Agent,
    ) -> Vec<String> {
        if !agent.peer_relay_policy.serve || agent.id.is_none() {
            return Vec::new();
        }
        let overlay_cidr = state
            .overlay_networks
            .find_for_tenant(tenant_id)
            .await
            .ok()
            .flatten()
            .map(|n| n.cidr)
            .unwrap_or_else(|| "100.64.0.0/10".to_string());
        let mut relays = Vec::new();
        let mut live_nodes = HashMap::new();
        let need_relays =
            self.has_zones() || !agent.peer_relay_policy.approved_backbone_edges.is_empty();
        if need_relays
            && !self.read_failed
            && !self.superseded
            && let Ok(rows) = crate::org_relay::list_relay_approved_cached(state, tenant_id).await
        {
            if self.has_zones() {
                let machine_ids: Vec<String> = rows.iter().map(|p| p.machine_id.clone()).collect();
                if let Ok(mut by_machine) = state
                    .overlay_nodes
                    .find_live_by_tenant_and_machines(tenant_id, &machine_ids)
                    .await
                {
                    for peer in &rows {
                        let Some(peer_aid) = peer.id else { continue };
                        if let Some(node) = by_machine.remove(&peer.machine_id) {
                            live_nodes.insert(peer_aid, node);
                        }
                    }
                }
            }
            relays = rows;
        }
        self.effective_backbone_endpoints_from_consistent_parts(
            state,
            &overlay_cidr,
            agent,
            &relays,
            &live_nodes,
        )
    }

    /// Fail closed when an explicit backbone edge's target relay is absent from
    /// `relays_by_id` (revoked/unapproved/missing) or disallowed by the symmetric
    /// same-zone relay allowlist.
    fn explicit_backbone_edge_allowed(
        &self,
        own_id: ObjectId,
        own_policy: &meshharbor_remote_control::models::PeerRelayPolicy,
        own_zone_id: Option<&str>,
        tid: ObjectId,
        relays_by_id: &HashMap<ObjectId, &Agent>,
    ) -> bool {
        let Some(target) = relays_by_id.get(&tid) else {
            return false;
        };
        meshharbor_remote_control::models::same_zone_relay_pair_allowed(
            own_id,
            own_policy,
            own_zone_id,
            tid,
            &target.peer_relay_policy,
            self.resolved_zone_id(tid),
        )
    }

    pub(crate) fn effective_backbone_endpoints_from_consistent_parts(
        &self,
        state: &NetworkState,
        overlay_cidr: &str,
        agent: &Agent,
        relays: &[Agent],
        live_nodes: &HashMap<ObjectId, OverlayNode>,
    ) -> Vec<String> {
        use meshharbor_remote_control::models::{
            MAX_PEER_RELAY_BACKBONE_EDGES, peer_relay_limits as limits,
        };
        if !agent.peer_relay_policy.serve {
            return Vec::new();
        }
        let Some(own_id) = agent.id else {
            return Vec::new();
        };
        let own_zone_id = self.resolved_zone_id(own_id);
        let relays_by_id: HashMap<ObjectId, &Agent> =
            relays.iter().filter_map(|r| r.id.map(|id| (id, r))).collect();
        let mut out: Vec<String> = Vec::new();
        let mut explicit_targets = HashSet::new();
        for edge in agent
            .peer_relay_policy
            .approved_backbone_edges
            .iter()
            .take(MAX_PEER_RELAY_BACKBONE_EDGES)
        {
            let Ok(tid) = ObjectId::parse_str(&edge.relay_agent_id) else {
                continue;
            };
            explicit_targets.insert(tid);
            if !self.explicit_backbone_edge_allowed(
                own_id,
                &agent.peer_relay_policy,
                own_zone_id,
                tid,
                &relays_by_id,
            ) {
                continue;
            }
            if crate::routes::peer_relay::valid_backbone_endpoint(&edge.endpoint)
                && crate::routes::peer_relay::backbone_endpoint_outside_overlay(
                    &edge.endpoint,
                    overlay_cidr,
                )
                && !out.contains(&edge.endpoint)
            {
                out.push(edge.endpoint.clone());
            }
        }
        if !self.has_zones() || self.read_failed || self.superseded {
            return out;
        }
        let DeviceZoneResolution::Resolved(own_zone) = self.resolve_agent(own_id) else {
            return out;
        };
        let auto_links = crate::org_relay::relay_auto_links(state);
        // Sort relays deterministically by `agent_id` so Mongo cursor order
        // jitter matches `fleet::socket::compute_connect_backbone_endpoints`
        // and never triggers false backbone diffs.
        let mut ordered_relays: Vec<&Agent> = relays.iter().collect();
        ordered_relays.sort_by_key(|p| p.id);
        // Each other relay's valid endpoints, and whether it shares our zone.
        let mut per_relay: Vec<(bool, Vec<String>)> = Vec::new();
        for peer in ordered_relays {
            let Some(peer_aid) = peer.id else { continue };
            if peer_aid == own_id || explicit_targets.contains(&peer_aid) {
                continue;
            }
            let DeviceZoneResolution::Resolved(peer_zone) = self.resolve_agent(peer_aid) else {
                continue;
            };
            if !meshharbor_remote_control::models::same_zone_relay_pair_allowed(
                own_id,
                &agent.peer_relay_policy,
                Some(own_zone.id.as_str()),
                peer_aid,
                &peer.peer_relay_policy,
                Some(peer_zone.id.as_str()),
            ) {
                continue;
            }
            let same_zone = peer_zone.id == own_zone.id;
            // FR-125: with auto links a relay may dial any other relay, in
            // any zone; the zone rule is applied where a pair's path is built.
            if !same_zone && !auto_links {
                continue;
            }
            let mut candidate_eps: Vec<String> = Vec::new();
            if let Some(node) = live_nodes.get(&peer_aid) {
                let port = node
                    .id
                    .and_then(|nid| {
                        state
                            .org_relay
                            .relay_port_of(nid)
                            .or_else(|| meshharbor_mod_fleet::socket::relay_listener_port(nid))
                    })
                    .unwrap_or(limits::DEFAULT_RELAY_PORT);
                if let Ok(eps) = crate::org_relay::relay_endpoints(
                    node,
                    port,
                    &peer.peer_relay_policy.static_endpoints,
                ) {
                    candidate_eps.extend(eps);
                }
            } else {
                candidate_eps.extend(peer.peer_relay_policy.static_endpoints.iter().cloned());
            }
            if candidate_eps.is_empty()
                && let Some(pub_ip) = peer
                    .public_ip
                    .as_deref()
                    .and_then(|s| s.parse::<IpAddr>().ok())
                    .and_then(canonical_public_ip)
            {
                candidate_eps.push(
                    std::net::SocketAddr::new(pub_ip, limits::DEFAULT_RELAY_PORT).to_string(),
                );
            }
            let valid: Vec<String> = candidate_eps
                .into_iter()
                .filter(|ep| {
                    crate::routes::peer_relay::valid_backbone_endpoint(ep)
                        && crate::routes::peer_relay::backbone_endpoint_outside_overlay(
                            ep,
                            overlay_cidr,
                        )
                })
                .collect();
            per_relay.push((same_zone, valid));
        }
        let push = |out: &mut Vec<String>, ep: &String| {
            if out.len() < MAX_PEER_RELAY_BACKBONE_EDGES && !out.contains(ep) {
                out.push(ep.clone());
            }
        };
        // The pre-FR-125 entries first — each same-zone relay's first
        // endpoint — so nothing FR-125 adds can crowd one out.
        for (same_zone, valid) in &per_relay {
            if *same_zone && let Some(ep) = valid.first() {
                push(&mut out, ep);
            }
        }
        // FR-125: then every relay's further endpoints, up to four per relay
        // (an address that admits nobody may come first); a crossing only
        // ever dials a public address.
        if auto_links {
            for (same_zone, valid) in &per_relay {
                for ep in valid
                    .iter()
                    .filter(|ep| *same_zone || crate::org_relay::valid_static_endpoint(ep))
                    .take(4)
                {
                    push(&mut out, ep);
                }
            }
        }
        out
    }

    /// Push composite-revisioned `ServerMsg::PeerRelayServe` from a version-consistent
    /// `(net_before -> active_agents + relays + live overlay_nodes -> net_after)` snapshot
    /// (`net_before.zone_revision == net_after.zone_revision`), serialized per tenant and
    /// fenced before publication.
    ///
    /// Used by immediate administrative mutations (zone updates, pin changes,
    /// relay approvals/revocations) where `zone_revision` was already bumped;
    /// bypasses debounce and preserves `include_agent` for newly disabled relays.
    pub async fn sync_relay_backbone_endpoints_at_current_revision(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
        include_agent: Option<ObjectId>,
    ) {
        if self.read_failed || self.superseded {
            return;
        }
        let lock = tenant_zone_publish_lock(tenant_id);
        let _guard = lock.lock().await;

        let Some((net, active_agents, relays, live_nodes)) =
            load_consistent_relay_backbone_parts(state, tenant_id).await
        else {
            return;
        };
        let zone_rev = net.as_ref().map(|n| n.zone_revision).unwrap_or(0);
        let zones = net.as_ref().map(|n| n.zones.clone()).unwrap_or_default();
        let overlay_cidr = net
            .as_ref()
            .map(|n| n.cidr.as_str())
            .unwrap_or("100.64.0.0/10");
        let snap = Self::from_parts(state, zone_rev, zones, &active_agents);

        // Republish ALL approved serving relays even when `zones` becomes empty (`[]`),
        // so removing the final zone immediately replaces synthesized same-zone endpoints
        // with each router's explicit-only `approved_backbone_edges`.
        // Also retain any newly disabled (`include_agent`), previously serving, or
        // previously failed-withdrawal agents so a failed local/remote publish is
        // never pruned before it can retry.
        let prev_cache = snapshot_published_directives(tenant_id);
        let active_agent_ids: HashSet<ObjectId> =
            active_agents.iter().filter_map(|a| a.id).collect();
        let mut targets: Vec<Agent> = relays.clone();
        if let Some(extra_aid) = include_agent
            && !targets.iter().any(|r| r.id == Some(extra_aid))
            && let Some(extra_row) = active_agents.iter().find(|a| a.id == Some(extra_aid))
        {
            targets.push(extra_row.clone());
        }
        if let Some(prev) = prev_cache.as_ref() {
            for (prev_aid, prev_dir) in &prev.directives {
                if prev_dir.serve
                    && !targets.iter().any(|r| r.id == Some(*prev_aid))
                    && let Some(row) = active_agents.iter().find(|a| a.id == Some(*prev_aid))
                {
                    targets.push(row.clone());
                }
            }
            for pending_aid in &prev.pending_recipients {
                if !targets.iter().any(|r| r.id == Some(*pending_aid))
                    && let Some(row) = active_agents.iter().find(|a| a.id == Some(*pending_aid))
                {
                    targets.push(row.clone());
                }
            }
        }
        targets.sort_by_key(|a| a.id);

        let mut published_cache = match prev_cache {
            Some(mut prev) if prev.zone_revision == zone_rev => {
                prev.directives.retain(|aid, _| active_agent_ids.contains(aid));
                prev.pending_recipients
                    .retain(|aid| active_agent_ids.contains(aid));
                prev
            }
            Some(mut stale) => {
                stale
                    .pending_recipients
                    .retain(|aid| active_agent_ids.contains(aid));
                CachedTenantRelayDirectives {
                    zone_revision: zone_rev,
                    directives: HashMap::new(),
                    pending_recipients: stale.pending_recipients,
                }
            }
            None => CachedTenantRelayDirectives {
                zone_revision: zone_rev,
                directives: HashMap::new(),
                pending_recipients: HashSet::new(),
            },
        };
        for relay in &targets {
            if let Some(aid) = relay.id {
                published_cache.directives.remove(&aid);
                published_cache.pending_recipients.insert(aid);
            }
        }
        let mut any_failed = false;
        let mut refreshed_serving_relays: Vec<ObjectId> = Vec::new();

        for relay in &targets {
            let Some(aid) = relay.id else { continue };
            let still_current = match state.overlay_networks.find_for_tenant(tenant_id).await {
                Ok(None) => zone_rev == 0 && !snap.has_zones(),
                Ok(Some(cur)) => {
                    cur.zone_revision <= zone_rev && (snap.has_zones() || cur.zones.is_empty())
                }
                Err(_) => false,
            };
            if !still_current {
                store_published_directives(tenant_id, published_cache);
                drop(_guard);
                schedule_relay_backbone_sync(state, tenant_id);
                return;
            }
            let endpoints = snap.effective_backbone_endpoints_from_consistent_parts(
                state,
                overlay_cidr,
                relay,
                &relays,
                &live_nodes,
            );
            let dir = PublishedRelayDirective {
                serve: relay.peer_relay_policy.serve,
                endpoints,
                peer_relay_revision: relay.peer_relay_revision,
            };
            let (local_ok, remote_ok) = deliver_peer_relay_serve_checked(
                state,
                tenant_id,
                relay,
                aid,
                &dir,
                zone_rev,
                "immediate",
            )
            .await;
            let is_serving = dir.serve;
            if !apply_directive_delivery_result(
                &mut published_cache,
                aid,
                dir,
                local_ok,
                remote_ok,
            ) {
                any_failed = true;
            } else if is_serving {
                refreshed_serving_relays.push(aid);
            }
        }
        store_published_directives(tenant_id, published_cache);
        drop(_guard);

        // P1-3: refresh authoritative `backbone_offers` & targeted full netmap on
        // the socket-owning pod for every serving relay updated by this immediate
        // mutation, retaining dirty state and scheduling retry on failure.
        let mut probe_failed_relays: Vec<ObjectId> = Vec::new();
        for aid in refreshed_serving_relays {
            if !refresh_serving_relay_backbone_probes_checked(state, tenant_id, aid, "immediate")
                .await
            {
                probe_failed_relays.push(aid);
                any_failed = true;
            }
        }
        if !probe_failed_relays.is_empty() {
            let _retry_guard = lock.lock().await;
            for aid in probe_failed_relays {
                mark_relay_directive_pending(tenant_id, aid);
            }
        }
        if any_failed {
            schedule_relay_backbone_sync(state, tenant_id);
        }
    }

    /// Re-push `ServerMsg::PeerRelayServe` with up-to-date `backbone_endpoints`
    /// (explicit + same-zone router mesh) to serving relays whose effective
    /// directive actually changed, advancing ONLY `zone_revision` via CAS when
    /// a material diff exists (zero revision bump and zero pushes on no-op).
    pub async fn sync_relay_backbone_endpoints_for_tenant(
        &self,
        state: &NetworkState,
        tenant_id: ObjectId,
    ) {
        if self.read_failed || self.superseded {
            return;
        }
        if reconcile_relay_backbone_endpoints_if_changed(state, tenant_id)
            .await
            .is_err()
        {
            schedule_relay_backbone_sync(state, tenant_id);
        }
    }

    /// Push revisioned Hub ICE policy + `RelayRegions` to all active agents in `tenant_id`.
    pub async fn sync_hub_policies_for_tenant(&self, state: &NetworkState, tenant_id: ObjectId) {
        if self.read_failed || self.superseded {
            return;
        }
        let lock = tenant_zone_publish_lock(tenant_id);
        let _guard = lock.lock().await;
        if !self.is_still_current_for_publish(state, tenant_id).await {
            return;
        }
        let ids: Vec<ObjectId> = if self.agents_loaded {
            self.agents.keys().copied().collect()
        } else {
            match state
                .fleet
                .agents
                .list_all_active_for_tenant(tenant_id)
                .await
            {
                Ok(rows) => rows.into_iter().filter_map(|a| a.id).collect(),
                Err(_) => return,
            }
        };
        for aid in ids {
            self.sync_hub_policy_for_agent_locked(state, tenant_id, aid)
                .await;
        }
    }
}

/// FR-124 — the URL the centre's `/derp` is reached at: the deployment's
/// public origin, whose host the ICE-zone refresh resolves and geolocates
/// (`meshharbor_core::ice_zones::spawn_refresh`, fleet's boot).
pub fn central_relay_url(state: &NetworkState) -> String {
    state.core.settings.app.frontend_url.clone()
}

pub fn url_matches_countries(state: &NetworkState, url: &str, allowed: &HashSet<String>) -> bool {
    if allowed.is_empty() {
        return false;
    }
    if state
        .fleet
        .rc_hub
        .url_matches_allowed_countries(url, allowed)
    {
        return true;
    }
    if let Some((host, _)) = host_of(url)
        && let Ok(ip) = host.parse::<IpAddr>()
        && let Some(clean) = canonical_public_ip(ip)
    {
        return state
            .core
            .geoip
            .security_lookup(clean)
            .country_code
            .is_some_and(|cc| allowed.contains(&cc.to_ascii_uppercase()));
    }
    false
}

pub fn node_public_country_with_geoip(geoip: &GeoIp, node: &OverlayNode) -> Option<String> {
    for ep in node.srflx_endpoints.iter().chain(node.lan_endpoints.iter()) {
        if let Ok(sa) = ep.parse::<std::net::SocketAddr>()
            && let Some(ip) = canonical_public_ip(sa.ip())
            && let Some(cc) = geoip.security_lookup(ip).country_code
        {
            return Some(cc.to_ascii_uppercase());
        }
    }
    None
}

pub fn node_public_country(state: &NetworkState, node: &OverlayNode) -> Option<String> {
    node_public_country_with_geoip(&state.core.geoip, node)
}

async fn tunnel_client_country(
    state: &NetworkState,
    tenant_id: ObjectId,
    tunnel_client_id: ObjectId,
) -> Option<String> {
    let client = state
        .tunnel_clients
        .find_live_in_tenant(tenant_id, tunnel_client_id)
        .await
        .ok()?;
    if let Ok(Some(node)) = state
        .overlay_nodes
        .find_live_by_tenant_and_machine(tenant_id, &client.machine_id)
        .await
        && let Some(cc) = node_public_country(state, &node)
    {
        return Some(cc);
    }
    if let Some(conn) = state.org_relay.live_conn(tunnel_client_id)
        && let Ok(dev) = AuthenticatedDevice::from_tunnel_client(&client)
        && let Some(bz) = connection_zone(&state.core, &dev, &conn)
    {
        return match bz {
            meshharbor_core::business_authority::BusinessZone::Mainland => Some("CN".to_string()),
            meshharbor_core::business_authority::BusinessZone::NonMainland => None,
        };
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superseded_and_failed_snapshots_stay_distinct_while_both_fail_closed_on_resolution() {
        let failed = TenantZoneSnapshot::failed();
        assert!(failed.read_failed);
        assert!(!failed.superseded);
        assert_eq!(
            failed.resolve_agent(ObjectId::new()),
            DeviceZoneResolution::UnresolvedStrict
        );

        let superseded = TenantZoneSnapshot::superseded();
        assert!(!superseded.read_failed);
        assert!(superseded.superseded);
        assert_eq!(
            superseded.resolve_agent(ObjectId::new()),
            DeviceZoneResolution::UnresolvedStrict
        );
    }

    #[test]
    fn identical_and_reordered_relay_directives_produce_zero_diff_and_zero_pushes() {
        let relay_a = ObjectId::new();
        let relay_b = ObjectId::new();
        let dir_a = PublishedRelayDirective {
            serve: true,
            endpoints: vec!["1.1.1.1:3478".into(), "8.8.8.8:3478".into()],
            peer_relay_revision: 3,
        };
        let dir_b = PublishedRelayDirective {
            serve: true,
            endpoints: vec!["202.181.7.6:45000".into()],
            peer_relay_revision: 2,
        };
        let mut directives = HashMap::new();
        directives.insert(relay_a, dir_a.clone());
        directives.insert(relay_b, dir_b.clone());
        let cached = CachedTenantRelayDirectives {
            zone_revision: 10,
            directives,
            pending_recipients: HashSet::new(),
        };

        // Identical desired directives at the SAME committed zone_revision -> empty diff.
        let desired_same = vec![(relay_a, dir_a.clone()), (relay_b, dir_b.clone())];
        assert!(
            diff_published_directives_for_revision(Some(&cached), 10, &desired_same).is_empty(),
            "unchanged relay directives at matching zone_revision must produce empty diff"
        );

        // Moving ONLY relay_b's peer endpoint produces a diff containing ONLY relay_b.
        let dir_b_moved = PublishedRelayDirective {
            serve: true,
            endpoints: vec!["8.8.4.4:45000".into(), "202.181.7.6:45000".into()],
            peer_relay_revision: 2,
        };
        let desired_partial = vec![(relay_a, dir_a), (relay_b, dir_b_moved.clone())];
        let changed = diff_published_directives_for_revision(Some(&cached), 10, &desired_partial);
        assert_eq!(changed, vec![(relay_b, dir_b_moved)]);
    }

    #[test]
    fn multi_pod_zone_revision_mismatch_invalidates_stale_cache_instead_of_suppressing() {
        // P1-2: Pod A published X at zone_revision=10, then Pod B published Y at
        // zone_revision=11. When state returns to X and Pod A reconciles at
        // DB zone_revision=11, Pod A must NOT suppress against its stale rev-10 cache.
        let relay_a = ObjectId::new();
        let dir_x = PublishedRelayDirective {
            serve: true,
            endpoints: vec!["1.1.1.1:45000".into()],
            peer_relay_revision: 4,
        };
        let mut directives = HashMap::new();
        directives.insert(relay_a, dir_x.clone());
        let pod_a_cache = CachedTenantRelayDirectives {
            zone_revision: 10,
            directives,
            pending_recipients: HashSet::new(),
        };

        let desired = vec![(relay_a, dir_x.clone())];
        assert!(
            diff_published_directives_for_revision(Some(&pod_a_cache), 10, &desired).is_empty(),
            "same revision should suppress no-op"
        );
        let changed = diff_published_directives_for_revision(Some(&pod_a_cache), 11, &desired);
        assert_eq!(
            changed,
            vec![(relay_a, dir_x)],
            "drifted DB zone_revision must treat pod-local cache as stale and emit return-to-X"
        );
    }

    #[test]
    fn failed_local_or_remote_delivery_invalidates_prior_x_and_retains_pending_recipients() {
        // P1-1:
        // 1. After cleanly publishing X, a partial delivery failure for Y must
        //    INVALIDATE cached X and mark `relay_serving` pending so returning
        //    to X before retry still emits X instead of suppressing it!
        // 2. Disabled relay failing Redis publish must stay in `pending_recipients`.
        let relay_serving = ObjectId::new();
        let relay_disabled = ObjectId::new();

        let dir_x = PublishedRelayDirective {
            serve: true,
            endpoints: vec!["1.1.1.1:45000".into()],
            peer_relay_revision: 4,
        };
        let dir_y = PublishedRelayDirective {
            serve: true,
            endpoints: vec!["9.9.9.9:45000".into()],
            peer_relay_revision: 5,
        };
        let dir_disabled = PublishedRelayDirective {
            serve: false,
            endpoints: Vec::new(),
            peer_relay_revision: 6,
        };

        let mut cache = CachedTenantRelayDirectives {
            zone_revision: 20,
            directives: HashMap::new(),
            pending_recipients: HashSet::new(),
        };

        // Cleanly publish X at rev 20.
        assert!(apply_directive_delivery_result(
            &mut cache,
            relay_serving,
            dir_x.clone(),
            true,
            true,
        ));
        assert_eq!(cache.directives.get(&relay_serving), Some(&dir_x));

        // Partial delivery failure for Y (e.g. local succeeded, Redis failed) at rev 21:
        // must REMOVE stale X and insert `relay_serving` into `pending_recipients`.
        cache.zone_revision = 21;
        assert!(!apply_directive_delivery_result(
            &mut cache,
            relay_serving,
            dir_y.clone(),
            true,
            false,
        ));
        assert!(!cache.directives.contains_key(&relay_serving));
        assert!(cache.pending_recipients.contains(&relay_serving));

        // Returning to X BEFORE retry at rev 21 must NOT be suppressed!
        let revert_diff = diff_published_directives_for_revision(
            Some(&cache),
            21,
            &[(relay_serving, dir_x.clone())],
        );
        assert_eq!(revert_diff, vec![(relay_serving, dir_x)]);

        // Failed remote publish on disabled relay must also retain it in `pending_recipients`.
        assert!(!apply_directive_delivery_result(
            &mut cache,
            relay_disabled,
            dir_disabled.clone(),
            true,
            false,
        ));
        assert!(cache.pending_recipients.contains(&relay_disabled));

        // Next reconcile at rev 21 must emit BOTH serving and disabled pending recipients!
        let desired = vec![
            (relay_serving, dir_y.clone()),
            (relay_disabled, dir_disabled.clone()),
        ];
        let retry_diff = diff_published_directives_for_revision(Some(&cache), 21, &desired);
        assert_eq!(retry_diff, desired);

        // Once BOTH local & remote succeed for both recipients, serving is cached and disabled is pruned.
        assert!(apply_directive_delivery_result(
            &mut cache,
            relay_serving,
            dir_y.clone(),
            true,
            true,
        ));
        assert!(apply_directive_delivery_result(
            &mut cache,
            relay_disabled,
            dir_disabled,
            true,
            true,
        ));
        assert_eq!(cache.directives.get(&relay_serving), Some(&dir_y));
        assert!(!cache.directives.contains_key(&relay_disabled));
        assert!(!cache.pending_recipients.contains(&relay_serving));
        assert!(!cache.pending_recipients.contains(&relay_disabled));
        assert!(
            diff_published_directives_for_revision(
                Some(&cache),
                21,
                &[(relay_serving, dir_y)],
            )
            .is_empty()
        );
    }

    #[test]
    fn explicit_backbone_edge_fails_closed_when_target_missing_from_relays() {
        use meshharbor_remote_control::models::{NetworkZone, PeerRelayPolicy};

        let tenant_id = ObjectId::new();
        let po0_gz = ObjectId::new();
        let tencent_sh = ObjectId::new();
        let sh_jp_iplc = ObjectId::new();
        let hyonix_tokyo = ObjectId::new();
        let missing_target = ObjectId::new();
        let now = now_ms_truncated();

        let cn_zone: NetworkZone = serde_json::from_value(serde_json::json!({
            "id": "cn",
            "name": "China",
            "auto_countries": ["CN"],
        }))
        .unwrap();
        let non_cn_zone: NetworkZone = serde_json::from_value(serde_json::json!({
            "id": "non-cn",
            "name": "Overseas",
            "auto_countries": ["JP"],
        }))
        .unwrap();
        let facts = |pinned: &str| AgentZoneFacts {
            pinned_zone_id: Some(pinned.to_string()),
            country_code: None,
            physical_country: None,
            physical_seen_at_ms: None,
            default_route_vpn: false,
            last_clean_zone_id: None,
        };
        let snap = TenantZoneSnapshot {
            revision: 1,
            zones: vec![cn_zone, non_cn_zone],
            read_failed: false,
            superseded: false,
            agents_loaded: true,
            agents: HashMap::from([
                (po0_gz, facts("cn")),
                (tencent_sh, facts("cn")),
                (sh_jp_iplc, facts("cn")),
                (hyonix_tokyo, facts("non-cn")),
            ]),
            zone_gateways_ordered: HashMap::new(),
            zone_gateways: HashMap::new(),
            zone_infra_countries: HashMap::new(),
            zone_central_relay_ok: HashMap::new(),
            geoip: None,
            captured_at_ms: now.timestamp_millis(),
        };

        let make_relay = |id: ObjectId, name: &str, policy: PeerRelayPolicy| -> Agent {
            let mut a: Agent = serde_json::from_value(serde_json::json!({
                "tenant_id": tenant_id,
                "owner_user_id": ObjectId::new(),
                "name": name,
                "machine_id": format!("m-{name}"),
                "os": "linux",
                "agent_version": "7.22.0",
                "agent_token_hash": "hash",
                "status": "online",
                "last_seen_at": now,
                "created_at": now,
                "updated_at": now,
            }))
            .unwrap();
            a.id = Some(id);
            a.peer_relay_policy = policy;
            a
        };

        let unrestricted = PeerRelayPolicy {
            serve: true,
            ..PeerRelayPolicy::default()
        };
        let iplc = make_relay(
            sh_jp_iplc,
            "sh-jp-iplc",
            PeerRelayPolicy {
                serve: true,
                allowed_same_zone_relay_ids: Some(vec![tencent_sh.to_hex()]),
                ..PeerRelayPolicy::default()
            },
        );
        let tokyo = make_relay(hyonix_tokyo, "hyonix-tokyo", unrestricted.clone());
        let relays_by_id: HashMap<ObjectId, &Agent> =
            [(sh_jp_iplc, &iplc), (hyonix_tokyo, &tokyo)]
                .into_iter()
                .collect();

        // Missing target MUST fail closed even when source policy is unrestricted (`None`).
        assert!(!snap.explicit_backbone_edge_allowed(
            po0_gz,
            &unrestricted,
            Some("cn"),
            missing_target,
            &relays_by_id,
        ));
        // Present restricted same-zone target denies `po0-gz` and permits `tencent-sh`.
        assert!(!snap.explicit_backbone_edge_allowed(
            po0_gz,
            &unrestricted,
            Some("cn"),
            sh_jp_iplc,
            &relays_by_id,
        ));
        assert!(snap.explicit_backbone_edge_allowed(
            tencent_sh,
            &unrestricted,
            Some("cn"),
            sh_jp_iplc,
            &relays_by_id,
        ));
        // Cross-zone target remains allowed.
        assert!(snap.explicit_backbone_edge_allowed(
            po0_gz,
            &unrestricted,
            Some("cn"),
            hyonix_tokyo,
            &relays_by_id,
        ));
    }
}
