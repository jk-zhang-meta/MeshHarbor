// SPDX-License-Identifier: AGPL-3.0-only
//! Bilateral candidate orchestration, extending the existing org-relay owner.
//! Metadata and active legacy sessions are never substituted for a candidate.
use super::*;
use meshharbor_core::rate_limit::RateLimiter;
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use tokio::sync::watch;

pub(super) const MAX_TRIALS: usize = 512;
const MAX_TENANT_TRIALS: usize = 64;
const PREPARE_TIMEOUT: Duration = Duration::from_secs(30);
const READY_FRESH: Duration = Duration::from_secs(10);
const RETURN_TOMBSTONE: Duration = Duration::from_secs(120);
const MAX_RETURN_ATTEMPTS: usize = 64;

#[derive(Clone, Copy)]
pub enum PathTrialReturnUpdate {
    Request,
    Ready,
    Returned,
    Abort,
}

#[derive(Clone)]
enum ReturnPhase {
    Preparing([Option<Instant>; 2]),
    Committing([bool; 2]),
    Finalized,
}

struct ReturnState {
    id: ObjectId,
    phase: ReturnPhase,
    started: Instant,
}

#[derive(Clone, Copy)]
pub enum PathTrialUpdate {
    Ready,
    Committed,
    Abort,
}

#[derive(Clone)]
enum Phase {
    Preparing([Option<Instant>; 2]),
    Committing([bool; 2]),
    Finalized,
}

struct BackboneTrial {
    exit: OrgRelaySession,
    private_endpoint: String,
    requires_cross_border_approval: bool,
}

struct Trial {
    id: ObjectId,
    request_id: u64,
    requester_node_id: ObjectId,
    requester_at_exit: bool,
    bound_upgrade: bool,
    relay_zones: Vec<BusinessZone>,
    member_zones: Option<[BusinessZone; 2]>,
    session: OrgRelaySession,
    backbone: Option<BackboneTrial>,
    phase: Phase,
    started: Instant,
    return_state: Option<ReturnState>,
    // Bounded replay protection: never reuse an aborted return id during this
    // trial. Authenticated requester IDs, not attacker-chosen keys, rate-limit.
    return_ids: HashSet<ObjectId>,
    cancel: watch::Sender<bool>,
}

#[derive(Default)]
pub(super) struct PathTrials {
    // All phase transitions + nonblocking pushes are serialized. No DB or
    // awaited send occurs while held, so Abort cannot be overtaken by Commit.
    entries: Mutex<HashMap<ObjectId, Trial>>,
    rate: RateLimiter,
    return_rate: RateLimiter,
}

impl PathTrials {
    pub(super) fn sessions_on_relay(&self, relay: ObjectId, now: Instant) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|t| {
                (t.session.relay_nodes().any(|id| id == relay)
                    || t.backbone
                        .as_ref()
                        .is_some_and(|b| b.exit.relay.node_id == relay))
                    && t.session.expires_at > now
                    && !returned(t)
            })
            .count()
    }
    pub(super) fn vnis_on_relay(&self, relay: ObjectId) -> Vec<u32> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .flat_map(|t| {
                let mut out: Vec<u32> = t.session.vnis_on(relay).collect();
                if let Some(b) = t.backbone.as_ref()
                    && b.exit.relay.node_id == relay
                {
                    out.push(b.exit.vni);
                }
                out
            })
            .collect()
    }
    pub(super) fn sessions_for_tenant(&self, tenant: ObjectId) -> Vec<OrgRelaySession> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|t| t.session.tenant_id == tenant)
            .flat_map(|t| {
                let mut out = vec![t.session.clone()];
                if let Some(b) = t.backbone.as_ref() {
                    out.push(b.exit.clone());
                }
                out
            })
            .collect()
    }
    pub(super) fn has_member_leg(
        &self,
        reporter: ObjectId,
        relay_node_id: ObjectId,
        endpoint: &String,
    ) -> bool {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|t| {
                !returned(t)
                    && t.session.member_index(reporter).is_some_and(|i| {
                        let leg = t.session.member_leg(i);
                        leg.relay_node_id == relay_node_id
                            && t.session.member_bind_endpoints(i).contains(endpoint)
                    })
            })
    }
    pub(super) fn revoke_where(
        &self,
        state: &NetworkState,
        reason: &str,
        pred: &impl Fn(&OrgRelaySession) -> bool,
    ) -> Vec<PeerRelayAuditEvent> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let ids: Vec<_> = entries
            .values()
            .filter(|t| pred(&t.session) || t.backbone.as_ref().is_some_and(|b| pred(&b.exit)))
            .map(|t| t.id)
            .collect();
        ids.into_iter()
            .filter_map(|id| entries.remove(&id))
            .map(|trial| {
                notify_abort(state, &trial);
                revoke_event(&trial, reason)
            })
            .collect()
    }
}

pub(super) fn revoke_backbone_node(
    state: &NetworkState,
    tenant: ObjectId,
    node: ObjectId,
    member_withdrawn: bool,
    ingress_withdrawn: bool,
) -> Vec<PeerRelayAuditEvent> {
    let mut entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let ids: Vec<_> = entries
        .values()
        .filter(|t| {
            !returned(t)
                && t.session.tenant_id == tenant
                && (t.backbone.is_some() || !t.session.hops.is_empty())
                && ((member_withdrawn && t.session.member_index(node).is_some())
                    || (ingress_withdrawn
                        && (t.session.relay.node_id == node
                            || t.session
                                .hops
                                .iter()
                                .take(t.session.hops.len().saturating_sub(1))
                                .any(|h| h.relay.node_id == node))))
        })
        .map(|t| t.id)
        .collect();
    ids.into_iter()
        .filter_map(|id| entries.remove(&id))
        .map(|t| {
            notify_abort(state, &t);
            revoke_event(&t, "backbone_capability_withdrawn")
        })
        .collect()
}

pub(super) fn session_violates_same_zone_policy<'a, F>(
    session: &OrgRelaySession,
    relays_by_id: &HashMap<ObjectId, &'a meshharbor_remote_control::models::Agent>,
    zone_of: F,
) -> bool
where
    F: Fn(ObjectId) -> Option<&'a str>,
{
    !super::session_zone::session_same_zone_relays_allowed(session, relays_by_id, zone_of)
}

fn trial_violates_same_zone_policy<'a, F>(
    trial: &Trial,
    relays_by_id: &HashMap<ObjectId, &'a meshharbor_remote_control::models::Agent>,
    zone_of: F,
) -> bool
where
    F: Fn(ObjectId) -> Option<&'a str> + Copy,
{
    use meshharbor_remote_control::models::{
        NodeRef, PeerRelayPolicy, same_zone_relay_pair_allowed,
    };

    if session_violates_same_zone_policy(&trial.session, relays_by_id, zone_of) {
        return true;
    }
    if let Some(path) = trial.backbone.as_ref() {
        let unrestricted = PeerRelayPolicy::default();
        let src_aid = trial.session.relay_agent_id;
        let dst_aid = path.exit.relay_agent_id;
        let src_policy = relays_by_id
            .get(&src_aid)
            .map(|a| &a.peer_relay_policy)
            .unwrap_or(&unrestricted);
        let dst_policy = relays_by_id
            .get(&dst_aid)
            .map(|a| &a.peer_relay_policy)
            .unwrap_or(&unrestricted);
        if !same_zone_relay_pair_allowed(
            src_aid,
            src_policy,
            zone_of(src_aid),
            dst_aid,
            dst_policy,
            zone_of(dst_aid),
        ) {
            return true;
        }
        if let NodeRef::Agent { agent_id: m1_aid } = path.exit.members[1].party.node_ref
            && m1_aid != dst_aid
            && let Some(m1_agent) = relays_by_id.get(&m1_aid)
            && m1_agent.peer_relay_policy.serve
            && !same_zone_relay_pair_allowed(
                m1_aid,
                &m1_agent.peer_relay_policy,
                zone_of(m1_aid),
                dst_aid,
                dst_policy,
                zone_of(dst_aid),
            )
        {
            return true;
        }
    }
    false
}

/// Synchronously revoke every live trial in `tenant` whose relay hops or
/// backbone pair violates the symmetric same-zone relay allowlist in EITHER direction.
pub(super) fn revoke_disallowed_same_zone_trials(
    state: &NetworkState,
    tenant: ObjectId,
    snapshot: &crate::network_zones::TenantZoneSnapshot,
    relays: &[meshharbor_remote_control::models::Agent],
) -> Vec<PeerRelayAuditEvent> {
    let relays_by_id: HashMap<ObjectId, &meshharbor_remote_control::models::Agent> = relays
        .iter()
        .filter_map(|a| a.id.map(|id| (id, a)))
        .collect();
    let zone_of = |aid: ObjectId| snapshot.resolved_zone_id(aid);
    let mut entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let ids: Vec<_> = entries
        .values()
        .filter(|t| {
            !returned(t)
                && t.session.tenant_id == tenant
                && trial_violates_same_zone_policy(t, &relays_by_id, zone_of)
        })
        .map(|t| t.id)
        .collect();
    ids.into_iter()
        .filter_map(|id| entries.remove(&id))
        .map(|t| {
            notify_abort(state, &t);
            revoke_event(&t, "same_zone_relay_policy_revoked")
        })
        .collect()
}

pub(super) fn session_has_removed_edge(
    session: &OrgRelaySession,
    source: ObjectId,
    approved: &[meshharbor_remote_control::models::PeerRelayBackboneEdge],
    zones_configured: bool,
    allow_all_approved: bool,
) -> bool {
    if !zones_configured {
        return session.has_removed_line_edge_with_mode(source, approved, allow_all_approved);
    }
    let mut prev = session.relay_agent_id;
    for hop in &session.hops {
        if prev == source {
            let explicit_for_target = approved
                .iter()
                .find(|e| ObjectId::parse_str(&e.relay_agent_id).ok() == Some(hop.relay_agent_id));
            if let Some(e) = explicit_for_target
                && (e.endpoint != hop.private_endpoint
                    || (hop.requires_cross_border_approval
                        && !e.cross_border
                        && !allow_all_approved))
            {
                return true;
            }
        }
        prev = hop.relay_agent_id;
    }
    false
}

pub(super) fn revoke_removed_backbone_edges(
    state: &NetworkState,
    tenant: ObjectId,
    source: ObjectId,
    approved: &[meshharbor_remote_control::models::PeerRelayBackboneEdge],
    zones_configured: bool,
) -> Vec<PeerRelayAuditEvent> {
    let allow_all_approved = zones_configured
        && crate::business_isolation::mode(state) != crate::business_isolation::Mode::Enforce;
    let mut entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let ids: Vec<_> = entries
        .values()
        .filter(|t| {
            if returned(t) || t.session.tenant_id != tenant {
                return false;
            }
            if session_has_removed_edge(
                &t.session,
                source,
                approved,
                zones_configured,
                allow_all_approved,
            ) {
                return true;
            }
            if t.session.relay_agent_id != source {
                return false;
            }
            t.backbone.as_ref().is_some_and(|path| {
                if zones_configured {
                    let explicit_for_target = approved.iter().find(|e| {
                        ObjectId::parse_str(&e.relay_agent_id).ok()
                            == Some(path.exit.relay_agent_id)
                    });
                    explicit_for_target.is_some_and(|e| {
                        e.endpoint != path.private_endpoint
                            || (path.requires_cross_border_approval
                                && !e.cross_border
                                && !allow_all_approved)
                    })
                } else {
                    !approved.iter().any(|e| {
                        ObjectId::parse_str(&e.relay_agent_id).ok()
                            == Some(path.exit.relay_agent_id)
                            && e.endpoint == path.private_endpoint
                            && (!path.requires_cross_border_approval
                                || e.cross_border
                                || allow_all_approved)
                    })
                }
            })
        })
        .map(|t| t.id)
        .collect();
    ids.into_iter()
        .filter_map(|id| entries.remove(&id))
        .map(|t| {
            notify_abort(state, &t);
            revoke_event(&t, "backbone_edge_revoked")
        })
        .collect()
}

// Isolated from admission/delivery so N-hop zone validation can evolve
// independently while sharing the trial mutex and revoke ordering.
#[path = "trial_zone.rs"]
mod trial_zone;
pub(super) use trial_zone::{PartyZone, current_party_zone};
pub(super) use trial_zone::{
    TrialZoneCursor, TrialZoneSlice, prune_trial_zone_cursors, recheck_relay_zones,
    recheck_trial_zone_slice, trial_ids_for_identity,
};

#[cfg(feature = "path-planner-test-support")]
pub(super) fn trial_exists_fixture(state: &NetworkState, id: ObjectId) -> bool {
    state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains_key(&id)
}

/// Rebuild the bounded retry queue under the trial-table lock. All callers
/// acquire locks in table -> retry order; no await occurs under either lock.
pub(super) fn refill_zone_retry_if_needed(state: &NetworkState, generation: u64) {
    let entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut retry = state
        .org_relay
        .trial_zone_retry
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if retry.running && retry.generation == generation && retry.rescan {
        retry.pending.clear();
        retry.queued.clear();
        retry.rescan = false;
        for id in entries.keys().copied() {
            retry.enqueue(id);
        }
    }
}
#[cfg(feature = "path-planner-test-support")]
pub(super) use trial_zone::insert_trial_fixture;

fn notify_abort(state: &NetworkState, trial: &Trial) {
    trial.cancel.send_replace(true);
    for member in &trial.session.members {
        push_control(
            state,
            &member.party.node_ref,
            ServerMsg::OverlayPathTrialAbort { trial_id: trial.id },
        );
    }
    retire_relays(state, trial);
}

fn retire_relays(state: &NetworkState, trial: &Trial) {
    push_control(
        state,
        &trial.session.relay.node_ref,
        ServerMsg::OverlayRelayRevoke {
            vni: trial.session.vni,
            scope: RelayRevokeScopeWire {
                relay_node_id: trial.session.relay.node_id,
                generation: trial.session.generation,
                peer_node_id: None,
            },
        },
    );
    for (target, message) in trial.session.hop_revocations() {
        push_control(state, &target, message);
    }
    if let Some(path) = trial.backbone.as_ref() {
        push_control(
            state,
            &path.exit.relay.node_ref,
            ServerMsg::OverlayRelayRevoke {
                vni: path.exit.vni,
                scope: RelayRevokeScopeWire {
                    relay_node_id: path.exit.relay.node_id,
                    generation: path.exit.generation,
                    peer_node_id: None,
                },
            },
        );
        push_control(
            state,
            &trial.session.relay.node_ref,
            ServerMsg::OverlayRelayBridgeRevoke {
                trial_id: trial.id,
                generation: trial.session.generation,
            },
        );
    }
}

fn revoke_event(trial: &Trial, reason: &str) -> PeerRelayAuditEvent {
    let s = &trial.session;
    PeerRelayAuditEvent {
        id: None,
        tenant_id: s.tenant_id,
        action: PeerRelayAuditAction::Revoke,
        agent_id: Some(s.relay_agent_id),
        user_id: None,
        requester_node_id: Some(s.members[0].party.node_id),
        peer_node_id: Some(s.members[1].party.node_id),
        relay_node_id: Some(s.relay.node_id),
        serve: None,
        vni: Some(s.vni),
        warn_only: false,
        at: meshharbor_id::now_ms_truncated(),
        denied: None,
        reason: Some(reason.to_string()),
    }
}

fn trial_path(trial: &Trial) -> meshharbor_remote_control::signaling::RelayPathWire {
    let mut nodes: Vec<_> = trial.session.relay_nodes().collect();
    if let Some(backbone) = trial.backbone.as_ref() {
        nodes.push(backbone.exit.relay.node_id);
    }
    meshharbor_remote_control::signaling::RelayPathWire::new(nodes)
        .expect("admitted trial path is nonempty and unique")
}

fn start_message(trial: &Trial, index: usize) -> ServerMsg {
    if !trial.session.hops.is_empty() {
        let s = &trial.session;
        let leg = s.member_leg(index);
        return ServerMsg::OverlayPathTrialStart {
            trial_id: trial.id,
            request_id: trial.request_id,
            path: trial_path(trial),
            requester_at_exit: trial.requester_at_exit,
            peer_node_id: s.members[1 - index].party.node_id,
            peer_wg_public_key: s.members[1 - index].wg_public_key.clone(),
            vni: leg.vni,
            generation: leg.generation,
            relay_node_id: leg.relay_node_id,
            relay_endpoints: s.member_bind_endpoints(index),
            bind_secret: s.members[index].bind_secret.clone(),
            bind_secs: limits::BIND_SECS,
            max_lifetime_secs: limits::MAX_LIFETIME_SECS,
        };
    }
    let s = if index == 1 {
        trial
            .backbone
            .as_ref()
            .map(|b| &b.exit)
            .unwrap_or(&trial.session)
    } else {
        &trial.session
    };
    ServerMsg::OverlayPathTrialStart {
        trial_id: trial.id,
        request_id: trial.request_id,
        path: trial_path(trial),
        requester_at_exit: trial.requester_at_exit,
        peer_node_id: s.members[1 - index].party.node_id,
        peer_wg_public_key: s.members[1 - index].wg_public_key.clone(),
        vni: s.vni,
        generation: s.generation,
        relay_node_id: s.relay.node_id,
        relay_endpoints: s.endpoints.clone(),
        bind_secret: s.members[index].bind_secret.clone(),
        bind_secs: limits::BIND_SECS,
        max_lifetime_secs: limits::MAX_LIFETIME_SECS,
    }
}

fn push_members(state: &NetworkState, trial: &Trial, message: ServerMsg) -> bool {
    // Always try BOTH; short-circuiting would strand the second participant.
    let a = push_control(
        state,
        &trial.session.members[0].party.node_ref,
        message.clone(),
    );
    let b = push_control(state, &trial.session.members[1].party.node_ref, message);
    a && b
}

/// Record each cross-zone trial attempt before any capacity or grant escapes.
/// Rows denote attempts, not successful installation or delivery.
async fn audit_trial_path(
    state: &NetworkState,
    requester: &OverlayNode,
    peer: &OverlayNode,
    plan: &path_trial_plan::TrialPathPlan,
) -> bool {
    let (Some(a), Some(b)) = (requester.id, peer.id) else {
        return false;
    };
    #[cfg(feature = "path-planner-test-support")]
    let pair = pair_key(a, b);
    for (i, _) in plan
        .edges
        .iter()
        .enumerate()
        .filter(|(_, edge)| edge.requires_cross_border_approval)
    {
        let source = &plan.relays[i];
        let target = &plan.relays[i + 1];
        let event = PeerRelayAuditEvent {
            id: None,
            tenant_id: requester.tenant_id,
            action: PeerRelayAuditAction::Mint,
            agent_id: Some(source.agent_id),
            user_id: None,
            requester_node_id: Some(a),
            peer_node_id: Some(b),
            relay_node_id: Some(source.node_id),
            serve: None,
            vni: None,
            warn_only: false,
            at: meshharbor_id::now_ms_truncated(),
            denied: None,
            reason: Some(format!("cross_border_edge:{}", target.agent_id)),
        };
        let write = async {
            #[cfg(feature = "path-planner-test-support")]
            match candidate_test_support::take_trial_crossing_audit_fault(&pair) {
                Some(candidate_test_support::TrialCrossingAuditFault::Error) => return false,
                Some(candidate_test_support::TrialCrossingAuditFault::Timeout) => {
                    std::future::pending::<()>().await
                }
                None => {}
            }
            state.peer_relay_audit.record(event).await.is_ok()
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(3), write).await,
            Ok(true)
        ) {
            return false;
        }
    }
    true
}

fn plan_relay_zones(plan: &path_trial_plan::TrialPathPlan) -> Vec<BusinessZone> {
    if plan.relays.iter().all(|r| r.zone.is_some()) {
        plan.relays.iter().filter_map(|r| r.zone).collect()
    } else {
        Vec::new()
    }
}

/// The plan is freshly authorized; a retained trial must still match every
/// node, edge, member and zone before any idempotent reply can reuse it.
fn trial_matches_plan(
    trial: &Trial,
    plan: &path_trial_plan::TrialPathPlan,
    requester: &OverlayNode,
    peer: &OverlayNode,
) -> bool {
    if trial.backbone.is_some()
        || trial.requester_at_exit != plan.requester_at_exit
        || trial_path(trial) != plan.path
        || trial.relay_zones != plan_relay_zones(plan)
        || trial.member_zones != plan.member_zones
    {
        return false;
    }
    let session = &trial.session;
    let (first, last) = if plan.requester_at_exit {
        (peer, requester)
    } else {
        (requester, peer)
    };
    for (stored, fresh) in session.members.iter().zip([first, last]) {
        if Some(stored.party.node_id) != fresh.id
            || stored.party.node_ref != fresh.node_ref
            || stored.wg_public_key != fresh.wg_public_key
        {
            return false;
        }
    }
    if plan.relays.len() != session.hops.len() + 1 || plan.edges.len() != session.hops.len() {
        return false;
    }
    let first_relay = &plan.relays[0];
    if session.relay.node_id != first_relay.node_id
        || session.relay.node_ref != first_relay.node_ref
        || session.relay_agent_id != first_relay.agent_id
        || session.endpoints != first_relay.endpoints
    {
        return false;
    }
    for ((hop, relay), edge) in session
        .hops
        .iter()
        .zip(plan.relays.iter().skip(1))
        .zip(&plan.edges)
    {
        if hop.relay.node_id != relay.node_id
            || hop.relay.node_ref != relay.node_ref
            || hop.relay_agent_id != relay.agent_id
            || hop.endpoints != relay.endpoints
            || hop.private_endpoint != edge.endpoint
            || hop.requires_cross_border_approval != edge.requires_cross_border_approval
        {
            return false;
        }
    }
    true
}

/// Admission-only evidence: inconclusive data never becomes a server-link
/// authorization. This does not classify/revoke established sessions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TrialPairEvidence {
    Allowed,
    Denied,
    Unknown,
}

async fn trial_pair_evidence(
    state: &NetworkState,
    requester: &OverlayNode,
    peer: &OverlayNode,
) -> TrialPairEvidence {
    use crate::business_isolation::{self as iso, Mode};
    use meshharbor_core::business_authority::{
        TrialServerEvidence as E, trial_device_role_evidence, trial_server_evidence,
    };
    if iso::mode(state) != Mode::Enforce {
        return TrialPairEvidence::Allowed;
    }
    let unknown_role_mode = iso::unknown_role_mode(state);
    let (a_kind, a_id) = iso::Lines::ref_identity(&requester.node_ref);
    let (b_kind, b_id) = iso::Lines::ref_identity(&peer.node_ref);
    let facts = tokio::time::timeout(Duration::from_secs(3), async {
        if unknown_role_mode != Mode::Off {
            let a_ev =
                trial_device_role_evidence(&state.core, requester.tenant_id, a_kind, a_id).await;
            let b_ev =
                trial_device_role_evidence(&state.core, requester.tenant_id, b_kind, b_id).await;
            if a_ev == E::Unknown || b_ev == E::Unknown {
                return TrialPairEvidence::Unknown;
            }
            let a_approved = matches!(a_ev, E::ObservedClient | E::ObservedServer);
            let b_approved = matches!(b_ev, E::ObservedClient | E::ObservedServer);
            if !a_approved || !b_approved {
                if unknown_role_mode == Mode::Enforce {
                    return TrialPairEvidence::Denied;
                }
                let mut unknown_devices = Vec::new();
                if !a_approved {
                    unknown_devices.push(iso::Lines::node_label(requester));
                }
                if !b_approved {
                    unknown_devices.push(iso::Lines::node_label(peer));
                }
                iso::log_unknown_role_with_peers(
                    requester.tenant_id,
                    "trial_pair_evidence",
                    &unknown_devices,
                );
            }
        }
        let (NodeRef::Agent { agent_id: a }, NodeRef::Agent { agent_id: b }) =
            (&requester.node_ref, &peer.node_ref)
        else {
            return TrialPairEvidence::Allowed;
        };
        let a_role = trial_server_evidence(&state.core, requester.tenant_id, *a).await;
        let b_role = trial_server_evidence(&state.core, requester.tenant_id, *b).await;
        if a_role == E::Unknown || b_role == E::Unknown {
            return TrialPairEvidence::Unknown;
        }
        if a_role != E::ObservedServer || b_role != E::ObservedServer {
            // Legacy treatment only: inactive/missing/client observations
            // cannot prove the role of the current live connection.
            return TrialPairEvidence::Allowed;
        }
        let network = match state
            .overlay_networks
            .find_for_tenant(requester.tenant_id)
            .await
        {
            Ok(Some(network)) => network,
            _ => return TrialPairEvidence::Unknown,
        };
        let pair = meshharbor_remote_control::models::ServerLink::ordered(*a, *b);
        if network
            .server_links
            .iter()
            .any(|link| link.enabled && (link.a, link.b) == pair)
        {
            TrialPairEvidence::Allowed
        } else {
            TrialPairEvidence::Denied
        }
    })
    .await;
    facts.unwrap_or(TrialPairEvidence::Unknown)
}

pub(super) fn has_active_or_incumbent_trial(
    org_relay: &OrgRelayState,
    pair: &str,
    now: Instant,
) -> bool {
    org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .any(|t| t.session.pair_key == pair && t.session.expires_at > now && !returned(t))
}

/// Bound sessions `reporter_id` may re-optimize: at most `limit`, past their
/// bind window, unexpired, and with no active or incumbent trial on the pair.
///
/// ⚠️ Lock order. `claim_mint` holds `trials.entries` and then writes
/// `sessions`, so `trials.entries` is always taken BEFORE a `sessions` shard
/// lock. Never consult a trial while a `sessions` guard is alive. The sessions
/// are snapshotted first and their guards dropped; only then are trials checked.
/// Field, 2026-11-18: checking the trial from inside `sessions.iter().filter()`
/// deadlocked both tokio workers against a concurrent `claim_mint` while
/// relays restarted back to back. The server froze, and every device lost its
/// control connection until the process was restarted.
pub(super) fn bound_upgrade_candidates(
    org_relay: &OrgRelayState,
    tenant_id: ObjectId,
    reporter_id: ObjectId,
    is_backbone_relay: bool,
    now: Instant,
    limit: usize,
) -> Vec<OrgRelaySession> {
    let snapshot: Vec<OrgRelaySession> = org_relay
        .sessions
        .iter()
        .filter(|e| {
            e.tenant_id == tenant_id
                && now >= e.bind_by
                && now < e.expires_at
                && (is_backbone_relay || e.member_index(reporter_id).is_some())
        })
        .map(|e| e.value().clone())
        .collect();
    let mut eligible: Vec<OrgRelaySession> = snapshot
        .into_iter()
        .filter(|s| !has_active_or_incumbent_trial(org_relay, &s.pair_key, now))
        .collect();
    // Least recently weighed first (never weighed before anything weighed),
    // so every bound pair takes its turn under the per-pass limit. Each key is
    // read ONCE: other relays' reports stamp this map while we sort, and a key
    // re-read per comparison changes under the sort, which then panics (an
    // order that is not total) and takes the reporting agent's socket with it.
    eligible.sort_by_cached_key(|s| {
        org_relay
            .bound_upgrade_considered
            .get(&s.pair_key)
            .map(|at| *at)
    });
    eligible.truncate(limit);
    eligible
}

/// Finalized, non-returned trial sessions eligible for a subsequent make-before-break
/// `start_bound_upgrade` pass (excluding pairs that already have another in-flight
/// trial or return).
pub(super) fn finalized_incumbent_sessions(
    org_relay: &OrgRelayState,
    tenant_id: ObjectId,
    reporter_id: ObjectId,
    is_backbone_relay: bool,
    now: Instant,
) -> Vec<OrgRelaySession> {
    let entries = org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let mut busy_pairs = HashSet::new();
    for t in entries.values() {
        if t.session.tenant_id == tenant_id
            && (!matches!(t.phase, Phase::Finalized)
                || t.return_state
                    .as_ref()
                    .is_some_and(|r| !matches!(r.phase, ReturnPhase::Finalized)))
        {
            busy_pairs.insert(t.session.pair_key.clone());
        }
    }
    entries
        .values()
        .filter(|t| {
            t.session.tenant_id == tenant_id
                && matches!(t.phase, Phase::Finalized)
                && !returned(t)
                && t.backbone.is_none()
                && t.session.expires_at > now
                && !busy_pairs.contains(&t.session.pair_key)
                && (is_backbone_relay || t.session.member_index(reporter_id).is_some())
        })
        .map(|t| {
            let mut s = t.session.clone();
            // A finalized trial has already completed bilateral bind + handshake.
            s.bind_by = s.bind_by.min(now);
            s
        })
        .collect()
}

pub(super) async fn start_bound_upgrade(
    state: &NetworkState,
    requester: &OverlayNode,
    peer: &OverlayNode,
    path: meshharbor_remote_control::signaling::RelayPathWire,
    requester_at_exit: bool,
) -> Option<ObjectId> {
    let request_id = state.org_relay.lamport.fetch_add(1, Ordering::Relaxed) + 1;
    request_inner(
        state,
        requester.clone(),
        peer.clone(),
        request_id,
        path,
        requester_at_exit,
        true,
    )
    .await
}

pub async fn request(
    state: &NetworkState,
    ident: NodeIdentity,
    peer_id: ObjectId,
    request_id: u64,
    path: meshharbor_remote_control::signaling::RelayPathWire,
    requester_at_exit: bool,
) {
    let Some(requester) = current_node(state, ident).await else {
        return;
    };
    let Some(req_id) = requester.id else { return };
    if !state.org_relay.trials.rate.check_bounded(req_id, req_id, 2) {
        return;
    }
    let Ok(peer) = state.overlay_nodes.find_by_id(peer_id).await else {
        return;
    };
    let _ = request_inner(
        state,
        requester,
        peer,
        request_id,
        path,
        requester_at_exit,
        false,
    )
    .await;
}

/// Deterministic admission gate for bilateral path-trial requests:
/// - Enforces same-tenant and primary-org-only (`org_primary == Some(true)`) isolation.
/// - Preserves legacy v7.1 compatibility (both peers must advertise `supports_path_trial_v1`).
/// - Allows single-hop regional UDP trials under `PeerRelayMode::On | PeerRelayMode::Auto`
///   (matching `discover` in `org_relay.rs`), while keeping multi-hop backbone trials
///   strictly gated on `PeerRelayMode::On`.
/// - Forbids direct->relay trials when `direct_forbidden` (`backbone_only`) is set.
fn trial_request_eligible(
    mode: PeerRelayMode,
    hop_count: usize,
    requester_extras: JoinExtras,
    peer_extras: JoinExtras,
    same_tenant: bool,
    direct_forbidden: bool,
    bound_upgrade: bool,
) -> bool {
    if !same_tenant || hop_count == 0 {
        return false;
    }
    let mode_ok = if hop_count >= 2 {
        mode == PeerRelayMode::On
    } else {
        matches!(mode, PeerRelayMode::On | PeerRelayMode::Auto)
    };
    if !mode_ok {
        return false;
    }
    if !requester_extras.supports_path_trial_v1
        || !peer_extras.supports_path_trial_v1
        || requester_extras.org_primary != Some(true)
        || peer_extras.org_primary != Some(true)
    {
        return false;
    }
    if !bound_upgrade && direct_forbidden {
        return false;
    }
    true
}

async fn request_inner(
    state: &NetworkState,
    requester: OverlayNode,
    peer: OverlayNode,
    request_id: u64,
    path: meshharbor_remote_control::signaling::RelayPathWire,
    requester_at_exit: bool,
    bound_upgrade: bool,
) -> Option<ObjectId> {
    let req_id = requester.id?;
    let peer_id = peer.id?;
    if req_id == peer_id
        || peer.tenant_id != requester.tenant_id
        || peer.deleted_at.is_some()
        || !peer.is_key_authorized_at(meshharbor_id::now_ms_truncated())
    {
        return None;
    }
    let nodes = path.relay_node_ids();
    let mode = peer_relay_mode(state, requester.tenant_id).await;
    let req_extras = state.org_relay.join_extras(req_id);
    let peer_extras = state.org_relay.join_extras(peer_id);
    if !trial_request_eligible(
        mode,
        nodes.len(),
        req_extras,
        peer_extras,
        peer.tenant_id == requester.tenant_id,
        false,
        bound_upgrade,
    ) {
        return None;
    }
    // Direct->relay trials cannot start when direct transport is forbidden for the pair;
    // bound-relay upgrade trials replace an already-authorized OrgRelay session.
    if !bound_upgrade {
        let iso_mode = crate::business_isolation::mode(state);
        let topo = crate::business_isolation::lines(state, iso_mode, requester.tenant_id).await;
        if crate::business_isolation::refuses_parties_with_lines(
            state,
            &topo,
            (requester.tenant_id, &requester.node_ref),
            (peer.tenant_id, &peer.node_ref),
            "path_trial_request",
        )
        .await
        {
            return None;
        }
    }
    // Read exact target evidence before any new candidate is created. This is
    // not a distributed authorization fence and does not affect fallback.
    if trial_pair_evidence(state, &requester, &peer).await != TrialPairEvidence::Allowed {
        return None;
    }
    if nodes.len() == 1 && requester_at_exit {
        return None;
    }
    let pair = pair_key(req_id, peer_id);
    if crate::overlay::org_fallback_forced_derp(state, &pair) {
        return None;
    }
    let existing = {
        let entries = state
            .org_relay
            .trials
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        entries
            .values()
            .find(|t| {
                t.session.pair_key == pair
                    && t.requester_node_id == req_id
                    && t.request_id == request_id
            })
            .map(|t| (t.id, t.session.clone()))
    };
    let reuse = existing.as_ref().map(|(id, session)| (*id, session));
    let mut candidate = None;
    let mut single_plan = None;
    let epoch;
    if nodes.len() >= 2 {
        let Ok(first) = path_trial_plan::plan_reusing(
            state,
            &requester,
            &peer,
            &path,
            requester_at_exit,
            reuse,
        )
        .await
        else {
            return None;
        };
        if !audit_trial_path(state, &requester, &peer, &first).await {
            return None;
        }
        let Ok(fresh) =
            path_trial_plan::reauthorize_reusing(state, &requester, &peer, &first, reuse).await
        else {
            return None;
        };
        epoch = fresh.epoch;
        candidate = Some(fresh);
    } else {
        let auth_epoch = state.org_relay.eligibility_generation();
        let Ok(acl) = try_load_acl(state, requester.tenant_id, PolicyLoad::Always).await else {
            return None;
        };
        let Ok(source) = try_overlay_source_of(state, &requester).await else {
            return None;
        };
        // T9-1 review — the peer's source is read only when the ACL enforces:
        // with it off, a failed lookup must not drop the request.
        if acl.enforcing() {
            let Ok(peer_source) = try_overlay_source_of(state, &peer).await else {
                return None;
            };
            if !crate::overlay::pair_any_direction_visible(
                &acl.policies,
                &requester,
                &source,
                &peer,
                &peer_source,
            ) {
                return None;
            }
        }
        let mut trial_diagnostic = TrialUnknownZoneDiagnostics::default();
        let Ok(plans) = plan_mint_candidates_with_trial_diagnostics(
            state,
            &requester,
            &peer,
            reuse.map(|(_, session)| session),
            ZoneScope::Pair,
            false,
            Some(&mut trial_diagnostic),
        )
        .await
        else {
            return None;
        };
        let plan = plans.into_iter().find(|p| p.relay.id == Some(nodes[0]))?;
        epoch = auth_epoch;
        single_plan = Some(plan);
    }
    // Candidate preparation awaits DB work; re-read the target roles/link.
    // A policy mutation can still race this read and the later claim/delivery.
    if trial_pair_evidence(state, &requester, &peer).await != TrialPairEvidence::Allowed {
        return None;
    }
    let tenant = requester.tenant_id;
    let (trial_id, cancel_rx) = {
        let mut entries = state
            .org_relay
            .trials
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if epoch != state.org_relay.eligibility_generation()
            || crate::overlay::org_fallback_forced_derp(state, &pair)
        {
            return None;
        }
        let reserved: Vec<Vec<u32>> = nodes
            .iter()
            .map(|node| {
                entries
                    .values()
                    .flat_map(|t| {
                        let mut held: Vec<u32> = t.session.vnis_on(*node).collect();
                        if let Some(backbone) = t.backbone.as_ref()
                            && backbone.exit.relay.node_id == *node
                        {
                            held.push(backbone.exit.vni);
                        }
                        held
                    })
                    .collect()
            })
            .collect();
        let mut delivery = None;
        let admission = admit_trial(
            &state.org_relay,
            &mut entries,
            nodes,
            &pair,
            tenant,
            req_id,
            request_id,
            epoch,
            state.org_relay.eligibility_generation(),
            || {
                let mut vnis = Vec::with_capacity(nodes.len());
                for (node, reserved) in nodes.iter().zip(&reserved) {
                    vnis.push(state.org_relay.alloc_vni_with_reserved(*node, reserved)?);
                }
                let now = Instant::now();
                let (cancel, _) = watch::channel(false);
                let trial_id = ObjectId::new();
                let (first, last) = if requester_at_exit {
                    (&peer, &requester)
                } else {
                    (&requester, &peer)
                };
                let member = |n: &OverlayNode| SessionMember {
                    party: SessionParty {
                        node_id: n.id.unwrap_or_default(),
                        node_ref: n.node_ref.clone(),
                    },
                    wg_public_key: n.wg_public_key.clone(),
                    bind_secret: random_secret(),
                };
                let (relay, relay_agent_id, relay_port, endpoints, implicit) =
                    if let Some(plan) = candidate.as_ref() {
                        let r = &plan.relays[0];
                        (
                            SessionParty {
                                node_id: r.node_id,
                                node_ref: r.node_ref.clone(),
                            },
                            r.agent_id,
                            r.relay_port,
                            r.endpoints.clone(),
                            false,
                        )
                    } else {
                        let p = single_plan.as_ref()?;
                        (
                            SessionParty {
                                node_id: p.relay.id?,
                                node_ref: p.relay.node_ref.clone(),
                            },
                            p.relay_agent_id,
                            p.relay_port,
                            p.endpoints.iter().take(4).cloned().collect(),
                            p.implicit,
                        )
                    };
                let mut session = OrgRelaySession {
                    tenant_id: tenant,
                    pair_key: pair.clone(),
                    vni: vnis[0],
                    generation: state.org_relay.lamport.fetch_add(1, Ordering::Relaxed) + 1,
                    relay,
                    relay_agent_id,
                    implicit,
                    members: [member(first), member(last)],
                    relay_port,
                    endpoints,
                    expires_at: now + Duration::from_secs(u64::from(limits::MAX_LIFETIME_SECS)),
                    bind_by: now + Duration::from_secs(u64::from(limits::BIND_SECS)),
                    hops: Vec::new(),
                };
                if let Some(plan) = candidate.as_ref() {
                    for (i, (relay, edge)) in
                        plan.relays.iter().skip(1).zip(&plan.edges).enumerate()
                    {
                        session.hops.push(LineLeg {
                            relay: SessionParty {
                                node_id: relay.node_id,
                                node_ref: relay.node_ref.clone(),
                            },
                            relay_agent_id: relay.agent_id,
                            vni: vnis[i + 1],
                            generation: state.org_relay.lamport.fetch_add(1, Ordering::Relaxed) + 1,
                            relay_port: relay.relay_port,
                            endpoints: relay.endpoints.clone(),
                            private_endpoint: edge.endpoint.clone(),
                            requires_cross_border_approval: edge.requires_cross_border_approval,
                            bridge_id: if i == 0 { trial_id } else { ObjectId::new() },
                            bridge_secrets: [random_secret(), random_secret()],
                        });
                    }
                }
                delivery = path_delivery::build(&session, now).ok();
                delivery.as_ref()?;
                Some(Trial {
                    id: trial_id,
                    request_id,
                    requester_node_id: req_id,
                    requester_at_exit,
                    bound_upgrade,
                    relay_zones: candidate.as_ref().map(plan_relay_zones).unwrap_or_default(),
                    member_zones: candidate.as_ref().and_then(|p| p.member_zones),
                    session,
                    backbone: None,
                    phase: Phase::Preparing([None, None]),
                    started: now,
                    return_state: None,
                    return_ids: HashSet::new(),
                    cancel,
                })
            },
        );
        let id = match admission {
            Admission::Rejected => return None,
            Admission::Existing(id) => {
                let existing = &entries[&id];
                if trial_path(existing) != path
                    || existing.requester_at_exit != requester_at_exit
                    || candidate
                        .as_ref()
                        .is_some_and(|plan| !trial_matches_plan(existing, plan, &requester, &peer))
                {
                    return None;
                }
                if let Some(plan) = single_plan.as_ref() {
                    let session = &existing.session;
                    let matches = session.hops.is_empty()
                        && existing.backbone.is_none()
                        && session.relay.node_id == nodes[0]
                        && session.relay.node_ref == plan.relay.node_ref
                        && session.relay_agent_id == plan.relay_agent_id
                        && session.endpoints
                            == plan.endpoints.iter().take(4).cloned().collect::<Vec<_>>()
                        && session.implicit == plan.implicit
                        && [(&requester, req_id), (&peer, peer_id)]
                            .iter()
                            .all(|(node, id)| {
                                session.member_index(*id).is_some_and(|i| {
                                    session.members[i].party.node_ref == node.node_ref
                                        && session.members[i].wg_public_key == node.wg_public_key
                                })
                            });
                    if !matches {
                        return None;
                    }
                }
                let message = if let Some(r) = existing.return_state.as_ref() {
                    return_message(existing.id, r)
                } else if matches!(existing.phase, Phase::Finalized) {
                    ServerMsg::OverlayPathTrialFinalize { trial_id: id }
                } else if matches!(existing.phase, Phase::Committing(_)) {
                    ServerMsg::OverlayPathTrialCommit { trial_id: id }
                } else {
                    let index = existing.session.member_index(req_id)?;
                    start_message(existing, index)
                };
                push_control(state, &requester.node_ref, message);
                return Some(id);
            }
            Admission::Created(id) => id,
        };
        let trial = &entries[&id];
        let delivery = delivery?;
        let mut sent = true;
        for (target, message) in delivery.relays.into_iter().chain(delivery.bridges) {
            if epoch != state.org_relay.eligibility_generation()
                || crate::overlay::org_fallback_forced_derp(state, &pair)
                || !push_control(state, &target, message)
            {
                sent = false;
                break;
            }
        }
        let a = sent
            && push_control(
                state,
                &trial.session.members[0].party.node_ref,
                start_message(trial, 0),
            );
        let b = sent
            && push_control(
                state,
                &trial.session.members[1].party.node_ref,
                start_message(trial, 1),
            );
        if !(sent && a && b) {
            if let Some(trial) = entries.remove(&id) {
                notify_abort(state, &trial);
            }
            return None;
        }
        (id, trial.cancel.subscribe())
    };
    let state = state.clone();
    tokio::spawn(async move {
        timer(state, trial_id, cancel_rx).await;
    });
    Some(trial_id)
}

enum Admission {
    Rejected,
    Existing(ObjectId),
    Created(ObjectId),
}

#[allow(clippy::too_many_arguments)]
fn admit_trial(
    state: &OrgRelayState,
    entries: &mut HashMap<ObjectId, Trial>,
    relay_nodes: &[ObjectId],
    pair: &str,
    tenant: ObjectId,
    requester: ObjectId,
    request_id: u64,
    expected_epoch: u64,
    current_epoch: u64,
    allocate: impl FnOnce() -> Option<Trial>,
) -> Admission {
    if expected_epoch != current_epoch {
        return Admission::Rejected;
    }
    if let Some(existing) = entries.values().find(|t| {
        t.session.pair_key == pair && t.requester_node_id == requester && t.request_id == request_id
    }) {
        return Admission::Existing(existing.id);
    }
    if entries.len() >= MAX_TRIALS
        || entries
            .values()
            .filter(|t| t.session.tenant_id == tenant)
            .count()
            >= MAX_TENANT_TRIALS
        || entries.values().any(|t| {
            t.session.pair_key == pair
                && (!matches!(t.phase, Phase::Finalized)
                    || t.return_state
                        .as_ref()
                        .is_some_and(|r| !matches!(r.phase, ReturnPhase::Finalized)))
        })
    {
        return Admission::Rejected;
    }
    // The trial lock is held from capacity inspection through insertion.
    if !has_capacity(state, entries, relay_nodes) {
        return Admission::Rejected;
    }
    let Some(trial) = allocate() else {
        return Admission::Rejected;
    };
    let id = trial.id;
    entries.insert(id, trial);
    Admission::Created(id)
}

pub(super) fn path_has_capacity_reusing(
    state: &OrgRelayState,
    relay_nodes: &[ObjectId],
    trial_id: Option<ObjectId>,
) -> bool {
    let entries = state
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    has_capacity_except(state, &entries, relay_nodes, trial_id)
}

/// Called only while `PathTrials.entries` is held. Every session creator must
/// use the same lock for this count to be an admission guarantee.
fn has_capacity(
    state: &OrgRelayState,
    entries: &HashMap<ObjectId, Trial>,
    relay_nodes: &[ObjectId],
) -> bool {
    has_capacity_except(state, entries, relay_nodes, None)
}

fn has_capacity_except(
    state: &OrgRelayState,
    entries: &HashMap<ObjectId, Trial>,
    relay_nodes: &[ObjectId],
    skip: Option<ObjectId>,
) -> bool {
    let now = Instant::now();
    let mut seen = HashSet::new();
    !relay_nodes.is_empty()
        && relay_nodes.iter().all(|relay| {
            if !seen.insert(*relay) {
                return false;
            }
            let active = state
                .sessions
                .iter()
                .filter(|session| {
                    session.expires_at > now && session.relay_nodes().any(|node| node == *relay)
                })
                .count();
            let trials = entries
                .values()
                .filter(|trial| {
                    Some(trial.id) != skip
                        && trial.session.expires_at > now
                        && !returned(trial)
                        && (trial.session.relay_nodes().any(|id| id == *relay)
                            || trial
                                .backbone
                                .as_ref()
                                .is_some_and(|b| b.exit.relay.node_id == *relay))
                })
                .count();
            active.saturating_add(trials) < limits::MAX_SESSIONS_PER_RELAY
        })
}

pub(super) enum MintClaim {
    Inserted,
    Existing(Box<OrgRelaySession>),
    Full,
    Rejected,
}

/// Synchronous only: do not await, send or access storage while holding this
/// lock. The callback may apply local admission fences and consume a rate slot.
pub(super) fn claim_mint(
    state: &OrgRelayState,
    session: &mut OrgRelaySession,
    allow: impl FnOnce(&OrgRelaySession) -> bool,
) -> MintClaim {
    let entries = state
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = state
        .sessions
        .get(&session.pair_key)
        .map(|entry| entry.value().clone())
        && existing.expires_at > Instant::now()
    {
        return MintClaim::Existing(Box::new(existing));
    }
    let nodes: Vec<_> = session.relay_nodes().collect();
    if !has_capacity(state, &entries, &nodes) {
        return MintClaim::Full;
    }
    // Allocate under the same lock as trial admissions and the final insert.
    // Trial VNIs (including still-retained expired entries) are excluded just
    // as in the existing trial allocator; allocations are scoped per relay.
    let mut allocated = Vec::with_capacity(nodes.len());
    for relay in &nodes {
        let reserved: Vec<u32> = entries
            .values()
            .flat_map(|trial| {
                let mut out: Vec<u32> = trial.session.vnis_on(*relay).collect();
                if let Some(backbone) = trial.backbone.as_ref()
                    && backbone.exit.relay.node_id == *relay
                {
                    out.push(backbone.exit.vni);
                }
                out
            })
            .collect();
        let Some(vni) = state.alloc_vni_with_reserved(*relay, &reserved) else {
            return MintClaim::Full;
        };
        allocated.push(vni);
    }
    session.vni = allocated[0];
    for (hop, vni) in session.hops.iter_mut().zip(allocated.into_iter().skip(1)) {
        hop.vni = vni;
    }
    if !allow(session) {
        return MintClaim::Rejected;
    }
    match state.sessions.entry(session.pair_key.clone()) {
        dashmap::mapref::entry::Entry::Occupied(mut entry) => {
            if entry.get().expires_at > Instant::now() {
                return MintClaim::Existing(Box::new(entry.get().clone()));
            }
            entry.insert(session.clone());
        }
        dashmap::mapref::entry::Entry::Vacant(entry) => {
            entry.insert(session.clone());
        }
    }
    MintClaim::Inserted
}

// This is a protocol rendezvous, not a server-side RTT score. Ready asserts
// that the authenticated member's local same-metric/fresh-window check passed.
#[cfg(feature = "path-planner-test-support")]
pub(super) fn member_progress_fixture(
    state: &NetworkState,
    id: ObjectId,
    node: ObjectId,
) -> Option<(u8, bool)> {
    let entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let trial = entries.get(&id)?;
    let member = trial.session.member_index(node)?;
    Some(match &trial.phase {
        Phase::Preparing(ready) => (0, ready[member].is_some()),
        Phase::Committing(acked) => (1, acked[member]),
        Phase::Finalized => (2, true),
    })
}

fn advance(
    phase: &mut Phase,
    member: usize,
    update: PathTrialUpdate,
    now: Instant,
) -> Option<Result<bool, ()>> {
    match (phase, update) {
        (Phase::Preparing(ready), PathTrialUpdate::Ready) => {
            ready[member].get_or_insert(now);
            if ready.iter().all(Option::is_some) {
                if ready
                    .iter()
                    .any(|t| now.duration_since(t.unwrap()) > READY_FRESH)
                {
                    return Some(Err(()));
                }
                Some(Ok(false)) // caller installs Committing state
            } else {
                None
            }
        }
        (Phase::Committing(acked), PathTrialUpdate::Committed) => {
            acked[member] = true;
            acked.iter().all(|v| *v).then_some(Ok(true))
        }
        (Phase::Committing(_), PathTrialUpdate::Ready) => Some(Ok(false)),
        (Phase::Finalized, PathTrialUpdate::Ready | PathTrialUpdate::Committed) => Some(Ok(true)),
        (Phase::Finalized, PathTrialUpdate::Abort) => None, // late preparation failure cannot undo finalization
        (_, PathTrialUpdate::Abort) => Some(Err(())),
        _ => None,
    }
}

pub async fn update(
    state: &NetworkState,
    ident: NodeIdentity,
    id: ObjectId,
    update: PathTrialUpdate,
) {
    let Some(node) = current_node(state, ident).await else {
        return;
    };
    let Some(node_id) = node.id else { return };
    let mut entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let Some(trial) = entries.get_mut(&id) else {
        return;
    };
    let Some(member) = trial.session.member_index(node_id) else {
        return;
    };
    let identity_matches = trial.session.tenant_id == node.tenant_id
        && trial.session.members[member].wg_public_key == node.wg_public_key;
    let now = Instant::now();
    if identity_matches && trial.return_state.is_some() {
        return;
    }
    let action = if !identity_matches
        || trial.session.expires_at <= now
        || (!matches!(trial.phase, Phase::Finalized)
            && now.duration_since(trial.started) >= PREPARE_TIMEOUT)
    {
        Some(Err(()))
    } else {
        advance(&mut trial.phase, member, update, now)
    };
    match action {
        Some(Err(())) => {
            if let Some(trial) = entries.remove(&id) {
                notify_abort(state, &trial);
            }
        }
        Some(Ok(finalize)) => {
            // Duplicate Ready during Committing must not clear an existing ACK.
            if finalize {
                trial.phase = Phase::Finalized;
                trial.session.bind_by = trial.session.bind_by.min(now);
            } else if !matches!(trial.phase, Phase::Committing(_)) {
                trial.phase = Phase::Committing([false, false]);
            }
            let msg = if finalize {
                ServerMsg::OverlayPathTrialFinalize { trial_id: id }
            } else {
                ServerMsg::OverlayPathTrialCommit { trial_id: id }
            };
            if !push_members(state, trial, msg) && !finalize {
                if let Some(trial) = entries.remove(&id) {
                    notify_abort(state, &trial);
                }
                return;
            }
            // Both participants have already committed before Finalize. A
            // dropped Finalize must retain that decision, never send Abort
            // after one participant legitimately released its old peer.

            let mut finalized_bound_pair = None;
            if finalize {
                let pair = entries[&id].session.pair_key.clone();
                if entries[&id].bound_upgrade {
                    finalized_bound_pair = Some((
                        pair.clone(),
                        entries[&id].session.vni,
                        entries[&id].session.generation,
                    ));
                }
                let old: Vec<_> = entries
                    .values()
                    .filter(|t| {
                        t.id != id
                            && t.session.pair_key == pair
                            && matches!(t.phase, Phase::Finalized)
                    })
                    .map(|t| t.id)
                    .collect();
                for old_id in old {
                    if let Some(old) = entries.remove(&old_id) {
                        notify_abort(state, &old);
                    }
                }
            }
            drop(entries);
            if let Some((pair, keep_vni, keep_gen)) = finalized_bound_pair {
                let events = super::revoke_matching_sync(state, "bound_session_upgraded", |s| {
                    s.pair_key == pair && !(s.vni == keep_vni && s.generation == keep_gen)
                });
                if !events.is_empty() {
                    let audit = state.peer_relay_audit.clone();
                    tokio::spawn(async move {
                        for event in events {
                            let _ =
                                tokio::time::timeout(Duration::from_secs(3), audit.record(event))
                                    .await;
                        }
                    });
                }
            }
        }
        None => {}
    }
}

fn returned(trial: &Trial) -> bool {
    trial
        .return_state
        .as_ref()
        .is_some_and(|r| matches!(r.phase, ReturnPhase::Finalized))
}

fn return_message(id: ObjectId, r: &ReturnState) -> ServerMsg {
    match r.phase {
        ReturnPhase::Preparing(_) => ServerMsg::OverlayPathTrialReturnPrepare {
            trial_id: id,
            return_id: r.id,
        },
        ReturnPhase::Committing(_) => ServerMsg::OverlayPathTrialReturnCommit {
            trial_id: id,
            return_id: r.id,
        },
        ReturnPhase::Finalized => ServerMsg::OverlayPathTrialReturnFinalize {
            trial_id: id,
            return_id: r.id,
        },
    }
}

fn cancel_return(state: &NetworkState, trial: &mut Trial) {
    if let Some(r) = trial.return_state.take() {
        // Not TrialAbort: both endpoints still retain the healthy relay sender
        // and receive path until bilateral ReturnFinalize.
        push_members(
            state,
            trial,
            ServerMsg::OverlayPathTrialReturnAbort {
                trial_id: trial.id,
                return_id: r.id,
            },
        );
    }
}

fn advance_return(
    phase: &mut ReturnPhase,
    member: usize,
    update: PathTrialReturnUpdate,
    now: Instant,
) -> Option<Result<bool, ()>> {
    match (phase, update) {
        (ReturnPhase::Preparing(ready), PathTrialReturnUpdate::Ready) => {
            ready[member].get_or_insert(now);
            if ready.iter().all(Option::is_some) {
                if ready
                    .iter()
                    .any(|t| now.duration_since(t.unwrap()) > READY_FRESH)
                {
                    Some(Err(()))
                } else {
                    Some(Ok(false))
                }
            } else {
                None
            }
        }
        (ReturnPhase::Committing(acked), PathTrialReturnUpdate::Returned) => {
            acked[member] = true;
            acked.iter().all(|v| *v).then_some(Ok(true))
        }
        (ReturnPhase::Committing(_), PathTrialReturnUpdate::Ready) => Some(Ok(false)),
        (
            ReturnPhase::Finalized,
            PathTrialReturnUpdate::Ready | PathTrialReturnUpdate::Returned,
        ) => Some(Ok(true)),
        (ReturnPhase::Finalized, PathTrialReturnUpdate::Abort) => None,
        (_, PathTrialReturnUpdate::Abort) => Some(Err(())),
        _ => None,
    }
}

pub async fn return_update(
    state: &NetworkState,
    ident: NodeIdentity,
    id: ObjectId,
    return_id: ObjectId,
    update: PathTrialReturnUpdate,
) {
    let epoch = state.org_relay.eligibility_generation();
    let Some(node) = current_node(state, ident).await else {
        return;
    };
    let Some(node_id) = node.id else { return };
    // Residual P1 #1: recheck current direct transport permission before
    // admitting or advancing any return-to-direct transition.
    let direct_check_inputs = {
        let entries = state
            .org_relay
            .trials
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        entries.get(&id).map(|t| {
            (
                t.session.tenant_id,
                t.session.members[0].party.node_ref.clone(),
                t.session.members[1].party.node_ref.clone(),
                t.bound_upgrade,
            )
        })
    };
    let Some((trial_tid, m0_ref, m1_ref, bound_upgrade)) = direct_check_inputs else {
        return;
    };
    let direct_forbidden = if bound_upgrade {
        true
    } else if !matches!(update, PathTrialReturnUpdate::Abort) {
        let mode = crate::business_isolation::mode(state);
        let topo = crate::business_isolation::lines(state, mode, trial_tid).await;
        crate::business_isolation::refuses_parties_with_lines(
            state,
            &topo,
            (trial_tid, &m0_ref),
            (trial_tid, &m1_ref),
            "path_trial_return",
        )
        .await
    } else {
        false
    };
    let mut entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if direct_forbidden {
        if let Some(trial) = entries.get_mut(&id) {
            if trial.return_state.is_some() && !returned(trial) {
                cancel_return(state, trial);
            } else {
                if trial.return_ids.len() < MAX_RETURN_ATTEMPTS {
                    trial.return_ids.insert(return_id);
                }
                push_members(
                    state,
                    trial,
                    ServerMsg::OverlayPathTrialReturnAbort {
                        trial_id: id,
                        return_id,
                    },
                );
            }
        }
        return;
    }
    if epoch != state.org_relay.eligibility_generation() {
        return;
    }
    let Some(trial) = entries.get_mut(&id) else {
        return;
    };
    let Some(member) = trial.session.member_index(node_id) else {
        return;
    };
    let now = Instant::now();
    if trial.session.tenant_id != node.tenant_id
        || trial.session.members[member].wg_public_key != node.wg_public_key
        || (trial.session.expires_at <= now && !returned(trial))
    {
        if let Some(trial) = entries.remove(&id) {
            notify_abort(state, &trial);
        }
        return;
    }
    // Only a fully agreed relay choice has a retained direct shadow to return
    // to. Discovery or a half-committed trial cannot initiate a return.
    if !matches!(trial.phase, Phase::Finalized) {
        return;
    }
    // A dropped ReturnAbort must be recoverable. The bounded remembered-id
    // set is also an abort-decision log: retransmitted phase updates for an
    // aborted attempt replay Abort, never silently strand a committed member.
    let active_return = trial.return_state.as_ref().map(|r| r.id);
    if active_return != Some(return_id) && trial.return_ids.contains(&return_id) {
        push_members(
            state,
            trial,
            ServerMsg::OverlayPathTrialReturnAbort {
                trial_id: id,
                return_id,
            },
        );
        return;
    }
    if matches!(update, PathTrialReturnUpdate::Request) {
        if let Some(r) = trial.return_state.as_ref() {
            if r.id == return_id {
                push_members(state, trial, return_message(id, r));
            }
            return;
        }
        if trial.return_ids.len() >= MAX_RETURN_ATTEMPTS
            || trial.return_ids.contains(&return_id)
            || !state
                .org_relay
                .trials
                .return_rate
                .check_bounded(node_id, node_id, 2)
        {
            return;
        }
        trial.return_ids.insert(return_id);
        trial.return_state = Some(ReturnState {
            id: return_id,
            phase: ReturnPhase::Preparing([None, None]),
            started: now,
        });
        let sent = push_members(
            state,
            trial,
            return_message(id, trial.return_state.as_ref().unwrap()),
        );
        if !sent {
            cancel_return(state, trial);
        }
        trial.cancel.send_replace(false); // wake this trial's one cancellable timer
        return;
    }
    let Some(r) = trial.return_state.as_mut() else {
        return;
    };
    if r.id != return_id {
        return;
    } // stale attempt cannot affect a newer return
    let action = if !matches!(r.phase, ReturnPhase::Finalized)
        && now.duration_since(r.started) >= PREPARE_TIMEOUT
    {
        Some(Err(()))
    } else {
        advance_return(&mut r.phase, member, update, now)
    };
    match action {
        Some(Err(())) => cancel_return(state, trial),
        Some(Ok(finalize)) => {
            let r = trial.return_state.as_mut().unwrap();
            let first_finalize = finalize && !matches!(r.phase, ReturnPhase::Finalized);
            if finalize {
                r.phase = ReturnPhase::Finalized;
                if first_finalize {
                    r.started = now;
                }
            } else if !matches!(r.phase, ReturnPhase::Committing(_)) {
                r.phase = ReturnPhase::Committing([false, false]);
            }
            let message = return_message(id, trial.return_state.as_ref().unwrap());
            if !push_members(state, trial, message) && !finalize {
                cancel_return(state, trial);
            }
            if first_finalize {
                // Both have acknowledged their direct sender before releasing
                // the candidate VNI. A partial Finalize retains this decision;
                // duplicate Returned replays it and late ReturnAbort is ignored.
                retire_relays(state, trial);
            }
        }
        None => {}
    }
    trial.cancel.send_replace(false);
}

/// Live Logical-Network-Zone reconciliation for both single-hop and multi-hop
/// `PathTrial`s: revokes trials whose gateway/edge constraints no longer fit,
/// and aborts any active return-to-direct or direct-incumbent preparation when
/// the pair becomes `backbone_only`.
pub(super) async fn recheck_network_zone_trials(
    state: &NetworkState,
    tenant_id: Option<ObjectId>,
    identity_filter: Option<ObjectId>,
    reason: &str,
) -> bool {
    let snapshots: Vec<(ObjectId, OrgRelaySession, bool, bool, bool)> = {
        let entries = state
            .org_relay
            .trials
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        entries
            .values()
            .filter(|t| {
                !returned(t)
                    && tenant_id.is_none_or(|tid| t.session.tenant_id == tid)
                    && identity_filter.is_none_or(|ident| {
                        t.session.involves_identity(ident)
                            || t.backbone
                                .as_ref()
                                .is_some_and(|b| b.exit.involves_identity(ident))
                    })
            })
            .map(|t| {
                let mut check_session = t.session.clone();
                if check_session.hops.is_empty()
                    && let Some(b) = t.backbone.as_ref()
                {
                    check_session.hops.push(LineLeg {
                        relay: b.exit.relay.clone(),
                        relay_agent_id: b.exit.relay_agent_id,
                        vni: b.exit.vni,
                        generation: b.exit.generation,
                        relay_port: b.exit.relay_port,
                        endpoints: b.exit.endpoints.clone(),
                        private_endpoint: b.private_endpoint.clone(),
                        requires_cross_border_approval: b.requires_cross_border_approval,
                        bridge_id: t.id,
                        bridge_secrets: [String::new(), String::new()],
                    });
                }
                (
                    t.id,
                    check_session,
                    t.bound_upgrade,
                    matches!(t.phase, Phase::Finalized),
                    t.return_state.is_some(),
                )
            })
            .collect()
    };
    if snapshots.is_empty() {
        return true;
    }
    let mut all_certain = true;
    let mut events = Vec::new();
    for (id, session, bound_upgrade, is_finalized, has_return) in snapshots {
        let mode = crate::business_isolation::mode(state);
        let topo = crate::business_isolation::lines(state, mode, session.tenant_id).await;
        if topo.restricted_read_failed {
            all_certain = false;
            continue;
        }
        let zone_decision = super::session_zone::check(state, &session).await;
        let session_invalid = match zone_decision {
            super::session_zone::Decision::Fits => false,
            super::session_zone::Decision::Uncertain { retryable } => {
                if retryable {
                    all_certain = false;
                }
                continue;
            }
            super::session_zone::Decision::Invalid => true,
        };
        let direct_forbidden = topo.has_network_zones()
            && topo
                .network_zones
                .refs_require_backbone_only(
                    state,
                    session.tenant_id,
                    &session.members[0].party.node_ref,
                    &session.members[1].party.node_ref,
                )
                .await;
        if !session_invalid && !direct_forbidden {
            continue;
        }
        let mut entries = state
            .org_relay
            .trials
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let matches_snap = entries.get(&id).is_some_and(|t| {
            !returned(t)
                && t.session.vni == session.vni
                && t.session.generation == session.generation
        });
        if !matches_snap {
            continue;
        }
        if session_invalid || (direct_forbidden && !bound_upgrade && !is_finalized) {
            if let Some(removed) = entries.remove(&id) {
                notify_abort(state, &removed);
                events.push(revoke_event(&removed, reason));
            }
        } else if direct_forbidden
            && has_return
            && let Some(trial) = entries.get_mut(&id)
        {
            cancel_return(state, trial);
        }
    }
    if !events.is_empty() {
        for event in events {
            let _ =
                tokio::time::timeout(Duration::from_secs(3), state.peer_relay_audit.record(event))
                    .await;
        }
    }
    all_certain
}

fn expire_tick(state: &NetworkState, id: ObjectId) -> Option<Duration> {
    let mut entries = state
        .org_relay
        .trials
        .entries
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let trial = entries.get_mut(&id)?;
    let now = Instant::now();
    // A returned tombstone only supports bounded idempotent Finalize replay.
    // It has no allocated relay and expires without tearing down healthy direct.
    if let Some(r) = trial.return_state.as_ref()
        && matches!(r.phase, ReturnPhase::Finalized)
    {
        let deadline = r.started + RETURN_TOMBSTONE;
        if now < deadline {
            return Some(deadline - now);
        }
        let trial = entries.remove(&id).unwrap();
        trial.cancel.send_replace(true);
        return None;
    }
    if trial.session.expires_at <= now
        || (!matches!(trial.phase, Phase::Finalized)
            && now.duration_since(trial.started) >= PREPARE_TIMEOUT)
    {
        if let Some(trial) = entries.remove(&id) {
            notify_abort(state, &trial);
        }
        return None;
    }
    let mut deadline = trial.session.expires_at;
    if !matches!(trial.phase, Phase::Finalized) {
        deadline = deadline.min(trial.started + PREPARE_TIMEOUT);
    }
    if let Some(r) = trial.return_state.as_ref() {
        let return_deadline = r.started + PREPARE_TIMEOUT;
        if now >= return_deadline {
            cancel_return(state, trial);
        } else {
            deadline = deadline.min(return_deadline);
        }
    }
    Some(deadline - now)
}

async fn timer(state: NetworkState, id: ObjectId, mut cancel: watch::Receiver<bool>) {
    loop {
        let Some(delay) = expire_tick(&state, id) else {
            return;
        };
        tokio::select! {
            _ = tokio::time::sleep(delay) => {},
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() { return; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bilateral_trial_needs_both_fresh_ready_then_both_commit_acks() {
        let now = Instant::now();
        let mut phase = Phase::Preparing([None, None]);
        assert!(advance(&mut phase, 0, PathTrialUpdate::Committed, now).is_none());
        assert!(advance(&mut phase, 0, PathTrialUpdate::Ready, now).is_none());
        assert!(matches!(
            advance(&mut phase, 1, PathTrialUpdate::Ready, now),
            Some(Ok(false))
        ));
        phase = Phase::Committing([false, false]);
        assert!(advance(&mut phase, 0, PathTrialUpdate::Committed, now).is_none());
        assert!(matches!(
            advance(&mut phase, 1, PathTrialUpdate::Committed, now),
            Some(Ok(true))
        ));
        phase = Phase::Finalized;
        assert!(advance(&mut phase, 0, PathTrialUpdate::Abort, now).is_none());
    }
    #[test]
    fn repeated_ready_does_not_refresh_stale_measurement_window() {
        let now = Instant::now();
        let mut phase = Phase::Preparing([None, None]);
        assert!(advance(&mut phase, 0, PathTrialUpdate::Ready, now).is_none());
        assert!(advance(&mut phase, 0, PathTrialUpdate::Ready, now + READY_FRESH).is_none());
        assert!(matches!(
            advance(
                &mut phase,
                1,
                PathTrialUpdate::Ready,
                now + READY_FRESH + Duration::from_millis(1)
            ),
            Some(Err(()))
        ));
    }

    fn fixture_trial(
        tenant: ObjectId,
        requester: ObjectId,
        peer: ObjectId,
        relay: ObjectId,
        request_id: u64,
        vni: u32,
        generation: u64,
    ) -> Trial {
        let now = Instant::now();
        Trial {
            id: ObjectId::new(),
            request_id,
            requester_node_id: requester,
            requester_at_exit: false,
            bound_upgrade: false,
            relay_zones: Vec::new(),
            member_zones: None,
            phase: Phase::Preparing([None, None]),
            started: now,
            return_state: None,
            return_ids: HashSet::new(),
            cancel: watch::channel(false).0,
            backbone: None,
            session: OrgRelaySession {
                tenant_id: tenant,
                pair_key: pair_key(requester, peer),
                vni,
                generation,
                relay: SessionParty {
                    node_id: relay,
                    node_ref: NodeRef::Agent { agent_id: relay },
                },
                relay_agent_id: relay,
                implicit: false,
                members: [
                    SessionMember {
                        party: SessionParty {
                            node_id: requester,
                            node_ref: NodeRef::Agent {
                                agent_id: requester,
                            },
                        },
                        wg_public_key: "a".into(),
                        bind_secret: "a".into(),
                    },
                    SessionMember {
                        party: SessionParty {
                            node_id: peer,
                            node_ref: NodeRef::Agent { agent_id: peer },
                        },
                        wg_public_key: "b".into(),
                        bind_secret: "b".into(),
                    },
                ],
                relay_port: limits::DEFAULT_RELAY_PORT,
                endpoints: vec!["8.8.8.8:3478".into()],
                expires_at: now + Duration::from_secs(60),
                bind_by: now + Duration::from_secs(30),
                hops: Vec::new(),
            },
        }
    }

    #[test]
    fn revocation_epoch_rejects_delayed_authorization_before_allocating_anything() {
        let state = OrgRelayState::new();
        let expected = state.eligibility_generation();
        state.invalidate_eligibility(); // revoke occurred while plan_mint awaited storage
        let mut entries = HashMap::new();
        let id = ObjectId::new();
        let admission = admit_trial(
            &state,
            &mut entries,
            &[id],
            "pair",
            id,
            id,
            1,
            expected,
            state.eligibility_generation(),
            || {
                state.lamport.fetch_add(1, Ordering::Relaxed);
                state.alloc_vni_with_reserved(id, &[]);
                panic!("revoked authorization must not run the session factory");
            },
        );
        assert!(matches!(admission, Admission::Rejected));
        assert!(entries.is_empty() && state.next_vni.is_empty());
        assert_eq!(state.lamport.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn duplicate_and_inflight_requests_do_not_burn_vni_or_generation() {
        let state = OrgRelayState::new();
        let (tenant, requester, peer, relay) = (
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
        );
        let pair = pair_key(requester, peer);
        let mut entries = HashMap::new();
        let allocate = |request_id| {
            let vni = state.alloc_vni_with_reserved(relay, &[]).unwrap();
            let generation = state.lamport.fetch_add(1, Ordering::Relaxed) + 1;
            Some(fixture_trial(
                tenant, requester, peer, relay, request_id, vni, generation,
            ))
        };
        let Admission::Created(id) = admit_trial(
            &state,
            &mut entries,
            &[relay],
            &pair,
            tenant,
            requester,
            1,
            0,
            0,
            || allocate(1),
        ) else {
            panic!("first admission");
        };
        assert_eq!(entries[&id].session.vni, 1);
        assert!(
            matches!(admit_trial(&state, &mut entries, &[relay], &pair, tenant, requester, 1, 0, 0, || allocate(1)), Admission::Existing(existing) if existing == id)
        );
        assert!(matches!(
            admit_trial(
                &state,
                &mut entries,
                &[relay],
                &pair,
                tenant,
                requester,
                2,
                0,
                0,
                || allocate(2)
            ),
            Admission::Rejected
        ));
        entries.get_mut(&id).unwrap().phase = Phase::Finalized;
        assert!(
            matches!(admit_trial(&state, &mut entries, &[relay], &pair, tenant, requester, 1, 0, 0, || allocate(1)), Admission::Existing(existing) if existing == id)
        );
        assert_eq!(state.lamport.load(Ordering::Relaxed), 1);
        assert_eq!(*state.next_vni.get(&relay).unwrap(), 2);
        let Admission::Created(next) = admit_trial(
            &state,
            &mut entries,
            &[relay],
            &pair,
            tenant,
            requester,
            2,
            0,
            0,
            || allocate(2),
        ) else {
            panic!("next trial");
        };
        assert_eq!(
            entries[&next].session.vni, 2,
            "no duplicate consumed cursor values"
        );
        assert_eq!(entries[&next].session.generation, 2);
    }
    /// Field, 2026-11-18. The trials lock is held, as `claim_mint` holds it.
    /// While the re-optimizer looks for candidates, a writer to the same
    /// session (as `claim_mint` writes it) must not wait on a `sessions` guard
    /// the re-optimizer keeps while it waits for that trials lock (ABBA).
    #[test]
    fn bound_upgrade_candidates_never_hold_a_sessions_guard_while_waiting_for_trials() {
        use std::sync::{Arc, mpsc};
        let state = Arc::new(OrgRelayState::new());
        let (tenant, requester, peer, relay) = (
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
        );
        let mut session = fixture_trial(tenant, requester, peer, relay, 1, 1, 1).session;
        session.tenant_id = tenant;
        session.bind_by = Instant::now()
            .checked_sub(Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let key = session.pair_key.clone();
        state.sessions.insert(key.clone(), session);

        // Held as `claim_mint` holds it, before it writes `sessions`.
        let trials = state.trials.entries.lock().unwrap();
        let (cand_tx, cand_rx) = mpsc::channel();
        {
            let state = Arc::clone(&state);
            std::thread::spawn(move || {
                let now = Instant::now();
                let got = bound_upgrade_candidates(&state, tenant, requester, false, now, 16);
                let _ = cand_tx.send(got.len());
            });
        }
        std::thread::sleep(Duration::from_millis(300));
        let (write_tx, write_rx) = mpsc::channel();
        {
            let state = Arc::clone(&state);
            let key = key.clone();
            std::thread::spawn(move || {
                if let dashmap::mapref::entry::Entry::Occupied(mut e) = state.sessions.entry(key) {
                    e.get_mut().generation += 1;
                }
                let _ = write_tx.send(());
            });
        }
        let writer_done = write_rx.recv_timeout(Duration::from_secs(3)).is_ok();
        drop(trials);
        let candidates = cand_rx.recv_timeout(Duration::from_secs(5));
        assert!(
            writer_done,
            "a sessions writer under the trials lock waited on the re-optimizer's \
             sessions guard: lock-order inversion (deadlock in the field)"
        );
        assert_eq!(candidates, Ok(1), "the bound session is a candidate");
    }

    #[test]
    fn bound_upgrade_candidates_survive_weigh_times_changing_while_they_sort() {
        // Every relay's report weighs pairs on its own task and stamps each one it
        // weighs, so the stamps change while another report sorts by them. Read
        // per comparison, a changing key is an order that is not total, and the
        // standard sort panics on that: in the field (0.4.194) each panic took
        // down the reporting agent's socket.
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        let state = Arc::new(OrgRelayState::new());
        let tenant = ObjectId::new();
        let mut keys = Vec::new();
        for i in 0..256u32 {
            let mut session = fixture_trial(
                tenant,
                ObjectId::new(),
                ObjectId::new(),
                ObjectId::new(),
                i as u64,
                i,
                1,
            )
            .session;
            session.bind_by = Instant::now()
                .checked_sub(Duration::from_secs(1))
                .unwrap_or_else(Instant::now);
            keys.push(session.pair_key.clone());
            state.sessions.insert(session.pair_key.clone(), session);
        }
        let stop = Arc::new(AtomicBool::new(false));
        let writer = {
            let (state, stop, keys) = (Arc::clone(&state), Arc::clone(&stop), keys.clone());
            std::thread::spawn(move || {
                let base = Instant::now();
                let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
                while !stop.load(Ordering::Relaxed) {
                    for k in &keys {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        state
                            .bound_upgrade_considered
                            .insert(k.clone(), base + Duration::from_micros(x % 1_000_000));
                    }
                }
            })
        };
        let sorted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            for _ in 0..400 {
                let got = bound_upgrade_candidates(
                    &state,
                    tenant,
                    ObjectId::new(),
                    true,
                    Instant::now(),
                    16,
                );
                assert_eq!(got.len(), 16);
            }
        }));
        stop.store(true, Ordering::Relaxed);
        writer.join().unwrap();
        assert!(
            sorted.is_ok(),
            "sorting by weigh times that change under the sort panicked"
        );
    }

    #[test]
    fn concurrent_trials_cannot_claim_the_same_last_relay_slot() {
        use std::sync::{Arc, Barrier, atomic::AtomicUsize};
        let state = Arc::new(OrgRelayState::new());
        let relay = ObjectId::new();
        for i in 0..limits::MAX_SESSIONS_PER_RELAY - 1 {
            let session = fixture_trial(
                ObjectId::new(),
                ObjectId::new(),
                ObjectId::new(),
                relay,
                i as u64,
                i as u32 + 1,
                i as u64 + 1,
            )
            .session;
            state.sessions.insert(format!("active-{i}"), session);
        }
        let barrier = Arc::new(Barrier::new(24));
        let allocations = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..24)
            .map(|i| {
                let (state, barrier, allocations) = (
                    Arc::clone(&state),
                    Arc::clone(&barrier),
                    Arc::clone(&allocations),
                );
                std::thread::spawn(move || {
                    let (tenant, requester, peer) =
                        (ObjectId::new(), ObjectId::new(), ObjectId::new());
                    let pair = pair_key(requester, peer);
                    barrier.wait();
                    let mut entries = state.trials.entries.lock().unwrap();
                    admit_trial(
                        &state,
                        &mut entries,
                        &[relay],
                        &pair,
                        tenant,
                        requester,
                        i,
                        0,
                        0,
                        || {
                            allocations.fetch_add(1, Ordering::Relaxed);
                            Some(fixture_trial(
                                tenant,
                                requester,
                                peer,
                                relay,
                                i,
                                1000 + i as u32,
                                1000 + i,
                            ))
                        },
                    )
                })
            })
            .collect();
        let outcomes: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(
            outcomes
                .iter()
                .filter(|a| matches!(a, Admission::Created(_)))
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|a| matches!(a, Admission::Rejected))
                .count(),
            23
        );
        assert_eq!(allocations.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.sessions_on_relay(relay),
            limits::MAX_SESSIONS_PER_RELAY
        );
        let mut entries = state.trials.entries.lock().unwrap();
        let trial = entries.values().next().unwrap();
        let (id, pair, tenant, requester, request_id) = (
            trial.id,
            trial.session.pair_key.clone(),
            trial.session.tenant_id,
            trial.session.members[0].party.node_id,
            trial.request_id,
        );
        assert!(
            matches!(admit_trial(&state, &mut entries, &[relay], &pair, tenant, requester, request_id, 0, 0, || panic!("idempotent retry must not allocate")), Admission::Existing(existing) if existing == id)
        );
    }

    #[test]
    fn trial_refuses_full_exit_without_allocating_either_leg() {
        let state = OrgRelayState::new();
        let (ingress, exit) = (ObjectId::new(), ObjectId::new());
        for i in 0..limits::MAX_SESSIONS_PER_RELAY {
            let session = fixture_trial(
                ObjectId::new(),
                ObjectId::new(),
                ObjectId::new(),
                exit,
                i as u64,
                i as u32 + 1,
                i as u64 + 1,
            )
            .session;
            state.sessions.insert(format!("exit-{i}"), session);
        }
        let mut entries = HashMap::new();
        let id = ObjectId::new();
        let admission = admit_trial(
            &state,
            &mut entries,
            &[ingress, exit],
            "pair",
            id,
            id,
            1,
            0,
            0,
            || panic!("full exit must not allocate"),
        );
        assert!(matches!(admission, Admission::Rejected));
        assert!(entries.is_empty());
        assert!(state.next_vni.is_empty());
        assert!(matches!(
            admit_trial(
                &state,
                &mut entries,
                &[ingress, ingress],
                "pair",
                id,
                id,
                1,
                0,
                0,
                || panic!("duplicate relay must not allocate")
            ),
            Admission::Rejected
        ));
    }

    #[test]
    fn concurrent_mint_and_trial_share_the_last_capacity_slot() {
        use std::sync::{Arc, Barrier, atomic::AtomicUsize};
        let state = Arc::new(OrgRelayState::new());
        let relay = ObjectId::new();
        for i in 0..limits::MAX_SESSIONS_PER_RELAY - 1 {
            let session = fixture_trial(
                ObjectId::new(),
                ObjectId::new(),
                ObjectId::new(),
                relay,
                i as u64,
                i as u32 + 1,
                i as u64 + 1,
            )
            .session;
            state.sessions.insert(format!("active-{i}"), session);
        }
        let barrier = Arc::new(Barrier::new(24));
        let allocated = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..24)
            .map(|i| {
                let (state, barrier, allocated) = (
                    Arc::clone(&state),
                    Arc::clone(&barrier),
                    Arc::clone(&allocated),
                );
                std::thread::spawn(move || {
                    let (tenant, requester, peer) =
                        (ObjectId::new(), ObjectId::new(), ObjectId::new());
                    let mut fixture =
                        fixture_trial(tenant, requester, peer, relay, i, 1000 + i as u32, 1000 + i);
                    let pair = fixture.session.pair_key.clone();
                    barrier.wait();
                    if i % 2 == 0 {
                        matches!(
                            claim_mint(&state, &mut fixture.session, |_| {
                                allocated.fetch_add(1, Ordering::Relaxed);
                                true
                            }),
                            MintClaim::Inserted
                        )
                    } else {
                        let mut entries = state.trials.entries.lock().unwrap();
                        matches!(
                            admit_trial(
                                &state,
                                &mut entries,
                                &[relay],
                                &pair,
                                tenant,
                                requester,
                                i,
                                0,
                                0,
                                || {
                                    allocated.fetch_add(1, Ordering::Relaxed);
                                    Some(fixture)
                                }
                            ),
                            Admission::Created(_)
                        )
                    }
                })
            })
            .collect();
        assert_eq!(
            threads
                .into_iter()
                .map(|t| t.join().unwrap())
                .filter(|won| *won)
                .count(),
            1
        );
        assert_eq!(allocated.load(Ordering::Relaxed), 1);
        assert_eq!(
            state.sessions_on_relay(relay),
            limits::MAX_SESSIONS_PER_RELAY
        );
    }

    #[test]
    fn mint_pair_reuses_winner_and_full_second_leg_claims_nothing() {
        let state = OrgRelayState::new();
        let (ingress, exit) = (ObjectId::new(), ObjectId::new());
        let mut new = fixture_trial(
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ingress,
            1,
            300,
            301,
        )
        .session;
        assert!(matches!(
            claim_mint(&state, &mut new, |_| true),
            MintClaim::Inserted
        ));
        let winner_vni = new.vni;
        let mut duplicate = new.clone();
        duplicate.vni = 301;
        duplicate.generation = 302;
        assert!(
            matches!(claim_mint(&state, &mut duplicate, |_| panic!("winner must be reused")), MintClaim::Existing(existing) if existing.vni == winner_vni)
        );
        for i in 0..limits::MAX_SESSIONS_PER_RELAY {
            let session = fixture_trial(
                ObjectId::new(),
                ObjectId::new(),
                ObjectId::new(),
                exit,
                i as u64,
                i as u32 + 1,
                i as u64 + 1,
            )
            .session;
            state.sessions.insert(format!("exit-{i}"), session);
        }
        new.pair_key = "new-pair".into();
        new.hops.push(LineLeg {
            relay: SessionParty {
                node_id: exit,
                node_ref: NodeRef::Agent { agent_id: exit },
            },
            relay_agent_id: exit,
            vni: 500,
            generation: 501,
            relay_port: limits::DEFAULT_RELAY_PORT,
            endpoints: vec!["exit".into()],
            private_endpoint: "10.0.0.2:3478".into(),
            requires_cross_border_approval: true,
            bridge_id: ObjectId::new(),
            bridge_secrets: ["a".into(), "b".into()],
        });
        assert!(matches!(
            claim_mint(&state, &mut new, |_| panic!(
                "full second leg must not allocate"
            )),
            MintClaim::Full
        ));
        assert!(state.sessions.get("new-pair").is_none());
    }

    #[test]
    fn mint_vni_wrap_skips_both_live_sessions_and_trial_reservations() {
        let state = OrgRelayState::new();
        let relay = ObjectId::new();
        state.next_vni.insert(relay, limits::VNI_MAX);
        let old = fixture_trial(
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            relay,
            1,
            1,
            1,
        )
        .session;
        state.sessions.insert(old.pair_key.clone(), old);
        let reserved = fixture_trial(
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            relay,
            2,
            limits::VNI_MAX,
            2,
        );
        state
            .trials
            .entries
            .lock()
            .unwrap()
            .insert(reserved.id, reserved);
        let mut new = fixture_trial(
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            relay,
            3,
            999,
            3,
        )
        .session;
        assert!(matches!(
            claim_mint(&state, &mut new, |_| true),
            MintClaim::Inserted
        ));
        assert_eq!(new.vni, 2);
        assert_eq!(state.sessions.get(&new.pair_key).unwrap().vni, 2);
    }

    #[test]
    fn failed_second_vni_allocation_does_not_publish_partial_path() {
        let state = OrgRelayState::new();
        let (ingress, exit) = (ObjectId::new(), ObjectId::new());
        // Retained expired trials still reserve their VNIs, although they do
        // not consume live capacity. Fill the allocator's bounded probe range.
        {
            let mut entries = state.trials.entries.lock().unwrap();
            for i in 1..=(limits::MAX_SESSIONS_PER_RELAY + 4) {
                let mut trial = fixture_trial(
                    ObjectId::new(),
                    ObjectId::new(),
                    ObjectId::new(),
                    exit,
                    i as u64,
                    i as u32,
                    i as u64,
                );
                trial.session.expires_at = Instant::now() - Duration::from_secs(1);
                entries.insert(trial.id, trial);
            }
        }
        let mut new = fixture_trial(
            ObjectId::new(),
            ObjectId::new(),
            ObjectId::new(),
            ingress,
            1,
            700,
            701,
        )
        .session;
        new.hops.push(LineLeg {
            relay: SessionParty {
                node_id: exit,
                node_ref: NodeRef::Agent { agent_id: exit },
            },
            relay_agent_id: exit,
            vni: 800,
            generation: 801,
            relay_port: limits::DEFAULT_RELAY_PORT,
            endpoints: vec!["exit".into()],
            private_endpoint: "10.0.0.2:3478".into(),
            requires_cross_border_approval: true,
            bridge_id: ObjectId::new(),
            bridge_secrets: ["a".into(), "b".into()],
        });
        assert!(matches!(
            claim_mint(&state, &mut new, |_| panic!(
                "allocation must fail before validation"
            )),
            MintClaim::Full
        ));
        assert!(state.sessions.get(&new.pair_key).is_none());
        assert_eq!((new.vni, new.hops[0].vni), (700, 800));
    }

    #[test]
    fn return_requires_bilateral_fresh_ready_and_both_returned_before_retirement() {
        let now = Instant::now();
        let mut phase = ReturnPhase::Preparing([None, None]);
        assert!(advance_return(&mut phase, 0, PathTrialReturnUpdate::Returned, now).is_none());
        assert!(advance_return(&mut phase, 0, PathTrialReturnUpdate::Ready, now).is_none());
        assert!(matches!(
            advance_return(&mut phase, 1, PathTrialReturnUpdate::Ready, now),
            Some(Ok(false))
        ));
        phase = ReturnPhase::Committing([false, false]);
        assert!(advance_return(&mut phase, 0, PathTrialReturnUpdate::Returned, now).is_none());
        assert!(matches!(
            advance_return(&mut phase, 1, PathTrialReturnUpdate::Returned, now),
            Some(Ok(true))
        ));
        phase = ReturnPhase::Finalized;
        assert!(advance_return(&mut phase, 0, PathTrialReturnUpdate::Abort, now).is_none());
        assert!(matches!(
            advance_return(&mut phase, 0, PathTrialReturnUpdate::Returned, now),
            Some(Ok(true))
        ));
    }

    #[test]
    fn duplicate_return_ready_does_not_renew_old_quality_or_clear_return_ack() {
        let now = Instant::now();
        let mut phase = ReturnPhase::Preparing([None, None]);
        assert!(advance_return(&mut phase, 0, PathTrialReturnUpdate::Ready, now).is_none());
        assert!(
            advance_return(
                &mut phase,
                0,
                PathTrialReturnUpdate::Ready,
                now + READY_FRESH
            )
            .is_none()
        );
        assert!(matches!(
            advance_return(
                &mut phase,
                1,
                PathTrialReturnUpdate::Ready,
                now + READY_FRESH + Duration::from_millis(1)
            ),
            Some(Err(()))
        ));
        phase = ReturnPhase::Committing([true, false]);
        assert!(matches!(
            advance_return(&mut phase, 1, PathTrialReturnUpdate::Ready, now),
            Some(Ok(false))
        ));
        assert!(matches!(phase, ReturnPhase::Committing([true, false])));
        assert!(matches!(
            advance_return(&mut phase, 0, PathTrialReturnUpdate::Abort, now),
            Some(Err(()))
        ));
    }

    #[test]
    fn sequential_bound_upgrades_r0_to_r1_to_r2_reoptimize_and_retire_superseded_winner() {
        use meshharbor_remote_control::signaling::RelayProbeTargetWire;

        let state = OrgRelayState::new();
        let tenant = ObjectId::new();
        let (a, b) = (ObjectId::new(), ObjectId::new());
        let (r0, r1, r2) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
        let pair = pair_key(a, b);
        let now = Instant::now();

        let offers = [
            RelayProbeTargetWire {
                relay_node_id: r0,
                endpoints: vec!["198.51.100.10:3478".into()],
            },
            RelayProbeTargetWire {
                relay_node_id: r1,
                endpoints: vec!["198.51.100.11:3478".into()],
            },
            RelayProbeTargetWire {
                relay_node_id: r2,
                endpoints: vec!["198.51.100.12:3478".into()],
            },
        ];
        state.offer_probes(a, &offers);
        state.offer_probes(b, &offers);
        for member in [a, b] {
            assert!(state.record_probe_with_sla(
                member,
                r0,
                "198.51.100.10:3478".into(),
                true,
                Some(100),
                Some(0),
                Some(0),
            ));
            assert!(state.record_probe_with_sla(
                member,
                r1,
                "198.51.100.11:3478".into(),
                true,
                Some(50),
                Some(0),
                Some(0),
            ));
        }

        // Step 1: Bound ordinary session on R0 (200 ms round-trip sum).
        let mut s_r0 = fixture_trial(tenant, a, b, r0, 1, 10, 1).session;
        s_r0.bind_by = now - Duration::from_secs(1);
        state.sessions.insert(pair.clone(), s_r0.clone());
        assert!(!has_active_or_incumbent_trial(&state, &pair, now));
        let rank_r0 = path_trial_plan::incumbent_session_sla_rank(&state, &s_r0, now);
        let rank_r1 = {
            let (_, eff, _, _, _, _, _) = sla_rank_key(&state, a, b, r1, 0, now);
            (0, eff)
        };
        assert_eq!(rank_r0, (0, 200));
        assert!(path_trial_plan::bound_upgrade_clearly_better(
            rank_r1, rank_r0
        ));

        // Step 2: Admit and finalize Trial 1 (R0 -> R1).
        let t1_id = {
            let mut entries = state.trials.entries.lock().unwrap();
            let Admission::Created(id) = admit_trial(
                &state,
                &mut entries,
                &[r1],
                &pair,
                tenant,
                a,
                100,
                0,
                0,
                || {
                    let mut t = fixture_trial(tenant, a, b, r1, 100, 11, 2);
                    t.bound_upgrade = true;
                    Some(t)
                },
            ) else {
                panic!("R0 -> R1 upgrade trial must be admitted");
            };
            let t1 = entries.get_mut(&id).unwrap();
            assert!(advance(&mut t1.phase, 0, PathTrialUpdate::Ready, now).is_none());
            assert_eq!(
                advance(&mut t1.phase, 1, PathTrialUpdate::Ready, now),
                Some(Ok(false))
            );
            t1.phase = Phase::Committing([false, false]);
            assert!(advance(&mut t1.phase, 0, PathTrialUpdate::Committed, now).is_none());
            assert_eq!(
                advance(&mut t1.phase, 1, PathTrialUpdate::Committed, now),
                Some(Ok(true))
            );
            t1.phase = Phase::Finalized;
            t1.session.bind_by = t1.session.bind_by.min(now);
            id
        };
        state.sessions.remove(&pair);
        assert!(has_active_or_incumbent_trial(&state, &pair, now));
        assert_eq!(state.sessions_on_relay(r1), 1);

        // Step 3: After R0 -> R1 finalizes, R1 is surfaced as the reoptimizable incumbent!
        let incumbents = finalized_incumbent_sessions(&state, tenant, a, false, now);
        assert_eq!(incumbents.len(), 1);
        assert_eq!(incumbents[0].relay.node_id, r1);

        // R2 comes online at 25 ms per leg (50 ms total vs R1's 100 ms -> 50% & 50 ms faster).
        for member in [a, b] {
            assert!(state.record_probe_with_sla(
                member,
                r2,
                "198.51.100.12:3478".into(),
                true,
                Some(25),
                Some(0),
                Some(0),
            ));
        }
        let rank_incumbent_r1 =
            path_trial_plan::incumbent_session_sla_rank(&state, &incumbents[0], now);
        let rank_r2 = {
            let (_, eff, _, _, _, _, _) = sla_rank_key(&state, a, b, r2, 0, now);
            (0, eff)
        };
        assert_eq!(rank_incumbent_r1, (0, 100));
        assert_eq!(rank_r2, (0, 50));
        assert!(path_trial_plan::bound_upgrade_clearly_better(
            rank_r2,
            rank_incumbent_r1
        ));

        // Step 4: Admit Trial 2 (R1 -> R2) while Trial 1 is Finalized!
        let t2_id = {
            let mut entries = state.trials.entries.lock().unwrap();
            let Admission::Created(id) = admit_trial(
                &state,
                &mut entries,
                &[r2],
                &pair,
                tenant,
                a,
                101,
                0,
                0,
                || {
                    let mut t = fixture_trial(tenant, a, b, r2, 101, 12, 3);
                    t.bound_upgrade = true;
                    Some(t)
                },
            ) else {
                panic!("R1 -> R2 upgrade trial must be admitted over Finalized R1");
            };
            // A third concurrent trial while Trial 2 is Preparing must be rejected.
            assert!(matches!(
                admit_trial(
                    &state,
                    &mut entries,
                    &[r0],
                    &pair,
                    tenant,
                    a,
                    102,
                    0,
                    0,
                    || { Some(fixture_trial(tenant, a, b, r0, 102, 13, 4)) }
                ),
                Admission::Rejected
            ));
            id
        };
        assert!(
            finalized_incumbent_sessions(&state, tenant, a, false, now).is_empty(),
            "busy pair with in-flight R1->R2 trial must not spawn another upgrade"
        );
        // Make-before-break holds both R1 and R2 until Trial 2 finalizes.
        assert_eq!(state.sessions_on_relay(r1), 1);
        assert_eq!(state.sessions_on_relay(r2), 1);

        // Step 5: Finalize Trial 2 -> retires superseded Trial 1 (R1) and promotes R2!
        {
            let mut entries = state.trials.entries.lock().unwrap();
            let t2 = entries.get_mut(&t2_id).unwrap();
            t2.phase = Phase::Finalized;
            t2.session.bind_by = t2.session.bind_by.min(now);
            let old: Vec<_> = entries
                .values()
                .filter(|t| {
                    t.id != t2_id
                        && t.session.pair_key == pair
                        && matches!(t.phase, Phase::Finalized)
                })
                .map(|t| t.id)
                .collect();
            assert_eq!(old, vec![t1_id]);
            for old_id in old {
                entries.remove(&old_id);
            }
        }
        assert_eq!(state.sessions_on_relay(r1), 0);
        assert_eq!(state.sessions_on_relay(r2), 1);
        let incumbents_after = finalized_incumbent_sessions(&state, tenant, a, false, now);
        assert_eq!(incumbents_after.len(), 1);
        assert_eq!(incumbents_after[0].relay.node_id, r2);
    }

    #[test]
    fn trial_request_gate_enforces_primary_org_backbone_only_mode_and_legacy_v71() {
        let primary_v72 = JoinExtras {
            org_primary: Some(true),
            supports_path_trial_v1: true,
            ..Default::default()
        };
        let secondary_org = JoinExtras {
            org_primary: Some(false),
            supports_path_trial_v1: true,
            ..Default::default()
        };
        let legacy_no_primary = JoinExtras {
            org_primary: None,
            supports_path_trial_v1: true,
            ..Default::default()
        };
        let legacy_v71_off = JoinExtras {
            org_primary: Some(true),
            supports_path_trial_v1: false,
            ..Default::default()
        };

        // Single-hop regional UDP trials are eligible in both On and Auto modes.
        assert!(trial_request_eligible(
            PeerRelayMode::On,
            1,
            primary_v72,
            primary_v72,
            true,
            false,
            false,
        ));
        assert!(trial_request_eligible(
            PeerRelayMode::Auto,
            1,
            primary_v72,
            primary_v72,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::Off,
            1,
            primary_v72,
            primary_v72,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::Warn,
            1,
            primary_v72,
            primary_v72,
            true,
            false,
            false,
        ));

        // Multi-hop backbone trials stay strictly gated on PeerRelayMode::On.
        assert!(trial_request_eligible(
            PeerRelayMode::On,
            2,
            primary_v72,
            primary_v72,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::Auto,
            2,
            primary_v72,
            primary_v72,
            true,
            false,
            false,
        ));

        // Scenario 11: Secondary-org isolation, cross-tenant isolation, and backbone_only!
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            secondary_org,
            primary_v72,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            primary_v72,
            secondary_org,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            legacy_no_primary,
            primary_v72,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            primary_v72,
            primary_v72,
            false, // cross-tenant forbidden
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            primary_v72,
            primary_v72,
            true,
            true, // backbone_only forbids direct->relay trial
            false,
        ));
        assert!(trial_request_eligible(
            PeerRelayMode::On,
            1,
            primary_v72,
            primary_v72,
            true,
            true, // bound_upgrade replaces an existing authorized relay session
            true,
        ));

        // Scenario 12: Legacy v7.1 peer without supports_path_trial_v1 cleanly refused.
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            primary_v72,
            legacy_v71_off,
            true,
            false,
            false,
        ));
        assert!(!trial_request_eligible(
            PeerRelayMode::On,
            1,
            legacy_v71_off,
            primary_v72,
            true,
            false,
            false,
        ));
    }

    #[test]
    fn trial_same_zone_policy_violation_catches_both_directions_for_hops_and_backbone() {
        let tenant_id = ObjectId::new();
        let sh_jp_iplc = ObjectId::new();
        let tencent_sh = ObjectId::new();
        let po0_gz = ObjectId::new();
        let hyonix_tokyo = ObjectId::new();
        let laptop = ObjectId::new();

        let make_agent = |id: ObjectId, name: &str, allowed: Option<Vec<String>>| {
            let now_dt = meshharbor_id::now_ms_truncated();
            let mut a: meshharbor_remote_control::models::Agent =
                serde_json::from_value(serde_json::json!({
                    "tenant_id": tenant_id,
                    "owner_user_id": ObjectId::new(),
                    "name": name,
                    "machine_id": format!("m-{name}"),
                    "os": "linux",
                    "agent_version": "7.22.0",
                    "agent_token_hash": "hash",
                    "status": "online",
                    "last_seen_at": now_dt,
                    "created_at": now_dt,
                    "updated_at": now_dt,
                }))
                .unwrap();
            a.id = Some(id);
            a.peer_relay_policy = meshharbor_remote_control::models::PeerRelayPolicy {
                serve: true,
                allowed_same_zone_relay_ids: allowed,
                ..Default::default()
            };
            a
        };

        let iplc = make_agent(sh_jp_iplc, "sh-jp-iplc", Some(vec![tencent_sh.to_hex()]));
        let sh = make_agent(tencent_sh, "tencent-sh", None);
        let gz = make_agent(po0_gz, "po0-gz", None);
        let tokyo = make_agent(hyonix_tokyo, "hyonix-tokyo", None);
        let by_id: HashMap<ObjectId, &meshharbor_remote_control::models::Agent> = [
            (sh_jp_iplc, &iplc),
            (tencent_sh, &sh),
            (po0_gz, &gz),
            (hyonix_tokyo, &tokyo),
        ]
        .into_iter()
        .collect();
        let zones: HashMap<ObjectId, &str> = [
            (sh_jp_iplc, "cn"),
            (tencent_sh, "cn"),
            (po0_gz, "cn"),
            (hyonix_tokyo, "non-cn"),
        ]
        .into_iter()
        .collect();
        let zone_of = |aid| zones.get(&aid).copied();

        let make_session = |ingress: ObjectId, hop_targets: &[ObjectId]| -> OrgRelaySession {
            let now = Instant::now();
            let m = |aid: ObjectId| SessionMember {
                party: SessionParty {
                    node_id: ObjectId::new(),
                    node_ref: NodeRef::Agent { agent_id: aid },
                },
                wg_public_key: "k".into(),
                bind_secret: "s".into(),
            };
            OrgRelaySession {
                tenant_id,
                pair_key: "pair".into(),
                vni: 1,
                generation: 1,
                relay: SessionParty {
                    node_id: ObjectId::new(),
                    node_ref: NodeRef::Agent { agent_id: ingress },
                },
                relay_agent_id: ingress,
                implicit: false,
                members: [m(laptop), m(laptop)],
                relay_port: 3478,
                endpoints: vec!["198.51.100.1:3478".into()],
                expires_at: now + Duration::from_secs(60),
                bind_by: now,
                hops: hop_targets
                    .iter()
                    .map(|&aid| LineLeg {
                        relay: SessionParty {
                            node_id: ObjectId::new(),
                            node_ref: NodeRef::Agent { agent_id: aid },
                        },
                        relay_agent_id: aid,
                        vni: 2,
                        generation: 1,
                        relay_port: 3478,
                        endpoints: vec!["198.51.100.2:3478".into()],
                        private_endpoint: "10.0.0.2:3478".into(),
                        requires_cross_border_approval: false,
                        bridge_id: ObjectId::new(),
                        bridge_secrets: ["a".into(), "b".into()],
                    })
                    .collect(),
            }
        };
        let make_trial = |session: OrgRelaySession, backbone_exit: Option<ObjectId>| -> Trial {
            let (tx, _rx) = watch::channel(false);
            Trial {
                id: ObjectId::new(),
                request_id: 1,
                requester_node_id: session.members[0].party.node_id,
                requester_at_exit: false,
                bound_upgrade: false,
                relay_zones: vec![],
                member_zones: None,
                backbone: backbone_exit.map(|exit_aid| BackboneTrial {
                    exit: make_session(exit_aid, &[]),
                    private_endpoint: "10.0.0.2:3478".into(),
                    requires_cross_border_approval: false,
                }),
                session,
                phase: Phase::Finalized,
                started: Instant::now(),
                return_state: None,
                return_ids: HashSet::new(),
                cancel: tx,
            }
        };

        // Backbone trial form: BOTH po0-gz -> sh-jp-iplc AND sh-jp-iplc -> po0-gz violate policy!
        let bb_gz_to_iplc = make_trial(make_session(po0_gz, &[]), Some(sh_jp_iplc));
        let bb_iplc_to_gz = make_trial(make_session(sh_jp_iplc, &[]), Some(po0_gz));
        assert!(trial_violates_same_zone_policy(
            &bb_gz_to_iplc,
            &by_id,
            zone_of
        ));
        assert!(trial_violates_same_zone_policy(
            &bb_iplc_to_gz,
            &by_id,
            zone_of
        ));

        // Backbone trial form: tencent-sh <-> sh-jp-iplc AND sh-jp-iplc <-> hyonix-tokyo survive!
        let bb_sh_to_iplc = make_trial(make_session(tencent_sh, &[]), Some(sh_jp_iplc));
        let bb_iplc_to_tokyo = make_trial(make_session(sh_jp_iplc, &[]), Some(hyonix_tokyo));
        assert!(!trial_violates_same_zone_policy(
            &bb_sh_to_iplc,
            &by_id,
            zone_of
        ));
        assert!(!trial_violates_same_zone_policy(
            &bb_iplc_to_tokyo,
            &by_id,
            zone_of
        ));

        // N-hop trial form: BOTH directions of po0-gz <-> sh-jp-iplc violate policy!
        let nhop_gz_iplc = make_trial(make_session(po0_gz, &[sh_jp_iplc, hyonix_tokyo]), None);
        let nhop_iplc_gz = make_trial(make_session(hyonix_tokyo, &[sh_jp_iplc, po0_gz]), None);
        let nhop_sh_iplc = make_trial(make_session(tencent_sh, &[sh_jp_iplc, hyonix_tokyo]), None);
        assert!(trial_violates_same_zone_policy(
            &nhop_gz_iplc,
            &by_id,
            zone_of
        ));
        assert!(trial_violates_same_zone_policy(
            &nhop_iplc_gz,
            &by_id,
            zone_of
        ));
        assert!(!trial_violates_same_zone_policy(
            &nhop_sh_iplc,
            &by_id,
            zone_of
        ));
    }
}
