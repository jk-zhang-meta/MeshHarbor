// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Multi-relay mint. Rechecks the selected path against a fresh
//! gate snapshot and records each crossing before claiming or sending it.

use super::*;
use meshharbor_remote_control::models::PeerRelayDenyReason as Deny;

/// A selected edge is addressed by identities and endpoint, not graph index:
/// the fresh snapshot is independently ordered and may have changed.
struct ChosenEdge {
    source_node: ObjectId,
    source_agent: ObjectId,
    target_node: ObjectId,
    target_agent: ObjectId,
    endpoint: String,
    cross_border: bool,
}

fn legacy_endpoint_zone_mismatch(
    network_zones_active: bool,
    same_zone_only: bool,
    first_zone: Option<BusinessZone>,
    last_zone: Option<BusinessZone>,
    mut relay_zones: impl Iterator<Item = Option<BusinessZone>>,
) -> bool {
    if network_zones_active {
        return false;
    }
    (same_zone_only && (first_zone != last_zone || relay_zones.any(|rz| rz != first_zone)))
        || (!same_zone_only && first_zone == last_zone)
}

pub(super) enum MintAttempt {
    Minted,
    /// Multi-hop did not mint; optionally returns an already-computed
    /// `ZoneScope::Pair` verdict from the same eligibility epoch so callers
    /// can skip a redundant second `plan_mint_candidates` call.
    Fallback(Option<(u64, Result<Plan, Deny>)>),
}

/// Attempt a selected multi-relay path. No grants are sent if
/// a policy, live identity, edge, capacity, VNI or crossing audit check fails.
pub(super) async fn mint(
    state: &NetworkState,
    requester: &OverlayNode,
    peer: &OverlayNode,
    warn_only: bool,
    same_zone_request: bool,
    charged_relay: &mut Option<ObjectId>,
) -> Result<MintAttempt, Deny> {
    let (Some(a), Some(b)) = (requester.id, peer.id) else {
        return Err(Deny::RequesterUnsupported);
    };
    let (original, cached_pair) =
        match path_candidate::prepare_with_pair_fallback(state, requester, peer, false, None).await
        {
            Ok(pair) => pair,
            Err((_, cached_err)) => {
                return Ok(MintAttempt::Fallback(
                    cached_err.map(|(ep, deny)| (ep, Err(deny))),
                )); // Established two-relay or single-relay planning remains available.
            }
        };
    if original.warn_only != warn_only {
        return Err(Deny::PolicyUnreadable);
    }
    let nz_active = original.network_zones_active;
    let same_zone_only = if nz_active {
        false
    } else {
        let (Some(za), Some(zb)) = (original.requester_zone, original.peer_zone) else {
            return Ok(MintAttempt::Fallback(cached_pair));
        };
        let szo = same_zone_request
            && (za == zb
                || crate::business_isolation::mode(state)
                    == crate::business_isolation::Mode::Enforce);
        if (szo && za != zb) || (!szo && za == zb) {
            return Ok(MintAttempt::Fallback(cached_pair));
        }
        szo
    };
    let Some(selected) =
        path_select::select_for_mint(state, original, same_zone_only).unwrap_or(None)
    else {
        return Ok(MintAttempt::Fallback(cached_pair));
    };
    let graph = &selected.prepared.graph;
    let indices = &selected.path.path.relays;
    let edge_indices = &selected.path.path.edges;
    // Keep the established one/two-relay behavior when search selects it under legacy `#21`;
    // under Logical Network Zones, 2+-hop router paths also mint directly here.
    let min_hops = if nz_active { 2 } else { 3 };
    if indices.len() < min_hops {
        return Ok(MintAttempt::Fallback(cached_pair));
    }
    if edge_indices.len() + 1 != indices.len() {
        return Err(Deny::PolicyUnreadable);
    }
    let mut chosen = Vec::with_capacity(edge_indices.len());
    for (i, &edge_index) in edge_indices.iter().enumerate() {
        let edge = graph.edges.get(edge_index).ok_or(Deny::PolicyUnreadable)?;
        if edge.from != indices[i] || edge.to != indices[i + 1] {
            return Err(Deny::PolicyUnreadable);
        }
        let source = graph.relays.get(edge.from).ok_or(Deny::PolicyUnreadable)?;
        let target = graph.relays.get(edge.to).ok_or(Deny::PolicyUnreadable)?;
        chosen.push(ChosenEdge {
            source_node: source.node_id,
            source_agent: source.agent_id,
            target_node: target.node_id,
            target_agent: target.agent_id,
            endpoint: edge.endpoint.clone(),
            cross_border: edge.cross_border,
        });
    }
    let flipped = selected.path.flipped;
    // Re-read the actual member rows and rerun all live/ACL/edge gates. A
    // replaced identity or changed public key cannot inherit the old request.
    let fresh_a = state
        .overlay_nodes
        .find_by_id(a)
        .await
        .map_err(|_| Deny::PolicyUnreadable)?;
    let fresh_b = state
        .overlay_nodes
        .find_by_id(b)
        .await
        .map_err(|_| Deny::PolicyUnreadable)?;
    let now_dt = meshharbor_id::now_ms_truncated();
    if fresh_a.node_ref != requester.node_ref
        || fresh_b.node_ref != peer.node_ref
        || fresh_a.wg_public_key != requester.wg_public_key
        || fresh_b.wg_public_key != peer.wg_public_key
        || fresh_a.tenant_id != requester.tenant_id
        || fresh_b.tenant_id != peer.tenant_id
        || fresh_a.network_id != requester.network_id
        || fresh_b.network_id != peer.network_id
        || !fresh_a.is_key_authorized_at(now_dt)
        || !fresh_b.is_key_authorized_at(now_dt)
    {
        return Err(Deny::PolicyUnreadable);
    }
    let fresh = path_candidate::prepare(state, &fresh_a, &fresh_b, false).await?;
    if fresh.warn_only != warn_only {
        return Err(Deny::PolicyUnreadable);
    }
    let mut relay_nodes = Vec::with_capacity(indices.len());
    relay_nodes.push((chosen[0].source_node, chosen[0].source_agent));
    relay_nodes.extend(chosen.iter().map(|e| (e.target_node, e.target_agent)));
    let mut seen = std::collections::HashSet::new();
    let mut relays = Vec::with_capacity(relay_nodes.len());
    for (node_id, agent_id) in relay_nodes {
        if !seen.insert(node_id) {
            return Err(Deny::PolicyUnreadable);
        }
        let index = fresh
            .graph
            .relays
            .iter()
            .position(|r| r.node_id == node_id && r.agent_id == agent_id)
            .ok_or(Deny::PolicyUnreadable)?;
        let relay = &fresh.graph.relays[index];
        // Mixed implicit/explicit grants cannot be represented by the current
        // session-wide implicit flag and ACL-reconciliation logic.
        if relay.implicit {
            return Err(Deny::PolicyUnreadable);
        }
        let plan = fresh.plans.get(&node_id).ok_or(Deny::PolicyUnreadable)?;
        relays.push((index, relay, plan));
    }
    let (first_member, last_member) = if flipped {
        (&fresh_b, &fresh_a)
    } else {
        (&fresh_a, &fresh_b)
    };
    if fresh.network_zones_active && !fresh.restrict_ends {
        let ends_ok = if flipped {
            fresh.matches_peer_end(relays[0].1)
                && fresh.matches_requester_end(relays[relays.len() - 1].1)
        } else {
            fresh.matches_requester_end(relays[0].1)
                && fresh.matches_peer_end(relays[relays.len() - 1].1)
        };
        if !ends_ok {
            return Err(Deny::ZoneDenied);
        }
    } else {
        let first_zone = if flipped {
            fresh.peer_zone
        } else {
            fresh.requester_zone
        };
        let last_zone = if flipped {
            fresh.requester_zone
        } else {
            fresh.peer_zone
        };
        let ends_gw_ok = if flipped {
            fresh.matches_peer_end(relays[0].1)
                && fresh.matches_requester_end(relays[relays.len() - 1].1)
        } else {
            fresh.matches_requester_end(relays[0].1)
                && fresh.matches_peer_end(relays[relays.len() - 1].1)
        };
        if !ends_gw_ok
            || first_zone.is_none()
            || last_zone.is_none()
            || relays[0].1.zone != first_zone
            || relays[relays.len() - 1].1.zone != last_zone
            || legacy_endpoint_zone_mismatch(
                fresh.network_zones_active,
                same_zone_only,
                first_zone,
                last_zone,
                relays.iter().map(|(_, relay, _)| relay.zone),
            )
        {
            return Err(Deny::ZoneDenied);
        }
    }
    let member = |node: &OverlayNode| SessionMember {
        party: SessionParty {
            node_id: node.id.unwrap_or_default(),
            node_ref: node.node_ref.clone(),
        },
        wg_public_key: node.wg_public_key.clone(),
        bind_secret: random_secret(),
    };
    let now = Instant::now();
    let mut session = OrgRelaySession {
        tenant_id: fresh_a.tenant_id,
        pair_key: pair_key(a, b),
        vni: 1,
        generation: state.org_relay.lamport.fetch_add(1, Ordering::Relaxed) + 1,
        relay: SessionParty {
            node_id: relays[0].1.node_id,
            node_ref: relays[0].2.relay.node_ref.clone(),
        },
        relay_agent_id: relays[0].1.agent_id,
        implicit: false,
        members: [member(first_member), member(last_member)],
        relay_port: relays[0].2.relay_port,
        endpoints: relays[0].2.endpoints.clone(),
        expires_at: now + Duration::from_secs(u64::from(limits::MAX_LIFETIME_SECS)),
        bind_by: now + Duration::from_secs(u64::from(limits::BIND_SECS)),
        hops: Vec::with_capacity(chosen.len()),
    };
    for (i, selected_edge) in chosen.iter().enumerate() {
        let (from_index, from, _) = relays[i];
        let (to_index, to, plan) = relays[i + 1];
        let edge = fresh
            .graph
            .edges
            .iter()
            .find(|e| {
                e.from == from_index
                    && e.to == to_index
                    && e.endpoint == selected_edge.endpoint
                    && e.cross_border == selected_edge.cross_border
            })
            .ok_or(Deny::PolicyUnreadable)?;
        let crossing = if fresh.network_zones_active && !fresh.restrict_ends {
            from.zone != to.zone && from.zone.is_some() && to.zone.is_some()
        } else {
            let (Some(from_zone), Some(to_zone)) = (from.zone, to.zone) else {
                return Err(Deny::ZoneDenied);
            };
            if from_zone != to_zone && !edge.cross_border {
                return Err(Deny::ZoneDenied);
            }
            from_zone != to_zone
        };
        session.hops.push(LineLeg {
            relay: SessionParty {
                node_id: to.node_id,
                node_ref: plan.relay.node_ref.clone(),
            },
            relay_agent_id: to.agent_id,
            vni: 1,
            generation: state.org_relay.lamport.fetch_add(1, Ordering::Relaxed) + 1,
            relay_port: plan.relay_port,
            endpoints: plan.endpoints.clone(),
            private_endpoint: edge.endpoint.clone(),
            requires_cross_border_approval: crossing,
            bridge_id: ObjectId::new(),
            bridge_secrets: [random_secret(), random_secret()],
        });
    }
    path_delivery::build(&session, Instant::now()).map_err(|_| Deny::PolicyUnreadable)?;
    if fresh.eligibility_epoch != state.org_relay.eligibility_generation() {
        return Err(Deny::PolicyUnreadable);
    }
    // Bound real mint attempts before writing potentially many crossing rows.
    // Like the established cross-zone line, a failed later claim may consume
    // a requester/ingress rate token; warn-only previews do not consume one.
    if !warn_only
        && !state.relay_rate_limiter.check(
            a,
            session.relay.node_id,
            limits::MINT_RATE_LIMIT_PER_MINUTE,
        )
    {
        return Err(Deny::RateLimited);
    }
    if !warn_only {
        *charged_relay = Some(session.relay.node_id);
    }
    // Each recorded row identifies both source and target agents. A failed or
    // timed-out audit refuses the candidate before claiming or sending it.
    #[cfg(feature = "path-planner-test-support")]
    if super::candidate_test_support::take_nhop_audit_failure(&session.pair_key) {
        return Err(Deny::PolicyUnreadable);
    }
    if !session
        .hops
        .iter()
        .any(|h| h.requires_cross_border_approval)
    {
        let event = PeerRelayAuditEvent {
            id: None,
            tenant_id: session.tenant_id,
            action: PeerRelayAuditAction::Mint,
            agent_id: Some(session.relay_agent_id),
            user_id: None,
            requester_node_id: Some(a),
            peer_node_id: Some(b),
            relay_node_id: Some(session.relay.node_id),
            serve: None,
            vni: None,
            warn_only,
            at: meshharbor_id::now_ms_truncated(),
            denied: None,
            reason: Some("multi_hop_same_zone_attempt".into()),
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(3), state.peer_relay_audit.record(event))
                .await,
            Ok(Ok(_))
        ) {
            return Err(Deny::PolicyUnreadable);
        }
    }
    for (i, hop) in session
        .hops
        .iter()
        .enumerate()
        .filter(|(_, h)| h.requires_cross_border_approval)
    {
        let (source_agent, source_node) = if i == 0 {
            (session.relay_agent_id, session.relay.node_id)
        } else {
            (
                session.hops[i - 1].relay_agent_id,
                session.hops[i - 1].relay.node_id,
            )
        };
        let event = PeerRelayAuditEvent {
            id: None,
            tenant_id: session.tenant_id,
            action: PeerRelayAuditAction::Mint,
            agent_id: Some(source_agent),
            user_id: None,
            requester_node_id: Some(a),
            peer_node_id: Some(b),
            relay_node_id: Some(source_node),
            serve: None,
            vni: None,
            warn_only,
            at: meshharbor_id::now_ms_truncated(),
            denied: None,
            reason: Some(format!("cross_border_edge:{}", hop.relay_agent_id)),
        };
        if !matches!(
            tokio::time::timeout(Duration::from_secs(3), state.peer_relay_audit.record(event))
                .await,
            Ok(Ok(_))
        ) {
            return Err(Deny::PolicyUnreadable);
        }
    }
    if fresh.eligibility_epoch != state.org_relay.eligibility_generation() {
        return Err(Deny::PolicyUnreadable);
    }
    if warn_only {
        return Ok(MintAttempt::Minted);
    }
    let epoch = fresh.eligibility_epoch;
    #[cfg(feature = "path-planner-test-support")]
    super::candidate_test_support::pause_nhop_preclaim_if_armed(&session.pair_key).await;
    let mut delivery = None;
    let claim = trial::claim_mint(&state.org_relay, &mut session, |candidate| {
        if epoch != state.org_relay.eligibility_generation()
            || crate::overlay::org_fallback_forced_derp(state, &candidate.pair_key)
            || state
                .org_relay
                .session_uses_carrier_refused_edge(candidate, Instant::now())
        {
            return false;
        }
        delivery = path_delivery::build(candidate, Instant::now()).ok();
        delivery.is_some()
    });
    match claim {
        trial::MintClaim::Inserted => {}
        // A concurrent winner may have a different path or authorization;
        // leave it untouched and let the requester retry through normal gates.
        trial::MintClaim::Existing(_) => return Ok(MintAttempt::Minted),
        trial::MintClaim::Full => return Err(Deny::NoRelay),
        trial::MintClaim::Rejected => return Err(Deny::PolicyUnreadable),
    }
    let delivery = delivery.ok_or(Deny::PolicyUnreadable)?;
    #[cfg(feature = "path-planner-test-support")]
    super::candidate_test_support::pause_nhop_delivery_if_armed(&session.pair_key).await;
    // Check again after claim. Revocation/send ordering across asynchronous
    // channels remains an existing wider issue and is not solved here.
    if epoch != state.org_relay.eligibility_generation() {
        state
            .org_relay
            .sessions
            .remove_if(&session.pair_key, |_, current| {
                current.vni == session.vni && current.generation == session.generation
            });
        return Err(Deny::PolicyUnreadable);
    }
    let Some(member0) = member_message(state, &session, 0) else {
        revoke_where(state, "nhop_delivery_expired", |current| {
            current.pair_key == session.pair_key
                && current.vni == session.vni
                && current.generation == session.generation
        })
        .await;
        return Err(Deny::PolicyUnreadable);
    };
    let Some(member1) = member_message(state, &session, 1) else {
        revoke_where(state, "nhop_delivery_expired", |current| {
            current.pair_key == session.pair_key
                && current.vni == session.vni
                && current.generation == session.generation
        })
        .await;
        return Err(Deny::PolicyUnreadable);
    };
    let members = [
        (session.members[0].party.node_ref.clone(), member0),
        (session.members[1].party.node_ref.clone(), member1),
    ];
    let current = || {
        epoch == state.org_relay.eligibility_generation()
            && session.bind_by > Instant::now()
            && state
                .org_relay
                .active_session(&session.pair_key)
                .is_some_and(|entry| {
                    entry.vni == session.vni && entry.generation == session.generation
                })
    };
    // No await or external IO while held. Revocation takes the same guard and
    // queues revoke frames after any already-queued delivery frames.
    let delivered = match state.org_relay.delivery_guard.lock() {
        Ok(_guard) => {
            let mut ok = true;
            // The index is used only by the first-send test hook.
            #[cfg_attr(
                not(feature = "path-planner-test-support"),
                allow(clippy::unused_enumerate_index)
            )]
            for (_sent, (target, message)) in delivery
                .relays
                .into_iter()
                .chain(delivery.bridges)
                .chain(members)
                .enumerate()
            {
                if !current() {
                    ok = false;
                    break;
                }
                // The fixture pauses precisely between the check and first
                // send to test ordering against a concurrent policy revoke.
                #[cfg(feature = "path-planner-test-support")]
                if _sent == 0 {
                    super::candidate_test_support::pause_nhop_before_first_if_armed(
                        &session.pair_key,
                    );
                }
                if !push_control(state, &target, message) {
                    ok = false;
                    break;
                }
            }
            ok && current()
        }
        Err(_) => false,
    };
    if !delivered {
        revoke_where(state, "nhop_delivery_failed", |entry| {
            entry.pair_key == session.pair_key
                && entry.vni == session.vni
                && entry.generation == session.generation
        })
        .await;
        return Err(Deny::PolicyUnreadable);
    }
    info!(
        tenant_id = %session.tenant_id,
        pair = %session.pair_key,
        vni = session.vni,
        generation = session.generation,
        relays = %session
            .relay_nodes()
            .map(|id| id.to_hex())
            .collect::<Vec<_>>()
            .join(">"),
        "org-relay: minted a line"
    );
    Ok(MintAttempt::Minted)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ReauthorizationError {
    Denied,
    Unavailable,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum RepushOutcome {
    Sent,
    BindWindowExpired,
    Denied,
    Unavailable,
}

/// Returns `true` when `now` is too close to (or past) `bind_by` for a member
/// to safely reuse the existing bind window. Separated from true authorization
/// [`RepushOutcome::Denied`] so ordinary aging mints a fresh session cleanly
/// rather than auditing `nhop_reauthorization_failed`.
pub(super) fn bind_window_expired_for_repush(now: Instant, bind_by: Instant) -> bool {
    now + BIND_REUSE_MARGIN >= bind_by
}

// Candidate construction can lose a relay or zone when a dependency read
// fails. Ambiguous absence must not tear down an established data path.
fn classify_prepare_error(reason: Deny) -> ReauthorizationError {
    match reason {
        Deny::PolicyUnreadable | Deny::NoRelay | Deny::ZoneDenied => {
            ReauthorizationError::Unavailable
        }
        _ => ReauthorizationError::Denied,
    }
}

/// Reauthorize an already-installed N-hop path against current member rows,
/// per-relay gates and every directed approved edge. Returns the epoch which
/// must be checked again at the synchronous re-push boundary.
pub(super) async fn reauthorize(
    state: &NetworkState,
    requester: &OverlayNode,
    peer: &OverlayNode,
    session: &OrgRelaySession,
) -> Result<u64, ReauthorizationError> {
    let (Some(a), Some(b)) = (requester.id, peer.id) else {
        return Err(ReauthorizationError::Denied);
    };
    if session.hops.is_empty()
        || session.implicit
        || session.tenant_id != requester.tenant_id
        || session.pair_key != pair_key(a, b)
    {
        return Err(ReauthorizationError::Denied);
    }
    #[cfg(feature = "path-planner-test-support")]
    if super::candidate_test_support::take_nhop_reauth_failure(&session.pair_key) {
        return Err(ReauthorizationError::Unavailable);
    }
    match super::session_zone::check(state, session).await {
        super::session_zone::Decision::Fits => {}
        super::session_zone::Decision::Uncertain { .. } => {
            return Err(ReauthorizationError::Unavailable);
        }
        super::session_zone::Decision::Invalid => return Err(ReauthorizationError::Denied),
    }
    let fresh_a = state
        .overlay_nodes
        .find_by_id(a)
        .await
        .map_err(|_| ReauthorizationError::Unavailable)?;
    let fresh_b = state
        .overlay_nodes
        .find_by_id(b)
        .await
        .map_err(|_| ReauthorizationError::Unavailable)?;
    let now_dt = meshharbor_id::now_ms_truncated();
    for (old, fresh) in [(requester, &fresh_a), (peer, &fresh_b)] {
        if fresh.id != old.id
            || fresh.node_ref != old.node_ref
            || fresh.wg_public_key != old.wg_public_key
            || fresh.tenant_id != old.tenant_id
            || fresh.network_id != old.network_id
            || !fresh.is_key_authorized_at(now_dt)
        {
            return Err(ReauthorizationError::Denied);
        }
        let index = session
            .member_index(fresh.id.ok_or(ReauthorizationError::Denied)?)
            .ok_or(ReauthorizationError::Denied)?;
        if session.members[index].party.node_ref != fresh.node_ref
            || session.members[index].wg_public_key != fresh.wg_public_key
        {
            return Err(ReauthorizationError::Denied);
        }
    }
    if session.members[0].party.node_id == session.members[1].party.node_id {
        return Err(ReauthorizationError::Denied);
    }
    path_delivery::build(session, Instant::now()).map_err(|_| ReauthorizationError::Denied)?;
    let prepared = path_candidate::prepare_reusing(state, &fresh_a, &fresh_b, false, Some(session))
        .await
        .map_err(classify_prepare_error)?;
    if prepared.warn_only {
        return Err(ReauthorizationError::Denied);
    }
    let mut nodes = Vec::with_capacity(session.hops.len() + 1);
    nodes.push((
        session.relay.node_id,
        session.relay_agent_id,
        &session.relay.node_ref,
        &session.endpoints,
    ));
    nodes.extend(session.hops.iter().map(|hop| {
        (
            hop.relay.node_id,
            hop.relay_agent_id,
            &hop.relay.node_ref,
            &hop.endpoints,
        )
    }));
    let mut relays = Vec::with_capacity(nodes.len());
    let mut seen = std::collections::HashSet::new();
    for (node, agent, node_ref, endpoints) in nodes {
        if !seen.insert(node) {
            return Err(ReauthorizationError::Denied);
        }
        let index = prepared
            .graph
            .relays
            .iter()
            .position(|relay| relay.node_id == node && relay.agent_id == agent)
            .ok_or(ReauthorizationError::Unavailable)?;
        let relay = &prepared.graph.relays[index];
        let plan = prepared
            .plans
            .get(&node)
            .ok_or(ReauthorizationError::Unavailable)?;
        if relay.implicit || &plan.relay.node_ref != node_ref || &plan.endpoints != endpoints {
            return Err(ReauthorizationError::Denied);
        }
        relays.push((index, relay));
    }
    let first_id = session.members[0].party.node_id;
    let last_id = session.members[1].party.node_id;
    let ends_ok = if first_id == a && last_id == b {
        prepared.matches_requester_end(relays[0].1)
            && prepared.matches_peer_end(relays[relays.len() - 1].1)
    } else if first_id == b && last_id == a {
        prepared.matches_peer_end(relays[0].1)
            && prepared.matches_requester_end(relays[relays.len() - 1].1)
    } else {
        false
    };
    if !ends_ok {
        return Err(ReauthorizationError::Denied);
    }
    // FR-125 — with measured links, every hop was already authorized by the
    // zone rule in `session_zone::check` above (an explicit edge on its own
    // endpoint, a same-zone link, or a crossing between the pair's zones on
    // a public address). Requiring the hop to match today's synthesized
    // graph would make probe freshness and the current fastest endpoint a
    // reason to revoke a working session: a measurement ages out, a relay
    // re-joins, another address measures faster — and the pair is torn down.
    let measured_links = crate::org_relay::relay_auto_links(state);
    if prepared.network_zones_active && !prepared.restrict_ends {
        if !measured_links {
            for (i, hop) in session.hops.iter().enumerate() {
                let (from_idx, _) = relays[i];
                let (to_idx, _) = relays[i + 1];
                let approved = prepared.graph.edges.iter().any(|edge| {
                    edge.from == from_idx
                        && edge.to == to_idx
                        && edge.endpoint == hop.private_endpoint
                });
                if !approved {
                    return Err(ReauthorizationError::Denied);
                }
            }
        }
    } else {
        let member_zone = |id| {
            if id == a {
                prepared.requester_zone
            } else if id == b {
                prepared.peer_zone
            } else {
                None
            }
        };
        let first = member_zone(session.members[0].party.node_id)
            .ok_or(ReauthorizationError::Unavailable)?;
        let last = member_zone(session.members[1].party.node_id)
            .ok_or(ReauthorizationError::Unavailable)?;
        let (Some(first_relay), Some(last_relay)) =
            (relays[0].1.zone, relays[relays.len() - 1].1.zone)
        else {
            return Err(ReauthorizationError::Unavailable);
        };
        if first_relay != first || last_relay != last {
            return Err(ReauthorizationError::Denied);
        }
        for (i, hop) in session.hops.iter().enumerate() {
            let (from_idx, from) = relays[i];
            let (to_idx, to) = relays[i + 1];
            let (Some(from_zone), Some(to_zone)) = (from.zone, to.zone) else {
                return Err(ReauthorizationError::Unavailable);
            };
            let crossing = from_zone != to_zone;
            if crossing != hop.requires_cross_border_approval {
                return Err(ReauthorizationError::Denied);
            }
            let approved = prepared.graph.edges.iter().any(|edge| {
                edge.from == from_idx
                    && edge.to == to_idx
                    && edge.endpoint == hop.private_endpoint
                    && (!crossing || edge.cross_border)
            });
            if !approved {
                return Err(ReauthorizationError::Denied);
            }
        }
    }
    if prepared.eligibility_epoch != state.org_relay.eligibility_generation() {
        return Err(ReauthorizationError::Unavailable);
    }
    Ok(prepared.eligibility_epoch)
}

/// Queue one member's current grant without allowing synchronous revocation to
/// overtake it; no network/DB await occurs while the guard is held.
pub(super) async fn repush(
    state: &NetworkState,
    requester: &OverlayNode,
    peer: &OverlayNode,
    session: &OrgRelaySession,
) -> RepushOutcome {
    if bind_window_expired_for_repush(Instant::now(), session.bind_by) {
        return RepushOutcome::BindWindowExpired;
    }
    let epoch = match reauthorize(state, requester, peer, session).await {
        Ok(epoch) => epoch,
        Err(ReauthorizationError::Denied) => return RepushOutcome::Denied,
        Err(ReauthorizationError::Unavailable) => return RepushOutcome::Unavailable,
    };
    let Some(index) = requester.id.and_then(|id| session.member_index(id)) else {
        return RepushOutcome::Denied;
    };
    let Some(message) = member_message(state, session, index) else {
        return RepushOutcome::Denied;
    };
    #[cfg(feature = "path-planner-test-support")]
    super::candidate_test_support::pause_nhop_repush_if_armed(&session.pair_key).await;
    let Ok(_guard) = state.org_relay.delivery_guard.lock() else {
        return RepushOutcome::Unavailable;
    };
    if epoch != state.org_relay.eligibility_generation()
        || !state
            .org_relay
            .active_session(&session.pair_key)
            .is_some_and(|current| {
                current.vni == session.vni && current.generation == session.generation
            })
    {
        return RepushOutcome::Unavailable;
    }
    if bind_window_expired_for_repush(Instant::now(), session.bind_by) {
        return RepushOutcome::BindWindowExpired;
    }
    if push_control(state, &session.members[index].party.node_ref, message) {
        RepushOutcome::Sent
    } else {
        RepushOutcome::Unavailable
    }
}

#[cfg(test)]
mod reauthorization_tests {
    use super::*;
    #[test]
    fn ambiguous_candidate_failures_preserve_established_session() {
        for reason in [Deny::PolicyUnreadable, Deny::NoRelay, Deny::ZoneDenied] {
            assert_eq!(
                classify_prepare_error(reason),
                ReauthorizationError::Unavailable
            );
        }
        assert_eq!(
            classify_prepare_error(Deny::AclDenied),
            ReauthorizationError::Denied
        );
        assert_eq!(
            classify_prepare_error(Deny::CrossTenant),
            ReauthorizationError::Denied
        );
    }

    #[test]
    fn logical_network_zones_permit_two_router_zones_within_same_physical_zone() {
        use meshharbor_core::business_authority::BusinessZone::{Mainland, NonMainland};

        // Under active Logical Network Zones (`same_zone_only == false`), two
        // RouterOnly logical zones inside one physical BusinessZone (`NonMainland`)
        // must not be rejected by the legacy `!same_zone_only && first == last` rule.
        assert!(!legacy_endpoint_zone_mismatch(
            true,
            false,
            Some(NonMainland),
            Some(NonMainland),
            [Some(NonMainland), Some(NonMainland)].into_iter(),
        ));
        // Legacy routing without NetworkZones still rejects `first == last` when `!same_zone_only`
        // and rejects cross-zone hops when `same_zone_only`.
        assert!(legacy_endpoint_zone_mismatch(
            false,
            false,
            Some(NonMainland),
            Some(NonMainland),
            [Some(NonMainland), Some(NonMainland)].into_iter(),
        ));
        assert!(legacy_endpoint_zone_mismatch(
            false,
            true,
            Some(NonMainland),
            Some(NonMainland),
            [Some(NonMainland), Some(Mainland)].into_iter(),
        ));
        assert!(!legacy_endpoint_zone_mismatch(
            false,
            true,
            Some(NonMainland),
            Some(NonMainland),
            [Some(NonMainland), Some(NonMainland)].into_iter(),
        ));
    }

    #[test]
    fn expired_bind_window_is_separated_from_reauthorization_denial() {
        let now = Instant::now();
        assert!(
            !bind_window_expired_for_repush(now, now + BIND_REUSE_MARGIN + Duration::from_secs(1)),
            "session with margin left before bind_by remains reusable"
        );
        assert!(
            bind_window_expired_for_repush(now, now + BIND_REUSE_MARGIN),
            "session inside BIND_REUSE_MARGIN enters BindWindowExpired"
        );
        assert!(
            bind_window_expired_for_repush(now + Duration::from_secs(1), now),
            "session past bind_by enters BindWindowExpired"
        );
        assert_ne!(
            RepushOutcome::BindWindowExpired,
            RepushOutcome::Denied,
            "expired bind window aging must never be misclassified as Denied / nhop_reauthorization_failed"
        );
    }
}
