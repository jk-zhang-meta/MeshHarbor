// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Path selection from the live-gate snapshot. This does not reserve
//! capacity or send grants; the mint rechecks them before use.

use super::{
    OrgRelayState,
    path_candidate::PreparedGraph,
    path_search::{self, OrientedSlaPath, SearchEdgeWithSla, SearchRelayWithSla, SlaSearchPath},
};
use crate::NetworkState;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::PeerRelayDenyReason as Deny;
use std::time::Instant;

pub(super) struct SelectedPath {
    pub prepared: PreparedGraph,
    pub path: OrientedSlaPath,
}

/// Compute both member orientations using only edges and relay identities from
/// the same previously authorized snapshot. The caller must revalidate all
/// policy, connections, capacity and endpoints at the future mint boundary.
pub(super) fn select(
    state: &NetworkState,
    prepared: PreparedGraph,
) -> Result<Option<SelectedPath>, Deny> {
    select_from_prepared(&state.org_relay, prepared, false, false)
}

/// Actual multi-hop grants require known member zones and matching end relays.
pub(super) fn select_for_mint(
    state: &NetworkState,
    prepared: PreparedGraph,
    same_zone_only: bool,
) -> Result<Option<SelectedPath>, Deny> {
    select_for_mint_avoiding(state, prepared, same_zone_only, None)
}

/// Same as [`select_for_mint`], optionally excluding a specific `avoided_relay`
/// strictly (without falling back onto it) to test whether an alternate
/// authorized path exists.
pub(super) fn select_for_mint_avoiding(
    state: &NetworkState,
    prepared: PreparedGraph,
    same_zone_only: bool,
    avoided_relay: Option<ObjectId>,
) -> Result<Option<SelectedPath>, Deny> {
    if !prepared.network_zones_active
        && (prepared.requester_zone.is_none() || prepared.peer_zone.is_none())
    {
        return Err(Deny::ZoneDenied);
    }
    select_from_prepared_inner(
        &state.org_relay,
        prepared,
        true,
        same_zone_only,
        avoided_relay,
    )
}

/// Validate edge indexes before looking up probe provenance. The search
/// rejects invalid graphs too, but it runs after these lookups.
fn checked_edge_endpoints<'a>(
    graph: &'a super::path_graph::EdgeGraph,
    edge: &super::path_graph::GraphEdge,
) -> Result<
    (
        &'a super::path_graph::EligibleRelay,
        &'a super::path_graph::EligibleRelay,
    ),
    Deny,
> {
    let from = graph.relays.get(edge.from).ok_or(Deny::PolicyUnreadable)?;
    let to = graph.relays.get(edge.to).ok_or(Deny::PolicyUnreadable)?;
    Ok((from, to))
}

pub(super) fn select_from_prepared(
    org_relay: &OrgRelayState,
    prepared: PreparedGraph,
    require_ends: bool,
    same_zone_only: bool,
) -> Result<Option<SelectedPath>, Deny> {
    select_from_prepared_inner(org_relay, prepared, require_ends, same_zone_only, None)
}

/// Whether a probe measured this leg unreachable (total loss included).
fn measured_unreachable(verdict: path_search::SlaVerdict) -> bool {
    use path_search::SlaVerdict;
    matches!(
        verdict,
        SlaVerdict::Unreachable
            | SlaVerdict::Reachable {
                loss_permille: 1000..,
                ..
            }
    )
}

#[derive(Clone, Copy)]
struct SingleCandidate {
    index: usize,
    rank: (u8, u128, usize, u128),
    jitter_ms: u128,
    effective_loss_permille: u16,
    unknown_legs: u128,
    unreachable_legs: u128,
}

fn select_from_prepared_inner(
    org_relay: &OrgRelayState,
    mut prepared: PreparedGraph,
    require_ends: bool,
    same_zone_only: bool,
    avoided_relay: Option<ObjectId>,
) -> Result<Option<SelectedPath>, Deny> {
    if prepared.eligibility_epoch != org_relay.eligibility_generation() {
        return Err(Deny::PolicyUnreadable);
    }
    // Actual multi-hop mint cannot represent implicit or unknown-zone
    // relays, and every crossing must be explicitly approved. Apply these
    // gates before ranking so an unusable path cannot hide a valid one.
    // Keep edge indexes in the filtered graph for the fresh mint checks.
    let nz_active = prepared.network_zones_active;
    let restrict_bz = prepared.restrict_ends || (require_ends && !nz_active);
    let eligible: Vec<bool> = prepared
        .graph
        .relays
        .iter()
        .map(|relay| {
            !require_ends
                || (!relay.implicit
                    && (!restrict_bz || relay.zone.is_some())
                    && (!same_zone_only
                        || nz_active
                        || (prepared.requester_zone.is_some()
                            && prepared.requester_zone == prepared.peer_zone
                            && relay.zone == prepared.requester_zone)))
        })
        .collect();
    if require_ends {
        if prepared
            .graph
            .edges
            .iter()
            .any(|edge| edge.from >= eligible.len() || edge.to >= eligible.len())
        {
            return Err(Deny::PolicyUnreadable);
        }
        let relays = &prepared.graph.relays;
        prepared.graph.edges.retain(|edge| {
            eligible[edge.from]
                && eligible[edge.to]
                && ((!restrict_bz && nz_active)
                    || relays[edge.from].zone == relays[edge.to].zone
                    || edge.cross_border)
        });
    }
    let now = Instant::now();
    let a = prepared.requester_id;
    let b = prepared.peer_id;
    let pk = super::pair_key(a, b);
    // Both nodes must have current live connections and have joined. A
    // replacement connection invalidates earlier observations even before
    // its own overlay join; the final mint still must revalidate atomically.
    let cutoff = |reporter, reporter_identity, target, target_identity| {
        org_relay.probe_cutoff(reporter, reporter_identity, target, target_identity)
    };
    let mut forward = Vec::with_capacity(prepared.graph.relays.len());
    let mut reverse = Vec::with_capacity(prepared.graph.relays.len());
    let mut lossy_flags = Vec::with_capacity(prepared.graph.relays.len());
    let mut hard_excluded_flags = Vec::with_capacity(prepared.graph.relays.len());
    let mut best_single_all: Option<SingleCandidate> = None;
    let mut best_single_clean: Option<SingleCandidate> = None;
    for (index, (relay, eligible)) in prepared.graph.relays.iter().zip(eligible).enumerate() {
        let plan = prepared
            .plans
            .get(&relay.node_id)
            .ok_or(Deny::PolicyUnreadable)?;
        let is_a = relay.node_id == a;
        let is_b = relay.node_id == b;
        let hard_excluded = avoided_relay == Some(relay.node_id);
        let is_lossy = org_relay.is_lossy(&pk, relay.node_id, now);
        hard_excluded_flags.push(hard_excluded);
        lossy_flags.push(is_lossy);
        let self_zero = path_search::SlaVerdict::Reachable {
            rtt_ms: 0,
            jitter_ms: 0,
            loss_permille: 0,
        };
        let a_probe = if is_a {
            self_zero
        } else {
            super::scoped_sla_verdict(
                &org_relay.probes,
                a,
                relay.node_id,
                &plan.endpoints,
                cutoff(
                    a,
                    prepared.requester_identity,
                    relay.node_id,
                    relay.agent_id,
                ),
                now,
            )
        };
        let b_probe = if is_b {
            self_zero
        } else {
            super::scoped_sla_verdict(
                &org_relay.probes,
                b,
                relay.node_id,
                &plan.endpoints,
                cutoff(b, prepared.peer_identity, relay.node_id, relay.agent_id),
                now,
            )
        };
        let a_penalty_ms = if is_a {
            0
        } else {
            org_relay.ingress_penalty_ms(a, relay.node_id, now)
        };
        let b_penalty_ms = if is_b {
            0
        } else {
            org_relay.ingress_penalty_ms(b, relay.node_id, now)
        };
        let load = org_relay.sessions_on_relay(relay.node_id);
        // Compare the established single-relay planner's actual SLA rank. Its
        // missing-RTT and probe-freshness semantics differ from path search.
        // This candidate cannot introduce an ineligible relay into a long path.
        // Never allow a 1-hop self-relay (`!is_a && !is_b`).
        let req_end_ok = prepared
            .requester_gateways
            .as_ref()
            .is_none_or(|gw| gw.contains(&relay.agent_id))
            && (!restrict_bz || relay.zone == prepared.requester_zone);
        let peer_end_ok = prepared
            .peer_gateways
            .as_ref()
            .is_none_or(|gw| gw.contains(&relay.agent_id))
            && (!restrict_bz || relay.zone == prepared.peer_zone);
        if !is_a && !is_b && !hard_excluded && req_end_ok && peer_end_ok {
            let (class, eff_cost, rtt, jitter_ms, loss_permille, unknown_legs, unreachable_legs) =
                super::sla_rank_key(org_relay, a, b, relay.node_id, load, now);
            let candidate = SingleCandidate {
                index,
                rank: (class, eff_cost, load, rtt),
                jitter_ms,
                effective_loss_permille: loss_permille,
                unknown_legs,
                unreachable_legs,
            };
            if best_single_all
                .as_ref()
                .is_none_or(|best| candidate.rank < best.rank)
            {
                best_single_all = Some(candidate);
            }
            if !is_lossy
                && best_single_clean
                    .as_ref()
                    .is_none_or(|best| candidate.rank < best.rank)
            {
                best_single_clean = Some(candidate);
            }
        }
        let relay_eligible = eligible && !hard_excluded;
        forward.push(SearchRelayWithSla {
            node_id: relay.node_id,
            ingress: (relay_eligible && req_end_ok && !is_b).then_some(a_probe),
            exit: (relay_eligible && peer_end_ok && !is_a).then_some(b_probe),
            load,
            ingress_penalty_ms: a_penalty_ms,
            exit_penalty_ms: b_penalty_ms,
            is_start_member: is_a,
            is_end_member: is_b,
        });
        reverse.push(SearchRelayWithSla {
            node_id: relay.node_id,
            ingress: (relay_eligible && peer_end_ok && !is_a).then_some(b_probe),
            exit: (relay_eligible && req_end_ok && !is_b).then_some(a_probe),
            load,
            ingress_penalty_ms: b_penalty_ms,
            exit_penalty_ms: a_penalty_ms,
            is_start_member: is_b,
            is_end_member: is_a,
        });
    }
    // Each edge as the probes measure it, and whether it is a link of a path
    // that just failed to carry this pair ([`OrgRelayState::is_unbound_edge`]).
    let mut unbound = Vec::with_capacity(prepared.graph.edges.len());
    let measured: Vec<_> = prepared
        .graph
        .edges
        .iter()
        .map(|edge| {
            let (from, to) = checked_edge_endpoints(&prepared.graph, edge)?;
            unbound.push(org_relay.is_unbound_edge(&pk, from.node_id, to.node_id, now));
            Ok(SearchEdgeWithSla {
                from: edge.from,
                to: edge.to,
                verdict: super::scoped_sla_verdict(
                    &org_relay.backbone_probes,
                    from.node_id,
                    to.node_id,
                    std::slice::from_ref(&edge.endpoint),
                    cutoff(from.node_id, from.agent_id, to.node_id, to.agent_id),
                    now,
                ),
            })
        })
        .collect::<Result<Vec<_>, Deny>>()?;

    let choose_with_mask = |edges: &[SearchEdgeWithSla],
                            excluded: &[bool],
                            best_single: Option<SingleCandidate>|
     -> Result<Option<OrientedSlaPath>, Deny> {
        let mut fwd = forward.clone();
        let mut rev = reverse.clone();
        for (idx, &ex) in excluded.iter().enumerate() {
            if ex {
                fwd[idx].ingress = None;
                fwd[idx].exit = None;
                rev[idx].ingress = None;
                rev[idx].exit = None;
            }
        }
        let mut masked_edges = Vec::with_capacity(edges.len());
        let mut orig_indices = Vec::with_capacity(edges.len());
        for (orig_idx, edge) in edges.iter().enumerate() {
            if !excluded[edge.from] && !excluded[edge.to] {
                masked_edges.push(*edge);
                orig_indices.push(orig_idx);
            }
        }
        let mut chosen = path_search::shortest_either_direction_sla(&fwd, &rev, &masked_edges)
            .map_err(|_| Deny::PolicyUnreadable)?;
        if let Some(ref mut oriented) = chosen {
            for edge_idx in &mut oriented.path.edges {
                *edge_idx = orig_indices[*edge_idx];
            }
        }
        if require_ends && let Some(best) = best_single {
            let (class, eff_cost, load, rtt) = best.rank;
            let min_multi_hops = if nz_active { 2 } else { 3 };
            // Unknown/down paths conservatively prefer the established one-relay
            // fallback. Fully measured paths compete on effective SLA cost.
            let single_wins = chosen.as_ref().is_none_or(|path| {
                path.path.relays.len() >= min_multi_hops
                    && (class < path.path.class
                        || (class == path.path.class
                            && (class != 0 || eff_cost <= path.path.effective_cost_ms)))
            });
            if single_wins {
                chosen = Some(OrientedSlaPath {
                    flipped: false,
                    path: SlaSearchPath::single(
                        best.index,
                        class,
                        rtt,
                        best.jitter_ms,
                        best.effective_loss_permille,
                        load,
                        eff_cost,
                        best.unknown_legs,
                        best.unreachable_legs,
                    ),
                });
            }
        }
        Ok(chosen)
    };

    // Exclude pair-level loss-pinned relays whenever a viable non-lossy path
    // exists, falling back cleanly if the loss-pinned relay is the sole viable
    // option (anti-lockout).
    let any_lossy = lossy_flags.iter().any(|&flag| flag);
    let choose = |edges: &[SearchEdgeWithSla]| -> Result<Option<OrientedSlaPath>, Deny> {
        if !any_lossy {
            return choose_with_mask(edges, &hard_excluded_flags, best_single_all);
        }
        let clean_mask: Vec<bool> = hard_excluded_flags
            .iter()
            .zip(&lossy_flags)
            .map(|(&h, &l)| h || l)
            .collect();
        let clean = choose_with_mask(edges, &clean_mask, best_single_clean)?;
        if clean.as_ref().is_some_and(|p| p.path.class < 2) {
            return Ok(clean);
        }
        let fallback = choose_with_mask(edges, &hard_excluded_flags, best_single_all)?;
        Ok(match (clean, fallback) {
            (Some(c), Some(f)) if c.path.class < f.path.class => Some(c),
            (_, Some(f)) => Some(f),
            (Some(c), None) => Some(c),
            (None, None) => None,
        })
    };
    // A link of a path that just failed to carry this pair counts as
    // unreachable for it whatever the probes say: counted, not removed, so
    // the pair's only path is still chosen. That mark is a guess about a link
    // nobody measured failing, so it may move the pair to another path but
    // never onto one with more probe-measured unreachable legs than the
    // probes' own choice: there the probes decide alone, as before the mark.
    let chosen = if unbound.contains(&true) {
        let marked: Vec<_> = measured
            .iter()
            .zip(&unbound)
            .map(|(edge, &unbound)| SearchEdgeWithSla {
                verdict: if unbound {
                    path_search::SlaVerdict::Unreachable
                } else {
                    edge.verdict
                },
                ..*edge
            })
            .collect();
        let guessed = |path: &SlaSearchPath| {
            path.edges
                .iter()
                .filter(|&&i| unbound[i] && !measured_unreachable(measured[i].verdict))
                .count() as u128
        };
        match (choose(&marked)?, choose(&measured)?) {
            (Some(m), Some(p))
                if m.path.unreachable_legs.saturating_sub(guessed(&m.path))
                    <= p.path.unreachable_legs =>
            {
                Some(m)
            }
            (_, probed) => probed,
        }
    } else {
        choose(&measured)?
    };
    if prepared.eligibility_epoch != org_relay.eligibility_generation() {
        return Err(Deny::PolicyUnreadable);
    }
    Ok(chosen.map(|path| SelectedPath { prepared, path }))
}

#[cfg(test)]
mod checked_edge_tests {
    use super::*;
    use crate::org_relay::path_graph::{EdgeGraph, EligibleRelay, GraphEdge};
    use meshharbor_id::ObjectId;

    #[test]
    fn malformed_edge_indexes_return_error_and_valid_edges_resolve() {
        let node_id = ObjectId::new();
        let graph = EdgeGraph {
            relays: vec![EligibleRelay {
                node_id,
                agent_id: ObjectId::new(),
                zone: None,
                logical_zone_id: None,
                peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                bridge_ready: false,
                implicit: false,
                approved_edges: Vec::new(),
            }],
            edges: Vec::new(),
        };
        let edge = |from, to| GraphEdge {
            from,
            to,
            endpoint: "10.0.0.1:3478".into(),
            cross_border: false,
        };
        let (from, to) = checked_edge_endpoints(&graph, &edge(0, 0)).expect("valid indexes");
        assert_eq!(from.node_id, node_id);
        assert_eq!(to.node_id, node_id);
        assert!(matches!(
            checked_edge_endpoints(&graph, &edge(1, 0)),
            Err(Deny::PolicyUnreadable)
        ));
        assert!(matches!(
            checked_edge_endpoints(&graph, &edge(0, 1)),
            Err(Deny::PolicyUnreadable)
        ));
        assert!(matches!(
            checked_edge_endpoints(&graph, &edge(usize::MAX, usize::MAX)),
            Err(Deny::PolicyUnreadable)
        ));
    }

    #[test]
    fn lossy_20ms_relay_loses_to_lossless_30ms_relay_in_production_selection() {
        use super::super::Plan;
        use meshharbor_core::business_authority::BusinessZone;
        use meshharbor_remote_control::models::OverlayNode;
        use meshharbor_remote_control::signaling::RelayProbeTargetWire;
        use std::collections::HashMap;

        let org_relay = OrgRelayState::new();
        let tenant_id = ObjectId::new();
        let network_id = ObjectId::new();
        let (a, b) = (ObjectId::new(), ObjectId::new());
        let (a_ident, b_ident) = (ObjectId::new(), ObjectId::new());
        let (r_lossy_node, r_lossy_agent) = (ObjectId::new(), ObjectId::new());
        let (r_clean_node, r_clean_agent) = (ObjectId::new(), ObjectId::new());
        let ep_lossy = "198.51.100.10:3478".to_string();
        let ep_clean = "198.51.100.20:3478".to_string();

        for (ident, node) in [
            (a_ident, a),
            (b_ident, b),
            (r_lossy_agent, r_lossy_node),
            (r_clean_agent, r_clean_node),
        ] {
            org_relay.bind_live_conn(ident, "conn-1");
            assert!(
                org_relay
                    .note_join_from_connection(ident, "conn-1", node, Default::default())
                    .is_some()
            );
        }
        let targets = [
            RelayProbeTargetWire {
                relay_node_id: r_lossy_node,
                endpoints: vec![ep_lossy.clone()],
            },
            RelayProbeTargetWire {
                relay_node_id: r_clean_node,
                endpoints: vec![ep_clean.clone()],
            },
        ];
        org_relay.offer_probes(a, &targets);
        org_relay.offer_probes(b, &targets);

        // Both members measure r_lossy answering 2/3 probes (333 permille loss) at 20 ms,
        // and r_clean answering 3/3 probes (0 permille loss) at 30 ms.
        for member in [a, b] {
            assert!(org_relay.record_probe_with_sla(
                member,
                r_lossy_node,
                ep_lossy.clone(),
                true,
                Some(20),
                Some(0),
                Some(333),
            ));
            assert!(org_relay.record_probe_with_sla(
                member,
                r_clean_node,
                ep_clean.clone(),
                true,
                Some(30),
                Some(0),
                Some(0),
            ));
        }

        let make_node = |node_id: ObjectId, agent_id: ObjectId, ip: &str| -> OverlayNode {
            let mut n: OverlayNode = serde_json::from_value(serde_json::json!({
                "_id": node_id,
                "tenant_id": tenant_id,
                "node_ref": { "kind": "agent", "id": agent_id },
                "network_id": network_id,
                "machine_id": format!("m-{node_id}"),
                "name": format!("n-{node_id}"),
                "overlay_ip": ip,
                "wg_public_key": "k",
                "status": "online",
                "last_seen_at": meshharbor_id::now_ms_truncated(),
                "created_at": meshharbor_id::now_ms_truncated(),
                "updated_at": meshharbor_id::now_ms_truncated(),
            }))
            .expect("valid OverlayNode");
            n.id = Some(node_id);
            n
        };

        let build_prepared = || {
            let mut plans = HashMap::new();
            plans.insert(
                r_lossy_node,
                Plan {
                    relay: make_node(r_lossy_node, r_lossy_agent, "100.64.0.10"),
                    relay_agent_id: r_lossy_agent,
                    relay_port: crate::org_relay::limits::DEFAULT_RELAY_PORT,
                    endpoints: vec![ep_lossy.clone()],
                    backbone_edges: Vec::new(),
                    peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                    implicit: false,
                },
            );
            plans.insert(
                r_clean_node,
                Plan {
                    relay: make_node(r_clean_node, r_clean_agent, "100.64.0.20"),
                    relay_agent_id: r_clean_agent,
                    relay_port: crate::org_relay::limits::DEFAULT_RELAY_PORT,
                    endpoints: vec![ep_clean.clone()],
                    backbone_edges: Vec::new(),
                    peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                    implicit: false,
                },
            );
            PreparedGraph {
                graph: EdgeGraph {
                    relays: vec![
                        EligibleRelay {
                            node_id: r_lossy_node,
                            agent_id: r_lossy_agent,
                            zone: Some(BusinessZone::NonMainland),
                            logical_zone_id: None,
                            peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                            bridge_ready: false,
                            implicit: false,
                            approved_edges: Vec::new(),
                        },
                        EligibleRelay {
                            node_id: r_clean_node,
                            agent_id: r_clean_agent,
                            zone: Some(BusinessZone::NonMainland),
                            logical_zone_id: None,
                            peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                            bridge_ready: false,
                            implicit: false,
                            approved_edges: Vec::new(),
                        },
                    ],
                    edges: Vec::new(),
                },
                requester_id: a,
                peer_id: b,
                requester_identity: a_ident,
                peer_identity: b_ident,
                plans,
                requester_zone: Some(BusinessZone::NonMainland),
                peer_zone: Some(BusinessZone::NonMainland),
                restrict_ends: true,
                network_zones_active: false,
                network_zones_backbone_only: false,
                requester_gateways: None,
                peer_gateways: None,
                eligibility_epoch: org_relay.eligibility_generation(),
                warn_only: false,
            }
        };

        // Graph search (`require_ends = false`) selects lossless 30 ms relay (index 1).
        let sel_graph = select_from_prepared(&org_relay, build_prepared(), false, false)
            .expect("selection succeeds")
            .expect("a relay is selected");
        assert_eq!(sel_graph.path.path.relays, vec![1]);
        assert_eq!(sel_graph.path.path.effective_loss_permille, 0);

        // Mint selection (`require_ends = true`, exercising `best_single` too) also selects index 1.
        let sel_mint = select_from_prepared(&org_relay, build_prepared(), true, false)
            .expect("mint selection succeeds")
            .expect("a relay is selected");
        assert_eq!(sel_mint.path.path.relays, vec![1]);
        assert_eq!(sel_mint.path.path.effective_loss_permille, 0);
    }

    #[test]
    fn ingress_quality_penalty_steers_single_and_multihop_and_preserves_antilockout() {
        use super::super::Plan;
        use super::super::ingress_quality::bucket_from_ip;
        use meshharbor_remote_control::models::OverlayNode;
        use meshharbor_remote_control::signaling::RelayProbeTargetWire;
        use std::collections::{HashMap, HashSet};
        use std::time::Duration;

        let org_relay = OrgRelayState::new();
        let tenant_id = ObjectId::new();
        let network_id = ObjectId::new();
        let (a, b, c) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
        let (a_ident, b_ident, c_ident) = (ObjectId::new(), ObjectId::new(), ObjectId::new());
        let (r0_node, r0_agent) = (ObjectId::new(), ObjectId::new());
        let (r1_node, r1_agent) = (ObjectId::new(), ObjectId::new());
        let (r2_node, r2_agent) = (ObjectId::new(), ObjectId::new());
        let ep0 = "45.33.20.10:3478".to_string();
        let ep1 = "45.33.20.20:3478".to_string();
        let ep2 = "45.33.20.30:3478".to_string();
        let bb_ep = "10.20.0.30:3478".to_string();

        for (ident, node) in [
            (a_ident, a),
            (b_ident, b),
            (c_ident, c),
            (r0_agent, r0_node),
            (r1_agent, r1_node),
            (r2_agent, r2_node),
        ] {
            org_relay.bind_live_conn(ident, "conn-1");
            assert!(
                org_relay
                    .note_join_from_connection(ident, "conn-1", node, Default::default())
                    .is_some()
            );
        }

        let bucket_a = bucket_from_ip("45.33.12.7".parse().unwrap(), Some("XA")).unwrap();
        let bucket_b = bucket_from_ip("93.184.216.34".parse().unwrap(), Some("XB")).unwrap();
        org_relay.set_node_bucket(a, bucket_a.clone());
        org_relay.set_node_bucket(c, bucket_b);

        let all_targets = [
            RelayProbeTargetWire {
                relay_node_id: r0_node,
                endpoints: vec![ep0.clone()],
            },
            RelayProbeTargetWire {
                relay_node_id: r1_node,
                endpoints: vec![ep1.clone()],
            },
            RelayProbeTargetWire {
                relay_node_id: r2_node,
                endpoints: vec![ep2.clone()],
            },
        ];
        org_relay.offer_probes(a, &all_targets);
        org_relay.offer_probes(b, &all_targets);
        org_relay.offer_probes(c, &all_targets);
        let bb_targets = [RelayProbeTargetWire {
            relay_node_id: r2_node,
            endpoints: vec![bb_ep.clone()],
        }];
        org_relay.offer_backbone_probes(r0_node, &bb_targets);
        org_relay.offer_backbone_probes(r1_node, &bb_targets);

        // Clean instant echo probes: r0 is faster (10 ms) than r1 (25 ms).
        for member in [a, b, c] {
            assert!(org_relay.record_probe_with_sla(
                member,
                r0_node,
                ep0.clone(),
                true,
                Some(10),
                Some(0),
                Some(0),
            ));
            assert!(org_relay.record_probe_with_sla(
                member,
                r1_node,
                ep1.clone(),
                true,
                Some(25),
                Some(0),
                Some(0),
            ));
            assert!(org_relay.record_probe_with_sla(
                member,
                r2_node,
                ep2.clone(),
                true,
                Some(10),
                Some(0),
                Some(0),
            ));
        }
        assert!(org_relay.record_probe_with_sla(
            r0_node,
            r2_node,
            bb_ep.clone(),
            true,
            Some(10),
            Some(0),
            Some(0),
        ));
        assert!(org_relay.record_probe_with_sla(
            r1_node,
            r2_node,
            bb_ep.clone(),
            true,
            Some(10),
            Some(0),
            Some(0),
        ));

        let make_node = |node_id: ObjectId, agent_id: ObjectId, ip: &str| -> OverlayNode {
            let mut n: OverlayNode = serde_json::from_value(serde_json::json!({
                "_id": node_id,
                "tenant_id": tenant_id,
                "node_ref": { "kind": "agent", "id": agent_id },
                "network_id": network_id,
                "machine_id": format!("m-{node_id}"),
                "name": format!("n-{node_id}"),
                "overlay_ip": ip,
                "wg_public_key": "k",
                "status": "online",
                "last_seen_at": meshharbor_id::now_ms_truncated(),
                "created_at": meshharbor_id::now_ms_truncated(),
                "updated_at": meshharbor_id::now_ms_truncated(),
            }))
            .expect("valid OverlayNode");
            n.id = Some(node_id);
            n
        };

        let make_plan = |node_id: ObjectId, agent_id: ObjectId, ip: &str, ep: &str| Plan {
            relay: make_node(node_id, agent_id, ip),
            relay_agent_id: agent_id,
            relay_port: crate::org_relay::limits::DEFAULT_RELAY_PORT,
            endpoints: vec![ep.to_string()],
            backbone_edges: Vec::new(),
            peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
            implicit: false,
        };

        let build_single = |req_id: ObjectId, req_ident: ObjectId, include_r1: bool| {
            let mut plans = HashMap::new();
            plans.insert(r0_node, make_plan(r0_node, r0_agent, "100.64.0.10", &ep0));
            let mut relays = vec![EligibleRelay {
                node_id: r0_node,
                agent_id: r0_agent,
                zone: None,
                logical_zone_id: None,
                peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                bridge_ready: false,
                implicit: false,
                approved_edges: Vec::new(),
            }];
            let mut gw = HashSet::from([r0_agent]);
            if include_r1 {
                plans.insert(r1_node, make_plan(r1_node, r1_agent, "100.64.0.20", &ep1));
                relays.push(EligibleRelay {
                    node_id: r1_node,
                    agent_id: r1_agent,
                    zone: None,
                    logical_zone_id: None,
                    peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                    bridge_ready: false,
                    implicit: false,
                    approved_edges: Vec::new(),
                });
                gw.insert(r1_agent);
            }
            PreparedGraph {
                graph: EdgeGraph {
                    relays,
                    edges: Vec::new(),
                },
                requester_id: req_id,
                peer_id: b,
                requester_identity: req_ident,
                peer_identity: b_ident,
                plans,
                requester_zone: None,
                peer_zone: None,
                restrict_ends: false,
                network_zones_active: true,
                network_zones_backbone_only: false,
                requester_gateways: Some(gw.clone()),
                peer_gateways: Some(gw),
                eligibility_epoch: org_relay.eligibility_generation(),
                warn_only: false,
            }
        };

        // Before Layer 2 penalties, lower-RTT r0 (index 0) wins for (a, b).
        let before = select_from_prepared(&org_relay, build_single(a, a_ident, true), true, false)
            .unwrap()
            .unwrap();
        assert_eq!(before.path.path.relays, vec![0]);

        // Bucket A experiences 25% burst loss on r0 across 3 reporters.
        let now = Instant::now();
        for _ in 0..2 {
            for reporter in [ObjectId::new(), ObjectId::new(), ObjectId::new()] {
                org_relay
                    .ingress_quality
                    .record_burst_probe(reporter, &bucket_a, r0_node, 250, 8, now);
            }
        }

        // Single-hop: penalized r0 loses to higher-RTT clean r1 for (a, b) in both modes.
        let after_graph =
            select_from_prepared(&org_relay, build_single(a, a_ident, true), false, false)
                .unwrap()
                .unwrap();
        assert_eq!(after_graph.path.path.relays, vec![1]);
        assert_eq!(after_graph.path.path.rtt, 50);

        let after_mint =
            select_from_prepared(&org_relay, build_single(a, a_ident, true), true, false)
                .unwrap()
                .unwrap();
        assert_eq!(after_mint.path.path.relays, vec![1]);
        assert_eq!(after_mint.path.path.rtt, 50);

        // Bucket isolation: client c in Bucket B still selects lower-RTT r0.
        let unaffected =
            select_from_prepared(&org_relay, build_single(c, c_ident, true), true, false)
                .unwrap()
                .unwrap();
        assert_eq!(unaffected.path.path.relays, vec![0]);
        assert_eq!(unaffected.path.path.rtt, 20);

        // Anti-lockout: if r0 is the sole reachable relay, (a, b) still selects r0.
        let sole = select_from_prepared(&org_relay, build_single(a, a_ident, false), true, false)
            .unwrap()
            .unwrap();
        assert_eq!(sole.path.path.relays, vec![0]);
        assert_eq!(sole.path.path.rtt, 20);
        assert!(sole.path.path.effective_cost_ms > 150);

        // Multi-hop: two disjoint gateway groups, r0->r2 (30 ms raw) vs r1->r2 (45 ms raw).
        let build_multihop = |req_id: ObjectId, req_ident: ObjectId, include_r1: bool| {
            let mut plans = HashMap::new();
            plans.insert(r0_node, make_plan(r0_node, r0_agent, "100.64.0.10", &ep0));
            plans.insert(r2_node, make_plan(r2_node, r2_agent, "100.64.0.30", &ep2));
            let mut relays = vec![EligibleRelay {
                node_id: r0_node,
                agent_id: r0_agent,
                zone: None,
                logical_zone_id: None,
                peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                bridge_ready: true,
                implicit: false,
                approved_edges: Vec::new(),
            }];
            let mut req_gw = HashSet::from([r0_agent]);
            let mut edges = Vec::new();
            if include_r1 {
                plans.insert(r1_node, make_plan(r1_node, r1_agent, "100.64.0.20", &ep1));
                relays.push(EligibleRelay {
                    node_id: r1_node,
                    agent_id: r1_agent,
                    zone: None,
                    logical_zone_id: None,
                    peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                    bridge_ready: true,
                    implicit: false,
                    approved_edges: Vec::new(),
                });
                req_gw.insert(r1_agent);
                relays.push(EligibleRelay {
                    node_id: r2_node,
                    agent_id: r2_agent,
                    zone: None,
                    logical_zone_id: None,
                    peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                    bridge_ready: false,
                    implicit: false,
                    approved_edges: Vec::new(),
                });
                edges.push(GraphEdge {
                    from: 0,
                    to: 2,
                    endpoint: bb_ep.clone(),
                    cross_border: true,
                });
                edges.push(GraphEdge {
                    from: 1,
                    to: 2,
                    endpoint: bb_ep.clone(),
                    cross_border: true,
                });
            } else {
                relays.push(EligibleRelay {
                    node_id: r2_node,
                    agent_id: r2_agent,
                    zone: None,
                    logical_zone_id: None,
                    peer_relay_policy: meshharbor_remote_control::models::PeerRelayPolicy::default(),
                    bridge_ready: false,
                    implicit: false,
                    approved_edges: Vec::new(),
                });
                edges.push(GraphEdge {
                    from: 0,
                    to: 1,
                    endpoint: bb_ep.clone(),
                    cross_border: true,
                });
            }
            PreparedGraph {
                graph: EdgeGraph { relays, edges },
                requester_id: req_id,
                peer_id: b,
                requester_identity: req_ident,
                peer_identity: b_ident,
                plans,
                requester_zone: None,
                peer_zone: None,
                restrict_ends: false,
                network_zones_active: true,
                network_zones_backbone_only: false,
                requester_gateways: Some(req_gw),
                peer_gateways: Some(HashSet::from([r2_agent])),
                eligibility_epoch: org_relay.eligibility_generation(),
                warn_only: false,
            }
        };

        // Penalized bucket A escapes to clean multi-hop path [1, 2] with original edge index 1.
        let mh_a = select_from_prepared(&org_relay, build_multihop(a, a_ident, true), true, false)
            .unwrap()
            .unwrap();
        assert_eq!(mh_a.path.path.relays, vec![1, 2]);
        assert_eq!(mh_a.path.path.edges, vec![1]);
        assert_eq!(mh_a.path.path.rtt, 45);

        // Unaffected bucket B keeps lower-RTT multi-hop path [0, 2].
        let mh_c = select_from_prepared(&org_relay, build_multihop(c, c_ident, true), true, false)
            .unwrap()
            .unwrap();
        assert_eq!(mh_c.path.path.relays, vec![0, 2]);
        assert_eq!(mh_c.path.path.edges, vec![0]);
        assert_eq!(mh_c.path.path.rtt, 30);

        // A line [r0, r2] that never carried (c, b) ranks behind [r1, r2] for
        // that pair, in either direction of the mark, and is still chosen
        // when it is the pair's only path. An ended mark changes nothing.
        let pk_cb = super::super::pair_key(c, b);
        let mark = |from: ObjectId, to: ObjectId, until: Instant| {
            org_relay
                .unbound_edges
                .insert(super::super::unbound_edge_key(&pk_cb, from, to), until);
        };
        let pick = |include_r1: bool| {
            select_from_prepared(
                &org_relay,
                build_multihop(c, c_ident, include_r1),
                true,
                false,
            )
            .unwrap()
            .unwrap()
            .path
            .path
            .relays
        };
        for (from, to) in [(r0_node, r2_node), (r2_node, r0_node)] {
            mark(from, to, Instant::now() + Duration::from_secs(600));
            assert_eq!(pick(true), vec![1, 2]);
            mark(from, to, Instant::now());
            assert_eq!(pick(true), vec![0, 2]);
        }
        // Without r1 the graph is [r0, r2] alone, with r2 at index 1.
        mark(r0_node, r2_node, Instant::now() + Duration::from_secs(600));
        assert_eq!(pick(false), vec![0, 1]);
        mark(r0_node, r2_node, Instant::now());
        // A mark is a guess and a probe is a measurement. With r0's line
        // measured down, [r0, r2] and a marked [r1, r2] both count one
        // unreachable leg and [r0, r2] is the cheaper: the mark must not move
        // the pair onto the line a probe saw fail.
        let line = |reporter: ObjectId, up: bool| {
            assert!(org_relay.record_probe_with_sla(
                reporter,
                r2_node,
                bb_ep.clone(),
                up,
                up.then_some(10),
                up.then_some(0),
                up.then_some(0),
            ));
        };
        line(r0_node, false);
        assert_eq!(pick(true), vec![1, 2]);
        mark(r1_node, r2_node, Instant::now() + Duration::from_secs(600));
        assert_eq!(pick(true), vec![1, 2]);
        line(r0_node, true);
        assert_eq!(pick(true), vec![0, 2]);
        mark(r1_node, r2_node, Instant::now());
        assert_eq!(pick(true), vec![0, 2]);

        // Pair-level loss pin excludes r0 for (c, b) when r1 exists while preserving edge index 1,
        // falls back to r0 if sole gateway, and strictly returns None under avoided_relay.
        org_relay.mark_lossy(&pk_cb, r0_node, Instant::now() + Duration::from_secs(600));
        let mh_c_pinned =
            select_from_prepared(&org_relay, build_multihop(c, c_ident, true), true, false)
                .unwrap()
                .unwrap();
        assert_eq!(mh_c_pinned.path.path.relays, vec![1, 2]);
        assert_eq!(mh_c_pinned.path.path.edges, vec![1]);
        assert_eq!(
            mh_c_pinned.prepared.graph.edges[mh_c_pinned.path.path.edges[0]].from,
            1
        );

        let mh_c_sole =
            select_from_prepared(&org_relay, build_multihop(c, c_ident, false), true, false)
                .unwrap()
                .unwrap();
        assert_eq!(mh_c_sole.path.path.relays, vec![0, 1]);

        let mh_c_strict_none = select_from_prepared_inner(
            &org_relay,
            build_multihop(c, c_ident, false),
            true,
            false,
            Some(r0_node),
        )
        .unwrap();
        assert!(mh_c_strict_none.is_none());
    }
}
