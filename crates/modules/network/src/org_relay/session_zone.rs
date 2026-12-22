// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Region evidence for an already-established formal session. Uncertainty
//! prevents a fresh grant but is not evidence for tearing down working data.

use super::{
    OrgRelaySession,
    trial::{PartyZone, current_party_zone},
};
use crate::{NetworkState, business_isolation as iso};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Decision {
    Fits,
    Uncertain { retryable: bool },
    Invalid,
}

fn relation_invalid(a: PartyZone, b: PartyZone, crossing: bool) -> bool {
    matches!((a, b), (PartyZone::Known(a), PartyZone::Known(b)) if (a != b) != crossing)
}

/// Check that every relay-to-relay hop and every serving-relay member leg in
/// `session` satisfies the symmetric fail-closed `same_zone_relay_pair_allowed` rule.
///
/// Ordinary non-relay members (absent from `relays_by_id` or `serve == false`)
/// are unaffected on their member-to-relay leg.
pub(super) fn session_same_zone_relays_allowed<'a, F>(
    session: &OrgRelaySession,
    relays_by_id: &std::collections::HashMap<
        meshharbor_id::ObjectId,
        &'a meshharbor_remote_control::models::Agent,
    >,
    zone_of: F,
) -> bool
where
    F: Fn(meshharbor_id::ObjectId) -> Option<&'a str>,
{
    use meshharbor_remote_control::models::{
        NodeRef, PeerRelayPolicy, same_zone_relay_pair_allowed,
    };

    let unrestricted = PeerRelayPolicy::default();
    let member_relay_ok =
        |member_idx: usize, relay_agent_id: meshharbor_id::ObjectId| -> bool {
            let NodeRef::Agent { agent_id: m_aid } = session.members[member_idx].party.node_ref
            else {
                return true;
            };
            if m_aid == relay_agent_id {
                return true;
            }
            let Some(m_agent) = relays_by_id.get(&m_aid) else {
                return true;
            };
            if !m_agent.peer_relay_policy.serve {
                return true;
            }
            let r_policy = relays_by_id
                .get(&relay_agent_id)
                .map(|a| &a.peer_relay_policy)
                .unwrap_or(&unrestricted);
            same_zone_relay_pair_allowed(
                m_aid,
                &m_agent.peer_relay_policy,
                zone_of(m_aid),
                relay_agent_id,
                r_policy,
                zone_of(relay_agent_id),
            )
        };

    let last_agent = session
        .hops
        .last()
        .map(|h| h.relay_agent_id)
        .unwrap_or(session.relay_agent_id);
    if !member_relay_ok(0, session.relay_agent_id) || !member_relay_ok(1, last_agent) {
        return false;
    }

    let mut prev_agent = session.relay_agent_id;
    for hop in &session.hops {
        let src_policy = relays_by_id
            .get(&prev_agent)
            .map(|a| &a.peer_relay_policy)
            .unwrap_or(&unrestricted);
        let dst_policy = relays_by_id
            .get(&hop.relay_agent_id)
            .map(|a| &a.peer_relay_policy)
            .unwrap_or(&unrestricted);
        if !same_zone_relay_pair_allowed(
            prev_agent,
            src_policy,
            zone_of(prev_agent),
            hop.relay_agent_id,
            dst_policy,
            zone_of(hop.relay_agent_id),
        ) {
            return false;
        }
        prev_agent = hop.relay_agent_id;
    }
    true
}

/// Unconfigured-zone fail-closed check shared across both implicit and explicit
/// sessions: whenever any approved relay carries a same-zone allowlist, every
/// relay hop and serving-relay member leg must satisfy `same_zone_relay_pair_allowed`
/// with unresolved (`None`) logical zones.
fn unconfigured_zone_session_allowed(
    session: &OrgRelaySession,
    relays: &[meshharbor_remote_control::models::Agent],
) -> bool {
    if !relays
        .iter()
        .any(|a| a.peer_relay_policy.allowed_same_zone_relay_ids.is_some())
    {
        return true;
    }
    let by_id: std::collections::HashMap<_, _> = relays
        .iter()
        .filter_map(|a| a.id.map(|id| (id, a)))
        .collect();
    session_same_zone_relays_allowed(session, &by_id, |_| None)
}

pub(super) async fn check(state: &NetworkState, session: &OrgRelaySession) -> Decision {
    let epoch = state.org_relay.eligibility_generation();
    let mode = iso::mode(state);
    let topo = iso::lines(state, mode, session.tenant_id).await;
    if topo.restricted_read_failed || (mode != iso::Mode::Off && topo.roles_read_failed) {
        return Decision::Uncertain { retryable: true };
    }
    if topo.has_network_zones() {
        if session.implicit {
            return Decision::Invalid;
        }
        let m0 = topo
            .network_zones
            .resolve_ref(state, session.tenant_id, &session.members[0].party.node_ref)
            .await;
        let m1 = topo
            .network_zones
            .resolve_ref(state, session.tenant_id, &session.members[1].party.node_ref)
            .await;
        // FR-125 — the pair's two zones: an automatic crossing installed
        // between them stays valid on reuse, as it was when it was built.
        let pair_zones = match (&m0, &m1) {
            (
                meshharbor_remote_control::models::DeviceZoneResolution::Resolved(a),
                meshharbor_remote_control::models::DeviceZoneResolution::Resolved(b),
            ) => Some((a.id.clone(), b.id.clone())),
            _ => None,
        };
        let auto_links = crate::org_relay::relay_auto_links(state);
        let Some(gw0) = topo.network_zones.gateway_set_for(m0) else {
            return Decision::Invalid;
        };
        let Some(gw1) = topo.network_zones.gateway_set_for(m1) else {
            return Decision::Invalid;
        };
        if session.hops.is_empty() {
            if !gw0.contains(&session.relay_agent_id) || !gw1.contains(&session.relay_agent_id) {
                return Decision::Invalid;
            }
            let Ok(relays) = super::list_relay_approved_cached(state, session.tenant_id).await
            else {
                return Decision::Uncertain { retryable: true };
            };
            let by_id: std::collections::HashMap<_, _> = relays
                .iter()
                .filter_map(|a| a.id.map(|id| (id, a)))
                .collect();
            if !session_same_zone_relays_allowed(session, &by_id, |aid| {
                topo.network_zones.resolved_zone_id(aid)
            }) {
                return Decision::Invalid;
            }
        } else {
            let last_agent = session
                .hops
                .last()
                .map(|h| h.relay_agent_id)
                .unwrap_or(session.relay_agent_id);
            // An end may also be the member itself when it is a relay, with
            // the hop beside it inside its own zone (`path_candidate`
            // `member_relays_end_at_themselves`, the rule the mint applied).
            let member_agent = |i: usize| match &session.members[i].party.node_ref {
                meshharbor_remote_control::models::NodeRef::Agent { agent_id } => Some(*agent_id),
                meshharbor_remote_control::models::NodeRef::TunnelClient { .. } => None,
            };
            let self_end = super::path_candidate::member_self_end_enabled();
            let first_neighbour = session.hops[0].relay_agent_id;
            let last_neighbour = session
                .hops
                .len()
                .checked_sub(2)
                .map_or(session.relay_agent_id, |i| session.hops[i].relay_agent_id);
            let first_ok = gw0.contains(&session.relay_agent_id)
                || (self_end
                    && member_agent(0) == Some(session.relay_agent_id)
                    && topo
                        .network_zones
                        .same_resolved_zone(session.relay_agent_id, first_neighbour));
            let last_ok = gw1.contains(&last_agent)
                || (self_end
                    && member_agent(1) == Some(last_agent)
                    && topo
                        .network_zones
                        .same_resolved_zone(last_agent, last_neighbour));
            if !first_ok || !last_ok {
                return Decision::Invalid;
            }
            let Ok(relays) = super::list_relay_approved_cached(state, session.tenant_id).await
            else {
                return Decision::Uncertain { retryable: true };
            };
            let by_id: std::collections::HashMap<_, _> = relays
                .iter()
                .filter_map(|a| a.id.map(|id| (id, a)))
                .collect();
            if !session_same_zone_relays_allowed(session, &by_id, |aid| {
                topo.network_zones.resolved_zone_id(aid)
            }) {
                return Decision::Invalid;
            }
            let mut prev_agent = session.relay_agent_id;
            let mut prev_node = session.relay.node_id;
            let now = std::time::Instant::now();
            if !by_id.contains_key(&prev_agent) {
                return Decision::Invalid;
            }
            for hop in &session.hops {
                let Some(src) = by_id.get(&prev_agent) else {
                    return Decision::Invalid;
                };
                let Some(dst) = by_id.get(&hop.relay_agent_id) else {
                    return Decision::Invalid;
                };
                if !meshharbor_remote_control::models::same_zone_relay_pair_allowed(
                    prev_agent,
                    &src.peer_relay_policy,
                    topo.network_zones.resolved_zone_id(prev_agent),
                    hop.relay_agent_id,
                    &dst.peer_relay_policy,
                    topo.network_zones.resolved_zone_id(hop.relay_agent_id),
                ) {
                    return Decision::Invalid;
                }
                let explicit_for_target = src
                    .peer_relay_policy
                    .approved_backbone_edges
                    .iter()
                    .find(|e| {
                        meshharbor_id::ObjectId::parse_str(&e.relay_agent_id).ok()
                            == Some(hop.relay_agent_id)
                    });
                let has_edge = match explicit_for_target {
                    Some(e) => e.endpoint == hop.private_endpoint,
                    None => {
                        let same_zone = topo
                            .network_zones
                            .same_resolved_zone(prev_agent, hop.relay_agent_id);
                        // Authorization: the zone rule and a public address.
                        // Which endpoint measures fastest now is a preference,
                        // never a reason to revoke a working hop; a current
                        // measurement that it is DOWN is (FR-125 P4).
                        let auto_crossing = auto_links
                            && pair_zones.as_ref().is_some_and(|(x, y)| {
                                topo.network_zones.link_joins_zones(
                                    prev_agent,
                                    hop.relay_agent_id,
                                    x,
                                    y,
                                )
                            })
                            && super::valid_static_endpoint(&hop.private_endpoint);
                        let measured_down = auto_links
                            && state.org_relay.backbone_link_down(
                                (prev_node, prev_agent),
                                (hop.relay.node_id, hop.relay_agent_id),
                                &hop.private_endpoint,
                                now,
                            );
                        (same_zone || auto_crossing)
                            && !measured_down
                            && crate::routes::peer_relay::valid_backbone_endpoint(
                                &hop.private_endpoint,
                            )
                    }
                };
                if !has_edge {
                    return Decision::Invalid;
                }
                prev_agent = hop.relay_agent_id;
                prev_node = hop.relay.node_id;
            }
        }
        if mode == iso::Mode::Off {
            if epoch != state.org_relay.eligibility_generation() {
                return Decision::Uncertain { retryable: true };
            }
            return Decision::Fits;
        }
    } else {
        // Logical network zones are unconfigured (`None` for all zones): if any
        // relay on a hop or relay-member leg carries a same-zone allowlist, fail
        // closed for BOTH explicit and implicit sessions.
        let Ok(relays) = super::list_relay_approved_cached(state, session.tenant_id).await else {
            return Decision::Uncertain { retryable: true };
        };
        if !unconfigured_zone_session_allowed(session, &relays) {
            return Decision::Invalid;
        }
    }

    let single_hop_ctx = if session.hops.is_empty() {
        if mode == iso::Mode::Off {
            return Decision::Fits;
        }
        Some((mode, topo))
    } else {
        None
    };

    let parties: Vec<_> = std::iter::once(&session.members[0].party)
        .chain(std::iter::once(&session.relay))
        .chain(session.hops.iter().map(|hop| &hop.relay))
        .chain(std::iter::once(&session.members[1].party))
        .collect();
    let mut zones = Vec::with_capacity(parties.len());
    let mut read_failed = false;
    // Read every party: an unknown early relay cannot hide a later confirmed
    // deletion or a known edge whose region relationship has changed.
    for party in &parties {
        let observed = tokio::time::timeout(
            Duration::from_secs(3),
            current_party_zone(
                state,
                session.tenant_id,
                party.node_id,
                &party.node_ref,
                true,
            ),
        )
        .await;
        zones.push(match observed {
            Ok(Ok(zone)) => zone,
            _ => {
                read_failed = true;
                PartyZone::Unknown
            }
        });
    }
    let unknown = zones.contains(&PartyZone::Unknown);
    let mut invalid = zones.contains(&PartyZone::Invalid);
    if !session.hops.is_empty() {
        invalid |= relation_invalid(zones[0], zones[1], false);
        for (index, hop) in session.hops.iter().enumerate() {
            invalid |= relation_invalid(
                zones[index + 1],
                zones[index + 2],
                hop.requires_cross_border_approval,
            );
        }
        invalid |= relation_invalid(zones[zones.len() - 2], zones[zones.len() - 1], false);
    } else if let Some((mode, topo)) = single_hop_ctx
        && !unknown
        && !invalid
    {
        let permit = iso::permit_refs_with_lines(
            state,
            mode,
            &topo,
            session.tenant_id,
            &session.members[0].party.node_ref,
            &session.members[1].party.node_ref,
        )
        .await;
        invalid = match zones[1] {
            PartyZone::Known(relay) => !permit.relay_zones().contains(&relay),
            _ => true,
        };
    }
    #[cfg(feature = "path-planner-test-support")]
    super::candidate_test_support::pause_session_zone_if_armed(&session.pair_key).await;
    let epoch_changed = epoch != state.org_relay.eligibility_generation();
    // Confirmed invalidity wins: callers revoke only the captured session's
    // exact pair/VNI/generation, never a concurrently installed replacement.
    if invalid {
        Decision::Invalid
    } else if unknown || epoch_changed {
        Decision::Uncertain {
            retryable: read_failed || epoch_changed,
        }
    } else {
        Decision::Fits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_core::business_authority::BusinessZone::{Mainland, NonMainland};

    #[test]
    fn uncertain_edges_do_not_hide_a_later_known_violation() {
        let zones = [
            PartyZone::Unknown,
            PartyZone::Known(Mainland),
            PartyZone::Known(NonMainland),
        ];
        assert!(!relation_invalid(zones[0], zones[1], false));
        assert!(relation_invalid(zones[1], zones[2], false));
        assert!(!relation_invalid(zones[1], zones[2], true));
    }

    #[test]
    fn session_same_zone_revalidation_rejects_disallowed_pair_in_both_directions() {
        use super::super::{LineLeg, SessionMember, SessionParty};
        use meshharbor_id::ObjectId;
        use meshharbor_remote_control::models::{Agent, NodeRef, PeerRelayPolicy};
        use std::collections::HashMap;
        use std::time::Instant;

        let tenant_id = ObjectId::new();
        let sh_jp_iplc = ObjectId::new();
        let tencent_sh = ObjectId::new();
        let po0_gz = ObjectId::new();
        let hyonix_tokyo = ObjectId::new();
        let client_laptop = ObjectId::new();

        let make_agent = |id: ObjectId, name: &str, policy: PeerRelayPolicy| -> Agent {
            let now_dt = meshharbor_id::now_ms_truncated();
            let mut a: Agent = serde_json::from_value(serde_json::json!({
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
            a.peer_relay_policy = policy;
            a
        };

        let iplc_agent = make_agent(
            sh_jp_iplc,
            "sh-jp-iplc",
            PeerRelayPolicy {
                serve: true,
                allowed_same_zone_relay_ids: Some(vec![tencent_sh.to_hex()]),
                ..PeerRelayPolicy::default()
            },
        );
        let sh_agent = make_agent(
            tencent_sh,
            "tencent-sh",
            PeerRelayPolicy {
                serve: true,
                ..PeerRelayPolicy::default()
            },
        );
        let gz_agent = make_agent(
            po0_gz,
            "po0-gz",
            PeerRelayPolicy {
                serve: true,
                ..PeerRelayPolicy::default()
            },
        );
        let tokyo_agent = make_agent(
            hyonix_tokyo,
            "hyonix-tokyo",
            PeerRelayPolicy {
                serve: true,
                ..PeerRelayPolicy::default()
            },
        );
        let by_id: HashMap<ObjectId, &Agent> = [
            (sh_jp_iplc, &iplc_agent),
            (tencent_sh, &sh_agent),
            (po0_gz, &gz_agent),
            (hyonix_tokyo, &tokyo_agent),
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

        let make_session = |m0: ObjectId, m1: ObjectId, relays: &[ObjectId]| -> OrgRelaySession {
            let now = Instant::now();
            let member = |aid: ObjectId| SessionMember {
                party: SessionParty {
                    node_id: ObjectId::new(),
                    node_ref: NodeRef::Agent { agent_id: aid },
                },
                wg_public_key: "k".into(),
                bind_secret: "s".into(),
            };
            let hops = relays[1..]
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
                .collect();
            OrgRelaySession {
                tenant_id,
                pair_key: "p".into(),
                vni: 1,
                generation: 1,
                relay: SessionParty {
                    node_id: ObjectId::new(),
                    node_ref: NodeRef::Agent {
                        agent_id: relays[0],
                    },
                },
                relay_agent_id: relays[0],
                implicit: false,
                members: [member(m0), member(m1)],
                relay_port: 3478,
                endpoints: vec!["198.51.100.1:3478".into()],
                expires_at: now + Duration::from_secs(60),
                bind_by: now,
                hops,
            }
        };

        // Disallowed same-zone hops in BOTH directions are rejected.
        let gz_to_iplc = make_session(client_laptop, hyonix_tokyo, &[po0_gz, sh_jp_iplc, hyonix_tokyo]);
        let iplc_to_gz = make_session(hyonix_tokyo, client_laptop, &[hyonix_tokyo, sh_jp_iplc, po0_gz]);
        assert!(!session_same_zone_relays_allowed(&gz_to_iplc, &by_id, zone_of));
        assert!(!session_same_zone_relays_allowed(&iplc_to_gz, &by_id, zone_of));

        // Allowed same-zone hop + cross-zone hop passes in BOTH directions.
        let sh_to_iplc_to_tokyo =
            make_session(client_laptop, hyonix_tokyo, &[tencent_sh, sh_jp_iplc, hyonix_tokyo]);
        let tokyo_to_iplc_to_sh =
            make_session(hyonix_tokyo, client_laptop, &[hyonix_tokyo, sh_jp_iplc, tencent_sh]);
        assert!(session_same_zone_relays_allowed(&sh_to_iplc_to_tokyo, &by_id, zone_of));
        assert!(session_same_zone_relays_allowed(&tokyo_to_iplc_to_sh, &by_id, zone_of));

        // Serving relay `po0-gz` directly attached to `sh-jp-iplc` as member leg is rejected;
        // ordinary non-relay `client_laptop` directly attached to `sh-jp-iplc` is allowed.
        let gz_member_via_iplc = make_session(po0_gz, hyonix_tokyo, &[sh_jp_iplc, hyonix_tokyo]);
        let laptop_member_via_iplc =
            make_session(client_laptop, hyonix_tokyo, &[sh_jp_iplc, hyonix_tokyo]);
        assert!(!session_same_zone_relays_allowed(&gz_member_via_iplc, &by_id, zone_of));
        assert!(session_same_zone_relays_allowed(&laptop_member_via_iplc, &by_id, zone_of));

        // Unresolved zones fail closed when restricted.
        assert!(!session_same_zone_relays_allowed(&sh_to_iplc_to_tokyo, &by_id, |_| None));

        // Implicit sessions MUST ALSO fail closed when zones are unconfigured and
        // a serving relay routes through a restricted relay (and after flipping serve: false -> true).
        let peer_laptop = ObjectId::new();
        let mut implicit_gz_via_iplc = make_session(po0_gz, peer_laptop, &[sh_jp_iplc]);
        implicit_gz_via_iplc.implicit = true;
        let mut implicit_laptop_via_iplc = make_session(client_laptop, peer_laptop, &[sh_jp_iplc]);
        implicit_laptop_via_iplc.implicit = true;

        // Before `po0-gz` has `serve: true` (not in approved relays), its implicit session is allowed.
        let relays_before_serve_flip = vec![iplc_agent.clone(), sh_agent.clone(), tokyo_agent.clone()];
        assert!(unconfigured_zone_session_allowed(
            &implicit_gz_via_iplc,
            &relays_before_serve_flip,
        ));
        assert!(unconfigured_zone_session_allowed(
            &implicit_laptop_via_iplc,
            &relays_before_serve_flip,
        ));

        // After flipping `po0-gz` to `serve: true`, its implicit session MUST fail closed,
        // while the ordinary non-relay client's implicit session stays allowed.
        let relays_after_serve_flip = vec![iplc_agent, sh_agent, gz_agent, tokyo_agent];
        assert!(!unconfigured_zone_session_allowed(
            &implicit_gz_via_iplc,
            &relays_after_serve_flip,
        ));
        assert!(unconfigured_zone_session_allowed(
            &implicit_laptop_via_iplc,
            &relays_after_serve_flip,
        ));
    }
}
