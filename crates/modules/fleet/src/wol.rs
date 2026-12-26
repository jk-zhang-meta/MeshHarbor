// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 — Wake-on-LAN Automatic Same-Subnet Relay & Safe Power Control.
//!
//! Security invariants:
//! - Strictly limited to the device owner (active non-guest member) OR a
//!   `trusted_superadmin_home` operator.
//! - NEVER callable by Guest devices, device-share recipients, or unrelated org members.
//! - WoL ports are strictly restricted to standard UDP ports `9` (default) or `7`.
//! - Relay selection mirrors `meshharbor_vpn_core::wol::select_wol_relay_peers`
//!   (rejects CGNAT `100.64.0.0/10`, loopback, link-local, multicast, and
//!   overlapping CIDRs with mismatched prefix/network; prioritizes online routers,
//!   then always-on Linux peers).
//! - Power control requires explicit `confirm == true` and restricts `action` to
//!   `lock`, `sleep`, or `reboot`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::{
    Json,
    extract::{Path, State},
};
use ipnet::Ipv4Net;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{Agent, OsKind};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;

use crate::FleetState;

pub const WOL_DEFAULT_PORT: u16 = 9;
pub const WOL_ALT_PORT: u16 = 7;
/// Maximum number of 100-agent pages scanned when auto-selecting a same-subnet WoL relay
/// (`20 * 100 = 2,000` agents, avoiding `PaginationParams`'s 100-row per-page clamp).
pub const WOL_MAX_CANDIDATE_PAGES: u64 = 20;
pub const WOL_CANDIDATE_PAGE_SIZE: u64 = 100;

async fn collect_paginated_candidates<T, E, F, Fut>(
    max_pages: u64,
    per_page: u64,
    mut fetch_page: F,
) -> Result<Vec<T>, E>
where
    F: FnMut(u64, u64) -> Fut,
    Fut: std::future::Future<
        Output = Result<meshharbor_services::dao::base::PaginatedResult<T>, E>,
    >,
{
    let mut out = Vec::new();
    for page in 1..=max_pages {
        let res = fetch_page(page, per_page).await?;
        let fetched = res.items.len() as u64;
        let total_pages = res.total_pages;
        out.extend(res.items);
        if fetched == 0 || (total_pages > 0 && page >= total_pages) || fetched < per_page {
            break;
        }
    }
    Ok(out)
}

/// Convert a cross-instance cluster publish attempt into `cluster_routed` or an explicit
/// `ApiError` so Redis publication failures can never falsely report `cluster_routed: true`.
fn resolve_cluster_dispatch_result(
    publish_result: Result<bool, String>,
    offline_conflict_msg: &'static str,
    publish_err_prefix: &'static str,
) -> Result<bool, ApiError> {
    match publish_result {
        Ok(true) => Ok(true),
        Ok(false) => Err(ApiError::Conflict(offline_conflict_msg.into())),
        Err(err) => Err(ApiError::ServiceUnavailable(format!(
            "{publish_err_prefix}: {err}"
        ))),
    }
}

/// Parse an Ethernet MAC address in colon (`aa:bb:cc:dd:ee:ff`), hyphen
/// (`aa-bb-cc-dd-ee-ff`), or bare 12-hex (`aabbccddeeff`) form.
/// Rejects all-zero, broadcast, and multicast MAC addresses.
pub fn parse_mac_address(raw: &str) -> Result<[u8; 6], String> {
    let trimmed = raw.trim();
    let hex_chars: String = if trimmed.len() == 12 {
        if !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid bare hex MAC address: {raw:?}"));
        }
        trimmed.to_string()
    } else if trimmed.len() == 17 {
        let sep = trimmed.as_bytes()[2];
        if sep != b':' && sep != b'-' {
            return Err(format!("MAC separator must be ':' or '-': {raw:?}"));
        }
        let sep_char = sep as char;
        let parts: Vec<&str> = trimmed.split(sep_char).collect();
        if parts.len() != 6
            || parts
                .iter()
                .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(format!("invalid separated MAC address: {raw:?}"));
        }
        parts.concat()
    } else {
        return Err(format!(
            "MAC address must be 12 bare hex digits or 17 separated characters: {raw:?}"
        ));
    };

    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex_chars[i * 2..i * 2 + 2], 16)
            .map_err(|_| format!("invalid hex byte in MAC: {raw:?}"))?;
    }
    if mac == [0; 6] {
        return Err("all-zero MAC 00:00:00:00:00:00 cannot be woken".into());
    }
    if mac == [0xFF; 6] {
        return Err("broadcast MAC ff:ff:ff:ff:ff:ff cannot be woken".into());
    }
    if (mac[0] & 0x01) != 0 {
        return Err(format!(
            "multicast MAC {} cannot be woken",
            format_mac_address(mac)
        ));
    }
    Ok(mac)
}

pub fn format_mac_address(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn validate_wol_port(port: u16) -> Result<(), String> {
    if port != WOL_DEFAULT_PORT && port != WOL_ALT_PORT {
        return Err(format!(
            "WoL UDP port must be {WOL_DEFAULT_PORT} or {WOL_ALT_PORT}, got {port}"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WolRelayPeer {
    pub peer_id: String,
    pub name: String,
    pub os: String,
    pub is_router: bool,
    pub online: bool,
    pub always_on: bool,
    pub lan_subnets: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectedWolRelay {
    pub peer_id: String,
    pub name: String,
    pub matched_subnet: String,
    pub broadcast_addr: Ipv4Addr,
    pub priority_tier: u8,
}

fn is_eligible_lan_v4_net(net: Ipv4Net) -> bool {
    if net.prefix_len() < 8 || net.prefix_len() >= 31 {
        return false;
    }
    let addr = net.network();
    if addr.is_loopback() || addr.is_link_local() || addr.is_multicast() || addr.is_unspecified() {
        return false;
    }
    let octets = addr.octets();
    let is_cgnat_overlay = octets[0] == 100 && (octets[1] & 0xC0) == 64;
    if is_cgnat_overlay {
        return false;
    }
    addr.is_private()
}

fn parse_lan_v4_cidr(raw: &str) -> Option<Ipv4Net> {
    let net = raw.trim().parse::<Ipv4Net>().ok()?.trunc();
    is_eligible_lan_v4_net(net).then_some(net)
}

fn os_is_linux_family(os: &str) -> bool {
    let lower = os.trim().to_ascii_lowercase();
    lower.contains("linux")
        || lower.contains("openwrt")
        || lower.contains("ubuntu")
        || lower.contains("debian")
}

fn compute_priority_tier(peer: &WolRelayPeer) -> u8 {
    if peer.is_router {
        0
    } else if peer.always_on && os_is_linux_family(&peer.os) {
        1
    } else if os_is_linux_family(&peer.os) {
        2
    } else if peer.always_on {
        3
    } else {
        4
    }
}

/// Rank same-subnet online peers for Wake-on-LAN magic-packet relay.
pub fn select_wol_relay_peers(
    target_subnet_cidrs: &[String],
    online_peers: &[WolRelayPeer],
) -> Vec<SelectedWolRelay> {
    let target_nets: Vec<Ipv4Net> = target_subnet_cidrs
        .iter()
        .filter_map(|s| parse_lan_v4_cidr(s))
        .collect();
    if target_nets.is_empty() {
        return Vec::new();
    }

    let mut candidates: Vec<(u8, u32, String, SelectedWolRelay)> = Vec::new();
    for peer in online_peers {
        if !peer.online {
            continue;
        }
        let mut best_match: Option<Ipv4Net> = None;
        for peer_cidr in &peer.lan_subnets {
            let Some(pnet) = parse_lan_v4_cidr(peer_cidr) else {
                continue;
            };
            for &tnet in &target_nets {
                if pnet.network() == tnet.network()
                    && pnet.prefix_len() == tnet.prefix_len()
                    && best_match.is_none_or(|cur| {
                        (pnet.prefix_len(), std::cmp::Reverse(pnet.network()))
                            > (cur.prefix_len(), std::cmp::Reverse(cur.network()))
                    })
                {
                    best_match = Some(pnet);
                }
            }
        }
        if let Some(matched) = best_match {
            let tier = compute_priority_tier(peer);
            let rtt = peer.rtt_ms.unwrap_or(u32::MAX);
            candidates.push((
                tier,
                rtt,
                peer.peer_id.clone(),
                SelectedWolRelay {
                    peer_id: peer.peer_id.clone(),
                    name: peer.name.clone(),
                    matched_subnet: matched.to_string(),
                    broadcast_addr: matched.broadcast(),
                    priority_tier: tier,
                },
            ));
        }
    }

    candidates.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));
    candidates.into_iter().map(|(_, _, _, sel)| sel).collect()
}

/// Pure RBAC predicate for Wake-on-LAN and Safe Power Control:
/// ONLY the device owner (active member of the tenant, non-guest device) OR a
/// `trusted_superadmin_home` operator may invoke WoL or Power Control.
/// Guests, share recipients, and non-owner members are ALWAYS denied.
pub fn can_invoke_device_power_or_wol(
    is_superadmin: bool,
    agent_is_guest: bool,
    agent_owner_user_id: ObjectId,
    caller_user_id: ObjectId,
    caller_is_active_member: bool,
) -> bool {
    if is_superadmin {
        return true;
    }
    !agent_is_guest && agent_owner_user_id == caller_user_id && caller_is_active_member
}

pub fn validate_power_action(raw: &str) -> Result<&'static str, ApiError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "lock" => Ok("lock"),
        "sleep" => Ok("sleep"),
        "reboot" => Ok("reboot"),
        other => Err(ApiError::BadRequest(format!(
            "Invalid power action `{other}`; expected one of: lock, sleep, reboot"
        ))),
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct WolRequest {
    #[serde(default)]
    pub mac: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    /// Optional LAN subnet hint (e.g. `"192.168.1.0/24"`) when the target
    /// device does not advertise a LAN route in DB.
    #[serde(default)]
    pub subnet: Option<String>,
    /// Optional explicit relay peer ID override (must still be an authorized
    /// online peer in the candidate set).
    #[serde(default)]
    pub relay_agent_id: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct WolResponse {
    pub ok: bool,
    pub request_id: String,
    pub target_agent_id: String,
    pub relay_agent_id: String,
    pub relay_name: String,
    pub mac: String,
    pub broadcast_ip: String,
    pub port: u16,
    pub matched_subnet: String,
    pub delivered_local: bool,
    pub cluster_routed: bool,
}

#[derive(Debug, Deserialize)]
pub struct PowerControlRequest {
    pub action: String,
    #[serde(default)]
    pub confirm: bool,
}

#[derive(Debug, Serialize)]
pub struct PowerControlResponse {
    pub ok: bool,
    pub request_id: String,
    pub agent_id: String,
    pub action: String,
    pub delivered_local: bool,
    pub cluster_routed: bool,
}

fn extract_private_v4_fallback_subnets(endpoints: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for ep in endpoints {
        let trimmed = ep.trim();
        let ip_opt = trimmed
            .parse::<SocketAddr>()
            .ok()
            .map(|sa| sa.ip())
            .or_else(|| trimmed.parse::<IpAddr>().ok());
        if let Some(IpAddr::V4(v4)) = ip_opt {
            if let Ok(net) = Ipv4Net::new(v4, 24) {
                let trunc = net.trunc();
                if is_eligible_lan_v4_net(trunc) {
                    let s = trunc.to_string();
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
    }
    out
}

fn collect_agent_lan_subnets(
    agent: &Agent,
    overlay_routes: Option<&(Vec<String>, Vec<String>, Vec<String>)>,
) -> Vec<String> {
    let mut cidrs = Vec::new();
    for r in agent.routes.iter().chain(agent.advertised_routes.iter()) {
        if let Some(net) = parse_lan_v4_cidr(r) {
            let s = net.to_string();
            if !cidrs.contains(&s) {
                cidrs.push(s);
            }
        }
    }
    if let Some((approved, advertised, endpoints)) = overlay_routes {
        for r in approved.iter().chain(advertised.iter()) {
            if let Some(net) = parse_lan_v4_cidr(r) {
                let s = net.to_string();
                if !cidrs.contains(&s) {
                    cidrs.push(s);
                }
            }
        }
        if cidrs.is_empty() {
            cidrs.extend(extract_private_v4_fallback_subnets(endpoints));
        }
    }
    cidrs
}

async fn load_overlay_node_subnets(
    state: &FleetState,
    agent_ids: &[ObjectId],
) -> HashMap<ObjectId, (Vec<String>, Vec<String>, Vec<String>)> {
    if agent_ids.is_empty() {
        return HashMap::new();
    }
    let rows = match sqlx::query(
        "SELECT node_ref_id, approved_routes, advertised_routes, endpoints \
         FROM overlay_nodes \
         WHERE node_ref_kind = 'agent' \
           AND node_ref_id = ANY($1::text[]) \
           AND deleted_at IS NULL",
    )
    .bind(agent_ids)
    .fetch_all(state.core.db.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "wol: failed loading overlay_nodes subnets");
            return HashMap::new();
        }
    };
    let mut map = HashMap::with_capacity(rows.len());
    for row in rows {
        let Ok(aid) = row.try_get::<ObjectId, _>("node_ref_id") else {
            continue;
        };
        let approved: Vec<String> = row.try_get("approved_routes").unwrap_or_default();
        let advertised: Vec<String> = row.try_get("advertised_routes").unwrap_or_default();
        let endpoints: Vec<String> = row.try_get("endpoints").unwrap_or_default();
        map.insert(aid, (approved, advertised, endpoints));
    }
    map
}

fn infer_mac_from_agent(agent: &Agent) -> Option<String> {
    for tag in &agent.tags {
        let trimmed = tag.trim();
        let candidate = trimmed
            .strip_prefix("mac:")
            .or_else(|| trimmed.strip_prefix("mac-"))
            .or_else(|| trimmed.strip_prefix("wol:"));
        if let Some(raw) = candidate
            && let Ok(bytes) = parse_mac_address(raw)
        {
            return Some(format_mac_address(bytes));
        }
    }
    None
}

async fn authorize_owner_or_superadmin(
    state: &FleetState,
    tid: ObjectId,
    aid: ObjectId,
    caller_user_id: ObjectId,
    op_label: &str,
) -> Result<(Agent, bool), ApiError> {
    let (agent, is_superadmin) = meshharbor_core::guards::load_live_agent_for_caller_opts(
        &state.core,
        &state.agents,
        tid,
        aid,
        caller_user_id,
        false,
    )
    .await?;
    let active_member = if is_superadmin {
        true
    } else {
        state
            .tenants
            .find_member(agent.tenant_id, caller_user_id)
            .await?
            .is_some_and(|m| !m.is_pending)
    };
    if !can_invoke_device_power_or_wol(
        is_superadmin,
        agent.is_guest,
        agent.owner_user_id,
        caller_user_id,
        active_member,
    ) {
        return Err(ApiError::Forbidden(format!(
            "Only the device owner or a trusted-workspace super-admin may invoke {op_label}"
        )));
    }
    Ok((agent, is_superadmin))
}

/// `POST /api/tenant/{tid}/agents/{aid}/wol` — Wake-on-LAN automatic same-subnet relay.
pub async fn wake_agent_wol(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<WolRequest>,
) -> Result<Json<WolResponse>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    let aid = ObjectId::parse_str(&agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;

    let (target_agent, is_superadmin) =
        authorize_owner_or_superadmin(&state, tid, aid, auth.user_id, "Wake-on-LAN").await?;

    let port = body.port.unwrap_or(WOL_DEFAULT_PORT);
    validate_wol_port(port).map_err(ApiError::BadRequest)?;

    let raw_mac = body
        .mac
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| infer_mac_from_agent(&target_agent))
        .ok_or_else(|| {
            ApiError::BadRequest(
                "Target MAC address is required (pass `mac` in request body or tag device with `mac:<addr>`)"
                    .into(),
            )
        })?;
    let mac_bytes = parse_mac_address(&raw_mac).map_err(ApiError::BadRequest)?;
    let canonical_mac = format_mac_address(mac_bytes);

    let explicit_relay_id = match body
        .relay_agent_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            ObjectId::parse_str(raw)
                .map_err(|_| ApiError::BadRequest("Invalid relay_agent_id".into()))?,
        ),
        None => None,
    };

    // Load candidate peers in the target device's organization:
    // - If an explicit `relay_agent_id` was requested, resolve it directly via `find_by_id`
    //   so eligible relays beyond page 1 / row 100 (or even beyond 2,000 rows) are ALWAYS reachable.
    // - Otherwise, loop paginated queries (`100` rows/page up to `WOL_MAX_CANDIDATE_PAGES` = 2,000)
    //   because `PaginationParams::clamped_per_page()` caps any single page at 100 rows.
    let mut all_agents: Vec<Agent> = if let Some(explicit_id) = explicit_relay_id {
        let mut peers = vec![target_agent.clone()];
        if explicit_id != aid {
            match state.agents.find_by_id(explicit_id).await {
                Ok(peer)
                    if peer.tenant_id == target_agent.tenant_id
                        && peer.deleted_at.is_none()
                        && (is_superadmin || !peer.is_guest) =>
                {
                    peers.push(peer);
                }
                Ok(_) | Err(meshharbor_services::dao::base::DaoError::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        peers
    } else {
        let fetched = collect_paginated_candidates(
            WOL_MAX_CANDIDATE_PAGES,
            WOL_CANDIDATE_PAGE_SIZE,
            |page, per_page| {
                let agents_dao = state.agents.clone();
                let tenant_id = target_agent.tenant_id;
                async move {
                    agents_dao
                        .list_for_tenant_filtered_guests(
                            tenant_id,
                            None,
                            is_superadmin,
                            &meshharbor_services::dao::base::PaginationParams {
                                page,
                                per_page,
                                before: None,
                            },
                        )
                        .await
                }
            },
        )
        .await?;
        let mut seen = std::collections::HashSet::with_capacity(fetched.len() + 1);
        let mut deduped = Vec::with_capacity(fetched.len() + 1);
        for agent in fetched {
            if let Some(id) = agent.id
                && seen.insert(id)
            {
                deduped.push(agent);
            }
        }
        if seen.insert(aid) {
            deduped.push(target_agent.clone());
        }
        deduped
    };
    if !all_agents.iter().any(|a| a.id == Some(aid)) {
        all_agents.push(target_agent.clone());
    }
    let fresh_presence = crate::agent::agent_presence_batch(&state, &all_agents).await;
    let all_ids: Vec<ObjectId> = all_agents.iter().filter_map(|a| a.id).collect();
    let overlay_subnets = load_overlay_node_subnets(&state, &all_ids).await;

    let mut target_subnets = collect_agent_lan_subnets(&target_agent, overlay_subnets.get(&aid));
    if let Some(hint) = body.subnet.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let parsed = parse_lan_v4_cidr(hint)
            .ok_or_else(|| ApiError::BadRequest(format!("Invalid private LAN subnet: {hint}")))?;
        let s = parsed.to_string();
        if !target_subnets.contains(&s) {
            target_subnets.push(s);
        }
    }
    if target_subnets.is_empty() {
        return Err(ApiError::Conflict(
            "Target device has no recorded private LAN subnet; provide `subnet` (e.g. 192.168.1.0/24)"
                .into(),
        ));
    }

    let mut relay_candidates = Vec::new();
    for peer in &all_agents {
        let Some(pid) = peer.id else { continue };
        if pid == aid || peer.deleted_at.is_some() {
            continue;
        }
        if !is_superadmin && peer.is_guest {
            continue;
        }
        let (_, is_online) =
            crate::agent::derive_agent_presence(&state, peer, fresh_presence.contains(&pid));
        if !is_online {
            continue;
        }
        let lan_subnets = collect_agent_lan_subnets(peer, overlay_subnets.get(&pid));
        if lan_subnets.is_empty() {
            continue;
        }
        let is_router = !peer.routes.is_empty()
            || !peer.advertised_routes.is_empty()
            || peer
                .tags
                .iter()
                .any(|t| t.eq_ignore_ascii_case("router") || t.eq_ignore_ascii_case("openwrt"))
            || peer.name.to_ascii_lowercase().contains("router")
            || peer.name.to_ascii_lowercase().contains("openwrt");
        let always_on = matches!(peer.os, OsKind::Linux)
            && peer
                .install
                .as_ref()
                .is_some_and(|i| i.scope.eq_ignore_ascii_case("system"));
        let rtt_ms = peer
            .relay_rtt
            .as_ref()
            .and_then(|rows| rows.iter().filter_map(|r| r.rtt_ms).min());
        relay_candidates.push(WolRelayPeer {
            peer_id: pid.to_hex(),
            name: peer
                .display_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| peer.name.clone()),
            os: format!("{:?}", peer.os).to_ascii_lowercase(),
            is_router,
            online: true,
            always_on,
            lan_subnets,
            rtt_ms,
        });
    }

    let ranked = select_wol_relay_peers(&target_subnets, &relay_candidates);
    let selected = if let Some(explicit_id) = explicit_relay_id {
        let explicit_hex = explicit_id.to_hex();
        ranked
            .into_iter()
            .find(|r| r.peer_id == explicit_hex)
            .ok_or_else(|| {
                ApiError::Conflict(
                    "Requested relay_agent_id is not an online peer on the target LAN subnet"
                        .into(),
                )
            })?
    } else {
        ranked.into_iter().next().ok_or_else(|| {
            ApiError::Conflict(
                "No online same-subnet peer is available to relay the Wake-on-LAN magic packet"
                    .into(),
            )
        })?
    };

    let relay_aid = ObjectId::parse_str(&selected.peer_id)
        .map_err(|_| ApiError::Internal("invalid selected relay agent id".into()))?;
    let broadcast_ip = selected.broadcast_addr.to_string();
    let request_id = ObjectId::new().to_hex();

    let delivered_local = state.rc_hub.send_wol_relay_to_agent(
        relay_aid,
        request_id.clone(),
        canonical_mac.clone(),
        broadcast_ip.clone(),
        port,
    );
    let mut cluster_routed = false;
    if !delivered_local {
        let ctrl_payload = crate::ctrl::WolRelayCtrlPayload {
            relay_agent_id: relay_aid.to_hex(),
            request_id: request_id.clone(),
            mac: canonical_mac.clone(),
            broadcast_ip: broadcast_ip.clone(),
            port,
        };
        let pub_res = crate::ctrl::publish_wol_relay_ctrl(&state.core, &ctrl_payload)
            .await
            .map_err(|e| {
                tracing::warn!(
                    relay_agent = %relay_aid,
                    request_id = %request_id,
                    error = %e,
                    "wol: cross-instance wol_relay publish failed"
                );
                e.to_string()
            });
        cluster_routed = resolve_cluster_dispatch_result(
            pub_res,
            "Selected Wake-on-LAN relay peer disconnected before dispatch",
            "Failed to route Wake-on-LAN relay across cluster",
        )?;
    }

    tracing::info!(
        actor = %auth.user_id,
        is_superadmin,
        target_agent = %aid,
        target_tenant = %target_agent.tenant_id,
        relay_agent = %relay_aid,
        mac = %canonical_mac,
        broadcast_ip = %broadcast_ip,
        port,
        matched_subnet = %selected.matched_subnet,
        delivered_local,
        cluster_routed,
        "wol: dispatched same-subnet Wake-on-LAN relay"
    );

    Ok(Json(WolResponse {
        ok: true,
        request_id,
        target_agent_id: aid.to_hex(),
        relay_agent_id: relay_aid.to_hex(),
        relay_name: selected.name,
        mac: canonical_mac,
        broadcast_ip,
        port,
        matched_subnet: selected.matched_subnet,
        delivered_local,
        cluster_routed,
    }))
}

/// `POST /api/tenant/{tid}/agents/{aid}/power` — Safe device power control
/// (`lock` | `sleep` | `reboot`). Requires `confirm == true`.
pub async fn power_control_agent(
    State(state): State<FleetState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<PowerControlRequest>,
) -> Result<Json<PowerControlResponse>, ApiError> {
    let tid = ObjectId::parse_str(&tenant_id)
        .map_err(|_| ApiError::BadRequest("Invalid tenant_id".into()))?;
    let aid = ObjectId::parse_str(&agent_id)
        .map_err(|_| ApiError::BadRequest("Invalid agent_id".into()))?;

    let action = validate_power_action(&body.action)?;
    if !body.confirm {
        return Err(ApiError::BadRequest(
            "Explicit confirm=true is required for device power control".into(),
        ));
    }

    let (target_agent, is_superadmin) =
        authorize_owner_or_superadmin(&state, tid, aid, auth.user_id, "device power control")
            .await?;

    let request_id = ObjectId::new().to_hex();
    let delivered_local = state
        .rc_hub
        .send_power_control_to_agent(aid, request_id.clone(), action.to_string());
    let mut cluster_routed = false;
    if !delivered_local {
        let fresh = crate::agent::agent_presence_batch(&state, std::slice::from_ref(&target_agent))
            .await
            .contains(&aid);
        if state.redis_pubsub.is_some() && fresh {
            let ctrl_payload = crate::ctrl::PowerControlCtrlPayload {
                target_agent_id: aid.to_hex(),
                request_id: request_id.clone(),
                action: action.to_string(),
            };
            let pub_res = crate::ctrl::publish_power_control_ctrl(&state.core, &ctrl_payload)
                .await
                .map_err(|e| {
                    tracing::warn!(
                        agent = %aid,
                        request_id = %request_id,
                        action,
                        error = %e,
                        "power-control: cross-instance power_control publish failed"
                    );
                    e.to_string()
                });
            cluster_routed = resolve_cluster_dispatch_result(
                pub_res,
                "Target device is offline; power command was not sent",
                "Failed to route safe power control command across cluster",
            )?;
        } else {
            return Err(ApiError::Conflict(
                "Target device is offline; power command was not sent".into(),
            ));
        }
    }

    tracing::warn!(
        actor = %auth.user_id,
        is_superadmin,
        agent = %aid,
        tenant = %target_agent.tenant_id,
        action,
        request_id = %request_id,
        delivered_local,
        cluster_routed,
        "power-control: dispatched safe device power command"
    );

    Ok(Json(PowerControlResponse {
        ok: true,
        request_id,
        agent_id: aid.to_hex(),
        action: action.to_string(),
        delivered_local,
        cluster_routed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wol_and_power_rbac_strictly_permits_owner_and_superadmin_never_guests_or_recipients() {
        let owner = ObjectId::new();
        let recipient = ObjectId::new();
        let superadmin = ObjectId::new();

        // Owner on ordinary non-guest device while active member -> allowed.
        assert!(can_invoke_device_power_or_wol(false, false, owner, owner, true));
        // Inactive/removed member owner -> denied.
        assert!(!can_invoke_device_power_or_wol(false, false, owner, owner, false));
        // Share recipient / non-owner -> ALWAYS denied.
        assert!(!can_invoke_device_power_or_wol(false, false, owner, recipient, true));
        // Guest device for non-superadmin (even if owner_user_id matches home admin!) -> DENIED!
        assert!(!can_invoke_device_power_or_wol(false, true, owner, owner, true));
        // Trusted-workspace super-admin -> allowed for ordinary & guest devices.
        assert!(can_invoke_device_power_or_wol(true, false, owner, superadmin, false));
        assert!(can_invoke_device_power_or_wol(true, true, owner, superadmin, false));
    }

    #[test]
    fn power_action_validation_accepts_only_lock_sleep_reboot() {
        assert_eq!(validate_power_action("lock").unwrap(), "lock");
        assert_eq!(validate_power_action("SLEEP").unwrap(), "sleep");
        assert_eq!(validate_power_action(" reboot ").unwrap(), "reboot");
        assert!(validate_power_action("shutdown").is_err());
        assert!(validate_power_action("halt").is_err());
        assert!(validate_power_action("").is_err());
    }

    #[test]
    fn wol_relay_selector_prioritizes_router_then_always_on_linux_and_rejects_cgnat() {
        let target_subnets = vec!["100.64.0.10/10".into(), "192.168.31.42/24".into()];
        let peers = vec![
            WolRelayPeer {
                peer_id: "p-win".into(),
                name: "Laptop".into(),
                os: "windows".into(),
                is_router: false,
                online: true,
                always_on: false,
                lan_subnets: vec!["192.168.31.90/24".into()],
                rtt_ms: Some(2),
            },
            WolRelayPeer {
                peer_id: "p-linux".into(),
                name: "Server".into(),
                os: "linux".into(),
                is_router: false,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.10/24".into()],
                rtt_ms: Some(5),
            },
            WolRelayPeer {
                peer_id: "p-router".into(),
                name: "OpenWrt".into(),
                os: "linux".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["192.168.31.1/24".into()],
                rtt_ms: Some(8),
            },
            WolRelayPeer {
                peer_id: "p-cgnat-only".into(),
                name: "RemoteRouter".into(),
                os: "linux".into(),
                is_router: true,
                online: true,
                always_on: true,
                lan_subnets: vec!["100.64.0.1/10".into(), "192.168.50.1/24".into()],
                rtt_ms: Some(1),
            },
        ];
        let ranked = select_wol_relay_peers(&target_subnets, &peers);
        let ids: Vec<&str> = ranked.iter().map(|r| r.peer_id.as_str()).collect();
        assert_eq!(ids, vec!["p-router", "p-linux", "p-win"]);
        assert_eq!(ranked[0].broadcast_addr, Ipv4Addr::new(192, 168, 31, 255));
        assert!(parse_mac_address("aa:bb:cc:dd:ee:ff").is_ok());
        assert!(parse_mac_address("00:00:00:00:00:00").is_err());
        assert!(validate_wol_port(9).is_ok());
        assert!(validate_wol_port(7).is_ok());
        assert!(validate_wol_port(80).is_err());
    }

    #[tokio::test]
    async fn wol_candidate_pagination_fetches_relays_beyond_100_agent_page_clamp() {
        use meshharbor_services::dao::base::PaginatedResult;

        // Simulate 250 agents where the only same-subnet router sits at index 175 (page 2).
        let total = 250usize;
        let target_router_idx = 175usize;
        let all_peers: Vec<WolRelayPeer> = (0..total)
            .map(|i| WolRelayPeer {
                peer_id: format!("peer-{i:03}"),
                name: if i == target_router_idx {
                    "Router-Page2".into()
                } else {
                    format!("Other-{i}")
                },
                os: "linux".into(),
                is_router: i == target_router_idx,
                online: true,
                always_on: true,
                lan_subnets: if i == target_router_idx {
                    vec!["192.168.88.1/24".into()]
                } else {
                    vec!["10.99.0.1/24".into()]
                },
                rtt_ms: Some(4),
            })
            .collect();

        let mut pages_called = Vec::new();
        let collected = collect_paginated_candidates(
            WOL_MAX_CANDIDATE_PAGES,
            WOL_CANDIDATE_PAGE_SIZE,
            |page, per_page| {
                pages_called.push(page);
                let start = ((page - 1) * per_page) as usize;
                let end = (start + per_page as usize).min(all_peers.len());
                let slice = if start < all_peers.len() {
                    all_peers[start..end].to_vec()
                } else {
                    Vec::new()
                };
                async move {
                    Ok::<_, ()>(PaginatedResult {
                        items: slice,
                        total: total as u64,
                        page,
                        per_page,
                        total_pages: 3,
                    })
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(pages_called, vec![1, 2, 3]);
        assert_eq!(collected.len(), total);
        let ranked = select_wol_relay_peers(&["192.168.88.42/24".into()], &collected);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].peer_id, "peer-175");
        assert_eq!(ranked[0].broadcast_addr, Ipv4Addr::new(192, 168, 88, 255));
    }

    #[test]
    fn cluster_dispatch_error_never_reports_cluster_routed_true() {
        assert_eq!(
            resolve_cluster_dispatch_result(Ok(true), "offline", "publish err").unwrap(),
            true
        );
        let offline = resolve_cluster_dispatch_result(Ok(false), "offline", "publish err")
            .expect_err("Ok(false) must return Conflict, never cluster_routed=true");
        assert!(matches!(offline, ApiError::Conflict(_)));

        let failed = resolve_cluster_dispatch_result(
            Err("redis connection reset".into()),
            "offline",
            "publish err",
        )
        .expect_err("Redis publish error must return ServiceUnavailable");
        assert!(matches!(failed, ApiError::ServiceUnavailable(_)));
    }
}
