// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! HTTP REST API surface for Unified Smart Mesh VPN:
//! - `GET  /api/tenant/{tenant_id}/vpn/topology`
//! - `GET  /api/tenant/{tenant_id}/vpn/profile` & `PUT /api/tenant/{tenant_id}/vpn/profile`
//! - `GET  /api/tenant/{tenant_id}/vpn/admin/nodes` & `PUT /api/tenant/{tenant_id}/vpn/admin/nodes/{node_id}`
//! - `GET  /api/tenant/{tenant_id}/vpn/admin/grants` & `PUT /api/tenant/{tenant_id}/vpn/admin/grants/{user_id}`
//! - `POST /api/tenant/{tenant_id}/vpn/admin/grants/{user_id}/reset-traffic`
//! - `GET  /api/tenant/{tenant_id}/vpn/admin/transit-policies` & `PUT /api/tenant/{tenant_id}/vpn/admin/transit-policies`
//! - `GET  /api/tenant/{tenant_id}/vpn/gateway/{agent_id}`
//! - `PUT  /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/config`
//! - `PUT  /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/exit-scope`
//! - `POST /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/probe`
//! - `GET  /api/agent/self/vpn/topology`

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use meshharbor_id::{DateTimeExt, ObjectId};
#[cfg(test)]
use meshharbor_id::now_ms_truncated;
use meshharbor_core::{ApiError, extractors::auth::AuthUser};
use meshharbor_db::models::vpn::{
    AUTO_SUBSCRIPTION_PROFILE_ID, DEFAULT_GATEWAY_DNS_PORT, DEFAULT_TEMPLATE_PRESET,
    DEFAULT_TRAFFIC_RESET_DAY, MAX_TEMPLATE_YAML_BYTES, MAX_TRANSIT_CHAIN_HOPS,
    MAX_TRANSIT_CHAIN_NAME_LEN, MAX_TRANSIT_CHAINS_PER_POLICY, NONE_TEMPLATE_PRESET,
    VpnCustomSubscriptionProfile, VpnGatewayConfig, VpnNodeCarrierUsageDoc,
    VpnTransitChainSpecDb, VpnTransitPolicy, VpnUserGrant, VpnUserProfile,
    VpnUserSubscriptionPrefs, validate_custom_rules, validate_group_selections,
    validate_ipv6_policy, validate_template_id, validate_traffic_multiplier,
    validate_traffic_reset_day, validate_vpn_protocol, validate_vpn_region,
};
use meshharbor_remote_control::error::Error as HubError;
use meshharbor_remote_control::models::{
    Agent, AgentStatus, EntryLoadSummaryWire, NodeRef, OverlayNode, VpnActivePathInfo, VpnCaps,
    VpnCarrierUsageSummary, VpnGatewayApplyState, VpnGatewayMode, VpnGatewayProbeAnswer,
    VpnIngressEndpointSpec, VpnLanFailPolicy, VpnNodeCapacity, VpnNodeRole, VpnRouteMode,
    VpnTemplatePayloadWire, VpnTemplateSummaryWire, VpnTopologyPayload, VpnTransitChainWire,
    VpnTransitMode, VpnUserProfileWire,
};
use meshharbor_services::dao::vpn::{
    VpnGatewayDesiredUpdate, VpnGrantQuotaUpdate, VpnNodeProvisionUpdate, VpnUserProfileUpdate,
    billing_period_start_ms, build_carrier_usage_summary, effective_max_concurrent_flows,
    effective_node_carrier_usage, effective_traffic_used_bytes, generate_random_32b_b64,
    next_billing_reset_ms,
};
use serde::{Deserialize, Serialize};

use crate::NetworkState;
use crate::vpn::{
    active_device_count_for_user, active_path_to_wire, apply_device_exit_scope,
    apply_state_to_wire, build_caps_map, build_display_name_map, build_topology_for_user,
    build_topology_for_user_with_template, calibrate_node_carrier_usage_coordinated,
    can_manage_vpn_gateway, clear_carrier_demotion_grace, clear_exit_demotion_grace,
    gateway_config_scope_rev, gateway_mode_to_db, gateway_mode_to_wire, get_gateway_live_telemetry,
    is_eligible_cross_tenant_vpn_user, is_remote_vpn_manageable, is_vpn_admin,
    lan_fail_policy_to_db, lan_fail_policy_to_wire, lookup_agent_personal_owner,
    node_carrier_config, node_carrier_telemetry, node_supports_chain_exit,
    node_supports_chain_intermediate, normalize_node_display_name, normalize_region_code,
    notify_vpn_sync, now_unix_ms, profile_to_wire, push_demoted_node_auth_table_cluster,
    record_carrier_demotion_grace, record_exit_demotion_grace, resolve_agent_client_region_code,
    resolve_effective_vpn_tenant, resolve_entitlement_allowed_exit_ids,
    resolve_entitlement_grant_exit_node_ids, resolve_member_vpn_admin, route_mode_to_db,
    route_mode_to_wire, should_push_gateway_config, supports_router_mix, transit_chain_to_wire,
    transit_mode_to_db, transit_mode_to_wire, vpn_caps_to_wire,
};

fn parse_oid(raw: &str, label: &str) -> Result<ObjectId, ApiError> {
    ObjectId::parse_str(raw.trim()).map_err(|_| ApiError::BadRequest(format!("Invalid {label}")))
}

fn parse_oid_list(raw: &[String], label: &str) -> Result<Vec<ObjectId>, ApiError> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let oid = parse_oid(item, label)?;
        if seen.insert(oid) {
            out.push(oid);
        }
    }
    Ok(out)
}

async fn require_vpn_admin(
    state: &NetworkState,
    tenant_id: ObjectId,
    user_id: ObjectId,
) -> Result<meshharbor_db::models::tenant::Tenant, ApiError> {
    let Some(_home) =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, user_id).await
    else {
        return Err(ApiError::Forbidden(
            "Trusted super-admin workspace is required for VPN administration".to_string(),
        ));
    };
    meshharbor_core::guards::require_member_or_active_admin(
        &state.core,
        tenant_id,
        user_id,
        true,
    )
    .await?;
    meshharbor_core::grants::require_manage(&state.core, tenant_id, user_id).await?;
    let tenant = state.tenants.find_by_id(tenant_id).await?;
    if tenant.deleted_at.is_some() || tenant.is_archived {
        return Err(ApiError::NotFound("Organization not found".to_string()));
    }
    Ok(tenant)
}

/// Authorize whether `caller` may issue, update, or reset a VPN grant (or user-scoped
/// transit policy) in `tenant_id` for `target_user_id`.
///
/// - Any VPN admin of `tenant_id` may manage grants for members of `tenant_id`.
/// - Platform admins may ALSO issue cross-tenant VPN hub grants to any active,
///   non-deleted, approved user on the platform (even if not a member of `tenant_id`).
/// - Non-platform-admin tenant admins are strictly restricted to members of their own tenant.
pub(crate) fn authorize_vpn_grant_target(
    caller_is_platform_admin: bool,
    target_is_member: bool,
    target_user: Option<&meshharbor_db::models::user::User>,
    approval_required: bool,
) -> Result<(), ApiError> {
    if target_is_member {
        return Ok(());
    }
    if !caller_is_platform_admin {
        return Err(ApiError::NotFound(
            "Target user is not a member of this organization".to_string(),
        ));
    }
    let Some(user) = target_user else {
        return Err(ApiError::NotFound("Target user not found".to_string()));
    };
    if user.deleted_at.is_some() {
        return Err(ApiError::NotFound("Target user not found".to_string()));
    }
    if !is_eligible_cross_tenant_vpn_user(user, approval_required) {
        return Err(ApiError::Forbidden(
            "Target user account must be active and approved for cross-tenant VPN grants"
                .to_string(),
        ));
    }
    Ok(())
}

fn http_request_country(
    state: &NetworkState,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> Option<String> {
    let origin = meshharbor_core::client_ip::ConnectionOrigin::capture(
        headers,
        peer,
        &state.core.settings.app.business_trusted_proxy_cidrs,
        state.core.settings.app.rate_limit_trusted_hops,
    );
    let ip = origin
        .client_ip()
        .and_then(meshharbor_core::user_analytics::canonical_public_ip)?;
    normalize_region_code(state.core.geoip.security_lookup(ip).country_code.as_deref())
}

// ── 1. User Topology & Agent Self Topology ──────────────────────────────────

/// `GET /api/tenant/{tenant_id}/vpn/topology`
pub async fn get_topology(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    meshharbor_core::client_ip::PeerAddr(peer): meshharbor_core::client_ip::PeerAddr,
    Path(tenant_id): Path<String>,
) -> Result<Response, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let client_region_code = http_request_country(&state, &headers, peer);
    let mut payload =
        build_topology_for_user(&state, tid, auth.user_id, false, true, client_region_code).await?;
    let is_trusted_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    if payload.is_admin {
        // Advisory UI hint only; every `/vpn/admin/*` route enforces `trusted_superadmin_home`.
        payload.can_manage_admin = Some(is_trusted_superadmin);
    }
    Ok((
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(payload),
    )
        .into_response())
}

/// `GET /api/agent/self/vpn/topology`
///
/// Agent-JWT-authenticated endpoint for `meshharbord` and `mobile-core` to
/// fetch/reconcile their Smart Mesh VPN topology on demand. Unconditionally
/// rejects invited/temporary devices.
pub async fn get_agent_self_topology(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    meshharbor_core::client_ip::PeerAddr(peer): meshharbor_core::client_ip::PeerAddr,
) -> Result<Json<VpnTopologyPayload>, ApiError> {
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    let invite_grant =
        meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, auth_agent.agent_id)
            .await
            .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        auth_agent.agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let node = state
        .overlay_nodes
        .find_live_by_agent(auth_agent.tenant_id, auth_agent.agent_id)
        .await?;
    let restricted =
        invite_grant.is_some() || contained || node.as_ref().is_some_and(|n| n.temporary.is_some());
    if restricted
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(auth_agent.agent_id)
            .await
            .unwrap_or(false)
    {
        return Err(ApiError::Forbidden(
            "invited/guest or externally contained (receive-only) devices are forbidden from Smart Mesh VPN"
                .to_string(),
        ));
    }

    // If this agent has a declarative router gateway config (`desired_rev > 0`),
    // resolve topology under its bound `entitlement_user_id` AND emit the
    // gateway's own selected `template_id`/`template_sha256`. When `desired_rev == 0`
    // (per-device `allowed_exit_node_ids` scope only), preserve the user's own
    // profile template preset while still applying `allowed_exit_node_ids` below.
    let gw_cfg = state
        .vpn
        .find_gateway_config(auth_agent.tenant_id, auth_agent.agent_id)
        .await?;
    let (entitlement_uid, template_override) = match gw_cfg.as_ref() {
        Some(cfg) if should_push_gateway_config(cfg) => {
            (cfg.entitlement_user_id, Some(cfg.template_preset.as_str()))
        }
        Some(cfg) => (cfg.entitlement_user_id, None),
        None => (auth_agent.agent.owner_user_id, None),
    };

    let http_cc = http_request_country(&state, &headers, peer);
    let client_region_code = resolve_agent_client_region_code(
        &state,
        auth_agent.tenant_id,
        &auth_agent.agent,
        node.as_ref(),
        http_cc.as_deref(),
    )
    .await;

    let mut payload = match build_topology_for_user_with_template(
        &state,
        auth_agent.tenant_id,
        entitlement_uid,
        false,
        false,
        client_region_code,
        template_override,
    )
    .await
    {
        Ok(topo) => topo,
        Err(ApiError::NotAMember | ApiError::NotFound(_)) => VpnTopologyPayload {
            tenant_id: auth_agent.tenant_id.to_hex(),
            user_id: entitlement_uid.to_hex(),
            is_admin: false,
            can_manage_admin: None,
            allow_direct_exit: false,
            exits: Vec::new(),
            entries: Vec::new(),
            regions: Vec::new(),
            transit_policies: Vec::new(),
            user_vpn_token: String::new(),
            credential_rev: 0,
            expires_at_ms: 0,
            profile: None,
            manageable_gateways: Vec::new(),
            usage: None,
            client_region_code: None,
            template_id: None,
            template_sha256: None,
            available_templates: Vec::new(),
            scope_rev: 0,
        },
        Err(e) => return Err(e),
    };
    if let Some(ref cfg) = gw_cfg {
        apply_device_exit_scope(&mut payload, &cfg.allowed_exit_node_ids);
        payload.scope_rev = gateway_config_scope_rev(cfg);
    }
    Ok(Json(payload))
}

/// Auto-synced Admin-Assigned subscription projection delivered to authenticated agents.
///
/// Uses the exact [`crate::vpn_subscribe::CanonicalProxyNode`] serialization from
/// `vpn_subscribe.rs` and **NEVER** distributes raw bearer subscription URLs/tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAutoSubscriptionProfileDto {
    pub subscription_id: String,
    pub label: String,
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deny_reason: Option<String>,
    pub userinfo: crate::vpn_subscribe::SubscriptionUserinfo,
    pub confirmed_ip_groups: Vec<crate::vpn_subscribe::ConfirmedExitIpGroup>,
    pub nodes: Vec<crate::vpn_subscribe::CanonicalProxyNode>,
}

/// Authoritative response returned by `GET` and `PUT /api/agent/self/vpn/subscriptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSubscriptionsSyncResponse {
    pub revision: u64,
    pub prefs_revision: u64,
    pub active_subscription_id: String,
    pub custom_subscriptions: Vec<VpnCustomSubscriptionProfile>,
    pub auto_profile: Option<AgentAutoSubscriptionProfileDto>,
}

/// Pure assembler turning DB subscription preferences + canonical subscription into the
/// agent-safe sync response (fail-closed on `!limits.allowed`, zero bearer-token leakage).
pub fn build_agent_subscriptions_response(
    tenant_vpn_revision: u64,
    prefs: VpnUserSubscriptionPrefs,
    canonical: Option<crate::vpn_subscribe::CanonicalSubscription>,
) -> AgentSubscriptionsSyncResponse {
    let prefs_revision = prefs.revision;
    let active_subscription_id = prefs
        .active_subscription_id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| AUTO_SUBSCRIPTION_PROFILE_ID.to_string());
    let sub_revision = canonical.as_ref().map(|c| c.revision).unwrap_or(0);
    let auto_profile = canonical.map(|c| {
        let allowed = c.limits.allowed;
        AgentAutoSubscriptionProfileDto {
            subscription_id: c.subscription_id,
            label: c.label,
            revision: c.revision,
            expires_at_ms: c.limits.expires_at_ms,
            allowed,
            deny_reason: c.limits.denial_reason.map(|r| r.as_str().to_string()),
            userinfo: c.userinfo,
            confirmed_ip_groups: if allowed {
                c.confirmed_ip_groups
            } else {
                Vec::new()
            },
            nodes: if allowed { c.nodes } else { Vec::new() },
        }
    });
    let revision = tenant_vpn_revision
        .saturating_add(sub_revision)
        .saturating_add(prefs_revision);
    AgentSubscriptionsSyncResponse {
        revision,
        prefs_revision,
        active_subscription_id,
        custom_subscriptions: prefs.custom_subscriptions,
        auto_profile,
    }
}

async fn authenticate_agent_for_vpn_subscriptions(
    state: &NetworkState,
    headers: &HeaderMap,
) -> Result<(ObjectId, ObjectId, Option<Vec<ObjectId>>), ApiError> {
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, headers).await?;
    let invite_grant =
        meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, auth_agent.agent_id)
            .await
            .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        auth_agent.agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let node = state
        .overlay_nodes
        .find_live_by_agent(auth_agent.tenant_id, auth_agent.agent_id)
        .await?;
    let restricted =
        invite_grant.is_some() || contained || node.as_ref().is_some_and(|n| n.temporary.is_some());
    if restricted
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(auth_agent.agent_id)
            .await
            .unwrap_or(false)
    {
        return Err(ApiError::Forbidden(
            "invited/guest or externally contained (receive-only) devices are forbidden from Smart Mesh VPN"
                .to_string(),
        ));
    }

    let gw_cfg = state
        .vpn
        .find_gateway_config(auth_agent.tenant_id, auth_agent.agent_id)
        .await?;
    let device_exit_scope = gw_cfg.as_ref().and_then(|cfg| {
        if cfg.allowed_exit_node_ids.is_empty() {
            None
        } else {
            Some(cfg.allowed_exit_node_ids.clone())
        }
    });
    let entitlement_uid = match gw_cfg.as_ref() {
        Some(cfg) => cfg.entitlement_user_id,
        None => auth_agent.agent.owner_user_id,
    };
    let effective_tid = match resolve_effective_vpn_tenant(
        state,
        auth_agent.tenant_id,
        entitlement_uid,
    )
    .await
    {
        Ok(eff) => eff.tenant_id(),
        Err(ApiError::NotAMember | ApiError::NotFound(_)) => auth_agent.tenant_id,
        Err(e) => return Err(e),
    };
    Ok((effective_tid, entitlement_uid, device_exit_scope))
}

async fn load_agent_subscriptions_response(
    state: &NetworkState,
    effective_tid: ObjectId,
    entitlement_uid: ObjectId,
    device_exit_scope: Option<&[ObjectId]>,
    prefs: VpnUserSubscriptionPrefs,
) -> Result<AgentSubscriptionsSyncResponse, ApiError> {
    let tenant_rev = state
        .vpn
        .current_tenant_vpn_revision(effective_tid)
        .await
        .unwrap_or(0);
    let canonical = match crate::vpn_matrix::find_subscription_by_user(
        &state.db,
        effective_tid,
        entitlement_uid,
    )
    .await?
    {
        Some(sub) => Some(
            crate::vpn_subscribe::load_canonical_subscription_scoped(
                state,
                &sub,
                device_exit_scope,
            )
            .await?,
        ),
        None => None,
    };
    Ok(build_agent_subscriptions_response(
        tenant_rev, prefs, canonical,
    ))
}

/// `GET /api/agent/self/vpn/subscriptions`
///
/// Agent-JWT-authenticated endpoint returning the user's authoritative custom
/// subscription profiles and canonical Admin-Assigned subscription nodes (reusing
/// `vpn_subscribe::load_canonical_subscription`, never exposing raw bearer token URLs).
pub async fn get_agent_self_subscriptions(
    State(state): State<NetworkState>,
    headers: HeaderMap,
) -> Result<Json<AgentSubscriptionsSyncResponse>, ApiError> {
    let (effective_tid, entitlement_uid, device_exit_scope) =
        authenticate_agent_for_vpn_subscriptions(&state, &headers).await?;
    let prefs =
        crate::vpn_matrix::load_user_subscription_prefs(&state.db, effective_tid, entitlement_uid)
            .await?;
    let resp = load_agent_subscriptions_response(
        &state,
        effective_tid,
        entitlement_uid,
        device_exit_scope.as_deref(),
        prefs,
    )
    .await?;
    Ok(Json(resp))
}

/// `PUT /api/agent/self/vpn/subscriptions`
///
/// Agent-JWT-authenticated update for `active_subscription_id` and `custom_subscriptions`
/// with strict schema validation (HTTP 400 on missing/malformed fields), optimistic
/// `expected_revision` fencing (HTTP 409 on mismatch), live connected-agent sync
/// notification, and authoritative updated response.
pub async fn put_agent_self_subscriptions(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Json(raw): Json<serde_json::Value>,
) -> Result<Json<AgentSubscriptionsSyncResponse>, ApiError> {
    let body = crate::vpn_matrix::parse_put_profile_subscriptions_body(raw)?;
    let (effective_tid, entitlement_uid, device_exit_scope) =
        authenticate_agent_for_vpn_subscriptions(&state, &headers).await?;
    let saved_prefs = crate::vpn_matrix::save_user_subscription_prefs(
        &state.db,
        effective_tid,
        entitlement_uid,
        &body,
    )
    .await?;
    let _ = state.vpn.bump_tenant_vpn_revision(effective_tid).await;
    notify_vpn_sync(
        &state,
        effective_tid,
        "topology",
        Some(&[entitlement_uid]),
        None,
    )
    .await;
    let resp = load_agent_subscriptions_response(
        &state,
        effective_tid,
        entitlement_uid,
        device_exit_scope.as_deref(),
        saved_prefs,
    )
    .await?;
    Ok(Json(resp))
}

// ── 2. User VPN Routing Profile ─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutVpnProfileRequest {
    #[serde(default)]
    pub route_mode: VpnRouteMode,
    #[serde(default = "default_preset_str")]
    pub template_preset: String,
    /// `Some({})` authoritatively clears saved group selections; `None` (omitted) preserves existing.
    #[serde(default)]
    pub group_selections: Option<BTreeMap<String, String>>,
    /// `Some([])` authoritatively clears saved custom rules; `None` (omitted) preserves existing.
    #[serde(default)]
    pub custom_rules: Option<Vec<String>>,
    #[serde(default)]
    pub adblock_enabled: bool,
    #[serde(default = "default_true")]
    pub cn_bypass: bool,
    #[serde(default = "default_ipv6_str")]
    pub ipv6_policy: String,
    #[serde(default)]
    pub expected_revision: Option<u64>,
}

/// Resolve authoritative `group_selections` and `custom_rules` for profile/gateway updates:
/// - Explicit `Some(empty)` (`{}` / `[]`) clears the persisted collection authoritatively.
/// - Omitted `None` preserves the previously persisted collection (or defaults to empty).
fn resolve_profile_collections(
    req_group_selections: Option<&BTreeMap<String, String>>,
    req_custom_rules: Option<&[String]>,
    existing_group_selections: Option<&BTreeMap<String, String>>,
    existing_custom_rules: Option<&[String]>,
) -> Result<(BTreeMap<String, String>, Vec<String>), ApiError> {
    let group_selections = match req_group_selections {
        Some(raw) => validate_group_selections(raw).map_err(ApiError::Validation)?,
        None => existing_group_selections.cloned().unwrap_or_default(),
    };
    let custom_rules = match req_custom_rules {
        Some(raw) => validate_custom_rules(raw).map_err(ApiError::Validation)?,
        None => existing_custom_rules
            .map(<[String]>::to_vec)
            .unwrap_or_default(),
    };
    Ok((group_selections, custom_rules))
}

fn default_preset_str() -> String {
    DEFAULT_TEMPLATE_PRESET.to_string()
}

fn default_ipv6_str() -> String {
    meshharbor_db::models::vpn::DEFAULT_IPV6_POLICY.to_string()
}

fn default_true() -> bool {
    true
}

fn default_dns_port() -> u16 {
    DEFAULT_GATEWAY_DNS_PORT
}

#[derive(Debug, Deserialize, Default)]
pub struct VpnProfileScopeQuery {
    #[serde(default)]
    pub user_id: Option<String>,
}

async fn resolve_vpn_profile_target_user(
    state: &NetworkState,
    auth_user_id: ObjectId,
    requested: Option<&str>,
) -> Result<ObjectId, ApiError> {
    let Some(raw) = requested.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(auth_user_id);
    };
    let target = parse_oid(raw, "user_id")?;
    if target == auth_user_id {
        return Ok(auth_user_id);
    }
    if meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth_user_id)
        .await
        .is_none()
    {
        return Err(ApiError::Forbidden(
            "Only a trusted-workspace super-admin may view or edit another user's VPN profile"
                .to_string(),
        ));
    }
    Ok(target)
}

/// `GET /api/tenant/{tenant_id}/vpn/profile`
pub async fn get_profile(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(query): Query<VpnProfileScopeQuery>,
) -> Result<Json<VpnUserProfileWire>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _ = resolve_member_vpn_admin(&state, tid, auth.user_id).await?;
    let target_uid =
        resolve_vpn_profile_target_user(&state, auth.user_id, query.user_id.as_deref()).await?;
    let effective_tid = resolve_effective_vpn_tenant(&state, tid, target_uid)
        .await?
        .tenant_id();
    let profile = state
        .vpn
        .find_profile(effective_tid, target_uid)
        .await?
        .unwrap_or_else(|| VpnUserProfile::default_for(effective_tid, target_uid));
    Ok(Json(profile_to_wire(&profile)))
}

/// `PUT /api/tenant/{tenant_id}/vpn/profile`
pub async fn put_profile(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(query): Query<VpnProfileScopeQuery>,
    Json(body): Json<PutVpnProfileRequest>,
) -> Result<Json<VpnUserProfileWire>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _ = resolve_member_vpn_admin(&state, tid, auth.user_id).await?;
    let target_uid =
        resolve_vpn_profile_target_user(&state, auth.user_id, query.user_id.as_deref()).await?;
    let effective_tid = resolve_effective_vpn_tenant(&state, tid, target_uid)
        .await?
        .tenant_id();

    let template_preset =
        resolve_allowed_template_preset(&state, effective_tid, &body.template_preset).await?;
    let ipv6_policy = validate_ipv6_policy(&body.ipv6_policy).map_err(ApiError::Validation)?;
    let existing = if body.group_selections.is_none() || body.custom_rules.is_none() {
        state.vpn.find_profile(effective_tid, target_uid).await?
    } else {
        None
    };
    let (group_selections, custom_rules) = resolve_profile_collections(
        body.group_selections.as_ref(),
        body.custom_rules.as_deref(),
        existing.as_ref().map(|p| &p.group_selections),
        existing.as_ref().map(|p| p.custom_rules.as_slice()),
    )?;

    let saved = state
        .vpn
        .upsert_profile(
            effective_tid,
            target_uid,
            VpnUserProfileUpdate {
                route_mode: route_mode_to_db(body.route_mode),
                template_preset,
                group_selections,
                custom_rules,
                adblock_enabled: body.adblock_enabled,
                cn_bypass: body.cn_bypass,
                ipv6_policy,
                expected_revision: body.expected_revision,
            },
        )
        .await?;

    notify_vpn_sync(
        &state,
        effective_tid,
        "topology",
        Some(&[target_uid]),
        None,
    )
    .await;
    Ok(Json(profile_to_wire(&saved)))
}

// ── 3. Admin VPN Node Provisioning ──────────────────────────────────────────

fn default_traffic_multiplier() -> f64 {
    1.0
}

fn default_traffic_reset_day_route() -> u8 {
    DEFAULT_TRAFFIC_RESET_DAY
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VpnAdminNodeView {
    pub node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub overlay_ip: String,
    pub online: bool,
    pub is_exit_node: bool,
    pub vpn_role: VpnNodeRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_region_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_public_host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_flow_port: Option<u16>,
    #[serde(default)]
    pub vpn_endpoints: Vec<VpnIngressEndpointSpec>,
    #[serde(default)]
    pub enabled_protocols: Vec<String>,
    #[serde(default)]
    pub has_reality_key: bool,
    #[serde(default)]
    pub has_ss2022_psk: bool,
    #[serde(default)]
    pub has_hysteria2_obfs: bool,
    #[serde(default = "default_traffic_multiplier")]
    pub vpn_traffic_multiplier: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_caps: Option<VpnCaps>,
    #[serde(default)]
    pub carrier_config: VpnNodeCapacity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier_usage: Option<VpnCarrierUsageSummary>,
}

#[derive(Debug, Serialize)]
pub struct VpnAdminNodeListResponse {
    pub nodes: Vec<VpnAdminNodeView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAdminVpnNodeRequest {
    pub vpn_role: VpnNodeRole,
    #[serde(default)]
    pub vpn_region: Option<String>,
    #[serde(default)]
    pub vpn_region_label: Option<String>,
    #[serde(default)]
    pub vpn_public_host: Option<String>,
    #[serde(default)]
    pub vpn_flow_port: Option<u16>,
    #[serde(default)]
    pub enabled_protocols: Option<Vec<String>>,
    #[serde(default)]
    pub vpn_endpoints: Option<Vec<VpnIngressEndpointSpec>>,
    /// Optional explicit private secrets (write-only; never echoed back on GET/PUT).
    #[serde(default)]
    pub reality_private_key: Option<String>,
    #[serde(default)]
    pub ss2022_server_psk: Option<String>,
    #[serde(default)]
    pub hysteria2_obfs_password: Option<String>,
    /// Per-node Xboard traffic billing multiplier (`0.0..=100.0`; `None` preserves existing).
    #[serde(default)]
    pub vpn_traffic_multiplier: Option<f64>,
    /// Optional per-node carrier traffic quota, capacity & smart-scheduling policy
    /// (`None` preserves existing `carrier_config`).
    #[serde(default)]
    pub carrier_config: Option<VpnNodeCapacity>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalibrateVpnNodeQuotaRequest {
    #[serde(default)]
    pub used_bytes_billed: Option<u64>,
    #[serde(default)]
    pub reset: Option<bool>,
}

fn node_to_admin_view(
    node: &OverlayNode,
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
    display_names_by_agent: &HashMap<ObjectId, String>,
    usage_by_node: &HashMap<ObjectId, VpnNodeCarrierUsageDoc>,
    now_ms: i64,
) -> VpnAdminNodeView {
    let agent_id = match node.node_ref {
        NodeRef::Agent { agent_id } => Some(agent_id),
        NodeRef::TunnelClient { .. } => None,
    };
    let display_name = normalize_node_display_name(
        agent_id.and_then(|aid| display_names_by_agent.get(&aid).map(String::as_str)),
        &node.name,
    );
    let secret = node.vpn_node_secret_config.as_ref();
    let carrier_config = node_carrier_config(node);
    let cur_period_start = billing_period_start_ms(now_ms, carrier_config.quota_reset_day);
    let (dirty_tx, dirty_rx) = node
        .id
        .map(|nid| {
            node_carrier_telemetry().dirty_deltas_for_period(node.tenant_id, nid, cur_period_start)
        })
        .unwrap_or((0, 0));
    let usage_doc = node.id.and_then(|nid| usage_by_node.get(&nid));
    let eff = effective_node_carrier_usage(
        usage_doc,
        dirty_tx,
        dirty_rx,
        carrier_config.billing_mode,
        carrier_config.quota_reset_day,
        now_ms,
    );
    let carrier_usage = Some(build_carrier_usage_summary(&carrier_config, eff, now_ms));

    VpnAdminNodeView {
        node_id: node.id.map(|id| id.to_hex()).unwrap_or_default(),
        agent_id: agent_id.map(|id| id.to_hex()),
        name: node.name.clone(),
        display_name,
        overlay_ip: node.overlay_ip.clone(),
        online: matches!(node.status, AgentStatus::Online),
        is_exit_node: node.is_exit_node,
        vpn_role: node.vpn_role,
        vpn_region: node.vpn_region.clone(),
        vpn_region_label: node.vpn_region_label.clone(),
        vpn_public_host: node.vpn_public_host.clone(),
        vpn_flow_port: node.vpn_flow_port,
        vpn_endpoints: node.vpn_endpoints.clone(),
        enabled_protocols: secret
            .map(|s| s.enabled_protocols.clone())
            .unwrap_or_default(),
        has_reality_key: secret
            .and_then(|s| s.reality_private_key.as_deref())
            .is_some_and(|v| !v.is_empty()),
        has_ss2022_psk: secret
            .and_then(|s| s.ss2022_server_psk.as_deref())
            .is_some_and(|v| !v.is_empty()),
        has_hysteria2_obfs: secret
            .and_then(|s| s.hysteria2_obfs_password.as_deref())
            .is_some_and(|v| !v.is_empty()),
        vpn_traffic_multiplier: if node.vpn_traffic_multiplier.is_finite() {
            node.vpn_traffic_multiplier.clamp(0.0, 100.0)
        } else {
            1.0
        },
        vpn_caps: agent_id.and_then(|aid| caps_by_agent.get(&aid).cloned()),
        carrier_config,
        carrier_usage,
    }
}

async fn load_single_node_agent_maps(
    state: &NetworkState,
    tenant_id: ObjectId,
    node: &OverlayNode,
) -> (HashMap<ObjectId, VpnCaps>, HashMap<ObjectId, String>) {
    let mut caps_by_agent = HashMap::new();
    let mut display_names_by_agent = HashMap::new();
    if let NodeRef::Agent { agent_id } = node.node_ref {
        let agent = state
            .fleet
            .agents
            .find_live_in_tenant(tenant_id, agent_id)
            .await
            .ok();
        if let Some(c) = state
            .fleet
            .rc_hub
            .agent_vpn_caps(agent_id)
            .or_else(|| agent.as_ref().and_then(|a| a.capabilities.vpn.clone()))
        {
            caps_by_agent.insert(agent_id, c);
        }
        if let Some(dn) = agent.and_then(|a| a.display_name) {
            let trimmed = dn.trim();
            if !trimmed.is_empty() {
                display_names_by_agent.insert(agent_id, trimmed.to_string());
            }
        }
    }
    (caps_by_agent, display_names_by_agent)
}

#[derive(Debug, Deserialize, Default)]
pub struct AdminNodesQuery {
    #[serde(default)]
    pub scope: Option<String>,
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/nodes`
pub async fn list_admin_nodes(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Query(query): Query<AdminNodesQuery>,
) -> Result<Json<VpnAdminNodeListResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _tenant = require_vpn_admin(&state, tid, auth.user_id).await?;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let scope_all = query
        .scope
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| s.eq_ignore_ascii_case("all"));
    if scope_all && !is_superadmin {
        return Err(ApiError::Forbidden(
            "scope=all requires trusted-workspace super-admin".to_string(),
        ));
    }

    let nodes = if scope_all {
        state.vpn.list_live_nodes_all_active_tenants().await?
    } else {
        state.vpn.list_live_nodes_for_tenant(tid).await?
    };
    let mut usage_by_node: HashMap<ObjectId, VpnNodeCarrierUsageDoc> = HashMap::new();
    let touched_tids: HashSet<ObjectId> = if scope_all {
        nodes.iter().map(|n| n.tenant_id).collect()
    } else {
        HashSet::from([tid])
    };
    for t_id in &touched_tids {
        for u in state
            .vpn
            .find_all_tenant_node_usage(*t_id)
            .await
            .unwrap_or_default()
        {
            usage_by_node.insert(u.node_id, u);
        }
    }
    let agents = if scope_all {
        state
            .fleet
            .agents
            .list_all_active()
            .await
            .unwrap_or_default()
    } else {
        state
            .fleet
            .agents
            .list_all_active_for_tenant(tid)
            .await
            .unwrap_or_default()
    };
    let display_names_by_agent = build_display_name_map(&agents);
    let mut caps_by_agent = HashMap::new();
    for a in agents {
        if let Some(aid) = a.id
            && let Some(c) = state
                .fleet
                .rc_hub
                .agent_vpn_caps(aid)
                .or(a.capabilities.vpn)
        {
            caps_by_agent.insert(aid, c);
        }
    }

    let now_ms = now_unix_ms() as i64;
    let mut out = Vec::new();
    for n in &nodes {
        if !is_superadmin {
            if n.temporary.is_some() {
                continue;
            }
            if let NodeRef::Agent { agent_id } = n.node_ref
                && crate::vpn::is_agent_vpn_restricted(&state, agent_id).await
            {
                continue;
            }
        }
        out.push(node_to_admin_view(
            n,
            &caps_by_agent,
            &display_names_by_agent,
            &usage_by_node,
            now_ms,
        ));
    }
    Ok(Json(VpnAdminNodeListResponse { nodes: out }))
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/nodes/{node_id}`
pub async fn update_admin_node(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, node_id)): Path<(String, String)>,
    Json(body): Json<UpdateAdminVpnNodeRequest>,
) -> Result<Json<VpnAdminNodeView>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let nid = parse_oid(&node_id, "node_id")?;
    let _tenant = require_vpn_admin(&state, tid, auth.user_id).await?;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    let existing = match state.vpn.find_live_node_in_tenant(tid, nid).await {
        Ok(n) => n,
        Err(_) if is_superadmin => state.vpn.find_live_node_by_id(nid).await?,
        Err(e) => return Err(e.into()),
    };
    let target_tid = existing.tenant_id;
    let is_temp_or_restricted = existing.temporary.is_some()
        || match existing.node_ref {
            NodeRef::Agent { agent_id } => {
                crate::vpn::is_agent_vpn_restricted(&state, agent_id).await
            }
            NodeRef::TunnelClient { .. } => false,
        };
    if is_temp_or_restricted {
        if !is_superadmin {
            return Err(ApiError::Forbidden(
                "temporary/invited or externally contained (receive-only) nodes cannot be provisioned as VPN nodes"
                    .to_string(),
            ));
        }
        tracing::warn!(
            operator = %auth.user_id,
            node_id = %nid,
            tenant = %target_tid,
            "platform superadmin: provisioning temporary/contained/guest node as VPN node"
        );
    }

    let vpn_region = match body.vpn_region.as_deref().map(str::trim) {
        Some(r) if !r.is_empty() => Some(validate_vpn_region(r).map_err(ApiError::Validation)?),
        _ => None,
    };
    let vpn_region_label = body
        .vpn_region_label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 64 || s.chars().any(char::is_control) {
                Err(ApiError::Validation(
                    "vpn_region_label must be <= 64 chars with no control characters".to_string(),
                ))
            } else {
                Ok(s.to_string())
            }
        })
        .transpose()?;
    let vpn_public_host = body
        .vpn_public_host
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.len() > 253 || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
                Err(ApiError::Validation(
                    "vpn_public_host is invalid".to_string(),
                ))
            } else {
                Ok(s.to_string())
            }
        })
        .transpose()?;
    if body.vpn_flow_port == Some(0) {
        return Err(ApiError::Validation(
            "vpn_flow_port must be between 1 and 65535".to_string(),
        ));
    }

    let mut validated_endpoints = None;
    if let Some(eps) = body.vpn_endpoints {
        let mut out = Vec::with_capacity(eps.len());
        for mut ep in eps {
            ep.protocol = validate_vpn_protocol(&ep.protocol).map_err(ApiError::Validation)?;
            if ep.port == 0 {
                return Err(ApiError::Validation(
                    "endpoint port must be between 1 and 65535".to_string(),
                ));
            }
            out.push(ep);
        }
        validated_endpoints = Some(out);
    }

    let mut secret_cfg = existing.vpn_node_secret_config.clone().unwrap_or_default();
    if let Some(protos) = body.enabled_protocols {
        let mut normalized = Vec::with_capacity(protos.len());
        let mut seen = HashSet::new();
        for p in protos {
            let clean = validate_vpn_protocol(&p).map_err(ApiError::Validation)?;
            if seen.insert(clean.clone()) {
                normalized.push(clean);
            }
        }
        secret_cfg.enabled_protocols = normalized;
    }
    if let Some(key) = body.reality_private_key {
        let trimmed = key.trim();
        secret_cfg.reality_private_key = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    if let Some(psk) = body.ss2022_server_psk {
        let trimmed = psk.trim();
        secret_cfg.ss2022_server_psk = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    if let Some(obfs) = body.hysteria2_obfs_password {
        let trimmed = obfs.trim();
        secret_cfg.hysteria2_obfs_password = (!trimmed.is_empty()).then(|| trimmed.to_string());
    }
    // Auto-provision a 32-byte SS2022 server PSK when SS2022 is enabled and none exists yet.
    if secret_cfg.enabled_protocols.iter().any(|p| p == "ss2022")
        && secret_cfg.ss2022_server_psk.is_none()
    {
        secret_cfg.ss2022_server_psk = Some(generate_random_32b_b64());
    }
    if let Some(raw_carrier) = body.carrier_config {
        let validated_carrier = raw_carrier
            .normalize_and_validate()
            .map_err(ApiError::Validation)?;
        node_carrier_telemetry().update_node_capacity_hint(tid, nid, &validated_carrier);
        secret_cfg.carrier_config = Some(validated_carrier);
    }

    let vpn_traffic_multiplier = body
        .vpn_traffic_multiplier
        .map(|m| validate_traffic_multiplier(m).map_err(ApiError::Validation))
        .transpose()?;

    let demoted_from_exit = existing.vpn_role.is_exit() && !body.vpn_role.is_exit();
    let demoted_to_none = existing.vpn_role.is_active() && !body.vpn_role.is_active();
    let role_lost_capability = demoted_from_exit
        || (existing.vpn_role.is_entry() && !body.vpn_role.is_entry());

    // Record pre-demotion Exit billing multiplier & carrier demotion grace BEFORE persisting
    // the role change so any in-flight or final flush settles cleanly within the 120 s window.
    let demote_now_ms = now_unix_ms() as i64;
    if demoted_from_exit {
        record_exit_demotion_grace(nid, existing.vpn_traffic_multiplier, demote_now_ms);
    }
    if demoted_to_none {
        record_carrier_demotion_grace(nid, demote_now_ms);
    }

    let updated = state
        .vpn
        .update_node_vpn_config_with_opts(
            target_tid,
            nid,
            VpnNodeProvisionUpdate {
                vpn_role: body.vpn_role,
                vpn_region,
                vpn_region_label,
                vpn_public_host,
                vpn_flow_port: body.vpn_flow_port,
                vpn_endpoints: validated_endpoints,
                vpn_node_secret_config: Some(secret_cfg),
                vpn_traffic_multiplier,
            },
            is_superadmin,
        )
        .await?;

    if body.vpn_role.is_exit() {
        clear_exit_demotion_grace(nid);
    }
    if body.vpn_role.is_active() {
        clear_carrier_demotion_grace(nid);
    }

    let _ = state.overlay_networks.get_or_create(target_tid).await?;
    if role_lost_capability {
        let _ = state.vpn.bump_grants_referencing_node(target_tid, nid).await?;
    }
    let new_rev = state.vpn.bump_tenant_vpn_revision(target_tid).await?;

    // P1-12: when an Entry/Exit/Both node is demoted to `None`, explicitly push
    // a revisioned empty `VpnNodeAuthTable` (`role = None`) to that node (across
    // all pods) so it immediately triggers `stop_all()` + final Exit usage flush!
    if demoted_to_none
        && let NodeRef::Agent { agent_id } = updated.node_ref
    {
        push_demoted_node_auth_table_cluster(&state, target_tid, nid, agent_id, new_rev).await;
    }

    notify_vpn_sync(&state, target_tid, "all", None, None).await;

    let (caps_by_agent, display_names_by_agent) =
        load_single_node_agent_maps(&state, target_tid, &updated).await;
    let mut usage_by_node = HashMap::new();
    if let Ok(Some(doc)) = state.vpn.find_node_usage(target_tid, nid).await {
        usage_by_node.insert(nid, doc);
    }
    Ok(Json(node_to_admin_view(
        &updated,
        &caps_by_agent,
        &display_names_by_agent,
        &usage_by_node,
        now_unix_ms() as i64,
    )))
}

/// `POST /api/tenant/{tenant_id}/vpn/admin/nodes/{node_id}/calibrate-quota`
///
/// Admin-only carrier usage calibration or reset for one Entry/Exit VPS node:
/// - `{ reset: true }` zeroes current-period `used_tx_bytes`, `used_rx_bytes`,
///   `calibrated_offset_bytes`, and `used_bytes_billed`.
/// - `{ used_bytes_billed: <target> }` sets `calibrated_offset_bytes = target - raw_billed`
///   so `used_bytes_billed == target` immediately.
///
/// Flushes/clears pending pod-local dirty deltas cleanly and triggers immediate
/// `notify_vpn_sync(..., "all", ...)` so both the VPS and clients converge immediately.
pub async fn calibrate_admin_node_quota(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, node_id)): Path<(String, String)>,
    Json(body): Json<CalibrateVpnNodeQuotaRequest>,
) -> Result<Json<VpnAdminNodeView>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_id = parse_oid(&node_id, "node_id")?;
    let _tenant = require_vpn_admin(&state, tid, auth.user_id).await?;

    let reset = body.reset.unwrap_or(false);
    if !reset && body.used_bytes_billed.is_none() {
        return Err(ApiError::Validation(
            "either reset=true or used_bytes_billed must be provided".to_string(),
        ));
    }
    if let Some(target) = body.used_bytes_billed
        && target > i64::MAX as u64
    {
        return Err(ApiError::Validation(
            "used_bytes_billed exceeds maximum supported value".to_string(),
        ));
    }

    let node = match state.vpn.find_live_node_in_tenant(tid, target_id).await {
        Ok(n) => n,
        Err(meshharbor_services::dao::base::DaoError::NotFound) => state
            .overlay_nodes
            .find_live_by_agent(tid, target_id)
            .await?
            .ok_or_else(|| ApiError::NotFound("VPN node not found".to_string()))?,
        Err(e) => return Err(e.into()),
    };
    let nid = node
        .id
        .ok_or_else(|| ApiError::NotFound("VPN node not found".to_string()))?;

    if node.temporary.is_some() {
        return Err(ApiError::Forbidden(
            "temporary/invited nodes cannot be calibrated as VPN nodes".to_string(),
        ));
    }
    if let NodeRef::Agent { agent_id } = node.node_ref
        && crate::vpn::is_agent_vpn_restricted(&state, agent_id).await
    {
        return Err(ApiError::Forbidden(
            "temporary/invited or externally contained (receive-only) nodes cannot be calibrated as VPN nodes"
                .to_string(),
        ));
    }

    let capacity = node_carrier_config(&node);
    // Serialized per-node calibration/reset: coordinates with concurrent PG flushes and
    // preserves any carrier usage deltas arriving during the DB calibration transaction.
    let (saved_usage, now_ms) = calibrate_node_carrier_usage_coordinated(
        &state,
        tid,
        nid,
        body.used_bytes_billed,
        reset,
        &capacity,
    )
    .await?;

    notify_vpn_sync(&state, tid, "all", None, None).await;

    let (caps_by_agent, display_names_by_agent) =
        load_single_node_agent_maps(&state, tid, &node).await;
    let mut usage_by_node = HashMap::new();
    usage_by_node.insert(nid, saved_usage);
    Ok(Json(node_to_admin_view(
        &node,
        &caps_by_agent,
        &display_names_by_agent,
        &usage_by_node,
        now_ms,
    )))
}

// ── 4. Admin Dual-Dimension Grants & Xboard Quotas ─────────────────────────

#[derive(Debug, Serialize, Deserialize)]
pub struct VpnAdminMemberGrantView {
    pub user_id: String,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub email: String,
    pub is_admin: bool,
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<String>,
    #[serde(default)]
    pub allowed_entry_node_ids: Vec<String>,
    #[serde(default)]
    pub allow_direct_exit: bool,
    #[serde(default)]
    pub credential_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_limit_mbps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_quota_bytes: Option<u64>,
    #[serde(default)]
    pub traffic_used_bytes: u64,
    #[serde(default = "default_traffic_reset_day_route")]
    pub traffic_reset_day: u8,
    #[serde(default)]
    pub traffic_period_start_ms: i64,
    #[serde(default)]
    pub next_reset_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_limit: Option<u32>,
    #[serde(default)]
    pub active_devices: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrent_flows: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_max_concurrent_flows: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub quota_exceeded: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct VpnAdminGrantListResponse {
    pub members: Vec<VpnAdminMemberGrantView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateAdminVpnGrantRequest {
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<String>,
    #[serde(default)]
    pub allowed_entry_node_ids: Vec<String>,
    #[serde(default)]
    pub allow_direct_exit: bool,
    #[serde(default)]
    pub speed_limit_mbps: Option<u32>,
    #[serde(default)]
    pub traffic_quota_bytes: Option<u64>,
    #[serde(default)]
    pub traffic_reset_day: Option<u8>,
    #[serde(default)]
    pub device_limit: Option<u32>,
    #[serde(default)]
    pub max_concurrent_flows: Option<u32>,
    #[serde(default)]
    pub expires_at_ms: Option<i64>,
    #[serde(default)]
    pub suspended: bool,
}

fn build_admin_member_grant_view(
    tenant_id: ObjectId,
    uid: ObjectId,
    user: Option<&meshharbor_db::models::user::User>,
    is_admin: bool,
    grant: Option<&VpnUserGrant>,
    now_ms: i64,
) -> VpnAdminMemberGrantView {
    let reset_day = grant
        .map(|g| g.traffic_reset_day.clamp(1, 28))
        .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY);
    let eff_used = grant
        .map(|g| effective_traffic_used_bytes(g, now_ms))
        .unwrap_or(0);
    let quota = grant.and_then(|g| g.traffic_quota_bytes);
    let quota_exceeded = quota.is_some_and(|q| eff_used >= q);
    let period_start = grant
        .map(|g| g.traffic_period_start_ms)
        .filter(|&v| v > 0)
        .unwrap_or_else(|| billing_period_start_ms(now_ms, reset_day));

    VpnAdminMemberGrantView {
        user_id: uid.to_hex(),
        username: user.map(|x| x.username.clone()).unwrap_or_default(),
        display_name: user.map(|x| x.display_name.clone()),
        email: user.map(|x| x.email.clone()).unwrap_or_default(),
        is_admin,
        allowed_exit_node_ids: grant
            .map(|x| x.allowed_exit_node_ids.iter().map(|id| id.to_hex()).collect())
            .unwrap_or_default(),
        allowed_entry_node_ids: grant
            .map(|x| {
                x.allowed_entry_node_ids
                    .iter()
                    .map(|id| id.to_hex())
                    .collect()
            })
            .unwrap_or_default(),
        allow_direct_exit: if is_admin {
            true
        } else {
            grant.is_some_and(|x| x.allow_direct_exit)
        },
        credential_rev: grant.map(|x| x.credential_rev).unwrap_or(0),
        speed_limit_mbps: grant.and_then(|x| x.speed_limit_mbps),
        traffic_quota_bytes: quota,
        traffic_used_bytes: eff_used,
        traffic_reset_day: reset_day,
        traffic_period_start_ms: period_start,
        next_reset_at_ms: next_billing_reset_ms(now_ms, reset_day),
        device_limit: grant.and_then(|x| x.device_limit),
        active_devices: active_device_count_for_user(tenant_id, uid, now_ms),
        // Preserve the stored flow setting (`Some(0)` = explicit unlimited,
        // `None` = role default) separately from the enforced effective cap so
        // admin grant round-trips never fold `Some(0)` into `None` (256 cap).
        max_concurrent_flows: grant.and_then(|x| x.max_concurrent_flows),
        effective_max_concurrent_flows: effective_max_concurrent_flows(is_admin, grant),
        expires_at_ms: grant.and_then(|x| x.expires_at_ms),
        suspended: grant.is_some_and(|x| x.suspended),
        quota_exceeded,
        updated_at: grant.map(|x| x.updated_at.to_rfc3339_utc()),
    }
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/grants`
pub async fn list_admin_grants(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<VpnAdminGrantListResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let tenant = require_vpn_admin(&state, tid, auth.user_id).await?;
    let caller_is_padmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    let mut member_ids: Vec<ObjectId> = state.tenants.member_user_ids(tid).await?;
    if !member_ids.contains(&tenant.owner_id) {
        member_ids.push(tenant.owner_id);
    }
    member_ids.sort();
    member_ids.dedup();
    let member_set: HashSet<ObjectId> = member_ids.iter().copied().collect();

    let grants = state.vpn.list_grants(tid).await?;
    let mut cross_tenant_grant_ids: Vec<ObjectId> = if caller_is_padmin {
        grants
            .iter()
            .map(|g| g.user_id)
            .filter(|uid| !member_set.contains(uid))
            .collect()
    } else {
        Vec::new()
    };
    cross_tenant_grant_ids.sort();
    cross_tenant_grant_ids.dedup();
    let cross_grant_set: HashSet<ObjectId> = cross_tenant_grant_ids.iter().copied().collect();

    let mut user_by_id: HashMap<ObjectId, meshharbor_db::models::user::User> = HashMap::new();
    let mut extra_platform_uids: Vec<ObjectId> = Vec::new();
    if caller_is_padmin {
        let approval_required = state.core.settings.auth.account_approval.enabled;
        let platform_users = state
            .users
            .list_active_approved(approval_required)
            .await
            .unwrap_or_default();
        for u in platform_users {
            if let Some(uid) = u.id {
                if !member_set.contains(&uid) && !cross_grant_set.contains(&uid) {
                    extra_platform_uids.push(uid);
                }
                user_by_id.insert(uid, u);
            }
        }
        extra_platform_uids.sort();
        extra_platform_uids.dedup();
    }

    let missing_uids: Vec<ObjectId> = member_ids
        .iter()
        .chain(cross_tenant_grant_ids.iter())
        .copied()
        .filter(|uid| !user_by_id.contains_key(uid))
        .collect();
    if !missing_uids.is_empty() {
        let fetched = state.users.find_by_ids(&missing_uids).await?;
        for u in fetched {
            if let Some(uid) = u.id {
                user_by_id.insert(uid, u);
            }
        }
    }

    let grant_by_uid: HashMap<ObjectId, VpnUserGrant> =
        grants.into_iter().map(|g| (g.user_id, g)).collect();
    let now_ms = now_unix_ms() as i64;

    let total_len = member_ids.len() + cross_tenant_grant_ids.len() + extra_platform_uids.len();
    let mut out = Vec::with_capacity(total_len);
    for uid in member_ids
        .into_iter()
        .chain(cross_tenant_grant_ids)
        .chain(extra_platform_uids)
    {
        let is_admin = if member_set.contains(&uid) {
            let perms = state
                .tenants
                .get_member_permissions(tid, uid)
                .await
                .unwrap_or(0);
            is_vpn_admin(tenant.owner_id, uid, perms)
        } else {
            false
        };
        out.push(build_admin_member_grant_view(
            tid,
            uid,
            user_by_id.get(&uid),
            is_admin,
            grant_by_uid.get(&uid),
            now_ms,
        ));
    }

    Ok(Json(VpnAdminGrantListResponse { members: out }))
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/grants/{user_id}`
pub async fn update_admin_grant(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, user_id)): Path<(String, String)>,
    Json(body): Json<UpdateAdminVpnGrantRequest>,
) -> Result<Json<VpnAdminMemberGrantView>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_uid = parse_oid(&user_id, "user_id")?;
    let tenant = require_vpn_admin(&state, tid, auth.user_id).await?;

    let is_member = target_uid == tenant.owner_id
        || state.tenants.is_member(tid, target_uid).await?;
    let caller_is_padmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let preloaded_user = if !is_member && caller_is_padmin {
        state.users.find_by_id(target_uid).await.ok()
    } else {
        None
    };
    authorize_vpn_grant_target(
        caller_is_padmin,
        is_member,
        preloaded_user.as_ref(),
        state.core.settings.auth.account_approval.enabled,
    )?;

    let exit_ids = parse_oid_list(&body.allowed_exit_node_ids, "allowed_exit_node_ids")?;
    let entry_ids = parse_oid_list(&body.allowed_entry_node_ids, "allowed_entry_node_ids")?;

    // Verify all referenced nodes belong to this tenant and are live, non-temporary, and uncontained
    // (trusted-workspace super-admin may also reference superadmin-provisioned contained/guest nodes).
    let live_nodes = state.vpn.list_live_nodes_for_tenant(tid).await?;
    let restricted_agents = if caller_is_padmin {
        HashSet::new()
    } else {
        crate::vpn::collect_temporary_agent_ids(&state, tid, &live_nodes).await
    };
    let valid_nodes: HashSet<ObjectId> = live_nodes
        .iter()
        .filter(|n| caller_is_padmin || !crate::vpn::is_node_temporary(n, &restricted_agents))
        .filter_map(|n| n.id)
        .collect();
    for nid in exit_ids.iter().chain(entry_ids.iter()) {
        if !valid_nodes.contains(nid) {
            return Err(ApiError::Validation(format!(
                "Node {} is not an active permanent node in this organization",
                nid.to_hex()
            )));
        }
    }

    let existing = state.vpn.find_grant(tid, target_uid).await?;
    let traffic_reset_day = match body.traffic_reset_day {
        Some(day) => validate_traffic_reset_day(day).map_err(ApiError::Validation)?,
        None => existing
            .as_ref()
            .map(|g| g.traffic_reset_day.clamp(1, 28))
            .unwrap_or(DEFAULT_TRAFFIC_RESET_DAY),
    };
    if let Some(q) = body.traffic_quota_bytes
        && q > i64::MAX as u64
    {
        return Err(ApiError::Validation(
            "traffic_quota_bytes exceeds maximum supported value".to_string(),
        ));
    }

    let saved = state
        .vpn
        .upsert_grant_with_quotas(
            tid,
            target_uid,
            exit_ids,
            entry_ids,
            body.allow_direct_exit,
            VpnGrantQuotaUpdate {
                speed_limit_mbps: body.speed_limit_mbps.filter(|&v| v > 0),
                traffic_quota_bytes: body.traffic_quota_bytes.filter(|&v| v > 0),
                traffic_reset_day,
                device_limit: body.device_limit.filter(|&v| v > 0),
                max_concurrent_flows: body.max_concurrent_flows,
                expires_at_ms: body.expires_at_ms.filter(|&v| v > 0),
                suspended: body.suspended,
            },
            auth.user_id,
        )
        .await?;

    let _ = state.overlay_networks.get_or_create(tid).await?;
    let _ = state.vpn.bump_tenant_vpn_revision(tid).await?;

    // Immediately push updated VpnNodeAuthTable (revoking prior credential_rev),
    // updated VpnTopology to target user's agents & bound router gateways (including
    // cross-tenant personal-tenant agents), and publish cross-pod Redis `vpn_sync`!
    notify_vpn_sync(&state, tid, "all", Some(&[target_uid]), None).await;

    let target_is_admin = if is_member {
        let perms = state
            .tenants
            .get_member_permissions(tid, target_uid)
            .await
            .unwrap_or(0);
        is_vpn_admin(tenant.owner_id, target_uid, perms)
    } else {
        false
    };
    let user = match preloaded_user {
        Some(u) => Some(u),
        None => state.users.find_by_id(target_uid).await.ok(),
    };
    let now_ms = now_unix_ms() as i64;

    Ok(Json(build_admin_member_grant_view(
        tid,
        target_uid,
        user.as_ref(),
        target_is_admin,
        Some(&saved),
        now_ms,
    )))
}

/// `POST /api/tenant/{tenant_id}/vpn/admin/grants/{user_id}/reset-traffic`
///
/// Immediately zeroes `traffic_used_bytes`, aligns `traffic_period_start_ms`,
/// lifts `quota_exceeded`, and refans updated `VpnNodeAuthTable` & `VpnTopology`
/// across pods.
pub async fn reset_admin_grant_traffic(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, user_id)): Path<(String, String)>,
) -> Result<Json<VpnAdminMemberGrantView>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let target_uid = parse_oid(&user_id, "user_id")?;
    let tenant = require_vpn_admin(&state, tid, auth.user_id).await?;

    let is_member = target_uid == tenant.owner_id
        || state.tenants.is_member(tid, target_uid).await?;
    let caller_is_padmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let preloaded_user = if !is_member && caller_is_padmin {
        state.users.find_by_id(target_uid).await.ok()
    } else {
        None
    };
    authorize_vpn_grant_target(
        caller_is_padmin,
        is_member,
        preloaded_user.as_ref(),
        state.core.settings.auth.account_approval.enabled,
    )?;

    let now_ms = now_unix_ms() as i64;
    let saved = state
        .vpn
        .reset_user_traffic(tid, target_uid, auth.user_id, now_ms)
        .await?;

    let _ = state.overlay_networks.get_or_create(tid).await?;
    let _ = state.vpn.bump_tenant_vpn_revision(tid).await?;
    notify_vpn_sync(&state, tid, "all", Some(&[target_uid]), None).await;

    let target_is_admin = if is_member {
        let perms = state
            .tenants
            .get_member_permissions(tid, target_uid)
            .await
            .unwrap_or(0);
        is_vpn_admin(tenant.owner_id, target_uid, perms)
    } else {
        false
    };
    let user = match preloaded_user {
        Some(u) => Some(u),
        None => state.users.find_by_id(target_uid).await.ok(),
    };

    Ok(Json(build_admin_member_grant_view(
        tid,
        target_uid,
        user.as_ref(),
        target_is_admin,
        Some(&saved),
        now_ms,
    )))
}

// ── 5. Admin Transit Policies ───────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct VpnAdminTransitPolicyView {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_exit_node_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_user_id: Option<String>,
    pub mode: VpnTransitMode,
    pub pinned_entry_node_ids: Vec<String>,
    pub protocol_order: Vec<String>,
    pub forbid_direct_udp: bool,
    pub transit_chains: Vec<VpnTransitChainWire>,
    pub fallback_to_auto: bool,
    pub revision: u64,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct VpnAdminTransitPolicyListResponse {
    pub policies: Vec<VpnAdminTransitPolicyView>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertTransitPolicyRequest {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub target_exit_node_id: Option<String>,
    #[serde(default)]
    pub target_user_id: Option<String>,
    #[serde(default)]
    pub mode: VpnTransitMode,
    #[serde(default)]
    pub pinned_entry_node_ids: Vec<String>,
    #[serde(default)]
    pub protocol_order: Vec<String>,
    #[serde(default)]
    pub forbid_direct_udp: bool,
    #[serde(default)]
    pub transit_chains: Vec<VpnTransitChainWire>,
    /// Defaults to `false` when `transit_chains` is non-empty, `true` when empty.
    #[serde(default)]
    pub fallback_to_auto: Option<bool>,
    #[serde(default)]
    pub delete: bool,
}

fn transit_policy_to_admin_view(p: &VpnTransitPolicy) -> VpnAdminTransitPolicyView {
    VpnAdminTransitPolicyView {
        id: p.id.map(|id| id.to_hex()).unwrap_or_default(),
        target_exit_node_id: p.target_exit_node_id.map(|id| id.to_hex()),
        target_user_id: p.target_user_id.map(|id| id.to_hex()),
        mode: transit_mode_to_wire(p.mode),
        pinned_entry_node_ids: p.pinned_entry_node_ids.iter().map(|id| id.to_hex()).collect(),
        protocol_order: p.protocol_order.clone(),
        forbid_direct_udp: p.forbid_direct_udp,
        transit_chains: p.transit_chains.iter().map(transit_chain_to_wire).collect(),
        fallback_to_auto: p.fallback_to_auto,
        revision: p.revision,
        updated_at: p.updated_at.to_rfc3339_utc(),
    }
}

/// Strictly validate explicit multi-hop transit chains before persisting:
/// - `1..=4` ordered hops per chain (max 16 chains per policy)
/// - non-empty trimmed name (<= 64 bytes, no control chars)
/// - reject duplicate hop IDs BEFORE deduplication
/// - reject `target_exit` inside `hop_node_ids`
/// - verify every hop is an active permanent node in the tenant with Entry or Both role
///   AND advertises `vpn_caps.chain_mhvf == true`
/// - verify targeted Exit(s) advertise `vpn_caps.chain_mhvf == true`
/// - normalize optional `client_regions` ISO codes
pub(crate) fn validate_transit_chains_spec(
    raw_chains: &[VpnTransitChainWire],
    target_exit: Option<ObjectId>,
    live_nodes: &[OverlayNode],
    caps_by_agent: &HashMap<ObjectId, VpnCaps>,
) -> Result<Vec<VpnTransitChainSpecDb>, ApiError> {
    if raw_chains.len() > MAX_TRANSIT_CHAINS_PER_POLICY {
        return Err(ApiError::Validation(format!(
            "transit_chains exceeds maximum count of {MAX_TRANSIT_CHAINS_PER_POLICY}"
        )));
    }
    let permanent_by_id: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none() && n.temporary.is_none())
        .filter_map(|n| n.id.map(|id| (id, n)))
        .collect();

    if !raw_chains.is_empty() {
        match target_exit {
            Some(eid) => {
                let Some(exit_node) = permanent_by_id.get(&eid) else {
                    return Err(ApiError::Validation(format!(
                        "target_exit_node_id {} is not an active permanent node in this organization",
                        eid.to_hex()
                    )));
                };
                if !exit_node.vpn_role.is_exit() {
                    return Err(ApiError::Validation(format!(
                        "target_exit_node_id {} must have Exit or Both VPN role",
                        eid.to_hex()
                    )));
                }
                if !node_supports_chain_exit(exit_node, caps_by_agent) {
                    return Err(ApiError::Validation(format!(
                        "target exit '{}' ({}) does not advertise chain_mhvf + exit ingress capability; upgrade/enable vpn-ingress on its agent before activating multi-hop chains",
                        exit_node.name,
                        eid.to_hex()
                    )));
                }
            }
            None => {
                let mut exit_count = 0usize;
                for (&eid, node) in &permanent_by_id {
                    if !node.vpn_role.is_exit() {
                        continue;
                    }
                    exit_count += 1;
                    if !node_supports_chain_exit(node, caps_by_agent) {
                        return Err(ApiError::Validation(format!(
                            "exit node '{}' ({}) does not advertise chain_mhvf + exit ingress capability; upgrade all active exits or scope this transit chain policy to a compatible target_exit_node_id",
                            node.name,
                            eid.to_hex()
                        )));
                    }
                }
                if exit_count == 0 {
                    return Err(ApiError::Validation(
                        "cannot activate global transit_chains without at least one active Exit node supporting chain_mhvf + exit ingress"
                            .to_string(),
                    ));
                }
            }
        }
    }

    let mut out = Vec::with_capacity(raw_chains.len());
    for (idx, chain) in raw_chains.iter().enumerate() {
        let name = chain.name.trim();
        if name.is_empty()
            || name.len() > MAX_TRANSIT_CHAIN_NAME_LEN
            || name.chars().any(char::is_control)
        {
            return Err(ApiError::Validation(format!(
                "transit_chains[{idx}].name must be 1..={MAX_TRANSIT_CHAIN_NAME_LEN} non-control characters"
            )));
        }
        if chain.hop_node_ids.is_empty() || chain.hop_node_ids.len() > MAX_TRANSIT_CHAIN_HOPS {
            return Err(ApiError::Validation(format!(
                "transit_chains[{idx}] ({name}) must specify between 1 and {MAX_TRANSIT_CHAIN_HOPS} hop_node_ids"
            )));
        }
        let mut hop_oids = Vec::with_capacity(chain.hop_node_ids.len());
        let mut seen_hops = HashSet::with_capacity(chain.hop_node_ids.len());
        for raw_hop in &chain.hop_node_ids {
            let hop_id = parse_oid(raw_hop, "transit_chains.hop_node_ids")?;
            if !seen_hops.insert(hop_id) {
                return Err(ApiError::Validation(format!(
                    "transit_chains[{idx}] ({name}) contains duplicate hop_node_id {}",
                    hop_id.to_hex()
                )));
            }
            if target_exit == Some(hop_id) {
                return Err(ApiError::Validation(format!(
                    "transit_chains[{idx}] ({name}) hop_node_ids must not contain target_exit_node_id {}",
                    hop_id.to_hex()
                )));
            }
            let Some(node) = permanent_by_id.get(&hop_id) else {
                return Err(ApiError::Validation(format!(
                    "transit_chains[{idx}] ({name}) hop {} is not an active permanent node in this organization",
                    hop_id.to_hex()
                )));
            };
            if !node.vpn_role.is_entry() {
                return Err(ApiError::Validation(format!(
                    "transit_chains[{idx}] ({name}) hop {} must have Entry or Both VPN role",
                    hop_id.to_hex()
                )));
            }
            if !node_supports_chain_intermediate(node, caps_by_agent) {
                return Err(ApiError::Validation(format!(
                    "transit_chains[{idx}] ({name}) hop '{}' ({}) does not advertise chain_mhvf + entry ingress capability; upgrade/enable vpn-ingress on its agent before activating multi-hop chains",
                    node.name,
                    hop_id.to_hex()
                )));
            }
            hop_oids.push(hop_id);
        }

        let mut regions = Vec::with_capacity(chain.client_regions.len());
        let mut seen_regions = HashSet::new();
        for raw_reg in &chain.client_regions {
            let norm = validate_vpn_region(raw_reg).map_err(ApiError::Validation)?;
            if seen_regions.insert(norm.clone()) {
                regions.push(norm);
            }
        }

        out.push(VpnTransitChainSpecDb {
            name: name.to_string(),
            hop_node_ids: hop_oids,
            client_regions: regions,
            priority: chain.priority,
        });
    }
    out.sort_by_key(|c| c.priority);
    Ok(out)
}

/// `GET /api/tenant/{tenant_id}/vpn/admin/transit-policies`
pub async fn list_transit_policies(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<VpnAdminTransitPolicyListResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _tenant = require_vpn_admin(&state, tid, auth.user_id).await?;
    let policies = state.vpn.list_transit_policies(tid).await?;
    Ok(Json(VpnAdminTransitPolicyListResponse {
        policies: policies.iter().map(transit_policy_to_admin_view).collect(),
    }))
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/transit-policies`
pub async fn upsert_transit_policy(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
    Json(body): Json<UpsertTransitPolicyRequest>,
) -> Result<Json<VpnAdminTransitPolicyListResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let tenant = require_vpn_admin(&state, tid, auth.user_id).await?;

    let target_exit = body
        .target_exit_node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_oid(s, "target_exit_node_id"))
        .transpose()?;
    let target_user = body
        .target_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_oid(s, "target_user_id"))
        .transpose()?;

    if body.delete {
        if let Some(raw_id) = body.id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let pid = parse_oid(raw_id, "id")?;
            let _ = state.vpn.delete_transit_policy_by_id(tid, pid).await?;
        } else {
            let _ = state
                .vpn
                .delete_transit_policy_by_scope(tid, target_exit, target_user)
                .await?;
        }
        let affected = target_user.map(|u| vec![u]);
        // Advance tenant VPN revision and push VpnNodeAuthTable BEFORE VpnTopology (`"all"`)
        // so Entry/Exit nodes immediately expire removed compiled transit routes!
        let _ = state.overlay_networks.get_or_create(tid).await;
        let _ = state.vpn.bump_tenant_vpn_revision(tid).await;
        notify_vpn_sync(&state, tid, "all", affected.as_deref(), None).await;
        let policies = state.vpn.list_transit_policies(tid).await?;
        return Ok(Json(VpnAdminTransitPolicyListResponse {
            policies: policies.iter().map(transit_policy_to_admin_view).collect(),
        }));
    }

    let pinned_entries = parse_oid_list(&body.pinned_entry_node_ids, "pinned_entry_node_ids")?;
    let caller_is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();
    let live_nodes = state.vpn.list_live_nodes_for_tenant(tid).await?;
    let restricted_agents = if caller_is_superadmin {
        HashSet::new()
    } else {
        crate::vpn::collect_temporary_agent_ids(&state, tid, &live_nodes).await
    };
    let valid_nodes: HashSet<ObjectId> = live_nodes
        .iter()
        .filter(|n| caller_is_superadmin || !crate::vpn::is_node_temporary(n, &restricted_agents))
        .filter_map(|n| n.id)
        .collect();
    if let Some(eid) = target_exit
        && !valid_nodes.contains(&eid)
    {
        return Err(ApiError::Validation(
            "target_exit_node_id is not an active permanent node in this organization".to_string(),
        ));
    }
    for entry_id in &pinned_entries {
        if !valid_nodes.contains(entry_id) {
            return Err(ApiError::Validation(format!(
                "pinned_entry_node_id {} is not an active permanent node in this organization",
                entry_id.to_hex()
            )));
        }
    }
    let active_agents = state
        .fleet
        .agents
        .list_all_active_for_tenant(tid)
        .await
        .unwrap_or_default();
    let caps_by_agent = build_caps_map(&state, &active_agents);
    let (transit_chains, fallback_to_auto) = if body.mode == VpnTransitMode::DirectOnly {
        (Vec::new(), true)
    } else {
        let eligible_live_nodes: Vec<OverlayNode> = live_nodes
            .iter()
            .filter(|n| !crate::vpn::is_node_temporary(n, &restricted_agents))
            .cloned()
            .collect();
        let chains = validate_transit_chains_spec(
            &body.transit_chains,
            target_exit,
            &eligible_live_nodes,
            &caps_by_agent,
        )?;
        let fb = body.fallback_to_auto.unwrap_or(chains.is_empty());
        (chains, fb)
    };
    if let Some(uid) = target_user {
        let is_member = uid == tenant.owner_id || state.tenants.is_member(tid, uid).await?;
        if !is_member {
            let caller_is_padmin = meshharbor_core::grants::platform::trusted_superadmin_home(
                &state.core,
                auth.user_id,
            )
            .await
            .is_some();
            if !caller_is_padmin {
                return Err(ApiError::Validation(
                    "target_user_id is not a member of this organization".to_string(),
                ));
            }
            let target_user_doc = state.users.find_by_id(uid).await.ok();
            authorize_vpn_grant_target(
                true,
                false,
                target_user_doc.as_ref(),
                state.core.settings.auth.account_approval.enabled,
            )?;
        }
    }

    let mut protocol_order = Vec::with_capacity(body.protocol_order.len());
    let mut seen_proto = HashSet::new();
    for proto in &body.protocol_order {
        let norm = validate_vpn_protocol(proto).map_err(ApiError::Validation)?;
        if seen_proto.insert(norm.clone()) {
            protocol_order.push(norm);
        }
    }

    let _ = state
        .vpn
        .upsert_transit_policy(
            tid,
            target_exit,
            target_user,
            transit_mode_to_db(body.mode),
            pinned_entries,
            protocol_order,
            body.forbid_direct_udp,
            transit_chains,
            fallback_to_auto,
            auth.user_id,
        )
        .await?;

    let affected = target_user.map(|u| vec![u]);
    // Advance tenant VPN revision and push updated VpnNodeAuthTable BEFORE VpnTopology
    // (`"all"`) so participating hop & exit nodes authorize new `route_id`s before clients dial!
    let _ = state.overlay_networks.get_or_create(tid).await;
    let _ = state.vpn.bump_tenant_vpn_revision(tid).await;
    notify_vpn_sync(&state, tid, "all", affected.as_deref(), None).await;

    let policies = state.vpn.list_transit_policies(tid).await?;
    Ok(Json(VpnAdminTransitPolicyListResponse {
        policies: policies.iter().map(transit_policy_to_admin_view).collect(),
    }))
}

// ── 6. Remote Router Gateway Management & Probe RPC ─────────────────────────

#[derive(Debug, Serialize)]
pub struct VpnGatewayStatusResponse {
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_name: String,
    pub online: bool,
    pub desired_rev: u64,
    pub enabled: bool,
    pub gateway_mode: VpnGatewayMode,
    pub route_mode: VpnRouteMode,
    pub template_preset: String,
    pub group_selections: BTreeMap<String, String>,
    pub custom_rules: Vec<String>,
    pub lan_fail_policy: VpnLanFailPolicy,
    pub cn_bypass: bool,
    pub ipv6_redir: bool,
    pub adblock_enabled: bool,
    pub dns_port: u16,
    pub allow_lan_proxy: bool,
    pub entitlement_user_id: String,
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_exit_node_ids: Vec<String>,
    pub applied_rev: u64,
    pub apply_state: VpnGatewayApplyState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apply_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub applied_at: Option<String>,
    pub active_paths: Vec<VpnActivePathInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live_caps: Option<VpnCaps>,
    #[serde(default)]
    pub tx_bps: u64,
    #[serde(default)]
    pub rx_bps: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entry_loads: Vec<EntryLoadSummaryWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_engine: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_version: Option<String>,
    #[serde(default)]
    pub tls_fallback_enabled: bool,
    /// MeshHarbor 8.0.0 — authoritative `DeviceVPNService.revision` (distinct from Mihomo `applied_rev`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_vpn_revision: Option<u64>,
    /// Compatibility alias for `device_vpn_revision`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_revision: Option<u64>,
    /// Monotonic `DeviceVPNService.revision_epoch` (`>= 1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision_epoch: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutVpnGatewayConfigRequest {
    #[serde(default)]
    pub expected_desired_rev: Option<u64>,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub gateway_mode: VpnGatewayMode,
    #[serde(default)]
    pub route_mode: VpnRouteMode,
    #[serde(default = "default_preset_str")]
    pub template_preset: String,
    #[serde(default)]
    pub group_selections: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub custom_rules: Option<Vec<String>>,
    #[serde(default)]
    pub lan_fail_policy: VpnLanFailPolicy,
    #[serde(default = "default_true")]
    pub cn_bypass: bool,
    #[serde(default)]
    pub ipv6_redir: bool,
    #[serde(default)]
    pub adblock_enabled: bool,
    #[serde(default = "default_dns_port")]
    pub dns_port: u16,
    #[serde(default)]
    pub allow_lan_proxy: bool,
    /// Persistent account whose VPN grant authorizes this gateway.
    /// Non-admin personal-device owners may only bind their own `user_id`.
    #[serde(default)]
    pub entitlement_user_id: Option<String>,
    /// Optional per-device Exit node allowlist subset (`None` = preserve existing;
    /// `Some([])` = inherit full entitlement user grant; `Some([...])` = strict
    /// subset of the entitlement user's approved Exits).
    #[serde(default)]
    pub allowed_exit_node_ids: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutVpnDeviceExitScopeRequest {
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProbeVpnGatewayRequest {
    #[serde(default)]
    pub group_or_exits: Vec<String>,
    #[serde(default)]
    pub timeout_ms: Option<u32>,
}

async fn authorize_gateway_caller(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent_id: ObjectId,
    caller_user_id: ObjectId,
) -> Result<(meshharbor_db::models::tenant::Tenant, Agent, bool), ApiError> {
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, caller_user_id)
            .await
            .is_some();
    if is_superadmin {
        let agent = match state
            .fleet
            .agents
            .find_live_in_tenant(tenant_id, agent_id)
            .await
        {
            Ok(a) => a,
            Err(_) => {
                let a = state
                    .fleet
                    .agents
                    .find_by_id(agent_id)
                    .await
                    .map_err(|_| ApiError::NotFound("Gateway agent not found".to_string()))?;
                if a.deleted_at.is_some() {
                    return Err(ApiError::NotFound("Gateway agent not found".to_string()));
                }
                a
            }
        };
        let target_tenant = state.tenants.find_by_id(agent.tenant_id).await?;
        if target_tenant.deleted_at.is_some() || target_tenant.is_archived {
            return Err(ApiError::Forbidden(
                "Target organization is unavailable".to_string(),
            ));
        }
        return Ok((target_tenant, agent, true));
    }

    let (tenant, perms, is_admin) =
        resolve_member_vpn_admin(state, tenant_id, caller_user_id).await?;
    let agent = state
        .fleet
        .agents
        .find_live_in_tenant(tenant_id, agent_id)
        .await
        .map_err(|_| ApiError::NotFound("Gateway agent not found".to_string()))?;

    let invite = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, agent_id)
        .await
        .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let node = state
        .overlay_nodes
        .find_live_by_agent(tenant_id, agent_id)
        .await?;
    let is_temp = invite.is_some()
        || contained
        || agent.external_contained
        || node.as_ref().is_some_and(|n| n.temporary.is_some());
    let personal_owner =
        lookup_agent_personal_owner(state, tenant_id, agent_id, node.as_ref()).await;

    if !can_manage_vpn_gateway(
        tenant.owner_id,
        caller_user_id,
        perms,
        agent.owner_user_id,
        personal_owner,
        is_temp,
    ) {
        return Err(ApiError::Forbidden(
            "Managing this router gateway requires MANAGE_AGENTS (or personal device ownership)"
                .to_string(),
        ));
    }
    meshharbor_core::grants::require(
        &state.core,
        tenant_id,
        caller_user_id,
        agent_id,
        meshharbor_core::grants::Capability::Manage,
    )
    .await?;
    Ok((tenant, agent, is_admin))
}

fn gateway_status_response(
    state: &NetworkState,
    tenant_id: ObjectId,
    agent: &Agent,
    cfg: Option<VpnGatewayConfig>,
    grant_exit_node_ids: Vec<String>,
) -> VpnGatewayStatusResponse {
    let aid = agent.id.unwrap_or_else(ObjectId::new);
    let online =
        matches!(agent.status, AgentStatus::Online) || state.fleet.rc_hub.is_agent_online(aid);
    let live_hub_caps = state
        .fleet
        .rc_hub
        .agent_vpn_caps(aid)
        .or_else(|| agent.capabilities.vpn.clone());
    let agent_name = agent
        .display_name
        .clone()
        .unwrap_or_else(|| agent.name.clone());
    let live_tel = if online {
        get_gateway_live_telemetry(aid)
    } else {
        Default::default()
    };

    match cfg {
        Some(c) => VpnGatewayStatusResponse {
            tenant_id: tenant_id.to_hex(),
            agent_id: aid.to_hex(),
            agent_name,
            online,
            desired_rev: c.desired_rev,
            enabled: c.enabled,
            gateway_mode: gateway_mode_to_wire(c.gateway_mode),
            route_mode: route_mode_to_wire(c.route_mode),
            template_preset: c.template_preset,
            group_selections: c.group_selections,
            custom_rules: c.custom_rules,
            lan_fail_policy: lan_fail_policy_to_wire(c.lan_fail_policy),
            cn_bypass: c.cn_bypass,
            ipv6_redir: c.ipv6_redir,
            adblock_enabled: c.adblock_enabled,
            dns_port: c.dns_port,
            allow_lan_proxy: c.allow_lan_proxy,
            entitlement_user_id: c.entitlement_user_id.to_hex(),
            allowed_exit_node_ids: c
                .allowed_exit_node_ids
                .into_iter()
                .map(|id| id.to_hex())
                .collect(),
            grant_exit_node_ids,
            applied_rev: c.applied_rev,
            apply_state: apply_state_to_wire(c.apply_state),
            apply_error: c.apply_error,
            applied_at: c.applied_at.map(|t| t.to_rfc3339_utc()),
            active_paths: c.active_paths.into_iter().map(active_path_to_wire).collect(),
            live_caps: c.live_caps.map(vpn_caps_to_wire).or(live_hub_caps),
            tx_bps: live_tel.tx_bps,
            rx_bps: live_tel.rx_bps,
            entry_loads: live_tel.entry_loads,
            core_engine: live_tel.core_engine,
            core_version: live_tel.core_version,
            tls_fallback_enabled: live_tel.tls_fallback_enabled,
            device_vpn_revision: live_tel.device_vpn_revision,
            command_revision: live_tel.device_vpn_revision,
            revision_epoch: live_tel.revision_epoch,
        },
        None => VpnGatewayStatusResponse {
            tenant_id: tenant_id.to_hex(),
            agent_id: aid.to_hex(),
            agent_name,
            online,
            desired_rev: 0,
            enabled: false,
            gateway_mode: VpnGatewayMode::Off,
            route_mode: VpnRouteMode::Rule,
            template_preset: DEFAULT_TEMPLATE_PRESET.to_string(),
            group_selections: BTreeMap::new(),
            custom_rules: Vec::new(),
            lan_fail_policy: VpnLanFailPolicy::AvailabilityFirst,
            cn_bypass: true,
            ipv6_redir: false,
            adblock_enabled: false,
            dns_port: DEFAULT_GATEWAY_DNS_PORT,
            allow_lan_proxy: false,
            entitlement_user_id: agent.owner_user_id.to_hex(),
            allowed_exit_node_ids: Vec::new(),
            grant_exit_node_ids,
            applied_rev: 0,
            apply_state: VpnGatewayApplyState::Pending,
            apply_error: None,
            applied_at: None,
            active_paths: Vec::new(),
            live_caps: live_hub_caps,
            tx_bps: live_tel.tx_bps,
            rx_bps: live_tel.rx_bps,
            entry_loads: live_tel.entry_loads,
            core_engine: live_tel.core_engine,
            core_version: live_tel.core_version,
            tls_fallback_enabled: live_tel.tls_fallback_enabled,
            device_vpn_revision: live_tel.device_vpn_revision,
            command_revision: live_tel.device_vpn_revision,
            revision_epoch: live_tel.revision_epoch,
        },
    }
}

/// `GET /api/tenant/{tenant_id}/vpn/gateway/{agent_id}`
pub async fn get_gateway(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
) -> Result<Json<VpnGatewayStatusResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (_tenant, agent, _is_admin) =
        authorize_gateway_caller(&state, tid, aid, auth.user_id).await?;
    let target_tid = agent.tenant_id;
    let cfg = state.vpn.find_gateway_config(target_tid, aid).await?;
    let entitlement_uid = cfg
        .as_ref()
        .map(|c| c.entitlement_user_id)
        .unwrap_or(agent.owner_user_id);
    let grant_exit_node_ids =
        resolve_entitlement_grant_exit_node_ids(&state, target_tid, entitlement_uid).await?;
    Ok(Json(gateway_status_response(
        &state,
        target_tid,
        &agent,
        cfg,
        grant_exit_node_ids,
    )))
}

/// Normalize and validate `gateway_mode` against the target device's advertised
/// capabilities before persisting a gateway config update.
///
/// When disabling (`enabled == false`) a device that previously had `router_mix`
/// persisted but no longer advertises `router_mix` capability, normalize
/// `RouterMix` to `Off` so the device can always be stopped cleanly.
fn normalize_and_validate_gateway_mode(
    enabled: bool,
    requested_mode: VpnGatewayMode,
    effective_caps: Option<&VpnCaps>,
) -> Result<VpnGatewayMode, ApiError> {
    let gateway_mode = if !enabled
        && requested_mode == VpnGatewayMode::RouterMix
        && !supports_router_mix(effective_caps)
    {
        VpnGatewayMode::Off
    } else {
        requested_mode
    };
    if gateway_mode == VpnGatewayMode::RouterMix && !supports_router_mix(effective_caps) {
        return Err(ApiError::Validation(
            "Target device does not advertise router_mix transparent gateway capability"
                .to_string(),
        ));
    }
    Ok(gateway_mode)
}

fn validate_parsed_device_exit_scope(
    parsed_ids: Vec<ObjectId>,
    entitlement_allowed_exits: &HashSet<ObjectId>,
) -> Result<Vec<ObjectId>, ApiError> {
    for oid in &parsed_ids {
        if !entitlement_allowed_exits.contains(oid) {
            return Err(ApiError::Forbidden(format!(
                "Exit node {} is not an approved exit node authorized for this device's account",
                oid.to_hex()
            )));
        }
    }
    Ok(parsed_ids)
}

/// Parse, deduplicate, and strictly validate requested per-device Exit node IDs
/// against the entitlement user's authorized Exit grant (fail-closed: invalid
/// hex -> 400, any unauthorized or non-exit node -> 403).
#[cfg(test)]
pub(crate) fn validate_device_exit_scope(
    raw_ids: &[String],
    entitlement_allowed_exits: &HashSet<ObjectId>,
) -> Result<Vec<ObjectId>, ApiError> {
    let parsed = parse_oid_list(raw_ids, "allowed_exit_node_ids")?;
    validate_parsed_device_exit_scope(parsed, entitlement_allowed_exits)
}

/// `PUT /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/exit-scope`
///
/// Non-disruptively configure per-device allowed Exit nodes (`allowed_exit_node_ids`)
/// without incrementing `desired_rev` or interrupting a locally running VPN session.
pub async fn put_gateway_exit_scope(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<PutVpnDeviceExitScopeRequest>,
) -> Result<Json<VpnGatewayStatusResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (_tenant, agent, _is_admin) =
        authorize_gateway_caller(&state, tid, aid, auth.user_id).await?;
    let target_tid = agent.tenant_id;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    let existing = state.vpn.find_gateway_config(target_tid, aid).await?;
    let effective_caps = state
        .fleet
        .rc_hub
        .agent_vpn_caps(aid)
        .or_else(|| agent.capabilities.vpn.clone())
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|c| c.live_caps.clone().map(vpn_caps_to_wire))
        });
    if !is_superadmin && !is_remote_vpn_manageable(effective_caps.as_ref(), existing.is_some()) {
        return Err(ApiError::Conflict(
            "Target agent does not advertise VPN client or gateway capability".to_string(),
        ));
    }

    let parsed_exit_ids = parse_oid_list(&body.allowed_exit_node_ids, "allowed_exit_node_ids")?;
    let entitlement_user_id = existing
        .as_ref()
        .map(|c| c.entitlement_user_id)
        .unwrap_or(agent.owner_user_id);

    let allowed_exit_node_ids = if parsed_exit_ids.is_empty() {
        Vec::new()
    } else if is_superadmin {
        let all_nodes = state.vpn.list_live_nodes_all_active_tenants().await?;
        let valid_exits: HashSet<ObjectId> = all_nodes
            .into_iter()
            .filter(|n| n.vpn_role.is_exit())
            .filter_map(|n| n.id)
            .collect();
        validate_parsed_device_exit_scope(parsed_exit_ids, &valid_exits)?
    } else {
        let entitlement_allowed =
            resolve_entitlement_allowed_exit_ids(&state, target_tid, entitlement_user_id).await?;
        validate_parsed_device_exit_scope(parsed_exit_ids, &entitlement_allowed)?
    };

    let saved = state
        .vpn
        .upsert_gateway_exit_scope(
            target_tid,
            aid,
            entitlement_user_id,
            allowed_exit_node_ids,
            auth.user_id,
        )
        .await?
        .ok_or_else(|| {
            ApiError::Conflict(
                "Gateway entitlement account changed; reload and retry".to_string(),
            )
        })?;
    if is_superadmin {
        state
            .vpn
            .set_gateway_superadmin_provisioned(target_tid, aid, true)
            .await?;
        tracing::info!(
            operator = %auth.user_id,
            agent = %aid,
            tenant = %target_tid,
            is_guest = agent.is_guest,
            "platform superadmin: provisioned VPN gateway exit-scope (superadmin_provisioned=true)"
        );
    }

    // Hydrate Hub VPN caps from the live agent row if hello reconciliation is still racing.
    if state.fleet.rc_hub.agent_vpn_caps(aid).is_none()
        && let Some(caps) = agent.capabilities.vpn.clone()
    {
        state.fleet.rc_hub.set_agent_vpn_caps(aid, Some(caps));
    }

    // Immediately push fresh scoped topology (and gateway config ONLY if `desired_rev > 0`)
    // on this pod AND broadcast cross-pod Redis `vpn_sync`.
    notify_vpn_sync(&state, target_tid, "gateway", None, Some(aid)).await;

    let grant_exit_node_ids =
        resolve_entitlement_grant_exit_node_ids(&state, target_tid, saved.entitlement_user_id)
            .await?;
    Ok(Json(gateway_status_response(
        &state,
        target_tid,
        &agent,
        Some(saved),
        grant_exit_node_ids,
    )))
}

/// `PUT /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/config`
pub async fn put_gateway_config(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(body): Json<PutVpnGatewayConfigRequest>,
) -> Result<Json<VpnGatewayStatusResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (tenant, agent, is_admin) =
        authorize_gateway_caller(&state, tid, aid, auth.user_id).await?;
    let target_tid = agent.tenant_id;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    if body.dns_port == 0 {
        return Err(ApiError::Validation(
            "dns_port must be between 1 and 65535".to_string(),
        ));
    }

    let existing = state.vpn.find_gateway_config(target_tid, aid).await?;
    let effective_caps = state
        .fleet
        .rc_hub
        .agent_vpn_caps(aid)
        .or_else(|| agent.capabilities.vpn.clone())
        .or_else(|| {
            existing
                .as_ref()
                .and_then(|c| c.live_caps.clone().map(vpn_caps_to_wire))
        });
    if !is_superadmin && !is_remote_vpn_manageable(effective_caps.as_ref(), existing.is_some()) {
        return Err(ApiError::Conflict(
            "Target agent does not advertise VPN client or gateway capability".to_string(),
        ));
    }
    let gateway_mode = normalize_and_validate_gateway_mode(
        body.enabled,
        body.gateway_mode,
        effective_caps.as_ref(),
    )?;

    let (group_selections, custom_rules) = resolve_profile_collections(
        body.group_selections.as_ref(),
        body.custom_rules.as_deref(),
        existing.as_ref().map(|g| &g.group_selections),
        existing.as_ref().map(|g| g.custom_rules.as_slice()),
    )?;
    let entitlement_user_id = match body
        .entitlement_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let uid = parse_oid(raw, "entitlement_user_id")?;
            if is_superadmin {
                let target_user = state
                    .users
                    .find_by_id(uid)
                    .await
                    .map_err(|_| ApiError::Validation("entitlement_user_id not found".into()))?;
                if target_user.deleted_at.is_some() {
                    return Err(ApiError::Validation(
                        "entitlement_user_id account is deleted".to_string(),
                    ));
                }
                uid
            } else {
                if !is_admin && uid != auth.user_id {
                    return Err(ApiError::Forbidden(
                        "Non-admin owners may only bind their own account as gateway entitlement_user_id"
                            .to_string(),
                    ));
                }
                let is_member =
                    uid == tenant.owner_id || state.tenants.is_member(target_tid, uid).await?;
                if !is_member {
                    return Err(ApiError::Validation(
                        "entitlement_user_id is not a member of this organization".to_string(),
                    ));
                }
                uid
            }
        }
        None => {
            if is_superadmin {
                existing
                    .as_ref()
                    .map(|e| e.entitlement_user_id)
                    .unwrap_or(agent.owner_user_id)
            } else if is_admin {
                existing
                    .as_ref()
                    .map(|e| e.entitlement_user_id)
                    .unwrap_or(auth.user_id)
            } else {
                auth.user_id
            }
        }
    };
    let effective_tid = resolve_effective_vpn_tenant(&state, target_tid, entitlement_user_id)
        .await?
        .tenant_id();
    let template_preset =
        resolve_allowed_template_preset(&state, effective_tid, &body.template_preset).await?;
    let allowed_exit_node_ids = match body.allowed_exit_node_ids.as_deref() {
        None => None,
        Some([]) => Some(Vec::new()),
        Some(raw_ids) => {
            let parsed = parse_oid_list(raw_ids, "allowed_exit_node_ids")?;
            let valid_exits = if is_superadmin {
                let all_nodes = state.vpn.list_live_nodes_all_active_tenants().await?;
                all_nodes
                    .into_iter()
                    .filter(|n| n.vpn_role.is_exit())
                    .filter_map(|n| n.id)
                    .collect()
            } else {
                resolve_entitlement_allowed_exit_ids(&state, target_tid, entitlement_user_id)
                    .await?
            };
            Some(validate_parsed_device_exit_scope(parsed, &valid_exits)?)
        }
    };

    let saved = state
        .vpn
        .upsert_gateway_desired_config(
            target_tid,
            aid,
            body.expected_desired_rev,
            VpnGatewayDesiredUpdate {
                enabled: body.enabled,
                gateway_mode: gateway_mode_to_db(gateway_mode),
                route_mode: route_mode_to_db(body.route_mode),
                template_preset,
                group_selections,
                custom_rules,
                lan_fail_policy: lan_fail_policy_to_db(body.lan_fail_policy),
                cn_bypass: body.cn_bypass,
                ipv6_redir: body.ipv6_redir,
                adblock_enabled: body.adblock_enabled,
                dns_port: body.dns_port,
                allow_lan_proxy: body.allow_lan_proxy,
                entitlement_user_id,
                allowed_exit_node_ids,
            },
            auth.user_id,
        )
        .await?
        .ok_or_else(|| {
            ApiError::Conflict(
                "Gateway configuration was modified concurrently; refresh and retry".to_string(),
            )
        })?;
    if is_superadmin {
        state
            .vpn
            .set_gateway_superadmin_provisioned(target_tid, aid, true)
            .await?;
        tracing::info!(
            operator = %auth.user_id,
            agent = %aid,
            tenant = %target_tid,
            is_guest = agent.is_guest,
            entitlement_user = %entitlement_user_id,
            enabled = body.enabled,
            "platform superadmin: provisioned VPN gateway config (superadmin_provisioned=true)"
        );
    }

    // Hydrate Hub VPN caps from the live agent row if hello reconciliation is still racing.
    if state.fleet.rc_hub.agent_vpn_caps(aid).is_none()
        && let Some(caps) = agent.capabilities.vpn.clone()
    {
        state.fleet.rc_hub.set_agent_vpn_caps(aid, Some(caps));
    }

    // Push live to the remote VPN device/gateway on this pod AND broadcast cross-pod `vpn_sync`.
    notify_vpn_sync(&state, target_tid, "gateway", None, Some(aid)).await;

    let grant_exit_node_ids =
        resolve_entitlement_grant_exit_node_ids(&state, target_tid, saved.entitlement_user_id)
            .await?;
    Ok(Json(gateway_status_response(
        &state,
        target_tid,
        &agent,
        Some(saved),
        grant_exit_node_ids,
    )))
}

/// `POST /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/command`
///
/// Typed, revisioned device VPN command endpoint (`DeviceVpnCommandEnvelope`),
/// supporting both local-pod and cross-pod cluster-routed execution.
pub async fn post_gateway_command(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    Json(envelope): Json<meshharbor_remote_control::models::DeviceVpnCommandEnvelope>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (_tenant, agent, _is_admin) =
        authorize_gateway_caller(&state, tid, aid, auth.user_id).await?;
    let is_superadmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
    let envelope = envelope
        .validate_and_stamp(aid, auth.user_id, is_superadmin, now_ms)
        .map_err(ApiError::BadRequest)?;
    let request_id = envelope.command_id.clone();
    let envelope_val = serde_json::to_value(&envelope)
        .map_err(|e| ApiError::Internal(format!("serialize VPN command envelope: {e}")))?;

    let mut result = meshharbor_mod_fleet::ctrl::dispatch_vpn_command_cluster(
        &state.fleet,
        aid,
        Some(agent.tenant_id),
        envelope_val,
        std::time::Duration::from_secs(15),
    )
    .await?;

    let (rev, epoch) = crate::vpn::extract_device_vpn_revision_from_json(&result);
    crate::vpn::record_device_vpn_revision(aid, rev, epoch);

    if is_superadmin {
        tracing::info!(
            operator = %auth.user_id,
            agent = %aid,
            tenant = %agent.tenant_id,
            command_id = %request_id,
            operation = ?envelope.operation,
            "platform superadmin: executed tenant-scoped VPN gateway command"
        );
    }

    if let Some(obj) = result.as_object_mut() {
        obj.entry("request_id".to_string())
            .or_insert_with(|| serde_json::json!(request_id));
        obj.entry("agent_id".to_string())
            .or_insert_with(|| serde_json::json!(aid.to_hex()));
        return Ok(Json(result));
    }

    Ok(Json(serde_json::json!({
        "request_id": request_id,
        "agent_id": aid.to_hex(),
        "result": result,
    })))
}

/// `POST /api/tenant/{tenant_id}/vpn/gateway/{agent_id}/probe`
pub async fn probe_gateway(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
    body: Option<Json<ProbeVpnGatewayRequest>>,
) -> Result<Json<VpnGatewayProbeAnswer>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (_tenant, agent, _is_admin) =
        authorize_gateway_caller(&state, tid, aid, auth.user_id).await?;
    let target_tid = agent.tenant_id;

    // Hydrate Hub VPN caps from the live agent row if hello reconciliation is still racing.
    if state.fleet.rc_hub.agent_vpn_caps(aid).is_none()
        && let Some(caps) = agent.capabilities.vpn.clone()
    {
        state.fleet.rc_hub.set_agent_vpn_caps(aid, Some(caps));
    }

    let req = body.map(|Json(b)| b).unwrap_or_default();
    let timeout_ms = req.timeout_ms.unwrap_or(5_000).clamp(1_000, 15_000);

    let answer = state
        .fleet
        .rc_hub
        .probe_vpn_gateway(aid, target_tid, req.group_or_exits, timeout_ms)
        .await
        .map_err(|e| match e {
            HubError::AgentOffline(_) => {
                ApiError::ServiceUnavailable("Gateway agent is not connected on this node".into())
            }
            HubError::ExecUnsupported(_) => ApiError::Conflict(
                "Gateway agent does not advertise VPN gateway/client capability".into(),
            ),
            HubError::ExecTimeout(_) => {
                ApiError::ServiceUnavailable("Gateway latency probe timed out".into())
            }
            other => ApiError::Internal(format!("Gateway probe failed: {other}")),
        })?;

    Ok(Json(answer))
}

// ── 6b. Built-in Account-Scoped Per-Device VPN Panel & WS API Proxy ─────────

const EMBEDDED_DEVICE_VPN_PANEL_HTML: &str =
    include_str!("../../../../../agents/meshharbord/src/vpn/local_web_ui.html");
const VPN_LOCAL_API_PROXY_MAX_BODY_BYTES: usize = 256 * 1024;
const VPN_LOCAL_API_PROXY_MAX_PROFILE_DOC_BYTES: usize = 2 * 1024 * 1024;
const VPN_LOCAL_API_PROXY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(25);
const VPN_LOCAL_API_PROXY_LONG_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(90);
const VPN_PANEL_CENTRAL_CSP_BASE: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; form-action 'none'";

fn extract_csp_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return None;
    }
    let uri: axum::http::Uri = trimmed.parse().ok()?;
    let scheme = uri.scheme_str()?;
    if !matches!(scheme, "https" | "http") {
        return None;
    }
    let auth = uri.authority()?;
    let auth_str = auth.as_str();
    if auth_str.contains('@')
        || auth_str.bytes().any(|b| {
            b.is_ascii_control()
                || b.is_ascii_whitespace()
                || matches!(b, b';' | b'\'' | b'"' | b'\\')
        })
    {
        return None;
    }
    let host = auth.host();
    if host.is_empty() {
        return None;
    }
    match auth.port_u16() {
        Some(p) => Some(format!("{scheme}://{host}:{p}")),
        None => Some(format!("{scheme}://{host}")),
    }
}

/// Build the exact per-response CSP for `/api/tenant/{tid}/vpn/device/{aid}/panel`.
///
/// - Ordinary `:443` personal sessions strictly enforce `frame-ancestors 'self'`.
/// - Trusted PersonalWeb super-admin workspace sessions permit `'self'` plus the
///   exact configured ancestor origins (`frontend_url`, `public_ingress.base_public_url`,
///   and `app.cors_origins`) so `PersonalWeb -> MeshHarbor -> panel` multi-level
///   embedding succeeds without wildcards.
pub(crate) fn build_central_panel_csp(
    is_trusted_superadmin: bool,
    frontend_url: &str,
    base_public_url: &str,
    cors_origins: &[String],
) -> String {
    let mut ancestors: Vec<String> = vec!["'self'".to_string()];
    if is_trusted_superadmin {
        for candidate in [frontend_url, base_public_url]
            .into_iter()
            .chain(cors_origins.iter().map(String::as_str))
        {
            if let Some(origin) = extract_csp_origin(candidate)
                && !ancestors.contains(&origin)
            {
                ancestors.push(origin);
            }
        }
    }
    format!(
        "{VPN_PANEL_CENTRAL_CSP_BASE}; frame-ancestors {}",
        ancestors.join(" ")
    )
}

/// Parse `(major, minor, patch)` from a semver string (optional leading `v`).
fn parse_agent_semver_triple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split(['-', '+']).next()?.trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub(crate) fn is_secondary_enrollment(agent: &Agent) -> bool {
    agent.capabilities.update_mode.as_deref() == Some("primary_org")
}

/// Returns `true` when an agent advertises VPN client/gateway capability AND is
/// new enough (`>= 8.0.0` or `protocol_version >= 2`) to handle `rc:vpn.local_api_proxy_req`.
pub(crate) fn agent_supports_vpn_local_api_proxy(
    agent_version: &str,
    caps: Option<&VpnCaps>,
) -> bool {
    let Some(c) = caps else {
        return false;
    };
    if !c.client && !c.gateway {
        return false;
    }
    if c.protocol_version >= 2 {
        return true;
    }
    parse_agent_semver_triple(agent_version).is_some_and(|v| v >= (8, 0, 0))
}

fn agent_panel_support_state(
    agent: &Agent,
    caps: Option<&VpnCaps>,
) -> (bool, Option<&'static str>) {
    if is_secondary_enrollment(agent) {
        return (false, Some("primary_org_required"));
    }
    if agent_supports_vpn_local_api_proxy(&agent.agent_version, caps) {
        (true, None)
    } else {
        (false, Some("agent_upgrade_required"))
    }
}

fn decode_percent_once(raw: &str) -> Result<String, ApiError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ApiError::BadRequest("Malformed percent-encoding in path".into()));
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            let (Some(hi), Some(lo)) = (hi, lo) else {
                return Err(ApiError::BadRequest("Malformed percent-encoding in path".into()));
            };
            let decoded = ((hi << 4) | lo) as u8;
            // Never permit decoded path separators, backslashes, NUL, or control bytes.
            if decoded == 0
                || decoded < 0x20
                || decoded == 0x7f
                || matches!(decoded, b'/' | b'\\' | b'?' | b'#')
            {
                return Err(ApiError::BadRequest(
                    "Encoded control or path separator bytes are forbidden".into(),
                ));
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out)
        .map_err(|_| ApiError::BadRequest("Invalid UTF-8 in local VPN API path".into()))
}

/// Strictly validate and canonicalize the RAW undecoded `*rest` subpath under
/// `/api/tenant/{tid}/vpn/device/{aid}/panel/api/local-vpn/{*rest}`.
///
/// Enforces:
/// - Rejects leading/trailing/repeated `/` separators before any normalization
/// - Rejects encoded traversal/separator bytes (`%2e`, `%2f`, `%5c`, `%00`) on raw input
/// - Decodes percent-encoding exactly once and rejects `.`/`..`/control chars/`?`/`#`/`\`
/// - Explicitly forbids local-secret / auth endpoints (`auth`, `logout`, `web-ui`)
/// - Strict allowlist of local VPN API root resources
pub(crate) fn validate_local_vpn_proxy_rest(method: &str, raw_rest: &str) -> Result<String, ApiError> {
    if raw_rest.is_empty()
        || raw_rest.len() > 256
        || raw_rest.starts_with('/')
        || raw_rest.ends_with('/')
        || raw_rest.contains("//")
    {
        return Err(ApiError::BadRequest("Invalid local VPN API path".into()));
    }
    if raw_rest
        .bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || matches!(b, b'\\' | b'?' | b'#'))
    {
        return Err(ApiError::BadRequest("Invalid characters in local VPN API path".into()));
    }
    let lower_raw = raw_rest.to_ascii_lowercase();
    if lower_raw.contains("%2e")
        || lower_raw.contains("%2f")
        || lower_raw.contains("%5c")
        || lower_raw.contains("%00")
    {
        return Err(ApiError::BadRequest("Encoded traversal sequences are forbidden".into()));
    }

    let raw_segments: Vec<&str> = raw_rest.split('/').collect();
    if raw_segments.is_empty()
        || raw_segments
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(ApiError::BadRequest("Path traversal is forbidden".into()));
    }
    // Root action segment must be plain ASCII (no percent-encoding) so static
    // allowlists, body caps, and timeout selectors cannot be bypassed via %xx.
    if raw_segments[0].contains('%') {
        return Err(ApiError::BadRequest(
            "Percent-encoding is not allowed in local VPN root path segment".into(),
        ));
    }
    let first = raw_segments[0].to_ascii_lowercase();
    if matches!(first.as_str(), "auth" | "logout" | "web-ui" | "web_ui") {
        return Err(ApiError::Forbidden(
            "Local panel auth and secret management endpoints are disabled over central proxy"
                .into(),
        ));
    }
    const ALLOWED_ROOTS: &[&str] = &[
        "status",
        "toggle",
        "mode",
        "settings",
        "confirm",
        "rollback",
        "core",
        "subscriptions",
        "profile-doc",
        "groups",
        "probe",
        "connections",
        "rules",
        "providers",
        "logs",
        "maintenance",
    ];
    if !ALLOWED_ROOTS.contains(&first.as_str()) {
        return Err(ApiError::NotFound("Local VPN endpoint not found".into()));
    }
    // Only resource-ID DELETE endpoints (`DELETE subscriptions/{id}` /
    // `DELETE connections/{id}`) may carry percent-encoded characters; all
    // static sub-actions remain plain ASCII so encoded action names such as
    // `POST subscriptions/%73ync` are rejected cleanly.
    let allows_encoded_id = method == "DELETE"
        && matches!(first.as_str(), "subscriptions" | "connections")
        && raw_segments.len() == 2;
    if !allows_encoded_id && raw_segments[1..].iter().any(|s| s.contains('%')) {
        return Err(ApiError::BadRequest(
            "Percent-encoding is only permitted on resource identifier segments".into(),
        ));
    }

    // Validate single-pass decoding without stripping encoding from the forwarded
    // path — `dispatch_local_vpn_api` on the agent is the sole percent-decoding
    // owner, matching direct `:19090` HTTP path handling.
    let decoded = decode_percent_once(raw_rest)?;
    if decoded.is_empty() || decoded.len() > 256 {
        return Err(ApiError::BadRequest("Invalid local VPN API path".into()));
    }
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('\\') || seg.contains('\0') {
            return Err(ApiError::BadRequest("Path traversal is forbidden".into()));
        }
    }
    Ok(format!("/api/local-vpn/{raw_rest}"))
}

/// Extract the RAW undecoded suffix after `/panel/api/local-vpn/` from an HTTP
/// request's `OriginalUri::path()` before passing it to `validate_local_vpn_proxy_rest`.
pub(crate) fn extract_raw_local_vpn_proxy_rest(orig_uri_path: &str) -> Result<&str, ApiError> {
    const MARKER: &str = "/panel/api/local-vpn/";
    let Some(idx) = orig_uri_path.find(MARKER) else {
        return Err(ApiError::BadRequest("Invalid local VPN proxy URI".into()));
    };
    Ok(&orig_uri_path[idx + MARKER.len()..])
}

/// Choose a bounded operation-specific deadline for proxied local VPN API calls.
pub(crate) fn proxy_timeout_for_local_vpn_path(canonical_path: &str) -> std::time::Duration {
    if canonical_path == "/api/local-vpn/core/sync"
        || canonical_path == "/api/local-vpn/maintenance/update-geodata"
    {
        VPN_LOCAL_API_PROXY_LONG_TIMEOUT
    } else {
        VPN_LOCAL_API_PROXY_TIMEOUT
    }
}

/// Sanitize agent-returned `Content-Type` on proxied API responses so an agent
/// can never inject `text/html` or script-executing MIME types under API routes.
pub(crate) fn sanitize_proxy_api_content_type(raw: &str) -> &'static str {
    let base = raw.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    match base.as_str() {
        "text/plain" => "text/plain; charset=utf-8",
        _ => "application/json; charset=utf-8",
    }
}

/// Inject the dynamic central proxy bootstrap script into the shared zero-dependency
/// `local_web_ui.html` so it routes API calls through the exact subpath-safe proxy URL
/// (`window.location.pathname.replace(/\/+$/,'')`) and hides the local-secret auth gate.
pub(crate) fn render_central_proxied_panel_html(base_html: &str) -> String {
    const INJECTED: &str = r#"<script>window.__MH_VPN_API_BASE__=window.location.pathname.replace(/\/+$/,'');window.__MH_VPN_CENTRAL_AUTH__=true;</script>"#;
    if let Some(idx) = base_html.find("</head>") {
        let mut out = String::with_capacity(base_html.len() + INJECTED.len() + 1);
        out.push_str(&base_html[..idx]);
        out.push_str(INJECTED);
        out.push('\n');
        out.push_str(&base_html[idx..]);
        out
    } else {
        format!("{INJECTED}\n{base_html}")
    }
}

/// Authorize opening or proxying a device's built-in VPN management panel:
/// - **PersonalWeb Super-Admin (`trusted_superadmin_home.is_some()`)**: ANY live,
///   non-temporary, non-guest, non-contained device in any active tenant
///   (enforcing `grants::require(..., Capability::Manage)`).
/// - **Personal Account (`!is_padmin`)**: STRICTLY the caller's OWN live,
///   non-temporary, non-guest, non-contained personal device inside `tid`,
///   reusing `can_manage_vpn_gateway` + `lookup_agent_personal_owner` +
///   `grants::require(..., Capability::Manage)` to match `authorize_gateway_caller`.
async fn authorize_device_vpn_panel_caller(
    state: &NetworkState,
    tid: ObjectId,
    aid: ObjectId,
    caller_user_id: ObjectId,
) -> Result<(Agent, bool), ApiError> {
    let is_padmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, caller_user_id)
            .await
            .is_some();

    let (agent, personal_tenant_ctx) = if is_padmin {
        let candidate = match state.fleet.agents.find_live_in_tenant(tid, aid).await {
            Ok(a) => a,
            Err(_) => {
                let a = state
                    .fleet
                    .agents
                    .find_by_id(aid)
                    .await
                    .map_err(|_| ApiError::NotFound("Device not found".to_string()))?;
                if a.deleted_at.is_some() {
                    return Err(ApiError::NotFound("Device not found".to_string()));
                }
                a
            }
        };
        meshharbor_core::guards::require_member_or_active_admin(
            &state.core,
            candidate.tenant_id,
            caller_user_id,
            true,
        )
        .await?;
        (candidate, None)
    } else {
        let (tenant, perms, _is_admin) =
            resolve_member_vpn_admin(state, tid, caller_user_id).await?;
        let candidate = state
            .fleet
            .agents
            .find_live_in_tenant(tid, aid)
            .await
            .map_err(|_| ApiError::NotFound("Device not found".to_string()))?;
        if candidate.owner_user_id != caller_user_id {
            return Err(ApiError::Forbidden(
                "You can only open the VPN panel for your own devices".to_string(),
            ));
        }
        (candidate, Some((tenant.owner_id, perms)))
    };

    if !is_padmin {
        if agent.is_guest || agent.external_contained {
            return Err(ApiError::Forbidden(
                "Guest or externally contained devices cannot use Smart Mesh VPN".to_string(),
            ));
        }
        let invite = meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, aid)
            .await
            .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
        let contained = meshharbor_core::containment::is_agent_contained(
            &state.core,
            aid,
            meshharbor_id::now_ms_truncated(),
        )
        .await?;
        let node = state
            .overlay_nodes
            .find_live_by_agent(agent.tenant_id, aid)
            .await?;
        let is_temp =
            invite.is_some() || contained || node.as_ref().is_some_and(|n| n.temporary.is_some());
        if is_temp {
            return Err(ApiError::Forbidden(
                "Temporary or externally contained devices cannot use Smart Mesh VPN".to_string(),
            ));
        }

        if let Some((tenant_owner_id, perms)) = personal_tenant_ctx {
            let personal_owner =
                lookup_agent_personal_owner(state, agent.tenant_id, aid, node.as_ref()).await;
            if !can_manage_vpn_gateway(
                tenant_owner_id,
                caller_user_id,
                perms,
                agent.owner_user_id,
                personal_owner,
                is_temp,
            ) {
                return Err(ApiError::Forbidden(
                    "Managing this device's VPN panel requires personal device ownership or organization admin authority"
                        .to_string(),
                ));
            }
        }

        meshharbor_core::grants::require(
            &state.core,
            agent.tenant_id,
            caller_user_id,
            aid,
            meshharbor_core::grants::Capability::Manage,
        )
        .await?;
    } else {
        tracing::info!(
            operator = %caller_user_id,
            agent_id = %aid,
            target_tenant = %agent.tenant_id,
            is_guest = agent.is_guest,
            "platform superadmin: authorized direct VPN panel access"
        );
    }

    Ok((agent, is_padmin))
}

#[derive(Debug, Serialize)]
pub struct VpnDeviceSummaryItem {
    pub agent_id: String,
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_name: Option<String>,
    pub owner_user_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_display_name: Option<String>,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    pub os: String,
    pub version: String,
    pub online: bool,
    pub supports_local_panel: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_block_reason: Option<String>,
    pub enabled: bool,
    pub gateway_mode: VpnGatewayMode,
    pub route_mode: VpnRouteMode,
    #[serde(default)]
    pub gateway_modes: Vec<String>,
    #[serde(default)]
    pub allowed_exit_node_ids: Vec<String>,
    #[serde(default)]
    pub grant_exit_node_ids: Vec<String>,
    pub applied_rev: u64,
    pub apply_state: VpnGatewayApplyState,
    #[serde(default)]
    pub is_guest: bool,
    #[serde(default)]
    pub ephemeral: bool,
    #[serde(default)]
    pub is_temporary: bool,
    #[serde(default)]
    pub external_contained: bool,
    #[serde(default)]
    pub superadmin_provisioned: bool,
}

#[derive(Debug, Serialize)]
pub struct VpnDeviceListResponse {
    pub is_super_admin: bool,
    pub devices: Vec<VpnDeviceSummaryItem>,
}

/// `GET /api/tenant/{tenant_id}/vpn/devices` — list VPN-capable devices with
/// built-in panel availability:
/// - PersonalWeb Super-Admin (`trusted_superadmin_home.is_some()`): ALL non-temporary,
///   non-guest VPN devices across ALL active tenants.
/// - Personal Account: STRICTLY the caller's own eligible non-temporary, non-guest
///   VPN devices inside `tenant_id`.
pub async fn list_vpn_devices(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<VpnDeviceListResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let is_padmin =
        meshharbor_core::grants::platform::trusted_superadmin_home(&state.core, auth.user_id)
            .await
            .is_some();

    let mut tenants_by_id: HashMap<ObjectId, meshharbor_db::models::tenant::Tenant> =
        HashMap::new();
    let mut personal_ctx: Option<(ObjectId, u64)> = None;
    let agents: Vec<Agent> = if is_padmin {
        meshharbor_core::guards::require_member_or_active_admin(
            &state.core,
            tid,
            auth.user_id,
            true,
        )
        .await?;
        let active_tids: Vec<ObjectId> = sqlx::query_scalar(
            "SELECT id FROM tenants WHERE deleted_at IS NULL AND NOT is_archived",
        )
        .fetch_all(state.core.db.pool())
        .await
        .map_err(meshharbor_services::dao::base::map_pg_err)?;
        for t in state.tenants.find_by_ids(&active_tids).await? {
            if let Some(id) = t.id {
                tenants_by_id.insert(id, t);
            }
        }
        state
            .fleet
            .agents
            .list_all_active()
            .await?
            .into_iter()
            .filter(|a| tenants_by_id.contains_key(&a.tenant_id))
            .collect()
    } else {
        let (tenant, perms, _is_admin) =
            resolve_member_vpn_admin(&state, tid, auth.user_id).await?;
        personal_ctx = Some((tenant.owner_id, perms));
        tenants_by_id.insert(tid, tenant);
        state
            .fleet
            .agents
            .list_all_active_for_tenant(tid)
            .await?
            .into_iter()
            .filter(|a| {
                !a.is_guest
                    && !a.external_contained
                    && a.owner_user_id == auth.user_id
            })
            .collect()
    };

    // Collect tenant-scoped temporary agents, overlay nodes, and gateway configs in batches.
    // Propagate temporary-device lookup errors fail-closed (never silently swallow).
    let touched_tids: HashSet<ObjectId> = agents.iter().map(|a| a.tenant_id).collect();
    let mut temp_agents: HashSet<ObjectId> = HashSet::new();
    let mut cfg_by_agent: HashMap<ObjectId, VpnGatewayConfig> = HashMap::new();
    let mut node_by_agent: HashMap<ObjectId, OverlayNode> = HashMap::new();
    let mut sa_provisioned_agents: HashSet<ObjectId> = HashSet::new();
    for t_id in &touched_tids {
        let tset = meshharbor_mod_fleet::device_invite::temporary_agent_ids_in_tenant(
            &state.fleet,
            *t_id,
        )
        .await
        .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
        temp_agents.extend(tset);

        let nodes = state.vpn.list_live_nodes_for_tenant(*t_id).await?;
        for n in nodes {
            if let NodeRef::Agent { agent_id } = n.node_ref {
                if n.temporary.is_some() {
                    temp_agents.insert(agent_id);
                }
                node_by_agent.insert(agent_id, n);
            }
        }

        let cfgs = state.vpn.list_gateway_configs(*t_id).await?;
        for cfg in cfgs {
            cfg_by_agent.insert(cfg.agent_id, cfg);
        }
        if is_padmin
            && let Ok(pset) = state.vpn.list_superadmin_provisioned_agents(*t_id).await
        {
            sa_provisioned_agents.extend(pset);
        }
    }

    let owner_ids: Vec<ObjectId> = agents
        .iter()
        .map(|a| a.owner_user_id)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let users_by_id: HashMap<ObjectId, meshharbor_db::models::user::User> = if owner_ids.is_empty()
    {
        HashMap::new()
    } else {
        state
            .users
            .find_by_ids(&owner_ids)
            .await?
            .into_iter()
            .filter_map(|u| u.id.map(|id| (id, u)))
            .collect()
    };

    let now_ts = meshharbor_id::now_ms_truncated();
    let mut grant_exits_cache: HashMap<(ObjectId, ObjectId), Vec<String>> = HashMap::new();
    let mut devices = Vec::new();
    for agent in agents {
        let Some(aid) = agent.id else { continue };
        let is_temporary = temp_agents.contains(&aid);
        if !is_padmin {
            if is_temporary {
                continue;
            }
            if meshharbor_core::containment::is_agent_contained(&state.core, aid, now_ts).await? {
                continue;
            }
        }
        if let Some((tenant_owner_id, perms)) = personal_ctx {
            let personal_owner = lookup_agent_personal_owner(
                &state,
                agent.tenant_id,
                aid,
                node_by_agent.get(&aid),
            )
            .await;
            if !can_manage_vpn_gateway(
                tenant_owner_id,
                auth.user_id,
                perms,
                agent.owner_user_id,
                personal_owner,
                false,
            ) {
                continue;
            }
        }
        let cfg = cfg_by_agent.get(&aid);
        let live_caps = state
            .fleet
            .rc_hub
            .agent_vpn_caps(aid)
            .or_else(|| agent.capabilities.vpn.clone())
            .or_else(|| cfg.and_then(|c| c.live_caps.clone().map(vpn_caps_to_wire)));
        if !is_padmin && !is_remote_vpn_manageable(live_caps.as_ref(), cfg.is_some()) {
            continue;
        }
        let online =
            matches!(agent.status, AgentStatus::Online) || state.fleet.rc_hub.is_agent_online(aid);
        let (mut supports_local_panel, mut panel_block_reason) =
            agent_panel_support_state(&agent, live_caps.as_ref());
        if is_padmin
            && !supports_local_panel
            && panel_block_reason == Some("primary_org_required")
            && agent_supports_vpn_local_api_proxy(&agent.agent_version, live_caps.as_ref())
        {
            supports_local_panel = true;
            panel_block_reason = None;
        }
        let gateway_modes = live_caps
            .as_ref()
            .map(|c| c.gateway_modes.clone())
            .unwrap_or_default();
        let tenant_name = tenants_by_id.get(&agent.tenant_id).map(|t| t.name.clone());
        let owner = users_by_id.get(&agent.owner_user_id);
        let owner_email = owner.map(|u| u.email.clone()).filter(|s| !s.is_empty());
        let owner_display_name = owner
            .map(|u| u.display_name.clone())
            .filter(|s| !s.is_empty());
        let entitlement_uid = cfg
            .map(|c| c.entitlement_user_id)
            .unwrap_or(agent.owner_user_id);
        let grant_exit_node_ids =
            if let Some(cached) = grant_exits_cache.get(&(agent.tenant_id, entitlement_uid)) {
                cached.clone()
            } else {
                let resolved =
                    resolve_entitlement_grant_exit_node_ids(&state, agent.tenant_id, entitlement_uid)
                        .await
                        .unwrap_or_default();
                grant_exits_cache.insert((agent.tenant_id, entitlement_uid), resolved.clone());
                resolved
            };

        let (enabled, gateway_mode, route_mode, allowed_exit_node_ids, applied_rev, apply_state) =
            match cfg {
                Some(c) => (
                    c.enabled,
                    gateway_mode_to_wire(c.gateway_mode),
                    route_mode_to_wire(c.route_mode),
                    c.allowed_exit_node_ids
                        .iter()
                        .map(ObjectId::to_hex)
                        .collect(),
                    c.applied_rev,
                    apply_state_to_wire(c.apply_state),
                ),
                None => (
                    false,
                    VpnGatewayMode::Off,
                    VpnRouteMode::Rule,
                    Vec::new(),
                    0,
                    VpnGatewayApplyState::Pending,
                ),
            };

        devices.push(VpnDeviceSummaryItem {
            agent_id: aid.to_hex(),
            tenant_id: agent.tenant_id.to_hex(),
            tenant_name,
            owner_user_id: agent.owner_user_id.to_hex(),
            owner_email,
            owner_display_name,
            name: agent.name.clone(),
            display_name: agent.display_name.clone(),
            os: format!("{:?}", agent.os).to_ascii_lowercase(),
            version: agent.agent_version.clone(),
            online,
            supports_local_panel,
            panel_block_reason: panel_block_reason.map(str::to_string),
            enabled,
            gateway_mode,
            route_mode,
            gateway_modes,
            allowed_exit_node_ids,
            grant_exit_node_ids,
            applied_rev,
            apply_state,
            is_guest: agent.is_guest,
            ephemeral: agent.ephemeral,
            is_temporary,
            external_contained: agent.external_contained,
            superadmin_provisioned: sa_provisioned_agents.contains(&aid),
        });
    }

    devices.sort_by(|a, b| {
        b.online
            .cmp(&a.online)
            .then_with(|| b.enabled.cmp(&a.enabled))
            .then_with(|| {
                let al = a.display_name.as_deref().unwrap_or(&a.name).to_lowercase();
                let bl = b.display_name.as_deref().unwrap_or(&b.name).to_lowercase();
                al.cmp(&bl)
            })
            .then_with(|| a.agent_id.cmp(&b.agent_id))
    });

    Ok(Json(VpnDeviceListResponse {
        is_super_admin: is_padmin,
        devices,
    }))
}

#[derive(Debug, Serialize)]
pub struct VpnSelectableExitSummary {
    pub node_id: String,
    pub display_name: String,
    pub region: String,
    pub region_label: String,
    pub online: bool,
}

#[derive(Debug, Serialize)]
pub struct VpnDevicePanelMetaResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub agent_name: String,
    pub os: String,
    pub version: String,
    pub online: bool,
    pub supports_local_panel: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_block_reason: Option<String>,
    pub is_super_admin: bool,
    pub can_update: bool,
    pub allowed_exit_node_ids: Vec<String>,
    pub grant_exit_node_ids: Vec<String>,
    pub selectable_exits: Vec<VpnSelectableExitSummary>,
}

async fn resolve_device_selectable_exits(
    state: &NetworkState,
    device_tenant_id: ObjectId,
    entitlement_user_id: ObjectId,
) -> Result<Vec<VpnSelectableExitSummary>, ApiError> {
    let eff_tenant =
        resolve_effective_vpn_tenant(state, device_tenant_id, entitlement_user_id).await?;
    let eff_tid = eff_tenant.tenant_id();
    let allowed_ids =
        resolve_entitlement_allowed_exit_ids(state, device_tenant_id, entitlement_user_id).await?;
    if allowed_ids.is_empty() {
        return Ok(Vec::new());
    }
    let live_nodes = state.vpn.list_live_nodes_for_tenant(eff_tid).await?;
    let eff_agents = state
        .fleet
        .agents
        .list_all_active_for_tenant(eff_tid)
        .await
        .unwrap_or_default();
    let display_names = build_display_name_map(&eff_agents);
    let mut exits: Vec<VpnSelectableExitSummary> = live_nodes
        .into_iter()
        .filter_map(|node| {
            let nid = node.id?;
            if !allowed_ids.contains(&nid) {
                return None;
            }
            let agent_id = match node.node_ref {
                NodeRef::Agent { agent_id } => Some(agent_id),
                NodeRef::TunnelClient { .. } => None,
            };
            let display_name = normalize_node_display_name(
                agent_id.and_then(|aid| display_names.get(&aid).map(String::as_str)),
                &node.name,
            )
            .unwrap_or_else(|| node.name.clone());
            Some(VpnSelectableExitSummary {
                node_id: nid.to_hex(),
                display_name,
                region: node.vpn_region.unwrap_or_default(),
                region_label: node.vpn_region_label.unwrap_or_default(),
                online: matches!(node.status, AgentStatus::Online),
            })
        })
        .collect();
    exits.sort_by(|a, b| {
        a.region
            .cmp(&b.region)
            .then_with(|| a.display_name.to_lowercase().cmp(&b.display_name.to_lowercase()))
            .then_with(|| a.node_id.cmp(&b.node_id))
    });
    Ok(exits)
}

/// `GET /api/tenant/{tenant_id}/vpn/device/{agent_id}/panel-meta`
pub async fn get_device_vpn_panel_meta(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
) -> Result<Json<VpnDevicePanelMetaResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (agent, is_padmin) =
        authorize_device_vpn_panel_caller(&state, tid, aid, auth.user_id).await?;
    let cfg = state.vpn.find_gateway_config(agent.tenant_id, aid).await?;
    let live_caps = state
        .fleet
        .rc_hub
        .agent_vpn_caps(aid)
        .or_else(|| agent.capabilities.vpn.clone())
        .or_else(|| {
            cfg.as_ref()
                .and_then(|c| c.live_caps.clone().map(vpn_caps_to_wire))
        });
    let online =
        matches!(agent.status, AgentStatus::Online) || state.fleet.rc_hub.is_agent_online(aid);
    let (mut supports_local_panel, mut panel_block_reason) =
        agent_panel_support_state(&agent, live_caps.as_ref());
    if is_padmin
        && !supports_local_panel
        && panel_block_reason == Some("primary_org_required")
        && agent_supports_vpn_local_api_proxy(&agent.agent_version, live_caps.as_ref())
    {
        supports_local_panel = true;
        panel_block_reason = None;
    }
    let agent_name = agent
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&agent.name)
        .to_string();
    let entitlement_uid = cfg
        .as_ref()
        .map(|c| c.entitlement_user_id)
        .unwrap_or(agent.owner_user_id);
    let grant_exit_node_ids =
        resolve_entitlement_grant_exit_node_ids(&state, agent.tenant_id, entitlement_uid)
            .await
            .unwrap_or_default();
    let selectable_exits =
        resolve_device_selectable_exits(&state, agent.tenant_id, entitlement_uid)
            .await
            .unwrap_or_default();
    let allowed_exit_node_ids = cfg
        .map(|c| {
            c.allowed_exit_node_ids
                .into_iter()
                .map(|id| id.to_hex())
                .collect()
        })
        .unwrap_or_default();

    Ok(Json(VpnDevicePanelMetaResponse {
        agent_id: aid.to_hex(),
        tenant_id: agent.tenant_id.to_hex(),
        agent_name,
        os: format!("{:?}", agent.os).to_ascii_lowercase(),
        version: agent.agent_version.clone(),
        online,
        supports_local_panel,
        panel_block_reason: panel_block_reason.map(str::to_string),
        is_super_admin: is_padmin,
        can_update: is_padmin && online,
        allowed_exit_node_ids,
        grant_exit_node_ids,
        selectable_exits,
    }))
}

/// `GET /api/tenant/{tenant_id}/vpn/device/{agent_id}/panel`
///
/// Serves the unified single-file zero-dependency VPN management panel HTML with
/// `window.__MH_VPN_API_BASE__` & `window.__MH_VPN_CENTRAL_AUTH__ = true`.
/// Deliberately omits `X-Frame-Options` and emits an explicit per-mode
/// `Content-Security-Policy` (`frame-ancestors 'self'` for personal sessions,
/// configured PersonalWeb ancestor origins for trusted super-admin sessions)
/// without affecting direct `:19090` `DENY` protection.
pub async fn get_device_vpn_panel(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, agent_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (_agent, is_padmin) =
        authorize_device_vpn_panel_caller(&state, tid, aid, auth.user_id).await?;
    let html = render_central_proxied_panel_html(EMBEDDED_DEVICE_VPN_PANEL_HTML);
    let csp = build_central_panel_csp(
        is_padmin,
        &state.core.settings.app.frontend_url,
        &state.core.settings.public_ingress.base_public_url,
        &state.core.settings.app.cors_origins,
    );
    let csp_header = HeaderValue::from_str(&csp)
        .unwrap_or_else(|_| HeaderValue::from_static(VPN_PANEL_CENTRAL_CSP_BASE));
    Ok((
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (header::CONTENT_SECURITY_POLICY, csp_header),
        ],
        html,
    )
        .into_response())
}

/// `GET|POST|PUT|DELETE /api/tenant/{tenant_id}/vpn/device/{agent_id}/panel/api/local-vpn/{*rest}`
pub async fn proxy_device_vpn_local_api(
    State(state): State<NetworkState>,
    auth: AuthUser,
    method: axum::http::Method,
    headers: axum::http::HeaderMap,
    axum::extract::OriginalUri(orig_uri): axum::extract::OriginalUri,
    Path((tenant_id, agent_id, _rest)): Path<(String, String, String)>,
    axum::extract::RawQuery(raw_query): axum::extract::RawQuery,
    body: axum::body::Bytes,
) -> Result<Response, ApiError> {
    let method_str = match method.as_str() {
        "GET" | "POST" | "PUT" | "DELETE" => method.as_str().to_string(),
        _ => {
            return Ok((
                StatusCode::METHOD_NOT_ALLOWED,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(serde_json::json!({ "error": "method not allowed" })),
            )
                .into_response());
        }
    };
    if method_str != "GET" {
        let has_xrw = headers
            .get("x-requested-with")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| !v.trim().is_empty());
        let is_json_ct = headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("application/json")
            });
        if !has_xrw && !is_json_ct {
            return Err(ApiError::Forbidden(
                "Cross-site form mutations are forbidden on device VPN proxy API".into(),
            ));
        }
    }

    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let aid = parse_oid(&agent_id, "agent_id")?;
    let (agent, is_padmin) =
        authorize_device_vpn_panel_caller(&state, tid, aid, auth.user_id).await?;

    let raw_rest = extract_raw_local_vpn_proxy_rest(orig_uri.path())?;
    let canonical_path = validate_local_vpn_proxy_rest(&method_str, raw_rest)?;
    let max_bytes = if canonical_path == "/api/local-vpn/profile-doc" {
        VPN_LOCAL_API_PROXY_MAX_PROFILE_DOC_BYTES
    } else {
        VPN_LOCAL_API_PROXY_MAX_BODY_BYTES
    };
    if body.len() > max_bytes {
        return Ok((
            StatusCode::PAYLOAD_TOO_LARGE,
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(serde_json::json!({
                "error": format!("request body exceeds {} KiB limit", max_bytes / 1024),
            })),
        )
            .into_response());
    }
    let body_str = String::from_utf8(body.to_vec())
        .map_err(|_| ApiError::BadRequest("Request body must be valid UTF-8".into()))?;

    // Hydrate Hub VPN caps from the live agent row if hello reconciliation is still racing.
    if state.fleet.rc_hub.agent_vpn_caps(aid).is_none()
        && let Some(caps) = agent.capabilities.vpn.clone()
    {
        state.fleet.rc_hub.set_agent_vpn_caps(aid, Some(caps));
    }
    let live_caps = state
        .fleet
        .rc_hub
        .agent_vpn_caps(aid)
        .or_else(|| agent.capabilities.vpn.clone());
    let (mut supports_panel, mut block_reason) =
        agent_panel_support_state(&agent, live_caps.as_ref());
    if is_padmin
        && !supports_panel
        && block_reason == Some("primary_org_required")
        && agent_supports_vpn_local_api_proxy(&agent.agent_version, live_caps.as_ref())
    {
        supports_panel = true;
        block_reason = None;
    }
    if !supports_panel {
        let code = block_reason.unwrap_or("agent_upgrade_required");
        let message = if code == "primary_org_required" {
            "Built-in VPN panel is only available on the device's primary organization enrollment"
        } else {
            "Device agent must be updated to v8 or newer to use the built-in VPN panel"
        };
        return Ok((
            StatusCode::NOT_IMPLEMENTED,
            [
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
                (
                    header::X_CONTENT_TYPE_OPTIONS,
                    HeaderValue::from_static("nosniff"),
                ),
            ],
            Json(serde_json::json!({
                "error": code,
                "message": message,
                "version": agent.agent_version,
            })),
        )
            .into_response());
    }

    let timeout = proxy_timeout_for_local_vpn_path(&canonical_path);
    let query = raw_query.filter(|q| !q.is_empty());
    let resp = match state
        .fleet
        .rc_hub
        .proxy_vpn_local_api(
            aid,
            agent.tenant_id,
            method_str,
            canonical_path,
            query,
            body_str,
            timeout,
        )
        .await
    {
        Ok(r) => r,
        Err(HubError::AgentOffline(_)) => {
            return Ok((
                StatusCode::SERVICE_UNAVAILABLE,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(serde_json::json!({
                    "error": "device_offline",
                    "message": "Device is currently offline",
                })),
            )
                .into_response());
        }
        Err(HubError::ExecTimeout(_)) => {
            return Ok((
                StatusCode::GATEWAY_TIMEOUT,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(serde_json::json!({
                    "error": "proxy_timeout",
                    "message": "Device VPN panel request timed out",
                })),
            )
                .into_response());
        }
        Err(HubError::ExecUnsupported(_)) => {
            return Ok((
                StatusCode::NOT_IMPLEMENTED,
                [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
                Json(serde_json::json!({
                    "error": "agent_upgrade_required",
                    "message": "Device does not advertise VPN local panel capability",
                })),
            )
                .into_response());
        }
        Err(other) => {
            return Err(ApiError::Internal(format!(
                "VPN local API proxy failed: {other}"
            )));
        }
    };

    let status = StatusCode::from_u16(resp.status)
        .ok()
        .filter(|s| s.as_u16() >= 200 && s.as_u16() < 600)
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = sanitize_proxy_api_content_type(&resp.content_type);
    Ok((
        status,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        resp.body,
    )
        .into_response())
}

// ── 7. Server-Hosted Downloadable VPN Routing Templates ─────────────────────

#[derive(Debug, Serialize)]
pub struct VpnTemplateListResponse {
    pub templates: Vec<VpnTemplateSummaryWire>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PutAdminVpnTemplateRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub raw_yaml: String,
}

async fn resolve_allowed_template_preset(
    state: &NetworkState,
    tenant_id: ObjectId,
    raw: &str,
) -> Result<String, ApiError> {
    let slug = validate_template_id(raw).map_err(ApiError::Validation)?;
    if slug == NONE_TEMPLATE_PRESET {
        return Ok(slug);
    }
    match crate::vpn_templates::load_tenant_template(state, tenant_id, &slug).await {
        Ok(Some(_)) => Ok(slug),
        Ok(None) => Err(ApiError::Validation(format!(
            "unsupported template_preset {raw:?}; expected xboard, none, or an uploaded server template id"
        ))),
        Err(err) => Err(ApiError::Internal(format!(
            "VPN template '{slug}' is invalid or unavailable: {err}"
        ))),
    }
}

fn etag_matches(headers: &HeaderMap, sha256: &str) -> bool {
    headers
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|raw| raw.split(','))
        .any(|token| {
            let cleaned = token
                .trim()
                .trim_start_matches("W/")
                .trim_matches('"');
            cleaned == "*" || cleaned.eq_ignore_ascii_case(sha256)
        })
}

fn template_download_response(headers: &HeaderMap, tpl: VpnTemplatePayloadWire) -> Response {
    // Emit an RFC 9110 weak ETag `W/"<sha256>"` because `tpl.sha256` hashes
    // semantic routing content `(id, groups, rules)` rather than metadata bytes
    // (`name`, `description`, `updated_at`). Weak comparison keeps `If-None-Match`
    // 304 behavior intact for clients sending either `"<sha>"` or `W/"<sha>"`.
    let etag_val = format!("W/\"{}\"", tpl.sha256);
    if etag_matches(headers, &tpl.sha256) {
        let mut resp = StatusCode::NOT_MODIFIED.into_response();
        if let Ok(hv) = HeaderValue::from_str(&etag_val) {
            resp.headers_mut().insert(header::ETAG, hv);
        }
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, must-revalidate"),
        );
        return resp;
    }
    let mut resp = Json(tpl).into_response();
    if let Ok(hv) = HeaderValue::from_str(&etag_val) {
        resp.headers_mut().insert(header::ETAG, hv);
    }
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, must-revalidate"),
    );
    resp
}

/// `GET /api/tenant/{tenant_id}/vpn/templates`
pub async fn list_templates(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path(tenant_id): Path<String>,
) -> Result<Json<VpnTemplateListResponse>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _ = resolve_member_vpn_admin(&state, tid, auth.user_id).await?;
    let effective_tid = resolve_effective_vpn_tenant(&state, tid, auth.user_id)
        .await?
        .tenant_id();
    let templates = crate::vpn_templates::load_tenant_templates(&state, effective_tid).await;
    let summaries = crate::vpn_templates::summarize_templates(&templates);
    Ok(Json(VpnTemplateListResponse {
        templates: summaries,
    }))
}

/// `GET /api/tenant/{tenant_id}/vpn/templates/{template_id}` (supports `If-None-Match` → `304`).
pub async fn get_template(
    State(state): State<NetworkState>,
    auth: AuthUser,
    headers: HeaderMap,
    Path((tenant_id, template_id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _ = resolve_member_vpn_admin(&state, tid, auth.user_id).await?;
    let effective_tid = resolve_effective_vpn_tenant(&state, tid, auth.user_id)
        .await?
        .tenant_id();
    let id = validate_template_id(&template_id).map_err(ApiError::Validation)?;
    let tpl = crate::vpn_templates::load_tenant_template(&state, effective_tid, &id)
        .await
        .map_err(|err| ApiError::Internal(format!("VPN template '{id}' failed to load: {err}")))?
        .ok_or_else(|| ApiError::NotFound(format!("VPN template '{id}' not found")))?;
    Ok(template_download_response(&headers, tpl))
}

/// `GET /api/agent/self/vpn/templates/{template_id}`
///
/// Agent-JWT-authenticated template download for `meshharbord` daemons & OpenWrt routers
/// (supports `If-None-Match` → `304`, unconditionally rejects invited/temporary agents).
pub async fn get_agent_self_template(
    State(state): State<NetworkState>,
    headers: HeaderMap,
    Path(template_id): Path<String>,
) -> Result<Response, ApiError> {
    let auth_agent = meshharbor_mod_fleet::auth_agent::authenticate(&state.fleet, &headers).await?;
    let invite_grant =
        meshharbor_mod_fleet::device_invite::grant_for_agent(&state.fleet, auth_agent.agent_id)
            .await
            .map_err(|e| ApiError::Internal(format!("temporary device check: {e:?}")))?;
    let contained = meshharbor_core::containment::is_agent_contained(
        &state.core,
        auth_agent.agent_id,
        meshharbor_id::now_ms_truncated(),
    )
    .await?;
    let node = state
        .overlay_nodes
        .find_live_by_agent(auth_agent.tenant_id, auth_agent.agent_id)
        .await?;
    let restricted =
        invite_grant.is_some() || contained || node.as_ref().is_some_and(|n| n.temporary.is_some());
    if restricted
        && !state
            .vpn
            .is_gateway_superadmin_provisioned(auth_agent.agent_id)
            .await
            .unwrap_or(false)
    {
        return Err(ApiError::Forbidden(
            "invited/guest or externally contained (receive-only) devices are forbidden from Smart Mesh VPN"
                .to_string(),
        ));
    }

    let gw_cfg = state
        .vpn
        .find_gateway_config(auth_agent.tenant_id, auth_agent.agent_id)
        .await?;
    let entitlement_uid = gw_cfg
        .as_ref()
        .map(|cfg| cfg.entitlement_user_id)
        .unwrap_or(auth_agent.agent.owner_user_id);
    let effective_tid =
        if resolve_member_vpn_admin(&state, auth_agent.tenant_id, entitlement_uid)
            .await
            .is_ok()
        {
            resolve_effective_vpn_tenant(&state, auth_agent.tenant_id, entitlement_uid)
                .await?
                .tenant_id()
        } else {
            auth_agent.tenant_id
        };

    let id = validate_template_id(&template_id).map_err(ApiError::Validation)?;
    let tpl = crate::vpn_templates::load_tenant_template(&state, effective_tid, &id)
        .await
        .map_err(|err| ApiError::Internal(format!("VPN template '{id}' failed to load: {err}")))?
        .ok_or_else(|| ApiError::NotFound(format!("VPN template '{id}' not found")))?;
    Ok(template_download_response(&headers, tpl))
}

/// `PUT /api/tenant/{tenant_id}/vpn/admin/templates/{template_id}`
///
/// Admin endpoint to upload or update a ClashMeta YAML routing template on the server.
/// Validates & parses immediately, stores in `vpn_templates`, bumps `sha256`, and notifies
/// connected VPN clients so they download the updated template without rebuilding binaries.
pub async fn put_admin_template(
    State(state): State<NetworkState>,
    auth: AuthUser,
    Path((tenant_id, template_id)): Path<(String, String)>,
    Json(body): Json<PutAdminVpnTemplateRequest>,
) -> Result<Json<VpnTemplatePayloadWire>, ApiError> {
    let tid = parse_oid(&tenant_id, "tenant_id")?;
    let _tenant = require_vpn_admin(&state, tid, auth.user_id).await?;
    let id = validate_template_id(&template_id).map_err(ApiError::Validation)?;
    if id == NONE_TEMPLATE_PRESET {
        return Err(ApiError::Validation(
            "built-in 'none' template cannot be overwritten".to_string(),
        ));
    }
    if body.raw_yaml.trim().is_empty() {
        return Err(ApiError::Validation(
            "raw_yaml must not be empty".to_string(),
        ));
    }
    if body.raw_yaml.len() > MAX_TEMPLATE_YAML_BYTES {
        return Err(ApiError::Validation(format!(
            "raw_yaml exceeds maximum size of {MAX_TEMPLATE_YAML_BYTES} bytes"
        )));
    }

    let parsed = crate::vpn_templates::parse_clashmeta_yaml(
        &id,
        body.name.as_deref(),
        body.description.as_deref(),
        &body.raw_yaml,
        Some(chrono::Utc::now().to_rfc3339()),
    )
    .map_err(ApiError::Validation)?;

    let saved = state
        .vpn
        .upsert_template(
            tid,
            &id,
            &parsed.name,
            &parsed.description,
            &body.raw_yaml,
            &parsed.sha256,
            parsed.groups.len() as u32,
            parsed.rules.len() as u32,
            auth.user_id,
        )
        .await?;

    let mut out = parsed;
    out.updated_at = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(
        saved.updated_at.timestamp_millis(),
    )
    .map(|dt| dt.to_rfc3339());

    // Notify tenant devices so clients pick up the updated template_sha256 immediately.
    notify_vpn_sync(&state, tid, "topology", None, None).await;
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::models::{
        AgentStatus, NodeRef, OverlayNode, TemporaryMark, VpnNodeRole,
    };

    fn mk_node(tid: ObjectId, name: &str, role: VpnNodeRole, temporary: bool) -> OverlayNode {
        let now = now_ms_truncated();
        OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: format!("m-{name}"),
            name: name.to_string(),
            overlay_ip: "100.64.0.1".to_string(),
            wg_public_key: format!("pk-{name}"),
            key_epoch: 0,
            retired_wg_keys: vec![],
            key_issued_at: Some(now),
            key_ttl_secs: None,
            key_expires_at: None,
            key_revoked_at: None,
            reauth_required: false,
            endpoints: vec![],
            lan_endpoints: vec![],
            srflx_endpoints: vec![],
            srflx_nat: None,
            caps: None,
            caps_measured_at: None,
            udp_dialer_ok: None,
            relay_home: None,
            warm_relay_endpoint: None,
            supports_quic: false,
            supports_relay_single: false,
            supports_derp: true,
            supports_forced_derp: false,
            supports_server_relay_strategy: false,
            supports_derp_floor: false,
            supports_overlay_echo: false,
            supports_p2pctl: false,
            supports_org_relay: false,
            advertised_routes: vec![],
            approved_routes: vec![],
            routes_zone: None,
            is_exit_node: role.is_exit(),
            route_offer_withheld: None,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: role,
            vpn_region: Some("HK".into()),
            vpn_region_label: None,
            vpn_public_host: None,
            vpn_flow_port: Some(18443),
            vpn_endpoints: vec![],
            vpn_node_secret_config: None,
            vpn_traffic_multiplier: 1.0,
            status: AgentStatus::Online,
            last_seen_at: now,
            created_at: now,
            updated_at: now,
            temporary: temporary.then(|| TemporaryMark {
                feature_grants: vec![],
                ssh_port: None,
                invite_id: ObjectId::new(),
                inviter_user_id: ObjectId::new(),
                allow_role_ids: vec![],
                also_user_ids: vec![],
            }),
            deleted_at: None,
        }
    }

    #[test]
    fn validate_transit_chains_spec_enforces_hops_duplicates_exit_exclusion_and_roles() {
        let tid = ObjectId::new();
        let n0 = mk_node(tid, "h0", VpnNodeRole::Entry, false);
        let n1 = mk_node(tid, "h1", VpnNodeRole::Both, false);
        let n2 = mk_node(tid, "h2", VpnNodeRole::Entry, false);
        let n3 = mk_node(tid, "h3", VpnNodeRole::Both, false);
        let n4 = mk_node(tid, "h4", VpnNodeRole::Entry, false);
        let exit_only = mk_node(tid, "exit", VpnNodeRole::Exit, false);
        let temp_entry = mk_node(tid, "temp", VpnNodeRole::Entry, true);

        let nodes = vec![
            n0.clone(),
            n1.clone(),
            n2.clone(),
            n3.clone(),
            n4.clone(),
            exit_only.clone(),
            temp_entry.clone(),
        ];
        let id0 = n0.id.unwrap().to_hex();
        let id1 = n1.id.unwrap().to_hex();
        let id2 = n2.id.unwrap().to_hex();
        let id3 = n3.id.unwrap().to_hex();
        let id4 = n4.id.unwrap().to_hex();
        let id_exit = exit_only.id.unwrap().to_hex();
        let id_temp = temp_entry.id.unwrap().to_hex();

        let mut caps = HashMap::new();
        for n in &nodes {
            if let NodeRef::Agent { agent_id } = n.node_ref {
                caps.insert(
                    agent_id,
                    VpnCaps {
                        entry: n.vpn_role.is_entry(),
                        exit: n.vpn_role.is_exit(),
                        chain_mhvf: true,
                        ..Default::default()
                    },
                );
            }
        }

        // Valid 4-hop + 1-hop chains sorted by priority with normalized regions.
        let ok = validate_transit_chains_spec(
            &[
                VpnTransitChainWire {
                    name: "  Backup 1-hop ".into(),
                    hop_node_ids: vec![id0.clone()],
                    client_regions: vec!["cn".into(), "CN".into()],
                    priority: 10,
                },
                VpnTransitChainWire {
                    name: "Primary 4-hop".into(),
                    hop_node_ids: vec![id0.clone(), id1.clone(), id2.clone(), id3.clone()],
                    client_regions: vec!["cn".into()],
                    priority: 1,
                },
            ],
            exit_only.id,
            &nodes,
            &caps,
        )
        .expect("valid chains should pass");
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[0].name, "Primary 4-hop");
        assert_eq!(ok[0].hop_node_ids.len(), 4);
        assert_eq!(ok[1].name, "Backup 1-hop");
        assert_eq!(ok[1].client_regions, vec!["CN".to_string()]);

        // Reject legacy intermediate hop lacking `chain_mhvf`.
        let mut legacy_hop_caps = caps.clone();
        if let NodeRef::Agent { agent_id } = n2.node_ref {
            legacy_hop_caps.insert(
                agent_id,
                VpnCaps {
                    chain_mhvf: false,
                    ..Default::default()
                },
            );
        }
        assert!(
            validate_transit_chains_spec(
                &[VpnTransitChainWire {
                    name: "legacy-hop".into(),
                    hop_node_ids: vec![id0.clone(), id2.clone()],
                    client_regions: vec![],
                    priority: 0,
                }],
                exit_only.id,
                &nodes,
                &legacy_hop_caps,
            )
            .is_err(),
            "hop lacking chain_mhvf capability must be rejected"
        );

        // Reject legacy final Exit lacking `chain_mhvf`.
        let mut legacy_exit_caps = caps.clone();
        if let NodeRef::Agent { agent_id } = exit_only.node_ref {
            legacy_exit_caps.insert(
                agent_id,
                VpnCaps {
                    exit: true,
                    chain_mhvf: false,
                    ..Default::default()
                },
            );
        }
        assert!(
            validate_transit_chains_spec(
                &[VpnTransitChainWire {
                    name: "legacy-exit".into(),
                    hop_node_ids: vec![id0.clone()],
                    client_regions: vec![],
                    priority: 0,
                }],
                exit_only.id,
                &nodes,
                &legacy_exit_caps,
            )
            .is_err(),
            "target exit lacking chain_mhvf capability must be rejected"
        );

        // P1-13: Reject router/client-only builds (`chain_mhvf: true`, `entry: false`, `exit: false`)
        // as either intermediate hop or final Exit!
        let mut router_hop_caps = caps.clone();
        if let NodeRef::Agent { agent_id } = n2.node_ref {
            router_hop_caps.insert(
                agent_id,
                VpnCaps {
                    client: true,
                    gateway: true,
                    entry: false,
                    exit: false,
                    chain_mhvf: true,
                    ..Default::default()
                },
            );
        }
        assert!(
            validate_transit_chains_spec(
                &[VpnTransitChainWire {
                    name: "router-only-hop".into(),
                    hop_node_ids: vec![id0.clone(), id2.clone()],
                    client_regions: vec![],
                    priority: 0,
                }],
                exit_only.id,
                &nodes,
                &router_hop_caps,
            )
            .is_err(),
            "router/client-only hop (entry=false, chain_mhvf=true) must be rejected"
        );

        let mut router_exit_caps = caps.clone();
        if let NodeRef::Agent { agent_id } = exit_only.node_ref {
            router_exit_caps.insert(
                agent_id,
                VpnCaps {
                    client: true,
                    gateway: true,
                    entry: false,
                    exit: false,
                    chain_mhvf: true,
                    ..Default::default()
                },
            );
        }
        assert!(
            validate_transit_chains_spec(
                &[VpnTransitChainWire {
                    name: "router-only-exit".into(),
                    hop_node_ids: vec![id0.clone()],
                    client_regions: vec![],
                    priority: 0,
                }],
                exit_only.id,
                &nodes,
                &router_exit_caps,
            )
            .is_err(),
            "router/client-only final Exit (exit=false, chain_mhvf=true) must be rejected"
        );

        // Reject 0 hops.
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "empty".into(),
                hop_node_ids: vec![],
                client_regions: vec![],
                priority: 0,
            }],
            exit_only.id,
            &nodes,
            &caps,
        )
        .is_err());

        // Reject 5 hops (> MAX_TRANSIT_CHAIN_HOPS).
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "too-long".into(),
                hop_node_ids: vec![id0.clone(), id1.clone(), id2.clone(), id3.clone(), id4],
                client_regions: vec![],
                priority: 0,
            }],
            exit_only.id,
            &nodes,
            &caps,
        )
        .is_err());

        // Reject blank name.
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "   ".into(),
                hop_node_ids: vec![id0.clone()],
                client_regions: vec![],
                priority: 0,
            }],
            exit_only.id,
            &nodes,
            &caps,
        )
        .is_err());

        // Reject duplicate hop IDs BEFORE deduplication.
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "dup-hop".into(),
                hop_node_ids: vec![id0.clone(), id1.clone(), id0.clone()],
                client_regions: vec![],
                priority: 0,
            }],
            exit_only.id,
            &nodes,
            &caps,
        )
        .is_err());

        // Reject target exit inside hop_node_ids (even if Both role!).
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "self-loop".into(),
                hop_node_ids: vec![id0.clone(), id1.clone()],
                client_regions: vec![],
                priority: 0,
            }],
            n1.id,
            &nodes,
            &caps,
        )
        .is_err());

        // Reject Exit-only node as transit hop.
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "exit-as-hop".into(),
                hop_node_ids: vec![id0.clone(), id_exit],
                client_regions: vec![],
                priority: 0,
            }],
            None,
            &nodes,
            &caps,
        )
        .is_err());

        // Reject temporary invited node as transit hop.
        assert!(validate_transit_chains_spec(
            &[VpnTransitChainWire {
                name: "temp-hop".into(),
                hop_node_ids: vec![id_temp],
                client_regions: vec![],
                priority: 0,
            }],
            exit_only.id,
            &nodes,
            &caps,
        )
        .is_err());
    }

    #[test]
    fn put_vpn_profile_request_accepts_optional_expected_revision() {
        let with_rev: PutVpnProfileRequest = serde_json::from_str(
            r#"{"route_mode":"rule","expected_revision":4,"group_selections":{"A":"B"}}"#,
        )
        .expect("expected_revision must deserialize cleanly");
        assert_eq!(with_rev.expected_revision, Some(4));

        let without_rev: PutVpnProfileRequest =
            serde_json::from_str(r#"{"route_mode":"global"}"#)
                .expect("omitted expected_revision must remain backward compatible");
        assert_eq!(without_rev.expected_revision, None);
    }

    #[test]
    fn template_etag_emits_weak_validator_and_matches_multiple_if_none_match_headers() {
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let tpl = VpnTemplatePayloadWire {
            id: "xboard".into(),
            name: "XBoard".into(),
            description: "desc".into(),
            sha256: sha.into(),
            updated_at: None,
            groups: vec![],
            rules: vec!["MATCH,DIRECT".into()],
            ..Default::default()
        };

        // Multiple `If-None-Match` headers where the second header matches -> 304 with W/"<sha>".
        let mut headers = HeaderMap::new();
        headers.append(header::IF_NONE_MATCH, HeaderValue::from_static("\"deadbeef\""));
        headers.append(
            header::IF_NONE_MATCH,
            HeaderValue::from_str(&format!("W/\"{sha}\"")).unwrap(),
        );
        assert!(etag_matches(&headers, sha));
        let resp_304 = template_download_response(&headers, tpl.clone());
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(
            resp_304.headers().get(header::ETAG).unwrap().to_str().unwrap(),
            format!("W/\"{sha}\"")
        );

        // Non-matching header -> 200 with weak ETag W/"<sha>".
        let mut miss_headers = HeaderMap::new();
        miss_headers.insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"other\""));
        assert!(!etag_matches(&miss_headers, sha));
        let resp_200 = template_download_response(&miss_headers, tpl);
        assert_eq!(resp_200.status(), StatusCode::OK);
        assert_eq!(
            resp_200.headers().get(header::ETAG).unwrap().to_str().unwrap(),
            format!("W/\"{sha}\"")
        );
    }

    #[test]
    fn profile_sync_preserves_explicit_empty_clears_and_omitted_fields() {
        let mut existing_sel = BTreeMap::new();
        existing_sel.insert("OpenAI · ChatGPT".to_string(), "🇺🇸 美国".to_string());
        let existing_rules = vec!["DOMAIN-SUFFIX,example.com,DIRECT".to_string()];

        // 1. Explicit empty `{}` and `[]` MUST authoritatively clear saved selections & rules!
        let clear_req: PutVpnProfileRequest = serde_json::from_str(
            r#"{"route_mode":"rule","group_selections":{},"custom_rules":[]}"#,
        )
        .unwrap();
        assert_eq!(clear_req.group_selections, Some(BTreeMap::new()));
        assert_eq!(clear_req.custom_rules, Some(Vec::new()));
        let (cleared_sel, cleared_rules) = resolve_profile_collections(
            clear_req.group_selections.as_ref(),
            clear_req.custom_rules.as_deref(),
            Some(&existing_sel),
            Some(&existing_rules),
        )
        .unwrap();
        assert!(cleared_sel.is_empty());
        assert!(cleared_rules.is_empty());

        // 2. Omitted fields preserve existing persisted selections & rules.
        let partial_req: PutVpnProfileRequest =
            serde_json::from_str(r#"{"route_mode":"global"}"#).unwrap();
        assert_eq!(partial_req.group_selections, None);
        assert_eq!(partial_req.custom_rules, None);
        let (kept_sel, kept_rules) = resolve_profile_collections(
            partial_req.group_selections.as_ref(),
            partial_req.custom_rules.as_deref(),
            Some(&existing_sel),
            Some(&existing_rules),
        )
        .unwrap();
        assert_eq!(kept_sel, existing_sel);
        assert_eq!(kept_rules, existing_rules);

        // 3. Wire response ALWAYS emits explicit `"group_selections":{}` and `"custom_rules":[]`.
        let wire = VpnUserProfileWire {
            route_mode: VpnRouteMode::Rule,
            template_preset: "xboard".into(),
            group_selections: BTreeMap::new(),
            custom_rules: Vec::new(),
            adblock_enabled: false,
            cn_bypass: true,
            ipv6_policy: "prefer_ipv4".into(),
            revision: 3,
        };
        let json = serde_json::to_value(&wire).unwrap();
        assert_eq!(json.get("group_selections"), Some(&serde_json::json!({})));
        assert_eq!(json.get("custom_rules"), Some(&serde_json::json!([])));
    }

    #[test]
    fn admin_node_carrier_config_and_calibrate_request_serde_and_validation() {
        use meshharbor_remote_control::models::{CarrierBillingMode, TrafficPolicy};

        let req: UpdateAdminVpnNodeRequest = serde_json::from_str(
            r#"{
                "vpn_role": "both",
                "carrier_config": {
                    "priority": 90,
                    "cpu_cores": 4,
                    "memory_mb": 4096,
                    "max_bandwidth_mbps": 500,
                    "billing_mode": "single_leg_egress",
                    "monthly_quota_bytes": 1073741824000,
                    "quota_reset_day": 15,
                    "soft_limit_pct": 75,
                    "hard_limit_pct": 92,
                    "traffic_policy": "interactive_only"
                }
            }"#,
        )
        .unwrap();
        let cfg = req.carrier_config.unwrap().normalize_and_validate().unwrap();
        assert_eq!(cfg.priority, 90);
        assert_eq!(cfg.billing_mode, CarrierBillingMode::SingleLegEgress);
        assert_eq!(cfg.traffic_policy, TrafficPolicy::InteractiveOnly);
        assert_eq!(cfg.quota_reset_day, 15);

        // Invalid soft/hard order rejected
        let bad_req: UpdateAdminVpnNodeRequest = serde_json::from_str(
            r#"{
                "vpn_role": "exit",
                "carrier_config": {
                    "soft_limit_pct": 95,
                    "hard_limit_pct": 90
                }
            }"#,
        )
        .unwrap();
        assert!(bad_req.carrier_config.unwrap().normalize_and_validate().is_err());

        // Calibrate request accepts target billed bytes or reset flag
        let cal_target: CalibrateVpnNodeQuotaRequest =
            serde_json::from_str(r#"{"used_bytes_billed": 53687091200}"#).unwrap();
        assert_eq!(cal_target.used_bytes_billed, Some(53_687_091_200));
        assert_eq!(cal_target.reset, None);

        let cal_reset: CalibrateVpnNodeQuotaRequest =
            serde_json::from_str(r#"{"reset": true}"#).unwrap();
        assert_eq!(cal_reset.reset, Some(true));
        assert_eq!(cal_reset.used_bytes_billed, None);
    }

    fn mk_user(
        state: meshharbor_db::models::user::AccountApprovalState,
        deleted: bool,
    ) -> meshharbor_db::models::user::User {
        let now = now_ms_truncated();
        meshharbor_db::models::user::User {
            id: Some(ObjectId::new()),
            security_rev: Some(1),
            email: "user@itachi.fans".into(),
            unverified_email: None,
            username: "user".into(),
            display_name: "User".into(),
            avatar: None,
            bio: None,
            password_hash: None,
            status: Default::default(),
            presence: Default::default(),
            locale: "en-US".into(),
            timezone: "UTC".into(),
            is_verified: true,
            account_approval: meshharbor_db::models::user::AccountApproval {
                state,
                reviewed_by: None,
                reviewed_at: None,
                revision: 1,
            },
            is_mfa_enabled: false,
            last_active_at: None,
            oauth_providers: Vec::new(),
            notification_preferences: Default::default(),
            tutorial: Default::default(),
            signup_attribution: None,
            created_at: now,
            updated_at: now,
            deleted_at: deleted.then_some(now),
        }
    }

    #[test]
    fn cross_tenant_vpn_grant_authorization_enforces_platform_admin_and_approved_user() {
        use meshharbor_db::models::user::AccountApprovalState;

        let approved = mk_user(AccountApprovalState::Approved, false);
        let pending = mk_user(AccountApprovalState::Pending, false);
        let rejected = mk_user(AccountApprovalState::Rejected, false);
        let suspended = mk_user(AccountApprovalState::Suspended, false);
        let legacy = mk_user(AccountApprovalState::LegacyUnreviewed, false);
        let deleted = mk_user(AccountApprovalState::Approved, true);

        // Tenant admin (non-platform-admin) may manage members, but MUST be rejected for non-members.
        assert!(authorize_vpn_grant_target(false, true, None, true).is_ok());
        assert!(matches!(
            authorize_vpn_grant_target(false, false, Some(&approved), true),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            authorize_vpn_grant_target(false, false, Some(&approved), false),
            Err(ApiError::NotFound(_))
        ));

        // Platform admin may grant cross-tenant VPN access to active approved users.
        assert!(authorize_vpn_grant_target(true, false, Some(&approved), true).is_ok());

        // Platform admin is rejected for missing or soft-deleted users.
        assert!(matches!(
            authorize_vpn_grant_target(true, false, None, true),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            authorize_vpn_grant_target(true, false, Some(&deleted), true),
            Err(ApiError::NotFound(_))
        ));

        // When central account approval is enabled, unapproved / suspended / rejected users are forbidden.
        for ineligible in [&pending, &rejected, &suspended, &legacy] {
            assert!(matches!(
                authorize_vpn_grant_target(true, false, Some(ineligible), true),
                Err(ApiError::Forbidden(_))
            ));
        }

        // When approval queue is disabled, legacy/pending non-deleted accounts are allowed,
        // while explicitly rejected/suspended accounts remain forbidden.
        assert!(authorize_vpn_grant_target(true, false, Some(&legacy), false).is_ok());
        assert!(matches!(
            authorize_vpn_grant_target(true, false, Some(&rejected), false),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            authorize_vpn_grant_target(true, false, Some(&suspended), false),
            Err(ApiError::Forbidden(_))
        ));
    }

    #[test]
    fn put_gateway_config_disabling_router_mix_without_capability_normalizes_to_off() {
        let client_only_caps = VpnCaps {
            client: true,
            gateway: false,
            gateway_modes: vec!["proxy".into(), "tun".into()],
            ..Default::default()
        };
        let proxy_only_gateway_caps = VpnCaps {
            client: true,
            gateway: true,
            gateway_modes: vec!["proxy".into(), "tun".into()],
            ..Default::default()
        };
        let router_mix_caps = VpnCaps {
            client: true,
            gateway: true,
            gateway_modes: vec!["proxy".into(), "router_mix".into()],
            ..Default::default()
        };

        assert!(!supports_router_mix(Some(&client_only_caps)));
        assert!(!supports_router_mix(Some(&proxy_only_gateway_caps)));
        assert!(!supports_router_mix(None));
        assert!(supports_router_mix(Some(&router_mix_caps)));

        // Disabling an enabled router_mix config after capability loss must normalize to Off and succeed.
        for caps in [
            Some(&client_only_caps),
            Some(&proxy_only_gateway_caps),
            None,
        ] {
            let normalized =
                normalize_and_validate_gateway_mode(false, VpnGatewayMode::RouterMix, caps)
                    .expect("disabling router_mix without router_mix capability must succeed");
            assert_eq!(normalized, VpnGatewayMode::Off);
        }

        // Enabling router_mix without router_mix capability remains strictly rejected.
        for caps in [
            Some(&client_only_caps),
            Some(&proxy_only_gateway_caps),
            None,
        ] {
            assert!(matches!(
                normalize_and_validate_gateway_mode(true, VpnGatewayMode::RouterMix, caps),
                Err(ApiError::Validation(_))
            ));
        }

        // Devices that still advertise router_mix keep RouterMix whether enabled or disabled.
        assert_eq!(
            normalize_and_validate_gateway_mode(
                false,
                VpnGatewayMode::RouterMix,
                Some(&router_mix_caps),
            )
            .unwrap(),
            VpnGatewayMode::RouterMix
        );
        assert_eq!(
            normalize_and_validate_gateway_mode(
                true,
                VpnGatewayMode::RouterMix,
                Some(&router_mix_caps),
            )
            .unwrap(),
            VpnGatewayMode::RouterMix
        );
    }

    #[test]
    fn validate_device_exit_scope_enforces_account_grant_and_deduplicates() {
        let exit_hk = ObjectId::new();
        let exit_jp = ObjectId::new();
        let exit_ungranted = ObjectId::new();
        let allowed: HashSet<ObjectId> = [exit_hk, exit_jp].into_iter().collect();

        // 1. Empty slice inherits full account grant cleanly.
        assert_eq!(
            validate_device_exit_scope(&[], &allowed).expect("empty scope allowed"),
            Vec::<ObjectId>::new()
        );

        // 2. Valid IDs are deduplicated preserving first-seen order.
        let deduped = validate_device_exit_scope(
            &[
                exit_jp.to_hex(),
                exit_hk.to_hex(),
                exit_jp.to_hex(),
            ],
            &allowed,
        )
        .expect("authorized exits accepted");
        assert_eq!(deduped, vec![exit_jp, exit_hk]);

        // 3. Invalid hex ID fails closed with 400 BadRequest.
        assert!(matches!(
            validate_device_exit_scope(&["not-a-valid-oid".to_string()], &allowed),
            Err(ApiError::BadRequest(_))
        ));

        // 4. Unauthorized / ungranted exit fails closed with 403 Forbidden (cannot expand grant!).
        assert!(matches!(
            validate_device_exit_scope(&[exit_hk.to_hex(), exit_ungranted.to_hex()], &allowed),
            Err(ApiError::Forbidden(_))
        ));

        // 5. Request DTO contract: PutVpnDeviceExitScopeRequest defaults empty & denies unknown fields.
        let default_req: PutVpnDeviceExitScopeRequest =
            serde_json::from_str("{}").expect("empty body defaults allowed_exit_node_ids");
        assert!(default_req.allowed_exit_node_ids.is_empty());
        assert!(serde_json::from_str::<PutVpnDeviceExitScopeRequest>(r#"{"enabled":false}"#).is_err());

        // 6. PutVpnGatewayConfigRequest distinguishes omitted (`None`) vs explicit empty (`Some([])`).
        let omitted: PutVpnGatewayConfigRequest =
            serde_json::from_str(r#"{"enabled":true}"#).expect("omitted scope deserializes");
        assert_eq!(omitted.allowed_exit_node_ids, None);
        let cleared: PutVpnGatewayConfigRequest =
            serde_json::from_str(r#"{"enabled":true,"allowed_exit_node_ids":[]}"#)
                .expect("explicit empty scope deserializes");
        assert_eq!(cleared.allowed_exit_node_ids, Some(Vec::new()));
    }

    #[test]
    fn admin_node_view_exposes_normalized_display_name_and_keeps_canonical_name() {
        let tid = ObjectId::new();
        let nid = ObjectId::new();
        let aid = ObjectId::new();
        let now = now_ms_truncated();
        let mut node: OverlayNode = serde_json::from_value(serde_json::json!({
            "_id": nid,
            "tenant_id": tid,
            "network_id": ObjectId::new(),
            "node_ref": NodeRef::Agent { agent_id: aid },
            "machine_id": "mach-hk-01",
            "name": "hk-raw-01",
            "overlay_ip": "100.64.0.9",
            "wg_public_key": "pub",
            "status": "online",
            "is_exit_node": true,
            "vpn_role": "both",
            "last_seen_at": now,
            "created_at": now,
            "updated_at": now
        }))
        .expect("overlay node fixture");
        node.id = Some(nid);

        let mut distinct_names = HashMap::new();
        distinct_names.insert(aid, "  DataWave(HK) ".to_string());
        let view = node_to_admin_view(
            &node,
            &HashMap::new(),
            &distinct_names,
            &HashMap::new(),
            1_760_000_000_000,
        );
        assert_eq!(view.name, "hk-raw-01");
        assert_eq!(view.display_name.as_deref(), Some("DataWave(HK)"));

        // Duplicate or whitespace-only display_name normalizes to None and is omitted on wire.
        let mut same_names = HashMap::new();
        same_names.insert(aid, " hk-raw-01 ".to_string());
        let same_view = node_to_admin_view(
            &node,
            &HashMap::new(),
            &same_names,
            &HashMap::new(),
            1_760_000_000_000,
        );
        assert_eq!(same_view.name, "hk-raw-01");
        assert_eq!(same_view.display_name, None);
        let wire = serde_json::to_value(&same_view).unwrap();
        assert!(wire.get("display_name").is_none());
    }

    #[test]
    fn admin_member_grant_view_preserves_stored_zero_vs_default_max_concurrent_flows() {
        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let admin_uid = ObjectId::new();
        let now_ms = 1_760_000_000_000_i64;

        let mk_grant = |max_flows: Option<u32>| VpnUserGrant {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            allowed_exit_node_ids: vec![],
            allowed_entry_node_ids: vec![],
            allow_direct_exit: false,
            credential_rev: 1,
            speed_limit_mbps: None,
            traffic_quota_bytes: None,
            traffic_used_bytes: 0,
            traffic_reset_day: 1,
            traffic_period_start_ms: 0,
            device_limit: None,
            max_concurrent_flows: max_flows,
            expires_at_ms: None,
            suspended: false,
            updated_by: admin_uid,
            updated_at: now_ms_truncated(),
        };

        // 1. Non-admin with no stored override (`None`) -> stored None, effective Some(256).
        let default_member = build_admin_member_grant_view(tid, uid, None, false, None, now_ms);
        assert_eq!(default_member.max_concurrent_flows, None);
        assert_eq!(default_member.effective_max_concurrent_flows, Some(256));
        let default_wire = serde_json::to_value(&default_member).unwrap();
        assert!(default_wire.get("max_concurrent_flows").is_none());
        assert_eq!(default_wire.get("effective_max_concurrent_flows"), Some(&serde_json::json!(256)));

        // 2. Non-admin with explicit unlimited (`Some(0)`) -> stored Some(0), effective None.
        let unlimited_grant = mk_grant(Some(0));
        let unlimited_member =
            build_admin_member_grant_view(tid, uid, None, false, Some(&unlimited_grant), now_ms);
        assert_eq!(unlimited_member.max_concurrent_flows, Some(0));
        assert_eq!(unlimited_member.effective_max_concurrent_flows, None);
        let unlimited_wire = serde_json::to_value(&unlimited_member).unwrap();
        assert_eq!(unlimited_wire.get("max_concurrent_flows"), Some(&serde_json::json!(0)));
        assert!(unlimited_wire.get("effective_max_concurrent_flows").is_none());

        // 3. Non-admin with explicit positive cap (`Some(128)`) -> stored Some(128), effective Some(128).
        let capped_grant = mk_grant(Some(128));
        let capped_member =
            build_admin_member_grant_view(tid, uid, None, false, Some(&capped_grant), now_ms);
        assert_eq!(capped_member.max_concurrent_flows, Some(128));
        assert_eq!(capped_member.effective_max_concurrent_flows, Some(128));

        // 4. Admin defaults to unlimited (`None` / `None`), and preserves explicit `Some(0)` or `Some(64)`.
        let default_admin = build_admin_member_grant_view(tid, admin_uid, None, true, None, now_ms);
        assert_eq!(default_admin.max_concurrent_flows, None);
        assert_eq!(default_admin.effective_max_concurrent_flows, None);

        let unlimited_admin =
            build_admin_member_grant_view(tid, admin_uid, None, true, Some(&unlimited_grant), now_ms);
        assert_eq!(unlimited_admin.max_concurrent_flows, Some(0));
        assert_eq!(unlimited_admin.effective_max_concurrent_flows, None);

        let capped_admin_grant = mk_grant(Some(64));
        let capped_admin = build_admin_member_grant_view(
            tid,
            admin_uid,
            None,
            true,
            Some(&capped_admin_grant),
            now_ms,
        );
        assert_eq!(capped_admin.max_concurrent_flows, Some(64));
        assert_eq!(capped_admin.effective_max_concurrent_flows, Some(64));
    }

    #[test]
    fn agent_subscriptions_sync_response_uses_canonical_nodes_and_never_leaks_bearer_token() {
        use crate::vpn_matrix::{AccessDenialReason, VpnAccountLimitsView};
        use crate::vpn_subscribe::{
            CanonicalProxyNode, CanonicalProxyProtocol, CanonicalSubscription,
            ConfirmedExitIpGroup, SS2022_CIPHER_AES_256_GCM, SubscriptionUserinfo,
        };

        let tid = ObjectId::new();
        let uid = ObjectId::new();
        let now = now_ms_truncated();
        let prefs = VpnUserSubscriptionPrefs {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            user_id: uid,
            custom_subscriptions: vec![VpnCustomSubscriptionProfile {
                id: "ext-1".into(),
                name: "Backup".into(),
                url: "https://external.example/sub.yaml".into(),
                updated_at_ms: 1_700_000_000_000,
                enabled: true,
            }],
            active_subscription_id: Some("auto".into()),
            revision: 3,
            updated_at: now,
        };
        let node = CanonicalProxyNode {
            name: "Tokyo(po0-gz)".into(),
            cell_id: ObjectId::new().to_hex(),
            line_id: ObjectId::new().to_hex(),
            line_name: "po0-gz".into(),
            exit_id: ObjectId::new().to_hex(),
            exit_name: "tokyo-home".into(),
            city: "Tokyo".into(),
            country: "JP".into(),
            region: "JP".into(),
            traffic_class: "interactive".into(),
            multiplier_ppm: 1_000_000,
            rate_rev: 1,
            server: "81.71.126.162".into(),
            port: 24001,
            verified_exit_ip: Some("219.62.10.238".into()),
            verified_exit_ip_observed_at: Some(now),
            protocol: CanonicalProxyProtocol::Ss2022 {
                cipher: SS2022_CIPHER_AES_256_GCM.into(),
                server_psk_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                user_psk_b64: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".into(),
            },
        };
        let canonical = CanonicalSubscription {
            label: "Alice".into(),
            subscription_id: ObjectId::new().to_hex(),
            revision: 7,
            generated_at: now,
            userinfo: SubscriptionUserinfo {
                upload: 100,
                download: 200,
                total: 10_000,
                expire: 1_900_000_000,
            },
            limits: VpnAccountLimitsView {
                status: "active".into(),
                allowed: true,
                denial_reason: None,
                suspended: false,
                expires_at_ms: Some(1_900_000_000_000),
                traffic_quota_bytes: Some(10_000),
                traffic_used_bytes: 300,
                traffic_remaining_bytes: Some(9_700),
                traffic_reset_day: 1,
                next_reset_at_ms: 1_900_000_000_000,
                speed_limit_mbps: Some(200),
                device_limit: Some(5),
                active_devices: 1,
                max_concurrent_flows: Some(256),
            },
            nodes: vec![node],
            confirmed_ip_groups: vec![ConfirmedExitIpGroup {
                group_name: "📍 Tokyo [219.62.10.238]".into(),
                verified_exit_ip: "219.62.10.238".into(),
                city: "Tokyo".into(),
                node_names: vec!["Tokyo(po0-gz)".into()],
            }],
        };

        let resp = build_agent_subscriptions_response(10, prefs.clone(), Some(canonical.clone()));
        assert_eq!(resp.revision, 20);
        assert_eq!(resp.prefs_revision, 3);
        assert_eq!(resp.active_subscription_id, "auto");
        assert_eq!(resp.custom_subscriptions.len(), 1);
        let auto = resp.auto_profile.as_ref().unwrap();
        assert!(auto.allowed);
        assert_eq!(auto.deny_reason, None);
        assert_eq!(auto.nodes.len(), 1);
        assert_eq!(auto.nodes[0].name, "Tokyo(po0-gz)");
        assert_eq!(auto.confirmed_ip_groups.len(), 1);

        // Verify exact JSON schema and zero bearer token URL leakage!
        let json = serde_json::to_string(&resp).unwrap();
        assert!(!json.contains("/api/vpn/sub/"));
        assert!(!json.contains("auto_subscription_url"));
        assert!(!json.contains("token_digest"));

        // Denied subscription MUST fail closed with empty nodes & confirmed_ip_groups!
        let mut denied_canonical = canonical;
        denied_canonical.limits.allowed = false;
        denied_canonical.limits.denial_reason = Some(AccessDenialReason::Expired);
        let denied_resp = build_agent_subscriptions_response(10, prefs, Some(denied_canonical));
        let denied_auto = denied_resp.auto_profile.as_ref().unwrap();
        assert!(!denied_auto.allowed);
        assert_eq!(denied_auto.deny_reason.as_deref(), Some("expired"));
        assert!(denied_auto.nodes.is_empty());
        assert!(denied_auto.confirmed_ip_groups.is_empty());
    }

    #[test]
    fn local_vpn_proxy_rest_validation_blocks_traversal_and_secret_endpoints() {
        for ok in [
            "status",
            "toggle",
            "mode",
            "settings",
            "confirm",
            "rollback",
            "subscriptions",
            "subscriptions/sync",
            "subscriptions/sub-1",
            "profile-doc",
            "groups",
            "groups/select",
            "probe",
            "connections",
            "connections/conn-123",
            "rules",
            "providers/refresh",
            "logs",
            "logs/clear",
            "maintenance/flush-fakeip",
        ] {
            let path = validate_local_vpn_proxy_rest("GET", ok)
                .unwrap_or_else(|e| panic!("expected {ok} to pass, got {e:?}"));
            assert_eq!(path, format!("/api/local-vpn/{ok}"));
        }

        // Auth / secret endpoints strictly forbidden (403)
        for forbidden in ["auth", "AUTH", "logout", "web-ui", "web-ui/secret", "web_ui"] {
            assert!(
                matches!(
                    validate_local_vpn_proxy_rest("GET", forbidden),
                    Err(ApiError::Forbidden(_))
                ),
                "expected {forbidden} to be Forbidden"
            );
        }

        // Traversal, NUL, leading/double-slash, query/fragment injection strictly BadRequest (400)
        for bad in [
            "",
            "/status",
            "//status",
            "status/",
            "../etc/passwd",
            "status/../auth",
            "status/%2e%2e/auth",
            "status/%2fauth",
            "status\\auth",
            "status\0",
            "status?foo=1",
            "status#frag",
            "status//sub",
            "./status",
            "status/%ZZ",
        ] {
            assert!(
                matches!(
                    validate_local_vpn_proxy_rest("GET", bad),
                    Err(ApiError::BadRequest(_))
                ),
                "expected {bad:?} to be BadRequest"
            );
        }

        assert_eq!(
            extract_raw_local_vpn_proxy_rest(
                "/api/tenant/000000000000000000000001/vpn/device/000000000000000000000002/panel/api/local-vpn/core/sync"
            )
            .unwrap(),
            "core/sync"
        );
        assert_eq!(
            proxy_timeout_for_local_vpn_path("/api/local-vpn/core/sync"),
            VPN_LOCAL_API_PROXY_LONG_TIMEOUT
        );
        assert_eq!(
            proxy_timeout_for_local_vpn_path("/api/local-vpn/status"),
            VPN_LOCAL_API_PROXY_TIMEOUT
        );
        let personal_csp = build_central_panel_csp(
            false,
            "https://meshharbor.itachi.fans",
            "https://www.itachi.fans/meshharbor",
            &["https://www.itachi.fans".to_string()],
        );
        assert!(personal_csp.ends_with("frame-ancestors 'self'"));
        let admin_csp = build_central_panel_csp(
            true,
            "https://meshharbor.itachi.fans",
            "https://www.itachi.fans/meshharbor",
            &["https://www.itachi.fans".to_string()],
        );
        assert!(admin_csp.contains("frame-ancestors 'self' https://meshharbor.itachi.fans https://www.itachi.fans"));

        // Unknown root endpoints rejected with NotFound (404)
        assert!(matches!(
            validate_local_vpn_proxy_rest("GET", "internal-debug"),
            Err(ApiError::NotFound(_))
        ));

        // P1-1 & P2-1: Single decoding owner — preserve single-encoded resource IDs
        // raw ONLY on DELETE subscriptions/{id} and DELETE connections/{id}, while
        // rejecting percent-encoded static action names regardless of method.
        assert_eq!(
            validate_local_vpn_proxy_rest("DELETE", "subscriptions/sub%2520a").unwrap(),
            "/api/local-vpn/subscriptions/sub%2520a"
        );
        assert!(matches!(
            validate_local_vpn_proxy_rest("POST", "subscriptions/%73ync"),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            validate_local_vpn_proxy_rest("GET", "%70rofile-doc"),
            Err(ApiError::BadRequest(_))
        ));
        assert!(matches!(
            validate_local_vpn_proxy_rest("POST", "core/%73ync"),
            Err(ApiError::BadRequest(_))
        ));
    }

    #[test]
    fn local_vpn_proxy_version_gate_and_content_type_sanitization() {
        let client_caps = VpnCaps {
            protocol_version: 1,
            client: true,
            ..Default::default()
        };
        let v2_caps = VpnCaps {
            protocol_version: 2,
            client: true,
            ..Default::default()
        };
        let entry_only = VpnCaps {
            protocol_version: 2,
            entry: true,
            ..Default::default()
        };

        assert!(!agent_supports_vpn_local_api_proxy("7.26.0", Some(&client_caps)));
        assert!(!agent_supports_vpn_local_api_proxy("7.27.0", Some(&client_caps)));
        assert!(agent_supports_vpn_local_api_proxy("8.0.0", Some(&client_caps)));
        assert!(agent_supports_vpn_local_api_proxy("v8.1.0", Some(&client_caps)));
        assert!(agent_supports_vpn_local_api_proxy("7.26.0", Some(&v2_caps)));
        assert!(!agent_supports_vpn_local_api_proxy("8.0.0", Some(&entry_only)));
        assert!(!agent_supports_vpn_local_api_proxy("8.0.0", None));

        assert_eq!(
            sanitize_proxy_api_content_type("text/html; charset=utf-8"),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            sanitize_proxy_api_content_type("application/json"),
            "application/json; charset=utf-8"
        );
        assert_eq!(
            sanitize_proxy_api_content_type("text/plain; charset=utf-8"),
            "text/plain; charset=utf-8"
        );

        let rendered = render_central_proxied_panel_html("<html><head><title>X</title></head><body></body></html>");
        assert!(rendered.contains("window.__MH_VPN_API_BASE__=window.location.pathname.replace(/\\/+$/,'');"));
        assert!(rendered.contains("window.__MH_VPN_CENTRAL_AUTH__=true;"));
        assert!(rendered.find("window.__MH_VPN_CENTRAL_AUTH__").unwrap() < rendered.find("</head>").unwrap());
    }
}
