// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! C-2 — rc control events on the global channel: IDEMPOTENT hub operations
//! every pod applies locally (the one holding the session/agent acts; the
//! rest no-op), which makes consent delivery and admin kicks
//! location-transparent. FR-69 P5a — moved from the host's `ws/remote_control.rs`:
//! the publisher needs only the core (Redis), the applier only the Hub.

use meshharbor_id::ObjectId;
use meshharbor_core::Core;
use tracing::{debug, info};

use crate::Hub;

/// Weak process-local registry mapping database/schema name -> the network
/// module's local `overlay_ctrl_tx` channel. Because Redis skips the publishing
/// pod's own envelope (`self-echo guard`), fleet-initiated `overlay_policy_sync`
/// events can deliver locally through this sink in addition to cross-pod Redis.
/// Dead weak senders are pruned on every registration and failed upgrade so
/// ephemeral test databases never accumulate stale entries.
static LOCAL_OVERLAY_CTRL_SINKS: std::sync::LazyLock<
    dashmap::DashMap<String, tokio::sync::mpsc::WeakSender<serde_json::Value>>,
> = std::sync::LazyLock::new(dashmap::DashMap::new);

/// Register the local pod's overlay control applier sender for `db_name`.
pub fn register_local_overlay_ctrl_sink(
    db_name: impl Into<String>,
    tx: &tokio::sync::mpsc::Sender<serde_json::Value>,
) {
    LOCAL_OVERLAY_CTRL_SINKS.retain(|_, w| w.upgrade().is_some());
    LOCAL_OVERLAY_CTRL_SINKS.insert(db_name.into(), tx.downgrade());
}

/// Best-effort local delivery of an overlay control event on this pod.
/// Returns `true` if a live sink accepted the event.
pub fn dispatch_local_overlay_ctrl(
    db_name: &str,
    evt: &str,
    mut fields: serde_json::Value,
) -> bool {
    if let Some(obj) = fields.as_object_mut() {
        obj.insert("class".into(), serde_json::json!("rc"));
        obj.insert("evt".into(), serde_json::json!(evt));
        obj.entry("db").or_insert_with(|| serde_json::json!(db_name));
    }
    let weak = LOCAL_OVERLAY_CTRL_SINKS
        .get(db_name)
        .map(|entry| entry.value().clone());
    match weak.and_then(|w| w.upgrade()) {
        Some(tx) => tx.try_send(fields).is_ok(),
        None => {
            LOCAL_OVERLAY_CTRL_SINKS.remove_if(db_name, |_, w| w.upgrade().is_none());
            false
        }
    }
}

/// C-2 — publish an rc control event on the global channel. Control
/// events are IDEMPOTENT hub operations every pod applies locally (the
/// one holding the session/agent acts; the rest no-op), which makes
/// consent delivery and admin kicks location-transparent: the HTTP
/// request can land on any pod. The publisher already applied locally —
/// the self-echo guard in the forwarder skips its own envelope.
pub async fn publish_rc_ctrl(state: &Core, evt: &str, mut fields: serde_json::Value) {
    let Some(redis) = &state.redis_pubsub else {
        return;
    };
    if let Some(obj) = fields.as_object_mut() {
        obj.insert("class".into(), serde_json::json!("rc"));
        obj.insert("evt".into(), serde_json::json!(evt));
        // ponytail: stamp the publisher's DB once here so no caller can omit it
        // and contaminate sibling DBs sharing one Redis pub/sub channel.
        obj.entry("db")
            .or_insert_with(|| serde_json::json!(state.db.name()));
    }
    let env = serde_json::json!({ "origin": redis.instance_id(), "ctrl": fields });
    if let Err(e) = redis.publish(&env.to_string()).await {
        debug!(%evt, %e, "rc ctrl publish failed (cross-pod delivery degraded)");
    }
}

/// Typed cross-instance `rc_ctrl` wire payload for Wake-on-LAN relay dispatch.
/// Shared by both publisher (`wol::wake_agent_wol`) and receiver (`apply_rc_ctrl`)
/// so field names (`relay_agent_id`, `request_id`, `mac`, `broadcast_ip`, `port`)
/// can never drift across server instances.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WolRelayCtrlPayload {
    pub relay_agent_id: String,
    pub request_id: String,
    pub mac: String,
    pub broadcast_ip: String,
    pub port: u16,
}

/// Typed cross-instance `rc_ctrl` wire payload for Safe Power Control dispatch.
/// Shared by both publisher (`wol::power_control_agent`) and receiver (`apply_rc_ctrl`)
/// so field names (`target_agent_id`, `request_id`, `action`) can never drift across
/// server instances.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PowerControlCtrlPayload {
    pub target_agent_id: String,
    pub request_id: String,
    pub action: String,
}

/// Build the normalized `rc_ctrl` JSON object stamped with `class`, `evt`, and `db`.
pub fn build_rc_ctrl_fields(
    db_name: &str,
    evt: &str,
    mut fields: serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let obj = fields
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("control payload must be an object"))?;
    obj.insert("class".into(), serde_json::json!("rc"));
    obj.insert("evt".into(), serde_json::json!(evt));
    obj.entry("db")
        .or_insert_with(|| serde_json::json!(db_name));
    Ok(fields)
}

/// Strict cluster publication returning:
/// - `Ok(true)` iff Redis pub/sub is configured AND publish succeeded,
/// - `Ok(false)` when Redis pub/sub is not configured (single-pod mode),
/// - `Err(e)` when Redis publish failed (never swallowed or downgraded to success).
pub async fn publish_rc_ctrl_strict(
    state: &Core,
    evt: &str,
    fields: serde_json::Value,
) -> anyhow::Result<bool> {
    let Some(redis) = &state.redis_pubsub else {
        return Ok(false);
    };
    let stamped = build_rc_ctrl_fields(state.db.name(), evt, fields)?;
    let env = serde_json::json!({ "origin": redis.instance_id(), "ctrl": stamped });
    redis.publish(&env.to_string()).await?;
    Ok(true)
}

/// Strict publication for capability changes. None means configured single-pod
/// operation; an enabled Redis transport failure is never degraded to success.
pub async fn publish_rc_ctrl_checked(
    state: &Core,
    evt: &str,
    fields: serde_json::Value,
) -> anyhow::Result<()> {
    let _ = publish_rc_ctrl_strict(state, evt, fields).await?;
    Ok(())
}

/// Build the exact wire `rc_ctrl` envelope for a Wake-on-LAN relay event.
pub fn build_wol_relay_ctrl_fields(
    db_name: &str,
    payload: &WolRelayCtrlPayload,
) -> anyhow::Result<serde_json::Value> {
    build_rc_ctrl_fields(db_name, "wol_relay", serde_json::to_value(payload)?)
}

/// Build the exact wire `rc_ctrl` envelope for a Safe Power Control event.
pub fn build_power_control_ctrl_fields(
    db_name: &str,
    payload: &PowerControlCtrlPayload,
) -> anyhow::Result<serde_json::Value> {
    build_rc_ctrl_fields(db_name, "power_control", serde_json::to_value(payload)?)
}

/// Publish a typed cross-instance Wake-on-LAN relay command, propagating Redis errors.
pub async fn publish_wol_relay_ctrl(
    state: &Core,
    payload: &WolRelayCtrlPayload,
) -> anyhow::Result<bool> {
    publish_rc_ctrl_strict(state, "wol_relay", serde_json::to_value(payload)?).await
}

/// Publish a typed cross-instance Safe Power Control command, propagating Redis errors.
pub async fn publish_power_control_ctrl(
    state: &Core,
    payload: &PowerControlCtrlPayload,
) -> anyhow::Result<bool> {
    publish_rc_ctrl_strict(state, "power_control", serde_json::to_value(payload)?).await
}

/// Dispatch a validated `DeviceVpnCommandEnvelope` to `agent_id` either directly
/// on this pod or transparently forwarded to the owning sibling pod over Redis
/// `rc_ctrl` (`vpn_command_req` / `vpn_command_resp`).
pub async fn dispatch_vpn_command_cluster(
    fleet: &crate::FleetState,
    agent_id: ObjectId,
    tenant_id: Option<ObjectId>,
    envelope: serde_json::Value,
    timeout: std::time::Duration,
) -> Result<serde_json::Value, meshharbor_core::ApiError> {
    if fleet.rc_hub.is_agent_online(agent_id) {
        return fleet
            .rc_hub
            .send_vpn_command(agent_id, tenant_id, envelope, timeout)
            .await
            .map_err(|e| {
                meshharbor_core::ApiError::ServiceUnavailable(format!(
                    "Device VPN command failed: {e}"
                ))
            });
    }
    if fleet.core.redis_pubsub.is_none() {
        return Err(meshharbor_core::ApiError::ServiceUnavailable(
            "Target device is offline".into(),
        ));
    }
    let (request_id, rx) = fleet.rc_hub.register_cluster_vpn_command_waiter(agent_id);
    struct CancelVpnWaiter<'a>(&'a Hub, String);
    impl Drop for CancelVpnWaiter<'_> {
        fn drop(&mut self) {
            self.0.cancel_vpn_command_waiter(&self.1);
        }
    }
    let _cancel_guard = CancelVpnWaiter(&fleet.rc_hub, request_id.clone());
    let mut fields = serde_json::json!({
        "agent_id": agent_id.to_hex(),
        "request_id": request_id,
        "envelope": envelope,
    });
    if let Some(tid) = tenant_id {
        fields["tenant_id"] = serde_json::json!(tid.to_hex());
    }
    if let Err(e) = publish_rc_ctrl_checked(&fleet.core, "vpn_command_req", fields).await {
        return Err(meshharbor_core::ApiError::ServiceUnavailable(format!(
            "Failed to forward VPN command across cluster: {e}"
        )));
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(_)) => Err(meshharbor_core::ApiError::ServiceUnavailable(
            "Target device disconnected while executing VPN command".into(),
        )),
        Err(_) => Err(meshharbor_core::ApiError::ServiceUnavailable(
            "Timed out waiting for remote device VPN command response".into(),
        )),
    }
}

/// Dispatch a correlated `rc:ssh.mgmt_req` RPC to `agent_id` either directly on
/// this pod or transparently forwarded to the owning sibling pod over Redis
/// `rc_ctrl` (`ssh_mgmt_req` / `ssh_mgmt_resp`) (`P1-2`, `Codex R3 #9`).
#[allow(clippy::too_many_arguments)]
pub async fn dispatch_ssh_mgmt_cluster(
    fleet: &crate::FleetState,
    agent_id: ObjectId,
    tenant_id: ObjectId,
    op: String,
    principal: Option<String>,
    session_ref: Option<String>,
    force: bool,
    include_exited: bool,
    timeout: std::time::Duration,
) -> meshharbor_remote_control::error::Result<serde_json::Value> {
    if fleet.rc_hub.is_agent_online(agent_id) {
        return fleet
            .rc_hub
            .ssh_mgmt_on_agent(
                agent_id,
                tenant_id,
                op,
                principal,
                session_ref,
                force,
                include_exited,
            )
            .await;
    }
    if fleet.core.redis_pubsub.is_none() {
        return Err(meshharbor_remote_control::error::Error::AgentOffline(
            agent_id.to_hex(),
        ));
    }
    let (request_id, rx) = fleet.rc_hub.register_cluster_ssh_mgmt_waiter(agent_id);
    // Cancellation-safe RAII cleanup so enclosing timeouts (e.g. `SshLease::watch`
    // 3s poll timeout) never leak waiter entries (`Codex R3 #9`).
    struct CancelSshMgmtWaiter<'a>(&'a Hub, String);
    impl Drop for CancelSshMgmtWaiter<'_> {
        fn drop(&mut self) {
            self.0.cancel_ssh_mgmt_waiter(&self.1);
        }
    }
    let _cancel_guard = CancelSshMgmtWaiter(&fleet.rc_hub, request_id.clone());
    let fields = serde_json::json!({
        "agent_id": agent_id.to_hex(),
        "tenant_id": tenant_id.to_hex(),
        "request_id": request_id,
        "op": op,
        "principal": principal,
        "session_ref": session_ref,
        "force": force,
        "include_exited": include_exited,
    });
    if publish_rc_ctrl_checked(&fleet.core, "ssh_mgmt_req", fields)
        .await
        .is_err()
    {
        return Err(meshharbor_remote_control::error::Error::AgentOffline(
            agent_id.to_hex(),
        ));
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(_)) => Err(meshharbor_remote_control::error::Error::AgentOffline(
            agent_id.to_hex(),
        )),
        Err(_) => Err(meshharbor_remote_control::error::Error::ExecTimeout(
            agent_id.to_hex(),
        )),
    }
}

/// C-2 — apply a received rc control event to THIS pod's hub. Idempotent:
/// misses are no-ops (the entity lives elsewhere or is already gone).
pub fn apply_rc_ctrl(hub: &Hub, ctrl: &serde_json::Value) {
    match ctrl.get("evt").and_then(|v| v.as_str()) {
        // FR-92 — an org admin changed the keep-busy deny on another pod:
        // push it to this pod's agents of that tenant (the ones that parse it).
        Some("device_name_sync") => {
            let (Some(tid), Some(aid), Some(msg)) = (
                ctrl["tenant_id"]
                    .as_str()
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl["agent_id"]
                    .as_str()
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("message"),
            ) else {
                return;
            };
            if let Ok(
                message @ meshharbor_remote_control::signaling::ServerMsg::DeviceNameSync { .. },
            ) = serde_json::from_value(msg.clone())
            {
                hub.bump_name_sync_generation(aid);
                let _ = hub.send_to_agent_in_tenant(aid, tid, message);
            }
        }
        Some("overlay_self_name") => {
            let (Some(tid), Some(aid), Some(msg)) = (
                ctrl["tenant_id"]
                    .as_str()
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl["agent_id"]
                    .as_str()
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("message"),
            ) else {
                return;
            };
            if let Ok(
                message @ meshharbor_remote_control::signaling::ServerMsg::OverlaySelfName {
                    ..
                },
            ) = serde_json::from_value(msg.clone())
                && msg["agent_id"] == aid.to_hex()
                && msg["tenant_id"] == tid.to_hex()
            {
                let _ = hub.send_to_agent_in_tenant(aid, tid, message);
            }
        }
        Some("keep_busy_policy") => {
            let (Some(tid), Some(denied)) = (
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("denied").and_then(|v| v.as_bool()),
            ) else {
                return;
            };
            let n = hub.push_keep_busy_policy(tid, denied);
            if n > 0 {
                info!(tenant = %tid, denied, agents = n, "rc ctrl: keep-busy policy applied from another pod");
            }
        }
        Some("admin_takeover") => {
            let (Some(tid), Some(sid), Some(uid), Some(active)) = (
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("session_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("user_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("active").and_then(|v| v.as_bool()),
            ) else {
                return;
            };
            match hub.set_silent_monitor_takeover(tid, sid, uid, active) {
                Ok(aid) => {
                    info!(tenant = %tid, session = %sid, agent = %aid, active, "rc ctrl: admin takeover applied from another pod");
                }
                Err(e) => {
                    debug!(tenant = %tid, session = %sid, %e, "rc ctrl: admin takeover ignored on non-owner pod");
                }
            }
        }
        Some("ssh_revoke") => {
            let Some(tid) = ctrl
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            else {
                return;
            };
            let scope = ctrl.get("scope").and_then(|v| v.as_str()).unwrap_or("org");
            let principal = ctrl
                .get("principal")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let sid = ctrl.get("sid").and_then(|v| v.as_str()).map(str::to_string);
            let reason = ctrl
                .get("reason")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            if let Some(aid) = ctrl
                .get("agent_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            {
                if hub.push_ssh_revoke_agent(tid, aid, scope, principal, sid, reason.clone()) {
                    info!(tenant = %tid, agent = %aid, scope, ?reason, "rc ctrl: ssh_revoke applied to agent from another pod");
                }
            } else {
                let n = hub.push_ssh_revoke_org_scoped(
                    tid,
                    scope,
                    principal,
                    sid,
                    reason
                        .clone()
                        .or_else(|| Some("org_ssh_disabled".to_string())),
                );
                if n > 0 {
                    info!(tenant = %tid, scope, ?reason, agents = n, "rc ctrl: ssh_revoke applied to org agents from another pod");
                }
            }
        }
        Some("peer_relay_serve") => {
            let (Some(tid), Some(aid), Some(serve)) = (
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("serve").and_then(|v| v.as_bool()),
            ) else {
                return;
            };
            let revision = ctrl.get("revision").and_then(|v| v.as_u64());
            let backbone_endpoints = ctrl
                .get("backbone_endpoints")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if hub.push_peer_relay_serve(tid, aid, serve, revision, backbone_endpoints) {
                info!(tenant = %tid, agent = %aid, serve, ?revision, "rc ctrl: peer-relay serve applied from another pod");
            }
        }
        Some("management_path") => {
            let (Some(tid), Some(aid), Some(direct)) = (
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("direct").and_then(|v| v.as_bool()),
            ) else {
                return;
            };
            let entries = ctrl
                .get("entries")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            if hub.push_management_path(tid, aid, direct, entries) {
                info!(tenant = %tid, agent = %aid, direct, "rc ctrl: management path applied from another pod");
            }
        }
        Some("management_entry_key") => {
            let (Some(tid), Some(aid), Some(key)) = (
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("key").and_then(|v| v.as_str()),
            ) else {
                return;
            };
            let revoking = key.is_empty();
            if hub.push_management_entry_key(
                tid,
                aid,
                meshharbor_remote_control::management_entry::EntryKey(key.to_string()),
            ) {
                info!(tenant = %tid, agent = %aid, revoking, "rc ctrl: management entry key applied from another pod");
            }
        }
        Some("zone_policy") => {
            let (Some(aid), Some(policy_revision), Some(strict)) = (
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("policy_revision").and_then(|v| v.as_u64()),
                ctrl.get("strict").and_then(|v| v.as_bool()),
            ) else {
                return;
            };
            let allowed_countries = ctrl
                .get("allowed_countries")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_ascii_uppercase()))
                        .collect::<std::collections::HashSet<_>>()
                })
                .unwrap_or_default();
            let (zone, zones) = crate::hub::AgentZoneIcePolicy::zone_from_json(ctrl);
            if hub.set_agent_zone_ice_policy(
                aid,
                crate::hub::AgentZoneIcePolicy {
                    policy_revision,
                    strict,
                    allowed_countries,
                    zone,
                    zones,
                },
            ) && let Some(tid) = ctrl
                .get("tenant_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            {
                hub.push_relay_regions_for_agent(tid, aid);
            }
        }
        Some("consent") => {
            let (Some(sid), Some(granted)) = (
                ctrl.get("session_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("granted").and_then(|v| v.as_bool()),
            ) else {
                return;
            };
            // Cross-pod replay of an approve-link decision: a human clicked a
            // button, so there is no deny REASON to carry (FR-27).
            if hub.deliver_consent(sid, granted, None).is_ok() {
                info!(session = %sid, granted, "rc ctrl: consent applied from another pod");
            }
        }
        // A device's removal, on the pod that holds its socket. #2267 — the
        // removing pod decided whether the device is told (`goodbye`); an
        // envelope without it comes from a pod before #2267, and keeps that
        // pod's behaviour: out of the hub, not told.
        Some("kick") => {
            let Some(aid) = ctrl
                .get("agent_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            else {
                return;
            };
            let goodbye = ctrl
                .get("goodbye")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let outcome = hub.kick_removed_agent(aid, goodbye);
            if outcome != crate::hub::KickOutcome::NotRegistered {
                info!(agent = %aid, ?outcome, "rc ctrl: kick applied from another pod");
            }
        }
        // P3 — admin/controller force-close for a session homed on another
        // pod (the HTTP terminate route already authz'd against the named
        // tenant; the local terminate there was a silent no-op cross-pod).
        // The tenant re-check here stops a forged/mismatched envelope from
        // killing an identically-numbered session in a different tenant.
        Some("terminate") => {
            let (Some(sid), Some(tid)) = (
                ctrl.get("session_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
            ) else {
                return;
            };
            if hub.session_snapshot(sid).is_some_and(|(t, _)| t == tid)
                && hub
                    .terminate(
                        sid,
                        meshharbor_remote_control::models::EndReason::AdminTerminated,
                    )
                    .is_ok()
            {
                info!(session = %sid, "rc ctrl: terminate applied from another pod");
            }
        }
        // FR-130 P1b-2 — the controller's own end (its `rc:terminate`, or a
        // redial's `replaces`) of a session the pod it reached did not hold:
        // that pod wrote the end to the row, and the pod that holds the
        // session ends it here. The tenant AND the controller are re-checked,
        // so an envelope cannot end another person's session. The reason is
        // the one the hub records for a controller (`host_disconnect` is the
        // device's alone); an absent or unknown one reads `controller_hangup`.
        Some("controller_terminate") => {
            let oid = |key: &str| {
                ctrl.get(key)
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok())
            };
            let (Some(sid), Some(tid), Some(uid)) =
                (oid("session_id"), oid("tenant_id"), oid("user_id"))
            else {
                return;
            };
            use meshharbor_remote_control::models::EndReason;
            let reason = match ctrl
                .get("reason")
                .cloned()
                .and_then(|v| serde_json::from_value::<EndReason>(v).ok())
            {
                None | Some(EndReason::HostDisconnect) => EndReason::ControllerHangup,
                Some(r) => r,
            };
            if hub.session_snapshot(sid) == Some((tid, uid)) && hub.terminate(sid, reason).is_ok() {
                info!(session = %sid, "rc ctrl: a controller's end applied from another pod");
            }
        }
        // P2b — cycle an agent's WS so it re-establishes its overlay session
        // on the tenant's NEW block (self_ip binds once, at establish). Rides
        // the ctrl lane rather than a directed RPC because the renumber
        // touches a whole tenant at once and the HTTP call can land on any
        // pod: every pod applies, the one holding the socket acts.
        Some("overlay_cycle") => {
            let Some(aid) = ctrl
                .get("agent_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            else {
                return;
            };
            if hub.cycle_agent_ws(aid) {
                info!(agent = %aid, "rc ctrl: overlay renumber cycle applied from another pod");
            }
        }
        // Multi-org — deliver a cross-org join push to an agent homed on
        // whichever pod holds its socket. `send_to_agent_in_tenant` re-checks
        // the tenant: this envelope carries a live enrollment token and every
        // pod applies it, so a mismatched one must not be able to hand a
        // different tenant's device a token for an org it never asked to join.
        Some("agent_join_org") => {
            let (Some(aid), Some(tid), Some(token)) = (
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("enrollment_token")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            ) else {
                return;
            };
            let msg = meshharbor_remote_control::signaling::ServerMsg::JoinOrg {
                enrollment_token: token,
                label: ctrl
                    .get("label")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
                overlay_mode: ctrl
                    .get("overlay_mode")
                    .and_then(|v| v.as_str())
                    .map(str::to_string),
            };
            if hub.send_to_agent_in_tenant(aid, tid, msg).is_ok() {
                info!(agent = %aid, "rc ctrl: cross-org join delivered from another pod");
            }
        }
        // Unified Smart Mesh VPN — cross-pod topology / node-auth / gateway
        // sync notification. If an inline single-agent VPN frame is carried,
        // deliver directly (gated by tenant + `vpn_caps`); otherwise forward
        // to the network module's DB-backed `vpn_sync` applier so every pod
        // refreshes its own locally connected agents from authoritative state.
        Some("vpn_sync") => {
            if let (Some(tid), Some(aid), Some(msg_val)) = (
                ctrl.get("tenant_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("message"),
            ) {
                if let Ok(
                    msg @ (meshharbor_remote_control::signaling::ServerMsg::VpnTopology { .. }
                    | meshharbor_remote_control::signaling::ServerMsg::VpnNodeAuthTable { .. }
                    | meshharbor_remote_control::signaling::ServerMsg::VpnGatewayConfig { .. }),
                ) = serde_json::from_value(msg_val.clone())
                    && hub.send_vpn_to_agent_in_tenant(aid, tid, msg).is_ok()
                {
                    info!(tenant = %tid, agent = %aid, "rc ctrl: vpn_sync direct frame delivered from another pod");
                }
                return;
            }
            if hub.forward_vpn_sync(ctrl.clone()) {
                debug!(
                    tenant = ctrl.get("tenant_id").and_then(|v| v.as_str()).unwrap_or(""),
                    scope = ctrl.get("scope").and_then(|v| v.as_str()).unwrap_or("all"),
                    "rc ctrl: vpn_sync forwarded to network applier"
                );
            }
        }
        // MeshHarbor 8.0.0 — immediate cross-pod revocation of active shared RC/SSH sessions
        // (`<= 5s` revocation SLA on share revoke / invite expiry / account suspend).
        Some("share_revoked") => {
            if let Some(grant_id) = ctrl
                .get("grant_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            {
                let terminated = hub.terminate_sessions_for_share_grant(
                    grant_id,
                    meshharbor_remote_control::models::EndReason::AdminTerminated,
                );
                if terminated > 0 {
                    info!(%grant_id, terminated, "rc ctrl: terminated active shared RC sessions on share_revoked");
                }
            }
            if let Some(device_id) = ctrl
                .get("device_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            {
                let principal = ctrl
                    .get("recipient_user_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let _ = hub.send_to_agent(
                    device_id,
                    meshharbor_remote_control::signaling::ServerMsg::SshRevoke {
                        scope: if principal.is_some() {
                            "principal".to_string()
                        } else {
                            "all".to_string()
                        },
                        principal,
                        sid: None,
                        reason: Some("share_revoked".to_string()),
                    },
                );
            }
        }
        Some("user_sessions_revoked") => {
            if let Some(user_id) = ctrl
                .get("user_id")
                .and_then(|v| v.as_str())
                .and_then(|s| ObjectId::parse_str(s).ok())
            {
                let terminated = hub.terminate_sessions_for_user(
                    user_id,
                    meshharbor_remote_control::models::EndReason::AdminTerminated,
                );
                if terminated > 0 {
                    info!(%user_id, terminated, "rc ctrl: terminated active RC sessions on user revocation");
                }
            }
        }
        Some("account_clipboard_sync") => {
            if let (Some(ids), Some(item)) = (
                ctrl.get("agent_ids").and_then(|v| v.as_array()),
                ctrl.get("item"),
            ) {
                let target_ids: Vec<ObjectId> = ids
                    .iter()
                    .filter_map(|v| v.as_str().and_then(|s| ObjectId::parse_str(s).ok()))
                    .collect();
                let _ = hub.send_account_clipboard_to_agents(&target_ids, item);
            }
        }
        Some("quick_drop_signal") => {
            if let (Some(target_id), Some(payload)) = (
                ctrl.get("target_agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("payload"),
            ) {
                let _ = hub.send_quick_drop_to_agent(target_id, payload.clone());
            }
        }
        Some("wol_relay") => {
            if let Ok(payload) = serde_json::from_value::<WolRelayCtrlPayload>(ctrl.clone())
                && let Ok(relay_id) = ObjectId::parse_str(&payload.relay_agent_id)
            {
                let _ = hub.send_wol_relay_to_agent(
                    relay_id,
                    payload.request_id,
                    payload.mac,
                    payload.broadcast_ip,
                    payload.port,
                );
            }
        }
        Some("power_control") => {
            if let Ok(payload) = serde_json::from_value::<PowerControlCtrlPayload>(ctrl.clone())
                && let Ok(target_id) = ObjectId::parse_str(&payload.target_agent_id)
            {
                let _ = hub.send_power_control_to_agent(
                    target_id,
                    payload.request_id,
                    payload.action,
                );
            }
        }
        Some("vpn_command_resp") => {
            if let (Some(agent_id), Some(request_id), Some(response)) = (
                ctrl.get("agent_id")
                    .and_then(|v| v.as_str())
                    .and_then(|s| ObjectId::parse_str(s).ok()),
                ctrl.get("request_id").and_then(|v| v.as_str()),
                ctrl.get("response"),
            ) {
                let _ = hub.deliver_vpn_command_result(agent_id, request_id, response.clone());
            }
        }
        Some("ssh_mgmt_resp") => {
            if let (Some(request_id), Some(response)) = (
                ctrl.get("request_id").and_then(|v| v.as_str()),
                ctrl.get("response"),
            ) {
                let _ = hub.deliver_ssh_mgmt_response(request_id, response.clone());
            }
        }
        // FR-130 P1b-2 — `resume_scope` is read from the store, which the hub
        // does not reach: [`apply_rc_ctrl_on`] takes it.
        _ => {}
    }
}

/// C-2 — [`apply_rc_ctrl`], with the module's state at hand for the events
/// that need more than the hub. FR-130 P1b-2 (review 2, N2): a change to the
/// resume scope made on another pod is only a nudge. This pod reads the store
/// itself and tells its connections under its OWN window
/// ([`crate::resume_scope::nudge`]), whatever the event carries: one that
/// arrives late or twice applies the newest list, and a pod at window 0
/// announces nothing.
pub fn apply_rc_ctrl_on(state: &crate::FleetState, ctrl: &serde_json::Value) {
    let oid = |k: &str| {
        ctrl.get(k)
            .and_then(|v| v.as_str())
            .and_then(|s| ObjectId::parse_str(s).ok())
    };
    match ctrl.get("evt").and_then(|v| v.as_str()) {
        Some("resume_scope") => crate::resume_scope::nudge(state),
        Some("invite_cache_invalidate") => state.invite_cache.invalidate(),
        Some("agent_cache_invalidate") => {
            let revoke = ctrl
                .get("revoke")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            match (oid("tenant_id"), oid("agent_id")) {
                (Some(tid), Some(aid)) if revoke => {
                    state.core.control_cache.invalidate_agent(tid, aid);
                }
                (Some(tid), Some(aid)) => {
                    state.core.control_cache.invalidate_agent_row(tid, aid);
                }
                (None, Some(aid)) => {
                    if revoke {
                        state.core.control_cache.agent_admission.invalidate(&aid);
                    }
                    state.core.control_cache.invalidate_agent_row_by_id(aid);
                }
                (Some(tid), None) => {
                    state.core.control_cache.invalidate_tenant_agents(tid);
                }
                (None, None) => {}
            }
        }
        Some("kick") => {
            if let Some(aid) = oid("agent_id") {
                if let Some(tid) = oid("tenant_id") {
                    state.core.control_cache.invalidate_agent(tid, aid);
                } else {
                    state.core.control_cache.agent_admission.invalidate(&aid);
                    state.core.control_cache.invalidate_agent_row_by_id(aid);
                }
            }
            apply_rc_ctrl(&state.rc_hub, ctrl);
        }
        Some("device_name_sync") => {
            if let (Some(tid), Some(aid)) = (oid("tenant_id"), oid("agent_id")) {
                state.core.control_cache.invalidate_agent_row(tid, aid);
            }
            apply_rc_ctrl(&state.rc_hub, ctrl);
        }
        Some("vpn_command_req") => {
            let (Some(aid), Some(request_id), Some(envelope)) = (
                oid("agent_id"),
                ctrl.get("request_id").and_then(|v| v.as_str()).map(str::to_string),
                ctrl.get("envelope").cloned(),
            ) else {
                return;
            };
            let tid_opt = oid("tenant_id");
            if !state.rc_hub.is_agent_online(aid) {
                return;
            }
            let st = state.clone();
            tokio::spawn(async move {
                let response = match st
                    .rc_hub
                    .send_vpn_command(
                        aid,
                        tid_opt,
                        envelope,
                        std::time::Duration::from_secs(12),
                    )
                    .await
                {
                    Ok(resp) => resp,
                    Err(e) => serde_json::json!({
                        "ok": false,
                        "conflict": false,
                        "error": format!("Device VPN command failed on owning pod: {e}"),
                        "revision": 0,
                        "revision_epoch": 1,
                        "snapshot": null
                    }),
                };
                publish_rc_ctrl(
                    &st.core,
                    "vpn_command_resp",
                    serde_json::json!({
                        "agent_id": aid.to_hex(),
                        "request_id": request_id,
                        "response": response,
                    }),
                )
                .await;
            });
        }
        Some("ssh_mgmt_req") => {
            let (Some(aid), Some(tid), Some(request_id), Some(op)) = (
                oid("agent_id"),
                oid("tenant_id"),
                ctrl.get("request_id").and_then(|v| v.as_str()).map(str::to_string),
                ctrl.get("op").and_then(|v| v.as_str()).map(str::to_string),
            ) else {
                return;
            };
            if !state.rc_hub.is_agent_online(aid)
                || state.rc_hub.agent_org(aid) != Some(tid)
            {
                return;
            }
            let principal = ctrl
                .get("principal")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let session_ref = ctrl
                .get("session_ref")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let force = ctrl.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
            let include_exited = ctrl
                .get("include_exited")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let st = state.clone();
            tokio::spawn(async move {
                if let Ok(response) = st
                    .rc_hub
                    .ssh_mgmt_on_agent(
                        aid,
                        tid,
                        op,
                        principal,
                        session_ref,
                        force,
                        include_exited,
                    )
                    .await
                {
                    publish_rc_ctrl(
                        &st.core,
                        "ssh_mgmt_resp",
                        serde_json::json!({
                            "request_id": request_id,
                            "response": response,
                        }),
                    )
                    .await;
                }
            });
        }
        _ => apply_rc_ctrl(&state.rc_hub, ctrl),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use meshharbor_remote_control::{
        audit::AuditSink,
        models::OsKind,
        signaling::ServerMsg,
    };

    #[test]
    fn wol_relay_ctrl_wire_round_trip_delivers_exact_frame_to_hub_agent() {
        let (audit, _audit_rx) = AuditSink::channel_for_tests();
        let hub = Hub::new(audit, None);
        let relay_id = ObjectId::new();
        let tenant_id = ObjectId::new();
        let owner_id = ObjectId::new();
        let (_tx, _cancel, mut rx) =
            hub.register_agent(relay_id, tenant_id, owner_id, OsKind::Linux, 2, false, false);

        let payload = WolRelayCtrlPayload {
            relay_agent_id: relay_id.to_hex(),
            request_id: "req-wol-1".into(),
            mac: "aa:bb:cc:dd:ee:ff".into(),
            broadcast_ip: "192.168.31.255".into(),
            port: 9,
        };
        let ctrl = build_wol_relay_ctrl_fields("test_db", &payload).expect("build wol ctrl");
        assert_eq!(ctrl["evt"], "wol_relay");
        assert_eq!(ctrl["relay_agent_id"], relay_id.to_hex());

        apply_rc_ctrl(&hub, &ctrl);
        let msg = rx.try_recv().expect("connected relay agent must receive WolRelay");
        match msg {
            ServerMsg::WolRelay {
                request_id,
                mac,
                broadcast_ip,
                port,
            } => {
                assert_eq!(request_id, "req-wol-1");
                assert_eq!(mac, "aa:bb:cc:dd:ee:ff");
                assert_eq!(broadcast_ip, "192.168.31.255");
                assert_eq!(port, 9);
            }
            other => panic!("expected ServerMsg::WolRelay, got {other:?}"),
        }

        // Legacy mismatched `agent_id` envelope without `relay_agent_id` MUST NOT dispatch.
        let legacy_bad = serde_json::json!({
            "class": "rc",
            "evt": "wol_relay",
            "agent_id": relay_id.to_hex(),
            "request_id": "req-bad",
            "mac": "aa:bb:cc:dd:ee:ff",
            "broadcast_ip": "192.168.31.255",
            "port": 9
        });
        apply_rc_ctrl(&hub, &legacy_bad);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn power_control_ctrl_wire_round_trip_delivers_exact_frame_to_hub_agent() {
        let (audit, _audit_rx) = AuditSink::channel_for_tests();
        let hub = Hub::new(audit, None);
        let target_id = ObjectId::new();
        let tenant_id = ObjectId::new();
        let owner_id = ObjectId::new();
        let (_tx, _cancel, mut rx) =
            hub.register_agent(target_id, tenant_id, owner_id, OsKind::Linux, 2, false, false);

        let payload = PowerControlCtrlPayload {
            target_agent_id: target_id.to_hex(),
            request_id: "req-pwr-1".into(),
            action: "reboot".into(),
        };
        let ctrl =
            build_power_control_ctrl_fields("test_db", &payload).expect("build power ctrl");
        assert_eq!(ctrl["evt"], "power_control");
        assert_eq!(ctrl["target_agent_id"], target_id.to_hex());

        apply_rc_ctrl(&hub, &ctrl);
        let msg = rx
            .try_recv()
            .expect("connected target agent must receive PowerControl");
        match msg {
            ServerMsg::PowerControl { request_id, action } => {
                assert_eq!(request_id, "req-pwr-1");
                assert_eq!(action, "reboot");
            }
            other => panic!("expected ServerMsg::PowerControl, got {other:?}"),
        }

        // Legacy mismatched `agent_id` envelope without `target_agent_id` MUST NOT dispatch.
        let legacy_bad = serde_json::json!({
            "class": "rc",
            "evt": "power_control",
            "agent_id": target_id.to_hex(),
            "request_id": "req-bad",
            "action": "lock"
        });
        apply_rc_ctrl(&hub, &legacy_bad);
        assert!(rx.try_recv().is_err());
    }
}
