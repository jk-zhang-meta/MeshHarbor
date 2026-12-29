// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Isolated `legacy_compat` adapter for pre-upgrade (`9.0.0`) target daemons.
//!
//! Strict architectural invariants:
//! 1. **Pre-`Open` Target Capability Probe (Board C P1 #22)**: probes **TARGET**
//!    peer capabilities from target agent metadata (Control Plane agent directory
//!    or self-target check — NEVER classifying a remote target by local
//!    `NodeStatus.version`!), and selects the corresponding adapter BEFORE any
//!    mutating `Open` request!
//! 2. **Credential Preservation**: preserves existing `ssh-sessions/*.json`
//!    credentials cleanly; refusal responses mark sessions `unavailable` rather
//!    than erasing the user's last legacy credential.
//! 3. **Explicit Disclosure**: discloses legacy limits clearly whenever a
//!    pre-upgrade daemon is routed through `legacy_compat`.

use serde::{Deserialize, Serialize};

use crate::ssh_resume::store::{self, StoredSession};
use crate::ssh_session::api::ControlPlaneClient;

/// Capability token advertised by modern daemons supporting the full Session
/// Control Plane protocol.
pub const CAPABILITY_SESSION_CONTROL: &str = "session_control";

/// Capability probe result resolved strictly BEFORE any mutating `Open`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PeerSessionCapability {
    /// Target daemon advertises `session_control` (full fencing, provenance,
    /// snapshots, recording manifests, and transactional handoff).
    SessionControl,
    /// Target daemon is a pre-upgrade peer lacking `session_control`; route
    /// cleanly through isolated `legacy_compat`.
    LegacyPty { reason: String },
}

/// Pure routing decision computed strictly BEFORE issuing any mutating `Open`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenRouteSelection {
    SessionControl,
    LegacyCompat { disclosure: String },
}

/// Inspect advertised capability strings from a target peer probe response BEFORE
/// issuing any mutating `Open` request.
pub fn classify_peer_capabilities(capabilities: &[String]) -> PeerSessionCapability {
    if capabilities
        .iter()
        .any(|c| c.trim().eq_ignore_ascii_case(CAPABILITY_SESSION_CONTROL))
    {
        PeerSessionCapability::SessionControl
    } else {
        PeerSessionCapability::LegacyPty {
            reason: "target peer did not advertise `session_control` capability".to_string(),
        }
    }
}

/// Classify one target agent metadata JSON object returned by Control Plane
/// `GET /api/tenant/{tid}/agents` strictly from the TARGET agent's own
/// advertised capabilities / version (NEVER the local daemon's version!).
pub fn classify_target_agent_metadata(agent: &serde_json::Value) -> PeerSessionCapability {
    let mut caps: Vec<String> = Vec::new();
    for key in ["capabilities", "caps"] {
        if let Some(arr) = agent.get(key).and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    caps.push(s.to_string());
                }
            }
        } else if let Some(obj) = agent.get(key).and_then(|v| v.as_object()) {
            for sub_key in ["rpc", "ssh", "session", "features"] {
                if let Some(arr) = obj.get(sub_key).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(s) = item.as_str() {
                            caps.push(s.to_string());
                        }
                    }
                }
            }
        }
    }
    if !caps.is_empty()
        && caps
            .iter()
            .any(|c| c.trim().eq_ignore_ascii_case(CAPABILITY_SESSION_CONTROL))
    {
        return PeerSessionCapability::SessionControl;
    }

    if let Some(ver) = agent
        .get("version")
        .or_else(|| agent.get("agent_version"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if is_modern_daemon_version(ver) {
            return PeerSessionCapability::SessionControl;
        }
        return PeerSessionCapability::LegacyPty {
            reason: format!("target peer running pre-upgrade version {ver}"),
        };
    }

    PeerSessionCapability::LegacyPty {
        reason: "target peer did not advertise `session_control` capability or version".to_string(),
    }
}

/// Decide route strictly BEFORE mutating `Open` (zero post-Open fallback!).
pub fn select_route_before_open(cap: &PeerSessionCapability) -> OpenRouteSelection {
    match cap {
        PeerSessionCapability::SessionControl => OpenRouteSelection::SessionControl,
        PeerSessionCapability::LegacyPty { reason } => OpenRouteSelection::LegacyCompat {
            disclosure: format!(
                "Pre-upgrade target daemon ({reason}); using isolated legacy compatibility mode \
                 (no server-side recording manifest, provenance blocks, or transactional handoff; \
                 existing local credentials preserved)."
            ),
        },
    }
}

/// Non-mutating read-only capability probe against the TARGET peer BEFORE `Open`
/// (Board C P1 #22).
///
/// Resolves target identity first, then queries target metadata from the Control
/// Plane `/api/tenant/{tid}/agents` (or self-status ONLY if the target IS this
/// local node). Never uses local `NodeStatus.version` to classify a remote peer!
pub async fn probe_peer_capabilities(device: &str) -> PeerSessionCapability {
    let target_node = crate::localclient::ssh_target(device)
        .await
        .ok()
        .map(|t| t.node)
        .unwrap_or_else(|| device.trim().to_string());

    // 1. Query authoritative Control Plane agent inventory for the TARGET node.
    if let Ok(cp) = ControlPlaneClient::discover().await {
        let path = cp.tenant_path("agents");
        if let Ok(val) = cp.get_json::<serde_json::Value>(&path).await {
            let arr = val
                .as_array()
                .or_else(|| val.get("agents").and_then(|v| v.as_array()))
                .or_else(|| val.get("items").and_then(|v| v.as_array()));
            if let Some(items) = arr {
                for item in items {
                    let id = item
                        .get("id")
                        .or_else(|| item.get("_id"))
                        .or_else(|| item.get("agent_id"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let display = item
                        .get("display_name")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    if id.eq_ignore_ascii_case(&target_node)
                        || name.eq_ignore_ascii_case(device.trim())
                        || display.eq_ignore_ascii_case(device.trim())
                    {
                        return classify_target_agent_metadata(item);
                    }
                }
            }
        }
    }

    // 2. If targeting THIS local machine itself, local NodeStatus IS the target!
    if let Ok(status) = crate::localclient::node_status_raw().await {
        let is_self = (!status.node_id.is_empty()
            && status.node_id.eq_ignore_ascii_case(&target_node))
            || (!status.name.is_empty()
                && status.name.eq_ignore_ascii_case(device.trim()));
        if is_self {
            let ver = status.version.trim();
            return if is_modern_daemon_version(ver) {
                PeerSessionCapability::SessionControl
            } else {
                PeerSessionCapability::LegacyPty {
                    reason: format!("local target daemon running pre-upgrade version {ver}"),
                }
            };
        }
    }

    // 3. Target capabilities could not be verified remotely prior to Open:
    //    do NOT guess from local daemon version — route conservatively via legacy_compat!
    PeerSessionCapability::LegacyPty {
        reason: format!(
            "target `{device}` capabilities could not be verified before open (falling back safely to legacy compatibility)"
        ),
    }
}

fn is_modern_daemon_version(ver: &str) -> bool {
    let clean = ver.trim().trim_start_matches('v');
    let mut parts = clean.split('.');
    let major = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    major > 9 || (major == 9 && minor >= 1)
}

/// List preserved legacy `ssh-sessions/*.json` credential records for a device
/// (or all devices when `device` is `None`), guaranteeing zero destructive wipes.
pub fn list_preserved_legacy_sessions(device: Option<&str>) -> Vec<StoredSession> {
    match device {
        Some(dev) => store::list_for_device(dev),
        None => store::list_all(),
    }
}

/// Mark a legacy session unavailable in the local catalog on refusal WITHOUT
/// deleting the user's `ssh-sessions/*.json` credential file!
pub fn mark_legacy_session_unavailable(
    sid: &meshharbor_node_core::pty_resume::SessionId,
    reason: &str,
) {
    store::mark_catalog_unavailable(sid, reason);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_probe_selects_route_strictly_before_open_with_disclosure() {
        let modern = classify_peer_capabilities(&[
            "pty_resume".into(),
            CAPABILITY_SESSION_CONTROL.into(),
        ]);
        assert_eq!(modern, PeerSessionCapability::SessionControl);
        assert_eq!(
            select_route_before_open(&modern),
            OpenRouteSelection::SessionControl
        );

        let legacy = classify_peer_capabilities(&["pty_resume".into()]);
        match select_route_before_open(&legacy) {
            OpenRouteSelection::LegacyCompat { disclosure } => {
                assert!(disclosure.contains("Pre-upgrade target daemon"));
                assert!(disclosure.contains("existing local credentials preserved"));
            }
            other => panic!("expected LegacyCompat, got {other:?}"),
        }
    }

    #[test]
    fn target_metadata_classifies_remote_peer_independently_of_local_daemon() {
        let old_target = serde_json::json!({
            "id": "676000000000000000000001",
            "name": "legacy-box",
            "version": "9.0.0",
            "caps": { "rpc": ["ssh", "exec"] }
        });
        assert!(matches!(
            classify_target_agent_metadata(&old_target),
            PeerSessionCapability::LegacyPty { .. }
        ));

        let modern_by_cap = serde_json::json!({
            "id": "676000000000000000000002",
            "name": "modern-box",
            "version": "9.0.0",
            "caps": { "rpc": ["ssh", "session_control"] }
        });
        assert_eq!(
            classify_target_agent_metadata(&modern_by_cap),
            PeerSessionCapability::SessionControl
        );

        let modern_by_ver = serde_json::json!({
            "id": "676000000000000000000003",
            "name": "modern-box-2",
            "version": "9.1.0"
        });
        assert_eq!(
            classify_target_agent_metadata(&modern_by_ver),
            PeerSessionCapability::SessionControl
        );
    }

    #[test]
    fn version_baseline_classifier_distinguishes_pre_upgrade_9_0_0() {
        assert!(!is_modern_daemon_version("9.0.0"));
        assert!(!is_modern_daemon_version("0.4.219"));
        assert!(is_modern_daemon_version("9.1.0"));
        assert!(is_modern_daemon_version("10.0.0"));
    }
}
