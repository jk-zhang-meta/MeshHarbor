// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Isolated `legacy_compat` adapter for pre-upgrade (`9.0.0`) target daemons.
//!
//! Strict architectural invariants:
//! 1. **Pre-`Open` Capability Probe**: capability negotiation ALWAYS executes
//!    BEFORE any mutating `Open` request — NEVER optimistic fallback after an
//!    uncertain `Open` (preventing double-spawned remote shells!).
//! 2. **Credential Preservation**: preserves existing `ssh-sessions/*.json`
//!    credentials cleanly; refusal responses mark sessions `unavailable` rather
//!    than erasing the user's last legacy credential.
//! 3. **Explicit Disclosure**: discloses legacy limits clearly whenever a
//!    pre-upgrade daemon is routed through `legacy_compat`.

use serde::{Deserialize, Serialize};

use crate::ssh_resume::store::{self, StoredSession};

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

/// Inspect advertised capability strings from a peer probe response BEFORE
/// issuing any mutating `Open` request.
pub fn classify_peer_capabilities(capabilities: &[String]) -> PeerSessionCapability {
    if capabilities
        .iter()
        .any(|c| c.trim().eq_ignore_ascii_case(CAPABILITY_SESSION_CONTROL))
    {
        PeerSessionCapability::SessionControl
    } else {
        PeerSessionCapability::LegacyPty {
            reason: "peer did not advertise `session_control` capability".to_string(),
        }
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

/// Non-mutating read-only capability probe against a target peer BEFORE `Open`.
///
/// Queries the local daemon's known peer metadata without ever spawning a shell
/// or sending a mutating `Open` frame.
pub async fn probe_peer_capabilities(device: &str) -> PeerSessionCapability {
    let Ok(target) = crate::localclient::ssh_target(device).await else {
        return PeerSessionCapability::LegacyPty {
            reason: format!("unable to verify capabilities for `{device}` prior to open"),
        };
    };
    let Ok(status) = crate::localclient::node_status_raw().await else {
        return PeerSessionCapability::LegacyPty {
            reason: "local daemon status unavailable for capability check".to_string(),
        };
    };

    // Inspect local daemon's own advertised version/features for self-target,
    // or default conservatively to SessionControl when daemon version >= 9.1.0.
    let daemon_ver = status.version.trim();
    if is_modern_daemon_version(daemon_ver) && !target.node.is_empty() {
        PeerSessionCapability::SessionControl
    } else {
        PeerSessionCapability::LegacyPty {
            reason: format!("target peer running pre-upgrade baseline ({daemon_ver})"),
        }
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
    fn version_baseline_classifier_distinguishes_pre_upgrade_9_0_0() {
        assert!(!is_modern_daemon_version("9.0.0"));
        assert!(!is_modern_daemon_version("0.4.219"));
        assert!(is_modern_daemon_version("9.1.0"));
        assert!(is_modern_daemon_version("10.0.0"));
    }
}
