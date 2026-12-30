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

/// Query target peer capabilities from an authenticated [`ControlPlaneClient`],
/// traversing all inventory pages (or exact ObjectId lookup) so targets beyond
/// page 1 are NEVER missed or forced into legacy mode (Board C P2 #6).
pub async fn probe_peer_capabilities_via_client(
    cp: &ControlPlaneClient,
    device: &str,
    target_node: &str,
) -> Option<PeerSessionCapability> {
    if let Ok(Some(item)) = cp.find_agent_metadata(target_node).await {
        return Some(classify_target_agent_metadata(&item));
    }
    let trimmed_dev = device.trim();
    if !trimmed_dev.is_empty()
        && !trimmed_dev.eq_ignore_ascii_case(target_node)
        && let Ok(Some(item)) = cp.find_agent_metadata(trimmed_dev).await
    {
        return Some(classify_target_agent_metadata(&item));
    }
    None
}

/// Classify one target device row from the local daemon's server-synced device
/// inventory strictly from the TARGET device's own `version` (NEVER local
/// `NodeStatus.version`!).
pub fn classify_device_row_lite(
    row: &tunnel_core::localapi::DeviceRowLite,
) -> PeerSessionCapability {
    let ver = row.version.trim();
    if ver.is_empty() {
        return PeerSessionCapability::LegacyPty {
            reason: format!(
                "target peer `{}` did not report a daemon version",
                row.name
            ),
        };
    }
    if is_modern_daemon_version(ver) {
        PeerSessionCapability::SessionControl
    } else {
        PeerSessionCapability::LegacyPty {
            reason: format!("target peer running pre-upgrade version {ver}"),
        }
    }
}

fn find_unique_device_row<'a>(
    rows: &[&'a tunnel_core::localapi::DeviceRowLite],
    selectors: &[&str],
    include_share_id: bool,
) -> Option<&'a tunnel_core::localapi::DeviceRowLite> {
    let unique = |matches: Vec<&'a tunnel_core::localapi::DeviceRowLite>| -> Option<&'a tunnel_core::localapi::DeviceRowLite> {
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    };

    // 1. Exact ID match (`id`, `overlay_node_id`, or `share_id` for shared rows).
    for sel in selectors {
        let hits: Vec<_> = rows
            .iter()
            .copied()
            .filter(|r| {
                (!r.id.is_empty() && r.id.eq_ignore_ascii_case(sel))
                    || r.overlay_node_id
                        .as_deref()
                        .is_some_and(|oid| !oid.is_empty() && oid.eq_ignore_ascii_case(sel))
                    || (include_share_id
                        && r.share_id
                            .as_deref()
                            .is_some_and(|sid| !sid.is_empty() && sid.eq_ignore_ascii_case(sel)))
            })
            .collect();
        if !hits.is_empty() {
            return unique(hits);
        }
    }

    // 2. Fleet technical `name` (exact case-sensitive first, then case-insensitive),
    //    matching server `resolve_exec_target()` verbatim without stripping suffixes.
    for sel in selectors {
        let exact_hits: Vec<_> = rows
            .iter()
            .copied()
            .filter(|r| !r.name.is_empty() && r.name == *sel)
            .collect();
        if !exact_hits.is_empty() {
            return unique(exact_hits);
        }
        let ci_hits: Vec<_> = rows
            .iter()
            .copied()
            .filter(|r| !r.name.is_empty() && r.name.eq_ignore_ascii_case(sel))
            .collect();
        if !ci_hits.is_empty() {
            return unique(ci_hits);
        }
    }

    // 3. Unique dashboard `display_name` match (checked BEFORE MagicDNS to match
    //    server `resolve_exec_target()` precedence).
    for sel in selectors {
        let hits: Vec<_> = rows
            .iter()
            .copied()
            .filter(|r| {
                r.display_name
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|d| !d.is_empty() && d.to_lowercase() == sel.to_lowercase())
            })
            .collect();
        if !hits.is_empty() {
            return unique(hits);
        }
    }

    // 4. Unique MagicDNS label / FQDN match (lowest priority, matching server
    //    `resolve_exec_target()` fallback to `find_live_agent_by_label`).
    for sel in selectors {
        let hits: Vec<_> = rows
            .iter()
            .copied()
            .filter(|r| {
                r.magic_dns_name
                    .as_deref()
                    .is_some_and(|m| !m.is_empty() && m.eq_ignore_ascii_case(sel))
                    || r.magic_dns_fqdn
                        .as_deref()
                        .is_some_and(|f| !f.is_empty() && f.eq_ignore_ascii_case(sel))
            })
            .collect();
        if !hits.is_empty() {
            return unique(hits);
        }
    }

    None
}

/// Resolve and classify a target device from the local daemon's server-synced
/// primary inventory, matching `ssh_target()`'s precedence (own agents before
/// shared SSH agents, never guessing on ambiguous duplicate names).
pub fn probe_peer_capabilities_from_device_rows(
    rows: &[tunnel_core::localapi::DeviceRowLite],
    device: &str,
    target_node: &str,
) -> Option<PeerSessionCapability> {
    let mut selectors: Vec<&str> = Vec::with_capacity(2);
    let tn = target_node.trim();
    let dev = device.trim();
    if !tn.is_empty() {
        selectors.push(tn);
    }
    if !dev.is_empty() && !dev.eq_ignore_ascii_case(tn) {
        selectors.push(dev);
    }
    if selectors.is_empty() {
        return None;
    }

    let is_agent = |r: &&tunnel_core::localapi::DeviceRowLite| {
        r.kind.is_empty() || r.kind.eq_ignore_ascii_case("agent")
    };
    let own_rows: Vec<_> = rows
        .iter()
        .filter(|r| is_agent(r) && !r.is_shared)
        .collect();
    if let Some(row) = find_unique_device_row(&own_rows, &selectors, false) {
        return Some(classify_device_row_lite(row));
    }
    // If an own device ambiguously matched by name, do NOT fall through to a
    // shared device of the same name.
    if own_rows.iter().any(|r| {
        selectors.iter().any(|sel| {
            r.name.eq_ignore_ascii_case(sel)
                || r.display_name
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|d| d.to_lowercase() == sel.to_lowercase())
        })
    }) {
        return None;
    }

    let shared_rows: Vec<_> = rows
        .iter()
        .filter(|r| is_agent(r) && r.is_shared && r.share_ssh)
        .collect();
    find_unique_device_row(&shared_rows, &selectors, true).map(classify_device_row_lite)
}

/// Non-mutating read-only capability probe against the TARGET peer BEFORE `Open`
/// (Board C P1 #22, P2 #6).
///
/// Resolves target identity first, then queries target metadata from:
/// 1. Control Plane `/api/tenant/{tid}/agents` across all pages (if CLI user token exists),
/// 2. The enrolled local daemon's server-synced device directory (`list_primary_ssh_devices()`),
/// 3. Local `NodeStatus` ONLY if the target IS this local node.
/// Never uses local `NodeStatus.version` to classify a remote peer!
pub async fn probe_peer_capabilities(device: &str) -> PeerSessionCapability {
    let target_node = crate::localclient::ssh_target(device)
        .await
        .ok()
        .map(|t| t.node)
        .unwrap_or_else(|| device.trim().to_string());

    // 1. Query authoritative Control Plane agent inventory for the TARGET node
    //    (exact OID lookup or full paginated traversal).
    if let Ok(cp) = ControlPlaneClient::discover().await
        && let Some(cap) = probe_peer_capabilities_via_client(&cp, device, &target_node).await
    {
        return cap;
    }

    // 2. Query the enrolled local daemon's server-synced device inventory
    //    (works without a separate user JWT; reads strictly the TARGET row's version).
    if let Ok(rows) = crate::localclient::list_primary_ssh_devices().await
        && let Some(cap) = probe_peer_capabilities_from_device_rows(&rows, device, &target_node)
    {
        return cap;
    }

    // 3. If targeting THIS local machine itself, local NodeStatus IS the target!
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

    // 4. Target capabilities could not be verified remotely prior to Open:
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

    #[test]
    fn local_daemon_device_rows_classify_remote_peer_without_user_jwt() {
        use tunnel_core::localapi::DeviceRowLite;

        let mk = |id: &str, name: &str, display: Option<&str>, version: &str| DeviceRowLite {
            kind: "agent".into(),
            id: id.into(),
            name: name.into(),
            display_name: display.map(str::to_string),
            version: version.into(),
            ..Default::default()
        };

        let mut shared_dup = mk("676000000000000000000099", "netcup-nue", None, "9.0.0");
        shared_dup.is_shared = true;
        shared_dup.share_ssh = true;
        shared_dup.share_id = Some("share-99".into());

        let mut tunnel_only = mk("676000000000000000000088", "netcup-nue", None, "9.0.0");
        tunnel_only.kind = "tunnel_client".into();

        let mut with_magic = mk("676000000000000000000010", "Algorithm", None, "9.1.0");
        with_magic.magic_dns_name = Some("asus-win".into());

        let rows = vec![
            mk("676000000000000000000001", "netcup-nue", Some("Nuremberg"), "9.1.0"),
            mk("676000000000000000000002", "legacy-box", None, "9.0.0"),
            mk("676000000000000000000003", "blank-ver", None, ""),
            mk("676000000000000000000004", "dup-a", Some("Shared Label"), "9.1.0"),
            mk("676000000000000000000005", "dup-b", Some("Shared Label"), "9.0.0"),
            with_magic,
            shared_dup,
            tunnel_only,
        ];

        // 1. Remote 9.1.0 peer by name (own agent wins over shared & tunnel_client)
        assert_eq!(
            probe_peer_capabilities_from_device_rows(&rows, "netcup-nue", "netcup-nue"),
            Some(PeerSessionCapability::SessionControl)
        );
        // 2. Remote 9.1.0 peer by agent id, display_name, or magic_dns_name
        assert_eq!(
            probe_peer_capabilities_from_device_rows(
                &rows,
                "Nuremberg",
                "676000000000000000000001"
            ),
            Some(PeerSessionCapability::SessionControl)
        );
        assert_eq!(
            probe_peer_capabilities_from_device_rows(&rows, "asus-win", "asus-win"),
            Some(PeerSessionCapability::SessionControl)
        );
        // 3. Remote 9.0.0 peer -> LegacyPty
        assert!(matches!(
            probe_peer_capabilities_from_device_rows(&rows, "legacy-box", "legacy-box"),
            Some(PeerSessionCapability::LegacyPty { .. })
        ));
        // 4. Empty version -> LegacyPty (fail closed)
        assert!(matches!(
            probe_peer_capabilities_from_device_rows(&rows, "blank-ver", "blank-ver"),
            Some(PeerSessionCapability::LegacyPty { .. })
        ));
        // 5. Ambiguous display_name -> None (never guess between 9.1.0 and 9.0.0)
        assert_eq!(
            probe_peer_capabilities_from_device_rows(&rows, "Shared Label", "Shared Label"),
            None
        );
        // 6. Shared peer addressed by explicit share_id
        assert!(matches!(
            probe_peer_capabilities_from_device_rows(&rows, "share-99", "share-99"),
            Some(PeerSessionCapability::LegacyPty { .. })
        ));

        // 7. Cross-namespace precedence matches server `resolve_exec_target()`:
        //    modern device A's `display_name` ("workstation") wins over legacy
        //    device B's `magic_dns_name` ("workstation").
        let mut legacy_magic = mk("676000000000000000000021", "old-host", None, "9.0.0");
        legacy_magic.magic_dns_name = Some("workstation".into());
        let modern_display = mk(
            "676000000000000000000020",
            "new-host",
            Some("workstation"),
            "9.1.0",
        );
        let collision_rows = vec![legacy_magic, modern_display];
        assert_eq!(
            probe_peer_capabilities_from_device_rows(&collision_rows, "workstation", "workstation"),
            Some(PeerSessionCapability::SessionControl)
        );

        // 8. Verbatim selector semantics (no ad-hoc `.mh` suffix stripping):
        //    legacy device A (`name = "build"`) MUST NOT hijack modern device B
        //    (`display_name = "build.mh"`).
        let suffix_rows = vec![
            mk("676000000000000000000030", "build", None, "9.0.0"),
            mk("676000000000000000000031", "builder-02", Some("build.mh"), "9.1.0"),
        ];
        assert_eq!(
            probe_peer_capabilities_from_device_rows(&suffix_rows, "build.mh", "build.mh"),
            Some(PeerSessionCapability::SessionControl)
        );
    }

    #[tokio::test]
    async fn capability_probe_traverses_multi_page_inventory_for_page_two_target() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("page=2") {
                    serde_json::json!({
                        "items": [{
                            "id": "676000000000000000000042",
                            "name": "modern-page2-gpu",
                            "version": "9.1.0",
                            "capabilities": ["session_control"]
                        }],
                        "total": 2,
                        "page": 2,
                        "per_page": 1,
                        "total_pages": 2
                    })
                    .to_string()
                } else {
                    serde_json::json!({
                        "items": [{
                            "id": "676000000000000000000001",
                            "name": "legacy-page1-host",
                            "version": "9.0.0"
                        }],
                        "total": 2,
                        "page": 1,
                        "per_page": 1,
                        "total_pages": 2
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let cp = ControlPlaneClient::new(
            format!("http://127.0.0.1:{port}"),
            "0123456789abcdef01234567",
            "tok",
        )
        .unwrap();
        let cap = probe_peer_capabilities_via_client(&cp, "modern-page2-gpu", "modern-page2-gpu")
            .await
            .expect("page-2 target must be found");
        assert_eq!(cap, PeerSessionCapability::SessionControl);
        srv.await.unwrap();
    }
}
