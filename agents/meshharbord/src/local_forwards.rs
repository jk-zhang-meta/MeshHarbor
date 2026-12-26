// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor 8.0.0 Private Mesh Port Forward Manager (`GET/POST/DELETE /api/local/forwards`).
//!
//! Spins up real loopback-only (`127.0.0.1`) TCP forwarders over the daemon's existing
//! [`TunnelClientHub`] tunnel!
//! - Binds `127.0.0.1:<port>` (including ephemeral port `0`) ONCE inside the hub via
//!   `create_forward_bound` — zero probe-drop TOCTOU race!
//! - Reports `active` truthfully from live flow readiness (`flow_report().listening`), never
//!   hardcoding `active: true` before a carrier is established.
//! - Awaits confirmed `kill_flow_and_wait` termination BEFORE removing the entry from the
//!   registry so a failed termination can never orphan an unmanaged flow.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use meshharbor_node_core::port_forward::{
    PortForwardSpec, PortForwardView, PortForwardsListResponse, build_open_url,
};
use rand::RngCore;
use tokio::sync::watch;
use tunnel_core::localapi::OverlayView;

use crate::tunnel::client_mgr::TunnelClientHub;

const KILL_CONFIRM_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error)]
pub enum LocalForwardsError {
    #[error("{0}")]
    Validation(String),
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Runtime(String),
}

struct ActiveForward {
    id: String,
    flow_id: String,
    name: String,
    target_device_id: String,
    remote_host: String,
    remote_port: u16,
    local_port: u16,
}

pub struct LocalForwardsManager {
    hub: TunnelClientHub,
    overlay_rx: watch::Receiver<OverlayView>,
    entries: Mutex<HashMap<String, ActiveForward>>,
}

impl LocalForwardsManager {
    pub fn new(hub: TunnelClientHub, overlay_rx: watch::Receiver<OverlayView>) -> Arc<Self> {
        Arc::new(Self {
            hub,
            overlay_rx,
            entries: Mutex::new(HashMap::new()),
        })
    }

    pub fn list(&self) -> PortForwardsListResponse {
        let ov = self.overlay_rx.borrow().clone();
        let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let mut forwards: Vec<PortForwardView> = g
            .values()
            .map(|entry| {
                let target_device_name = ov
                    .peers
                    .iter()
                    .find(|p| {
                        p.agent_id
                            .as_deref()
                            .is_some_and(|id| id.eq_ignore_ascii_case(&entry.target_device_id))
                    })
                    .map(|p| p.name.clone())
                    .unwrap_or_else(|| entry.target_device_id.clone());
                let report = self.hub.flow_report(&entry.flow_id);
                let active = report
                    .as_ref()
                    .is_some_and(|r| r.listening && r.fatal.is_none());
                let transport = self.hub.negotiated_transport(&entry.flow_id);
                let last_error = report
                    .as_ref()
                    .and_then(|r| r.fatal.clone().or_else(|| if active { None } else { r.last_error.clone() }));
                PortForwardView {
                    id: entry.id.clone(),
                    name: entry.name.clone(),
                    target_device_id: entry.target_device_id.clone(),
                    target_device_name,
                    remote_host: entry.remote_host.clone(),
                    remote_port: entry.remote_port,
                    local_port: entry.local_port,
                    active,
                    open_url: build_open_url(entry.local_port),
                    transport,
                    last_error,
                }
            })
            .collect();
        forwards.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        PortForwardsListResponse { forwards }
    }

    pub async fn create(&self, spec: PortForwardSpec) -> Result<PortForwardView, LocalForwardsError> {
        spec.validate().map_err(LocalForwardsError::Validation)?;
        let norm = spec.normalize();

        // Bind ONCE inside `TunnelClientHub` (supports `local_port == 0` ephemeral with
        // ZERO probe-drop TOCTOU race!) and receive the exact bound port.
        let remote = format!("{}:{}", norm.remote_host, norm.remote_port);
        let (flow_id, local_port) = self
            .hub
            .create_forward_bound(&norm.target_device_id, norm.local_port, &remote, "auto", "")
            .await
            .map_err(|e| {
                if e.contains("not available") || e.contains("Address already in use") {
                    LocalForwardsError::Conflict(e)
                } else {
                    LocalForwardsError::Validation(e)
                }
            })?;

        // Briefly observe immediate carrier establishment or early server rejection
        // (e.g. `business_isolation` / `management_direction_denied`, which arrives in ~50 ms)
        // without blocking unenrolled/disconnected hubs.
        let mut report = self.hub.flow_report(&flow_id);
        for _ in 0..8 {
            if report
                .as_ref()
                .is_some_and(|r| r.listening || r.fatal.is_some() || r.last_error.is_some())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            report = self.hub.flow_report(&flow_id);
        }
        if let Some(fatal) = report.as_ref().and_then(|r| r.fatal.clone()) {
            let _ = self
                .hub
                .kill_flow_and_wait(&flow_id, KILL_CONFIRM_TIMEOUT)
                .await;
            return Err(LocalForwardsError::Runtime(format!(
                "forward failed to start: {fatal}"
            )));
        }
        let active = report.as_ref().is_some_and(|r| r.listening);
        let transport = self.hub.negotiated_transport(&flow_id);
        let last_error = if active {
            None
        } else {
            report.as_ref().and_then(|r| r.last_error.clone())
        };

        let id = new_uuid_v4();
        let entry = ActiveForward {
            id: id.clone(),
            flow_id,
            name: norm.name.clone(),
            target_device_id: norm.target_device_id.clone(),
            remote_host: norm.remote_host.clone(),
            remote_port: norm.remote_port,
            local_port,
        };
        let target_device_name = {
            let ov = self.overlay_rx.borrow();
            ov.peers
                .iter()
                .find(|p| {
                    p.agent_id
                        .as_deref()
                        .is_some_and(|id| id.eq_ignore_ascii_case(&norm.target_device_id))
                })
                .map(|p| p.name.clone())
                .unwrap_or_else(|| norm.target_device_id.clone())
        };
        {
            let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            g.insert(id.clone(), entry);
        }

        Ok(PortForwardView {
            id,
            name: norm.name,
            target_device_id: norm.target_device_id,
            target_device_name,
            remote_host: norm.remote_host,
            remote_port: norm.remote_port,
            local_port,
            active,
            open_url: build_open_url(local_port),
            transport,
            last_error,
        })
    }

    /// Await confirmed `kill_flow_and_wait` termination BEFORE removing the entry from
    /// the local forwards registry so failed termination never orphans an unmanaged flow.
    pub async fn delete(&self, id: &str) -> Result<bool, LocalForwardsError> {
        let key = id.trim().to_string();
        let flow_id = {
            let g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            g.get(&key).map(|e| e.flow_id.clone())
        };
        let Some(flow_id) = flow_id else {
            return Err(LocalForwardsError::NotFound(format!(
                "port forward `{id}` not found"
            )));
        };

        self.hub
            .kill_flow_and_wait(&flow_id, KILL_CONFIRM_TIMEOUT)
            .await
            .map_err(LocalForwardsError::Runtime)?;

        let mut g = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(&key);
        Ok(true)
    }
}

fn new_uuid_v4() -> String {
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn binds_ephemeral_port_without_toctou_reports_truthful_readiness_and_awaits_kill() {
        let hub = TunnelClientHub::new("test".into());
        let (_tx, rx) = watch::channel(OverlayView::default());
        let mgr = LocalForwardsManager::new(hub.clone(), rx);

        let created = mgr
            .create(PortForwardSpec {
                name: "Jupyter".into(),
                target_device_id: "507f1f77bcf86cd799439011".into(),
                remote_host: "127.0.0.1".into(),
                remote_port: 8888,
                local_port: 0,
            })
            .await
            .unwrap();
        assert!(created.local_port > 0, "ephemeral port must be bound inside hub");
        // No carrier is established (hub has no WS sink) -> active MUST be false!
        assert!(!created.active, "unready flow must not report active: true");

        // Port MUST actually be bound right now by FlowListener (attempting to bind it again fails!).
        let rebound = tokio::net::TcpListener::bind(("127.0.0.1", created.local_port)).await;
        assert!(
            rebound.is_err(),
            "bound port {} must stay owned by FlowListener without probe-drop gap",
            created.local_port
        );

        // Delete awaits supervisor termination and releases the bound listener cleanly!
        assert!(mgr.delete(&created.id).await.unwrap());
        assert!(mgr.list().forwards.is_empty());

        // Missing ID returns NotFound.
        let err = mgr.delete("does-not-exist").await.unwrap_err();
        assert!(matches!(err, LocalForwardsError::NotFound(_)));
    }
}
