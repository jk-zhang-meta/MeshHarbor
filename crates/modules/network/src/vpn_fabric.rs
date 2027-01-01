// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! Automatic MeshHarbor ↔ HarborFabric Entry→Exit service-edge reconciler.
//!
//! Compiles enabled `VpnLine` × `VpnExit` × `VpnCell` records from PostgreSQL into
//! declarative [`ServiceEdgeIntent`]s with **zero intermediate hops** and pushes them
//! idempotently to `PUT {HARBOR_FABRIC_CONTROLLER_URL}/v1/controller/businesses/meshharbor-vpn/edges`.
//!
//! Strictly scoped to business `"meshharbor-vpn"` — never modifies `"xboard-vpn"` or
//! any other HarborFabric tenant/business.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use dashmap::DashMap;
use http::{HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use meshharbor_db::Database;
use meshharbor_db::models::vpn::{VpnCell, VpnExit, VpnLine};
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::OverlayNode;
use meshharbor_services::dao::vpn::VpnDao;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use tokio::sync::Mutex;
use tracing::{debug, info, warn};

use crate::NetworkState;
use crate::vpn::now_unix_ms;
use crate::vpn_matrix::{ensure_matrix_tables, load_tenant_matrix};

/// Exclusive HarborFabric business ID managed by MeshHarbor VPN.
pub const MESHHARBOR_VPN_BUSINESS_ID: &str = "meshharbor-vpn";

/// Default local Exit listen port for Shadowsocks-2022 (`ss2022`).
pub const DEFAULT_SS2022_TARGET_PORT: u16 = 18388;

/// Default local Exit listen port for VLESS-REALITY (`vless-reality` / `vless-reality-vision`).
pub const DEFAULT_VLESS_REALITY_TARGET_PORT: u16 = 14443;

/// Default intranet bind IP for `po0-gz` (VPC EIP NAT requires binding its private NIC IP).
pub const DEFAULT_PO0_GZ_BIND_IP: &str = "172.31.8.41";

/// Periodic drift-reconciliation interval for background HarborFabric sync.
pub const FABRIC_RECONCILE_INTERVAL: Duration = Duration::from_secs(300);

/// Bounded HTTP request timeout for pushing intents to `fabric-controller`.
pub const FABRIC_HTTP_TIMEOUT: Duration = Duration::from_secs(10);

/// Environment-driven configuration for the HarborFabric controller reconciler.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FabricControllerConfig {
    /// Base URL of `fabric-controller` (e.g. `http://127.0.0.1:9450`).
    /// When `None`, reconciliation cleanly no-ops and reports `configured: false`.
    pub controller_url: Option<String>,
    /// Optional `X-Controller-Token` header value (`HARBOR_FABRIC_CONTROLLER_TOKEN`).
    pub controller_token: Option<String>,
    /// Optional per-entry bind IP overrides (`node_name -> ip`) parsed from
    /// `HARBOR_FABRIC_ENTRY_BIND_IPS` (e.g. `po0-gz=172.31.8.41,tencent-sh=0.0.0.0`).
    pub entry_bind_ips: BTreeMap<String, String>,
    /// Optional per-exit target IP overrides (`node_name -> ip`) parsed from
    /// `HARBOR_FABRIC_EXIT_TARGET_IPS` (e.g. `exit-a=100.65.0.10`).
    pub exit_target_ips: BTreeMap<String, String>,
}

impl FabricControllerConfig {
    /// Load reconciler configuration from process environment variables.
    pub fn from_env() -> Self {
        let controller_url = std::env::var("HARBOR_FABRIC_CONTROLLER_URL")
            .ok()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let controller_token = std::env::var("HARBOR_FABRIC_CONTROLLER_TOKEN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let entry_bind_ips = std::env::var("HARBOR_FABRIC_ENTRY_BIND_IPS")
            .ok()
            .map(|raw| parse_node_ip_overrides(&raw))
            .unwrap_or_default();
        let exit_target_ips = std::env::var("HARBOR_FABRIC_EXIT_TARGET_IPS")
            .ok()
            .map(|raw| parse_node_ip_overrides(&raw))
            .unwrap_or_default();
        Self {
            controller_url,
            controller_token,
            entry_bind_ips,
            exit_target_ips,
        }
    }

    pub fn is_configured(&self) -> bool {
        self.controller_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| !s.is_empty())
    }
}

/// Parse comma-separated `node_name=ip` overrides cleanly, ignoring malformed entries.
pub fn parse_node_ip_overrides(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for pair in raw.split(',') {
        let trimmed = pair.trim();
        let Some((node, ip)) = trimmed.split_once('=') else {
            continue;
        };
        let node = node.trim();
        let ip = ip.trim();
        if !node.is_empty() && ip.parse::<IpAddr>().is_ok() {
            out.insert(node.to_string(), ip.to_string());
        }
    }
    out
}

/// Declarative Entry→Exit service-edge intent emitted by MeshHarbor to HarborFabric.
///
/// Strictly declares ONLY Entry listen address and Exit target address — **zero**
/// intermediate transit hops! HarborFabric autonomously selects optimal underlay paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEdgeIntent {
    pub edge_id: String,
    pub entry_node: String,
    pub listen_addr: String,
    pub exit_node: String,
    pub target_addr: String,
    pub protocols: Vec<String>,
    pub traffic_class: String,
}

/// Request payload pushed to `PUT /v1/controller/businesses/meshharbor-vpn/edges`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PutBusinessEdgesRequest {
    pub business_id: String,
    pub revision: u64,
    pub edges: Vec<ServiceEdgeIntent>,
}

/// Last known HarborFabric reconciliation snapshot per tenant (exposed in admin matrix status).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricReconcileStatus {
    pub business_id: String,
    pub configured: bool,
    pub applied_revision: u64,
    pub edges_count: usize,
    pub converged_paths: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub updated_at_ms: i64,
}

impl FabricReconcileStatus {
    pub fn unconfigured(edges_count: usize, updated_at_ms: i64) -> Self {
        Self {
            business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
            configured: false,
            applied_revision: 0,
            edges_count,
            converged_paths: 0,
            last_error: None,
            updated_at_ms,
        }
    }
}

/// Per-edge before/after modification record returned by [`diff_service_edges`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceEdgeUpdateDiff {
    pub edge_id: String,
    pub before: ServiceEdgeIntent,
    pub after: ServiceEdgeIntent,
}

/// Pure read-only diff comparing live HarborFabric edges against desired compiled intents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricReconcileDiff {
    pub to_add: Vec<ServiceEdgeIntent>,
    pub to_update: Vec<ServiceEdgeUpdateDiff>,
    pub to_remove: Vec<ServiceEdgeIntent>,
    pub unchanged: Vec<ServiceEdgeIntent>,
}

/// Response returned by read-only `dry_run` HarborFabric reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FabricDryRunResult {
    pub business_id: String,
    pub dry_run: bool,
    pub configured: bool,
    pub desired_edges_count: usize,
    pub live_edges_count: usize,
    pub diff: FabricReconcileDiff,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_fetch_error: Option<String>,
}

/// Compute exact deterministic `to_add / to_update / to_remove / unchanged` diff
/// between `current` live HarborFabric edges and `desired` compiled intents.
pub fn diff_service_edges(
    current: &[ServiceEdgeIntent],
    desired: &[ServiceEdgeIntent],
) -> FabricReconcileDiff {
    let cur_map: BTreeMap<&str, &ServiceEdgeIntent> =
        current.iter().map(|e| (e.edge_id.as_str(), e)).collect();
    let des_map: BTreeMap<&str, &ServiceEdgeIntent> =
        desired.iter().map(|e| (e.edge_id.as_str(), e)).collect();

    let mut diff = FabricReconcileDiff::default();
    for (id, &after) in &des_map {
        match cur_map.get(id) {
            None => diff.to_add.push(after.clone()),
            Some(&before) if before == after => diff.unchanged.push(after.clone()),
            Some(&before) => diff.to_update.push(ServiceEdgeUpdateDiff {
                edge_id: (*id).to_string(),
                before: before.clone(),
                after: after.clone(),
            }),
        }
    }
    for (id, &before) in &cur_map {
        if !des_map.contains_key(id) {
            diff.to_remove.push(before.clone());
        }
    }
    diff
}

#[derive(Debug, Default, Deserialize)]
struct ControllerGetEdgesResponse {
    #[serde(default)]
    edges: Vec<ServiceEdgeIntent>,
}

#[derive(Debug, Default, Deserialize)]
struct ControllerPutEdgesResponse {
    #[serde(default, alias = "revision", alias = "monotonic_revision")]
    applied_revision: Option<u64>,
    #[serde(default)]
    edges_applied: Option<usize>,
    #[serde(default)]
    edge_count: Option<usize>,
    #[serde(default)]
    converged_paths: Option<serde_json::Value>,
}

impl ControllerPutEdgesResponse {
    fn converged_count(&self) -> Option<usize> {
        if let Some(ref v) = self.converged_paths {
            if let Some(arr) = v.as_array() {
                return Some(arr.len());
            }
            if let Some(n) = v.as_u64() {
                return Some(n as usize);
            }
        }
        self.edges_applied.or(self.edge_count)
    }
}

/// Global async lock serializing business-wide `meshharbor-vpn` HarborFabric pushes
/// across all tenants so concurrent mutations never clobber another tenant's edges
/// or push a stale revision out of order.
static FABRIC_GLOBAL_PUSH_LOCK: LazyLock<Arc<Mutex<()>>> =
    LazyLock::new(|| Arc::new(Mutex::new(())));

/// In-memory last reconciliation status per tenant, read lock-free by admin matrix API.
static FABRIC_RECONCILE_STATUS: LazyLock<DashMap<ObjectId, FabricReconcileStatus>> =
    LazyLock::new(DashMap::new);

/// Return the last recorded HarborFabric reconciliation status for `tenant_id`.
pub fn last_reconcile_status(tenant_id: ObjectId) -> FabricReconcileStatus {
    if let Some(status) = FABRIC_RECONCILE_STATUS.get(&tenant_id) {
        return status.clone();
    }
    let cfg = FabricControllerConfig::from_env();
    FabricReconcileStatus {
        business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
        configured: cfg.is_configured(),
        applied_revision: 0,
        edges_count: 0,
        converged_paths: 0,
        last_error: None,
        updated_at_ms: 0,
    }
}

/// Resolve the local bind IP on an Entry node (`po0-gz` binds `172.31.8.41` by default,
/// overridable via `HARBOR_FABRIC_ENTRY_BIND_IPS`).
pub fn bind_ip_for_entry(line_node: &OverlayNode, cfg: &FabricControllerConfig) -> String {
    let name = line_node.name.trim();
    if let Some(ip) = cfg
        .entry_bind_ips
        .get(name)
        .or_else(|| {
            cfg.entry_bind_ips
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    {
        return ip.clone();
    }
    if name.eq_ignore_ascii_case("po0-gz") {
        return DEFAULT_PO0_GZ_BIND_IP.to_string();
    }
    "0.0.0.0".to_string()
}

/// Resolve the target IP on an Exit node (prefers explicit `HARBOR_FABRIC_EXIT_TARGET_IPS`
/// override, then the node's live WG `overlay_ip`, falling back to `127.0.0.1`).
pub fn target_ip_for_exit(exit_node: &OverlayNode, cfg: &FabricControllerConfig) -> String {
    let name = exit_node.name.trim();
    if let Some(ip) = cfg
        .exit_target_ips
        .get(name)
        .or_else(|| {
            cfg.exit_target_ips
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
                .map(|(_, v)| v)
        })
    {
        return ip.clone();
    }
    let overlay = exit_node.overlay_ip.trim();
    if overlay.parse::<IpAddr>().is_ok() {
        return overlay.to_string();
    }
    "127.0.0.1".to_string()
}

fn format_ip_port(ip: &str, port: u16) -> String {
    let trimmed = ip.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Map a matrix cell's primary protocol to its Exit target port and L4 transport protocols:
/// - `ss2022` -> Exit port `18388` (or reported `ss2022` endpoint port), `["tcp", "udp"]`
/// - `vless-reality` / `vless-reality-vision` -> Exit port `14443` (or reported `vless_reality`
///   endpoint port), `["tcp"]`
pub fn resolve_cell_target_port_and_protocols(
    cell: &VpnCell,
    exit_node: &OverlayNode,
) -> Option<(u16, Vec<String>)> {
    let has_ss2022 = cell
        .protocols
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case("ss2022"));
    let has_vless = cell.protocols.iter().any(|p| {
        matches!(
            p.trim().to_ascii_lowercase().as_str(),
            "vless-reality" | "vless-reality-vision" | "vless_reality" | "vless_reality_vision"
        )
    });
    if has_ss2022 && has_vless {
        warn!(
            cell_id = ?cell.id,
            public_port = cell.public_port,
            "vpn_fabric: cell mixes ss2022 and vless-reality on a single public_port; forwarding primary protocol backend only"
        );
    }
    for raw in &cell.protocols {
        let p = raw.trim().to_ascii_lowercase();
        match p.as_str() {
            "ss2022" => {
                let port = exit_node
                    .vpn_endpoints
                    .iter()
                    .find(|ep| ep.protocol.eq_ignore_ascii_case("ss2022") && ep.port > 0)
                    .map(|ep| ep.port)
                    .unwrap_or(DEFAULT_SS2022_TARGET_PORT);
                return Some((port, vec!["tcp".to_string(), "udp".to_string()]));
            }
            "vless-reality" | "vless-reality-vision" | "vless_reality" | "vless_reality_vision" => {
                let port = exit_node
                    .vpn_endpoints
                    .iter()
                    .find(|ep| {
                        (ep.protocol.eq_ignore_ascii_case("vless_reality")
                            || ep.protocol.eq_ignore_ascii_case("vless-reality"))
                            && ep.port > 0
                    })
                    .map(|ep| ep.port)
                    .unwrap_or(DEFAULT_VLESS_REALITY_TARGET_PORT);
                return Some((port, vec!["tcp".to_string()]));
            }
            _ => continue,
        }
    }
    None
}

fn resolve_cell_default_protocols(cell: &VpnCell) -> Option<Vec<String>> {
    for raw in &cell.protocols {
        let p = raw.trim().to_ascii_lowercase();
        match p.as_str() {
            "ss2022" => return Some(vec!["tcp".to_string(), "udp".to_string()]),
            "vless-reality" | "vless-reality-vision" | "vless_reality" | "vless_reality_vision" => {
                return Some(vec!["tcp".to_string()]);
            }
            _ => continue,
        }
    }
    None
}

/// Pure, deterministic builder transforming enabled matrix entities and live overlay
/// nodes into HarborFabric [`ServiceEdgeIntent`]s, honoring optional per-cell / per-exit
/// `fabric_exit_node` and `fabric_target_addr` overrides (e.g. Houston via `hyonix-la`).
pub fn build_service_edge_intents(
    lines: &[VpnLine],
    exits: &[VpnExit],
    cells: &[VpnCell],
    live_nodes: &[OverlayNode],
    cfg: &FabricControllerConfig,
) -> Vec<ServiceEdgeIntent> {
    let node_by_id: HashMap<ObjectId, &OverlayNode> = live_nodes
        .iter()
        .filter(|n| n.deleted_at.is_none() && !n.name.trim().is_empty())
        .filter_map(|n| n.id.map(|id| (id, n)))
        .collect();
    let line_by_id: HashMap<ObjectId, &VpnLine> = lines
        .iter()
        .filter(|l| l.enabled)
        .filter_map(|l| l.id.map(|id| (id, l)))
        .collect();
    let exit_by_id: HashMap<ObjectId, &VpnExit> = exits
        .iter()
        .filter(|e| e.enabled)
        .filter_map(|e| e.id.map(|id| (id, e)))
        .collect();

    let mut intents = Vec::with_capacity(cells.len());
    for cell in cells {
        if !cell.enabled || cell.public_port == 0 {
            continue;
        }
        let Some(cid) = cell.id else {
            continue;
        };
        let Some(&line) = line_by_id.get(&cell.line_id) else {
            continue;
        };
        let Some(&exit) = exit_by_id.get(&cell.exit_id) else {
            continue;
        };
        let Some(&line_node) = node_by_id.get(&line.ingress_node_id) else {
            continue;
        };

        let override_exit_node = cell
            .fabric_exit_node
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                exit.fabric_exit_node
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let override_target_addr = cell
            .fabric_target_addr
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                exit.fabric_target_addr
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });

        let (resolved_exit_node, resolved_target_addr, protocols) =
            if let Some(&exit_node) = node_by_id.get(&exit.node_id) {
                let Some((target_port, protocols)) =
                    resolve_cell_target_port_and_protocols(cell, exit_node)
                else {
                    continue;
                };
                let target_ip = target_ip_for_exit(exit_node, cfg);
                (
                    override_exit_node
                        .unwrap_or_else(|| exit_node.name.trim())
                        .to_string(),
                    override_target_addr
                        .map(str::to_string)
                        .unwrap_or_else(|| format_ip_port(&target_ip, target_port)),
                    protocols,
                )
            } else if let (Some(ov_node), Some(ov_target)) =
                (override_exit_node, override_target_addr)
            {
                // External/multi-hop exit without a direct overlay agent (e.g. Houston via hyonix-la).
                let Some(protocols) = resolve_cell_default_protocols(cell) else {
                    continue;
                };
                (ov_node.to_string(), ov_target.to_string(), protocols)
            } else {
                continue;
            };

        let bind_ip = bind_ip_for_entry(line_node, cfg);

        intents.push(ServiceEdgeIntent {
            edge_id: format!("cell-{}", cid.to_hex()),
            entry_node: line_node.name.trim().to_string(),
            listen_addr: format_ip_port(&bind_ip, cell.public_port),
            exit_node: resolved_exit_node,
            target_addr: resolved_target_addr,
            protocols,
            traffic_class: cell.traffic_class.clone(),
        });
    }

    intents.sort_by(|a, b| {
        a.entry_node
            .cmp(&b.entry_node)
            .then_with(|| a.listen_addr.cmp(&b.listen_addr))
            .then_with(|| a.edge_id.cmp(&b.edge_id))
    });
    intents
}

/// Read-only fetch of currently installed HarborFabric edges for `"meshharbor-vpn"`
/// (`GET {base_url}/v1/controller/businesses/meshharbor-vpn/edges`).
pub async fn fetch_live_service_edges_http(
    base_url: &str,
    controller_token: Option<&str>,
) -> Result<Vec<ServiceEdgeIntent>, String> {
    let endpoint = format!(
        "{}/v1/controller/businesses/{}/edges",
        base_url.trim().trim_end_matches('/'),
        MESHHARBOR_VPN_BUSINESS_ID
    );
    let uri: Uri = endpoint
        .parse()
        .map_err(|e| format!("invalid HarborFabric controller URI {endpoint:?}: {e}"))?;

    let mut req_builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(tok) = controller_token.map(str::trim).filter(|s| !s.is_empty()) {
        let hv = HeaderValue::from_str(tok)
            .map_err(|e| format!("invalid HARBOR_FABRIC_CONTROLLER_TOKEN header value: {e}"))?;
        req_builder = req_builder.header(HeaderName::from_static("x-controller-token"), hv);
    }
    let req = req_builder
        .body(Full::new(Bytes::new()))
        .map_err(|e| format!("build HarborFabric GET request: {e}"))?;

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let resp = tokio::time::timeout(FABRIC_HTTP_TIMEOUT, client.request(req))
        .await
        .map_err(|_| format!("HarborFabric controller GET {endpoint} timed out"))?
        .map_err(|e| format!("HarborFabric controller GET {endpoint} failed: {e}"))?;

    let status = resp.status();
    let resp_bytes = tokio::time::timeout(FABRIC_HTTP_TIMEOUT, resp.into_body().collect())
        .await
        .map_err(|_| "HarborFabric controller GET body timed out".to_string())?
        .map_err(|e| format!("read HarborFabric GET response body: {e}"))?
        .to_bytes();

    if status == http::StatusCode::NOT_FOUND {
        return Ok(Vec::new());
    }
    if !status.is_success() {
        let snippet: String = String::from_utf8_lossy(&resp_bytes)
            .chars()
            .take(256)
            .collect();
        return Err(format!(
            "HarborFabric controller GET {endpoint} returned HTTP {}: {}",
            status.as_u16(),
            snippet.trim()
        ));
    }
    if let Ok(list) = serde_json::from_slice::<Vec<ServiceEdgeIntent>>(&resp_bytes) {
        return Ok(list);
    }
    let parsed: ControllerGetEdgesResponse = serde_json::from_slice(&resp_bytes)
        .map_err(|e| format!("decode HarborFabric GET edges JSON: {e}"))?;
    Ok(parsed.edges)
}

/// Strictly read-only dry-run reconciliation: compiles desired edges across all tenants,
/// fetches current live HarborFabric edges via `GET` (never mutating!), and returns the
/// exact `to_add / to_update / to_remove / unchanged` diff.
pub async fn reconcile_service_edges_dry_run(
    db: &Database,
    tenant_id: ObjectId,
    controller_cfg: &FabricControllerConfig,
) -> Result<FabricDryRunResult, String> {
    let rows = sqlx::query(
        "SELECT DISTINCT tenant_id FROM vpn_cells
         UNION
         SELECT DISTINCT tenant_id FROM vpn_lines",
    )
    .fetch_all(db.pool())
    .await
    .map_err(|e| format!("enumerate tenants for fabric dry_run: {e}"))?;
    let mut tenant_ids: Vec<ObjectId> = Vec::with_capacity(rows.len() + 1);
    for r in rows {
        let tid = r
            .try_get::<ObjectId, _>("tenant_id")
            .map_err(|e| format!("decode tenant_id for fabric dry_run: {e}"))?;
        tenant_ids.push(tid);
    }
    if !tenant_ids.contains(&tenant_id) {
        tenant_ids.push(tenant_id);
    }
    tenant_ids.sort();
    tenant_ids.dedup();

    let vpn_dao = VpnDao::new(db);
    let mut desired: Vec<ServiceEdgeIntent> = Vec::new();
    for tid in &tenant_ids {
        let (lines, exits, cells) = load_tenant_matrix(db, *tid)
            .await
            .map_err(|e| format!("load tenant {tid} matrix for fabric dry_run: {e}"))?;
        let live_nodes = vpn_dao
            .list_live_nodes_for_tenant(*tid)
            .await
            .map_err(|e| format!("load tenant {tid} live overlay nodes for fabric dry_run: {e}"))?;
        desired.extend(build_service_edge_intents(
            &lines,
            &exits,
            &cells,
            &live_nodes,
            controller_cfg,
        ));
    }
    desired.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    desired.dedup_by(|a, b| a.edge_id == b.edge_id);

    let configured = controller_cfg.is_configured();
    let (live_edges, live_fetch_error) = if let Some(base_url) = controller_cfg
        .controller_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match fetch_live_service_edges_http(base_url, controller_cfg.controller_token.as_deref())
            .await
        {
            Ok(edges) => (edges, None),
            Err(err) => (Vec::new(), Some(err)),
        }
    } else {
        (Vec::new(), None)
    };

    let diff = diff_service_edges(&live_edges, &desired);
    Ok(FabricDryRunResult {
        business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
        dry_run: true,
        configured,
        desired_edges_count: desired.len(),
        live_edges_count: live_edges.len(),
        diff,
        live_fetch_error,
    })
}

/// Push compiled [`ServiceEdgeIntent`]s to HarborFabric's controller endpoint
/// `PUT {base_url}/v1/controller/businesses/meshharbor-vpn/edges`.
pub async fn push_service_edges_http(
    base_url: &str,
    controller_token: Option<&str>,
    revision: u64,
    intents: &[ServiceEdgeIntent],
) -> Result<(u64, usize), String> {
    let endpoint = format!(
        "{}/v1/controller/businesses/{}/edges",
        base_url.trim().trim_end_matches('/'),
        MESHHARBOR_VPN_BUSINESS_ID
    );
    let uri: Uri = endpoint
        .parse()
        .map_err(|e| format!("invalid HarborFabric controller URI {endpoint:?}: {e}"))?;

    let payload = PutBusinessEdgesRequest {
        business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
        revision,
        edges: intents.to_vec(),
    };
    let body_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("serialize HarborFabric edge payload: {e}"))?;

    let mut req_builder = Request::builder()
        .method(Method::PUT)
        .uri(uri)
        .header(http::header::CONTENT_TYPE, "application/json");
    if let Some(tok) = controller_token.map(str::trim).filter(|s| !s.is_empty()) {
        let hv = HeaderValue::from_str(tok)
            .map_err(|e| format!("invalid HARBOR_FABRIC_CONTROLLER_TOKEN header value: {e}"))?;
        req_builder = req_builder.header(HeaderName::from_static("x-controller-token"), hv);
    }
    let req = req_builder
        .body(Full::new(Bytes::from(body_bytes)))
        .map_err(|e| format!("build HarborFabric HTTP request: {e}"))?;

    let client = Client::builder(TokioExecutor::new()).build_http::<Full<Bytes>>();
    let resp = tokio::time::timeout(FABRIC_HTTP_TIMEOUT, client.request(req))
        .await
        .map_err(|_| format!("HarborFabric controller PUT {endpoint} timed out"))?
        .map_err(|e| format!("HarborFabric controller PUT {endpoint} failed: {e}"))?;

    let status = resp.status();
    let resp_bytes = tokio::time::timeout(FABRIC_HTTP_TIMEOUT, resp.into_body().collect())
        .await
        .map_err(|_| "HarborFabric controller response body timed out".to_string())?
        .map_err(|e| format!("read HarborFabric response body: {e}"))?
        .to_bytes();

    if !status.is_success() {
        let snippet = String::from_utf8_lossy(&resp_bytes);
        let snippet = snippet.chars().take(256).collect::<String>();
        return Err(format!(
            "HarborFabric controller rejected PUT {endpoint} with HTTP {}: {}",
            status.as_u16(),
            snippet.trim()
        ));
    }

    let parsed: ControllerPutEdgesResponse =
        serde_json::from_slice(&resp_bytes).unwrap_or_default();
    let applied_revision = parsed.applied_revision.unwrap_or(revision);
    let converged_paths = parsed.converged_count().unwrap_or(intents.len());
    Ok((applied_revision, converged_paths))
}

/// Reconcile enabled matrix cells across ALL tenants into HarborFabric's
/// business-wide `meshharbor-vpn` edges so one tenant's mutation NEVER clobbers
/// another tenant's active forwarding rules. Returns the status for `tenant_id`.
pub async fn reconcile_service_edges(
    db: &Database,
    tenant_id: ObjectId,
    controller_cfg: &FabricControllerConfig,
) -> Result<FabricReconcileStatus, String> {
    let _guard = FABRIC_GLOBAL_PUSH_LOCK.lock().await;

    let rows = sqlx::query(
        "SELECT DISTINCT tenant_id FROM vpn_cells
         UNION
         SELECT DISTINCT tenant_id FROM vpn_lines",
    )
    .fetch_all(db.pool())
    .await
    .map_err(|e| format!("enumerate tenants for fabric reconcile: {e}"))?;
    let mut tenant_ids: Vec<ObjectId> = Vec::with_capacity(rows.len() + 1);
    for r in rows {
        let tid = r
            .try_get::<ObjectId, _>("tenant_id")
            .map_err(|e| format!("decode tenant_id for fabric reconcile: {e}"))?;
        tenant_ids.push(tid);
    }
    if !tenant_ids.contains(&tenant_id) {
        tenant_ids.push(tenant_id);
    }
    tenant_ids.sort();
    tenant_ids.dedup();

    let vpn_dao = VpnDao::new(db);
    let mut combined_intents: Vec<ServiceEdgeIntent> = Vec::new();
    let mut per_tenant_counts: HashMap<ObjectId, usize> = HashMap::new();
    let mut combined_revision: u64 = 0;

    for tid in &tenant_ids {
        let (lines, exits, cells) = load_tenant_matrix(db, *tid)
            .await
            .map_err(|e| format!("load tenant {tid} matrix for fabric reconcile: {e}"))?;
        let live_nodes = vpn_dao
            .list_live_nodes_for_tenant(*tid)
            .await
            .map_err(|e| format!("load tenant {tid} live overlay nodes for fabric reconcile: {e}"))?;
        let trev = vpn_dao.current_tenant_vpn_revision(*tid).await.unwrap_or(0);
        combined_revision = combined_revision.saturating_add(trev);

        let intents = build_service_edge_intents(&lines, &exits, &cells, &live_nodes, controller_cfg);
        per_tenant_counts.insert(*tid, intents.len());
        combined_intents.extend(intents);
    }
    combined_intents.sort_by(|a, b| a.edge_id.cmp(&b.edge_id));
    combined_intents.dedup_by(|a, b| a.edge_id == b.edge_id);

    let tenant_edges_count = *per_tenant_counts.get(&tenant_id).unwrap_or(&0);
    let now_ms = now_unix_ms() as i64;

    let Some(base_url) = controller_cfg
        .controller_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        for tid in &tenant_ids {
            let cnt = *per_tenant_counts.get(tid).unwrap_or(&0);
            FABRIC_RECONCILE_STATUS.insert(*tid, FabricReconcileStatus::unconfigured(cnt, now_ms));
        }
        let status = FabricReconcileStatus::unconfigured(tenant_edges_count, now_ms);
        debug!(
            tenant = %tenant_id,
            edges_count = combined_intents.len(),
            "vpn_fabric: HARBOR_FABRIC_CONTROLLER_URL unset; skipping controller push"
        );
        return Ok(status);
    };

    match push_service_edges_http(
        base_url,
        controller_cfg.controller_token.as_deref(),
        combined_revision,
        &combined_intents,
    )
    .await
    {
        Ok((applied_revision, converged_paths)) => {
            for tid in &tenant_ids {
                let cnt = *per_tenant_counts.get(tid).unwrap_or(&0);
                FABRIC_RECONCILE_STATUS.insert(
                    *tid,
                    FabricReconcileStatus {
                        business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
                        configured: true,
                        applied_revision,
                        edges_count: cnt,
                        converged_paths,
                        last_error: None,
                        updated_at_ms: now_ms,
                    },
                );
            }
            let status = FABRIC_RECONCILE_STATUS
                .get(&tenant_id)
                .map(|s| s.clone())
                .unwrap_or_else(|| FabricReconcileStatus {
                    business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
                    configured: true,
                    applied_revision,
                    edges_count: tenant_edges_count,
                    converged_paths,
                    last_error: None,
                    updated_at_ms: now_ms,
                });
            info!(
                tenant = %tenant_id,
                tenants_total = tenant_ids.len(),
                total_edges = combined_intents.len(),
                business = MESHHARBOR_VPN_BUSINESS_ID,
                applied_revision,
                edges_count = tenant_edges_count,
                converged_paths,
                "vpn_fabric: reconciled Entry->Exit service edges with HarborFabric"
            );
            Ok(status)
        }
        Err(err) => {
            let prev = FABRIC_RECONCILE_STATUS
                .get(&tenant_id)
                .map(|r| r.clone());
            let status = FabricReconcileStatus {
                business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
                configured: true,
                applied_revision: prev.as_ref().map(|p| p.applied_revision).unwrap_or(0),
                edges_count: tenant_edges_count,
                converged_paths: prev.as_ref().map(|p| p.converged_paths).unwrap_or(0),
                last_error: Some(err.clone()),
                updated_at_ms: now_ms,
            };
            FABRIC_RECONCILE_STATUS.insert(tenant_id, status);
            warn!(
                tenant = %tenant_id,
                business = MESHHARBOR_VPN_BUSINESS_ID,
                edges_count = combined_intents.len(),
                error = %err,
                "vpn_fabric: failed to reconcile Entry->Exit service edges with HarborFabric"
            );
            Err(err)
        }
    }
}

/// Spawn a non-blocking idempotent background reconciliation for `tenant_id`
/// immediately after a committed matrix mutation.
pub fn spawn_reconcile_for_tenant(state: NetworkState, tenant_id: ObjectId) {
    let db = state.db.clone();
    tokio::spawn(async move {
        let cfg = FabricControllerConfig::from_env();
        let _ = reconcile_service_edges(&db, tenant_id, &cfg).await;
    });
}

/// Reconcile every tenant that owns at least one `vpn_cells` or `vpn_lines` row.
/// Called at server startup and on the periodic drift-check interval.
pub async fn reconcile_all_matrix_tenants(
    db: &Database,
    controller_cfg: &FabricControllerConfig,
) {
    if let Err(e) = ensure_matrix_tables(db).await {
        debug!(error = %e, "vpn_fabric: skipping drift check while matrix tables are unavailable");
        return;
    }
    let rows = match sqlx::query(
        "SELECT DISTINCT tenant_id FROM vpn_cells
         UNION
         SELECT DISTINCT tenant_id FROM vpn_lines",
    )
    .fetch_all(db.pool())
    .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!(error = %e, "vpn_fabric: failed querying tenants for drift check");
            return;
        }
    };
    if let Some(first_tid) = rows
        .into_iter()
        .find_map(|row| row.try_get::<ObjectId, _>("tenant_id").ok())
    {
        // `reconcile_service_edges` aggregates all matrix tenants into one atomic
        // business-wide push so calling it once updates every tenant cleanly.
        let _ = reconcile_service_edges(db, first_tid, controller_cfg).await;
    }
}

/// Spawn the startup + periodic HarborFabric drift-check loop for all matrix tenants.
pub fn spawn_periodic_reconciler(state: NetworkState) {
    let db = state.db.clone();
    tokio::spawn(async move {
        // Initial startup pass (short delay so Postgres pool / migrations finish cleanly).
        tokio::time::sleep(Duration::from_secs(3)).await;
        let cfg = FabricControllerConfig::from_env();
        reconcile_all_matrix_tenants(&db, &cfg).await;

        let mut ticker = tokio::time::interval(FABRIC_RECONCILE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let cfg = FabricControllerConfig::from_env();
            reconcile_all_matrix_tenants(&db, &cfg).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use meshharbor_remote_control::models::{
        AgentStatus, NodeRef, VpnIngressEndpointSpec, VpnNodeRole,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn mk_overlay_node(
        tenant_id: ObjectId,
        name: &str,
        overlay_ip: &str,
        role: VpnNodeRole,
        endpoints: Vec<VpnIngressEndpointSpec>,
    ) -> OverlayNode {
        let now = Utc::now();
        OverlayNode {
            supports_invite_deadlines: true,
            personal_access_owner_id: None,
            id: Some(ObjectId::new()),
            tenant_id,
            node_ref: NodeRef::Agent {
                agent_id: ObjectId::new(),
            },
            network_id: ObjectId::new(),
            machine_id: format!("m-{name}"),
            name: name.to_string(),
            overlay_ip: overlay_ip.to_string(),
            wg_public_key: "pub".into(),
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
            is_exit_node: false,
            route_offer_withheld: None,
            applied_auth_revision: 0,
            applied_netmap_epoch: 0,
            applied_auth_at: None,
            vpn_role: role,
            vpn_region: Some("JP".into()),
            vpn_region_label: None,
            vpn_public_host: None,
            vpn_flow_port: Some(18443),
            vpn_endpoints: endpoints,
            vpn_node_secret_config: None,
            vpn_traffic_multiplier: 1.0,
            status: AgentStatus::Online,
            last_seen_at: now,
            created_at: now,
            updated_at: now,
            temporary: None,
            deleted_at: None,
        }
    }

    #[test]
    fn build_service_edge_intents_emits_exact_21_entry_exit_intents_with_zero_hops() {
        let tid = ObjectId::new();
        let now = Utc::now();

        // 3 Entry nodes (including po0-gz which binds intranet IP 172.31.8.41)
        let entry_specs = [
            ("po0-gz", "100.64.0.10", "81.71.126.162"),
            ("tencent-sh", "100.64.0.11", "43.143.86.156"),
            ("hyonix-hk", "100.64.0.12", "45.141.100.12"),
        ];
        // 7 Exit nodes (including tokyo-home with WG overlay IP 100.65.72.27)
        let exit_specs = [
            ("tokyo-home", "100.65.72.27", "Tokyo", "JP"),
            ("hyonix-jp", "100.64.1.1", "Tokyo", "JP"),
            ("hyonix-sg", "100.64.1.2", "Singapore", "SG"),
            ("hyonix-us-va", "100.64.1.3", "Ashburn", "US"),
            ("hyonix-us-la", "100.64.1.4", "LosAngeles", "US"),
            ("hyonix-uk", "100.64.1.5", "London", "GB"),
            ("hyonix-de", "100.64.1.6", "Frankfurt", "DE"),
        ];

        let mut live_nodes = Vec::new();
        let mut lines = Vec::new();
        for (idx, (name, ov_ip, pub_host)) in entry_specs.iter().enumerate() {
            let node = mk_overlay_node(tid, name, ov_ip, VpnNodeRole::Entry, vec![]);
            let nid = node.id.unwrap();
            live_nodes.push(node);
            lines.push(VpnLine {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                ingress_node_id: nid,
                name: (*name).to_string(),
                public_host: (*pub_host).to_string(),
                default_multiplier_ppm: 1_000_000,
                priority: idx as i32,
                enabled: true,
                updated_at: now,
            });
        }

        let mut exits = Vec::new();
        for (name, ov_ip, city, country) in exit_specs {
            let node = mk_overlay_node(tid, name, ov_ip, VpnNodeRole::Exit, vec![]);
            let nid = node.id.unwrap();
            live_nodes.push(node);
            exits.push(VpnExit {
                id: Some(ObjectId::new()),
                tenant_id: tid,
                node_id: nid,
                display_name: name.to_string(),
                city: city.to_string(),
                country: country.to_string(),
                region: country.to_string(),
                fabric_exit_node: None,
                fabric_target_addr: None,
                enabled: true,
                updated_at: now,
            });
        }

        // 3 * 7 = 21 enabled cells (alternating ss2022 and vless-reality) + 1 disabled cell
        let mut cells = Vec::new();
        let mut port = 24001u16;
        for (li, line) in lines.iter().enumerate() {
            for (ei, exit) in exits.iter().enumerate() {
                let is_ss = (li + ei) % 2 == 0;
                cells.push(VpnCell {
                    id: Some(ObjectId::new()),
                    tenant_id: tid,
                    line_id: line.id.unwrap(),
                    exit_id: exit.id.unwrap(),
                    traffic_class: if is_ss { "interactive" } else { "bulk" }.to_string(),
                    multiplier_ppm: 1_000_000,
                    rate_rev: 1,
                    protocols: vec![if is_ss { "ss2022" } else { "vless-reality" }.to_string()],
                    public_port: port,
                    sni: None,
                    reality_public_key: None,
                    reality_short_id: None,
                    ss2022_server_psk_b64: None,
                    fabric_exit_node: None,
                    fabric_target_addr: None,
                    enabled: true,
                    updated_at: now,
                });
                port += 1;
            }
        }
        // Disabled cell must be excluded cleanly
        cells.push(VpnCell {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            line_id: lines[0].id.unwrap(),
            exit_id: exits[0].id.unwrap(),
            traffic_class: "bulk".to_string(),
            multiplier_ppm: 1_000_000,
            rate_rev: 1,
            protocols: vec!["ss2022".to_string()],
            public_port: 29999,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            ss2022_server_psk_b64: None,
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: false,
            updated_at: now,
        });

        let cfg = FabricControllerConfig::default();
        let intents = build_service_edge_intents(&lines, &exits, &cells, &live_nodes, &cfg);
        assert_eq!(intents.len(), 21, "must emit exact 21 enabled Entry->Exit intents");

        // Verify po0-gz binds intranet IP 172.31.8.41 and tokyo-home targets 100.65.72.27
        let po0_to_tokyo = intents
            .iter()
            .find(|i| i.entry_node == "po0-gz" && i.exit_node == "tokyo-home")
            .expect("po0-gz -> tokyo-home intent present");
        assert!(po0_to_tokyo.edge_id.starts_with("cell-"));
        assert_eq!(po0_to_tokyo.listen_addr, "172.31.8.41:24001");
        assert_eq!(po0_to_tokyo.target_addr, "100.65.72.27:18388");
        assert_eq!(po0_to_tokyo.protocols, vec!["tcp", "udp"]);
        assert_eq!(po0_to_tokyo.traffic_class, "interactive");

        // Verify vless-reality cell maps to target_port 14443 and protocols = ["tcp"]
        let sh_to_tokyo = intents
            .iter()
            .find(|i| i.entry_node == "tencent-sh" && i.exit_node == "tokyo-home")
            .expect("tencent-sh -> tokyo-home intent present");
        assert!(sh_to_tokyo.listen_addr.starts_with("0.0.0.0:"));
        assert_eq!(sh_to_tokyo.target_addr, "100.65.72.27:14443");
        assert_eq!(sh_to_tokyo.protocols, vec!["tcp"]);
        assert_eq!(sh_to_tokyo.traffic_class, "bulk");

        // Verify ZERO intermediate hops appear anywhere in serialized payload
        let serialized = serde_json::to_string(&PutBusinessEdgesRequest {
            business_id: MESHHARBOR_VPN_BUSINESS_ID.to_string(),
            revision: 7,
            edges: intents.clone(),
        })
        .unwrap();
        assert!(!serialized.contains("hop_node_ids"));
        assert!(!serialized.contains("pin_hops"));
        assert!(!serialized.contains("transit_chains"));
        assert!(!serialized.contains("intermediate"));

        // Verify env-style overrides work for bind_ip and target_ip
        let mut custom_cfg = FabricControllerConfig::default();
        custom_cfg.entry_bind_ips = parse_node_ip_overrides("po0-gz=172.31.9.99,tencent-sh=10.0.1.5");
        custom_cfg.exit_target_ips = parse_node_ip_overrides("tokyo-home=100.65.72.99");
        let custom_intents =
            build_service_edge_intents(&lines, &exits, &cells, &live_nodes, &custom_cfg);
        let custom_po0 = custom_intents
            .iter()
            .find(|i| i.entry_node == "po0-gz" && i.exit_node == "tokyo-home")
            .unwrap();
        assert_eq!(custom_po0.listen_addr, "172.31.9.99:24001");
        assert_eq!(custom_po0.target_addr, "100.65.72.99:18388");
    }

    #[tokio::test]
    async fn push_service_edges_http_targets_meshharbor_vpn_only_with_controller_token() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 16 * 1024];
            let n = sock.read(&mut buf).await.unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();

            let resp_body = r#"{"applied_revision":12,"converged_paths":2}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            raw
        });

        let intents = vec![
            ServiceEdgeIntent {
                edge_id: "cell-a".into(),
                entry_node: "po0-gz".into(),
                listen_addr: "172.31.8.41:24001".into(),
                exit_node: "tokyo-home".into(),
                target_addr: "100.65.72.27:18388".into(),
                protocols: vec!["tcp".into(), "udp".into()],
                traffic_class: "interactive".into(),
            },
            ServiceEdgeIntent {
                edge_id: "cell-b".into(),
                entry_node: "po0-gz".into(),
                listen_addr: "172.31.8.41:24002".into(),
                exit_node: "tokyo-home".into(),
                target_addr: "100.65.72.27:14443".into(),
                protocols: vec!["tcp".into()],
                traffic_class: "bulk".into(),
            },
        ];

        let (applied_rev, converged) = push_service_edges_http(
            &format!("http://{addr}"),
            Some("secret-ctrl-tok"),
            12,
            &intents,
        )
        .await
        .unwrap();
        assert_eq!(applied_rev, 12);
        assert_eq!(converged, 2);

        let raw_req = server_task.await.unwrap();
        assert!(raw_req.starts_with("PUT /v1/controller/businesses/meshharbor-vpn/edges HTTP/1.1"));
        assert!(!raw_req.contains("xboard-vpn"));
        assert!(raw_req.to_ascii_lowercase().contains("x-controller-token: secret-ctrl-tok"));
        assert!(raw_req.contains("\"edge_id\":\"cell-a\""));
        assert!(raw_req.contains("\"listen_addr\":\"172.31.8.41:24001\""));
        assert!(raw_req.contains("\"target_addr\":\"100.65.72.27:18388\""));
    }

    #[tokio::test]
    async fn multi_hop_fabric_override_and_dry_run_diff_never_mutate_live_edges() {
        let tid = ObjectId::new();
        let now = Utc::now();
        let entry_node = mk_overlay_node(tid, "po0-gz", "100.64.0.10", VpnNodeRole::Entry, vec![]);
        let tokyo_node =
            mk_overlay_node(tid, "tokyo-home", "100.65.72.27", VpnNodeRole::Exit, vec![]);

        let line = VpnLine {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            ingress_node_id: entry_node.id.unwrap(),
            name: "po0-gz".into(),
            public_host: "81.71.126.162".into(),
            default_multiplier_ppm: 1_000_000,
            priority: 1,
            enabled: true,
            updated_at: now,
        };
        let exit_tokyo = VpnExit {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: tokyo_node.id.unwrap(),
            display_name: "Tokyo".into(),
            city: "Tokyo".into(),
            country: "JP".into(),
            region: "JP".into(),
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };
        // Houston external exit has NO overlay agent in `live_nodes`, routed via `hyonix-la`!
        let exit_houston = VpnExit {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            node_id: ObjectId::new(),
            display_name: "Houston".into(),
            city: "Houston".into(),
            country: "US".into(),
            region: "US".into(),
            fabric_exit_node: Some("hyonix-la".into()),
            fabric_target_addr: Some("68.77.201.10:18388".into()),
            enabled: true,
            updated_at: now,
        };

        let cell_tokyo = VpnCell {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            line_id: line.id.unwrap(),
            exit_id: exit_tokyo.id.unwrap(),
            traffic_class: "interactive".into(),
            multiplier_ppm: 1_000_000,
            rate_rev: 1,
            protocols: vec!["ss2022".into()],
            public_port: 24001,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            ss2022_server_psk_b64: None,
            fabric_exit_node: None,
            fabric_target_addr: None,
            enabled: true,
            updated_at: now,
        };
        let cell_houston = VpnCell {
            id: Some(ObjectId::new()),
            tenant_id: tid,
            line_id: line.id.unwrap(),
            exit_id: exit_houston.id.unwrap(),
            traffic_class: "interactive".into(),
            multiplier_ppm: 1_000_000,
            rate_rev: 1,
            protocols: vec!["ss2022".into()],
            public_port: 24002,
            sni: None,
            reality_public_key: None,
            reality_short_id: None,
            ss2022_server_psk_b64: None,
            // Cell-level target_addr overrides exit-level target_addr while inheriting exit_node!
            fabric_exit_node: None,
            fabric_target_addr: Some("68.77.201.11:18388".into()),
            enabled: true,
            updated_at: now,
        };

        let desired = build_service_edge_intents(
            &[line],
            &[exit_tokyo, exit_houston],
            &[cell_tokyo.clone(), cell_houston.clone()],
            &[entry_node, tokyo_node],
            &FabricControllerConfig::default(),
        );
        assert_eq!(desired.len(), 2);
        let houston_edge = desired
            .iter()
            .find(|e| e.exit_node == "hyonix-la")
            .expect("Houston cell routed via hyonix-la");
        assert_eq!(houston_edge.listen_addr, "172.31.8.41:24002");
        assert_eq!(houston_edge.target_addr, "68.77.201.11:18388");
        assert_eq!(houston_edge.protocols, vec!["tcp", "udp"]);

        // Mock read-only HarborFabric controller serving 2 live edges:
        // - Tokyo edge is unchanged
        // - Houston edge has old target_addr (to_update)
        // - Plus 1 stale edge (to_remove)
        let mut stale_houston = houston_edge.clone();
        stale_houston.target_addr = "68.77.201.99:18388".into();
        let tokyo_edge = desired
            .iter()
            .find(|e| e.exit_node == "tokyo-home")
            .unwrap()
            .clone();
        let obsolete_edge = ServiceEdgeIntent {
            edge_id: "cell-obsolete".into(),
            entry_node: "po0-gz".into(),
            listen_addr: "172.31.8.41:29999".into(),
            exit_node: "old-exit".into(),
            target_addr: "100.64.9.9:18388".into(),
            protocols: vec!["tcp".into()],
            traffic_class: "bulk".into(),
        };
        let live_payload = serde_json::json!({
            "edges": [tokyo_edge.clone(), stale_houston.clone(), obsolete_edge.clone()]
        })
        .to_string();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                live_payload.len(),
                live_payload
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let live = fetch_live_service_edges_http(&format!("http://{addr}"), Some("tok-ro"))
            .await
            .unwrap();
        let raw_req = srv.await.unwrap();
        // Read-only GET — NEVER PUT!
        assert!(raw_req.starts_with("GET /v1/controller/businesses/meshharbor-vpn/edges HTTP/1.1"));

        // Add a brand-new desired edge so all 4 diff buckets are exercised!
        let added_edge = ServiceEdgeIntent {
            edge_id: "cell-new-sg".into(),
            entry_node: "po0-gz".into(),
            listen_addr: "172.31.8.41:24003".into(),
            exit_node: "hyonix-sg".into(),
            target_addr: "100.64.1.2:18388".into(),
            protocols: vec!["tcp".into(), "udp".into()],
            traffic_class: "interactive".into(),
        };
        let mut desired_all = desired.clone();
        desired_all.push(added_edge.clone());

        let diff = diff_service_edges(&live, &desired_all);
        assert_eq!(diff.to_add, vec![added_edge]);
        assert_eq!(diff.to_update.len(), 1);
        assert_eq!(diff.to_update[0].before.target_addr, "68.77.201.99:18388");
        assert_eq!(diff.to_update[0].after.target_addr, "68.77.201.11:18388");
        assert_eq!(diff.to_remove, vec![obsolete_edge]);
        assert_eq!(diff.unchanged, vec![tokyo_edge]);
    }

    #[test]
    fn target_ip_for_exit_has_no_tokyo_home_hardcoded_fallback() {
        let tid = ObjectId::new();
        let node = mk_overlay_node(tid, "tokyo-home", "", VpnNodeRole::Exit, vec![]);
        let cfg = FabricControllerConfig::default();
        assert_eq!(target_ip_for_exit(&node, &cfg), "127.0.0.1");
    }
}
