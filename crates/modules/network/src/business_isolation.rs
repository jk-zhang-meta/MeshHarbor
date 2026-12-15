// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor #21 — hard mainland/non-mainland isolation of business
//! discovery (the user's §2.5 rule).
//!
//! The rule: mainland nodes may discover and connect only to mainland nodes,
//! and non-mainland only to non-mainland. No ACL, share, relay, NAT or server
//! hop can override it, and an unknown, untrusted or expired zone fails
//! closed. The zone is the one observed on the node's LIVE connection when it
//! opened (`org_relay::node_zone`). It cannot change for that connection's
//! life, and a reconnect re-joins, which re-shapes.
//!
//! Netmaps: `overlay::shape_peer` consults [`Zones`] before any ACL, so the
//! full netmap, every delta and the device's own listing
//! (`shape_full_netmap`) withhold the same peers. A withheld peer goes out as
//! an explicit `removes`, which tears down an installed carrier.
//!
//! Carriers: a client that already holds a withheld peer's id or key must not
//! get a carrier around the netmap. [`pair_zone`] gates the TURN grant
//! (`overlay::handle_overlay_relay_request`) and every org relay plan
//! (`org_relay::plan_mint_candidates_reusing`, which also requires the relay
//! in the pair's zone), and the DERP allow table carries each node's zone
//! (`derp_acl`).
//!
//! Servers: two devices whose central role is Server are judged by the
//! tenant's server topology instead of their zones — an enabled
//! [`ServerLink`](meshharbor_remote_control::models::ServerLink) between them
//! connects them, whatever their zones; none (or a disabled one) separates
//! them, even inside one zone. A pair with any other device (a client, or a
//! device with no current role) keeps the zone rule.
//!
//! Management traffic (`www.itachi.fans`) never passes through here.
//!
//! The setting is `app.business_isolation`: `off` | `warn` | `enforce`.
//! `warn`, the default, logs what `enforce` would withhold: a server
//! without zone evidence (no GeoIP database, no trusted proxy chain) would
//! otherwise cut every business mesh the moment it is deployed.
//!
//! Device-role gate (`app.business_unknown_role`: `off` | `warn` | `enforce`,
//! effective when `app.business_isolation != off`):
//! - **DB read succeeded, effective role is `Unknown`** (no approved non-expired
//!   `business_device_roles` record): `warn` logs `"would refuse: unknown_role"`
//!   and permits client-pair fallback; `enforce` refuses new and existing pairs.
//! - **`business_device_roles` DB read failed (`roles_read_failed = true`)**:
//!   cannot distinguish a Server-Server pair (which requires an enabled
//!   [`ServerLink`](meshharbor_remote_control::models::ServerLink)) from a
//!   Client pair. Therefore, whenever `app.business_isolation = enforce` —
//!   **even if `app.business_unknown_role = warn`** — new admissions
//!   (`overlay.join` netmap emission, `overlay.relay_request`, `tunnel_open`,
//!   `forward_request`, `managed_forward` push) are withheld/refused until a
//!   role-read retry succeeds, while existing in-memory sessions/ACL/forwards
//!   are preserved without mass teardown.

use std::time::Duration;

use meshharbor_core::business_authority::BusinessZone;
use meshharbor_id::ObjectId;
use meshharbor_remote_control::models::{NodeRef, OverlayNode};

use tracing::{debug, info, trace, warn};

use crate::NetworkState;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    Warn,
    Enforce,
}

impl Mode {
    /// Anything but `off` or `warn` reads as `enforce`: a mistyped value of
    /// a security setting must not silently disable it.
    pub fn parse(s: &str) -> Mode {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" => Mode::Off,
            "warn" => Mode::Warn,
            _ => Mode::Enforce,
        }
    }
}

pub fn mode(state: &NetworkState) -> Mode {
    Mode::parse(&state.core.settings.app.business_isolation)
}

/// Independent staged gate for `Unknown`-role devices (`app.business_unknown_role`),
/// active only when `business_isolation != off`.
pub fn unknown_role_mode(state: &NetworkState) -> Mode {
    if mode(state) == Mode::Off {
        Mode::Off
    } else {
        Mode::parse(&state.core.settings.app.business_unknown_role)
    }
}

/// Log `"would refuse: unknown_role"` with the `Unknown` devices that currently
/// have business peers under `business_unknown_role = warn`.
///
/// The same (tenant, context, devices) is logged once per
/// [`UNKNOWN_ROLE_LOG_GAP`], with how many repeats it stood for: every
/// planner and netmap pass asks, and a field run logged it 8 143 times for
/// two role-less members of one pair.
pub fn log_unknown_role_with_peers(
    tenant_id: ObjectId,
    context: &'static str,
    unknown_devices: &[String],
) {
    if unknown_devices.is_empty() {
        return;
    }
    let Some(suppressed) = unknown_role_log_due(
        tenant_id,
        context,
        unknown_devices,
        std::time::Instant::now(),
    ) else {
        return;
    };
    info!(
        %tenant_id,
        context,
        ?unknown_devices,
        suppressed,
        "business isolation [warn]: would refuse: unknown_role"
    );
}

/// The quiet period between two identical `unknown_role` lines.
pub const UNKNOWN_ROLE_LOG_GAP: Duration = Duration::from_secs(600);
const UNKNOWN_ROLE_LOG_KEYS: usize = 4096;

/// Quiet period between identical cross-zone carrier refusal WARN lines.
pub const REFUSAL_LOG_GAP: Duration = Duration::from_secs(600);
const REFUSAL_LOG_KEYS: usize = 4096;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct RefusalLogKey {
    tenant_id: ObjectId,
    pair: (String, String),
    what: String,
    reason: &'static str,
}

fn canonical_ref_pair(a: &NodeRef, b: &NodeRef) -> (String, String) {
    let sa = format!("{a:?}");
    let sb = format!("{b:?}");
    if sa <= sb { (sa, sb) } else { (sb, sa) }
}

/// `Some(repeats suppressed since the last WARN)` when a WARN line is due;
/// `None` while inside [`REFUSAL_LOG_GAP`] (caller still enforces the refusal
/// and emits `debug!`).
pub(crate) fn refusal_warn_log_due(
    tenant_id: ObjectId,
    a: &NodeRef,
    b: &NodeRef,
    what: &str,
    reason: &'static str,
    now: std::time::Instant,
) -> Option<u64> {
    static SEEN: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<RefusalLogKey, (std::time::Instant, u64)>>,
    > = std::sync::LazyLock::new(Default::default);
    let key = RefusalLogKey {
        tenant_id,
        pair: canonical_ref_pair(a, b),
        what: what.to_owned(),
        reason,
    };
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.len() >= REFUSAL_LOG_KEYS {
        seen.retain(|_, (at, _)| now.saturating_duration_since(*at) < REFUSAL_LOG_GAP);
        if seen.len() >= REFUSAL_LOG_KEYS {
            seen.clear();
        }
    }
    match seen.get_mut(&key) {
        Some((at, repeats)) if now.saturating_duration_since(*at) < REFUSAL_LOG_GAP => {
            *repeats = repeats.saturating_add(1);
            None
        }
        Some((at, repeats)) => {
            let suppressed = *repeats;
            *at = now;
            *repeats = 0;
            Some(suppressed)
        }
        None => {
            seen.insert(key, (now, 0));
            Some(0)
        }
    }
}

/// `Some(repeats suppressed since the last line)` when a line is due.
pub(crate) fn unknown_role_log_due(
    tenant_id: ObjectId,
    context: &'static str,
    unknown_devices: &[String],
    now: std::time::Instant,
) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    static SEEN: std::sync::LazyLock<
        std::sync::Mutex<std::collections::HashMap<u64, (std::time::Instant, u64)>>,
    > = std::sync::LazyLock::new(Default::default);
    let mut h = std::collections::hash_map::DefaultHasher::new();
    (tenant_id, context, unknown_devices).hash(&mut h);
    let key = h.finish();
    let mut seen = SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.len() >= UNKNOWN_ROLE_LOG_KEYS {
        seen.retain(|_, (at, _)| now.saturating_duration_since(*at) < UNKNOWN_ROLE_LOG_GAP);
        // Still full: start over rather than grow, or scan the whole map on
        // every call. The cost is one early repeat of a line.
        if seen.len() >= UNKNOWN_ROLE_LOG_KEYS {
            seen.clear();
        }
    }
    match seen.get_mut(&key) {
        Some((at, repeats)) if now.saturating_duration_since(*at) < UNKNOWN_ROLE_LOG_GAP => {
            *repeats = repeats.saturating_add(1);
            None
        }
        Some((at, repeats)) => {
            let suppressed = *repeats;
            *at = now;
            *repeats = 0;
            Some(suppressed)
        }
        None => {
            seen.insert(key, (now, 0));
            Some(0)
        }
    }
}

/// The zones one shaping decision is about: the recipient's and the shaped
/// peer's. `None` is unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zones {
    pub mode: Mode,
    pub recipient: Option<BusinessZone>,
    pub peer: Option<BusinessZone>,
    /// An approved cross-border line connects the two zones, and the
    /// recipient can ride a peer over it alone ([`Lines`]).
    pub line: bool,
    /// Both are servers: `Some(linked)`, and the server topology alone
    /// decides ([`Lines::server_pair`]). `None` for any other pair.
    pub servers: Option<bool>,
    /// Staged gate for `Unknown`-role devices (`app.business_unknown_role`).
    pub unknown_role: Mode,
    /// Whether both devices in the pair have an approved effective role
    /// (`Client` or `Server`).
    pub role_known: bool,
    /// Under Logical Network Zones (`OverlayNetwork::zones`), this pair's
    /// resolved zone policies require `backbone_only = true` (`line_only`) in
    /// both directions (`RouterOnly` or `UnresolvedStrict`).
    pub restricted_cross_border: bool,
    /// True when reading Logical Network Zones from storage failed: new
    /// admissions fail closed rather than treating devices as unrestricted.
    pub restricted_read_failed: bool,
    /// FR-124 — one end of the pair is in a strict zone whose countries do not
    /// hold the centre: the pair may not relay through the centre's `/derp`,
    /// so its row offers no DERP tier at all.
    pub central_relay_denied: bool,
}

impl Zones {
    pub const OFF: Zones = Zones {
        mode: Mode::Off,
        recipient: None,
        peer: None,
        line: false,
        servers: None,
        unknown_role: Mode::Off,
        role_known: true,
        restricted_cross_border: false,
        restricted_read_failed: false,
        central_relay_denied: false,
    };

    /// The pair may meet: two linked servers, or both zones known and equal.
    pub fn same(&self) -> bool {
        match self.servers {
            Some(linked) => linked,
            None => matches!((self.recipient, self.peer), (Some(a), Some(b)) if a == b),
        }
    }

    /// Whether the `Unknown`-role gate flags this pair (`warn` or `enforce`).
    pub fn unknown_role_denies(&self) -> bool {
        self.mode != Mode::Off && self.unknown_role != Mode::Off && !self.role_known
    }

    /// Whether the `Unknown`-role gate withholds this pair (`enforce` on both).
    pub fn unknown_role_withholds(&self) -> bool {
        self.mode == Mode::Enforce && self.unknown_role == Mode::Enforce && !self.role_known
    }

    /// The rule says no: zones differ, one is unknown, or an `Unknown`-role
    /// device is gated. Under `off` the rule is not consulted unless
    /// restriction policy could not be read.
    pub fn denies(&self) -> bool {
        self.restricted_read_failed
            || (self.mode != Mode::Off && !self.same())
            || self.unknown_role_denies()
    }

    fn business_line_only(&self) -> bool {
        !self.restricted_read_failed
            && !self.unknown_role_withholds()
            && self.mode == Mode::Enforce
            && self.line
            && self.servers.is_none()
            && matches!((self.recipient, self.peer), (Some(a), Some(b)) if a != b)
    }

    /// Withhold the peer from the recipient (under `enforce` or when
    /// Logical Network Zone policy could not be read).
    /// Never relaxes regional rules already in `enforce` when `unknown_role` is `warn`.
    pub fn withholds(&self) -> bool {
        self.restricted_read_failed
            || self.unknown_role_withholds()
            || (self.mode == Mode::Enforce && !self.same() && !self.business_line_only())
    }

    /// Shown as `backbone_only`: either Logical Network Zone symmetric `RouterOnly`
    /// (`restricted_cross_border`) or `#21` cross-border line under `enforce`.
    /// Never applies when `withholds()` is true.
    pub fn line_only(&self) -> bool {
        !self.withholds() && (self.restricted_cross_border || self.business_line_only())
    }
}

/// The zone pairs that approved cross-border lines connect in a tenant
/// ([`crate::org_relay::cross_border_lines`]). Empty unless the rule is
/// enforced: under `warn` and `off` nothing is withheld to begin with.
///
/// Also the tenant's server topology: the agents whose central role is
/// Server, and the enabled links between them (read under `warn` and
/// `enforce`, so `warn` logs what a missing link would cut).
#[derive(Clone, Debug, Default)]
pub struct Lines {
    pub lines: Vec<(BusinessZone, BusinessZone)>,
    pub servers: std::collections::HashSet<ObjectId>,
    pub links: std::collections::HashSet<(ObjectId, ObjectId)>,
    pub unknown_role: Mode,
    pub approved_roles:
        std::collections::HashSet<(meshharbor_core::business_authority::DeviceKind, ObjectId)>,
    /// True when reading `current_approved_roles` from storage failed.
    /// New-admission paths fail closed (`approved_roles` is empty under
    /// `enforce`), whereas revocation/teardown/reconcile paths must preserve
    /// existing state and retry rather than treating a transient DB error as
    /// mass revocation.
    pub roles_read_failed: bool,
    /// Per-tenant Logical Network Zones snapshot (`OverlayNetwork::zones`).
    pub network_zones: crate::network_zones::TenantZoneSnapshot,
    /// True when reading Logical Network Zones / active agents from storage failed.
    /// New admissions fail closed in all modes (including `Mode::Off`), while
    /// reconcile/teardown paths preserve existing sessions/DERP tables and retry.
    pub restricted_read_failed: bool,
}

impl Lines {
    pub fn ref_identity(
        r: &NodeRef,
    ) -> (meshharbor_core::business_authority::DeviceKind, ObjectId) {
        match r {
            NodeRef::Agent { agent_id } => (
                meshharbor_core::business_authority::DeviceKind::Agent,
                *agent_id,
            ),
            NodeRef::TunnelClient { tunnel_client_id } => (
                meshharbor_core::business_authority::DeviceKind::TunnelClient,
                *tunnel_client_id,
            ),
        }
    }

    pub fn ref_label(r: &NodeRef) -> String {
        match r {
            NodeRef::Agent { agent_id } => format!("agent:{agent_id}"),
            NodeRef::TunnelClient { tunnel_client_id } => {
                format!("tunnel_client:{tunnel_client_id}")
            }
        }
    }

    pub fn node_label(n: &OverlayNode) -> String {
        format!("{}:{}", Self::ref_label(&n.node_ref), n.name)
    }

    pub fn ref_role_known(&self, r: &NodeRef) -> bool {
        self.unknown_role == Mode::Off
            || (self.roles_read_failed && self.unknown_role != Mode::Enforce)
            || self.approved_roles.contains(&Self::ref_identity(r))
    }

    pub fn node_role_known(&self, n: &OverlayNode) -> bool {
        self.ref_role_known(&n.node_ref)
    }

    pub fn pair_roles_known(&self, a: &OverlayNode, b: &OverlayNode) -> bool {
        self.refs_roles_known(&a.node_ref, &b.node_ref)
    }

    pub fn refs_roles_known(&self, a: &NodeRef, b: &NodeRef) -> bool {
        self.ref_role_known(a) && self.ref_role_known(b)
    }

    pub fn has_network_zones(&self) -> bool {
        self.network_zones.has_zones()
    }

    pub fn unknown_refs_list(&self, refs: &[&NodeRef]) -> Vec<String> {
        let mut out = Vec::new();
        for r in refs {
            if !self.ref_role_known(r) {
                let label = Self::ref_label(r);
                if !out.contains(&label) {
                    out.push(label);
                }
            }
        }
        out
    }

    pub fn zones_for(
        &self,
        mode: Mode,
        recipient: &OverlayNode,
        recipient_zone: Option<BusinessZone>,
        peer: &OverlayNode,
        peer_zone: Option<BusinessZone>,
        recipient_rides_lines: bool,
    ) -> Zones {
        let fail_closed_read = self.roles_read_failed && mode == Mode::Enforce;
        let restricted_cross_border = !self.restricted_read_failed
            && self
                .network_zones
                .nodes_require_backbone_only_sync(recipient, peer);
        Zones {
            mode,
            recipient: recipient_zone,
            peer: peer_zone,
            line: !fail_closed_read
                && !self.restricted_read_failed
                && recipient_rides_lines
                && self.connects(recipient_zone, peer_zone),
            servers: self.server_pair(recipient, peer),
            unknown_role: if fail_closed_read {
                Mode::Enforce
            } else {
                self.unknown_role
            },
            role_known: !fail_closed_read && self.pair_roles_known(recipient, peer),
            restricted_cross_border,
            restricted_read_failed: self.restricted_read_failed,
            central_relay_denied: !self.restricted_read_failed
                && (!self
                    .network_zones
                    .node_central_relay_allowed_sync(recipient)
                    || !self.network_zones.node_central_relay_allowed_sync(peer)),
        }
    }

    pub fn connects(&self, a: Option<BusinessZone>, b: Option<BusinessZone>) -> bool {
        matches!((a, b), (Some(a), Some(b)) if a != b
            && self.lines.iter().any(|&(x, y)| (x, y) == (a, b) || (x, y) == (b, a)))
    }

    /// Both are servers: whether an enabled link joins them. `None` when
    /// either is not a server (the zone rule applies).
    pub fn server_pair(&self, a: &OverlayNode, b: &OverlayNode) -> Option<bool> {
        self.server_refs(&a.node_ref, &b.node_ref)
    }

    /// [`Self::server_pair`] by reference.
    pub fn server_refs(&self, a: &NodeRef, b: &NodeRef) -> Option<bool> {
        let (NodeRef::Agent { agent_id: x }, NodeRef::Agent { agent_id: y }) = (a, b) else {
            return None;
        };
        (self.servers.contains(x) && self.servers.contains(y)).then(|| {
            self.links
                .contains(&meshharbor_remote_control::models::ServerLink::ordered(
                    *x, *y,
                ))
        })
    }
}

pub async fn lines(state: &NetworkState, mode: Mode, tenant_id: ObjectId) -> Lines {
    let network_zones = crate::network_zones::TenantZoneSnapshot::load(state, tenant_id).await;
    let restricted_read_failed = network_zones.read_failed;
    if mode == Mode::Off {
        return Lines {
            network_zones,
            restricted_read_failed,
            ..Lines::default()
        };
    }
    let unknown_role = unknown_role_mode(state);
    // New admissions fail closed when role reads fail (`approved_roles` is
    // empty), while `roles_read_failed` is exposed so teardown/reconcile
    // paths preserve existing sessions/carriers/DERP tables and retry.
    let (roles, mut roles_read_failed) =
        match meshharbor_core::business_authority::current_approved_roles(&state.core, tenant_id)
            .await
        {
            Ok(r) => (r, false),
            Err(e) => {
                warn!(%tenant_id, %e, "business isolation: role approval read failed");
                (std::collections::HashMap::new(), true)
            }
        };
    let servers = roles
        .iter()
        .filter_map(|(&(kind, id), &role)| {
            (kind == meshharbor_core::business_authority::DeviceKind::Agent
                && role == meshharbor_core::business_authority::DeviceUseRole::Server)
                .then_some(id)
        })
        .collect();
    let approved_roles: std::collections::HashSet<(
        meshharbor_core::business_authority::DeviceKind,
        ObjectId,
    )> = roles.into_keys().collect();
    let links = match crate::overlay::find_overlay_network_cached(state, tenant_id).await {
        Ok(Some(n)) => n
            .server_links
            .iter()
            .filter(|l| l.enabled)
            .map(|l| (l.a, l.b))
            .collect(),
        Ok(None) => std::collections::HashSet::new(),
        Err(e) => {
            warn!(%tenant_id, %e, "business isolation: overlay network read failed");
            roles_read_failed = true;
            std::collections::HashSet::new()
        }
    };
    let lines = if mode == Mode::Enforce {
        crate::org_relay::cross_border_lines_with_roles(
            state,
            tenant_id,
            Some((&approved_roles, unknown_role, roles_read_failed)),
        )
        .await
    } else {
        Vec::new()
    };
    Lines {
        lines,
        servers,
        links,
        unknown_role,
        approved_roles,
        roles_read_failed,
        network_zones,
        restricted_read_failed,
    }
}

/// What may carry a pair: one shared zone, a server link (the relay may sit
/// in either server's zone), or nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Permit {
    Zone(BusinessZone),
    Linked(Option<BusinessZone>, Option<BusinessZone>),
    Denied,
}

impl Permit {
    /// The zones a relay carrying the pair may be in.
    pub fn relay_zones(&self) -> Vec<BusinessZone> {
        match *self {
            Permit::Zone(z) => vec![z],
            Permit::Linked(a, b) => a.into_iter().chain(b).collect(),
            Permit::Denied => Vec::new(),
        }
    }
}

/// The [`Permit`] for two devices of one tenant, known by reference. Only
/// meaningful when `mode` is not `Off` (no lookups are made then).
pub async fn permit_refs(
    state: &NetworkState,
    mode: Mode,
    tenant_id: ObjectId,
    a: &NodeRef,
    b: &NodeRef,
) -> Permit {
    if mode == Mode::Off {
        return Permit::Denied;
    }
    let topo = lines(state, mode, tenant_id).await;
    permit_refs_with_lines(state, mode, &topo, tenant_id, a, b).await
}

pub async fn permit_refs_with_lines(
    state: &NetworkState,
    mode: Mode,
    topo: &Lines,
    tenant_id: ObjectId,
    a: &NodeRef,
    b: &NodeRef,
) -> Permit {
    if mode == Mode::Off {
        return Permit::Denied;
    }
    if topo.restricted_read_failed || (mode == Mode::Enforce && topo.roles_read_failed) {
        return Permit::Denied;
    }
    let role_known = topo.refs_roles_known(a, b);
    if mode == Mode::Enforce && topo.unknown_role == Mode::Enforce && !role_known {
        return Permit::Denied;
    }
    let za = crate::org_relay::party_zone(state, tenant_id, a).await;
    let zb = crate::org_relay::party_zone(state, tenant_id, b).await;
    let permit = match topo.server_refs(a, b) {
        Some(true) => Permit::Linked(za, zb),
        Some(false) => Permit::Denied,
        None => match (za, zb) {
            (Some(x), Some(y)) if x == y => Permit::Zone(x),
            _ => Permit::Denied,
        },
    };
    if topo.unknown_role != Mode::Off && !role_known && permit != Permit::Denied {
        let unknown_devices = topo.unknown_refs_list(&[a, b]);
        log_unknown_role_with_peers(tenant_id, "permit_refs", &unknown_devices);
    }
    permit
}

/// Whether `recipient` joined able to ride a line-only peer.
pub fn rides_lines(state: &NetworkState, recipient: &OverlayNode) -> bool {
    recipient
        .id
        .is_some_and(|id| state.org_relay.join_extras(id).supports_backbone_only_v1)
}

/// v039 GEO-06 — how a zone is stored on a route approval
/// (`OverlayNode::routes_zone`): its serde name.
pub fn zone_tag(zone: BusinessZone) -> &'static str {
    match zone {
        BusinessZone::Mainland => "mainland",
        BusinessZone::NonMainland => "non_mainland",
    }
}

/// A node's `#21` business zone, looked up only when `business_isolation` is on.
pub async fn zone_of(state: &NetworkState, mode: Mode, node: &OverlayNode) -> Option<BusinessZone> {
    if mode == Mode::Off {
        return None;
    }
    crate::org_relay::node_zone(state, node).await
}

pub async fn zone_of_with_lines(
    state: &NetworkState,
    mode: Mode,
    _topo: &Lines,
    node: &OverlayNode,
) -> Option<BusinessZone> {
    zone_of(state, mode, node).await
}

/// Request-scoped batched twin of [`zone_of_with_lines`] that propagates
/// transient MongoDB query failures instead of silently degrading to empty maps.
pub async fn try_zones_of_batch(
    state: &NetworkState,
    mode: Mode,
    tenant_id: ObjectId,
    nodes: &[OverlayNode],
) -> Result<
    std::collections::HashMap<ObjectId, Option<BusinessZone>>,
    meshharbor_services::base::DaoError,
> {
    if mode == Mode::Off || nodes.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    crate::org_relay::try_node_zones_batch(state, tenant_id, nodes).await
}

/// Request-scoped batched twin of [`zone_of_with_lines`] for netmap fan-out
/// and full-netmap shaping. Performs 0 Mongo reads when `mode == Mode::Off`
/// and at most 1 projected `$in` read per backing device kind (`Agent` /
/// `TunnelClient`) for nodes that currently hold a live connection on this
/// pod, preserving exact [`zone_of`] semantics without any global cache.
pub async fn zones_of_batch(
    state: &NetworkState,
    mode: Mode,
    tenant_id: ObjectId,
    nodes: &[OverlayNode],
) -> std::collections::HashMap<ObjectId, Option<BusinessZone>> {
    try_zones_of_batch(state, mode, tenant_id, nodes)
        .await
        .unwrap_or_default()
}

/// How long a join waits for its own connection's zone under `enforce`.
/// The observation is recorded beside the hello, so it is normally there
/// already; without the wait, a joiner whose evidence lands a moment late
/// would be shown nobody until its next rejoin.
pub const JOIN_ZONE_WAIT: Duration = Duration::from_secs(2);

/// The joiner's `#21` business zone, waiting up to [`JOIN_ZONE_WAIT`] for it under `enforce`.
pub async fn joiner_zone(
    state: &NetworkState,
    mode: Mode,
    node: &OverlayNode,
) -> Option<BusinessZone> {
    let deadline = tokio::time::Instant::now() + JOIN_ZONE_WAIT;
    loop {
        let z = zone_of(state, mode, node).await;
        if z.is_some() || mode != Mode::Enforce || tokio::time::Instant::now() >= deadline {
            return z;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The [`Permit`] for two overlay nodes.
pub async fn pair_permit(
    state: &NetworkState,
    mode: Mode,
    a: &OverlayNode,
    b: &OverlayNode,
) -> Permit {
    permit_refs(state, mode, a.tenant_id, &a.node_ref, &b.node_ref).await
}

/// Whether `a` and `b` are conclusively resolved into a `backbone_only` pair
/// (both endpoints resolved under readable zone/role policy, requiring ORG
/// backbone routing rather than TURN/direct).
///
/// Returns `false` for same-zone pairs (preserving same-zone ORG/TURN
/// coexistence) and for unreadable or unresolved policy (preserving fail-closed
/// refusal checks and warnings in [`refuses_pair`]).
pub async fn is_resolved_backbone_only_pair(
    state: &NetworkState,
    a: &OverlayNode,
    b: &OverlayNode,
) -> bool {
    if a.tenant_id != b.tenant_id {
        return false;
    }
    let snap = crate::network_zones::TenantZoneSnapshot::load(state, a.tenant_id).await;
    is_resolved_backbone_only_pair_with_snapshot(state, &snap, a, b).await
}

/// Fast-path variant of [`is_resolved_backbone_only_pair`] that reuses an
/// already-loaded [`crate::network_zones::TenantZoneSnapshot`] (0 DB reads when
/// `business_isolation` is `Off`).
pub async fn is_resolved_backbone_only_pair_with_snapshot(
    state: &NetworkState,
    snap: &crate::network_zones::TenantZoneSnapshot,
    a: &OverlayNode,
    b: &OverlayNode,
) -> bool {
    if a.tenant_id != b.tenant_id {
        return false;
    }
    let iso = mode(state);
    if iso == Mode::Off {
        if snap.read_failed {
            return false;
        }
        if snap.has_zones() {
            let ra = snap.resolve_ref(state, a.tenant_id, &a.node_ref).await;
            let rb = snap.resolve_ref(state, b.tenant_id, &b.node_ref).await;
            if matches!(
                (ra, rb),
                (
                    meshharbor_remote_control::models::DeviceZoneResolution::Resolved(_),
                    meshharbor_remote_control::models::DeviceZoneResolution::Resolved(_)
                )
            ) && crate::network_zones::TenantZoneSnapshot::pair_requires_backbone_only(ra, rb)
            {
                return true;
            }
        }
        return false;
    }
    let topo = lines(state, iso, a.tenant_id).await;
    if topo.restricted_read_failed {
        return false;
    }
    if iso == Mode::Enforce {
        if topo.roles_read_failed {
            return false;
        }
        if topo.unknown_role == Mode::Enforce
            && (!topo.node_role_known(a) || !topo.node_role_known(b))
        {
            return false;
        }
    }
    if topo.has_network_zones() {
        let ra = topo
            .network_zones
            .resolve_ref(state, a.tenant_id, &a.node_ref)
            .await;
        let rb = topo
            .network_zones
            .resolve_ref(state, b.tenant_id, &b.node_ref)
            .await;
        if matches!(
            (ra, rb),
            (
                meshharbor_remote_control::models::DeviceZoneResolution::Resolved(_),
                meshharbor_remote_control::models::DeviceZoneResolution::Resolved(_)
            )
        ) && crate::network_zones::TenantZoneSnapshot::pair_requires_backbone_only(ra, rb)
        {
            return true;
        }
    }
    if iso == Mode::Enforce
        && let (Some(za), Some(zb)) = (zone_of(state, iso, a).await, zone_of(state, iso, b).await)
        && za != zb
    {
        return true;
    }
    false
}

/// Fast-path variant of [`refuses_pair`] reusing an already-loaded
/// [`crate::network_zones::TenantZoneSnapshot`] (avoids redundant snapshot /
/// network / agent DB lookups on `router_only` refusals when `mode == Off`).
pub async fn refuses_pair_with_snapshot(
    state: &NetworkState,
    snap: &crate::network_zones::TenantZoneSnapshot,
    a: &OverlayNode,
    b: &OverlayNode,
    what: &str,
) -> bool {
    let iso = mode(state);
    if iso == Mode::Off && a.tenant_id == b.tenant_id {
        let topo = Lines {
            network_zones: snap.clone(),
            restricted_read_failed: snap.read_failed,
            ..Lines::default()
        };
        return refuses_parties_with_lines(
            state,
            &topo,
            (a.tenant_id, &a.node_ref),
            (b.tenant_id, &b.node_ref),
            what,
        )
        .await;
    }
    refuses_pair(state, a, b, what).await
}

/// Whether a carrier (`what`) between `a` and `b` must be refused: `true`
/// only under `enforce`. `warn` logs the refusal it would make.
pub async fn refuses_pair(
    state: &NetworkState,
    a: &OverlayNode,
    b: &OverlayNode,
    what: &str,
) -> bool {
    refuses_parties(
        state,
        (a.tenant_id, &a.node_ref),
        (b.tenant_id, &b.node_ref),
        what,
    )
    .await
}

/// [`refuses_pair`] for two devices known by tenant and reference: a carrier
/// the center brokers outside the overlay (a tunnel, #22) names devices, not
/// overlay nodes.
pub async fn refuses_parties(
    state: &NetworkState,
    a: (ObjectId, &NodeRef),
    b: (ObjectId, &NodeRef),
    what: &str,
) -> bool {
    let mode = mode(state);
    if mode == Mode::Off {
        if a.0 != b.0 {
            return false;
        }
        let topo = lines(state, mode, a.0).await;
        return refuses_parties_with_lines(state, &topo, a, b, what).await;
    }
    if a.0 == b.0 {
        let topo = lines(state, mode, a.0).await;
        return refuses_parties_with_lines(state, &topo, a, b, what).await;
    }
    let (a, b) = (a.1, b.1);
    if mode == Mode::Enforce {
        warn!(
            ?a,
            ?b,
            what,
            "business isolation: pair not in one zone (or servers without a link); refusing"
        );
        return true;
    }
    info!(
        ?a,
        ?b,
        what,
        "business isolation [warn]: would refuse a pair not in one zone (or servers without a link)"
    );
    false
}

pub async fn refuses_parties_with_lines(
    state: &NetworkState,
    topo: &Lines,
    a: (ObjectId, &NodeRef),
    b: (ObjectId, &NodeRef),
    what: &str,
) -> bool {
    refuses_parties_with_lines_and_fallback_zone(state, topo, a, None, b, what).await
}

pub async fn refuses_parties_with_lines_and_fallback_zone(
    state: &NetworkState,
    topo: &Lines,
    a: (ObjectId, &NodeRef),
    a_fallback_zone: Option<BusinessZone>,
    b: (ObjectId, &NodeRef),
    what: &str,
) -> bool {
    let mode = mode(state);
    if topo.restricted_read_failed {
        warn!(
            tenant_id = %a.0,
            a = ?a.1,
            b = ?b.1,
            what,
            "network zones: policy unreadable; refusing"
        );
        return true;
    }
    if a.0 == b.0 && topo.has_network_zones() {
        let ra = topo.network_zones.resolve_ref(state, a.0, a.1).await;
        let rb = topo.network_zones.resolve_ref(state, b.0, b.1).await;
        if crate::network_zones::TenantZoneSnapshot::pair_requires_backbone_only(ra, rb) {
            let reason = if matches!(
                ra,
                meshharbor_remote_control::models::DeviceZoneResolution::UnresolvedStrict
            ) || matches!(
                rb,
                meshharbor_remote_control::models::DeviceZoneResolution::UnresolvedStrict
            ) {
                "unresolved_zone"
            } else {
                "router_only"
            };
            if let Some(suppressed) = refusal_warn_log_due(
                a.0,
                a.1,
                b.1,
                what,
                reason,
                std::time::Instant::now(),
            ) {
                warn!(
                    tenant_id = %a.0,
                    a = ?a.1,
                    b = ?b.1,
                    what,
                    reason,
                    suppressed,
                    "network zones: refusing direct/relay carrier across strict RouterOnly or unresolved zone"
                );
            } else {
                trace!(
                    tenant_id = %a.0,
                    a = ?a.1,
                    b = ?b.1,
                    what,
                    reason,
                    "network zones: refusing direct/relay carrier across strict RouterOnly or unresolved zone (rate-limited)"
                );
            }
            return true;
        }
    }
    if mode == Mode::Off {
        return false;
    }
    if a.0 == b.0 {
        if topo.roles_read_failed {
            if mode == Mode::Enforce {
                warn!(
                    tenant_id = %a.0,
                    a = ?a.1,
                    b = ?b.1,
                    what,
                    "business isolation: role approvals unreadable; refusing"
                );
                return true;
            }
            return false;
        }
        let role_known = topo.refs_roles_known(a.1, b.1);
        if !role_known {
            let unknown_devices = topo.unknown_refs_list(&[a.1, b.1]);
            if mode == Mode::Enforce && topo.unknown_role == Mode::Enforce {
                warn!(
                    tenant_id = %a.0,
                    a = ?a.1,
                    b = ?b.1,
                    what,
                    ?unknown_devices,
                    "business isolation: refusing: unknown_role"
                );
                return true;
            }
            if topo.unknown_role != Mode::Off {
                debug!(
                    tenant_id = %a.0,
                    a = ?a.1,
                    b = ?b.1,
                    what,
                    ?unknown_devices,
                    "business isolation [warn]: would refuse: unknown_role"
                );
            }
        }
        let za = match crate::org_relay::party_zone(state, a.0, a.1).await {
            Some(z) => Some(z),
            None => a_fallback_zone,
        };
        let zb = crate::org_relay::party_zone(state, a.0, b.1).await;
        let permit = match topo.server_refs(a.1, b.1) {
            Some(true) => Permit::Linked(za, zb),
            Some(false) => Permit::Denied,
            None => match (za, zb) {
                (Some(x), Some(y)) if x == y => Permit::Zone(x),
                _ => Permit::Denied,
            },
        };
        if permit != Permit::Denied {
            return false;
        }
    }
    let (a, b) = (a.1, b.1);
    if mode == Mode::Enforce {
        warn!(
            ?a,
            ?b,
            what,
            "business isolation: pair not in one zone (or servers without a link); refusing"
        );
        return true;
    }
    info!(
        ?a,
        ?b,
        what,
        "business isolation [warn]: would refuse a pair not in one zone (or servers without a link)"
    );
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_identical_unknown_role_line_is_logged_once_per_gap_with_its_repeats() {
        let tenant = ObjectId::new();
        let devices = vec!["agent:a:m1".to_string()];
        let t0 = std::time::Instant::now();
        assert_eq!(
            unknown_role_log_due(tenant, "probe_targets", &devices, t0),
            Some(0)
        );
        for _ in 0..5 {
            assert_eq!(
                unknown_role_log_due(tenant, "probe_targets", &devices, t0),
                None
            );
        }
        assert_eq!(
            unknown_role_log_due(tenant, "org_relay_pair", &devices, t0),
            Some(0),
            "another context is another line"
        );
        assert_eq!(
            unknown_role_log_due(tenant, "probe_targets", &devices, t0 + UNKNOWN_ROLE_LOG_GAP),
            Some(5),
            "after the gap: one line carrying the repeats it stood for"
        );
    }

    #[test]
    fn refusal_warn_log_rate_limiter_suppresses_repeats_within_600s_and_is_symmetric() {
        let tenant = ObjectId::new();
        let a = NodeRef::Agent {
            agent_id: ObjectId::new(),
        };
        let b = NodeRef::Agent {
            agent_id: ObjectId::new(),
        };
        let t0 = std::time::Instant::now();
        assert_eq!(
            refusal_warn_log_due(tenant, &a, &b, "turn grant", "router_only", t0),
            Some(0),
            "first cross-zone refusal WARN emits immediately"
        );
        // Reversed pair order maps to the exact same canonical key and is suppressed within 600s.
        assert_eq!(
            refusal_warn_log_due(
                tenant,
                &b,
                &a,
                "turn grant",
                "router_only",
                t0 + Duration::from_secs(10)
            ),
            None
        );
        for step in 1..=5 {
            assert_eq!(
                refusal_warn_log_due(
                    tenant,
                    &a,
                    &b,
                    "turn grant",
                    "router_only",
                    t0 + Duration::from_secs(step * 30)
                ),
                None
            );
        }
        // Distinct reason or distinct carrier operation emits immediately without being muted.
        assert_eq!(
            refusal_warn_log_due(
                tenant,
                &a,
                &b,
                "turn grant",
                "unresolved_zone",
                t0 + Duration::from_secs(60)
            ),
            Some(0)
        );
        assert_eq!(
            refusal_warn_log_due(
                tenant,
                &a,
                &b,
                "tunnel",
                "router_only",
                t0 + Duration::from_secs(60)
            ),
            Some(0)
        );
        // After 600s quiet period, next refusal emits again with the exact suppressed repeat count.
        assert_eq!(
            refusal_warn_log_due(
                tenant,
                &a,
                &b,
                "turn grant",
                "router_only",
                t0 + REFUSAL_LOG_GAP
            ),
            Some(6)
        );
    }

    use super::*;
    use BusinessZone::{Mainland, NonMainland};

    fn z(mode: Mode, recipient: Option<BusinessZone>, peer: Option<BusinessZone>) -> Zones {
        Zones {
            mode,
            recipient,
            peer,
            line: false,
            servers: None,
            unknown_role: Mode::Off,
            role_known: true,
            restricted_cross_border: false,
            restricted_read_failed: false,
            central_relay_denied: false,
        }
    }

    #[test]
    fn restricted_read_failed_fails_closed_even_when_global_isolation_is_off() {
        for mode in [Mode::Off, Mode::Warn, Mode::Enforce] {
            let failed = Zones {
                restricted_read_failed: true,
                line: true,
                restricted_cross_border: true,
                ..z(mode, Some(Mainland), Some(NonMainland))
            };
            assert!(
                failed.denies(),
                "restricted_read_failed must deny under {mode:?}"
            );
            assert!(
                failed.withholds(),
                "restricted_read_failed must withhold new admissions under {mode:?}"
            );
            assert!(
                !failed.line_only(),
                "restricted_read_failed must not emit backbone_only under {mode:?}"
            );
        }
    }

    #[test]
    fn servers_meet_by_link_alone() {
        let s = |mode, r, p, linked| Zones {
            servers: Some(linked),
            ..z(mode, r, p)
        };
        // Linked across the line: met; unlinked inside one zone: withheld.
        assert!(!s(Mode::Enforce, Some(Mainland), Some(NonMainland), true).withholds());
        assert!(s(Mode::Enforce, Some(Mainland), Some(Mainland), false).withholds());
        assert!(
            !s(Mode::Enforce, None, None, true).withholds(),
            "a link needs no zone"
        );
        assert!(!s(Mode::Warn, Some(Mainland), Some(Mainland), false).withholds());
        assert!(
            s(Mode::Warn, Some(Mainland), Some(Mainland), false).denies(),
            "warn logs it"
        );
        let line_too = Zones {
            line: true,
            ..s(Mode::Enforce, Some(Mainland), Some(NonMainland), false)
        };
        assert!(
            !line_too.line_only() && line_too.withholds(),
            "a line is for clients"
        );
    }

    #[test]
    fn a_line_shows_only_a_known_cross_zone_peer_and_only_under_enforce() {
        let line = |mode, r, p| Zones {
            line: true,
            ..z(mode, r, p)
        };
        let cross = line(Mode::Enforce, Some(Mainland), Some(NonMainland));
        assert!(cross.line_only() && !cross.withholds());
        assert!(
            !z(Mode::Enforce, Some(Mainland), Some(NonMainland)).line_only(),
            "no line"
        );
        assert!(
            line(Mode::Enforce, Some(Mainland), None).withholds(),
            "unknown still fails closed"
        );
        assert!(!line(Mode::Warn, Some(Mainland), Some(NonMainland)).line_only());
        let lines = Lines {
            lines: vec![(Mainland, NonMainland)],
            ..Lines::default()
        };
        assert!(
            lines.connects(Some(NonMainland), Some(Mainland)),
            "either direction"
        );
        assert!(!lines.connects(Some(Mainland), Some(Mainland)));
        assert!(!lines.connects(None, Some(Mainland)));
    }

    #[test]
    fn only_a_shared_known_zone_passes() {
        assert!(!z(Mode::Enforce, Some(Mainland), Some(Mainland)).withholds());
        assert!(!z(Mode::Enforce, Some(NonMainland), Some(NonMainland)).withholds());
        assert!(z(Mode::Enforce, Some(Mainland), Some(NonMainland)).withholds());
        assert!(
            z(Mode::Enforce, Some(NonMainland), None).withholds(),
            "unknown fails closed"
        );
        assert!(
            z(Mode::Enforce, None, None).withholds(),
            "two unknowns are not a match"
        );
    }

    #[test]
    fn warn_reports_and_off_does_not_consult() {
        let cross = z(Mode::Warn, Some(Mainland), Some(NonMainland));
        assert!(cross.denies() && !cross.withholds());
        assert!(!z(Mode::Off, Some(Mainland), Some(NonMainland)).denies());
        assert!(!Zones::OFF.denies());
    }

    #[test]
    fn an_unrecognised_setting_enforces() {
        assert_eq!(Mode::parse("off"), Mode::Off);
        assert_eq!(Mode::parse(" WARN "), Mode::Warn);
        assert_eq!(Mode::parse("enforce"), Mode::Enforce);
        assert_eq!(Mode::parse("enforced"), Mode::Enforce);
        assert_eq!(Mode::parse(""), Mode::Enforce);
    }

    #[test]
    fn unknown_role_enforce_withholds_unapproved_and_warn_never_relaxes_zone_enforce() {
        let same_zone_unknown = Zones {
            unknown_role: Mode::Enforce,
            role_known: false,
            ..z(Mode::Enforce, Some(Mainland), Some(Mainland))
        };
        assert!(same_zone_unknown.denies());
        assert!(same_zone_unknown.withholds());
        assert!(!same_zone_unknown.line_only());

        let cross_line_unknown = Zones {
            line: true,
            unknown_role: Mode::Enforce,
            role_known: false,
            ..z(Mode::Enforce, Some(Mainland), Some(NonMainland))
        };
        assert!(cross_line_unknown.denies());
        assert!(cross_line_unknown.withholds());
        assert!(!cross_line_unknown.line_only());

        let warn_same_zone_unknown = Zones {
            unknown_role: Mode::Warn,
            role_known: false,
            ..z(Mode::Enforce, Some(Mainland), Some(Mainland))
        };
        assert!(
            warn_same_zone_unknown.denies() && !warn_same_zone_unknown.withholds(),
            "warn logs unapproved role in same zone without withholding"
        );

        let warn_cross_zone_unknown = Zones {
            unknown_role: Mode::Warn,
            role_known: false,
            ..z(Mode::Enforce, Some(Mainland), Some(NonMainland))
        };
        assert!(
            warn_cross_zone_unknown.withholds(),
            "unknown_role=warn must never relax cross-zone enforce"
        );
    }
}
