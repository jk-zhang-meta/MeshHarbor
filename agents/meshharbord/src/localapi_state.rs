// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! The agent daemon's [`LocalApiState`] — the live data the LocalAPI serves.
//!
//! Thin adapter (unification P1): turns the agent's enrolled identity + a
//! "connected" flag + the overlay runtime's published [`OverlayView`] into the
//! read-only `status` / `peers` / `flows` that the CLI (`mh`) and the
//! desktop app read over the local pipe/socket (`tunnel_core::localapi::serve`).
//!
//! Wired in `run_cmd`: the connected flag and the overlay `watch` channel are
//! created there (stable across WS reconnects), the signaling loop updates them,
//! and the listener reads this state.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::sync::{Notify, watch};
use tunnel_core::localapi::{
    ConnectionType, ConsentRequest, DaemonMode, EventAdmission, EventRevisions,
    EventSubscribeError, EventSubscription, ExternalPasswordState, FlowInfo, LocalApiState,
    LocalVpnApplyReq, LocalVpnStatus, LocalVpnSubscriptionsView, LocalVpnWebUiReq, NodeStatus,
    OverlayView, PeerInfo, PublicIngressExposeParams, PublicIngressExposedInfo, Response, Secret,
    ServiceEndpointStatus, ServiceTargetWire, ServiceView, WhyCheckState, WhyDiagCheck,
    WhyDiagReport, WhyMode,
};

/// How often the RTT prober ICMP-pings each carrier-reachable peer (P3b-3).
#[path = "invite_cleanup.rs"]
pub mod invite_cleanup;

#[path = "management.rs"]
mod management;

pub const RTT_PROBE_INTERVAL: Duration = Duration::from_secs(15);
/// A cached RTT older than this is dropped from the peer view (the peer stopped
/// answering) so the column fades to "—" rather than showing a stale number.
/// ~3 missed probes.
pub const RTT_STALE: Duration = Duration::from_secs(45);
/// Per-peer ICMP probe timeout — short so one unreachable peer can't stretch the
/// sequential cycle past [`RTT_PROBE_INTERVAL`].
const RTT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Shared RTT cache: overlay-ip → (last measured RTT ms, when measured). Written
/// by the prober task, read by [`DaemonState::peers`].
pub type RttCache = Arc<Mutex<HashMap<String, (u32, Instant)>>>;

tokio::task_local! {
    /// Set to `true` inside background RTT probes so [`OsPinger`] refuses to
    /// spawn `/bin/ping` or `ping.exe` even when reached via a fallback chain
    /// (e.g. `NsPinger::ping` falling back to `OsPinger`). Foreground `mh ping`
    /// and Desktop Ping run outside this scope and keep using `OsPinger`.
    static IN_BACKGROUND_RTT_PROBE: bool;
}

/// The netstack ICMP backend behind the `ping` verb, abstracted so
/// [`DaemonState`] never names the feature-gated `NetstackHandle` type. The
/// concrete impl lives in `crate::overlay` (feature `overlay-netstack`); `None`
/// on any node not running the userspace stack.
#[async_trait]
pub trait NetstackPinger: Send + Sync {
    /// ICMP-ping `dst` (already resolved, either family) over the netstack;
    /// `Ok(rtt)` on reply.
    async fn ping(&self, dst: IpAddr, timeout: Duration) -> Result<Duration, String>;

    /// Whether this pinger executes purely in-process without spawning an
    /// external OS `ping` subprocess. Background RTT probing only runs on
    /// in-process pingers; OS-TUN nodes rely on Disco / `overlay_echo` or
    /// foreground `mh ping`.
    fn is_in_process(&self) -> bool {
        true
    }
}

/// P8-cosmetics — OS-level ICMP pinger for foreground `mh ping` / Desktop Ping
/// on OS-TUN nodes. Shells the platform `ping` once per foreground request and
/// parses ping's OWN reported round-trip. Never permitted inside background
/// RTT probing (`spawn_rtt_prober`).
pub struct OsPinger;

#[async_trait]
impl NetstackPinger for OsPinger {
    fn is_in_process(&self) -> bool {
        false
    }

    async fn ping(&self, dst: IpAddr, timeout: Duration) -> Result<Duration, String> {
        if IN_BACKGROUND_RTT_PROBE.try_with(|&bg| bg).unwrap_or(false) {
            return Err("OS ping subprocess disabled during background RTT probing".into());
        }
        let target = dst.to_string();
        let mut cmd = tokio::process::Command::new("ping");
        #[cfg(windows)]
        {
            let ms = timeout.as_millis().max(100).to_string();
            cmd.args(["-n", "1", "-w", &ms, &target]);
            // CREATE_NO_WINDOW — never flash a console under an interactive
            // session (the prober runs every 15 s).
            cmd.creation_flags(0x0800_0000);
        }
        #[cfg(target_os = "linux")]
        {
            let secs = timeout.as_secs().max(1).to_string();
            cmd.args(["-c", "1", "-W", &secs, &target]);
        }
        #[cfg(target_os = "macos")]
        {
            let ms = timeout.as_millis().max(1000).to_string();
            cmd.args(["-c", "1", "-W", &ms, &target]);
        }
        cmd.stdin(std::process::Stdio::null());
        cmd.kill_on_drop(true);
        let out = tokio::time::timeout(timeout + Duration::from_secs(2), cmd.output())
            .await
            .map_err(|_| "ping subprocess timed out".to_string())?
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err("no reply".into());
        }
        parse_ping_ms(&String::from_utf8_lossy(&out.stdout))
            .map(Duration::from_millis)
            .ok_or_else(|| "no rtt in ping output".into())
    }
}

/// Locale-tolerant extraction of the round-trip from `ping` output: the
/// integer immediately before the first standalone-ish "ms" ("time=4ms",
/// "Zeit=4ms", "time<1ms", "time=0.523 ms" ⇒ 4 / 4 / 1 / 0). Pure.
pub(crate) fn parse_ping_ms(s: &str) -> Option<u64> {
    for (idx, _) in s.match_indices("ms") {
        let head = s[..idx].trim_end();
        let num: String = head
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect::<String>()
            .chars()
            .rev()
            .collect();
        if num.is_empty() {
            continue; // "ms" inside a word ("streams") — keep scanning
        }
        if let Ok(v) = num.split('.').next().unwrap_or("").parse::<u64>() {
            return Some(v);
        }
    }
    None
}

/// FR-85 — the answer when this daemon has no recorder attached.
#[cfg(feature = "recording")]
fn recording_unavailable() -> Response {
    Response::Error {
        message: "screen recording is not available on this daemon".into(),
    }
}

/// Live daemon state behind the LocalAPI. Built once in `run_cmd`, wrapped in an
/// `Arc<dyn LocalApiState>` for the listener; reads are cheap clones off a
/// `watch` borrow + an atomic load.
pub struct DaemonState {
    invite_cleanup: Option<invite_cleanup::Wake>,
    feature_transition: tokio::sync::Mutex<()>,
    node_id: Mutex<String>,
    /// Mutable so a LocalAPI rename is reflected in `status()` immediately
    /// (the server-side name still updates on the next reconnect's hello).
    name: Mutex<String>,
    version: String,
    mode: DaemonMode,
    /// Root or LocalSystem, read once at construction (a daemon never changes
    /// account). `status` reports it beside `mode`, which names the kind of
    /// node, not the account.
    privileged: bool,
    tenant_id: Mutex<Option<String>>,
    /// Set while a signaling WS connection is live (updated by the signaling
    /// loop's per-connection guard). `peers()` reports none when this is false,
    /// since the overlay carriers are torn down on WS drop and the last view is
    /// stale.
    connected: Arc<AtomicBool>,
    /// The overlay runtime's latest view. An empty `Default` when overlay is
    /// disabled or this build lacks `overlay-l3` (nothing publishes) — so
    /// `peers()` is simply empty there.
    overlay: watch::Receiver<OverlayView>,
    /// Optional sender to immediately reset the published [`OverlayView`] to
    /// `OverlayView::default()` when retiring into `Idle` or switching profiles.
    overlay_view_tx: Option<watch::Sender<OverlayView>>,
    /// The SAME consent broker the signaling loop prompts on (injected from
    /// `run_cmd`) — so `consent_decide` gates on the LIVE pending set and reads
    /// the broker's own sentinel dir, rather than a throwaway broker over a
    /// re-resolved path.
    consent: crate::consent::ConsentBroker,
    /// FR-51 P4 — the primary enrollment is ephemeral (from the loaded
    /// config). Surfaces in `status()` so `mh status` can say the device
    /// removes itself.
    ephemeral: bool,
    /// MeshHarbor v7.18 — true when the primary enrollment loaded at startup is
    /// an automatic Guest enrollment (`cfg.is_guest_only()`).
    guest_enrollment: bool,
    /// FR-27 — live remote-control sessions, written by every signalling
    /// loop through its `ViewerIndicator`. `None` in tests and in any daemon
    /// shape that never runs signalling.
    rc_sessions: Option<crate::rc_sessions::RcSessionRegistry>,
    /// The netstack ICMP backend for the `ping` verb. `None` on a node not
    /// running the userspace stack (OS-TUN or non-overlay build).
    pinger: Option<Arc<dyn NetstackPinger>>,
    /// The tunnel-client hub (P3b-2 PR-C) — the same instance the signaling loop
    /// publishes its egress into. Backs the `flows` / `create_forward` /
    /// `create_socks5` / `kill_flow` verbs; the daemon originates tunnels over
    /// its own agent WS.
    tunnel_hub: crate::tunnel::client_mgr::TunnelClientHub,
    /// Per-peer RTT cache filled by the ICMP prober task (P3b-3), read by
    /// `peers()` to populate `rtt_ms`. Empty on a node without the netstack
    /// pinger (no prober runs) → `rtt_ms` stays `None`.
    rtt_cache: RttCache,
    /// P6: the declared-route reconciler backing the `Route*` verbs.
    /// `None` in unit tests / states built without one — the verbs then
    /// report empty/unsupported via the trait defaults' semantics.
    routes: Option<crate::tunnel::route_reconciler::RouteReconciler>,
    /// The daemon's resolved config path + the daemon-wide write lock, backing
    /// the `SetDeviceName` verb. `None` in unit tests / states built without a
    /// persist target — the verb then reports unsupported.
    config_persist: Option<(std::path::PathBuf, crate::config::WriteLock)>,
    /// Multi-org P1: live per-enrollment rows surfaced as `NodeStatus.orgs`.
    /// `None` in unit tests / states built without one → the field is empty
    /// (old-daemon shape).
    orgs: Option<OrgStatusRegistry>,
    /// Multi-org — every SECONDARY org's live overlay view, labelled (see
    /// [`OrgViewRegistry`]). `None`/empty ⇒ single-org: `peers` returns the
    /// primary's flat list exactly as before.
    org_views: Option<OrgViewRegistry>,
    /// Multi-org — per-secondary-org shutdown senders, so retiring secondary
    /// temporary orgs stops their signaling loops in-process immediately.
    org_stops: Option<OrgStopRegistry>,
    /// The daemon's live gate-4 flags, so a `ConfigSet` here takes effect at
    /// the same moment a pushed change would (`docs/remote-config.md`).
    /// `None` in unit tests → the save still lands, only the live re-seed is
    /// skipped.
    remote_config: Option<crate::remote_config::RemoteConfigServices>,
    /// FR-85 — the recorder's supervisor behind the recording verbs. `None`
    /// in unit tests and daemon shapes built without one → the verbs answer
    /// "not available". (The console-user gate is the LocalAPI listener's,
    /// applied before any of them reaches this state.)
    #[cfg(feature = "recording")]
    recorder: Option<Arc<crate::recording::manager::RecordingManager>>,
    /// FR-84 D5b — the org device list + mesh proxy behind the `Devices` /
    /// `Mesh` verbs (per-org server + agent token, a short cache). `None` in
    /// unit tests / states built without one → the trait default
    /// (`Upstream { code: "unsupported" }`).
    self_view: Option<Arc<crate::self_view::SelfView>>,
    /// FR-84 D3 — the `RestartDaemon` verb's handle into `run_cmd`. `None` in
    /// unit tests and daemon shapes built without one → the verb answers
    /// "not available", which is also what an older daemon's clients expect.
    restart: Option<RestartHandle>,
    /// FR-84 D3 — when this daemon process started (unix ms), reported with
    /// its pid so a client can tell the relaunched daemon from the one that
    /// left even when Windows hands the new process the old PID.
    started_at_ms: u64,
    /// FR-92 — on a supervised Mac the GUI WORKER runs keep busy, not this
    /// root daemon, so the keep-busy verbs ask it over the delegation channel.
    /// FR-43 P3 — and it holds the delegated sessions, so `RcSessions` lists
    /// them from here and `RcDisconnect` is relayed to it. `None` everywhere
    /// else, and in the worker itself: there this process's own engine and
    /// registry are the ones that run.
    keep_busy_worker: Option<crate::delegate::DelegateHost>,
    /// Set once this daemon process has retired its primary enrollment on disk
    /// (via `SignOutPersonal`, `LeaveInvite`, or `EditInviteFeatures`) so the
    /// retiring runtime never flips `personal_enrolled: true` or serves
    /// retired personal data while waiting for reload. Shared with the primary
    /// signaling loop (`OrgCtx.retired`) so mid-setup overlay bring-up aborts
    /// instead of recreating the retired overlay slot.
    primary_retired: Arc<AtomicBool>,
    /// Optional handle to tear down ONLY the primary signaling/overlay loop
    /// in-process (without tearing down LocalAPI or surviving secondary orgs)
    /// and wait for it to drain before acknowledging sign-out.
    primary_retire: Option<(watch::Sender<bool>, watch::Receiver<bool>)>,
    /// Active RC session IDs owned exclusively by the primary signaling loop,
    /// so `retire_primary_runtime` disconnects ONLY primary RC sessions without
    /// disrupting surviving secondary org sessions in the shared `rc_sessions`
    /// registry.
    primary_rc_session_ids: Option<Arc<Mutex<std::collections::HashSet<meshharbor_id::ObjectId>>>>,
    /// P1.6 — frozen at daemon startup from the loaded `AgentConfig` (never
    /// re-read live from disk in `status()`), so a same-ID credential
    /// replacement written on disk by another process can never be reported as
    /// this old daemon's own generation.
    startup_config_generation: Option<String>,
    /// Live per-org HTTP registry (holding the daemon's in-memory `TokenSlot`
    /// for `"primary"`), so in-process token renewal updates `config_generation`
    /// in lockstep with disk while cross-process disk replacements remain
    /// distinguishable as stale.
    primary_http_registry: Option<crate::self_view::OrgHttpRegistry>,
    /// Unified Smart Mesh VPN runtime manager backing the `Vpn*` LocalAPI verbs.
    vpn: Option<Arc<crate::vpn::VpnRuntimeManager>>,
    /// Monotonic LocalAPI state-revision publisher backing `Request::SubscribeEvents`
    /// and `NodeStatus::revisions`.
    revisions_tx: Arc<watch::Sender<EventRevisions>>,
    /// Bounded admission controller for concurrent `SubscribeEvents` subscribers.
    event_admission: EventAdmission,
    /// Guards on-demand startup/teardown of the lightweight in-process event
    /// observer task (runs ONLY while >=1 subscriber is connected).
    observer_running: Arc<Mutex<bool>>,
    /// Dropped when `DaemonState` drops so any active event observer exits immediately.
    observer_stop: watch::Sender<bool>,
    /// MeshHarbor v7.18 (P1-5) — shared enrollment coordination gate between
    /// standby Guest auto-enrollment and LocalAPI enrollment mutations so Guest
    /// auto-enroll never cancels or races an in-flight user enrollment.
    enrollment_gate: Option<crate::guest_enroll::EnrollmentGate>,
}

/// FR-84 D3 — what the `RestartDaemon` verb needs from `run_cmd`: who
/// supervises this process, the internal-shutdown sender the auto-updater
/// already uses, when the process started, and where the last accepted
/// restart is recorded. `run_cmd` keeps a clone and reads
/// [`Self::accepted_exit_code`] back once the graceful shutdown is done.
///
/// The verb ARMS a restart (records it, answers `DaemonRestarting`); only
/// [`Self::commit`] — called by the LocalAPI connection loop once that
/// answer has been written — starts the shutdown, so a caller never loses its
/// connection before it knows the restart was accepted. A restart the daemon
/// decides itself (FR-96 P2b, [`Self::arm_from_within`]) has no answer to
/// write, and its caller commits at once.
#[derive(Clone)]
pub struct RestartHandle {
    inner: Arc<RestartInner>,
}

struct RestartInner {
    supervision: crate::supervision::Supervision,
    shutdown: watch::Sender<bool>,
    started: Instant,
    record_path: std::path::PathBuf,
    /// One decision at a time: two requests racing must not both pass the
    /// rate limit before either has recorded itself.
    decide: tokio::sync::Mutex<()>,
    /// The accepted restart's exit code — set once, when a restart is armed.
    accepted: std::sync::OnceLock<i32>,
    /// The shutdown has been started (idempotence for [`RestartHandle::commit`]).
    committed: AtomicBool,
}

/// If the connection loop never gets to [`RestartHandle::commit`] (its task
/// was torn down between the answer and the write), an accepted restart
/// still happens this long after it was armed. The answer is ~100 bytes into
/// a pipe buffer, so on the normal path the commit comes first by orders of
/// magnitude; this only makes "accepted ⇒ restarted" unconditional.
const RESTART_COMMIT_FALLBACK: Duration = Duration::from_secs(5);

impl RestartHandle {
    pub fn new(
        supervision: crate::supervision::Supervision,
        shutdown: watch::Sender<bool>,
        started: Instant,
        record_path: std::path::PathBuf,
    ) -> Self {
        Self {
            inner: Arc::new(RestartInner {
                supervision,
                shutdown,
                started,
                record_path,
                decide: tokio::sync::Mutex::new(()),
                accepted: std::sync::OnceLock::new(),
                committed: AtomicBool::new(false),
            }),
        }
    }

    /// The exit code of the restart this process accepted, if it accepted
    /// one. `run_cmd` leaves with it after the graceful shutdown.
    pub fn accepted_exit_code(&self) -> Option<i32> {
        self.inner.accepted.get().copied()
    }

    /// Arm a clean exit (code 0, no supervisor relaunch) — used when leaving
    /// the last temporary invitation signs the machine out.
    pub fn arm_clean_shutdown(&self) -> Result<(), i32> {
        self.inner.accepted.set(0)
    }

    /// Start the graceful shutdown of an ACCEPTED restart. Idempotent, and a
    /// no-op when nothing was accepted.
    pub fn commit(&self) {
        if self.inner.accepted.get().is_none() || self.inner.committed.swap(true, Ordering::SeqCst)
        {
            return;
        }
        tracing::info!(
            supervisor = self.inner.supervision.wire(),
            "restart: committed — starting the graceful shutdown"
        );
        let _ = self.inner.shutdown.send(true);
    }

    /// The daemon's shutdown signal, for work that must end with the daemon:
    /// an update hold (FR-90 P1h-2) stops waiting when the daemon stops.
    pub fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.inner.shutdown.subscribe()
    }

    /// Who supervises this process (FR-84 D3), decided once at startup.
    pub fn supervision(&self) -> crate::supervision::Supervision {
        self.inner.supervision
    }

    /// FR-96 P2b — arm a restart this daemon decided on ITSELF: its binary
    /// was replaced, and nothing it serves would be cut. The same gates as
    /// the LocalAPI verb, in the same order, through the same shared
    /// functions: a supervisor that will relaunch it, the persisted record
    /// that makes a restart loop impossible, and systemd's own read-back of
    /// the unit's policy. Two inputs differ, on purpose. `local_restart_enabled`
    /// is the owner's switch for restarts LOCAL CLIENTS ask for, and nobody is
    /// asking here. A recording is the caller's to weigh (its idle gate, and
    /// its ceiling).
    ///
    /// On `Ok` the restart is armed and recorded; the caller then
    /// [`Self::commit`]s it — there is no answer to write first.
    pub async fn arm_from_within(
        &self,
        reason: &str,
    ) -> Result<crate::supervision::RestartPlan, String> {
        use crate::supervision as sup;
        let reason = sup::sanitize_reason(reason);
        let inner = &self.inner;
        let _one_at_a_time = inner.decide.lock().await;
        let record_path = inner.record_path.clone();
        let last = match tokio::task::spawn_blocking(move || sup::read_last_request(&record_path))
            .await
        {
            Ok(Ok(last)) => last,
            Ok(Err(e)) => {
                return Err(format!(
                    "could not read the last restart's record ({e}) — that record is what keeps \
                     a restart loop impossible"
                ));
            }
            Err(e) => return Err(format!("restart record task: {e}")),
        };
        let now_ms = unix_now_ms();
        let plan = sup::decide_restart(&sup::RestartInputs {
            supervision: inner.supervision,
            enabled: true,
            last_request_ms: last,
            now_ms,
            uptime: inner.started.elapsed(),
            recording: false,
            already_accepted: inner.accepted.get().is_some(),
        })?;
        if let sup::Supervision::Systemd(unit) = inner.supervision {
            sup::confirm_systemd(unit, plan.exit_code).await?;
        }
        let record = sup::RestartRecord {
            at_ms: now_ms,
            pid: std::process::id(),
            supervisor: plan.supervisor.to_string(),
            reason: reason.clone(),
        };
        let record_path = inner.record_path.clone();
        match tokio::task::spawn_blocking(move || sup::write_record(&record_path, &record)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return Err(format!(
                    "could not record this restart ({e}) — that record is what keeps a restart \
                     loop impossible"
                ));
            }
            Err(e) => return Err(format!("restart record task: {e}")),
        }
        let _ = inner.accepted.set(plan.exit_code);
        tracing::info!(
            %reason,
            supervisor = plan.supervisor,
            exit_code = plan.exit_code,
            "restart decided by this daemon: armed"
        );
        Ok(plan)
    }
}

/// Wall-clock ms since the epoch — the restart record is compared across
/// process lifetimes, so it cannot be a monotonic clock.
fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Does this process run as root (unix) or LocalSystem (Windows)? This is what
/// `mh status` names beside the mode. Without it, the CLI printed
/// "service (SYSTEM)" for a per-user daemon too, because `mode` reads
/// `Service` for every full node, whatever account it runs as.
fn process_is_privileged() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` reads the caller's own credentials; it cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        crate::win_identity::process_is_local_system()
    }
}

/// Multi-org P1 — one enrollment's live handles, seeded by `run_cmd` and
/// read by `status()`. The `connected` flag is the SAME per-connection
/// `AtomicBool` the org's signaling guard flips; `terminal_error` is written
/// by the org supervisor when its loop stops permanently.
#[derive(Clone)]
pub struct OrgRuntime {
    pub label: String,
    pub server_url: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub primary: bool,
    pub enabled: bool,
    pub connected: Arc<AtomicBool>,
    pub terminal_error: Arc<Mutex<Option<String>>>,
    pub updates_ignored: Arc<std::sync::atomic::AtomicU32>,
    /// FR-49 — this enrollment's overlay participation (`OrgOverlayMode::wire`).
    ///
    /// A config-level decision rather than a live handle, so it needs no `Arc`;
    /// it is re-seeded whenever a row is, which is also when the config that
    /// decides it was last read.
    pub overlay_mode: &'static str,
    /// FR-103 — the enrollment's LIVE token slot (shared with its loop), so
    /// `OrgStatus.token_expires_at` moves the moment a renewal lands.
    pub token: crate::token_slot::TokenSlot,
    /// P1.8 — set to `true` ONLY after a live `ServerMsg::OverlayNetmap` has
    /// been received on the current control WS connection and applied by this
    /// enrollment's overlay runtime (reset on disconnect).
    pub live_netmap_applied: Arc<AtomicBool>,
}

/// Shared registry of [`OrgRuntime`] rows (primary first).
pub type OrgStatusRegistry = Arc<Mutex<Vec<OrgRuntime>>>;

struct PairingEnrollment {
    tenant_id: String,
    agent_id: String,
    http: crate::self_view::OrgHttp,
}

impl PairingEnrollment {
    fn same_enrollment(&self, other: &Self) -> bool {
        self.tenant_id == other.tenant_id
            && self.agent_id == other.agent_id
            && self.http.label == other.http.label
            && self.http.primary == other.http.primary
            && self.http.server_url == other.http.server_url
            && self.http.token.same_slot(&other.http.token)
    }
}

/// Multi-org — one SECONDARY org's live overlay view, labelled.
///
/// Each org runs its own [`OverlayRuntime`] publishing to its own `watch`
/// channel; before this registry the secondaries' receivers were dropped on
/// the floor (`main.rs`, `let (tx, _rx) = watch::channel(...)`), so `peers`
/// could only ever show the primary's mesh. Registered at boot for every
/// `[[orgs]]` entry and on a live `rc:agent.join_org`.
pub type OrgViewRegistry = Arc<Mutex<Vec<(String, watch::Receiver<OverlayView>)>>>;

/// Multi-org — per-secondary-org shutdown senders, keyed by org label.
pub type OrgStopRegistry = Arc<Mutex<std::collections::HashMap<String, watch::Sender<bool>>>>;

impl DaemonState {
    /// Build from the enrolled config identity + the live handles. `mode` is the
    /// kind of node (today's agent is always the full "be accessed" node →
    /// [`DaemonMode::Service`]; the reach-only user-mode daemon arrives with the
    /// binary unification at P3). The account it runs as is read here, not
    /// passed in: see [`process_is_privileged`].
    #[allow(clippy::too_many_arguments)] // a daemon-state constructor; grouping would obscure
    pub fn new(
        node_id: String,
        name: String,
        mode: DaemonMode,
        tenant_id: Option<String>,
        connected: Arc<AtomicBool>,
        overlay: watch::Receiver<OverlayView>,
        consent: crate::consent::ConsentBroker,
        pinger: Option<Arc<dyn NetstackPinger>>,
        tunnel_hub: crate::tunnel::client_mgr::TunnelClientHub,
        rtt_cache: RttCache,
    ) -> Self {
        Self {
            invite_cleanup: None,
            feature_transition: tokio::sync::Mutex::new(()),
            node_id: Mutex::new(node_id),
            name: Mutex::new(name),
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode,
            privileged: process_is_privileged(),
            tenant_id: Mutex::new(tenant_id),
            connected,
            overlay,
            overlay_view_tx: None,
            consent,
            rc_sessions: None,
            pinger,
            tunnel_hub,
            rtt_cache,
            routes: None,
            config_persist: None,
            orgs: None,
            org_views: None,
            org_stops: None,
            remote_config: None,
            self_view: None,
            ephemeral: false,
            guest_enrollment: false,
            #[cfg(feature = "recording")]
            recorder: None,
            restart: None,
            // Built once, in `run_cmd`, seconds into the process's life.
            started_at_ms: unix_now_ms(),
            keep_busy_worker: None,
            primary_retired: Arc::new(AtomicBool::new(false)),
            primary_retire: None,
            primary_rc_session_ids: None,
            startup_config_generation: None,
            primary_http_registry: None,
            vpn: None,
            revisions_tx: Arc::new(watch::channel(EventRevisions::default()).0),
            event_admission: EventAdmission::default(),
            observer_running: Arc::new(Mutex::new(false)),
            observer_stop: watch::channel(false).0,
            enrollment_gate: None,
        }
    }

    /// Override the concurrent `SubscribeEvents` subscriber cap (default: 8).
    pub fn with_invite_cleanup(mut self, wake: invite_cleanup::Wake) -> Self {
        self.invite_cleanup = Some(wake);
        self
    }

    pub fn with_event_admission(mut self, admission: EventAdmission) -> Self {
        self.event_admission = admission;
        self
    }

    /// Current monotonic [`EventRevisions`] snapshot.
    pub fn event_revisions(&self) -> EventRevisions {
        *self.revisions_tx.borrow()
    }

    /// Advance `status_rev` (signaling / overlay / device / peer / GPU-alert state).
    pub fn bump_status(&self) {
        self.revisions_tx.send_modify(|r| {
            r.status_rev = r.status_rev.wrapping_add(1);
        });
    }

    /// Advance `vpn_rev` (Smart Mesh VPN enabled / mode / exit / rule / group / template).
    pub fn bump_vpn(&self) {
        self.revisions_tx.send_modify(|r| {
            r.vpn_rev = r.vpn_rev.wrapping_add(1);
        });
    }

    /// Advance `sessions_rev` (remote-control / consent / recording / keep-busy state).
    pub fn bump_sessions(&self) {
        self.revisions_tx.send_modify(|r| {
            r.sessions_rev = r.sessions_rev.wrapping_add(1);
        });
    }

    /// Advance `config_rev` (config / account / enrollment / invitation / profile state).
    pub fn bump_config(&self) {
        self.revisions_tx.send_modify(|r| {
            r.config_rev = r.config_rev.wrapping_add(1);
        });
    }

    /// Advance `update_rev` (self-updater status / staging state).
    pub fn bump_update(&self) {
        self.revisions_tx.send_modify(|r| {
            r.update_rev = r.update_rev.wrapping_add(1);
        });
    }

    /// External notification hook aliases for modules mutating daemon state.
    pub fn notify_status(&self) {
        self.bump_status();
    }
    pub fn notify_vpn(&self) {
        self.bump_vpn();
    }
    pub fn notify_sessions(&self) {
        self.bump_sessions();
    }
    pub fn notify_config(&self) {
        self.bump_config();
    }
    pub fn notify_update(&self) {
        self.bump_update();
    }

    /// Returns `true` on a two-half macOS install where this unprivileged
    /// per-user daemon has no local overlay node and delegates its network/peer
    /// view to the separate root LaunchDaemon's person socket. In that mode,
    /// direct `SubscribeEvents` on this per-user half would miss root-half
    /// overlay transitions, so we advertise `supports_event_stream = false`
    /// and let desktop clients fall back cleanly.
    fn is_macos_delegated_mode(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            if self.privileged {
                return false;
            }
            // SAFETY: geteuid never fails.
            let euid = unsafe { libc::geteuid() };
            let own_has_ip = self.overlay.borrow().self_ip.is_some();
            crate::person_socket::network_view_wanted(own_has_ip.then_some("x"), euid)
                && tunnel_core::localapi::person_socket_path(euid).exists()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }

    /// Lazily spawn the lightweight in-process event observer when the first
    /// `SubscribeEvents` subscriber connects. Exits automatically as soon as
    /// all subscribers disconnect or `DaemonState` is dropped (zero overhead on
    /// headless daemons).
    fn ensure_event_observer_running(&self) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let mut running = self
            .observer_running
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if *running {
            return;
        }
        *running = true;
        drop(running);

        let mut ctx = EventObserverCtx {
            revisions_tx: Arc::downgrade(&self.revisions_tx),
            observer_running: self.observer_running.clone(),
            stop_rx: self.observer_stop.subscribe(),
            shutdown_rx: self.restart.as_ref().map(|r| r.shutdown_rx()),
            overlay_rx: self.overlay.clone(),
            connected: self.connected.clone(),
            primary_retired: self.primary_retired.clone(),
            orgs: self.orgs.clone(),
            org_views: self.org_views.clone(),
            rc_sessions: self.rc_sessions.clone(),
            keep_busy_worker: self.keep_busy_worker.clone(),
            consent_dir: self.consent.sentinel_dir().to_path_buf(),
            #[cfg(feature = "recording")]
            recorder: self.recorder.clone(),
            remote_config: self.remote_config.clone(),
            vpn: self.vpn.clone(),
            config_path: self.config_persist.as_ref().map(|(p, _)| p.clone()),
        };
        // P1-3-01 — capture ALL synchronous baselines BEFORE returning
        // `EventSubscription` so a state change arriving between initial
        // subscribe and the first poll of `run_event_observer` can never be
        // silently absorbed as the initial baseline.
        let baseline = ctx.capture_sync_baseline();
        tokio::spawn(run_event_observer(ctx, baseline));
    }

    /// Attach the unified Smart Mesh VPN runtime manager so the LocalAPI
    /// `VpnStatus` / `VpnApply` / `VpnSelectGroup` / `VpnProbe` verbs work.
    pub fn with_vpn(mut self, vpn: Arc<crate::vpn::VpnRuntimeManager>) -> Self {
        self.vpn = Some(vpn);
        self
    }

    /// Attach the overlay view sender so [`Self::retire_primary_runtime`] can
    /// reset `OverlayView` to `OverlayView::default()` (`self_ip: None`)
    /// immediately on transition to `Idle` or profile switch.
    pub fn with_overlay_view_tx(mut self, tx: watch::Sender<OverlayView>) -> Self {
        self.overlay_view_tx = Some(tx);
        self
    }

    fn current_node_id(&self) -> String {
        if self.is_primary_retired() {
            String::new()
        } else {
            self.node_id.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }
    }

    fn current_tenant_id(&self) -> Option<String> {
        if self.is_primary_retired() {
            None
        } else {
            self.tenant_id
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }
    }

    /// Share the primary retirement flag with `OrgCtx::with_retired` so
    /// mid-setup primary signaling/overlay bring-up aborts and drops its slot
    /// once retirement begins.
    pub fn with_primary_retired_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.primary_retired = flag;
        self
    }

    /// Share the set of primary-owned RC session IDs so retiring the primary
    /// disconnects ONLY primary RC sessions and leaves surviving secondary org
    /// RC sessions intact.
    pub fn with_primary_rc_session_ids(
        mut self,
        ids: Arc<Mutex<std::collections::HashSet<meshharbor_id::ObjectId>>>,
    ) -> Self {
        self.primary_rc_session_ids = Some(ids);
        self
    }

    /// Freeze this daemon process's own primary config generation at startup
    /// (P1.6) so `status()` never re-reads a newer replacement credential from
    /// disk as if it belonged to this running process.
    pub fn with_startup_config_generation(mut self, generation: Option<String>) -> Self {
        self.startup_config_generation = generation;
        self
    }

    /// Attach a dedicated primary-loop retirement trigger + drain receiver so
    /// retiring the primary enrollment (`SignOutPersonal` / final `LeaveInvite`)
    /// tears down the old primary signaling WS and overlay synchronously before
    /// returning the LocalAPI response, without aborting the LocalAPI listener
    /// or surviving secondary orgs.
    pub fn with_primary_retire(
        mut self,
        retire_tx: watch::Sender<bool>,
        drained_rx: watch::Receiver<bool>,
    ) -> Self {
        self.primary_retire = Some((retire_tx, drained_rx));
        self
    }

    /// FR-92 — answer the keep-busy verbs from the attached GUI worker of a
    /// supervised Mac. ⚠️ A root caller (`mh exec <mac> mh keep-busy
    /// off`) reaches THIS daemon, never the worker's per-user socket, and the
    /// daemon's own engine never runs there: before this, a root `off` stopped
    /// nothing and answered "off" while the worker kept moving the pointer
    /// (field, 0.4.126). With no worker attached, the verbs answer for this
    /// process as before.
    pub fn with_keep_busy_worker(mut self, host: crate::delegate::DelegateHost) -> Self {
        self.keep_busy_worker = Some(host);
        self
    }

    /// FR-92 — a keep-busy verb, answered by the engine that runs keep busy:
    /// a supervised Mac's attached worker, else this process's own.
    async fn keep_busy_answer(&self, off: bool) -> tunnel_core::localapi::KeepBusyInfo {
        if let Some(host) = &self.keep_busy_worker
            && let Some(info) = host
                .ask_worker_keep_busy(off, crate::delegate::KEEP_BUSY_ASK_WAIT)
                .await
        {
            return info;
        }
        crate::keep_busy::answer_local(off).await
    }

    /// FR-84 D3 — attach the restart verb's handle (see [`RestartHandle`]).
    /// The verb reads `local_restart_enabled` through [`Self::with_config_persist`]'s
    /// path, so both must be attached for it to accept anything.
    pub fn with_restart(mut self, restart: RestartHandle) -> Self {
        self.restart = Some(restart);
        self
    }

    /// FR-85 — attach the recorder's supervisor so the recording verbs are
    /// live.
    #[cfg(feature = "recording")]
    pub fn with_recorder(
        mut self,
        recorder: Arc<crate::recording::manager::RecordingManager>,
    ) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// FR-84 D5b — attach the per-org HTTP registry (server URL + agent
    /// token per enrollment, seeded next to the `OrgRuntime` rows) so the
    /// `Devices` / `Mesh` verbs can ask the org's server. Builder style like
    /// the rest, so `new()`'s call sites stay put.
    pub fn with_org_http(mut self, registry: crate::self_view::OrgHttpRegistry) -> Self {
        self.primary_http_registry = Some(registry.clone());
        self.self_view = Some(Arc::new(crate::self_view::SelfView::new(registry)));
        self
    }

    /// FR-51 P4 — stamp the primary enrollment's ephemeral nature (builder
    /// style like `with_config_persist`, so `new()`'s arg list stays put).
    pub fn with_ephemeral(mut self, ephemeral: bool) -> Self {
        self.ephemeral = ephemeral;
        self
    }

    /// MeshHarbor v7.18 — stamp whether the primary enrollment loaded at
    /// startup is an automatic Guest enrollment (`cfg.is_guest_only()`).
    pub fn with_guest_enrollment(mut self, guest_enrollment: bool) -> Self {
        self.guest_enrollment = guest_enrollment;
        self
    }

    /// MeshHarbor v7.18 (P1-5) — attach the shared standby enrollment gate so
    /// LocalAPI enrollment transitions serialize cleanly with background Guest
    /// auto-enrollment.
    pub fn with_enrollment_gate(mut self, gate: crate::guest_enroll::EnrollmentGate) -> Self {
        self.enrollment_gate = Some(gate);
        self
    }

    /// FR-27 — attach the live remote-control session registry, so a thin
    /// client can render "Being viewed by …" and offer a Disconnect. Absent
    /// (tests, and any daemon shape that never runs signalling) ⇒ an empty
    /// list and a `false` disconnect, which is the honest answer there.
    pub fn with_rc_sessions(mut self, sessions: crate::rc_sessions::RcSessionRegistry) -> Self {
        self.rc_sessions = Some(sessions);
        self
    }

    /// Attach the multi-org status registry so `NodeStatus.orgs` is live.
    /// Separate from `new` to keep the constructor's existing call sites
    /// (incl. tests) unchanged.
    pub fn with_orgs(mut self, orgs: OrgStatusRegistry) -> Self {
        self.orgs = Some(orgs);
        self
    }

    /// Multi-org — attach the per-secondary-org overlay views so `peers`
    /// reports EVERY org's mesh, not just the primary's. Absent (or empty) ⇒
    /// single-org behaviour, byte-identical.
    pub fn with_org_views(mut self, views: OrgViewRegistry) -> Self {
        self.org_views = Some(views);
        self
    }

    /// Attach per-secondary-org stop channels so signing out or switching
    /// profiles stops outgoing guest secondary signaling loops immediately.
    pub fn with_org_stops(mut self, stops: OrgStopRegistry) -> Self {
        self.org_stops = Some(stops);
        self
    }

    /// Attach the declared-route reconciler (P6) so the `Route*` verbs are
    /// live. Separate from `new` to keep the constructor's existing call
    /// sites (incl. tests) unchanged.
    pub fn with_routes(mut self, routes: crate::tunnel::route_reconciler::RouteReconciler) -> Self {
        self.routes = Some(routes);
        self
    }

    /// Attach the config write path + the daemon-wide write lock so the
    /// `SetDeviceName` verb can persist — the daemon writes ITS OWN config
    /// (profile-correct under SYSTEM, where an unelevated desktop app's direct
    /// file write is denied). Same load→mutate→save-under-lock discipline as
    /// the route reconciler (P6).
    pub fn with_config_persist(
        mut self,
        path: std::path::PathBuf,
        lock: crate::config::WriteLock,
    ) -> Self {
        let node_id = self.current_node_id();
        if self.startup_config_generation.is_none()
            && !node_id.is_empty()
            && let Some(disk_cfg) = crate::config::read_if_present(&path)
            && !disk_cfg.is_standby()
            && disk_cfg.agent_id == node_id
        {
            self.startup_config_generation = disk_cfg.primary_config_generation();
        }
        self.config_persist = Some((path, lock));
        self
    }

    /// Attach the daemon's live gate-4 flags so a `ConfigSet` through this
    /// LocalAPI takes effect at the same moment a SERVER push would.
    ///
    /// Without it, `exec_enabled` had an inversion: a pushed change was live
    /// immediately while the owner's own edit sat in the file until the daemon
    /// restarted. Gate 4 is the refusal that belongs to whoever holds the
    /// machine; it cannot be the slower of the two.
    pub fn with_remote_config(
        mut self,
        remote_config: crate::remote_config::RemoteConfigServices,
    ) -> Self {
        self.remote_config = Some(remote_config);
        self
    }

    fn temporary_markers(
        &self,
    ) -> std::collections::BTreeMap<String, meshharbor_node_core::device_invite::TemporaryInfo>
    {
        self.config_persist
            .as_ref()
            .map(|(path, _)| meshharbor_node_core::device_invite::read_markers(path))
            .unwrap_or_default()
    }

    fn is_enrollment_temporary(
        markers: &std::collections::BTreeMap<
            String,
            meshharbor_node_core::device_invite::TemporaryInfo,
        >,
        agent_id: &str,
        is_primary: bool,
    ) -> bool {
        (!agent_id.is_empty() && markers.contains_key(agent_id))
            || (is_primary
                && markers.contains_key(meshharbor_node_core::device_invite::PRIMARY_KEY))
    }

    fn is_primary_label(org: &str) -> bool {
        let label = org.trim();
        label.is_empty() || label.eq_ignore_ascii_case(crate::config::PRIMARY_ORG_LABEL)
    }

    fn resolved_org_label(org: &str) -> String {
        let label = org.trim();
        if label.is_empty() || label.eq_ignore_ascii_case(crate::config::PRIMARY_ORG_LABEL) {
            crate::config::PRIMARY_ORG_LABEL.to_string()
        } else {
            label.to_string()
        }
    }

    fn is_org_label_temporary(&self, org: &str) -> bool {
        let markers = self.temporary_markers();
        if markers.is_empty() {
            return false;
        }
        let label = org.trim();
        let is_primary =
            label.is_empty() || label.eq_ignore_ascii_case(crate::config::PRIMARY_ORG_LABEL);
        if is_primary {
            let nid = self.current_node_id();
            return Self::is_enrollment_temporary(&markers, &nid, true);
        }
        let Some(rows) = self.orgs.as_ref().and_then(|o| o.lock().ok()) else {
            return false;
        };
        rows.iter()
            .find(|r| r.label == label)
            .is_some_and(|r| Self::is_enrollment_temporary(&markers, &r.agent_id, r.primary))
    }

    /// Defense-in-depth self-only DevicesPage for temporary invitations /
    /// ReceiveOnly Guest containment: never exposes any peer device, overlay
    /// IP, or org name, and honors `query.access` before pagination.
    fn temporary_devices_page(
        &self,
        org: &str,
        query: &tunnel_core::localapi::DevicesQuery,
    ) -> tunnel_core::localapi::DevicesPage {
        use tunnel_core::localapi::{DeviceRowLite, DevicesPage};

        let label = org.trim();
        let is_primary =
            label.is_empty() || label.eq_ignore_ascii_case(crate::config::PRIMARY_ORG_LABEL);
        let self_is_guest = is_primary && self.is_guest_only();
        let self_is_invited = !self_is_guest && self.is_org_label_temporary(org);
        let view = if is_primary {
            self.overlay.borrow().clone()
        } else {
            self.org_views
                .as_ref()
                .and_then(|v| v.lock().ok())
                .and_then(|v| {
                    v.iter()
                        .find(|(l, _)| l == label)
                        .map(|(_, rx)| rx.borrow().clone())
                })
                .unwrap_or_default()
        };
        let self_name = self.name.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let self_id = if is_primary {
            self.current_node_id()
        } else {
            self.orgs
                .as_ref()
                .and_then(|o| o.lock().ok())
                .and_then(|rows| {
                    rows.iter()
                        .find(|r| r.label == label)
                        .map(|r| r.agent_id.clone())
                })
                .unwrap_or_default()
        };
        let needle = query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let matches = needle.as_deref().is_none_or(|n| {
            self_name.to_ascii_lowercase().contains(n)
                || self_id.to_ascii_lowercase().contains(n)
                || view
                    .self_ip
                    .as_deref()
                    .is_some_and(|ip| ip.to_ascii_lowercase().contains(n))
        });
        let access = query
            .access
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        // Mirror server-side ReceiveOnly / Guest access filtering:
        // - `guest`: 0 items (a Guest or invited caller never lists Guest rows)
        // - `invited`: keep only for temporary-invited callers (not Guest)
        // - `owned`: 0 items (neither invited nor Guest is owned)
        // - `ephemeral`: keep only if this enrollment is ephemeral
        // - `None`: keep the self row as before
        let matches_access = match access.as_deref() {
            None => true,
            Some("guest") => false,
            Some("invited") => self_is_invited,
            Some("owned") => false,
            Some("ephemeral") => self.ephemeral,
            Some(_) => false,
        };
        let rows = if matches && matches_access && !self_id.is_empty() {
            vec![DeviceRowLite {
                kind: "agent".into(),
                id: self_id,
                name: self_name,
                display_name: None,
                os: std::env::consts::OS.to_string(),
                version: self.version.clone(),
                presence: if self.connected.load(Ordering::Relaxed) {
                    "online".into()
                } else {
                    "offline".into()
                },
                is_online: self.connected.load(Ordering::Relaxed),
                last_seen_at: String::new(),
                overlay_ip: view.self_ip,
                overlay_node_id: None,
                magic_dns_name: None,
                magic_dns_fqdn: None,
                tags: Vec::new(),
                reachable: true,
                ephemeral: self.ephemeral,
                is_guest: self_is_guest,
                is_self: true,
                ..Default::default()
            }]
        } else {
            Vec::new()
        };
        let total = rows.len() as u64;
        let per_page = if query.per_page == 0 {
            50
        } else {
            query.per_page.clamp(1, 100)
        };
        let page = query.page.max(1);
        let total_pages = if total == 0 {
            1
        } else {
            total.div_ceil(per_page)
        };
        let start = ((page - 1) * per_page) as usize;
        let items: Vec<DeviceRowLite> = rows
            .into_iter()
            .skip(start)
            .take(per_page as usize)
            .collect();
        DevicesPage {
            org: Self::resolved_org_label(org),
            items,
            total,
            page,
            per_page,
            total_pages,
            overlay: "ok".into(),
            acl_mode: "unknown".into(),
            self_node_id: None,
            org_name: None,
            facets: None,
            superadmin_device: false,
        }
    }

    /// Filter a synthesized offline `DeviceRowLite` by `query.access` matching
    /// server Scheme A semantics:
    /// - `None`: exclude non-self Guest rows (default view)
    /// - `"guest"`: match ONLY `is_guest`
    /// - `"owned"`: exclude `is_guest`, `ephemeral`, and `invite`
    /// - `"invited"`: match `invite.is_some()`
    /// - `"ephemeral"`: match `ephemeral`
    fn offline_row_matches_access(
        row: &tunnel_core::localapi::DeviceRowLite,
        access: Option<&str>,
    ) -> bool {
        match access {
            None => !row.is_guest || row.is_self,
            Some("guest") => row.is_guest,
            Some("owned") => !row.is_guest && !row.ephemeral && row.invite.is_none(),
            Some("invited") => row.invite.is_some(),
            Some("ephemeral") => row.ephemeral,
            Some(_) => false,
        }
    }

    /// FR-139 — resolve `(connected, tenant_id, agent_id)` for a requested org
    /// label (`""` / `"primary"` → primary enrollment; otherwise an enabled
    /// secondary enrollment in `self.orgs`). Returns `None` for unknown or
    /// disabled orgs so `SelfView` reports `unknown_org` / `org_disabled` unchanged.
    fn org_connection_and_identity(&self, org: &str) -> Option<(bool, String, String)> {
        let label = org.trim();
        let is_primary =
            label.is_empty() || label.eq_ignore_ascii_case(crate::config::PRIMARY_ORG_LABEL);
        if is_primary {
            let tid = self.current_tenant_id()?;
            return Some((
                self.connected.load(Ordering::Relaxed),
                tid,
                self.current_node_id(),
            ));
        }
        let rows = self.orgs.as_ref()?.lock().ok()?;
        let row = rows.iter().find(|r| r.label == label && r.enabled)?;
        if row.tenant_id.is_empty() {
            return None;
        }
        Some((
            row.connected.load(Ordering::Relaxed),
            row.tenant_id.clone(),
            row.agent_id.clone(),
        ))
    }

    /// Pair only an exact local identity. A live join replaces the status and
    /// HTTP rows separately, so check that both point to the same token slot.
    fn pairing_enrollment(&self, tenant: Option<&str>) -> Result<PairingEnrollment, Response> {
        if self.is_receive_only() {
            return Err(tunnel_core::localapi::receive_only_refused());
        }
        if self.is_primary_retired() {
            return Err(Self::primary_retired_error());
        }
        let unavailable = || Response::Error {
            message: "grant pairing requires a unique, active local enrollment for this tenant"
                .into(),
        };
        if tenant.is_some_and(|id| id.trim().is_empty() || id != id.trim()) {
            return Err(unavailable());
        }
        let registered = if let Some(registry) = &self.orgs {
            let rows = registry.lock().map_err(|_| unavailable())?;
            let mut matches = rows
                .iter()
                .filter(|r| tenant.map_or(r.primary, |id| r.tenant_id == id));
            let row = matches.next().ok_or_else(unavailable)?;
            if matches.next().is_some()
                || !row.enabled
                || row
                    .terminal_error
                    .lock()
                    .map_err(|_| unavailable())?
                    .is_some()
            {
                return Err(unavailable());
            }
            Some(row.clone())
        } else if tenant.is_none() {
            None
        } else {
            return Err(unavailable());
        };
        let label = registered
            .as_ref()
            .map_or(crate::config::PRIMARY_ORG_LABEL, |r| r.label.as_str());
        let (_, tenant_id, agent_id) = self
            .org_connection_and_identity(label)
            .ok_or_else(unavailable)?;
        let http = self
            .self_view
            .as_ref()
            .ok_or_else(unavailable)?
            .resolve(label)
            .map_err(|_| unavailable())?;
        if agent_id.is_empty()
            || tenant_id.is_empty()
            || http.primary != Self::is_primary_label(label)
            || http.label != label
            || registered.as_ref().is_some_and(|row| {
                row.primary != http.primary
                    || row.server_url != http.server_url
                    || row.agent_id != agent_id
                    || row.tenant_id != tenant_id
                    || !row.token.same_slot(&http.token)
            })
        {
            return Err(unavailable());
        }
        if Self::is_enrollment_temporary(&self.temporary_markers(), &agent_id, http.primary) {
            return Err(Response::Error {
                message: "grant pairing is unavailable for a temporary guest enrollment".into(),
            });
        }
        if http.primary && self.guest_enrollment {
            return Err(Response::Error {
                message: "grant pairing is unavailable for a guest enrollment".into(),
            });
        }
        Ok(PairingEnrollment {
            tenant_id,
            agent_id,
            http,
        })
    }

    /// FR-139 — synthesize a [`tunnel_core::localapi::DevicesPage`] while the
    /// org's coordination server is unreachable, combining the live direct
    /// overlay view with authenticated `p2pctl::query_device_info` probes
    /// (bounded to 800 ms so `mh rdp`'s 1500 ms resolver never times out).
    async fn synthesize_offline_devices_page(
        &self,
        org: &str,
        query: &tunnel_core::localapi::DevicesQuery,
    ) -> Option<tunnel_core::localapi::DevicesPage> {
        use std::net::Ipv4Addr;
        use tunnel_core::localapi::{DeviceRowLite, DevicesPage};

        let (_connected, tenant_id, agent_id) = self.org_connection_and_identity(org)?;
        let org_key = crate::config::AgentConfig::runtime_org_key(&tenant_id, &agent_id);
        let label = org.trim();
        let is_primary =
            label.is_empty() || label.eq_ignore_ascii_case(crate::config::PRIMARY_ORG_LABEL);
        let self_is_guest = is_primary && self.is_guest_only();
        let is_temporary = self.is_org_label_temporary(org);
        let view = if is_primary {
            self.overlay.borrow().clone()
        } else {
            let views = self.org_views.as_ref()?.lock().ok()?;
            views.iter().find(|(l, _)| l == label)?.1.borrow().clone()
        };

        let direct_peers: Vec<PeerInfo> = if is_temporary || self_is_guest {
            Vec::new()
        } else {
            view.peers
                .into_iter()
                .filter(|p| p.connection == ConnectionType::Direct)
                .collect()
        };
        if direct_peers.is_empty() && view.self_ip.is_none() {
            return None;
        }

        let needle = query
            .q
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        let matches_query = |name: &str, id: &str, ip: Option<&str>| -> bool {
            let Some(ref n) = needle else {
                return true;
            };
            name.to_ascii_lowercase().contains(n)
                || id.to_ascii_lowercase().contains(n)
                || ip.is_some_and(|addr| addr.to_ascii_lowercase().contains(n))
        };

        let mut rows: Vec<DeviceRowLite> = Vec::new();
        let primary_name = self.name.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (self_id, self_name) = if is_primary {
            (self.current_node_id(), primary_name)
        } else {
            let sec_id = if !agent_id.is_empty() {
                agent_id.clone()
            } else {
                tenant_id.clone()
            };
            let sec_name = crate::p2pctl::tenant_self_name(&org_key).unwrap_or(primary_name);
            (sec_id, sec_name)
        };
        if matches_query(&self_name, &self_id, view.self_ip.as_deref()) {
            rows.push(DeviceRowLite {
                kind: "agent".into(),
                id: self_id,
                name: self_name,
                display_name: None,
                os: std::env::consts::OS.to_string(),
                version: self.version.clone(),
                presence: "offline".into(),
                is_online: false,
                last_seen_at: String::new(),
                overlay_ip: view.self_ip.clone(),
                overlay_node_id: None,
                magic_dns_name: None,
                magic_dns_fqdn: None,
                tags: Vec::new(),
                reachable: true,
                ephemeral: self.ephemeral,
                is_guest: self_is_guest,
                is_self: true,
                ..Default::default()
            });
        }

        // Filter direct peers by `query.q` BEFORE probing p2pctl so targeted
        // lookups (like `mh rdp` passing `q = dial_ip`) probe only 1 peer.
        let matching_peers: Vec<PeerInfo> = direct_peers
            .into_iter()
            .filter(|p| {
                let id_for_match = p.agent_id.as_deref().unwrap_or(&p.node_id);
                matches_query(&p.name, id_for_match, p.overlay_ip.as_deref())
                    || matches_query(&p.name, &p.node_id, p.overlay_ip.as_deref())
            })
            .collect();

        // Concurrently probe up to 8 matching peers with an 800 ms total cap.
        let probe_targets: Vec<Ipv4Addr> = matching_peers
            .iter()
            .filter_map(|p| p.overlay_ip.as_deref()?.parse::<Ipv4Addr>().ok())
            .take(8)
            .collect();
        let mut probed: HashMap<Ipv4Addr, meshharbor_remote_control::p2pctl::P2pDeviceInfo> =
            HashMap::new();
        if !probe_targets.is_empty() {
            let futs = probe_targets.into_iter().map(|ip| {
                let key = org_key.clone();
                async move {
                    let info = tokio::time::timeout(
                        Duration::from_millis(800),
                        crate::p2pctl::query_device_info(&key, ip, Duration::from_millis(750)),
                    )
                    .await
                    .ok()
                    .flatten();
                    (ip, info)
                }
            });
            for (ip, info) in futures::future::join_all(futs).await {
                if let Some(info) = info {
                    probed.insert(ip, info);
                }
            }
        }

        for p in matching_peers {
            let info = p
                .overlay_ip
                .as_deref()
                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                .and_then(|ip| probed.get(&ip));
            let id = p.agent_id.clone().unwrap_or_else(|| p.node_id.clone());
            rows.push(DeviceRowLite {
                kind: "agent".into(),
                id,
                name: p.name.clone(),
                display_name: None,
                os: info.map(|i| i.os.clone()).unwrap_or_default(),
                version: info.map(|i| i.version.clone()).unwrap_or_default(),
                presence: "online".into(),
                is_online: true,
                last_seen_at: String::new(),
                overlay_ip: p.overlay_ip.clone(),
                overlay_node_id: Some(p.node_id.clone()),
                magic_dns_name: None,
                magic_dns_fqdn: None,
                tags: Vec::new(),
                reachable: true,
                ephemeral: false,
                is_guest: false,
                is_self: false,
                ..Default::default()
            });
        }

        let access = query
            .access
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);
        rows.retain(|r| Self::offline_row_matches_access(r, access.as_deref()));

        let total = rows.len() as u64;
        let per_page = if query.per_page == 0 {
            50
        } else {
            query.per_page.clamp(1, 100)
        };
        let page = query.page.max(1);
        let total_pages = if total == 0 {
            1
        } else {
            total.div_ceil(per_page)
        };
        let start = ((page - 1) * per_page) as usize;
        let items: Vec<DeviceRowLite> = rows
            .into_iter()
            .skip(start)
            .take(per_page as usize)
            .collect();
        let org_out = if is_primary {
            crate::config::PRIMARY_ORG_LABEL.to_string()
        } else {
            label.to_string()
        };
        Some(DevicesPage {
            org: org_out,
            items,
            total,
            page,
            per_page,
            total_pages,
            overlay: "ok".into(),
            acl_mode: crate::p2pctl::tenant_acl_mode(&org_key).unwrap_or_else(|| "unknown".into()),
            self_node_id: None,
            org_name: None,
            facets: None,
            superadmin_device: false,
        })
    }

    /// Resolve a `ping` target — a literal overlay IP (either family) or a peer
    /// **name** — against the live mesh view. Mirrors the netstack SOCKS
    /// front's resolver (bare label / first DNS label), but reads the view
    /// `DaemonState` holds. A name resolves to the peer's IPv4 by default, or
    /// its *derived* overlay IPv6 (published by the runtime) with `prefer_v6`;
    /// a literal is used as-is (an unroutable v6 fails cleanly at the send).
    fn is_permitted_ping_ip(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        if tunnel_core::overlay_footprint::is_overlay_addr(
            &tunnel_core::overlay_footprint::v4_nets(),
            canonical,
        ) {
            return true;
        }
        if matches!(
            canonical,
            IpAddr::V4(v4) if v4.octets()[0] == 100 && (v4.octets()[1] & 0xC0) == 64
        ) {
            return true;
        }
        let s = canonical.to_string();
        self.overlay.borrow().peers.iter().any(|p| {
            p.overlay_ip.as_deref() == Some(s.as_str())
                || p.overlay_ip6.as_deref() == Some(s.as_str())
        })
    }

    fn resolve_overlay(&self, target: &str, prefer_v6: bool) -> Option<IpAddr> {
        if let Ok(ip) = target.parse::<IpAddr>() {
            return self.is_permitted_ping_ip(ip).then_some(ip.to_canonical());
        }
        let tl = target.to_ascii_lowercase();
        let bare = tl.split('.').next().unwrap_or(&tl).to_string();
        self.overlay.borrow().peers.iter().find_map(|p| {
            let n = p.name.to_ascii_lowercase();
            if !p.name.is_empty() && (n == tl || n == bare) {
                let v4 = p.overlay_ip.as_deref();
                let pick = if prefer_v6 {
                    // Fall back to v4 if no published v6 (shouldn't happen —
                    // the runtime derives one whenever the v4 exists).
                    p.overlay_ip6.as_deref().or(v4)
                } else {
                    v4
                };
                pick.and_then(|s| s.parse::<IpAddr>().ok())
            } else {
                None
            }
        })
    }

    fn is_primary_retired(&self) -> bool {
        self.primary_retired.load(Ordering::SeqCst)
    }

    fn primary_retired_error() -> Response {
        Response::Error {
            message: "signed out — daemon reload pending".into(),
        }
    }

    fn is_org_primary(&self, org: &str) -> bool {
        if Self::is_primary_label(org) {
            return true;
        }
        let label = org.trim();
        self.orgs
            .as_ref()
            .and_then(|o| o.lock().ok())
            .is_some_and(|rows| rows.iter().any(|r| r.primary && r.label == label))
    }

    /// Whether this daemon has any enabled surviving secondary organizations.
    fn has_surviving_secondary_orgs(&self) -> bool {
        self.orgs
            .as_ref()
            .and_then(|o| o.lock().ok())
            .is_some_and(|rows| rows.iter().any(|r| !r.primary && r.enabled))
    }

    /// Secondary org labels (for fallback RC session scoping when
    /// `primary_rc_session_ids` was not explicitly attached).
    fn secondary_org_labels(&self) -> Vec<String> {
        self.orgs
            .as_ref()
            .and_then(|o| o.lock().ok())
            .map(|rows| {
                rows.iter()
                    .filter(|r| !r.primary)
                    .map(|r| r.label.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Fence & retire secondary org loops, status/HTTP/view registries, RC
    /// sessions, and overlay slots. When `only_temporary` is `true`, only
    /// guest/temporary secondary enrollments (present in `temporary.json`) are
    /// retired while permanent secondary enrollments stay untouched.
    fn retire_secondary_orgs(&self, only_temporary: bool) {
        let markers = if only_temporary {
            self.temporary_markers()
        } else {
            std::collections::BTreeMap::new()
        };
        let mut retired_labels: Vec<String> = Vec::new();
        let mut retired_sec_keys: Vec<String> = Vec::new();
        let mut retired_agent_ids: Vec<String> = Vec::new();

        if let Some(orgs) = self.orgs.as_ref()
            && let Ok(mut rows) = orgs.lock()
        {
            for row in rows.iter() {
                if row.primary {
                    continue;
                }
                if only_temporary && !markers.contains_key(&row.agent_id) {
                    continue;
                }
                row.connected.store(false, Ordering::SeqCst);
                row.live_netmap_applied.store(false, Ordering::SeqCst);
                retired_labels.push(row.label.clone());
                if !row.agent_id.is_empty() {
                    retired_agent_ids.push(row.agent_id.clone());
                }
                let key = crate::config::AgentConfig::runtime_org_key(
                    &row.tenant_id,
                    &row.agent_id,
                );
                if !key.is_empty() {
                    retired_sec_keys.push(key);
                }
            }
            if !only_temporary {
                rows.clear();
            } else if !retired_labels.is_empty() {
                rows.retain(|r| r.primary || !retired_labels.iter().any(|l| l == &r.label));
            }
        }

        if let Some(http_reg) = self.primary_http_registry.as_ref()
            && let Ok(mut rows) = http_reg.lock()
        {
            if !only_temporary {
                rows.clear();
            } else if !retired_labels.is_empty() {
                rows.retain(|r| r.primary || !retired_labels.iter().any(|l| l == &r.label));
            }
        }

        if let Some(views) = self.org_views.as_ref()
            && let Ok(mut rows) = views.lock()
        {
            if !only_temporary {
                rows.clear();
            } else if !retired_labels.is_empty() {
                rows.retain(|(l, _)| !retired_labels.iter().any(|rl| rl == l));
            }
        }

        if let Some(stops) = self.org_stops.as_ref()
            && let Ok(mut map) = stops.lock()
        {
            if !only_temporary {
                for (_, tx) in map.drain() {
                    let _ = tx.send(true);
                }
            } else {
                for label in &retired_labels {
                    if let Some(tx) = map.remove(label) {
                        let _ = tx.send(true);
                    }
                }
            }
        }

        if let Some(reg) = self.rc_sessions.as_ref() {
            for s in reg.list() {
                if (!only_temporary || retired_labels.iter().any(|l| l == &s.org))
                    && let Ok(oid) = meshharbor_id::ObjectId::parse_str(&s.session_id)
                {
                    let _ = reg.disconnect(&oid);
                }
            }
        }

        for aid in &retired_agent_ids {
            crate::exec_service::invalidate_anchor_if_matching(aid);
        }

        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        for key in &retired_sec_keys {
            crate::overlay::drop_runtime_slot(key);
            crate::overlay::release_org(key);
        }
        let _ = &retired_sec_keys;
    }

    /// Stop admitting work on the retiring primary enrollment and drain active
    /// primary signaling, overlay, SSH, exec, RC, and tunnel sessions BEFORE
    /// acknowledging sign-out / retirement. Even if daemon reload stalls or is
    /// caller-driven (Windows Scheduled Task), the retired primary cannot
    /// authorize or execute any further work, while surviving secondary org RC
    /// sessions remain isolated and untouched.
    ///
    /// Returns `Ok(())` only when both primary signaling and SSH/exec drains
    /// confirmed completion without timeout or error.
    async fn retire_primary_runtime(&self) -> Result<(), String> {
        let prev_nid = self.node_id.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let prev_tid = self.tenant_id.lock().unwrap_or_else(|e| e.into_inner()).clone();

        self.primary_retired.store(true, Ordering::SeqCst);
        self.connected.store(false, Ordering::SeqCst);
        // Immediately advance local account_epoch to terminate active binary session
        // streams and abort in-flight handoffs on sign-out, account switch, or
        // credential revocation (`P1 #8`).
        if let Some(hub) = crate::local_http_api::primary_hub() {
            hub.on_account_transition("", "retire_primary_runtime");
            let remaining_staging = hub.clipboard.clear_on_logout().await;
            if remaining_staging > 0 {
                tracing::warn!(
                    remaining_staging,
                    "clipboard-sync: logout cleanup left pending staging paths under background reaper"
                );
            }
        }
        if let Some(orgs) = self.orgs.as_ref()
            && let Ok(rows) = orgs.lock()
        {
            for row in rows.iter() {
                if row.primary {
                    row.connected.store(false, Ordering::SeqCst);
                    row.live_netmap_applied.store(false, Ordering::SeqCst);
                }
            }
        }

        // Drop any already-installed primary overlay runtime slot + release the
        // per-org TUN / netstack surface immediately so no traffic can traverse
        // it while drain proceeds; we release again after signaling finishes
        // draining to close any mid-setup race.
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        if let Some(tid) = prev_tid.as_deref() {
            let org_key = crate::config::AgentConfig::runtime_org_key(tid, &prev_nid);
            if !org_key.is_empty() {
                crate::overlay::drop_runtime_slot(&org_key);
                crate::overlay::release_org(&org_key);
            }
        }

        let mut drain_errors: Vec<String> = Vec::new();

        // Trigger the primary signaling loop's dedicated retirement channel and
        // wait for it to close/abort its WS, overlay runtime, and SinkGuard.
        if let Some((retire_tx, drained_rx)) = self.primary_retire.as_ref() {
            let _ = retire_tx.send(true);
            let mut rx = drained_rx.clone();
            // Allow 2s signaling abort + 6s KWG fast-lane teardown + 1s slack.
            let sig_wait = tokio::time::timeout(Duration::from_secs(9), async {
                while !*rx.borrow() {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
                *rx.borrow()
            })
            .await;
            match sig_wait {
                Ok(true) => {}
                Ok(false) => {
                    tracing::warn!("retire_primary_runtime: primary drain channel closed before confirming drain");
                    drain_errors.push("primary signaling loop closed before confirming drain".into());
                }
                Err(_) => {
                    tracing::warn!("retire_primary_runtime: timed out waiting for primary signaling drain");
                    drain_errors.push("timed out waiting for primary signaling loop to drain".into());
                }
            }
        }

        // Proactively close active SSH and exec sessions and verify completion.
        let native_wait = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                crate::ssh::close_all_and_wait(),
                crate::exec::shared().close_all_and_wait()
            )
        })
        .await;
        let native_clean = match native_wait {
            Ok((Ok(()), Ok(()))) => true,
            Ok((ssh_res, exec_res)) => {
                if let Err(e) = ssh_res {
                    tracing::warn!(error = %e, "retire_primary_runtime: SSH drain failed");
                    drain_errors.push(format!("SSH drain failed: {e}"));
                }
                if let Err(e) = exec_res {
                    tracing::warn!(error = %e, "retire_primary_runtime: exec drain failed");
                    drain_errors.push(format!("exec drain failed: {e}"));
                }
                false
            }
            Err(_) => {
                tracing::warn!("retire_primary_runtime: timed out waiting for SSH/exec drain");
                drain_errors.push("timed out waiting for SSH/exec sessions to drain".into());
                false
            }
        };
        // If surviving secondary orgs remain (e.g. State D -> State B with
        // caller-driven reload), reopen process-wide SSH/exec admission once
        // the primary signaling loop is stopped so surviving secondary orgs are
        // not frozen while waiting for restart.
        if native_clean && self.has_surviving_secondary_orgs() {
            let _ = crate::ssh::resume_after_close();
            let _ = crate::exec::shared().resume_after_close();
        }

        // Disconnect ONLY primary remote-control sessions; surviving secondary
        // org RC sessions in the shared registry MUST remain untouched (P1.1).
        if let Some(reg) = self.rc_sessions.as_ref() {
            if let Some(primary_ids) = self.primary_rc_session_ids.as_ref() {
                let ids: Vec<meshharbor_id::ObjectId> = primary_ids
                    .lock()
                    .map(|set| set.iter().copied().collect())
                    .unwrap_or_default();
                for oid in ids {
                    let _ = reg.disconnect(&oid);
                }
            } else {
                let secondary_labels = self.secondary_org_labels();
                for s in reg.list() {
                    if !secondary_labels.is_empty()
                        && !s.org.is_empty()
                        && secondary_labels.iter().any(|l| l == &s.org)
                    {
                        continue;
                    }
                    if let Ok(oid) = meshharbor_id::ObjectId::parse_str(&s.session_id) {
                        let _ = reg.disconnect(&oid);
                    }
                }
            }
        }
        if let Some(worker) = self.keep_busy_worker.as_ref() {
            for s in worker.worker_sessions() {
                let _ = worker.disconnect_worker_session(&s.session_id);
            }
        }

        // Kill all active primary tunnel flows.
        for flow in self.tunnel_hub.flows_snapshot() {
            let _ = self.tunnel_hub.kill_flow(&flow.id);
        }

        // Drop & release the primary overlay runtime again after signaling has
        // drained/aborted so no mid-setup task could leave a slot/TUN/netstack behind.
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        if let Some(tid) = prev_tid.as_deref() {
            let org_key = crate::config::AgentConfig::runtime_org_key(tid, &prev_nid);
            if !org_key.is_empty() {
                crate::overlay::drop_runtime_slot(&org_key);
                crate::overlay::release_org(&org_key);
            }
        }

        // Reset published overlay view + in-memory identity + attention state
        // so Idle immediately reports zero overlay IP, zero node_id, and zero
        // server connection even before process restart completes.
        if let Some(tx) = self.overlay_view_tx.as_ref() {
            let _ = tx.send(OverlayView::default());
        }
        *self.node_id.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
        *self.tenant_id.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some((path, _)) = self.config_persist.as_ref()
            && let Some(dir) = path.parent()
        {
            let _ = std::fs::remove_file(dir.join(meshharbor_node_core::notify::ATTENTION_FILENAME));
        }
        crate::notify::clear_attention();
        self.bump_status();
        self.bump_config();
        self.bump_sessions();

        if drain_errors.is_empty() {
            let _ = (&prev_nid, &prev_tid);
            Ok(())
        } else {
            let _ = (&prev_nid, &prev_tid);
            Err(drain_errors.join("; "))
        }
    }

    /// Whether `edit_invite_features` must defer the server `acknowledge_features`
    /// call until a replacement daemon reloads and confirms `AccessReady`.
    ///
    /// Invariant (P1 #8): Whenever an overlay runtime is active/configured for
    /// this enrollment OR the edit changes any non-SSH/exec capability (such as
    /// `network`, `desktop_view`, `desktop_control`, `clipboard`, or
    /// `files`, or legacy `None` features), the OLD daemon MUST NOT send
    /// `acknowledge_features` before the replacement daemon confirms
    /// `AccessReady`. Only when NO overlay runtime is active for the target
    /// enrollment AND only SSH/exec changed (already closed synchronously via
    /// `close_all_and_wait` + `exec_service::close_access`) may the daemon ACK
    /// in-process without a reload.
    fn feature_edit_requires_reload(
        &self,
        agent_id: &str,
        primary: bool,
        current: Option<&meshharbor_remote_control::models::DeviceAccessFeatures>,
        selected: &meshharbor_remote_control::models::DeviceAccessFeatures,
    ) -> bool {
        // 1. If the target enrollment has an active or configured overlay runtime,
        //    always reload and wait for `AccessReady` before ACKing.
        if primary && self.overlay.borrow().self_ip.is_some() {
            return true;
        }
        if let Some(orgs) = self.orgs.as_ref()
            && let Ok(rows) = orgs.lock()
            && let Some(row) = rows.iter().find(|r| r.agent_id == agent_id)
        {
            let overlay_configured = cfg!(any(feature = "overlay-l3", feature = "overlay-netstack"))
                && row.enabled
                && row.overlay_mode != "off";
            if overlay_configured {
                return true;
            }
            if !row.primary
                && self
                    .org_views
                    .as_ref()
                    .and_then(|v| v.lock().ok())
                    .is_some_and(|views| {
                        views
                            .iter()
                            .find(|(l, _)| l == &row.label)
                            .is_some_and(|(_, rx)| rx.borrow().self_ip.is_some())
                    })
            {
                return true;
            }
        }

        // 2. Fail closed on legacy grants with unknown prior features.
        let Some(cur) = current else {
            return true;
        };

        // 3. Any change outside SSH/exec requires daemon/overlay reload before ACK.
        cur.desktop_view != selected.desktop_view
            || cur.desktop_control != selected.desktop_control
            || cur.clipboard != selected.clipboard
            || cur.files != selected.files
            || cur.network != selected.network
    }

    async fn try_arm_supervisor_restart(&self, reason: &str) -> (bool, bool) {
        let mut restart_triggered = false;
        if let Some(restart) = self.restart.as_ref() {
            if restart.supervision().restart_by() == "supervisor" {
                match restart.arm_from_within(reason).await {
                    Ok(_) => restart_triggered = true,
                    Err(err) => {
                        tracing::warn!(
                            %reason,
                            %err,
                            "daemon restart after lifecycle change was refused"
                        );
                    }
                }
            } else {
                tracing::info!(
                    %reason,
                    "deferring caller-driven restart (Windows Scheduled Task)"
                );
            }
        }
        (restart_triggered, !restart_triggered)
    }
}

/// Returns `true` ONLY when `(tenant_id, source_device_id)` matches an enabled, non-retired
/// active enrollment on this daemon (P0-3).
fn is_bulk_v3_enrollment_active(
    state: &DaemonState,
    tenant_id: &str,
    source_device_id: &str,
) -> bool {
    if state.is_primary_retired() {
        return false;
    }
    (state
        .current_tenant_id()
        .is_some_and(|tid| tid == tenant_id)
        && state.current_node_id() == source_device_id)
        || state
            .orgs
            .as_ref()
            .and_then(|o| o.lock().ok())
            .is_some_and(|rows| {
                rows.iter().any(|r| {
                    r.enabled && r.tenant_id == tenant_id && r.agent_id == source_device_id
                })
            })
}

#[async_trait]
impl LocalApiState for DaemonState {
    fn is_receive_only(&self) -> bool {
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        {
            if let Some((path, _)) = self.config_persist.as_ref()
                && crate::overlay_cache::is_any_receive_only(path)
            {
                return true;
            }
            if let Some(rc) = self.remote_config.as_ref()
                && crate::overlay_cache::is_any_receive_only(rc.config_path())
            {
                return true;
            }
        }
        if let Some(tid) = self.current_tenant_id() {
            let nid = self.current_node_id();
            let primary_key = crate::config::AgentConfig::runtime_org_key(&tid, &nid);
            if !primary_key.is_empty() && crate::p2pctl::is_org_receive_only(&primary_key) {
                return true;
            }
        }
        if let Some(orgs) = self.orgs.as_ref()
            && let Ok(rows) = orgs.lock()
        {
            for r in rows.iter() {
                let org_key = crate::config::AgentConfig::runtime_org_key(&r.tenant_id, &r.agent_id);
                if !org_key.is_empty() && crate::p2pctl::is_org_receive_only(&org_key) {
                    return true;
                }
            }
        }
        false
    }

    fn is_guest_only(&self) -> bool {
        let primary_retired = self.is_primary_retired();
        let node_id = self.current_node_id();
        let markers = self.temporary_markers();
        let has_secondary_orgs = self
            .orgs
            .as_ref()
            .and_then(|o| o.lock().ok())
            .is_some_and(|rows| rows.iter().any(|r| !r.primary));
        let is_temp_primary = Self::is_enrollment_temporary(&markers, &node_id, true);
        !primary_retired
            && !node_id.is_empty()
            && self.guest_enrollment
            && !has_secondary_orgs
            && !is_temp_primary
    }

    fn status(&self) -> NodeStatus {
        let primary_retired = self.is_primary_retired();
        let node_id = self.current_node_id();
        let tenant_id = self.current_tenant_id();
        let connected = !primary_retired && self.connected.load(Ordering::Relaxed);
        let markers = self.temporary_markers();
        let has_secondary_orgs = self
            .orgs
            .as_ref()
            .and_then(|o| o.lock().ok())
            .is_some_and(|rows| rows.iter().any(|r| !r.primary));
        let is_temp_primary = Self::is_enrollment_temporary(&markers, &node_id, true);
        let is_guest = !primary_retired
            && !node_id.is_empty()
            && self.guest_enrollment
            && !has_secondary_orgs
            && !is_temp_primary;
        let (personal_enrolled, config_generation) = match self.config_persist.as_ref() {
            Some(_) => {
                if node_id.is_empty() || primary_retired {
                    (Some(false), None)
                } else {
                    let live_generation = self.primary_http_registry.as_ref().and_then(|reg| {
                        let rows = reg.lock().unwrap_or_else(|p| p.into_inner());
                        let primary = rows.iter().find(|r| r.primary)?;
                        crate::config::AgentConfig::config_generation_for(
                            &node_id,
                            &primary.server_url,
                            &primary.token.get(),
                        )
                    });
                    match live_generation.or_else(|| self.startup_config_generation.clone()) {
                        Some(generation) => (Some(!is_temp_primary && !is_guest), Some(generation)),
                        None => (Some(false), None),
                    }
                }
            }
            None => {
                if is_guest {
                    (Some(false), None)
                } else {
                    (None, None)
                }
            }
        };
        let primary_org_key = crate::config::AgentConfig::runtime_org_key(
            tenant_id.as_deref().unwrap_or(""),
            &node_id,
        );
        #[cfg(unix)]
        let system_privileged = Some(self.privileged);
        #[cfg(windows)]
        let system_privileged = Some(
            self.privileged
                || (self.restart.as_ref().is_some_and(|r| {
                    matches!(r.supervision(), crate::supervision::Supervision::WindowsScm)
                }) && crate::exec_service::advertised_for(&node_id)),
        );
        // Snapshot the overlay view ONCE before building `NodeStatus`.
        // Calling `self.overlay.borrow()` repeatedly inside a struct literal
        // keeps every temporary `watch::Ref` alive until the entire literal
        // completes; because `tokio::sync::watch` uses a writer-preferring,
        // non-reentrant `parking_lot::RwLock`, a concurrent `send_modify` /
        // `send_replace` from `OverlayRuntime` between two field borrows
        // self-deadlocks this thread (and starves the Tokio runtime driver).
        let overlay = if primary_retired {
            OverlayView::default()
        } else {
            self.overlay.borrow().clone()
        };
        let attention_info = if primary_retired {
            None
        } else {
            self.config_persist
                .as_ref()
                .and_then(|(p, _)| p.parent())
                .and_then(|dir| {
                    meshharbor_node_core::notify::read_attention_at(
                        &dir.join(meshharbor_node_core::notify::ATTENTION_FILENAME),
                    )
                })
                .or_else(meshharbor_node_core::notify::read_any_attention)
        };
        let attention_message = attention_info.as_ref().map(|i| i.message.clone());
        let attention_reason = attention_info.and_then(|i| i.reason);
        let status = NodeStatus {
            name_sync: if primary_retired {
                None
            } else {
                self.remote_config
                    .as_ref()
                    .and_then(|r| r.names.snapshot())
                    .map(|s| s.1)
            },
            path_trials: connected.then_some(overlay.path_trials).flatten(),
            node_id,
            name: self
                .remote_config
                .as_ref()
                .filter(|_| !primary_retired)
                .and_then(|r| r.names.snapshot())
                .map(|s| s.0)
                .unwrap_or_else(|| self.name.lock().map(|n| n.clone()).unwrap_or_default()),
            version: self.version.clone(),
            mode: self.mode,
            privileged: Some(self.privileged),
            personal_enrolled,
            system_privileged,
            attention_reason,
            attention_message,
            tenant_id,
            // The overlay IP the runtime last assigned us — a stable identity,
            // so it's kept even across a brief disconnect (but hidden once the
            // primary enrollment has been retired).
            overlay_ip: (!primary_retired)
                .then(|| overlay.self_ip.clone())
                .flatten(),
            overlay_ip6: (!primary_retired).then_some(overlay.self_ip6).flatten(),
            overlay_socks5_port: (!primary_retired)
                .then(|| {
                    overlay.overlay_socks5_port.or_else(|| {
                        (!primary_org_key.is_empty())
                            .then(|| {
                                crate::overlay_supervision::effective_socks5_port(&primary_org_key)
                            })
                            .flatten()
                    })
                })
                .flatten(),
            connected,
            // FR-51 P4 — the primary enrollment's nature, stamped at startup.
            ephemeral: !primary_retired && self.ephemeral,
            // MeshHarbor v7.18 — automatic Guest enrollment status.
            is_guest,
            // FR-129 / FR-133 — whether two-factor is switched on locally.
            two_factor: Some(meshharbor_node_core::two_factor::active()),
            // P5/S4 — exit-node routing status the overlay runtime published.
            exit_node: overlay.exit_node,
            // FR-97 P0b — why this node offers no routes it was configured to.
            route_offer_withheld: overlay.route_offer_withheld,
            host_firewall: overlay.host_firewall,
            // S1b — the config file this daemon actually loaded, so the
            // desktop stops guessing which copy is live.
            config_path: self
                .config_persist
                .as_ref()
                .map(|(p, _)| p.display().to_string()),
            config_generation,
            // S2 — MagicDNS status the overlay runtime published.
            dns: overlay.dns,
            // NAT-traversal — the srflx gather outcome. Empty candidates means
            // this node can't hole-punch and reads as UDP-blocked to every peer.
            srflx: overlay.srflx,
            // FR-33 — captured LAN prefixes, from the process-wide netstate
            // snapshot (a HOST property, like netcheck). `None` when the
            // monitor is not running — and, since 2026-09-06, also when the
            // operator switched the probe OFF: an empty list read as `clear`
            // in the field (CORPLAP-3, kill-switch cycle), the same word as a
            // genuinely clear host. The probe flag travels separately so a
            // new CLI can say "probe OFF" instead of going silent.
            #[cfg(feature = "overlay-l3")]
            lan_captures: if tunnel_core::env::flag("OVERLAY_LAN_CAPTURE_PROBE", true) {
                tunnel_core::overlay::netstate::handle().map(|h| {
                    h.snapshot()
                        .lan_captures
                        .iter()
                        .map(|c| tunnel_core::localapi::LanCaptureStatus {
                            prefix: c.prefix.clone(),
                            owner: c.owner.clone(),
                            via: c.via_ifref.clone(),
                            via_name: c.via_name.clone(),
                        })
                        .collect()
                })
            } else {
                None
            },
            #[cfg(feature = "overlay-l3")]
            lan_capture_probe: tunnel_core::overlay::netstate::handle()
                .map(|_| tunnel_core::env::flag("OVERLAY_LAN_CAPTURE_PROBE", true)),
            #[cfg(not(feature = "overlay-l3"))]
            lan_captures: None,
            #[cfg(not(feature = "overlay-l3"))]
            lan_capture_probe: None,
            // FR-47 — the last join the server refused, if any. Read from the
            // process-wide slot rather than the overlay view: a refusal means
            // the runtime never came up, so there is no view to carry it.
            //
            // Feature-gated like `lan_captures` above, because `crate::overlay`
            // itself is: a signalling-only build has no overlay module and can
            // never be refused a join it does not attempt, so `None` there is
            // the truth rather than a stub.
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            join_refusal: (!primary_retired)
                .then(crate::overlay::last_join_refusal)
                .flatten(),
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            join_refusal: None,
            // C4 stage 1 — the warm TURN/UDP allocation's state.
            warm_relay: overlay.warm_relay,
            // B4 — the measured capability vector, read straight from the
            // process-wide netcheck slot (a HOST property; no runtime
            // threading needed). The slot lives behind tunnel-core's
            // `overlay-l3` feature; a signalling-only build reports None
            // exactly like a pre-B4 daemon.
            #[cfg(feature = "overlay-l3")]
            netcheck: tunnel_core::overlay::netcheck::current().map(|(v, age)| {
                tunnel_core::localapi::NetcheckStatus {
                    stun_udp: v.stun_udp,
                    relay_band_udp: v.relay_band_udp,
                    derp_ws_ok: v.derp_ws_ok,
                    nat: v.nat,
                    age_s: age.as_secs(),
                }
            }),
            #[cfg(not(feature = "overlay-l3"))]
            netcheck: None,
            // Multi-org P1 — one row per enrollment; empty (and omitted on
            // the wire) for a single-org daemon or a state built without
            // the registry.
            orgs: self
                .orgs
                .as_ref()
                .map(|reg| {
                    reg.lock()
                        .map(|rows| {
                            rows.iter()
                                .map(|o| {
                                    let org_key = crate::config::AgentConfig::runtime_org_key(
                                        &o.tenant_id,
                                        &o.agent_id,
                                    );
                                    tunnel_core::localapi::OrgStatus {
                                        label: o.label.clone(),
                                        server_url: o.server_url.clone(),
                                        tenant_id: (!o.tenant_id.is_empty())
                                            .then(|| o.tenant_id.clone()),
                                        agent_id: (!o.agent_id.is_empty())
                                            .then(|| o.agent_id.clone()),
                                        primary: o.primary,
                                        enabled: o.enabled,
                                        connected: !(o.primary && primary_retired)
                                            && o.connected.load(Ordering::Relaxed),
                                        terminal_error: o
                                            .terminal_error
                                            .lock()
                                            .ok()
                                            .and_then(|t| t.clone()),
                                        updates_ignored: o.updates_ignored.load(Ordering::Relaxed),
                                        overlay_mode:
                                            crate::overlay_supervision::effective_overlay_mode(
                                                &org_key,
                                                o.overlay_mode,
                                            ),
                                        token_expires_at: crate::token_renewal::expires_at(
                                            &o.token.get(),
                                        ),
                                        temporary: Self::is_enrollment_temporary(
                                            &markers,
                                            &o.agent_id,
                                            o.primary,
                                        ),
                                        overlay_ip: if o.primary {
                                            (!primary_retired)
                                                .then(|| overlay.self_ip.clone())
                                                .flatten()
                                        } else {
                                            self.org_views
                                                .as_ref()
                                                .and_then(|v| v.lock().ok())
                                                .and_then(|v| {
                                                    v.iter().find(|(l, _)| l == &o.label).and_then(
                                                        |(_, rx)| rx.borrow().self_ip.clone(),
                                                    )
                                                })
                                        },
                                    }
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                })
                .unwrap_or_default(),
            // PR-B1 — per-socket receive liveness + band-walk tripwire.
            direct_socks: overlay.direct_socks,
            // #32 — the `/derp` inbound-drop counters, verbatim from the
            // overlay view. `None` when the overlay is not running.
            derp_inbound_drops: overlay.derp_inbound_drops,
            direct_bind_walks: Some(
                tunnel_core::evidence::DIRECT_BIND_WALKS.load(Ordering::Relaxed),
            ),
            roam_adoptions: Some(tunnel_core::evidence::ROAM_ADOPTIONS.load(Ordering::Relaxed)),
            // FR-68 — route-guard evidence, read together so two snapshots can
            // be diffed as one reading. Always Some: a zero here is a real
            // measurement (a quiet host, or a platform whose guard is a no-op),
            // not an absence.
            route_guard: Some((
                tunnel_core::evidence::ROUTE_EVICTIONS.load(Ordering::Relaxed),
                tunnel_core::evidence::ROUTE_SIBLING_SPARES.load(Ordering::Relaxed),
                tunnel_core::evidence::ROUTE_WAVES.load(Ordering::Relaxed),
                tunnel_core::evidence::FORCED_REVALIDATIONS.load(Ordering::Relaxed),
            )),
            // #1282 — read alongside route_guard so one snapshot is internally
            // consistent: tick + event should equal route_guard's wave total.
            route_wave_arms: Some((
                tunnel_core::evidence::ROUTE_WAVES_TICK.load(Ordering::Relaxed),
                tunnel_core::evidence::ROUTE_WAVES_EVENT.load(Ordering::Relaxed),
            )),
            // #1328 — same snapshot, because the number only means something
            // next to the eviction count it is supposed to be bounding.
            route_yields: Some(tunnel_core::evidence::ROUTE_YIELDS.load(Ordering::Relaxed)),
            // #1282 — read next to route_wave_arms: pulled ≈ tick is a guard
            // that keeps re-arming itself.
            route_wave_pulls: Some(
                tunnel_core::evidence::ROUTE_WAVES_PULLED.load(Ordering::Relaxed),
            ),
            disco_answered: Some(tunnel_core::evidence::DISCO_ANSWERED.load(Ordering::Relaxed)),
            // FR-19 — present ONLY when the responder actually bound, so a
            // failed bind reads as "no relay here" rather than a phantom one.
            //
            // Gated to match `relay_server` itself: a build without the overlay
            // features has no responder to report, and this file DOES compile
            // in those lanes (ffmpeg-encoder, vp9-444), which a local check run
            // only with `--features overlay-l3` will not reveal.
            #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
            org_relay: crate::relay_server::status().map(|(listening, c)| {
                tunnel_core::localapi::OrgRelayStatus {
                    listening,
                    answered: c.answered,
                    refused_not_shaped: c.refused_not_shaped,
                    refused_not_probe: c.refused_not_probe,
                    refused_rate_limited: c.refused_rate_limited,
                }
            }),
            #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
            org_relay: None,
            // FR-46 — what this daemon has actually READ through a retired
            // prefix. Always `Some`, never `None`, on a daemon new enough to
            // have the field: `None` is reserved for "this daemon predates the
            // field", and reporting it for an empty set would make an answered
            // question indistinguishable from an unanswerable one.
            legacy_env_uses: Some(tunnel_core::env::legacy_env_uses()),
            retired_env_present: Some(tunnel_core::env::retired_env_present()),
            // FR-84 D3 — which process answered, so a client waiting out a
            // restart knows the relaunched daemon from the one that is leaving.
            pid: Some(std::process::id()),
            started_at_ms: Some(self.started_at_ms),
            // FR-84 D4 — where a drop would land right now: the configured
            // folder when it passes for THIS writer and the user logged in
            // at this moment, else the default ladder. From a cache that is
            // refreshed off this thread — this is a sync read on the async
            // dispatch, and the honest answer needs the disk.
            files_dir: crate::files::effective_files_dir(),
            management_path: {
                use meshharbor_node_core::management_path as mp;
                let listening_port = crate::mgmt_entry::listening_port();
                match (mp::last_connected(), listening_port) {
                    (Some((mp::Candidate::Entry(addr), _)), lp) => {
                        Some(tunnel_core::localapi::ManagementPathStatus {
                            mode: "entry".to_string(),
                            entry: Some(addr.to_string()),
                            last_resort: false,
                            listening_port: lp,
                        })
                    }
                    (Some((mp::Candidate::Direct, last_resort)), lp) => {
                        Some(tunnel_core::localapi::ManagementPathStatus {
                            mode: "direct".to_string(),
                            entry: None,
                            last_resort,
                            listening_port: lp,
                        })
                    }
                    (None, Some(lp)) => Some(tunnel_core::localapi::ManagementPathStatus {
                        mode: "direct".to_string(),
                        entry: None,
                        last_resort: false,
                        listening_port: Some(lp),
                    }),
                    (None, None) => None,
                }
            },
            egress: crate::egress_probe::current_status(),
            companion_version: crate::companion::connected_version(),
            supports_event_stream: !self.is_macos_delegated_mode(),
            revisions: (!self.is_macos_delegated_mode()).then(|| self.event_revisions()),
        };
        if self.is_receive_only() {
            return match tunnel_core::localapi::receive_only_view(Response::Status(Box::new(
                status,
            ))) {
                Response::Status(st) => *st,
                _ => unreachable!(),
            };
        }
        status
    }

    fn companion_hello(&self, version: &str, pid: Option<u32>) -> bool {
        let prev = crate::companion::connected_version();
        let ok = crate::companion::record_connected_version(version, pid);
        if ok && prev != crate::companion::connected_version() {
            self.bump_status();
        }
        ok
    }

    fn companion_bye(&self, pid: Option<u32>) -> bool {
        let ok = crate::companion::clear_connected_version(pid);
        if ok {
            self.bump_status();
        }
        ok
    }

    fn update_status(&self) -> tunnel_core::localapi::UpdateStatusInfo {
        crate::updater::update_status_snapshot()
    }

    async fn check_update(&self) -> Response {
        let snap = crate::updater::check_update_via_localapi().await;
        self.bump_update();
        Response::UpdateStatus(Box::new(snap))
    }

    async fn apply_update(&self) -> Response {
        let snap = crate::updater::apply_update_via_localapi().await;
        self.bump_update();
        Response::UpdateStatus(Box::new(snap))
    }

    fn encoder_caps(&self) -> Option<tunnel_core::localapi::EncoderCapsSummary> {
        let st = self.status();
        let reauth = st.attention_reason.as_deref().is_some_and(|r| {
            matches!(
                r.trim().to_ascii_lowercase().as_str(),
                "auth_rejected"
                    | "server_goodbye"
                    | "token_rejected"
                    | "device_removed"
                    | "revoked"
            )
        });
        let personally_signed_in = !self.is_primary_retired()
            && !st.node_id.trim().is_empty()
            && st.personal_enrolled != Some(false)
            && !reauth;
        if !personally_signed_in {
            return Some(tunnel_core::localapi::EncoderCapsSummary {
                state: "not_probed".into(),
                ..Default::default()
            });
        }
        // FR-84 D4 — the probe's CACHED result and nothing else. This answers
        // every Overview poll; `caps::detect()` here would spawn the probe
        // children — vendor driver code — from a control-surface read on any
        // host that has not reached its server yet.
        Some(crate::encode::caps::summarize_cached())
    }

    fn peers(&self) -> Vec<PeerInfo> {
        if self.is_receive_only() {
            return Vec::new();
        }
        // FR-139 — when control WS is down, relayed carriers are stale/gone,
        // but active Direct LAN/loopback carriers continue flowing through the
        // persistent overlay runtime. Retain only live `Direct` peers while
        // disconnected so `mh peers`, `mh rdp`, and Companion see reachable
        // local peers without reporting dead relay peers.
        let primary_retired = self.is_primary_retired();
        let node_id = self.current_node_id();
        let markers = self.temporary_markers();
        let primary_temporary = Self::is_enrollment_temporary(&markers, &node_id, true);
        let primary_connected = !primary_retired && self.connected.load(Ordering::Relaxed);
        let mut peers = if primary_retired || primary_temporary || self.guest_enrollment {
            Vec::new()
        } else {
            let mut p = self.overlay.borrow().peers.clone();
            if !primary_connected {
                p.retain(|peer| peer.connection == ConnectionType::Direct);
            }
            p
        };
        // Multi-org — append every SECONDARY org's mesh, labelled. Each org
        // runs its own overlay engine with a DISJOINT peer set and address
        // space, so without the label a merged list is ambiguous (the same
        // host can appear once per shared org under different overlay IPs).
        // Only stamp when there IS more than one org, so a single-org daemon's
        // output stays byte-identical.
        // Snapshot secondary receivers before acquiring `self.orgs` so
        // `org_views` and `orgs` are never held at the same time (avoids AB-BA
        // lock inversion with `access_ready()`).
        let secondary_views = self
            .org_views
            .as_ref()
            .and_then(|views| views.lock().ok().map(|g| g.clone()))
            .unwrap_or_default();
        if !secondary_views.is_empty() {
            let (primary_label, sec_meta_map): (String, HashMap<String, (bool, String)>) = self
                .orgs
                .as_ref()
                .and_then(|o| o.lock().ok())
                .map(|rows| {
                    let pl = rows
                        .iter()
                        .find(|r| r.primary)
                        .map(|r| r.label.clone())
                        .unwrap_or_else(|| "primary".to_string());
                    let map = rows
                        .iter()
                        .map(|r| {
                            (
                                r.label.clone(),
                                (r.connected.load(Ordering::Relaxed), r.agent_id.clone()),
                            )
                        })
                        .collect();
                    (pl, map)
                })
                .unwrap_or_else(|| ("primary".to_string(), HashMap::new()));
            let has_non_temp_secondary = secondary_views.iter().any(|(label, _)| {
                let sec_aid = sec_meta_map
                    .get(label)
                    .map(|(_, a)| a.as_str())
                    .unwrap_or("");
                !Self::is_enrollment_temporary(&markers, sec_aid, false)
            });
            if has_non_temp_secondary {
                for p in &mut peers {
                    p.org = primary_label.clone();
                }
            }
            for (label, rx) in &secondary_views {
                let (sec_connected, sec_aid) = sec_meta_map
                    .get(label)
                    .map(|(c, a)| (*c, a.as_str()))
                    .unwrap_or((primary_connected, ""));
                if Self::is_enrollment_temporary(&markers, sec_aid, false) {
                    continue;
                }
                let mut org_peers = rx.borrow().peers.clone();
                if !sec_connected {
                    org_peers.retain(|p| p.connection == ConnectionType::Direct);
                }
                for p in &mut org_peers {
                    p.org = label.clone();
                }
                peers.extend(org_peers);
            }
        }
        // P3b-3: overlay a peer as `Tunnel` when its WG carrier is down and the
        // daemon reaches its backing agent via a live tunnel flow.
        if primary_connected {
            apply_tunnel_override(&mut peers, &self.tunnel_hub.active_flow_agent_ids());
        }
        // P3b-3: fill `rtt_ms` from the ICMP prober cache (netstack nodes via
        // the userspace pinger; OS-TUN nodes via `OsPinger` since P8-cosmetics).
        // A stale entry (peer stopped answering) is dropped so the column fades
        // to "—" rather than lying. Empty cache (prober warming up) → `None`.
        if let Ok(cache) = self.rtt_cache.lock()
            && !cache.is_empty()
        {
            for p in &mut peers {
                if let Some(ip) = p.overlay_ip.as_deref()
                    && let Some((ms, at)) = cache.get(ip)
                    && at.elapsed() < RTT_STALE
                {
                    p.rtt_ms = Some(*ms);
                }
            }
        }
        peers
    }

    fn flows(&self) -> Vec<FlowInfo> {
        if self.is_primary_retired() {
            return Vec::new();
        }
        // P3b-2 PR-C: the tunnel data plane folded into the daemon — report the
        // supervised forwards / SOCKS5 listeners it originates over its agent WS.
        self.tunnel_hub.flows_snapshot()
    }

    fn consent_pending(&self) -> Vec<ConsentRequest> {
        // Read the broker's OWN sentinel dir — resolved in-process, so it's the
        // daemon's real profile even under SystemContext, where the interactive-
        // user tray reading the dir directly would look in the WRONG profile (the
        // P2b bug fix). Same parse the tray's cmd_get_pending_consents used to do.
        //
        // P2b review L2: the scan is bounded. Only the daemon writes here, so
        // dozens of pendings would already be a bug — but this fn runs on every
        // tray/CLI poll (~750 ms cadence), and an unbounded read-parse loop over
        // a corrupted / adversarially stuffed directory must not turn the
        // LocalAPI thread into an I/O grinder.
        const MAX_PENDING_SCAN: usize = 64;
        let Ok(entries) = std::fs::read_dir(self.consent.sentinel_dir()) else {
            return Vec::new(); // dir not created yet ⇒ nothing pending
        };
        let mut out = Vec::new();
        for entry in entries.flatten() {
            if out.len() >= MAX_PENDING_SCAN {
                tracing::warn!(
                    cap = MAX_PENDING_SCAN,
                    "localapi: consent_pending hit the scan cap — sentinel dir has \
                     implausibly many pending entries, truncating the listing"
                );
                break;
            }
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("pending") {
                continue;
            }
            if let Ok(body) = std::fs::read_to_string(&path)
                && let Ok(pc) = serde_json::from_str::<ConsentRequest>(&body)
            {
                out.push(pc);
            }
        }
        out
    }

    fn consent_decide(&self, session_id: &str, allow: bool) -> bool {
        // SECURITY: the session id becomes a sentinel FILE NAME, so reject
        // anything that isn't a 24-char hex ObjectId before it's used (path-
        // traversal / injection guard). The pipe SDDL already limits WHO can call
        // this (SYSTEM + Administrators + interactive user, ≥ medium integrity).
        if !is_hex_object_id(session_id) {
            tracing::warn!(
                session = %session_id,
                "localapi: rejecting consent decision — session id is not a 24-char hex ObjectId"
            );
            return false;
        }
        // Record via the LIVE broker: honored ONLY if the session is actively
        // being prompted (no pre-approval / confused-deputy — the decision is an
        // answer to a question the broker is currently asking).
        let ok = self.consent.record_decision(session_id, allow);
        if ok {
            self.bump_sessions();
        }
        ok
    }

    fn rc_sessions(&self) -> Vec<tunnel_core::localapi::RcSessionInfo> {
        let own = self
            .rc_sessions
            .as_ref()
            .map(|r| r.list())
            .unwrap_or_default();
        // FR-43 P3 — a supervised Mac's delegated sessions live in its GUI
        // worker, and on a single-enrollment Mac this daemon (its person
        // socket) is all the person's desktop app can reach.
        let worker = self
            .keep_busy_worker
            .as_ref()
            .map(|h| h.worker_sessions())
            .unwrap_or_default();
        merge_sessions(own, worker)
    }

    fn rc_disconnect(&self, session_id: &str) -> bool {
        // Same guard as `consent_decide`, and for the same reason: the id
        // reaches a lookup keyed by `ObjectId`, and refusing a malformed one up
        // front keeps the failure legible instead of an opaque "no such
        // session". The pipe SDDL already limits WHO may call this.
        if !is_hex_object_id(session_id) {
            tracing::warn!(
                session = %session_id,
                "localapi: rejecting rc disconnect — session id is not a 24-char hex ObjectId"
            );
            return false;
        }
        let Ok(oid) = meshharbor_id::ObjectId::parse_str(session_id) else {
            return false;
        };
        if self
            .rc_sessions
            .as_ref()
            .is_some_and(|reg| reg.disconnect(&oid))
        {
            self.bump_sessions();
            return true;
        }
        // FR-43 P3 — not ours: perhaps the attached GUI worker's.
        let ok = self
            .keep_busy_worker
            .as_ref()
            .is_some_and(|h| h.disconnect_worker_session(session_id));
        if ok {
            self.bump_sessions();
        }
        ok
    }

    async fn ping(&self, target: &str, timeout_ms: u64, prefer_v6: bool) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(pinger) = self.pinger.clone() else {
            // rc.204 — say what to do in BOTH non-netstack shapes: an OS-TUN
            // node pings peers with the system `ping` (the old message sent
            // operators chasing netstack when the overlay was simply off).
            return Response::Error {
                message: "mh ping uses the userspace netstack, which this node isn't \
                          running. On an OS-TUN node, use the system `ping <overlay-ip>` \
                          instead (check `mh status` / `mh peers` for the IPs). If \
                          the overlay isn't up at all, set `overlay_enabled = true` in the \
                          node's config.toml and restart the daemon; for netstack mode, set \
                          MESHHARBORD_OVERLAY_NETSTACK_SOCKS=<port>."
                    .into(),
            };
        };
        let Some(ip) = self.resolve_overlay(target, prefer_v6) else {
            return Response::Error {
                message: format!("no overlay peer named '{target}' — try an overlay IP or `peers`"),
            };
        };
        let timeout = Duration::from_millis(if timeout_ms == 0 {
            3000
        } else {
            timeout_ms.min(10_000)
        });
        match pinger.ping(ip, timeout).await {
            Ok(rtt) => {
                let ms = rtt.as_millis().min(u32::MAX as u128) as u32;
                if let Ok(mut c) = self.rtt_cache.lock() {
                    c.insert(ip.to_string(), (ms, Instant::now()));
                }
                Response::Pong {
                    target: target.to_string(),
                    overlay_ip: ip.to_string(),
                    rtt_micros: rtt.as_micros() as u64,
                }
            }
            Err(message) => Response::Error { message },
        }
    }

    async fn create_forward(
        &self,
        node: &str,
        local: u16,
        remote: &str,
        transport: &str,
        start_transport: &str,
    ) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        match self
            .tunnel_hub
            .create_forward(node, local, remote, transport, start_transport)
            .await
        {
            Ok(id) => {
                self.bump_status();
                Response::FlowCreated { id }
            }
            Err(message) => Response::Error { message },
        }
    }

    async fn create_socks5(&self, node: &str, local: u16, transport: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        match self.tunnel_hub.create_socks5(node, local, transport).await {
            Ok(id) => {
                self.bump_status();
                Response::FlowCreated { id }
            }
            Err(message) => Response::Error { message },
        }
    }

    fn kill_flow(&self, id: &str) -> bool {
        let ok = self.tunnel_hub.kill_flow(id);
        if ok {
            self.bump_status();
        }
        ok
    }

    fn route_list(&self) -> Vec<tunnel_core::localapi::RouteInfo> {
        if self.is_primary_retired() {
            return Vec::new();
        }
        self.routes.as_ref().map(|r| r.list()).unwrap_or_default()
    }

    async fn route_add(&self, route: tunnel_core::localapi::RouteDescriptor) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(routes) = self.routes.as_ref() else {
            return Response::Error {
                message: "declared routes are not available on this daemon".into(),
            };
        };
        match routes.add(route).await {
            Ok(route) => {
                self.bump_config();
                self.bump_status();
                Response::RouteAdded { route }
            }
            Err(message) => Response::Error { message },
        }
    }

    async fn set_device_name(&self, name: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(services) = self.remote_config.as_ref() else {
            return Response::Error {
                message: "renaming is not supported on this node".into(),
            };
        };
        match services.names.propose(name).await {
            Ok((name, state)) => {
                self.bump_config();
                self.bump_status();
                Response::DeviceNameSet {
                    name,
                    name_sync: Some(state),
                }
            }
            Err(error) => Response::Error {
                message: format!("device name proposal: {error}"),
            },
        }
    }

    async fn route_remove(&self, id: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(routes) = self.routes.as_ref() else {
            return Response::Error {
                message: "declared routes are not available on this daemon".into(),
            };
        };
        match routes.remove(id).await {
            Ok(ok) => {
                if ok {
                    self.bump_config();
                    self.bump_status();
                }
                Response::RouteRemoved { ok }
            }
            Err(message) => Response::Error { message },
        }
    }

    async fn route_set_enabled(&self, id: &str, enabled: bool) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(routes) = self.routes.as_ref() else {
            return Response::Error {
                message: "declared routes are not available on this daemon".into(),
            };
        };
        match routes.set_enabled(id, enabled).await {
            Ok(ok) => {
                if ok {
                    self.bump_config();
                    self.bump_status();
                }
                Response::RouteUpdated { ok }
            }
            Err(message) => Response::Error { message },
        }
    }

    /// FR-84 D1 — the atomic route edit; the reconciler's `replace` owns the
    /// validation and the one-write persistence.
    async fn route_update(&self, route: tunnel_core::localapi::RouteDescriptor) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(routes) = self.routes.as_ref() else {
            return Response::Error {
                message: "declared routes are not available on this daemon".into(),
            };
        };
        match routes.replace(route).await {
            Ok(route) => {
                self.bump_config();
                self.bump_status();
                Response::RouteReplaced { route }
            }
            Err(message) => Response::Error { message },
        }
    }

    /// S2 — the editable config surface. Values come from a FRESH load of
    /// the daemon's own config file, so pending not-yet-restarted edits
    /// show (the boot-time snapshot would lie after a `ConfigSet`).
    async fn config_entries(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "config editing is not available on this daemon".into(),
            };
        };
        let _guard = lock.lock().await;
        let path = path.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            crate::config::load(&path).map_err(|e| format!("loading config: {e:#}"))
        })
        .await
        .unwrap_or_else(|e| Err(format!("config load task join: {e}")));
        match loaded {
            Ok(cfg) => Response::ConfigEntries(crate::config_surface::entries(&cfg)),
            Err(message) => Response::Error { message },
        }
    }

    /// S2 — set/clear one editable key. Same write discipline as
    /// [`set_device_name`](Self::set_device_name): daemon-wide write lock
    /// across load→validate→save so a concurrent config writer can't have
    /// its field dropped by our full-struct save. Validation is
    /// per-key in [`crate::config_surface::apply`]; a validation error
    /// leaves the file untouched.
    async fn config_set(&self, key: &str, value: Option<&str>) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "config editing is not available on this daemon".into(),
            };
        };
        let _guard = lock.lock().await;
        let path = path.clone();
        let key = key.to_string();
        let value = value.map(str::to_string);
        let saved = tokio::task::spawn_blocking(move || {
            meshharbor_node_core::device_invite::with_config_lock(&path, || {
                let mut cfg = crate::config::load(&path)
                    .map_err(|e| anyhow::anyhow!("loading config: {e:#}"))?;
                // FR-84 D4 — `files_dir` names a folder this daemon will WRITE
                // remote-supplied files into, as the identity it runs under. The
                // surface's `apply` checks the shape; placement (a SYSTEM/root
                // writer stays inside the active user's profile — the pipe admits
                // interactive non-admins) and creatable-and-writable need THIS
                // process's identity and its disk, so they run here, before
                // anything is persisted: a refused value is never saved to be
                // silently ignored at use time, and the reason goes back verbatim.
                if key == "files_dir"
                    && let Some(v) = value.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    crate::files::validate_files_dir_setting(v)
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                }
                crate::config_surface::apply(&mut cfg, &key, value.as_deref())
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                crate::config::save(&path, &cfg)
                    .map_err(|e| anyhow::anyhow!("saving config: {e:#}"))?;
                // FR-84 D4 — `files_dir` is LIVE: every transfer reads the
                // process-global this re-seeds, so the next drop already uses
                // the new folder. The status answer is recomputed HERE, on the
                // blocking thread, so the read right after the set shows it.
                crate::files::set_files_dir(cfg.files_dir.clone());
                if key == "files_dir" {
                    crate::files::refresh_effective_files_dir();
                }
                let entry = crate::config_surface::entry_for(&cfg, &key)
                    .ok_or_else(|| anyhow::anyhow!("unknown config key {key:?}"))?;
                Ok((entry, cfg))
            })
            .map_err(|e| format!("{e:#}"))
        })
        .await
        .unwrap_or_else(|e| Err(format!("config set task join: {e}")));
        match saved {
            Ok((entry, cfg)) => {
                // Re-seed the LIVE gate-4 flags from what was just written,
                // still under the write lock. Everything else on this surface
                // genuinely is restart-required; `exec_enabled` and
                // `remote_config_enabled` are not, and leaving them stale here
                // would mean a SERVER push took effect faster than the owner's
                // own decision (docs/remote-config.md).
                if let Some(rc) = self.remote_config.as_ref() {
                    rc.adopt_local(&cfg);
                }
                // (`files_dir` was re-seeded on the blocking thread above.)
                // FR-85 P3b — the remote-recording gates are live the same
                // way, and an OFF stops a remote recording in progress. The
                // console gate on `record_*` keys has already run.
                #[cfg(feature = "recording")]
                crate::recording::remote::adopt(&cfg);
                // FR-92 — keep busy's owner gate is live too: off stops a
                // keep-busy in progress and refuses a new one, and the cap
                // word follows on the next heartbeat.
                crate::keep_busy::set_device_enabled(cfg.keep_busy_enabled);
                // Live power_policy watch: notify the event-driven power keeper
                // immediately so `never`/`on_ac`/`always` applies without restart.
                crate::power::set_device_policy(crate::power::PowerPolicy::parse(
                    &cfg.power_policy,
                ));
                // FR-99 P1b — and privacy mode's: off takes every curtain that
                // is up down (the viewer is told why), and `privacy-mode`
                // leaves the caps on the next heartbeat. The console gate on
                // the key has already run.
                crate::privacy::set_device_allowed(cfg.privacy_mode_allowed);
                // FR-99 P3 — and the lock-on-end policy: the next session's
                // start reads it. The console gate on the key has already run.
                crate::lock_on_end::set_device_policy(cfg.lock_on_end);
                // FR-108 — and display match's: the next request reads it.
                // The console gate on the key has already run.
                crate::display_match::set_device_policy(cfg.display_match);
                // FR-101 P2b — and the session-policy floor: the next session
                // is masked by it, and the hub hears it on the next heartbeat.
                crate::session_policy::set_device_policy(crate::session_policy::from_config(&cfg));
                // The surface says per key whether that re-seed made the
                // change live (FR-84 D2) — log the same truth the client
                // shows, never a blanket "on restart".
                tracing::info!(key = %entry.key, value = ?entry.value,
                    applies = if entry.restart_required { "restart" } else { "live" },
                    "localapi: config key updated");
                self.bump_config();
                if entry.key.starts_with("vpn_") {
                    self.bump_vpn();
                }
                if entry.key.starts_with("record_") || entry.key == "keep_busy_enabled" {
                    self.bump_sessions();
                }
                Response::ConfigUpdated { entry }
            }
            Err(message) => Response::Error { message },
        }
    }

    /// FR-52 gate 4 — register a password and persist the record.
    ///
    /// Same write discipline as [`config_set`](Self::config_set): the daemon-wide
    /// lock is held across load → derive → save, so a concurrent writer cannot
    /// have its field dropped by our full-struct save, and a failure anywhere
    /// leaves the file untouched (`config::save` is temp + fsync + rename).
    ///
    /// ⚠️ **What is logged here is the whole point of the method's shape**: the
    /// outcome and nothing else. Not the password, not its length, not the
    /// record. The neighbouring `config_set` logs `value = ?entry.value` — which
    /// is right for it and would be a credential in the daemon's rolling log
    /// here, a log `mh logs` uploads to the server this gate exists to keep
    /// out.
    ///
    /// ⚠️ Deliberately does **not** touch `external_access_enabled`. Setting a
    /// password and opening gate 3 are two decisions; doing the second one on
    /// the operator's behalf would admit outsiders at the moment they were
    /// preparing to.
    ///
    /// Scope of the plaintext, stated because "never leaves the device" invites
    /// a stronger reading than is true: the password exists in the calling CLI's
    /// memory, in this process's memory for the duration of the call (the
    /// request line buffer, serde's scratch, and the argument below), and
    /// nowhere else — no file, no log, no server. It is not zeroized; doing so
    /// for this argument alone while the line buffer in `serve_connection`
    /// holds the same bytes would claim a property the code does not have.
    async fn external_password_set(&self, password: &Secret) -> Response {
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "config editing is not available on this daemon".into(),
            };
        };
        #[cfg(not(feature = "external-access"))]
        {
            let _ = (path, lock, password);
            // Distinct from "no password is set" on purpose — the fix is a
            // different one (a build/update, not a command), and the two
            // rendering alike is the failure `RpcCap::ExternalAccess` is
            // unconditional to avoid.
            Response::Error {
                message: "this daemon was built without external-access support, so it cannot \
                          hold a password"
                    .into(),
            }
        }
        #[cfg(feature = "external-access")]
        {
            let _guard = lock.lock().await;
            let path = path.clone();
            let password = password.expose().to_string();
            // Argon2id by design — hundreds of ms, and this is a blocking KDF,
            // so it must not run on a reactor thread. `spawn_blocking` also
            // keeps the (already blocking) config load/save with it.
            let saved = tokio::task::spawn_blocking(move || {
                meshharbor_node_core::device_invite::with_config_lock(&path, || {
                    let mut cfg = crate::config::load(&path)
                        .map_err(|e| anyhow::anyhow!("loading config: {e:#}"))?;
                    let (cred, origin) = crate::external_access::set_password(
                        cfg.external_access_setup.as_deref(),
                        &password,
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                    cfg.external_access_setup = Some(cred.setup);
                    cfg.external_access_verifier = Some(cred.verifier);
                    crate::config::save(&path, &cfg)
                        .map_err(|e| anyhow::anyhow!("saving config: {e:#}"))?;
                    Ok((origin, external_password_state(&cfg)))
                })
                .map_err(|e| format!("{e:#}"))
            })
            .await
            .unwrap_or_else(|e| Err(format!("external password task join: {e}")));
            match saved {
                Ok((origin, state)) => {
                    tracing::info!(
                        ?origin,
                        gate3_enabled = state.enabled,
                        "localapi: external-access password set"
                    );
                    self.bump_config();
                    Response::ExternalPassword(state)
                }
                Err(message) => Response::Error { message },
            }
        }
    }

    /// FR-52 gate 4 — drop the stored record, closing gate 4.
    ///
    /// Ungated by the feature: a device that held a password and was later
    /// downgraded to a build without the credential stack must still be able to
    /// forget it. Clearing is two `None`s and a save — no crypto is involved, so
    /// there is nothing for the feature to gate.
    ///
    /// Both halves go together. A clear that dropped only the verifier would
    /// leave a device that reports "no password set" (correct) next to a stored
    /// setup that a later set would silently reuse — reviving the OPAQUE
    /// identity of a credential the operator believed they had destroyed.
    async fn external_password_clear(&self) -> Response {
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "config editing is not available on this daemon".into(),
            };
        };
        let _guard = lock.lock().await;
        let path = path.clone();
        let saved = tokio::task::spawn_blocking(move || {
            meshharbor_node_core::device_invite::with_config_lock(&path, || {
                let mut cfg = crate::config::load(&path)
                    .map_err(|e| anyhow::anyhow!("loading config: {e:#}"))?;
                let had =
                    cfg.external_access_setup.is_some() || cfg.external_access_verifier.is_some();
                cfg.external_access_setup = None;
                cfg.external_access_verifier = None;
                // Saved even when nothing was stored: a half-written pair also
                // reaches here, and an unconditional write is how a clear stays
                // idempotent rather than depending on what it found.
                crate::config::save(&path, &cfg)
                    .map_err(|e| anyhow::anyhow!("saving config: {e:#}"))?;
                Ok((had, external_password_state(&cfg)))
            })
            .map_err(|e| format!("{e:#}"))
        })
        .await
        .unwrap_or_else(|e| Err(format!("external password task join: {e}")));
        match saved {
            Ok((had, state)) => {
                tracing::info!(had, "localapi: external-access password cleared");
                self.bump_config();
                Response::ExternalPassword(state)
            }
            Err(message) => Response::Error { message },
        }
    }

    /// FR-52 — report gates 3 and 4 as this device sees them.
    ///
    /// Reads the config FILE rather than a boot-time snapshot, for the same
    /// reason [`config_entries`](Self::config_entries) does: an edit made since
    /// startup is exactly what the operator is checking for, and a snapshot
    /// would answer with the state they are trying to change.
    async fn external_password_status(&self) -> Response {
        let Some((path, lock)) = self.config_persist.as_ref() else {
            // No config path: report the build's capability truthfully and the
            // rest as unknown-but-closed. An `Error` here would make "is this
            // supported?" unanswerable, which is the one thing the caller came
            // to ask.
            return Response::ExternalPassword(ExternalPasswordState {
                supported: cfg!(feature = "external-access"),
                ..Default::default()
            });
        };
        let _guard = lock.lock().await;
        let path = path.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            crate::config::load(&path).map_err(|e| format!("loading config: {e:#}"))
        })
        .await
        .unwrap_or_else(|e| Err(format!("config load task join: {e}")));
        match loaded {
            Ok(cfg) => Response::ExternalPassword(external_password_state(&cfg)),
            Err(message) => Response::Error { message },
        }
    }

    /// S2 — bounded log tail for the desktop's log viewer. The daemon
    /// resolves the source from ITS OWN perspective (role-correct dirs,
    /// SYSTEM-profile paths the desktop can't even read), caps the
    /// response, and the client polls `size` for follow.
    async fn tail_log(&self, source: &str, max_bytes: Option<u64>) -> Response {
        const CAP_MAX: u64 = 64 * 1024;
        const CAP_DEFAULT: u64 = 32 * 1024;
        let cap = max_bytes.unwrap_or(CAP_DEFAULT).clamp(512, CAP_MAX);
        let source = source.to_string();
        tokio::task::spawn_blocking(move || {
            let Some(path) = crate::logging::tail_source_path(&source) else {
                return Response::Error {
                    message: format!(
                        "no log file for source {source:?} (expected daemon | service | panic)"
                    ),
                };
            };
            match crate::logging::read_tail(&path, cap) {
                Ok((size, content)) => Response::LogTail {
                    path: path.display().to_string(),
                    size,
                    content,
                },
                Err(e) => Response::Error {
                    message: format!("reading {}: {e}", path.display()),
                },
            }
        })
        .await
        .unwrap_or_else(|e| Response::Error {
            message: format!("log tail task join: {e}"),
        })
    }

    #[cfg(feature = "recording")]
    async fn record_start(&self, opts: tunnel_core::localapi::RecordStartOpts) -> Response {
        match &self.recorder {
            Some(r) => {
                let resp = r.start(opts).await;
                if !matches!(resp, Response::Error { .. }) {
                    self.bump_sessions();
                }
                resp
            }
            None => recording_unavailable(),
        }
    }

    #[cfg(feature = "recording")]
    async fn record_stop(&self) -> Response {
        match &self.recorder {
            Some(r) => {
                let resp = r.stop().await;
                if !matches!(resp, Response::Error { .. }) {
                    self.bump_sessions();
                }
                resp
            }
            None => recording_unavailable(),
        }
    }

    #[cfg(feature = "recording")]
    async fn record_status(&self) -> Response {
        match &self.recorder {
            Some(r) => r.status(),
            None => Response::Recording(tunnel_core::localapi::RecordingState::unavailable(
                tunnel_core::localapi::NO_RECORDER,
            )),
        }
    }

    /// FR-92 — keep busy's state, for the tray and `mh keep-busy`.
    async fn keep_busy_status(&self) -> Response {
        Response::KeepBusy(self.keep_busy_answer(false).await)
    }

    /// FR-92 — the person at the machine stops keep busy. Waits (briefly)
    /// for the engine, so the answer usually already reads "off".
    async fn keep_busy_off(&self) -> Response {
        let info = self.keep_busy_answer(true).await;
        tracing::info!(on = info.on, "localapi: keep busy stopped at this computer");
        self.bump_sessions();
        Response::KeepBusy(info)
    }

    /// FR-92 P10 — the person at the console turns keep busy on. The
    /// dispatcher has already refused root, services and other sessions —
    /// but not a `mh exec` on Windows, which runs in the console session
    /// (FR-92 §3g).
    ///
    /// ⚠️ Never relayed to a supervised Mac's GUI worker: the person's own
    /// clients reach the worker's socket directly, and nothing that can only
    /// reach the root daemon may start synthetic input. That daemon's own
    /// engine never runs, so it says where to turn it on instead.
    async fn keep_busy_on(&self, opts: tunnel_core::localapi::KeepBusyStartOpts) -> Response {
        if self.keep_busy_worker.is_some() {
            return Response::Error {
                message:
                    "keep busy runs in this Mac's GUI session: turn it on from the MeshHarbor \
                          menu-bar app, or with `mh keep-busy on` as yourself"
                        .into(),
            };
        }
        match crate::keep_busy::start_locally_and_wait(&opts, crate::keep_busy::LOCAL_OFF_WAIT)
            .await
        {
            Ok(s) => {
                tracing::info!(
                    on = s.on,
                    reason = s.reason.map(|r| r.wire()).unwrap_or("-"),
                    "localapi: keep busy turned on at this computer"
                );
                self.bump_sessions();
                Response::KeepBusy(crate::keep_busy::local_info(&s))
            }
            Err(message) => Response::Error { message },
        }
    }

    #[cfg(feature = "recording")]
    async fn recordings_list(&self) -> Response {
        match &self.recorder {
            Some(r) => r.list().await,
            None => recording_unavailable(),
        }
    }

    #[cfg(feature = "recording")]
    async fn recording_delete(&self, name: &str) -> Response {
        match &self.recorder {
            Some(r) => {
                let resp = r.delete(name).await;
                if !matches!(resp, Response::Error { .. }) {
                    self.bump_sessions();
                }
                resp
            }
            None => recording_unavailable(),
        }
    }

    /// FR-84 D3 — "Apply now": restart this daemon through its supervisor.
    ///
    /// LocalAPI-only by construction: no server message reaches this, and
    /// remote configuration never restarts a daemon (docs/remote-config.md
    /// §7b). Refused unless a supervisor was PROVEN at startup, the device
    /// allows it (`local_restart_enabled`, read from the file for this
    /// request), nothing would be lost (a recording), and the last accepted
    /// restart — recorded on disk, so it binds the relaunched process too —
    /// is at least `RESTART_MIN_INTERVAL` old. Under systemd the unit's
    /// effective policy is read back before anything is promised.
    ///
    /// Accepting records the request durably FIRST (a restart that could not
    /// be recorded must not happen — the record is the loop bound), then arms
    /// the exit code and answers. The shutdown itself starts in
    /// [`Self::restart_commit`], after the answer is written.
    async fn access_ready(&self, agent_id: &str) -> Response {
        let Some(orgs) = self.orgs.as_ref() else {
            return Response::Error {
                message: "organization runtime state unavailable".into(),
            };
        };
        // Snapshot org metadata and drop `orgs` before touching `org_views` or
        // `overlay` so `orgs` and `org_views` are never nested.
        let (enabled, primary, label, connected, terminal, overlay_mode, live_netmap_applied) = {
            let Ok(orgs) = orgs.lock() else {
                return Response::Error {
                    message: "organization runtime state unavailable".into(),
                };
            };
            let Some(org) = orgs.iter().find(|org| org.agent_id == agent_id) else {
                return Response::Error {
                    message: "target organization is not in this daemon".into(),
                };
            };
            let terminal = org
                .terminal_error
                .lock()
                .map(|error| error.is_some())
                .unwrap_or(true);
            (
                org.enabled,
                org.primary,
                org.label.clone(),
                org.connected.load(Ordering::SeqCst),
                terminal,
                org.overlay_mode,
                org.live_netmap_applied.load(Ordering::SeqCst),
            )
        };
        if !enabled {
            return Response::AccessReady {
                agent_id: agent_id.into(),
                ready: true,
                overlay_required: false,
            };
        }
        let view = if primary {
            Some(self.overlay.borrow().clone())
        } else {
            let rx = self.org_views.as_ref().and_then(|views| {
                views.lock().ok().and_then(|views| {
                    views
                        .iter()
                        .find(|(l, _)| l == &label)
                        .map(|(_, rx)| rx.clone())
                })
            });
            rx.map(|rx| rx.borrow().clone())
        };
        let (ready, overlay_required) = access_runtime_ready(
            connected,
            terminal,
            overlay_mode,
            view.as_ref(),
            live_netmap_applied,
            cfg!(any(feature = "overlay-l3", feature = "overlay-netstack")),
        );
        Response::AccessReady {
            agent_id: agent_id.into(),
            ready,
            overlay_required,
        }
    }

    async fn close_access(&self, invite_id: &str, revision: u32) -> Response {
        let close = async {
            if !crate::exec_service::valid_object_id(invite_id) {
                return Err("invalid invitation id".to_string());
            }
            let Some((path, lock)) = self.config_persist.as_ref() else {
                return Err("this daemon has no authoritative config".into());
            };
            let cfg = {
                let _guard = lock.lock().await;
                crate::config::load(path).map_err(|e| e.to_string())?
            };
            let mut identities = Vec::new();
            if !cfg.agent_token.trim().is_empty() {
                identities.push((cfg.server_url.clone(), cfg.agent_token.clone()));
            }
            identities.extend(
                cfg.orgs
                    .iter()
                    .filter(|org| !org.agent_token.trim().is_empty())
                    .map(|org| (org.server_url.clone(), org.agent_token.clone())),
            );
            let mut matched = false;
            for (server, token) in identities {
                let info = meshharbor_node_core::device_invite::self_status(&server, &token)
                    .await
                    .map_err(|e| e.to_string())?;
                if info.as_ref().is_some_and(|info| {
                    info.grants.iter().any(|grant| {
                        grant.invite_id == invite_id
                            && grant.features_revision == revision
                            && grant.revocation_pending
                    })
                }) {
                    matched = true;
                    break;
                }
            }
            if !matched {
                return Err("no exact live pending host request; refresh before retrying".into());
            }
            // Ordinary daemon and separate SYSTEM scopes must both finish.
            // Running these concurrently lets buffered SSH commands be cancelled
            // by the exec engine while the SSH registry waits for its task.
            let (ssh, exec, service) = tokio::join!(
                crate::ssh::close_all_and_wait(),
                crate::exec::shared().close_all_and_wait(),
                crate::exec_service::close_access(invite_id, revision)
            );
            ssh?;
            exec?;
            service?;
            Ok::<(), String>(())
        }
        .await;
        match close {
            Ok(()) => {
                self.bump_config();
                self.bump_sessions();
                Response::AccessClosed {
                    invite_id: invite_id.into(),
                    features_revision: revision,
                }
            }
            Err(message) => Response::Error {
                message: format!("access policy remains pending: {message}"),
            },
        }
    }

    async fn restart_daemon(&self, reason: &str) -> Response {
        use crate::supervision as sup;
        let refuse = |message: String| Response::Error { message };
        let Some(restart) = self.restart.as_ref() else {
            return refuse("restarting is not available on this daemon".into());
        };
        let Some((config_path, lock)) = self.config_persist.as_ref() else {
            return refuse("restarting is not available on this daemon (no config)".into());
        };
        let reason = sup::sanitize_reason(reason);
        let inner = &restart.inner;
        let _one_at_a_time = inner.decide.lock().await;

        // The kill switch, from the FILE — the key is live, so an owner's
        // edit is in force for the very next request.
        let enabled = {
            let _guard = lock.lock().await;
            let path = config_path.clone();
            match tokio::task::spawn_blocking(move || crate::config::load(&path)).await {
                Ok(Ok(cfg)) => cfg.local_restart_enabled,
                Ok(Err(e)) => {
                    return refuse(format!(
                        "could not read local_restart_enabled from {}: {e:#}",
                        config_path.display()
                    ));
                }
                Err(e) => return refuse(format!("config read task: {e}")),
            }
        };
        let record_path = inner.record_path.clone();
        let last =
            match tokio::task::spawn_blocking(move || sup::read_last_request(&record_path)).await {
                Ok(Ok(last)) => last,
                Ok(Err(e)) => {
                    return refuse(format!(
                        "could not read the last restart's record ({e}) — refusing, because that \
                     record is what keeps a restart loop impossible"
                    ));
                }
                Err(e) => return refuse(format!("restart record task: {e}")),
            };
        #[cfg(feature = "recording")]
        let recording = crate::recording::manager::is_recording();
        #[cfg(not(feature = "recording"))]
        let recording = false;
        let now_ms = unix_now_ms();
        let inputs = sup::RestartInputs {
            supervision: inner.supervision,
            enabled,
            last_request_ms: last,
            now_ms,
            uptime: inner.started.elapsed(),
            recording,
            already_accepted: inner.accepted.get().is_some(),
        };
        let supervisor = inner.supervision.wire();
        let refused = |why: String| {
            tracing::info!(%reason, supervisor, refusal = %why, "restart requested through the LocalAPI: refused");
            refuse(why)
        };
        let plan = match sup::decide_restart(&inputs) {
            Ok(plan) => plan,
            Err(why) => return refused(why),
        };
        // #1684 — a systemd unit also tells us how long a stop+relaunch may
        // take (`TimeoutStopSec + RestartSec`), so the caller can wait that
        // long instead of a fixed guess. `None` for every other supervisor and
        // when systemd did not report the timers — the caller keeps its
        // default. Additive on the wire.
        let mut restart_within_s: Option<u64> = None;
        if let sup::Supervision::Systemd(unit) = inner.supervision {
            match sup::confirm_systemd(unit, plan.exit_code).await {
                Ok(within) => restart_within_s = within,
                Err(why) => return refused(why),
            }
        }
        let record = sup::RestartRecord {
            at_ms: now_ms,
            pid: std::process::id(),
            supervisor: plan.supervisor.to_string(),
            reason: reason.clone(),
        };
        let record_path = inner.record_path.clone();
        match tokio::task::spawn_blocking(move || sup::write_record(&record_path, &record)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                return refused(format!(
                    "could not record this restart ({e}) — refusing, because that record is \
                     what keeps a restart loop impossible"
                ));
            }
            Err(e) => return refused(format!("restart record task: {e}")),
        }
        // Armed. From here the process WILL restart: `restart_commit` starts
        // the shutdown once this answer is written, and the fallback below
        // covers a connection that never gets that far.
        let _ = inner.accepted.set(plan.exit_code);
        tracing::info!(
            %reason,
            supervisor,
            restart_by = plan.restart_by,
            exit_code = plan.exit_code,
            "restart requested through the LocalAPI: accepted — leaving once the answer is written"
        );
        let fallback = restart.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RESTART_COMMIT_FALLBACK).await;
            fallback.commit();
        });
        Response::DaemonRestarting {
            supervisor: plan.supervisor.to_string(),
            restart_by: plan.restart_by.to_string(),
            exit_code: plan.exit_code,
            pid: std::process::id(),
            started_at_ms: self.started_at_ms,
            restart_within_s,
        }
    }

    /// FR-84 D3 — the `DaemonRestarting` answer is written: start the
    /// graceful shutdown (no-op unless a restart was accepted).
    fn restart_commit(&self) {
        if let Some(restart) = self.restart.as_ref() {
            restart.commit();
        }
    }

    async fn grants_pair(&self, tenant_id: Option<&str>) -> Response {
        let target = match self.pairing_enrollment(tenant_id) {
            Ok(target) => target,
            Err(refusal) => return refusal,
        };
        let result = target
            .http
            .grants_pair(meshharbor_node_core::http_client::builder())
            .await;
        // A sign-out, re-join or containment change may have raced the POST.
        match self.pairing_enrollment(tenant_id) {
            Ok(current) if target.same_enrollment(&current) => {}
            Ok(_) => {
                return Response::Error {
                    message: "local enrollment changed during grant pairing".into(),
                };
            }
            Err(refusal) => return refusal,
        }
        match result {
            Ok(pair) => Response::GrantsPair(pair),
            Err(message) => Response::Error { message },
        }
    }

    /// Fleet RPC — relay an exec to another device over this daemon's own
    /// agent WS and wait for the answer.
    ///
    /// The daemon is the right actor for three reasons: it already holds an
    /// authenticated server connection (so the CLI needs no credentials of its
    /// own), the server can resolve THIS device's owner as the acting
    /// principal, and the answer arrives asynchronously on the WS receive path
    /// where only the daemon can catch it.
    ///
    /// Note the trust boundary here is deliberately NOT just the pipe ACL,
    /// unlike every other mutating verb: being on this box is not by itself
    /// authority to run commands on a different one. The server applies all
    /// four gates and additionally requires this device to be blessed with
    /// `ExecPolicy::can_originate`.
    async fn exec_remote(
        &self,
        node: &str,
        shell: &str,
        command: &str,
        timeout_ms: u64,
        two_factor_code: Option<&str>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(sink) = self.tunnel_hub.sink_now() else {
            if let Some(tid) = self.current_tenant_id() {
                let nid = self.current_node_id();
                let org_key = crate::config::AgentConfig::runtime_org_key(&tid, &nid);
                return crate::p2pctl::exec_offline(
                    &org_key,
                    node,
                    shell,
                    command,
                    timeout_ms,
                    two_factor_code,
                )
                .await;
            }
            return Response::Error {
                message: "not connected to the server — remote commands need the control \
                          connection (check `mh status`)"
                    .into(),
            };
        };

        let request_id = meshharbor_id::ObjectId::new().to_hex();
        // Register the waiter BEFORE sending, or a fast answer could arrive
        // with nowhere to go.
        let (_guard, rx) = crate::exec::expect_response(&request_id);

        if sink
            .send(meshharbor_remote_control::ClientMsg::RpcExecRequest {
                two_factor_code: two_factor_code
                    .map(|c| meshharbor_remote_control::models::Confidential(c.to_string())),
                request_id: request_id.clone(),
                target: node.to_string(),
                shell: shell.to_string(),
                command: command.to_string(),
                timeout_ms,
            })
            .await
            .is_err()
        {
            return Response::Error {
                message: "the server connection dropped while sending the command".into(),
            };
        }

        // Our own patience: the command's budget, the server's grace, plus
        // slack for the two extra WS hops this leg adds over the HTTP path.
        let budget = meshharbor_remote_control::models::exec_limits::clamp_timeout_ms(timeout_ms);
        let deadline = Duration::from_millis(budget) + Duration::from_secs(30);
        let outcome = match tokio::time::timeout(deadline, rx).await {
            Ok(Ok(o)) => o,
            // The waiter was dropped without a value — only happens if the
            // signalling loop tore down mid-flight.
            Ok(Err(_)) => crate::exec::ExecOutcome {
                error: Some("the server connection dropped while awaiting the result".into()),
                ..Default::default()
            },
            Err(_) => crate::exec::ExecOutcome {
                error: Some(format!(
                    "no answer from {node} within {}s",
                    deadline.as_secs()
                )),
                ..Default::default()
            },
        };

        Response::ExecResult {
            request_id,
            node: node.to_string(),
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            truncated: outcome.truncated,
            duration_ms: outcome.duration_ms,
            error: outcome.error,
        }
    }

    /// MeshHarbor SSH (P6b) — relay a grant request over this device's control
    /// WS and hand the answer back to the local caller.
    ///
    /// The public key is the CALLER's; the daemon never sees the private half,
    /// so a grant observed anywhere along this path is useless on its own.
    async fn ssh_session(
        &self,
        node: &str,
        public_key: &str,
        session_secs: u64,
        two_factor_code: Option<&str>,
        supports_shared_bridge: bool,
    ) -> Response {
        self.ssh_session_for_user(
            node,
            public_key,
            session_secs,
            two_factor_code,
            supports_shared_bridge,
            None,
        )
        .await
    }

    async fn ssh_session_for_user(
        &self,
        node: &str,
        public_key: &str,
        session_secs: u64,
        two_factor_code: Option<&str>,
        supports_shared_bridge: bool,
        requested_account: Option<&str>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some(sink) = self.tunnel_hub.sink_now() else {
            if let Some(tid) = self.current_tenant_id() {
                let nid = self.current_node_id();
                let org_key = crate::config::AgentConfig::runtime_org_key(&tid, &nid);
                return crate::p2pctl::ssh_session_offline(
                    &org_key,
                    node,
                    public_key,
                    session_secs,
                    two_factor_code,
                )
                .await;
            }
            return Response::Error {
                message: "not connected to the server — SSH grants need the control \
                          connection (check `mh status`)"
                    .into(),
            };
        };

        let request_id = meshharbor_id::ObjectId::new().to_hex();
        // Register the waiter BEFORE sending, or a fast answer could arrive
        // with nowhere to go.
        let (_guard, rx) = crate::ssh_origin::expect_response(&request_id);

        if sink
            .send(meshharbor_remote_control::ClientMsg::SshRequest {
                two_factor_code: two_factor_code
                    .map(|c| meshharbor_remote_control::models::Confidential(c.to_string())),
                request_id: request_id.clone(),
                target: node.to_string(),
                public_key: public_key.to_string(),
                session_secs,
                supports_shared_bridge,
                requested_account: requested_account
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                // A person's request: no agent session's ticket (FR-90 P3-8).
            })
            .await
            .is_err()
        {
            return Response::Error {
                message: "the server connection dropped while requesting the session".into(),
            };
        }

        // Short on purpose: this is a gate decision plus one push to the
        // target, not a command that runs. A grant also expires in ~60 s, so
        // waiting minutes for one would hand back something already dead.
        let deadline = std::time::Duration::from_secs(30);
        let answer = match tokio::time::timeout(deadline, rx).await {
            Ok(Ok(a)) => a,
            Ok(Err(_)) => crate::ssh_origin::SshGrantAnswer {
                error: Some("the server connection dropped while awaiting the grant".into()),
                ..Default::default()
            },
            Err(_) => crate::ssh_origin::SshGrantAnswer {
                error: Some(format!(
                    "no answer about {node} within {}s",
                    deadline.as_secs()
                )),
                ..Default::default()
            },
        };

        let (kwg_ifname, kwg_local_ip, kwg_peer_ip) = if answer.error.is_none()
            && let Some(tid) = self.current_tenant_id()
            && let Some(peer_ip) = answer
                .address
                .as_deref()
                .and_then(|s| s.trim().parse::<std::net::IpAddr>().ok())
        {
            let org_key =
                crate::config::AgentConfig::runtime_org_key(&tid, &self.current_node_id());
            match crate::kwg_fastlane::active_peer_endpoint(&org_key, peer_ip) {
                Some((ifname, local_ip, target_kwg_ip)) => (
                    Some(ifname),
                    Some(local_ip.to_string()),
                    Some(target_kwg_ip.to_string()),
                ),
                None => (None, None, None),
            }
        } else {
            (None, None, None)
        };

        let current_config_rev = self.revisions_tx.borrow().config_rev;
        let (bulk_v3_allowed, bulk_v3_max_lanes, bulk_v3_session_ref) = if answer.error.is_none()
            && answer.bulk_v3_allowed
            && !self.is_receive_only()
            && !self.is_primary_retired()
            && let Some(ref ssh_grant_id) = answer.grant_id
            && !ssh_grant_id.trim().is_empty()
            && let Some(grant) = answer.bulk_v3_grant
        {
            // P0-3: Verify grant matches a live, non-retired enrollment on this daemon
            // before registering the origin session!
            if !is_bulk_v3_enrollment_active(self, &grant.tenant_id, &grant.source_device_id) {
                (false, None, None)
            } else {
                match crate::bulk_v3_broker::origin_broker().register_session(
                    ssh_grant_id.clone(),
                    grant,
                    node,
                    self.is_receive_only(),
                    current_config_rev,
                ) {
                    Some((sess_ref, max_lanes)) => (true, Some(max_lanes), Some(sess_ref)),
                    None => (false, None, None),
                }
            }
        } else {
            (false, None, None)
        };

        let shared_bridge = if answer.error.is_none()
            && !self.is_receive_only()
            && !self.is_primary_retired()
        {
            answer.shared_bridge
        } else {
            None
        };

        Response::SshSession {
            request_id,
            node: node.to_string(),
            address: answer.address,
            port: answer.port,
            host_pubkey: answer.host_pubkey,
            grant_id: answer.grant_id,
            expires_at_ms: answer.expires_at_ms,
            error: answer.error,
            two_factor: answer.two_factor,
            resume: answer.resume,
            kwg_ifname,
            kwg_local_ip,
            kwg_peer_ip,
            bulk_v3_allowed,
            bulk_v3_max_lanes,
            bulk_v3_session_ref,
            shared_bridge,
        }
    }

    async fn bulk_v3_plan(&self, session_ref: &str, requested_lanes: u8) -> Response {
        let broker = crate::bulk_v3_broker::origin_broker();
        if let Some((tid, dev_id)) = broker.session_enrollment_identity(session_ref)
            && !is_bulk_v3_enrollment_active(self, &tid, &dev_id)
        {
            broker
                .revoke_session(session_ref, "active_enrollment_mismatch_or_retired")
                .await;
            return Response::BulkV3Error {
                code: "authorization_revoked".to_owned(),
                hard_deny: true,
                allows_fallback: false,
                message: "bulk v3 plan refused: daemon active enrollment changed or retired"
                    .to_owned(),
            };
        }
        let current_config_rev = self.revisions_tx.borrow().config_rev;
        broker
            .plan(
                session_ref,
                requested_lanes,
                self.is_receive_only(),
                self.is_primary_retired(),
                current_config_rev,
            )
            .await
    }

    async fn bulk_v3_open_lane(
        &self,
        peer_uid: Option<u32>,
        session_ref: &str,
        bundle_id: &str,
        lane_index: u8,
        lane_count: u8,
        manifest_hash_hex: Option<&str>,
        bounded_transfer_bytes: Option<u64>,
    ) -> Response {
        let broker = crate::bulk_v3_broker::origin_broker();
        if let Some((tid, dev_id)) = broker.session_enrollment_identity(session_ref)
            && !is_bulk_v3_enrollment_active(self, &tid, &dev_id)
        {
            broker
                .revoke_session(session_ref, "active_enrollment_mismatch_or_retired")
                .await;
            return Response::BulkV3Error {
                code: "authorization_revoked".to_owned(),
                hard_deny: true,
                allows_fallback: false,
                message: "bulk v3 lane open refused: daemon active enrollment changed or retired"
                    .to_owned(),
            };
        }
        let current_config_rev = self.revisions_tx.borrow().config_rev;
        broker
            .open_lane(
                peer_uid,
                session_ref,
                bundle_id,
                lane_index,
                lane_count,
                manifest_hash_hex,
                bounded_transfer_bytes,
                self.is_receive_only(),
                self.is_primary_retired(),
                current_config_rev,
            )
            .await
    }

    async fn bulk_v3_close_flow(&self, session_ref: &str, flow_id: &str) -> Response {
        let ok = crate::bulk_v3_broker::origin_broker()
            .close_flow(session_ref, flow_id)
            .await;
        Response::BulkV3Closed { ok }
    }

    /// FR-84 D5b — the devices this device may see, asked of the org's
    /// server with the org's agent token (`self_view.rs`). Read-only; the
    /// token never crosses the pipe.
    ///
    /// FR-97 P2g — on a Mac's per-user half, which has no overlay node, the
    /// server's answer is this device alone (`no_node`); the machine's view is
    /// the root half's, asked over its person socket
    /// ([`crate::person_socket::or_machine_view`]).
    async fn devices(&self, org: &str, query: &tunnel_core::localapi::DevicesQuery) -> Response {
        if self.is_receive_only() {
            let mut page = self.temporary_devices_page(org, query);
            page.overlay = "receive_only".into();
            return Response::Devices(Box::new(page));
        }
        if self.is_org_primary(org) && self.is_primary_retired() {
            return Response::Upstream {
                code: "unauthorized".into(),
                message: "this device's personal enrollment was retired; waiting for daemon reload"
                    .into(),
                status: Some(401),
            };
        }
        if self.is_org_label_temporary(org) {
            return Response::Devices(Box::new(self.temporary_devices_page(org, query)));
        }
        let own = match &self.self_view {
            Some(view) => {
                // FR-139 — when this org's control WS is known offline, skip
                // the 5 s HTTP connect timeout and synthesize the DevicesPage
                // directly from live direct overlay peers + authenticated
                // `p2pctl::query_device_info` so `mh rdp` (1.5 s budget) and
                // Companion stay fast without WAN.
                if let Some((connected, _tenant, _aid)) = self.org_connection_and_identity(org)
                    && !connected
                    && let Some(page) = self.synthesize_offline_devices_page(org, query).await
                {
                    Response::Devices(Box::new(page))
                } else {
                    let resp = view.devices(org, query).await;
                    if matches!(resp, Response::Upstream { ref code, .. } if code == "server_unreachable")
                        && let Some(page) = self.synthesize_offline_devices_page(org, query).await
                    {
                        Response::Devices(Box::new(page))
                    } else {
                        resp
                    }
                }
            }
            None => Response::Upstream {
                code: "unsupported".into(),
                message: "this daemon was started without a server identity to ask".into(),
                status: None,
            },
        };
        let req = tunnel_core::localapi::Request::Devices {
            org: org.to_string(),
            page: query.page,
            per_page: query.per_page,
            q: query.q.clone(),
            sort: query.sort.clone(),
            dir: query.dir.clone(),
            presence: query.presence.clone(),
            access: query.access.clone(),
            os: query.os.clone(),
            role: query.role.clone(),
            tag: query.tag.clone(),
            scope: query.scope.clone(),
            owner: query.owner.clone(),
        };
        crate::person_socket::or_machine_view(own, req, self.is_receive_only()).await
    }

    /// FR-84 D5b — the mesh graph for the same set (and, FR-97 P2g, the
    /// machine's on a Mac's per-user half, as [`Self::devices`]).
    async fn mesh(&self, org: &str) -> Response {
        if self.is_receive_only() {
            return Response::Mesh(Box::new(tunnel_core::localapi::MeshView {
                org: Self::resolved_org_label(org),
                enabled: false,
                overlay: "receive_only".into(),
                ..Default::default()
            }));
        }
        if self.is_org_primary(org) && self.is_primary_retired() {
            return Response::Upstream {
                code: "unauthorized".into(),
                message: "this device's personal enrollment was retired; waiting for daemon reload"
                    .into(),
                status: Some(401),
            };
        }
        if self.is_org_label_temporary(org) {
            return Response::Mesh(Box::new(tunnel_core::localapi::MeshView {
                org: Self::resolved_org_label(org),
                enabled: false,
                ..Default::default()
            }));
        }
        let own = match &self.self_view {
            Some(view) => view.mesh(org).await,
            None => Response::Upstream {
                code: "unsupported".into(),
                message: "this daemon was started without a server identity to ask".into(),
                status: None,
            },
        };
        let req = tunnel_core::localapi::Request::Mesh {
            org: org.to_string(),
        };
        crate::person_socket::or_machine_view(own, req, self.is_receive_only()).await
    }

    /// FR-139 — live or cached GPU fleet view from `/api/agent/self/gpu/fleet`
    /// (and, on a Mac's per-user half, forwarded through the root half).
    async fn gpu_fleet(
        &self,
        org: &str,
        live: bool,
        wait_ms: u32,
        hosts: &[String],
        interval_ms: Option<u32>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_org_primary(org) && self.is_primary_retired() {
            return Response::Upstream {
                code: "unauthorized".into(),
                message: "this device's personal enrollment was retired; waiting for daemon reload"
                    .into(),
                status: Some(401),
            };
        }
        if self.is_org_label_temporary(org) {
            return Response::GpuFleet(Box::new(tunnel_core::localapi::GpuFleetPage {
                org: Self::resolved_org_label(org),
                ..Default::default()
            }));
        }
        let own = match &self.self_view {
            Some(view) => view.gpu_fleet(org, live, wait_ms, hosts, interval_ms).await,
            None => Response::Upstream {
                code: "unsupported".into(),
                message: "this daemon was started without a server identity to ask".into(),
                status: None,
            },
        };
        let req = tunnel_core::localapi::Request::GpuFleet {
            org: org.to_string(),
            live,
            wait_ms,
            hosts: hosts.to_vec(),
            interval_ms,
        };
        crate::person_socket::or_machine_view(own, req, self.is_receive_only()).await
    }

    /// FR-139 — per-Linux-user GPU·h usage table from `/api/agent/self/gpu/users`.
    async fn gpu_users(&self, org: &str, range: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_org_primary(org) && self.is_primary_retired() {
            return Response::Upstream {
                code: "unauthorized".into(),
                message: "this device's personal enrollment was retired; waiting for daemon reload"
                    .into(),
                status: Some(401),
            };
        }
        if self.is_org_label_temporary(org) {
            return Response::GpuUsers(tunnel_core::localapi::GpuUsersPage {
                org: Self::resolved_org_label(org),
                range: range.to_string(),
                ..Default::default()
            });
        }
        let own = match &self.self_view {
            Some(view) => view.gpu_users(org, range).await,
            None => Response::Upstream {
                code: "unsupported".into(),
                message: "this daemon was started without a server identity to ask".into(),
                status: None,
            },
        };
        let req = tunnel_core::localapi::Request::GpuUsers {
            org: org.to_string(),
            range: range.to_string(),
        };
        crate::person_socket::or_machine_view(own, req, self.is_receive_only()).await
    }

    async fn invitations_list(&self) -> Response {
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        let _guard = lock.lock().await;
        match list_invitations_at_config(path) {
            Ok(info) => Response::Invitations(info),
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        }
    }

    async fn management_status(&self) -> Response {
        self.management_view(None).await
    }

    async fn set_management(
        &self,
        agent_id: &str,
        tenant_id: &str,
        server_url: &str,
        revision: &str,
        enabled: bool,
    ) -> Response {
        if enabled && self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let _guard = self.feature_transition.lock().await;
        self.management_view(Some(management::Change {
            agent_id, tenant_id, server_url, revision, enabled,
        })).await
    }

    async fn join_managed(&self, code: &str, device_name: &str, server: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let _enroll_guard = match self.enrollment_gate.as_ref() {
            Some(g) => Some(g.lock().await),
            None => None,
        };
        let _guard = self.feature_transition.lock().await;
        self.accept_management(code, device_name, server).await
    }

    async fn join_invite(
        &self,
        code: &str,
        device_name: Option<&str>,
        features: Option<&serde_json::Value>,
        server: Option<&str>,
    ) -> Response {
        // MeshHarbor v7.18 (P1-7) — a live Guest daemon runs under strict
        // `ReceiveOnly` containment, yet local invitation acceptance
        // (`JoinInvite`) must remain permitted so the user can transition
        // cleanly from Guest -> Invitation via Desktop or `mh join`.
        // Non-guest contained devices remain strictly refused.
        if self.is_receive_only() && !self.is_guest_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let _enroll_guard = match self.enrollment_gate.as_ref() {
            Some(g) => Some(g.lock().await),
            None => None,
        };
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        let selected = match parse_invite_features_value(features) {
            Ok(f) => f,
            Err(e) => {
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
        };
        match join_invite_at_config(path, Some(lock), code, device_name, selected, server, true)
            .await
        {
            Ok(outcome) => {
                let mut restart_triggered = false;
                if outcome.needs_restart
                    && let Some(restart) = self.restart.as_ref()
                {
                    if restart.supervision().restart_by() == "supervisor" {
                        match restart
                            .arm_from_within("invitation changed this machine's enrollments")
                            .await
                        {
                            Ok(_) => restart_triggered = true,
                            Err(reason) => {
                                tracing::warn!(
                                    %reason,
                                    "join_invite: restart after enrollment change was refused"
                                );
                            }
                        }
                    } else {
                        tracing::info!(
                            "join_invite: deferring caller-driven restart (Windows Scheduled Task)"
                        );
                    }
                }
                let restart_needed = outcome.needs_restart && !restart_triggered;
                self.bump_config();
                self.bump_status();
                Response::JoinInviteResult(tunnel_core::localapi::JoinInviteResult {
                    agent_id: outcome.agent_id,
                    invite_id: outcome.invite_id,
                    inviter: outcome.inviter,
                    org: outcome.org,
                    access_until_ms: outcome.access_until_ms,
                    attached: outcome.attached,
                    restart_triggered,
                    restart_needed,
                })
            }
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        }
    }

    async fn leave_invite(&self, invite_id: Option<&str>, all: bool) -> Response {
        let _leave_guard = enter_leave_rpc_guard();
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        match leave_invite_at_config(path, Some(lock), invite_id, all).await {
            Ok(outcome) => {
                let drain_res = if outcome.signed_out || outcome.ended_primary {
                    self.retire_primary_runtime().await
                } else {
                    Ok(())
                };
                let (restart_triggered, restart_needed) = if outcome.signed_out {
                    self.try_arm_supervisor_restart("left last invitation; entering standby")
                        .await
                } else if outcome.ended_any_enrollment {
                    self.try_arm_supervisor_restart("left an invitation; reloading enrollments")
                        .await
                } else {
                    (false, false)
                };
                if let Err(drain_err) = drain_res {
                    return Response::Error {
                        message: format!(
                            "invitation retired on disk, but primary runtime drain did not complete ({drain_err}); restart the daemon to finish cleanup"
                        ),
                    };
                }
                self.bump_config();
                self.bump_status();
                Response::LeaveInviteResult {
                    left: outcome.left,
                    signed_out: outcome.signed_out,
                    restart_triggered,
                    restart_needed,
                }
            }
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        }
    }

    fn require_elevated_windows_invites(&self) -> bool {
        self.restart.as_ref().is_some_and(|r| {
            matches!(r.supervision(), crate::supervision::Supervision::WindowsScm)
        })
    }

    async fn person_at_own_screen(&self, uid: u32) -> bool {
        // Linux: the person socket follows the first active graphical
        // session, and a seatless remote desktop is one. Only `seat0`'s
        // person may pair without elevation. logind is asked off the
        // runtime, and one that does not answer in time is a "no".
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            let asked = tokio::task::spawn_blocking(move || crate::companion::seat0_is(uid));
            matches!(
                tokio::time::timeout(Duration::from_secs(5), asked).await,
                Ok(Ok(true))
            )
        }
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        {
            let _ = uid;
            true
        }
    }

    async fn sign_out_personal(
        &self,
        expected_agent_id: Option<&str>,
        expected_server_url: Option<&str>,
        expected_generation: Option<&str>,
    ) -> Response {
        self.sign_out_personal_with_options(
            expected_agent_id,
            expected_server_url,
            expected_generation,
            false,
        )
        .await
    }

    async fn sign_out_personal_with_options(
        &self,
        expected_agent_id: Option<&str>,
        expected_server_url: Option<&str>,
        expected_generation: Option<&str>,
        clear_guest_invites: bool,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let _enroll_guard = match self.enrollment_gate.as_ref() {
            Some(g) => Some(g.lock().await),
            None => None,
        };
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        let expected = SignOutExpectation {
            expected_agent_id,
            expected_server_url,
            expected_generation,
        };
        if !clear_guest_invites {
            match sign_out_personal_with_options_at_config(path, Some(lock), expected, false).await
            {
                Ok(outcome) => {
                    if outcome.stale {
                        return Response::PersonalSignedOut(
                            tunnel_core::localapi::PersonalSignOutResult {
                                signed_out: false,
                                stale: true,
                                promoted_temporary: false,
                                restart_triggered: false,
                                restart_needed: false,
                            },
                        );
                    }
                    if !outcome.changed {
                        return Response::PersonalSignedOut(
                            tunnel_core::localapi::PersonalSignOutResult {
                                signed_out: outcome.signed_out,
                                stale: false,
                                promoted_temporary: false,
                                restart_triggered: false,
                                restart_needed: false,
                            },
                        );
                    }
                    let drain_res = self.retire_primary_runtime().await;
                    let reason = if outcome.promoted_temporary {
                        "signed out personal account; keeping active temporary invitations"
                    } else {
                        "signed out personal account; entering standby"
                    };
                    let (restart_triggered, restart_needed) =
                        self.try_arm_supervisor_restart(reason).await;
                    if let Err(drain_err) = drain_res {
                        return Response::Error {
                            message: format!(
                                "personal account retired on disk, but primary runtime drain did not complete ({drain_err}); restart the daemon to finish cleanup"
                            ),
                        };
                    }
                    self.bump_config();
                    self.bump_status();
                    return Response::PersonalSignedOut(
                        tunnel_core::localapi::PersonalSignOutResult {
                            signed_out: outcome.signed_out,
                            stale: false,
                            promoted_temporary: outcome.promoted_temporary,
                            restart_triggered,
                            restart_needed,
                        },
                    );
                }
                Err(e) => {
                    return Response::Error {
                        message: format!("{e:#}"),
                    };
                }
            }
        }

        // clear_guest_invites == true (Codex P1 #4):
        // a) Snapshot any guest grants to leave remotely (validating stale / protected / 2FA first).
        let leave_targets = match preflight_sign_out_clear_guest(path, Some(lock), expected).await {
            Ok(SignOutClearGuestPreflight::AlreadyIdle) => {
                self.retire_secondary_orgs(false);
                if let Err(e) =
                    meshharbor_node_core::profiles::mark_active_signed_out(path, true)
                {
                    tracing::error!(
                        error = %format!("{e:#}"),
                        "sign_out_personal: failed to mark active profile signed out while already idle"
                    );
                    return Response::Error {
                        message: format!("{e:#}"),
                    };
                }
                return Response::PersonalSignedOut(
                    tunnel_core::localapi::PersonalSignOutResult {
                        signed_out: true,
                        stale: false,
                        promoted_temporary: false,
                        restart_triggered: false,
                        restart_needed: false,
                    },
                );
            }
            Ok(SignOutClearGuestPreflight::Stale) => {
                return Response::PersonalSignedOut(
                    tunnel_core::localapi::PersonalSignOutResult {
                        signed_out: false,
                        stale: true,
                        promoted_temporary: false,
                        restart_triggered: false,
                        restart_needed: false,
                    },
                );
            }
            Ok(SignOutClearGuestPreflight::Proceed(targets)) => targets,
            Err(e) => {
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
        };

        // b) IMMEDIATELY fence & retire all local access (secondary temp orgs + primary runtime),
        //    then commit config.toml standby + profiles::mark_active_signed_out + delete temporary.json
        //    BEFORE any network call!
        self.retire_secondary_orgs(false);
        if let Err(drain_err) = self.retire_primary_runtime().await {
            tracing::warn!(
                error = %drain_err,
                "sign_out_personal(clear_guest_invites=true): primary runtime drain did not complete cleanly; proceeding with standby commit and restart"
            );
        }

        let outcome = match commit_sign_out_clear_guest(path, Some(lock), expected).await {
            Ok(outcome) => outcome,
            Err(e) => {
                tracing::error!(
                    error = %format!("{e:#}"),
                    "sign_out_personal(clear_guest_invites=true): standby/manifest commit failed"
                );
                let (rt, _) = self
                    .try_arm_supervisor_restart("recovering failed sign-out")
                    .await;
                if rt && let Some(r) = self.restart.as_ref() {
                    let r = r.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        r.commit();
                    });
                }
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
        };
        if outcome.stale {
            return Response::PersonalSignedOut(tunnel_core::localapi::PersonalSignOutResult {
                signed_out: false,
                stale: true,
                promoted_temporary: false,
                restart_triggered: false,
                restart_needed: false,
            });
        }

        // c) ONLY NOW run the bounded 2-second best-effort server leave HTTP cleanup.
        best_effort_leave_guest_targets(leave_targets).await;

        let (restart_triggered, restart_needed) = self
            .try_arm_supervisor_restart(
                "signed out personal account and cleared guest invites; entering standby",
            )
            .await;
        self.bump_config();
        self.bump_status();
        Response::PersonalSignedOut(tunnel_core::localapi::PersonalSignOutResult {
            signed_out: outcome.signed_out,
            stale: false,
            promoted_temporary: outcome.promoted_temporary,
            restart_triggered,
            restart_needed,
        })
    }

    async fn profile_list(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        let _guard = lock.lock().await;
        match meshharbor_node_core::profiles::load_manifest_for_config(path) {
            Ok(manifest) => {
                let active_id = manifest.active_profile_id.clone();
                let transition_pending = manifest.pending_transition.is_some();
                let sorted = meshharbor_node_core::profiles::sorted_profiles(&manifest);
                let profiles = sorted
                    .into_iter()
                    .map(|p| {
                        let active = active_id.as_deref() == Some(p.profile_id.as_str());
                        tunnel_core::localapi::LocalProfileSummary {
                            profile_id: p.profile_id,
                            label: p.label,
                            email: p.email,
                            tenant_id: p.tenant_id,
                            org_name: p.org_name,
                            server_url: p.server_url,
                            node_id: p.node_id,
                            device_name: p.device_name,
                            overlay_ip: p.overlay_ip,
                            credential_state: p.credential_state.as_str().to_string(),
                            subject_id: p.subject_id,
                            last_used_at_ms: p.last_used_at_ms,
                            has_saved_credentials: p.has_saved_credentials,
                            active,
                        }
                    })
                    .collect();
                Response::ProfileList {
                    active_profile_id: active_id,
                    generation: manifest.generation,
                    profiles,
                    transition_pending,
                }
            }
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        }
    }

    async fn profile_switch(
        &self,
        profile_id: &str,
        expected_generation: Option<u64>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let _enroll_guard = match self.enrollment_gate.as_ref() {
            Some(g) => Some(g.lock().await),
            None => None,
        };
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        // a) Record pending_transition durably and validate generation + Active
        //    credential state FIRST without mutating config.toml yet.
        let prepared = {
            let _guard = lock.lock().await;
            meshharbor_node_core::profiles::prepare_profile_switch(
                path,
                profile_id,
                expected_generation,
            )
        };
        if let Err(e) = prepared {
            return Response::Error {
                message: format!("{e:#}"),
            };
        }
        // b) Fence & drain outgoing runtime A (plus any temporary guest secondary orgs)
        //    BEFORE committing B to config.toml.
        self.retire_secondary_orgs(true);
        if let Err(drain_err) = self.retire_primary_runtime().await {
            tracing::error!(
                target_profile = %profile_id,
                error = %drain_err,
                "profile_switch: primary runtime drain did not complete cleanly; leaving pending_transition durable and restarting to recover"
            );
            let (rt, _) = self
                .try_arm_supervisor_restart("completing interrupted profile switch drain")
                .await;
            if rt && let Some(r) = self.restart.as_ref() {
                let r = r.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    r.commit();
                });
            }
            return Response::Error {
                message: format!(
                    "could not cleanly drain active session ({drain_err}); retry after the service restarts to complete switching"
                ),
            };
        }
        clear_non_rollback_host_attention();
        // c) Commit target profile B to config.toml and manifest.
        let committed = {
            let _guard = lock.lock().await;
            meshharbor_node_core::profiles::commit_profile_switch(path, profile_id)
        };
        let manifest = match committed {
            Ok(manifest) => manifest,
            Err(e) => {
                tracing::error!(
                    target_profile = %profile_id,
                    error = %format!("{e:#}"),
                    "profile_switch: failed to commit target profile after retiring outgoing runtime; triggering restart to recover pending transition"
                );
                let (rt, _) = self
                    .try_arm_supervisor_restart("recovering interrupted profile switch")
                    .await;
                if rt && let Some(r) = self.restart.as_ref() {
                    let r = r.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        r.commit();
                    });
                }
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
        };
        // d) Advance local account epoch onto the newly committed profile so any
        //    subsequent local stream/handoff binds to the new active profile (`P1 #8`),
        //    then arm supervisor restart.
        let active_id = manifest
            .active_profile_id
            .clone()
            .unwrap_or_else(|| profile_id.to_string());
        if let Some(hub) = crate::local_http_api::primary_hub() {
            hub.on_account_transition(&active_id, "profile_switch_commit");
        }
        let (restart_triggered, _restart_needed) =
            self.try_arm_supervisor_restart("switching active profile").await;
        self.bump_config();
        self.bump_status();
        Response::ProfileSwitched {
            active_profile_id: active_id,
            generation: manifest.generation,
            restart_triggered,
        }
    }

    async fn profile_delete(&self, profile_id: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };
        let _guard = lock.lock().await;
        match meshharbor_node_core::profiles::delete_saved_profile(path, profile_id) {
            Ok(manifest) => {
                self.bump_config();
                Response::ProfileDeleted {
                    profile_id: profile_id.to_string(),
                    generation: manifest.generation,
                }
            }
            Err(e) => Response::Error {
                message: format!("{e:#}"),
            },
        }
    }

    async fn edit_invite_features(
        &self,
        invite_id: &str,
        features: &serde_json::Value,
        expected_revision: Option<u32>,
        allow_widen: bool,
    ) -> Response {
        // On a receive-only host, local owners may narrow or revoke invitation
        // features, but widening is strictly forbidden while contained.
        let _transition = self.feature_transition.lock().await;
        let allow_widen = allow_widen && !self.is_receive_only();
        const WIDEN_ADMIN_REQUIRED: &str = "Administrator rights are required to enable additional invitation permissions on a system-installed device.";
        use meshharbor_node_core::device_invite;

        if !crate::exec_service::valid_object_id(invite_id) {
            return Response::Error {
                message: "invalid invitation id".into(),
            };
        }
        let selected = match parse_invite_features_value(Some(features)) {
            Ok(f) => f,
            Err(e) => {
                return Response::Error {
                    message: format!("{e:#}"),
                };
            }
        };
        let Some((path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "this daemon has no authoritative config".into(),
            };
        };

        // P1 #7: Resume any durable pending local cleanup BEFORE attempting a
        // live server grant lookup (the server already deleted that enrollment
        // so its bearer token is dead / 401). If the record was pre-ACK
        // (`!confirmed_deleted`), verify with `self_status` first so a crash
        // before ACK send never retires a live enrollment still accepted by the
        // server.
        if let Some(pending) = device_invite::load_pending_cleanups(path)
            .into_iter()
            .find(|p| p.invite_id == invite_id)
        {
            let mut confirmed = pending.confirmed_deleted;
            if !confirmed && !pending.agent_token.is_empty() && !pending.server_url.is_empty() {
                match device_invite::self_status(&pending.server_url, &pending.agent_token).await {
                    Ok(Some(_)) => {
                        let _ = device_invite::clear_pending_cleanup(
                            path,
                            &pending.invite_id,
                            &pending.agent_id,
                        );
                    }
                    Ok(None) => confirmed = true,
                    Err(err) if error_indicates_auth_rejected(&err) => confirmed = true,
                    Err(err) => {
                        return Response::Error {
                            message: format!(
                                "pending invitation cleanup could not verify server deletion status yet: {err:#}"
                            ),
                        };
                    }
                }
            }
            if confirmed {
                let features_text = device_invite::feature_names(&selected);
                match retire_removed_invite_enrollment_locally(path, Some(lock), &pending).await {
                    Ok(retired_primary) => {
                        let drain_res = if retired_primary {
                            self.retire_primary_runtime().await
                        } else {
                            Ok(())
                        };
                        let (restart_triggered, restart_needed) = self
                            .try_arm_supervisor_restart(
                                "completed pending local cleanup for revoked invitation",
                            )
                            .await;
                        if let Err(drain_err) = drain_res {
                            return Response::Error {
                                message: format!(
                                    "pending invitation retired on disk, but primary runtime drain did not complete ({drain_err}); restart the daemon to finish cleanup"
                                ),
                            };
                        }
                        self.bump_config();
                        self.bump_status();
                        return Response::InviteFeaturesResult(
                            tunnel_core::localapi::EditInviteFeaturesResult {
                                invite_id: invite_id.to_string(),
                                features: features_text,
                                features_revision: pending.features_revision,
                                revocation_pending: false,
                                enrollment_removed: true,
                                cleanup_pending: false,
                                restart_triggered,
                                restart_needed,
                                message: format!(
                                    "Invitation {invite_id}: completed pending local retirement (revision {}).",
                                    pending.features_revision
                                ),
                            },
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            invite_id,
                            agent_id = %pending.agent_id,
                            error = %e,
                            "edit_invite_features: retry of pending local retirement failed"
                        );
                        return Response::InviteFeaturesResult(
                            tunnel_core::localapi::EditInviteFeaturesResult {
                                invite_id: invite_id.to_string(),
                                features: features_text,
                                features_revision: pending.features_revision,
                                revocation_pending: true,
                                enrollment_removed: false,
                                cleanup_pending: true,
                                restart_triggered: false,
                                restart_needed: false,
                                message: format!(
                                    "Server revoked invitation {invite_id} (revision {}), \
                                     but local configuration cleanup failed ({e:#}). Retry to complete local cleanup.",
                                    pending.features_revision
                                ),
                            },
                        );
                    }
                }
            }
        }

        // Snapshot authoritative enrollments and temporary.json under both
        // locks; release locks before network I/O.
        let (mut candidates, cached_owner) = {
            let _guard = lock.lock().await;
            let loaded = device_invite::with_config_lock(path, || {
                let cfg = crate::config::load(&path.to_path_buf())?;
                let markers = device_invite::read_markers(path);
                Ok((cfg, markers))
            });
            let (cfg, markers) = match loaded {
                Ok(pair) => pair,
                Err(e) => {
                    return Response::Error {
                        message: format!("{e:#}"),
                    };
                }
            };
            if cfg.is_standby() {
                return Response::Error {
                    message: format!("this machine holds no invitation {invite_id:?}"),
                };
            }

            // Fast-path fail-closed widening check against cached temporary.json
            // before making any server round-trip.
            let mut owner_aid: Option<String> = None;
            for (aid_key, info) in &markers {
                if let Some(grant) = info.each().into_iter().find(|g| g.invite_id == invite_id) {
                    if !allow_widen && features_widen(grant.features.as_ref(), &selected) {
                        return Response::Error {
                            message: WIDEN_ADMIN_REQUIRED.into(),
                        };
                    }
                    owner_aid = Some(if aid_key == device_invite::PRIMARY_KEY {
                        cfg.agent_id.clone()
                    } else {
                        aid_key.clone()
                    });
                    break;
                }
            }

            (config_enrollments(&cfg), owner_aid)
        };

        if candidates.is_empty() {
            return Response::Error {
                message: format!("this machine holds no invitation {invite_id:?}"),
            };
        }

        // Probe the marker-matched enrollment first so we avoid unnecessary HTTP calls.
        if let Some(ref owner) = cached_owner
            && let Some(pos) = candidates.iter().position(|(_, _, _, aid, _, _)| aid == owner)
        {
            let matched = candidates.remove(pos);
            candidates.insert(0, matched);
        }

        for (_, server, _, aid, token, primary) in candidates {
            let info = match device_invite::self_status(&server, &token).await {
                Ok(Some(info)) => info,
                Ok(None) => continue,
                Err(e) => {
                    if cached_owner.as_deref() == Some(aid.as_str()) {
                        return Response::Error {
                            message: format!("{e:#}"),
                        };
                    }
                    continue;
                }
            };
            let Some(grant) = info.grants.iter().find(|g| g.invite_id == invite_id) else {
                continue;
            };

            // Authoritative widening gate against live server grant (fail closed
            // on unknown/None legacy features).
            if !allow_widen && features_widen(grant.features.as_ref(), &selected) {
                return Response::Error {
                    message: WIDEN_ADMIN_REQUIRED.into(),
                };
            }

            if expected_revision.is_some_and(|rev| rev != grant.features_revision) {
                let _guard = lock.lock().await;
                let _ = device_invite::with_config_lock(path, || {
                    device_invite::write_marker_for(path, &aid, primary, Some(&info))
                });
                return Response::Error {
                    message:
                        "invitation features changed; refresh the device's invitation list before saving"
                            .into(),
                };
            }

            // A stale "Save / retry" button may race the daemon completing this same
            // revision. Never start another revocation if the saved choices still match.
            let (revision, mut revocation_pending) =
                if expected_revision == Some(grant.features_revision)
                    && grant.features_revision > 0
                    && !grant.revocation_pending
                    && grant.features.as_ref() == Some(&selected)
                {
                    (grant.features_revision, false)
                } else if let Some(rev) = grant.matching_pending_revision(&selected) {
                    (rev, true)
                } else {
                    match device_invite::set_features(
                        &server,
                        &token,
                        invite_id,
                        selected,
                        grant.features_revision,
                    )
                    .await
                    {
                        Ok(pair) => pair,
                        Err(e) => {
                            // The server may have committed before the response
                            // or its host-family update failed. Only a fresh,
                            // authenticated pending revision can trigger cleanup.
                            if let Some(next) = grant.features_revision.checked_add(1) {
                                self.schedule_invite_cleanup(&server, &aid, invite_id, next);
                            }
                            return Response::Error {
                                message: format!("{e:#}"),
                            };
                        }
                    }
                };

            let mut enrollment_removed = false;
            let mut needs_reload = false;
            let mut ack_warning: Option<String> = None;
            let mut deferred_ack_for_reload = false;
            let mut closed_native_admission = false;
            let mut pre_recorded_cleanup: Option<device_invite::PendingInviteCleanup> = None;

            if revocation_pending {
                // Even if this operation fails partway, the host will recheck this
                // exact revision. A successful save/ACK leaves nothing to retry.
                self.schedule_invite_cleanup(&server, &aid, invite_id, revision);
                let (ssh, exec, service) = tokio::join!(
                    crate::ssh::close_all_and_wait(),
                    crate::exec::shared().close_all_and_wait(),
                    crate::exec_service::close_access(invite_id, revision)
                );
                let cleanup_err = ssh.err().or_else(|| exec.err()).or_else(|| service.err());
                if let Some(err_msg) = cleanup_err {
                    // Overlay-off P1: `ssh::close_all_and_wait` and
                    // `exec::close_all_and_wait` already froze process-wide
                    // admission above — reopen before returning so other
                    // enrollments are not left stuck closed on a Windows
                    // SYSTEM cleanup error.
                    let reopen_failed = crate::ssh::resume_after_close().is_err()
                        || crate::exec::shared().resume_after_close().is_err();
                    if reopen_failed {
                        let _ = self
                            .try_arm_supervisor_restart(
                                "reopen SSH/exec admission after partial feature cleanup failure",
                            )
                            .await;
                    }
                    // Best-effort local marker refresh so UI reflects pending cleanup.
                    if let Ok(updated) = device_invite::self_status(&server, &token).await {
                        let _guard = lock.lock().await;
                        let _ = device_invite::with_config_lock(path, || {
                            device_invite::write_marker_for(path, &aid, primary, updated.as_ref())
                        });
                    }
                    return Response::Error {
                        message: format!("policy saved; cleanup remains pending: {err_msg}"),
                    };
                }
                closed_native_admission = true;

                // P1 #8: Never send server `acknowledge_features` from the OLD
                // daemon before a reload-requiring capability/overlay change
                // has been applied by the replacement daemon confirming
                // `AccessReady`.
                // A retry sees the saved selection in both the live grant and
                // the refreshed marker, even if the first close failed before
                // recording a deferred ACK. Neither proves it was applied.
                let needs_replacement = if grant.revocation_pending {
                    grant.matching_pending_revision(&selected) != Some(revision)
                        || !self.manual_retry_applied(&server, &aid, primary, &token, grant).await
                } else {
                    self.feature_edit_requires_reload(&aid, primary, grant.features.as_ref(), &selected)
                };
                if needs_replacement
                    || device_invite::load_pending_feature_acks(path).iter().any(|ack| {
                        ack.agent_id == aid
                            && ack.server_url == server
                            && ack.invite_id == invite_id
                            && ack.expected_revision == revision
                    })
                {
                    if let Err(e) = device_invite::record_pending_feature_ack(
                        path,
                        device_invite::PendingFeatureAck {
                            invite_id: invite_id.to_string(),
                            agent_id: aid.clone(),
                            server_url: server.clone(),
                            expected_revision: revision,
                        },
                    ) {
                        // Do not leave global SSH/exec admission stuck closed on an error return.
                        let _ = crate::ssh::resume_after_close();
                        let _ = crate::exec::shared().resume_after_close();
                        return Response::Error {
                            message: format!(
                                "policy saved and native sessions closed, but deferred readiness ACK could not be recorded: {e:#}"
                            ),
                        };
                    }
                    needs_reload = true;
                    deferred_ack_for_reload = true;
                    // Keep `revocation_pending = true` until the replacement
                    // daemon confirms `AccessReady` and sends the server ACK.
                } else {
                    // P1.7: Persist durable exact-credential cleanup intent
                    // BEFORE calling `acknowledge_features` because ACK can
                    // delete the server enrollment (e.g. all features turned
                    // off or an expired invitation). If recording fails, abort
                    // before touching the server and reopen native admission.
                    let pending_cleanup = device_invite::PendingInviteCleanup {
                        invite_id: invite_id.to_string(),
                        agent_id: aid.clone(),
                        server_url: server.clone(),
                        agent_token: token.clone(),
                        features_revision: revision,
                        confirmed_deleted: false,
                    };
                    if let Err(e) =
                        device_invite::record_pending_cleanup(path, pending_cleanup.clone())
                    {
                        let _ = crate::ssh::resume_after_close();
                        let _ = crate::exec::shared().resume_after_close();
                        return Response::Error {
                            message: format!(
                                "policy saved and native sessions closed, but durable cleanup intent could not be recorded before ACK: {e:#}"
                            ),
                        };
                    }
                    pre_recorded_cleanup = Some(pending_cleanup);

                    match device_invite::acknowledge_features(&server, &token, invite_id, revision)
                        .await
                    {
                        Ok(removed) => {
                            revocation_pending = false;
                            enrollment_removed = removed;
                            if removed {
                                if let Some(ref mut pc) = pre_recorded_cleanup {
                                    pc.confirmed_deleted = true;
                                    let _ = device_invite::record_pending_cleanup(path, pc.clone());
                                }
                            } else {
                                let _ = device_invite::clear_pending_cleanup(path, invite_id, &aid);
                                pre_recorded_cleanup = None;
                            }
                        }
                        Err(e) => {
                            let may_have_deleted =
                                selected == meshharbor_remote_control::models::DeviceAccessFeatures::none()
                                    || grant.access_until_ms <= unix_now_ms() as i64;
                            match device_invite::self_status(&server, &token).await {
                                Ok(_) => {
                                    // Token still accepted by server -> enrollment was NOT deleted.
                                    let _ =
                                        device_invite::clear_pending_cleanup(path, invite_id, &aid);
                                    pre_recorded_cleanup = None;
                                }
                                Err(status_err) => {
                                    if !may_have_deleted
                                        && !error_indicates_auth_rejected(&status_err)
                                    {
                                        let _ = device_invite::clear_pending_cleanup(
                                            path, invite_id, &aid,
                                        );
                                        pre_recorded_cleanup = None;
                                    }
                                }
                            }
                            tracing::warn!(
                                invite_id,
                                revision,
                                error = %e,
                                "edit_invite_features: server ACK unconfirmed; revocation remains pending"
                            );
                            ack_warning = Some(format!(
                                "native cleanup completed, but server ACK is unconfirmed; revocation remains pending ({e:#})"
                            ));
                        }
                    }
                }
            }

            // Persist authoritative local state (retire removed enrollment or
            // refresh temporary.json) under both locks.
            let mut cleanup_pending = false;
            let mut local_cleanup_err: Option<String> = None;
            let mut primary_drain_err: Option<String> = None;
            if enrollment_removed {
                let pending = pre_recorded_cleanup.unwrap_or_else(|| {
                    device_invite::PendingInviteCleanup {
                        invite_id: invite_id.to_string(),
                        agent_id: aid.clone(),
                        server_url: server.clone(),
                        agent_token: token.clone(),
                        features_revision: revision,
                        confirmed_deleted: true,
                    }
                });
                match retire_removed_invite_enrollment_locally(path, Some(lock), &pending).await {
                    Ok(retired_primary) => {
                        if retired_primary
                            && let Err(drain_err) = self.retire_primary_runtime().await
                        {
                            primary_drain_err = Some(drain_err);
                        }
                        needs_reload = true;
                    }
                    Err(e) => {
                        tracing::warn!(
                            invite_id,
                            agent_id = %aid,
                            error = %e,
                            "edit_invite_features: failed to retire removed enrollment locally"
                        );
                        enrollment_removed = false;
                        cleanup_pending = true;
                        revocation_pending = true;
                        needs_reload = false;
                        local_cleanup_err = Some(format!(
                            "Server revoked invitation {invite_id} (revision {revision}), \
                             but local configuration cleanup failed ({e:#}). Retry to complete local cleanup."
                        ));
                    }
                }
            } else {
                let refreshed = if deferred_ack_for_reload {
                    None
                } else {
                    device_invite::self_status(&server, &token).await.ok()
                };
                let _guard = lock.lock().await;
                let _ = device_invite::with_config_lock(path, || {
                    if let Some(updated) = refreshed.as_ref() {
                        device_invite::write_marker_for(path, &aid, primary, updated.as_ref())
                    } else {
                        let mut fallback = info.clone();
                        for g in &mut fallback.grants {
                            if g.invite_id == invite_id {
                                g.features = Some(selected);
                                g.features_revision = revision;
                                g.revocation_pending = revocation_pending;
                            }
                        }
                        device_invite::write_marker_for(path, &aid, primary, Some(&fallback))
                    }
                });
            }

            // New P1: Never return from an overlay-off feature edit without a
            // reload while process-wide SSH/exec admission is still frozen
            // (which would freeze all surviving enrollments until restart).
            if closed_native_admission && !needs_reload {
                let resume_err = crate::ssh::resume_after_close()
                    .err()
                    .or_else(|| crate::exec::shared().resume_after_close().err());
                if let Some(err) = resume_err {
                    tracing::warn!(
                        invite_id,
                        revision,
                        %err,
                        "edit_invite_features: could not reopen process-wide SSH/exec admission; forcing daemon reload"
                    );
                    needs_reload = true;
                }
            }

            let (restart_triggered, restart_needed) = if needs_reload {
                let reason = if enrollment_removed {
                    "expired invitation removed after capability cleanup"
                } else {
                    "invitation capabilities changed; reloading connections"
                };
                self.try_arm_supervisor_restart(reason).await
            } else {
                (false, false)
            };

            if let Some(drain_err) = primary_drain_err {
                return Response::Error {
                    message: format!(
                        "invitation removed on disk, but primary runtime drain did not complete ({drain_err}); restart the daemon to finish cleanup"
                    ),
                };
            }

            let features_text = device_invite::feature_names(&selected);
            let message = if let Some(err_msg) = local_cleanup_err {
                err_msg
            } else if let Some(warn) = ack_warning {
                warn
            } else if deferred_ack_for_reload {
                format!(
                    "Invitation {invite_id}: {features_text} (revision {revision}); reloading daemon before confirming readiness to server."
                )
            } else if enrollment_removed {
                format!(
                    "Invitation {invite_id}: cleanup confirmed (revision {revision}); expired enrollment removed locally."
                )
            } else {
                format!("Invitation {invite_id}: {features_text} (revision {revision}).")
            };

            self.bump_config();
            self.bump_status();
            return Response::InviteFeaturesResult(
                tunnel_core::localapi::EditInviteFeaturesResult {
                    invite_id: invite_id.to_string(),
                    features: features_text,
                    features_revision: revision,
                    revocation_pending,
                    enrollment_removed,
                    cleanup_pending,
                    restart_triggered,
                    restart_needed,
                    message,
                },
            );
        }

        Response::Error {
            message: format!("this machine holds no invitation {invite_id:?}"),
        }
    }

    fn notify_invitations_updated(&self) {
        self.bump_config();
        self.bump_status();
    }

    async fn service_expose(
        &self,
        name: &str,
        proto: &str,
        listen_port: u16,
        target_kind: &str,
        target_host: Option<&str>,
        target_port: Option<u16>,
        target_path: Option<&str>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        self.handle_service_expose(
            name,
            proto,
            listen_port,
            target_kind,
            target_host,
            target_port,
            target_path,
        )
        .await
    }

    async fn public_ingress_expose(&self, params: PublicIngressExposeParams) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        self.handle_public_ingress_expose(params).await
    }

    async fn service_list(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        self.handle_service_list().await
    }

    async fn service_status(&self, name: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        self.handle_service_status(name).await
    }

    async fn service_remove(&self, name: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        self.handle_service_remove(name).await
    }

    async fn why_diag(&self, target: &str, mode: WhyMode) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        Response::WhyDiag(self.build_why_diag(target, mode))
    }

    /// FR-139 — recent GPU alerts received on `rc:gpu.alert` strictly newer
    /// than `after_seq`. Read-only from the host-wide GPU supervisor ring.
    fn gpu_alerts(&self, after_seq: u64) -> tunnel_core::localapi::GpuAlertsPage {
        if self.is_primary_retired() || self.is_receive_only() {
            return tunnel_core::localapi::GpuAlertsPage { alerts: Vec::new() };
        }
        let alerts = self
            .remote_config
            .as_ref()
            .map(|rc| {
                rc.gpu()
                    .alerts_after(after_seq)
                    .into_iter()
                    .map(|a| tunnel_core::localapi::GpuAlertItem {
                        seq: a.seq,
                        at: a.at,
                        severity: a.severity,
                        title: a.title,
                        body: a.body,
                        link: a.link,
                    })
                    .collect()
            })
            .unwrap_or_default();
        tunnel_core::localapi::GpuAlertsPage { alerts }
    }

    /// FR-97 P2h — on a Mac's per-user half, which runs no overlay node, the
    /// network fields of the status (overlay addresses, exit, MagicDNS) are the
    /// root half's ([`crate::person_socket::or_machine_status`]). Everywhere
    /// else, and on a half with a node of its own, the status is its own.
    async fn status_view(&self) -> NodeStatus {
        let receive_only = self.is_receive_only();
        #[cfg(target_os = "macos")]
        {
            let own = self.status();
            let own_has_ip = own.overlay_ip.is_some();
            let mut merged = crate::person_socket::or_machine_status(own, receive_only).await;
            if !own_has_ip && merged.overlay_ip.is_some() {
                merged.supports_event_stream = false;
                merged.revisions = None;
            }
            merged
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut st = self.status();
            if receive_only {
                st.path_trials = None;
                st.direct_socks.clear();
                st.exit_node = None;
                st.dns = None;
            }
            st
        }
    }

    /// FR-97 P2h — and so are its peers, the live links the companion's
    /// Connection column and Overview count read.
    async fn peers_view(&self) -> Vec<PeerInfo> {
        let receive_only = self.is_receive_only();
        if receive_only {
            return Vec::new();
        }
        #[cfg(target_os = "macos")]
        {
            // Cloned out first: no borrow of the overlay state across the await.
            let own_ip = self.overlay.borrow().self_ip.clone();
            crate::person_socket::or_machine_peers(self.peers(), own_ip.as_deref(), false).await
        }
        #[cfg(not(target_os = "macos"))]
        {
            self.peers()
        }
    }

    /// S1b — archive the STALE config copy on a split-config host (the
    /// desktop's "Two configurations found" banner finally gets a button).
    /// The daemon is the only safe actor: it knows which copy it LOADED and
    /// has the rights to touch `%PROGRAMDATA%`. Guards:
    ///   * a second copy must actually exist,
    ///   * the daemon must be connected (proves the live copy's token works),
    ///   * both copies must parse and carry the SAME `agent_id` (a different
    ///     id = a second enrollment — refused, an operator must decide),
    ///   * the stale copy is renamed aside (`config.toml.stale-<ts>`), never
    ///     deleted.
    async fn config_cleanup_stale(&self) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let Some((live_path, lock)) = self.config_persist.as_ref() else {
            return Response::Error {
                message: "config cleanup is not available on this daemon".into(),
            };
        };
        // Candidate copies: the per-user default + (Windows) machine-global.
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        if let Ok(p) = crate::config::default_config_path() {
            candidates.push(p);
        }
        #[cfg(target_os = "windows")]
        candidates.push(crate::config::machine_global_config_path());
        let stale: Vec<_> = candidates
            .into_iter()
            .filter(|p| p != live_path && p.exists())
            .collect();
        let Some(stale_path) = stale.first().cloned() else {
            return Response::ConfigCleaned {
                ok: false,
                detail: "no stale config copy present".into(),
            };
        };
        if !self.connected.load(Ordering::Relaxed) {
            return Response::Error {
                message: "refusing cleanup while disconnected — the live config's \
                          token isn't proven working"
                    .into(),
            };
        }
        let _guard = lock.lock().await;
        let live = match crate::config::load(live_path) {
            Ok(c) => c,
            Err(e) => {
                return Response::Error {
                    message: format!("live config unreadable: {e:#}"),
                };
            }
        };
        let stale_cfg = match crate::config::load(&stale_path) {
            Ok(c) => c,
            Err(e) => {
                return Response::Error {
                    message: format!("stale config unreadable ({}): {e:#}", stale_path.display()),
                };
            }
        };
        if live.agent_id.is_empty() || live.agent_id != stale_cfg.agent_id {
            return Response::Error {
                message: format!(
                    "refusing cleanup: the copies carry different identities \
                     (live agent_id {} vs {} in {}) — that's a second enrollment, \
                     not a stale duplicate",
                    live.agent_id,
                    stale_cfg.agent_id,
                    stale_path.display()
                ),
            };
        }
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let archived = stale_path.with_extension(format!("toml.stale-{ts}"));
        match std::fs::rename(&stale_path, &archived) {
            Ok(()) => {
                tracing::info!(
                    stale = %stale_path.display(),
                    archived = %archived.display(),
                    "localapi: archived stale config copy"
                );
                self.bump_config();
                Response::ConfigCleaned {
                    ok: true,
                    detail: format!(
                        "archived {} -> {}",
                        stale_path.display(),
                        archived.display()
                    ),
                }
            }
            Err(e) => Response::Error {
                message: format!("archiving {} failed: {e}", stale_path.display()),
            },
        }
    }

    async fn vpn_status(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnStatus(Box::new(LocalVpnStatus {
                gateway_mode: "off".into(),
                route_mode: "rule".into(),
                apply_state: "idle".into(),
                ..Default::default()
            }));
        };
        Response::VpnStatus(Box::new(vpn.local_status().await))
    }

    async fn vpn_apply(&self, req: LocalVpnApplyReq) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "Smart VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_apply(req).await {
            Ok(status) => {
                self.bump_vpn();
                Response::VpnStatus(Box::new(status))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_select_group(&self, group: &str, member: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "Smart VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_select_group(group, member).await {
            Ok(status) => {
                self.bump_vpn();
                Response::VpnStatus(Box::new(status))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_probe(&self, group: &str) -> Response {
        self.vpn_probe_with_options(group, None, None, None).await
    }

    async fn vpn_probe_with_options(
        &self,
        group: &str,
        proxy: Option<&str>,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "Smart VPN runtime is not available on this daemon".into(),
            };
        };
        let is_single_proxy = proxy.map(str::trim).is_some_and(|s| !s.is_empty());
        match vpn
            .local_probe_with_options(group, proxy, url, timeout_ms)
            .await
        {
            Ok(items) => {
                // Skip event-revision bumps for per-node async streaming probes so
                // concurrent Test All completions do not trigger redundant status-poll storms.
                if !is_single_proxy {
                    self.bump_vpn();
                }
                Response::VpnProbe(items)
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_refresh_rule_provider(&self, name: Option<&str>) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "Smart VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_refresh_rule_provider(name).await {
            Ok(status) => {
                self.bump_vpn();
                Response::VpnStatus(Box::new(status))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_close_connections(&self, connection_id: Option<&str>) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "Smart VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_close_connections(connection_id).await {
            Ok(status) => {
                self.bump_vpn();
                Response::VpnStatus(Box::new(status))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_sync_core(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "Smart VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_sync_core().await {
            Ok(status) => {
                self.bump_vpn();
                Response::VpnStatus(Box::new(status))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_subscriptions_list(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnSubscriptions(Box::new(LocalVpnSubscriptionsView {
                active_subscription_id: "auto".into(),
                applied_profile_name: "MeshHarbor VPN".into(),
                ..Default::default()
            }));
        };
        Response::VpnSubscriptions(Box::new(vpn.local_subscriptions_list().await))
    }

    async fn vpn_subscription_sync(&self, profile_id: Option<&str>) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_subscription_sync(profile_id).await {
            Ok(view) => {
                self.bump_vpn();
                Response::VpnSubscriptions(Box::new(view))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_subscription_select(&self, profile_id: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_subscription_select(profile_id).await {
            Ok(view) => {
                self.bump_vpn();
                Response::VpnSubscriptions(Box::new(view))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_subscription_upsert(
        &self,
        id: Option<&str>,
        name: &str,
        url: &str,
        enabled: bool,
        update_interval_hours: u32,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn
            .local_subscription_upsert(id, name, url, enabled, update_interval_hours)
            .await
        {
            Ok(view) => {
                self.bump_vpn();
                Response::VpnSubscriptions(Box::new(view))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_subscription_remove(&self, profile_id: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_subscription_remove(profile_id).await {
            Ok(view) => {
                self.bump_vpn();
                Response::VpnSubscriptions(Box::new(view))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_web_ui_configure(&self, req: LocalVpnWebUiReq) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_web_ui_configure(req).await {
            Ok(status) => {
                self.bump_vpn();
                Response::VpnStatus(Box::new(status))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_set_mode(&self, mode: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_set_mode(mode).await {
            Ok(res) => {
                if res.ok {
                    self.bump_vpn();
                }
                Response::VpnModeSet(res)
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_select_member(&self, group: &str, member: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_select_member(group, member).await {
            Ok(res) => {
                self.bump_vpn();
                Response::VpnMemberSelected(res)
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_probe_group(
        &self,
        group: &str,
        url: Option<&str>,
        timeout_ms: Option<u32>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_probe_group(group, url, timeout_ms).await {
            Ok(res) => Response::VpnGroupProbed(res),
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_connections_fast(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnConnectionsFast(Box::new(
                tunnel_core::localapi::LocalVpnConnectionsFast::default(),
            ));
        };
        Response::VpnConnectionsFast(Box::new(vpn.local_connections_fast().await))
    }

    async fn vpn_profile_doc_get(&self, profile_id: &str) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        match vpn.local_profile_doc_get(profile_id).await {
            Ok(doc) => Response::VpnProfileDoc(Box::new(doc)),
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_profile_doc_save(
        &self,
        req: tunnel_core::localapi::LocalVpnProfileDocSaveReq,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::Error {
                message: "MeshHarbor VPN runtime is not available on this daemon".into(),
            };
        };
        let validate_only = req.validate_only;
        match vpn.local_profile_doc_save(req).await {
            Ok(res) => {
                if res.ok && !validate_only {
                    self.bump_vpn();
                }
                Response::VpnProfileDocSaved(Box::new(res))
            }
            Err(e) => Response::Error {
                message: e.to_string(),
            },
        }
    }

    async fn vpn_logs_get(
        &self,
        level: Option<&str>,
        since_seq: Option<u64>,
        limit: Option<usize>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnLogs(tunnel_core::localapi::LocalVpnLogsPage::default());
        };
        Response::VpnLogs(vpn.local_logs_get(level, since_seq, limit))
    }

    async fn vpn_logs_clear(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnLogsCleared { ok: false };
        };
        Response::VpnLogsCleared {
            ok: vpn.local_logs_clear(),
        }
    }

    async fn vpn_flush_fakeip(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnActionResult(tunnel_core::localapi::LocalVpnActionResult {
                ok: false,
                status: "unsupported".into(),
                detail: Some("Smart VPN runtime is not available on this daemon".into()),
                core_restarted: false,
            });
        };
        Response::VpnActionResult(vpn.local_flush_fakeip().await)
    }

    async fn vpn_update_geodata(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnActionResult(tunnel_core::localapi::LocalVpnActionResult {
                ok: false,
                status: "unsupported".into(),
                detail: Some("Smart VPN runtime is not available on this daemon".into()),
                core_restarted: false,
            });
        };
        let res = vpn.local_update_geodata().await;
        if res.ok {
            self.bump_vpn();
        }
        Response::VpnActionResult(res)
    }

    async fn vpn_restart_core(&self) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        let Some(vpn) = self.vpn.as_ref() else {
            return Response::VpnActionResult(tunnel_core::localapi::LocalVpnActionResult {
                ok: false,
                status: "unsupported".into(),
                detail: Some("Smart VPN runtime is not available on this daemon".into()),
                core_restarted: false,
            });
        };
        let res = vpn.local_restart_core().await;
        self.bump_vpn();
        Response::VpnActionResult(res)
    }

    fn subscribe_events(&self) -> Result<EventSubscription, EventSubscribeError> {
        if self.is_macos_delegated_mode() {
            return Err(EventSubscribeError::Unsupported(
                "event streaming is not supported in macOS delegated mode".into(),
            ));
        }
        let permit = self
            .event_admission
            .try_acquire()
            .ok_or(EventSubscribeError::Saturated {
                max: self.event_admission.capacity(),
            })?;
        let rx = self.revisions_tx.subscribe();
        self.ensure_event_observer_running();
        Ok(EventSubscription { rx, permit })
    }

    async fn ssh_sessions_list(&self, node: Option<&str>, include_exited: bool) -> Response {
        if self.is_primary_retired() {
            return Response::SshSessionsList {
                sessions: Vec::new(),
                warnings: Vec::new(),
            };
        }
        crate::ssh_persist::localapi_ssh_sessions_list(node, include_exited).await
    }

    async fn ssh_session_inspect(&self, node: Option<&str>, session_ref: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        crate::ssh_persist::localapi_ssh_session_inspect(node, session_ref).await
    }

    async fn ssh_session_mutate(
        &self,
        node: Option<&str>,
        session_ref: &str,
        action: tunnel_core::localapi::SshSessionAction,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        crate::ssh_persist::localapi_ssh_session_mutate(node, session_ref, action).await
    }

    async fn exec_job_start(
        &self,
        node: &str,
        command: &str,
        detach: bool,
        stream: bool,
        timeout_secs: Option<u64>,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let timeout_ms = match timeout_secs {
            Some(s) if s > 0 => s.saturating_mul(1000),
            _ if detach => 300_000,
            _ => 30_000,
        };
        let node_owned = node.to_string();
        let command_owned = command.to_string();
        if let Some(sink) = self.tunnel_hub.sink_now() {
            let budget =
                meshharbor_remote_control::models::exec_limits::clamp_timeout_ms(timeout_ms);
            let deadline = Duration::from_millis(budget) + Duration::from_secs(30);
            let cancel_target = node.to_string();
            return crate::exec::shared_jobs()
                .start_remote_job_with(
                    node,
                    command,
                    detach,
                    stream,
                    timeout_secs,
                    move |job_id| async move {
                        let (_guard, rx) = crate::exec::expect_response(&job_id);
                        if sink
                            .send(meshharbor_remote_control::ClientMsg::RpcExecRequest {
                                two_factor_code: None,
                                request_id: job_id,
                                target: node_owned.clone(),
                                shell: String::new(),
                                command: command_owned,
                                timeout_ms,
                            })
                            .await
                            .is_err()
                        {
                            return crate::exec::ExecOutcome {
                                error: Some(
                                    "the server connection dropped while sending the command"
                                        .into(),
                                ),
                                ..Default::default()
                            };
                        }
                        match tokio::time::timeout(deadline, rx).await {
                            Ok(Ok(o)) => o,
                            Ok(Err(_)) => crate::exec::ExecOutcome {
                                error: Some(
                                    "the server connection dropped while awaiting the result"
                                        .into(),
                                ),
                                ..Default::default()
                            },
                            Err(_) => crate::exec::ExecOutcome {
                                error: Some(format!(
                                    "no answer from {node_owned} within {}s",
                                    deadline.as_secs()
                                )),
                                ..Default::default()
                            },
                        }
                    },
                    move |job_id: String, force: bool| {
                        let target = cancel_target.clone();
                        Box::pin(async move {
                            crate::signaling::send_rpc_cancel(job_id, target, force).await
                        }) as crate::exec::RemoteCancelFuture
                    },
                )
                .await;
        }
        if let Some(tid) = self.current_tenant_id() {
            let nid = self.current_node_id();
            let org_key = crate::config::AgentConfig::runtime_org_key(&tid, &nid);
            return crate::exec::shared_jobs()
                .start_remote_job_with(
                    node,
                    command,
                    detach,
                    stream,
                    timeout_secs,
                    move |_job_id| async move {
                        match crate::p2pctl::exec_offline(
                            &org_key,
                            &node_owned,
                            "",
                            &command_owned,
                            timeout_ms,
                            None,
                        )
                        .await
                        {
                            Response::ExecResult {
                                exit_code,
                                stdout,
                                stderr,
                                truncated,
                                duration_ms,
                                error,
                                ..
                            } => {
                                let stdout_bytes = stdout.as_bytes().to_vec();
                                let stderr_bytes = stderr.as_bytes().to_vec();
                                crate::exec::ExecOutcome {
                                    exit_code,
                                    stdout,
                                    stderr,
                                    stdout_bytes,
                                    stderr_bytes,
                                    truncated,
                                    duration_ms,
                                    error,
                                    ..Default::default()
                                }
                            }
                            Response::Error { message } => crate::exec::ExecOutcome {
                                error: Some(message),
                                ..Default::default()
                            },
                            other => crate::exec::ExecOutcome {
                                error: Some(format!("unexpected offline exec response: {other:?}")),
                                ..Default::default()
                            },
                        }
                    },
                    |_job_id: String, _force: bool| {
                        Box::pin(async move {
                            Err(
                                "remote cancellation is unavailable for offline P2P exec (control signaling is offline)"
                                    .to_string(),
                            )
                        }) as crate::exec::RemoteCancelFuture
                    },
                )
                .await;
        }
        Response::ExecJobStatus {
            job: tunnel_core::localapi::ExecJobView::default(),
            error: Some(
                "not connected to the server — remote commands need the control \
                 connection (check `mh status`)"
                    .into(),
            ),
        }
    }

    async fn exec_job_list(&self, node: Option<&str>, include_finished: bool) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        Response::ExecJobList {
            jobs: crate::exec::shared_jobs()
                .list_jobs(node, include_finished)
                .await,
        }
    }

    async fn exec_job_status(&self, job_id: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let (job, error) = crate::exec::shared_jobs().job_status(job_id).await;
        Response::ExecJobStatus { job, error }
    }

    async fn exec_job_logs(&self, job_id: &str, offset: u64, max_bytes: usize) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        crate::exec::shared_jobs()
            .job_logs(job_id, offset, max_bytes)
            .await
    }

    async fn exec_job_cancel(&self, job_id: &str, force: bool) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let (job, error) = crate::exec::shared_jobs().cancel_job(job_id, force).await;
        Response::ExecJobStatus { job, error }
    }

    async fn transfer_list(&self, include_completed: bool) -> Response {
        if self.is_primary_retired() {
            return Response::TransferList {
                transfers: Vec::new(),
            };
        }
        let Ok(ledger) = open_daemon_transfer_ledger() else {
            return Response::TransferList {
                transfers: Vec::new(),
            };
        };
        let records = ledger
            .list_transfers(include_completed)
            .unwrap_or_default();
        let transfers = records.into_iter().map(transfer_record_to_view).collect();
        Response::TransferList { transfers }
    }

    async fn transfer_control(
        &self,
        transfer_id: &str,
        action: tunnel_core::localapi::TransferControlAction,
    ) -> Response {
        if self.is_receive_only() {
            return tunnel_core::localapi::receive_only_refused();
        }
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        let ledger = match open_daemon_transfer_ledger() {
            Ok(l) => l,
            Err(e) => {
                return Response::TransferControl {
                    ok: false,
                    error: Some(format!("opening daemon transfer ledger: {e}")),
                };
            }
        };
        apply_transfer_control(&ledger, transfer_id, action)
    }
}

fn open_daemon_transfer_ledger()
-> Result<meshharbor_node_core::transfer_v2::TransferLedger, meshharbor_node_core::transfer_v2::TransferError>
{
    #[cfg(feature = "ssh-server")]
    {
        crate::sftp_builtin::open_receiver_transfer_ledger()
    }
    #[cfg(not(feature = "ssh-server"))]
    {
        let dir = if let Ok(custom) = std::env::var("MESHHARBORD_TRANSFER_LEDGER_DIR")
            && !custom.trim().is_empty()
        {
            std::path::PathBuf::from(custom)
        } else {
            meshharbor_node_core::appdirs::project_dirs()
                .map(|d| d.data_local_dir().join("transfer-ledger"))
                .unwrap_or_else(|| std::env::temp_dir().join("meshharbor").join("transfer-ledger"))
        };
        meshharbor_node_core::transfer_v2::TransferLedger::open(dir)
    }
}

fn transfer_record_to_view(
    rec: meshharbor_node_core::transfer_v2::TransferRecord,
) -> tunnel_core::localapi::TransferView {
    let chunks_total = if rec.chunk_size > 0 && rec.total_size > 0 {
        rec.total_size
            .div_ceil(u64::from(rec.chunk_size))
            .min(u64::from(u32::MAX)) as u32
    } else {
        0
    };
    let chunks_completed = rec
        .bitmap_bytes
        .iter()
        .map(|b| b.count_ones())
        .sum::<u32>()
        .min(chunks_total);
    tunnel_core::localapi::TransferView {
        transfer_id: rec.transfer_id.to_hex(),
        direction: rec.direction.as_str().to_string(),
        state: rec.state.as_str().to_string(),
        node: rec.node_id,
        src_path: rec.src_path,
        dest_path: rec.dest_path,
        total_size: rec.total_size,
        bytes_completed: rec.bytes_completed,
        chunk_size: rec.chunk_size,
        chunks_total,
        chunks_completed,
        created_ms: rec.created_ms,
        updated_ms: rec.updated_ms,
        error: rec.error,
    }
}

fn resolve_daemon_transfer(
    ledger: &meshharbor_node_core::transfer_v2::TransferLedger,
    query: &str,
) -> Result<meshharbor_node_core::transfer_v2::TransferRecord, String> {
    let trimmed = query.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err("transfer_id must not be empty".into());
    }
    if let Ok(exact) = meshharbor_node_core::transfer_v2::TransferId::from_hex(&trimmed)
        && let Ok(Some(rec)) = ledger.get_transfer(&exact)
    {
        return Ok(rec);
    }
    let all = ledger
        .list_transfers(true)
        .map_err(|e| format!("reading transfer ledger: {e}"))?;
    let matches: Vec<_> = all
        .into_iter()
        .filter(|r| r.transfer_id.to_hex().starts_with(&trimmed))
        .collect();
    match matches.len() {
        0 => Err(format!("no transfer matching id {query:?}")),
        1 => Ok(matches.into_iter().next().unwrap()),
        n => Err(format!(
            "ambiguous transfer id prefix {query:?} ({n} matches)"
        )),
    }
}

fn apply_transfer_control(
    ledger: &meshharbor_node_core::transfer_v2::TransferLedger,
    transfer_id: &str,
    action: tunnel_core::localapi::TransferControlAction,
) -> Response {
    use meshharbor_node_core::transfer_v2::TransferState;
    use tunnel_core::localapi::TransferControlAction;

    match action {
        TransferControlAction::Clean => {
            let Ok(records) = ledger.list_transfers(true) else {
                return Response::TransferControl {
                    ok: false,
                    error: Some("failed reading transfer ledger".into()),
                };
            };
            for rec in records {
                if rec.state.is_terminal() {
                    let _ = ledger.remove_transfer(&rec.transfer_id);
                }
            }
            let _ = ledger.compact();
            Response::TransferControl {
                ok: true,
                error: None,
            }
        }
        TransferControlAction::Pause => match resolve_daemon_transfer(ledger, transfer_id) {
            Ok(mut rec) => {
                if rec.state.is_terminal() {
                    return Response::TransferControl {
                        ok: false,
                        error: Some(format!(
                            "cannot pause transfer in terminal state `{}`",
                            rec.state.as_str()
                        )),
                    };
                }
                rec.state = TransferState::Paused;
                rec.updated_ms = unix_now_ms();
                match ledger.upsert_transfer(rec) {
                    Ok(()) => Response::TransferControl {
                        ok: true,
                        error: None,
                    },
                    Err(e) => Response::TransferControl {
                        ok: false,
                        error: Some(format!("updating transfer ledger: {e}")),
                    },
                }
            }
            Err(e) => Response::TransferControl {
                ok: false,
                error: Some(e),
            },
        },
        TransferControlAction::Resume => match resolve_daemon_transfer(ledger, transfer_id) {
            Ok(mut rec) => {
                if rec.state.is_terminal() {
                    return Response::TransferControl {
                        ok: false,
                        error: Some(format!(
                            "cannot resume transfer in terminal state `{}`",
                            rec.state.as_str()
                        )),
                    };
                }
                rec.state = TransferState::Pending;
                rec.error = None;
                rec.updated_ms = unix_now_ms();
                match ledger.upsert_transfer(rec) {
                    Ok(()) => Response::TransferControl {
                        ok: true,
                        error: None,
                    },
                    Err(e) => Response::TransferControl {
                        ok: false,
                        error: Some(format!("updating transfer ledger: {e}")),
                    },
                }
            }
            Err(e) => Response::TransferControl {
                ok: false,
                error: Some(e),
            },
        },
        TransferControlAction::Cancel { clean_stage } => {
            match resolve_daemon_transfer(ledger, transfer_id) {
                Ok(mut rec) => {
                    if clean_stage
                        && let Some(ref stage) = rec.stage_path
                    {
                        let p = std::path::Path::new(stage);
                        if let Ok(meta) = std::fs::symlink_metadata(p)
                            && !meta.file_type().is_symlink()
                        {
                            if meta.is_dir() {
                                let _ = std::fs::remove_dir_all(p);
                            } else {
                                let _ = std::fs::remove_file(p);
                            }
                        }
                    }
                    rec.state = TransferState::Cancelled;
                    rec.error = Some("cancelled via LocalAPI".into());
                    rec.updated_ms = unix_now_ms();
                    match ledger.upsert_transfer(rec) {
                        Ok(()) => Response::TransferControl {
                            ok: true,
                            error: None,
                        },
                        Err(e) => Response::TransferControl {
                            ok: false,
                            error: Some(format!("updating transfer ledger: {e}")),
                        },
                    }
                }
                Err(e) => Response::TransferControl {
                    ok: false,
                    error: Some(e),
                },
            }
        }
    }
}

/// Lightweight in-process observer context spawned lazily when >=1
/// `SubscribeEvents` subscriber is attached. Exits immediately when the last
/// subscriber disconnects or `DaemonState` drops — zero overhead on headless
/// daemons.
struct EventObserverCtx {
    revisions_tx: Weak<watch::Sender<EventRevisions>>,
    observer_running: Arc<Mutex<bool>>,
    stop_rx: watch::Receiver<bool>,
    shutdown_rx: Option<watch::Receiver<bool>>,
    overlay_rx: watch::Receiver<OverlayView>,
    connected: Arc<AtomicBool>,
    primary_retired: Arc<AtomicBool>,
    orgs: Option<OrgStatusRegistry>,
    org_views: Option<OrgViewRegistry>,
    rc_sessions: Option<crate::rc_sessions::RcSessionRegistry>,
    keep_busy_worker: Option<crate::delegate::DelegateHost>,
    consent_dir: std::path::PathBuf,
    #[cfg(feature = "recording")]
    recorder: Option<Arc<crate::recording::manager::RecordingManager>>,
    remote_config: Option<crate::remote_config::RemoteConfigServices>,
    vpn: Option<Arc<crate::vpn::VpnRuntimeManager>>,
    config_path: Option<std::path::PathBuf>,
}

/// Fast in-process check interval for safety-critical external state changes
/// (remote consent prompts, incoming RC viewers, signaling connect/disconnect,
/// GPU alerts) — zero IPC, zero JSON, zero allocations when idle.
const EVENT_OBSERVER_FAST_TICK: Duration = Duration::from_millis(1500);
/// Slow reconciliation runs every N fast ticks (10 * 1.5s = 15s) for updater
/// staging, remote-pushed VPN state, attention sentinel, and out-of-band
/// config file edits.
const EVENT_OBSERVER_SLOW_DIVISOR: u64 = 10;

fn hash_value<T: Hash>(v: &T) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// Semantic hash of [`OverlayView`] excluding volatile timing/counter fields
/// (`last_seen_ms`, `rtt_ms`, `rx_pkts`, `last_rx_age_s`, `warm_relay.age_s`)
/// so idle keepalives never trigger spurious `status_rev` pushes.
fn overlay_semantic_hash(v: &OverlayView) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.self_ip.hash(&mut h);
    v.self_ip6.hash(&mut h);
    v.overlay_socks5_port.hash(&mut h);
    if let Some(ref exit) = v.exit_node {
        true.hash(&mut h);
        exit.selector.hash(&mut h);
        exit.active.hash(&mut h);
        exit.withheld_reason.hash(&mut h);
        exit.v6_active.hash(&mut h);
        exit.dns_steered.hash(&mut h);
        exit.socks5_port.hash(&mut h);
    } else {
        false.hash(&mut h);
    }
    v.route_offer_withheld.hash(&mut h);
    if let Some(ref dns) = v.dns {
        true.hash(&mut h);
        dns.magic_domain.hash(&mut h);
        dns.resolver_bound.hash(&mut h);
        dns.os_steer_active.hash(&mut h);
        dns.os_steer_bypassed.hash(&mut h);
    } else {
        false.hash(&mut h);
    }
    v.peers.len().hash(&mut h);
    for p in &v.peers {
        p.node_id.hash(&mut h);
        p.name.hash(&mut h);
        p.org.hash(&mut h);
        p.overlay_ip.hash(&mut h);
        p.online.hash(&mut h);
        (p.connection as u8).hash(&mut h);
    }
    v.services.len().hash(&mut h);
    for s in &v.services {
        s.service_id.hash(&mut h);
        s.healthy.hash(&mut h);
        s.revision.hash(&mut h);
    }
    h.finish()
}

/// Semantic hash of [`LocalVpnStatus`] excluding active traffic counters
/// (`bytes_tx`, `bytes_rx`, `active_flows_*`) and jittery `rtt_ms` probes so
/// normal VPN data flow never causes `vpn_rev` storms.
fn vpn_semantic_hash(st: &LocalVpnStatus) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    st.running.hash(&mut h);
    st.gateway_mode.hash(&mut h);
    st.route_mode.hash(&mut h);
    st.listen_addr.hash(&mut h);
    st.system_proxy_enabled.hash(&mut h);
    st.allow_lan.hash(&mut h);
    st.template_preset.hash(&mut h);
    st.template_sha256.hash(&mut h);
    st.cn_bypass.hash(&mut h);
    st.adblock_enabled.hash(&mut h);
    st.ipv6_policy.hash(&mut h);
    st.custom_rules.hash(&mut h);
    st.active_rules.hash(&mut h);
    st.applied_rev.hash(&mut h);
    st.apply_state.hash(&mut h);
    st.apply_error.hash(&mut h);
    st.topology_loaded.hash(&mut h);
    st.last_error.hash(&mut h);
    st.core_engine.hash(&mut h);
    st.core_version.hash(&mut h);
    st.core_installed.hash(&mut h);
    st.tls_fallback_enabled.hash(&mut h);
    st.active_subscription_id.hash(&mut h);
    st.active_profile_name.hash(&mut h);
    st.subscription_node_count.hash(&mut h);
    st.subscription_revision.hash(&mut h);
    st.subscription_last_error.hash(&mut h);
    if let Some(ui) = st.subscription_userinfo {
        ui.total.hash(&mut h);
        ui.expire.hash(&mut h);
    }
    st.web_ui_enabled.hash(&mut h);
    st.web_ui_listen.hash(&mut h);
    st.web_ui_urls.hash(&mut h);
    st.web_ui_auth_required.hash(&mut h);
    st.system_proxy_bypass.hash(&mut h);
    st.system_proxy_recovery_pending.hash(&mut h);
    st.system_proxy_error.hash(&mut h);
    st.tun_stack.hash(&mut h);
    st.tun_strict_route.hash(&mut h);
    st.tun_mtu.hash(&mut h);
    st.dns_enhanced_mode.hash(&mut h);
    st.unified_delay.hash(&mut h);
    st.tcp_concurrent.hash(&mut h);
    st.log_level.hash(&mut h);
    st.keep_core_running.hash(&mut h);
    st.groups_source.hash(&mut h);
    st.groups_stale.hash(&mut h);
    st.groups_profile_id.hash(&mut h);
    st.groups_revision.hash(&mut h);
    st.system_proxy_guard.hash(&mut h);
    st.system_proxy_guard_interval_secs.hash(&mut h);
    st.dns_nameservers.hash(&mut h);
    st.dns_fallback.hash(&mut h);
    st.dns_fake_ip_filter.hash(&mut h);
    st.router_lan_interfaces.hash(&mut h);
    st.router_device_policy.hash(&mut h);
    st.router_device_macs.hash(&mut h);
    st.router_device_cidrs.hash(&mut h);
    st.router_dns_hijack.hash(&mut h);
    st.firewall_backend.hash(&mut h);
    st.udp_tproxy_healthy.hash(&mut h);
    st.dns_listener_healthy.hash(&mut h);
    // Intentionally omit `rollback_expires_at_ms` ticking deltas if only ID matters,
    // though `rollback_expires_at_ms` is fixed at apply time (not a ticking countdown!),
    // so hashing both `rollback_pending_apply_id` and `rollback_expires_at_ms` is jitter-free.
    st.rollback_pending_apply_id.hash(&mut h);
    st.rollback_expires_at_ms.hash(&mut h);
    st.active_paths.len().hash(&mut h);
    for p in &st.active_paths {
        p.group.hash(&mut h);
        p.target.hash(&mut h);
        p.exit_node_id.hash(&mut h);
        p.healthy.hash(&mut h);
    }
    let groups_arr = st
        .groups
        .as_array()
        .or_else(|| st.groups.get("groups").and_then(|v| v.as_array()));
    if let Some(groups) = groups_arr {
        groups.len().hash(&mut h);
        for g in groups {
            g.get("name").and_then(|v| v.as_str()).hash(&mut h);
            g.get("type")
                .or_else(|| g.get("kind"))
                .and_then(|v| v.as_str())
                .hash(&mut h);
            g.get("selected").and_then(|v| v.as_str()).hash(&mut h);
            if let Some(members) = g.get("members").and_then(|v| v.as_array()) {
                members.len().hash(&mut h);
                for m in members {
                    m.get("name")
                        .and_then(|v| v.as_str())
                        .or_else(|| m.as_str())
                        .hash(&mut h);
                }
            }
        }
    }
    if let Some(outbounds) = st.groups.get("outbounds").and_then(|v| v.as_array()) {
        outbounds.len().hash(&mut h);
        for ob in outbounds {
            ob.get("name").and_then(|v| v.as_str()).hash(&mut h);
            ob.get("type").and_then(|v| v.as_str()).hash(&mut h);
        }
    }
    st.rule_providers.len().hash(&mut h);
    for rp in &st.rule_providers {
        rp.name.hash(&mut h);
        rp.behavior.hash(&mut h);
        rp.format.hash(&mut h);
        rp.vehicle_type.hash(&mut h);
        rp.rule_count.hash(&mut h);
        rp.updated_at.hash(&mut h);
    }
    h.finish()
}

fn update_semantic_hash(info: &tunnel_core::localapi::UpdateStatusInfo) -> u64 {
    hash_value(&(
        &info.stage,
        info.update_available,
        &info.latest,
        info.staged_ready,
        &info.owner,
        &info.defer_reason,
        &info.message,
    ))
}

fn keep_busy_semantic_hash(info: &tunnel_core::localapi::KeepBusyInfo) -> u64 {
    hash_value(&(info.available, info.on, &info.phase, &info.reason))
}

/// Fast `mtime`-guarded scan of `.pending` consent sentinel filenames (never
/// reads or parses file bodies). When the sentinel directory is unchanged and
/// older than 2 s, skips `read_dir` completely except when `force_scan` is set.
fn scan_consent_pending_hash(
    dir: &std::path::Path,
    last_mtime: &mut Option<std::time::SystemTime>,
    last_hash: u64,
    force_scan: bool,
) -> u64 {
    let Ok(meta) = std::fs::metadata(dir) else {
        *last_mtime = None;
        return 0;
    };
    let mtime = meta.modified().ok();
    if !force_scan
        && mtime.is_some()
        && mtime == *last_mtime
        && mtime
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > Duration::from_secs(2))
    {
        return last_hash;
    }
    *last_mtime = mtime;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut names: Vec<String> = Vec::new();
    for entry in entries.flatten().take(64) {
        let name = entry.file_name();
        if let Some(s) = name.to_str()
            && s.ends_with(".pending")
        {
            names.push(s.to_string());
        }
    }
    if names.is_empty() {
        return 0;
    }
    names.sort();
    hash_value(&names)
}

fn config_file_stamp(path: &std::path::Path) -> Option<(Option<std::time::SystemTime>, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok(), meta.len()))
}

impl EventObserverCtx {
    fn sample_status_fast(&self, last_gpu_seq: &mut u64) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.connected.load(Ordering::Relaxed).hash(&mut h);
        self.primary_retired.load(Ordering::Relaxed).hash(&mut h);
        if let Some(orgs) = self.orgs.as_ref()
            && let Ok(rows) = orgs.lock()
        {
            rows.len().hash(&mut h);
            for row in rows.iter() {
                row.label.hash(&mut h);
                row.enabled.hash(&mut h);
                row.connected.load(Ordering::Relaxed).hash(&mut h);
                row.overlay_mode.hash(&mut h);
                row.terminal_error
                    .lock()
                    .map(|g| g.is_some())
                    .unwrap_or(false)
                    .hash(&mut h);
            }
        }
        if let Some(views) = self.org_views.as_ref()
            && let Ok(rows) = views.lock()
        {
            rows.len().hash(&mut h);
            for (label, rx) in rows.iter() {
                label.hash(&mut h);
                overlay_semantic_hash(&rx.borrow()).hash(&mut h);
            }
        }
        if let Some(rc) = self.remote_config.as_ref() {
            if let Some((name, sync)) = rc.names.snapshot() {
                name.hash(&mut h);
                sync.state.hash(&mut h);
                sync.revision.hash(&mut h);
            }
            let fresh = rc.gpu().alerts_after(*last_gpu_seq);
            if let Some(max_seq) = fresh.iter().map(|a| a.seq).max() {
                *last_gpu_seq = max_seq;
            }
        }
        last_gpu_seq.hash(&mut h);
        h.finish()
    }

    fn sample_sessions_fast(
        &self,
        consent_mtime: &mut Option<std::time::SystemTime>,
        last_consent_hash: &mut u64,
        force_consent_scan: bool,
    ) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        let own = self
            .rc_sessions
            .as_ref()
            .map(|r| r.list())
            .unwrap_or_default();
        let worker = self
            .keep_busy_worker
            .as_ref()
            .map(|w| w.worker_sessions())
            .unwrap_or_default();
        let merged = merge_sessions(own, worker);
        merged.len().hash(&mut h);
        for s in &merged {
            s.session_id.hash(&mut h);
            s.recording.hash(&mut h);
            s.reconnecting.hash(&mut h);
            s.asking.hash(&mut h);
        }
        let consent_hash = scan_consent_pending_hash(
            &self.consent_dir,
            consent_mtime,
            *last_consent_hash,
            force_consent_scan,
        );
        *last_consent_hash = consent_hash;
        consent_hash.hash(&mut h);
        #[cfg(feature = "recording")]
        if let Some(rec) = self.recorder.as_ref() {
            let st = rec.state();
            st.active.hash(&mut h);
            st.available.hash(&mut h);
            st.unavailable_reason.hash(&mut h);
        }
        h.finish()
    }

    fn sample_attention_and_egress(&self) -> u64 {
        let attention = self
            .config_path
            .as_deref()
            .and_then(std::path::Path::parent)
            .and_then(|dir| {
                meshharbor_node_core::notify::read_attention_at(
                    &dir.join(meshharbor_node_core::notify::ATTENTION_FILENAME),
                )
            })
            .or_else(meshharbor_node_core::notify::read_any_attention)
            .map(|i| (i.reason, i.message));
        let egress = crate::egress_probe::current_status()
            .map(|e| (e.zone_id, e.zone_source, e.default_route_vpn));
        hash_value(&(attention, egress))
    }

    fn capture_sync_baseline(&mut self) -> EventObserverBaseline {
        let last_overlay_hash = overlay_semantic_hash(&self.overlay_rx.borrow_and_update());
        let mut keep_busy_rx = crate::keep_busy::subscribe();
        let last_kb_hash = keep_busy_rx.as_mut().map(|rx| {
            keep_busy_semantic_hash(&crate::keep_busy::local_info(&rx.borrow_and_update()))
        });
        let mut last_gpu_seq: u64 = self
            .remote_config
            .as_ref()
            .and_then(|rc| rc.gpu().alerts_after(0).into_iter().map(|a| a.seq).max())
            .unwrap_or(0);
        let last_status_fast = self.sample_status_fast(&mut last_gpu_seq);
        let mut consent_mtime: Option<std::time::SystemTime> = None;
        let mut last_consent_hash: u64 = 0;
        let last_sessions_fast =
            self.sample_sessions_fast(&mut consent_mtime, &mut last_consent_hash, true);
        let last_attention_hash = self.sample_attention_and_egress();
        let last_update_hash = update_semantic_hash(&crate::updater::update_status_snapshot());
        let last_config_stamp = self.config_path.as_deref().and_then(config_file_stamp);
        EventObserverBaseline {
            last_overlay_hash,
            keep_busy_rx,
            last_kb_hash,
            last_gpu_seq,
            last_status_fast,
            consent_mtime,
            last_consent_hash,
            last_sessions_fast,
            last_attention_hash,
            last_update_hash,
            last_config_stamp,
        }
    }
}

struct EventObserverBaseline {
    last_overlay_hash: u64,
    keep_busy_rx: Option<watch::Receiver<crate::keep_busy::engine::Snapshot>>,
    last_kb_hash: Option<u64>,
    last_gpu_seq: u64,
    last_status_fast: u64,
    consent_mtime: Option<std::time::SystemTime>,
    last_consent_hash: u64,
    last_sessions_fast: u64,
    last_attention_hash: u64,
    last_update_hash: u64,
    last_config_stamp: Option<(Option<std::time::SystemTime>, u64)>,
}

async fn run_event_observer(mut ctx: EventObserverCtx, baseline: EventObserverBaseline) {
    let EventObserverBaseline {
        mut last_overlay_hash,
        mut keep_busy_rx,
        mut last_kb_hash,
        mut last_gpu_seq,
        mut last_status_fast,
        mut consent_mtime,
        mut last_consent_hash,
        mut last_sessions_fast,
        mut last_attention_hash,
        mut last_update_hash,
        mut last_config_stamp,
    } = baseline;

    let mut last_vpn_hash: Option<u64> = match ctx.vpn.as_ref() {
        Some(vpn) => {
            let h = Some(vpn_semantic_hash(&vpn.local_status().await));
            // VPN status requires an async lock, so publish one reconciliation
            // bump on `vpn_rev` after baseline capture so any VPN transition
            // in the subscribe->baseline gap is never absorbed (P1-3-01).
            if let Some(tx) = ctx.revisions_tx.upgrade()
                && tx.receiver_count() > 0
            {
                tx.send_modify(|r| {
                    r.vpn_rev = r.vpn_rev.wrapping_add(1);
                });
            }
            h
        }
        None => None,
    };

    let mut tick_count: u64 = 0;
    let mut fast_interval = tokio::time::interval(EVENT_OBSERVER_FAST_TICK);
    fast_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Do NOT discard the immediate first tick: comparing against the baseline
    // captured synchronously in `subscribe_events()` immediately surfaces any
    // transition that occurred between subscribe and observer startup (with
    // zero spurious bumps when nothing changed).

    loop {
        let Some(tx) = ctx.revisions_tx.upgrade() else {
            break;
        };
        if tx.receiver_count() == 0 {
            let mut running = ctx
                .observer_running
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if tx.receiver_count() == 0 {
                *running = false;
                return;
            }
        }
        drop(tx);

        let wait_kb = async {
            if let Some(rx) = keep_busy_rx.as_mut() {
                rx.changed().await
            } else {
                std::future::pending().await
            }
        };
        let wait_shutdown = async {
            if let Some(rx) = ctx.shutdown_rx.as_mut() {
                let _ = rx.changed().await;
            } else {
                std::future::pending::<()>().await;
            }
        };

        enum Wake {
            Stop,
            Overlay,
            KeepBusy(bool),
            Tick,
        }

        let wake = tokio::select! {
            biased;
            _ = ctx.stop_rx.changed() => Wake::Stop,
            _ = wait_shutdown => Wake::Stop,
            res = ctx.overlay_rx.changed() => {
                if res.is_err() {
                    Wake::Stop
                } else {
                    Wake::Overlay
                }
            }
            res = wait_kb => Wake::KeepBusy(res.is_ok()),
            _ = fast_interval.tick() => Wake::Tick,
        };

        let Some(tx) = ctx.revisions_tx.upgrade() else {
            break;
        };
        match wake {
            Wake::Stop => break,
            Wake::Overlay => {
                let next_hash = overlay_semantic_hash(&ctx.overlay_rx.borrow_and_update());
                if next_hash != last_overlay_hash {
                    last_overlay_hash = next_hash;
                    tx.send_modify(|r| r.status_rev = r.status_rev.wrapping_add(1));
                }
            }
            Wake::KeepBusy(ok) => {
                if !ok {
                    keep_busy_rx = None;
                } else if let Some(rx) = keep_busy_rx.as_mut() {
                    let next = Some(keep_busy_semantic_hash(&crate::keep_busy::local_info(
                        &rx.borrow_and_update(),
                    )));
                    if next != last_kb_hash {
                        last_kb_hash = next;
                        tx.send_modify(|r| r.sessions_rev = r.sessions_rev.wrapping_add(1));
                    }
                }
            }
            Wake::Tick => {
                if tx.receiver_count() == 0 {
                    let mut running = ctx
                        .observer_running
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if tx.receiver_count() == 0 {
                        *running = false;
                        return;
                    }
                }
                tick_count = tick_count.wrapping_add(1);
                let is_slow = tick_count % EVENT_OBSERVER_SLOW_DIVISOR == 0;

                let mut bump_status = false;
                let mut bump_sessions = false;
                let mut bump_vpn = false;
                let mut bump_config = false;
                let mut bump_update = false;

                let status_fast = ctx.sample_status_fast(&mut last_gpu_seq);
                if status_fast != last_status_fast {
                    last_status_fast = status_fast;
                    bump_status = true;
                }

                let sessions_fast =
                    ctx.sample_sessions_fast(&mut consent_mtime, &mut last_consent_hash, is_slow);
                if sessions_fast != last_sessions_fast {
                    last_sessions_fast = sessions_fast;
                    bump_sessions = true;
                }

                if is_slow {
                    if keep_busy_rx.is_none()
                        && let Some(mut rx) = crate::keep_busy::subscribe()
                    {
                        let next = Some(keep_busy_semantic_hash(&crate::keep_busy::local_info(
                            &rx.borrow_and_update(),
                        )));
                        if last_kb_hash.is_some() && next != last_kb_hash {
                            bump_sessions = true;
                        }
                        last_kb_hash = next;
                        keep_busy_rx = Some(rx);
                    }

                    let attn_hash = ctx.sample_attention_and_egress();
                    if attn_hash != last_attention_hash {
                        last_attention_hash = attn_hash;
                        bump_status = true;
                    }

                    if let Some(vpn) = ctx.vpn.as_ref() {
                        let vpn_hash = Some(vpn_semantic_hash(&vpn.local_status().await));
                        if vpn_hash != last_vpn_hash {
                            last_vpn_hash = vpn_hash;
                            bump_vpn = true;
                        }
                    }

                    let upd_hash = update_semantic_hash(&crate::updater::update_status_snapshot());
                    if upd_hash != last_update_hash {
                        last_update_hash = upd_hash;
                        bump_update = true;
                    }

                    if let Some(path) = ctx.config_path.as_deref() {
                        let stamp = config_file_stamp(path);
                        if stamp != last_config_stamp {
                            last_config_stamp = stamp;
                            bump_config = true;
                        }
                    }
                }

                if bump_status || bump_sessions || bump_vpn || bump_config || bump_update {
                    tx.send_modify(|r| {
                        if bump_status {
                            r.status_rev = r.status_rev.wrapping_add(1);
                        }
                        if bump_sessions {
                            r.sessions_rev = r.sessions_rev.wrapping_add(1);
                        }
                        if bump_vpn {
                            r.vpn_rev = r.vpn_rev.wrapping_add(1);
                        }
                        if bump_config {
                            r.config_rev = r.config_rev.wrapping_add(1);
                        }
                        if bump_update {
                            r.update_rev = r.update_rev.wrapping_add(1);
                        }
                    });
                }
            }
        }
    }

    let mut running = ctx
        .observer_running
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *running = false;
}

/// Overlay [`ConnectionType::Tunnel`] onto every peer whose WG carrier is down
/// (`Blocked`/`Offline`) but whose backing `agent_id` is in `tunneled` — the set
/// of agent ids reached by a live daemon tunnel flow (P3b-3). Pure so the
/// precedence (Direct > Relay > **Tunnel** > Blocked > Offline — Tunnel never
/// masks a live WG carrier) is unit-tested without a hub. No-op on empty
/// `tunneled`.
fn apply_tunnel_override(peers: &mut [PeerInfo], tunneled: &HashSet<String>) {
    if tunneled.is_empty() {
        return;
    }
    for p in peers.iter_mut() {
        let gap = matches!(
            p.connection,
            ConnectionType::Blocked | ConnectionType::Offline
        );
        if gap && p.agent_id.as_deref().is_some_and(|a| tunneled.contains(a)) {
            p.connection = ConnectionType::Tunnel;
        }
    }
}

pub(crate) fn on_demand_rtt_prober_suppressed() -> bool {
    tunnel_core::env::flag("OVERLAY_ON_DEMAND", false)
}

pub(crate) fn rtt_prober_targets(
    view: &OverlayView,
    on_demand_enabled: bool,
) -> Vec<(String, String, IpAddr)> {
    if on_demand_enabled {
        return Vec::new();
    }
    view.peers
        .iter()
        .filter(|p| matches!(p.connection, ConnectionType::Direct | ConnectionType::Relay))
        .filter_map(|p| {
            let ip = p.overlay_ip.as_deref()?;
            ip.parse::<IpAddr>()
                .ok()
                .map(|addr| (p.node_id.clone(), ip.to_string(), addr))
        })
        .collect()
}

/// Spawn the RTT prober (P3b-3): every [`RTT_PROBE_INTERVAL`], ICMP-ping each
/// carrier-reachable peer **in-process** (userspace netstack only) and cache
/// the round-trip so `peers()` can surface `rtt_ms`.
///
/// Refuses non-in-process pingers ([`OsPinger`]) and wraps every probe task in
/// [`IN_BACKGROUND_RTT_PROBE`] so background probing never spawns `/bin/ping`
/// or `ping.exe` (including through `NsPinger`'s OS-TUN fallback). Parks on
/// `overlay.changed()` when there are no carrier-reachable peers so idle nodes
/// incur zero periodic timer wakeups. Exits cleanly on `shutdown` or sender drop.
pub fn spawn_rtt_prober(
    pinger: Arc<dyn NetstackPinger>,
    mut overlay: watch::Receiver<OverlayView>,
    cache: RttCache,
    mut shutdown: watch::Receiver<bool>,
    on_sample: Option<RttSampleHook>,
) {
    if !pinger.is_in_process() {
        tracing::debug!("rtt prober: skipping background task for non-in-process OS pinger");
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(RTT_PROBE_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if rtt_prober_targets(&overlay.borrow(), on_demand_rtt_prober_suppressed()).is_empty() {
                tokio::select! {
                    biased;
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() { return; }
                    }
                    res = overlay.changed() => {
                        if res.is_err() { return; }
                        continue;
                    }
                }
            }
            tokio::select! {
                biased;
                res = shutdown.changed() => {
                    if res.is_err() || *shutdown.borrow() { return; }
                }
                _ = tick.tick() => {}
            }
            // Snapshot the peers to probe, then release the watch borrow before
            // any await (the borrow is not held across the ping).
            let targets = rtt_prober_targets(&overlay.borrow(), on_demand_rtt_prober_suppressed());
            if targets.is_empty() {
                continue;
            }
            let mut join_set = tokio::task::JoinSet::new();
            let mut iter = targets.into_iter();
            #[cfg(windows)]
            const MAX_CONCURRENT_PROBES: usize = 4;
            #[cfg(not(windows))]
            const MAX_CONCURRENT_PROBES: usize = 8;
            let spawn_one =
                |js: &mut tokio::task::JoinSet<()>, (node_id, key, ip): (String, String, IpAddr)| {
                    let pinger = pinger.clone();
                    let cache = cache.clone();
                    let on_sample = on_sample.clone();
                    js.spawn(IN_BACKGROUND_RTT_PROBE.scope(true, async move {
                        if let Ok(rtt) = pinger.ping(ip, RTT_PROBE_TIMEOUT).await {
                            let ms = rtt.as_millis().min(u32::MAX as u128) as u32;
                            if let Ok(mut c) = cache.lock() {
                                c.insert(key, (ms, Instant::now()));
                            }
                            // B1 — hand the sample to the overlay runtime's quality
                            // plane (a timeout deliberately hands over NOTHING —
                            // loss is the death path's business).
                            if let Some(hook) = &on_sample {
                                hook(&node_id, ms);
                            }
                        }
                    }));
                };
            for _ in 0..MAX_CONCURRENT_PROBES {
                if let Some(t) = iter.next() {
                    spawn_one(&mut join_set, t);
                } else {
                    break;
                }
            }
            loop {
                if join_set.is_empty() {
                    break;
                }
                tokio::select! {
                    biased;
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            join_set.abort_all();
                            return;
                        }
                    }
                    _ = join_set.join_next() => {
                        if let Some(t) = iter.next() {
                            spawn_one(&mut join_set, t);
                        }
                    }
                }
            }
        }
    });
}

/// B1 — optional per-sample prober callback: `(node_id_hex, rtt_ms)` for
/// every SUCCESSFUL probe. Feature-agnostic — the overlay-enabled caller
/// (main.rs) bridges it into the runtime's `OverlayEvent` channel via a
/// weak sender, so this module never grows an overlay-feature dependency.
pub type RttSampleHook = Arc<dyn Fn(&str, u32) + Send + Sync>;

/// A 24-char hex ObjectId — the only shape a session id may take before it's
/// used as a sentinel filename. Guards [`DaemonState::consent_decide`] against a
/// caller smuggling path separators / traversal into the filename.
/// FR-52 — build the device's gate-3 / gate-4 view from its config.
///
/// ⚠️ `password_set` requires **both** halves. A config holding one without the
/// other authenticates nobody, so reporting it as "set" would tell an operator
/// their device is ready when the next connection attempt will fail to parse the
/// record — and the fix for both states is the same command, so there is nothing
/// lost by calling the broken one "not set".
///
/// ⚠️ `supported` is `cfg!`, not a runtime probe: it answers "was this binary
/// built with the credential stack", which is the question whose fix is a
/// different build rather than a different command.
fn external_password_state(cfg: &crate::config::AgentConfig) -> ExternalPasswordState {
    ExternalPasswordState {
        supported: cfg!(feature = "external-access"),
        password_set: cfg.external_access_setup.is_some() && cfg.external_access_verifier.is_some(),
        enabled: cfg.external_access_enabled,
        consent_mode: cfg.external_consent_mode.clone(),
        max_permissions: cfg.external_max_permissions.clone(),
    }
}

/// FR-43 P3 — this daemon's own live sessions, then the GUI worker's, oldest
/// first within each. A session id the daemon already lists is not repeated:
/// the daemon's entry is the one whose Disconnect it can serve itself.
fn merge_sessions(
    mut own: Vec<tunnel_core::localapi::RcSessionInfo>,
    worker: Vec<tunnel_core::localapi::RcSessionInfo>,
) -> Vec<tunnel_core::localapi::RcSessionInfo> {
    for s in worker {
        if !own.iter().any(|o| o.session_id == s.session_id) {
            own.push(s);
        }
    }
    own
}

fn is_hex_object_id(s: &str) -> bool {
    s.len() == 24 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// P1.8 — Runtime `self_ip` is only authoritative for `AccessReady` AFTER a
/// live post-connect server Netmap has been applied (`live_netmap_applied == true`),
/// never from a cold-boot local cache seed before the first live netmap.
fn access_runtime_ready(
    connected: bool,
    terminal: bool,
    mode: &str,
    view: Option<&OverlayView>,
    live_netmap_applied: bool,
    compiled: bool,
) -> (bool, bool) {
    let required = compiled && mode != "off";
    (
        connected
            && !terminal
            && (!required || (live_netmap_applied && view.is_some_and(|v| v.self_ip.is_some()))),
        required,
    )
}

fn error_indicates_auth_rejected(err: &anyhow::Error) -> bool {
    let msg = format!("{err:#}").to_ascii_lowercase();
    msg.contains("401")
        || msg.contains("403")
        || msg.contains("unauthorized")
        || msg.contains("forbidden")
}

/// Outcome of [`join_invite_at_config`], shared by LocalAPI `JoinInvite` and
/// offline `meshharbord join` fallback.
#[derive(Debug, Clone)]
pub struct JoinInviteOutcome {
    pub agent_id: String,
    pub invite_id: String,
    pub inviter: String,
    pub org: String,
    pub access_until_ms: i64,
    pub attached: bool,
    pub fresh_primary: bool,
    pub needs_restart: bool,
}

/// Outcome of [`leave_invite_at_config`], shared by LocalAPI `LeaveInvite` and
/// offline `meshharbord leave` fallback.
#[derive(Debug, Clone)]
pub struct LeaveInviteOutcome {
    pub left: usize,
    pub left_inviters: Vec<String>,
    pub ended_any_enrollment: bool,
    pub ended_primary: bool,
    pub signed_out: bool,
    pub aside: Option<std::path::PathBuf>,
}

fn delete_overlay_cache_for_enrollment(
    config_path: &std::path::Path,
    org_key: &str,
    tenant_id: &str,
) {
    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    {
        if !org_key.is_empty() {
            crate::overlay_cache::delete_cache(config_path, org_key);
        }
        if !tenant_id.is_empty() && tenant_id != org_key {
            crate::overlay_cache::delete_cache(config_path, tenant_id);
        }
    }
    #[cfg(not(any(feature = "overlay-l3", feature = "overlay-netstack")))]
    {
        let _ = (config_path, org_key, tenant_id);
    }
}

// ─── in-flight LeaveInvite RPC coordination with FatalGoodbye ────────────────

static LEAVE_RPC_INFLIGHT: AtomicUsize = AtomicUsize::new(0);
static LAST_LEAVE_RPC_FINISHED_MS: AtomicU64 = AtomicU64::new(0);
static LEAVE_RPC_NOTIFY: OnceLock<Notify> = OnceLock::new();

fn leave_rpc_notify() -> &'static Notify {
    LEAVE_RPC_NOTIFY.get_or_init(Notify::new)
}

/// RAII guard tracking an active LocalAPI `LeaveInvite` RPC so a concurrent
/// `FatalGoodbye` frame from the server waits briefly before exiting the
/// process, allowing the LocalAPI reply to be written and flushed cleanly.
pub struct LeaveRpcGuard;

impl Drop for LeaveRpcGuard {
    fn drop(&mut self) {
        LAST_LEAVE_RPC_FINISHED_MS.store(unix_now_ms(), Ordering::SeqCst);
        if LEAVE_RPC_INFLIGHT.fetch_sub(1, Ordering::SeqCst) == 1 {
            leave_rpc_notify().notify_waiters();
        }
    }
}

pub fn enter_leave_rpc_guard() -> LeaveRpcGuard {
    LEAVE_RPC_INFLIGHT.fetch_add(1, Ordering::SeqCst);
    LeaveRpcGuard
}

/// Wait up to `max_wait` for any in-flight LocalAPI `LeaveInvite` RPC to finish
/// (plus a brief flush grace so `serve_connection` can write the response frame
/// onto the socket/pipe before `FatalGoodbye` exits). Returns immediately when
/// no `LeaveInvite` RPC is active or recently completed.
pub async fn wait_for_inflight_leave_rpc(max_wait: Duration) {
    const FLUSH_GRACE_MS: u64 = 250;
    let deadline = Instant::now() + max_wait;
    let mut observed = false;

    while LEAVE_RPC_INFLIGHT.load(Ordering::SeqCst) > 0 {
        observed = true;
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return;
        }
        let notified = leave_rpc_notify().notified();
        if LEAVE_RPC_INFLIGHT.load(Ordering::SeqCst) == 0 {
            break;
        }
        let _ = tokio::time::timeout(remaining.min(Duration::from_millis(100)), notified).await;
    }

    let finished_ms = LAST_LEAVE_RPC_FINISHED_MS.load(Ordering::SeqCst);
    if observed || finished_ms > 0 {
        let elapsed_ms = unix_now_ms().saturating_sub(finished_ms);
        if observed || elapsed_ms < FLUSH_GRACE_MS {
            let grace = Duration::from_millis(FLUSH_GRACE_MS.saturating_sub(elapsed_ms).max(50));
            tokio::time::sleep(grace.min(max_wait)).await;
        }
    }
}

#[derive(Debug, serde::Deserialize)]
struct ServerServiceExposedBody {
    service_id: String,
    name: String,
    fqdn: String,
    vip_v4: String,
    #[serde(default)]
    vip_v6: Option<String>,
    listen_port: u16,
    proto: String,
    #[serde(default)]
    revision: u64,
}

#[derive(Debug, serde::Deserialize)]
struct ServerPublicIngressExposedBody {
    id: String,
    slug: String,
    public_url: String,
    #[serde(default)]
    custom_domain: Option<String>,
    #[serde(default)]
    custom_domain_url: Option<String>,
    #[serde(default)]
    edge_display_name: String,
    #[serde(default)]
    edge_name: Option<String>,
    #[serde(default)]
    edge_public_ip: Option<String>,
    vip_v4: String,
    listen_port: u16,
    #[serde(default)]
    access_mode: String,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    revision: u64,
}

#[derive(Debug, serde::Deserialize)]
struct ServerServiceSummaryRow {
    service_id: String,
    name: String,
    fqdn: String,
    vip_v4: String,
    #[serde(default)]
    vip_v6: Option<String>,
    listen_port: u16,
    proto: String,
    #[serde(default)]
    gateway_count: usize,
    #[serde(default)]
    healthy: bool,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    is_local_gateway: bool,
    #[serde(default)]
    #[allow(dead_code)]
    target_summary: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct ServerServiceListBody {
    #[serde(default)]
    services: Vec<ServerServiceSummaryRow>,
}

#[derive(Debug, serde::Deserialize)]
struct ServerServiceDetailBody {
    service_id: String,
    name: String,
    fqdn: String,
    vip_v4: String,
    #[serde(default)]
    vip_v6: Option<String>,
    listen_port: u16,
    proto: String,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    endpoints: Vec<ServiceEndpointStatus>,
}

#[derive(Debug, serde::Deserialize)]
struct ServerServiceRemoveBody {
    removed: bool,
    name: String,
}

enum ServiceHttpError {
    Reachability(String),
    Http { status: u16, message: String },
}

impl ServiceHttpError {
    fn into_response(self) -> Response {
        match self {
            ServiceHttpError::Reachability(msg) => Response::Error { message: msg },
            ServiceHttpError::Http { status, message } => Response::Error {
                message: if message.is_empty() {
                    format!("server returned HTTP {status}")
                } else {
                    format!("{message} (HTTP {status})")
                },
            },
        }
    }
}

fn percent_encode_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if matches!(
            b,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'
        ) {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn extract_server_error_message(status: u16, body: &[u8]) -> String {
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(body) {
        if let Some(msg) = v
            .get("error")
            .and_then(|x| x.as_str())
            .or_else(|| v.get("message").and_then(|x| x.as_str()))
            && !msg.trim().is_empty()
        {
            return msg.trim().to_string();
        }
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        format!("HTTP {status}")
    } else {
        trimmed.chars().take(240).collect()
    }
}

impl DaemonState {
    fn primary_http_identity(&self) -> Result<(String, String), Response> {
        if self.is_primary_retired() {
            return Err(Self::primary_retired_error());
        }
        if let Some(reg) = self.primary_http_registry.as_ref()
            && let Ok(rows) = reg.lock()
            && let Some(row) = rows.iter().find(|r| r.primary)
        {
            if !row.enabled {
                return Err(Response::Error {
                    message: "primary enrollment is disabled on this device".into(),
                });
            }
            if !row.server_url.trim().is_empty() {
                return Ok((row.server_url.clone(), row.token.get()));
            }
        }
        if let Some((path, _)) = self.config_persist.as_ref()
            && let Some(cfg) = crate::config::read_if_present(path)
            && !cfg.is_standby()
            && !cfg.server_url.trim().is_empty()
            && !cfg.agent_token.trim().is_empty()
        {
            return Ok((cfg.server_url, cfg.agent_token));
        }
        Err(Response::Error {
            message: "this daemon was started without an enrolled server identity".into(),
        })
    }

    fn primary_is_temporary_guest(&self) -> bool {
        let nid = self.current_node_id();
        let markers = self.temporary_markers();
        Self::is_enrollment_temporary(&markers, &nid, true)
            || self
                .orgs
                .as_ref()
                .and_then(|o| o.lock().ok())
                .is_some_and(|rows| {
                    rows.iter()
                        .any(|r| r.primary && Self::is_enrollment_temporary(&markers, &r.agent_id, true))
                })
    }

    async fn service_http_request(
        server_url: &str,
        token: &str,
        method: reqwest::Method,
        path: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<Vec<u8>, ServiceHttpError> {
        let base = server_url.trim().trim_end_matches('/');
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(ServiceHttpError::Reachability(format!(
                "enrollment server URL is not http(s): {base:?}"
            )));
        }
        let url = format!("{base}{path}");
        let host = meshharbor_node_core::management_path::centre_host(base);
        let (mut candidates, _) =
            meshharbor_node_core::management_path::http_candidates_for_url(base);
        if candidates.is_empty() {
            candidates.push(meshharbor_node_core::management_path::Candidate::Direct);
        }
        let mut last_err: Option<ServiceHttpError> = None;
        for candidate in candidates {
            let builder = meshharbor_node_core::management_path::route_http_candidate(
                meshharbor_node_core::http_client::builder(),
                &host,
                candidate,
            )
            .user_agent(concat!("meshharbord-localapi/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10));
            let client = match builder.build() {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(ServiceHttpError::Reachability(format!(
                        "building HTTP client: {e}"
                    )));
                    continue;
                }
            };
            let mut req = client.request(method.clone(), &url).bearer_auth(token);
            if let Some(json_body) = body {
                req = req.json(json_body);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    let bytes = resp.bytes().await.map_err(|e| {
                        ServiceHttpError::Reachability(format!("reading server response: {e}"))
                    })?;
                    if (200..300).contains(&status) {
                        return Ok(bytes.to_vec());
                    }
                    let message = extract_server_error_message(status, &bytes);
                    return Err(ServiceHttpError::Http { status, message });
                }
                Err(e) => {
                    last_err = Some(ServiceHttpError::Reachability(format!(
                        "server unreachable at {base}: {e}"
                    )));
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            ServiceHttpError::Reachability(format!("server unreachable at {base}"))
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_service_expose(
        &self,
        name: &str,
        proto: &str,
        listen_port: u16,
        target_kind: &str,
        target_host: Option<&str>,
        target_port: Option<u16>,
        target_path: Option<&str>,
    ) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        if self.primary_is_temporary_guest() {
            return Response::Error {
                message: "temporary guest devices cannot publish org services".into(),
            };
        }
        let svc_name = name.trim();
        if svc_name.is_empty() {
            return Response::Error {
                message: "service name cannot be empty".into(),
            };
        }
        let proto_norm = proto.trim().to_ascii_lowercase();
        if proto_norm != "tcp" && proto_norm != "udp" {
            return Response::Error {
                message: format!("unsupported service protocol {proto:?} (expected tcp or udp)"),
            };
        }
        if listen_port == 0 {
            return Response::Error {
                message: "listen_port must be between 1 and 65535".into(),
            };
        }
        let target_json = match target_kind.trim().to_ascii_lowercase().as_str() {
            "loopback" => {
                let Some(port) = target_port.filter(|p| *p > 0) else {
                    return Response::Error {
                        message: "loopback target requires a non-zero target_port".into(),
                    };
                };
                if let Some(raw_ip) = target_host.map(str::trim).filter(|h| !h.is_empty()) {
                    let unbracketed = raw_ip
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(raw_ip);
                    let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() else {
                        return Response::Error {
                            message: format!(
                                "loopback bind_ip {raw_ip:?} must be a valid loopback IPv4 (127.0.0.0/8) or IPv6 (::1) address"
                            ),
                        };
                    };
                    if !ip.is_loopback() {
                        return Response::Error {
                            message: format!(
                                "loopback bind_ip {ip} is not a valid loopback address (expected 127.0.0.0/8 or ::1)"
                            ),
                        };
                    }
                    serde_json::json!({ "kind": "loopback", "port": port, "bind_ip": ip.to_string() })
                } else {
                    serde_json::json!({ "kind": "loopback", "port": port })
                }
            }
            "unix_socket" => {
                if proto_norm == "udp" {
                    return Response::Error {
                        message: "UDP services cannot target a unix_socket backend (use tcp)"
                            .into(),
                    };
                }
                let Some(path) = target_path.map(str::trim).filter(|p| !p.is_empty()) else {
                    return Response::Error {
                        message: "unix_socket target requires a non-empty target_path".into(),
                    };
                };
                serde_json::json!({ "kind": "unix_socket", "path": path })
            }
            "lan" => {
                let Some(host) = target_host.map(str::trim).filter(|h| !h.is_empty()) else {
                    return Response::Error {
                        message: "lan target requires a non-empty target_host".into(),
                    };
                };
                let Some(port) = target_port.filter(|p| *p > 0) else {
                    return Response::Error {
                        message: "lan target requires a non-zero target_port".into(),
                    };
                };
                serde_json::json!({ "kind": "lan", "host": host, "port": port })
            }
            other => {
                return Response::Error {
                    message: format!("unsupported service target kind {other:?}"),
                };
            }
        };

        let (server_url, token) = match self.primary_http_identity() {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
        let payload = serde_json::json!({
            "name": svc_name,
            "proto": proto_norm,
            "listen_port": listen_port,
            "target": target_json,
        });
        let bytes = match Self::service_http_request(
            &server_url,
            &token,
            reqwest::Method::POST,
            "/api/agent/self/services",
            Some(&payload),
        )
        .await
        {
            Ok(b) => b,
            Err(e) => return e.into_response(),
        };
        match serde_json::from_slice::<ServerServiceExposedBody>(&bytes) {
            Ok(ok) => Response::ServiceExposed {
                service_id: ok.service_id,
                name: ok.name,
                fqdn: ok.fqdn,
                vip_v4: ok.vip_v4,
                vip_v6: ok.vip_v6,
                listen_port: ok.listen_port,
                proto: ok.proto,
                revision: ok.revision,
            },
            Err(e) => Response::Error {
                message: format!("could not decode service expose response: {e}"),
            },
        }
    }

    async fn handle_public_ingress_expose(&self, params: PublicIngressExposeParams) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        if self.primary_is_temporary_guest() {
            return Response::Error {
                message: "temporary guest devices cannot expose public ingress routes".into(),
            };
        }

        let service_name = params.service_name.trim();
        if service_name.is_empty() {
            return Response::Error {
                message: "service_name cannot be empty".into(),
            };
        }
        let display_name = {
            let trimmed = params.display_name.trim();
            if trimmed.is_empty() {
                service_name
            } else {
                trimmed
            }
        };
        let slug = params.slug.trim();
        if slug.is_empty() {
            return Response::Error {
                message: "slug cannot be empty".into(),
            };
        }
        if params.listen_port == 0 {
            return Response::Error {
                message: "listen_port must be between 1 and 65535".into(),
            };
        }

        let target_wire = match params.target {
            ServiceTargetWire::Loopback { port, bind_ip } => {
                if port == 0 {
                    return Response::Error {
                        message: "loopback target requires a non-zero port".into(),
                    };
                }
                let normalized_ip = if let Some(raw_ip) = bind_ip
                    .as_deref()
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                {
                    let unbracketed = raw_ip
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .unwrap_or(raw_ip);
                    let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() else {
                        return Response::Error {
                            message: format!(
                                "loopback bind_ip {raw_ip:?} must be a valid loopback IPv4 (127.0.0.0/8) or IPv6 (::1) address"
                            ),
                        };
                    };
                    if !ip.is_loopback() {
                        return Response::Error {
                            message: format!(
                                "loopback bind_ip {ip} is not a valid loopback address (expected 127.0.0.0/8 or ::1)"
                            ),
                        };
                    }
                    Some(ip.to_string())
                } else {
                    None
                };
                ServiceTargetWire::Loopback {
                    port,
                    bind_ip: normalized_ip,
                }
            }
            ServiceTargetWire::UnixSocket { path } => {
                let trimmed = path.trim();
                if trimmed.is_empty() || trimmed.contains('\0') {
                    return Response::Error {
                        message: "unix_socket target requires a valid non-empty path".into(),
                    };
                }
                ServiceTargetWire::UnixSocket {
                    path: trimmed.to_string(),
                }
            }
            ServiceTargetWire::Lan { host, port } => {
                let trimmed = host.trim();
                if trimmed.is_empty() {
                    return Response::Error {
                        message: "lan target requires a non-empty host".into(),
                    };
                }
                if port == 0 {
                    return Response::Error {
                        message: "lan target requires a non-zero port".into(),
                    };
                }
                ServiceTargetWire::Lan {
                    host: trimmed.to_string(),
                    port,
                }
            }
        };

        let upstream_scheme = params.upstream_scheme.trim().to_ascii_lowercase();
        if !matches!(
            upstream_scheme.as_str(),
            "http" | "https" | "https_insecure"
        ) {
            return Response::Error {
                message: format!(
                    "unsupported upstream_scheme {:?} (expected http, https, or https_insecure)",
                    params.upstream_scheme
                ),
            };
        }

        let access_mode = params.access_mode.trim().to_ascii_lowercase();
        if !matches!(access_mode.as_str(), "public" | "password" | "account") {
            return Response::Error {
                message: format!(
                    "unsupported access_mode {:?} (expected public, password, or account)",
                    params.access_mode
                ),
            };
        }

        let password = match (access_mode.as_str(), params.password) {
            ("password", Some(pw)) if !pw.is_empty() => Some(pw),
            ("password", _) => {
                return Response::Error {
                    message: "access_mode \"password\" requires a non-empty password".into(),
                };
            }
            (_, Some(pw)) if !pw.is_empty() => {
                return Response::Error {
                    message: format!("password cannot be set when access_mode is {access_mode:?}"),
                };
            }
            _ => None,
        };

        let custom_domain = params
            .custom_domain
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let edge = params
            .edge
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let ip_allowlist: Vec<String> = params
            .ip_allowlist
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        let expires_in_secs = params.expires_in_secs.filter(|s| *s > 0);

        let (server_url, token) = match self.primary_http_identity() {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
        let payload = serde_json::json!({
            "service_name": service_name,
            "display_name": display_name,
            "slug": slug,
            "custom_domain": custom_domain,
            "target": target_wire,
            "listen_port": params.listen_port,
            "edge": edge,
            "upstream_scheme": upstream_scheme,
            "strip_prefix": params.strip_prefix,
            "access_mode": access_mode,
            "password": password,
            "ip_allowlist": ip_allowlist,
            "rate_limit_rpm": params.rate_limit_rpm,
            "expires_in_secs": expires_in_secs,
        });
        let bytes = match Self::service_http_request(
            &server_url,
            &token,
            reqwest::Method::POST,
            "/api/agent/self/public-ingress",
            Some(&payload),
        )
        .await
        {
            Ok(b) => b,
            Err(e) => return e.into_response(),
        };
        let non_empty = |opt: Option<String>| -> Option<String> {
            opt.and_then(|s| {
                let trimmed = s.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_string())
            })
        };
        match serde_json::from_slice::<ServerPublicIngressExposedBody>(&bytes) {
            Ok(ok) => {
                let edge_display_name = if !ok.edge_display_name.trim().is_empty() {
                    ok.edge_display_name.trim().to_string()
                } else {
                    non_empty(ok.edge_name).unwrap_or_default()
                };
                let resp_access_mode = if !ok.access_mode.trim().is_empty() {
                    ok.access_mode.trim().to_string()
                } else {
                    access_mode
                };
                Response::PublicIngressExposed(Box::new(PublicIngressExposedInfo {
                    id: ok.id,
                    slug: ok.slug,
                    public_url: ok.public_url,
                    custom_domain: non_empty(ok.custom_domain),
                    custom_domain_url: non_empty(ok.custom_domain_url),
                    edge_display_name,
                    edge_public_ip: non_empty(ok.edge_public_ip),
                    vip_v4: ok.vip_v4,
                    listen_port: ok.listen_port,
                    access_mode: resp_access_mode,
                    expires_at: non_empty(ok.expires_at),
                    revision: ok.revision,
                }))
            }
            Err(e) => Response::Error {
                message: format!("could not decode public ingress expose response: {e}"),
            },
        }
    }

    async fn handle_service_list(&self) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        if self.primary_is_temporary_guest() {
            return Response::ServiceList {
                services: Vec::new(),
                cached: false,
            };
        }
        let overlay_services = self.overlay.borrow().services.clone();
        let connected = self.connected.load(Ordering::Relaxed);
        let Ok((server_url, token)) = self.primary_http_identity() else {
            return Response::ServiceList {
                services: overlay_services.clone(),
                cached: !overlay_services.is_empty(),
            };
        };
        if !connected && !overlay_services.is_empty() {
            return Response::ServiceList {
                services: overlay_services,
                cached: true,
            };
        }
        match Self::service_http_request(
            &server_url,
            &token,
            reqwest::Method::GET,
            "/api/agent/self/services",
            None,
        )
        .await
        {
            Ok(bytes) => match serde_json::from_slice::<ServerServiceListBody>(&bytes) {
                Ok(parsed) => {
                    let services = parsed
                        .services
                        .into_iter()
                        .map(|s| {
                            let local_gw = s.is_local_gateway
                                || overlay_services.iter().any(|ov| {
                                    (ov.service_id == s.service_id
                                        || ov.name.eq_ignore_ascii_case(&s.name))
                                        && ov.is_local_gateway
                                });
                            ServiceView {
                                service_id: s.service_id,
                                name: s.name,
                                fqdn: s.fqdn,
                                vip_v4: s.vip_v4,
                                vip_v6: s.vip_v6,
                                listen_port: s.listen_port,
                                proto: s.proto,
                                healthy: s.healthy,
                                gateway_count: s.gateway_count,
                                is_local_gateway: local_gw,
                                revision: s.revision,
                            }
                        })
                        .collect();
                    Response::ServiceList {
                        services,
                        cached: false,
                    }
                }
                Err(e) => Response::Error {
                    message: format!("could not decode service list response: {e}"),
                },
            },
            Err(ServiceHttpError::Reachability(_)) => Response::ServiceList {
                services: overlay_services,
                cached: true,
            },
            Err(ServiceHttpError::Http { status, .. }) if status >= 500 => Response::ServiceList {
                services: overlay_services,
                cached: true,
            },
            Err(e) => e.into_response(),
        }
    }

    async fn handle_service_status(&self, name: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        if self.primary_is_temporary_guest() {
            return Response::Error {
                message: "temporary guest devices do not have access to org services".into(),
            };
        }
        let svc_name = name.trim();
        if svc_name.is_empty() {
            return Response::Error {
                message: "service name cannot be empty".into(),
            };
        }
        let (server_url, token) = match self.primary_http_identity() {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
        let path = format!(
            "/api/agent/self/services/{}",
            percent_encode_path_segment(svc_name)
        );
        let bytes = match Self::service_http_request(
            &server_url,
            &token,
            reqwest::Method::GET,
            &path,
            None,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => return e.into_response(),
        };
        match serde_json::from_slice::<ServerServiceDetailBody>(&bytes) {
            Ok(ok) => Response::ServiceStatus {
                service_id: ok.service_id,
                name: ok.name,
                fqdn: ok.fqdn,
                vip_v4: ok.vip_v4,
                vip_v6: ok.vip_v6,
                listen_port: ok.listen_port,
                proto: ok.proto,
                revision: ok.revision,
                endpoints: ok.endpoints,
            },
            Err(e) => Response::Error {
                message: format!("could not decode service status response: {e}"),
            },
        }
    }

    async fn handle_service_remove(&self, name: &str) -> Response {
        if self.is_primary_retired() {
            return Self::primary_retired_error();
        }
        if self.primary_is_temporary_guest() {
            return Response::Error {
                message: "temporary guest devices cannot remove org services".into(),
            };
        }
        let svc_name = name.trim();
        if svc_name.is_empty() {
            return Response::Error {
                message: "service name cannot be empty".into(),
            };
        }
        let (server_url, token) = match self.primary_http_identity() {
            Ok(pair) => pair,
            Err(resp) => return resp,
        };
        let path = format!(
            "/api/agent/self/services/{}",
            percent_encode_path_segment(svc_name)
        );
        let bytes = match Self::service_http_request(
            &server_url,
            &token,
            reqwest::Method::DELETE,
            &path,
            None,
        )
        .await
        {
            Ok(b) => b,
            Err(e) => return e.into_response(),
        };
        match serde_json::from_slice::<ServerServiceRemoveBody>(&bytes) {
            Ok(ok) => Response::ServiceRemoved {
                name: ok.name,
                removed: ok.removed,
            },
            Err(e) => Response::Error {
                message: format!("could not decode service remove response: {e}"),
            },
        }
    }

    fn build_why_diag(&self, target: &str, mode: WhyMode) -> WhyDiagReport {
        let status = self.status();
        let primary_retired = self.is_primary_retired();
        let overlay = if primary_retired {
            OverlayView::default()
        } else {
            self.overlay.borrow().clone()
        };
        let peers = self.peers();
        let markers = self.temporary_markers();
        let is_temp_guest = Self::is_enrollment_temporary(&markers, &status.node_id, true)
            || status.personal_enrolled == Some(false)
            || status.orgs.iter().any(|o| o.primary && o.temporary);
        let identity_kind = if primary_retired || status.node_id.trim().is_empty() {
            "unassigned"
        } else if is_temp_guest {
            "guest_temporary"
        } else {
            "permanent"
        }
        .to_string();
        let primary_overlay_mode = status
            .orgs
            .iter()
            .find(|o| o.primary)
            .map(|o| o.overlay_mode.clone());
        let socks5_port = status
            .overlay_socks5_port
            .or_else(|| status.exit_node.as_ref().and_then(|e| e.socks5_port));

        let mut checks = Vec::with_capacity(4);
        let mut hints: Vec<String> = Vec::new();
        let mut push_hint = |h: String| {
            if !hints.iter().any(|existing| existing == &h) {
                hints.push(h);
            }
        };

        // 1. Device Identity check
        let id_check = if primary_retired {
            push_hint("Sign in or finish pending daemon reload (`mh status`).".into());
            WhyDiagCheck {
                area: "identity".into(),
                label: "Device Identity".into(),
                state: WhyCheckState::Fail,
                summary: "Primary enrollment is retired (reload/standby pending)".into(),
                detail: Some(format!("node={}, device={}", status.node_id, status.name)),
            }
        } else if status.node_id.trim().is_empty() {
            push_hint("Enroll this device with `meshharbord enroll` or accept an invitation.".into());
            WhyDiagCheck {
                area: "identity".into(),
                label: "Device Identity".into(),
                state: WhyCheckState::Fail,
                summary: "Device is not enrolled in any organization".into(),
                detail: None,
            }
        } else if is_temp_guest {
            let guest_detail = markers
                .get(meshharbor_node_core::device_invite::PRIMARY_KEY)
                .or_else(|| markers.get(&status.node_id))
                .map(|m| {
                    let g = m.each();
                    format!(
                        "org={:?}, grants={}, inviter={:?}",
                        m.org,
                        g.len(),
                        m.inviter
                    )
                });
            if mode == WhyMode::Service {
                push_hint(
                    "Temporary guest devices cannot access or publish org services; enroll as a permanent device (`meshharbord enroll`)."
                        .into(),
                );
                WhyDiagCheck {
                    area: "identity".into(),
                    label: "Device Identity".into(),
                    state: WhyCheckState::Fail,
                    summary: "Temporary guest device (`guest_temporary`) — org services are isolated"
                        .into(),
                    detail: guest_detail,
                }
            } else {
                WhyDiagCheck {
                    area: "identity".into(),
                    label: "Device Identity".into(),
                    state: WhyCheckState::Warn,
                    summary: "Temporary guest device (`guest_temporary`) — scoped to invitation grants"
                        .into(),
                    detail: guest_detail,
                }
            }
        } else if let Some(ref reason) = status.attention_reason {
            push_hint("Check device attention / re-authenticate if rejected (`mh status`).".into());
            WhyDiagCheck {
                area: "identity".into(),
                label: "Device Identity".into(),
                state: WhyCheckState::Fail,
                summary: format!("Permanent org device has attention alert: {reason}"),
                detail: status.attention_message.clone(),
            }
        } else {
            let mode_str = primary_overlay_mode.as_deref().unwrap_or("unknown");
            let conn_word = if status.connected {
                "connected"
            } else {
                "disconnected"
            };
            WhyDiagCheck {
                area: "identity".into(),
                label: "Device Identity".into(),
                state: if status.connected {
                    WhyCheckState::Pass
                } else {
                    WhyCheckState::Warn
                },
                summary: format!(
                    "Permanent org device ({}, {conn_word}, overlay={mode_str})",
                    status.name
                ),
                detail: status
                    .overlay_ip
                    .as_ref()
                    .map(|ip| format!("node_id={}, overlay_ip={ip}", status.node_id)),
            }
        };
        checks.push(id_check);

        // 2. Target Resolution + DNS/SOCKS5 check
        let raw_target = target.trim();
        let host_part = if matches!(mode, WhyMode::Ssh | WhyMode::Cp) {
            raw_target
                .rsplit_once('@')
                .map(|(_, h)| h)
                .unwrap_or(raw_target)
        } else {
            raw_target
        };
        let host_no_port = if host_part.starts_with('[') {
            host_part
                .strip_prefix('[')
                .and_then(|rest| rest.split_once(']').map(|(ip, _)| ip))
                .unwrap_or(host_part)
        } else if host_part.matches(':').count() == 1 {
            host_part
                .split_once(':')
                .filter(|(_, p)| p.parse::<u16>().is_ok())
                .map(|(h, _)| h)
                .unwrap_or(host_part)
        } else {
            host_part
        };
        let host_low = host_no_port.to_ascii_lowercase();
        let host_label = host_low
            .strip_suffix(".mh")
            .or_else(|| host_low.strip_suffix(".meshharbor"))
            .or_else(|| {
                status.dns.as_ref().and_then(|d| {
                    let suffix = format!(".{}", d.magic_domain.to_ascii_lowercase());
                    host_low
                        .trim_end_matches('.')
                        .strip_suffix(&suffix)
                        .map(|s| s.strip_suffix(".svc").unwrap_or(s))
                })
            })
            .unwrap_or(&host_low);

        let matched_service =
            if is_temp_guest || matches!(mode, WhyMode::Ssh | WhyMode::Cp | WhyMode::Rc) {
                None
            } else {
                overlay
                    .services
                    .iter()
                    .find(|s| {
                        s.name.eq_ignore_ascii_case(&host_low)
                            || s.name.eq_ignore_ascii_case(host_label)
                            || s.fqdn.eq_ignore_ascii_case(host_low.trim_end_matches('.'))
                            || s.vip_v4 == host_no_port
                            || s.vip_v6.as_deref() == Some(host_no_port)
                            || s.service_id.eq_ignore_ascii_case(&host_low)
                    })
                    .cloned()
                    .or_else(|| {
                        if mode == WhyMode::Service {
                            let sub: Vec<&ServiceView> = overlay
                                .services
                                .iter()
                                .filter(|s| s.name.to_ascii_lowercase().contains(&host_low))
                                .collect();
                            if sub.len() == 1 {
                                Some(sub[0].clone())
                            } else {
                                None
                            }
                        } else {
                            None
                        }
                    })
            };

        let matched_peer = if mode == WhyMode::Service {
            None
        } else {
            peers
                .iter()
                .find(|p| {
                    p.node_id.eq_ignore_ascii_case(&host_low)
                        || p.agent_id
                            .as_deref()
                            .is_some_and(|a| a.eq_ignore_ascii_case(&host_low))
                        || p.overlay_ip.as_deref() == Some(host_no_port)
                        || p.overlay_ip6.as_deref() == Some(host_no_port)
                        || p.name.eq_ignore_ascii_case(&host_low)
                        || p.name.eq_ignore_ascii_case(host_label)
                })
                .or_else(|| {
                    let sub: Vec<&PeerInfo> = peers
                        .iter()
                        .filter(|p| p.name.to_ascii_lowercase().contains(&host_low))
                        .collect();
                    if sub.len() == 1 { Some(sub[0]) } else { None }
                })
        };

        let matched_self = !status.node_id.is_empty()
            && (host_low == "self"
                || host_low == "localhost"
                || status.name.eq_ignore_ascii_case(&host_low)
                || status.node_id.eq_ignore_ascii_case(&host_low)
                || status.overlay_ip.as_deref() == Some(host_no_port)
                || status.overlay_ip6.as_deref() == Some(host_no_port));

        let dns_summary = match (&status.dns, socks5_port) {
            (Some(dns), socks) => {
                let steer = if !dns.resolver_bound {
                    push_hint(
                        "MagicDNS resolver is down; restart daemon or use `mh service connect` / SOCKS5."
                            .into(),
                    );
                    "resolver DOWN"
                } else if !dns.os_steer_active {
                    if let Some(p) = socks {
                        push_hint(format!(
                            "MagicDNS OS steer failed; use netstack SOCKS5 127.0.0.1:{p} or `mh service connect`."
                        ));
                    } else {
                        push_hint(
                            "MagicDNS OS steer failed; dial overlay IPs directly or check DNS permissions."
                                .into(),
                        );
                    }
                    "resolver up, OS steer FAILED"
                } else if dns.os_steer_bypassed.is_some() {
                    if let Some(p) = socks {
                        push_hint(format!(
                            "Host resolver bypasses MagicDNS; use netstack SOCKS5 127.0.0.1:{p} or `mh service connect`."
                        ));
                    } else {
                        push_hint(
                            "Host resolver bypasses MagicDNS (e.g. static /etc/resolv.conf); use `mh service connect` or overlay IP."
                                .into(),
                        );
                    }
                    "steered but BYPASSED"
                } else {
                    "active"
                };
                let socks_note = socks
                    .map(|p| format!("; netstack SOCKS5 127.0.0.1:{p}"))
                    .unwrap_or_default();
                Some(format!(
                    "MagicDNS {} ({steer}, AAAA={}){socks_note}",
                    dns.magic_domain,
                    if dns.answer_aaaa { "on" } else { "off" }
                ))
            }
            (None, Some(p)) => Some(format!(
                "MagicDNS OS steer off; netstack SOCKS5 proxy at 127.0.0.1:{p} resolves peers & *.svc.<domain>"
            )),
            (None, None) => {
                if primary_overlay_mode.as_deref() == Some("netstack") {
                    push_hint(
                        "Netstack SOCKS5 port not bound yet; wait for overlay join (`mh status`)."
                            .into(),
                    );
                    Some("MagicDNS off; netstack SOCKS5 port pending".into())
                } else {
                    Some("MagicDNS inactive".into())
                }
            }
        };

        let (target_kind, resolved_name, resolved_ip, resolved_fqdn, res_check) =
            if mode == WhyMode::Service {
                if let Some(ref svc) = matched_service {
                    let dns_warn = status
                        .dns
                        .as_ref()
                        .is_some_and(|d| {
                            !d.resolver_bound || !d.os_steer_active || d.os_steer_bypassed.is_some()
                        })
                        && socks5_port.is_none();
                    if dns_warn || socks5_port.is_some() {
                        push_hint(format!(
                            "For apps without TUN/MagicDNS, run `mh service connect {}` to forward locally.",
                            svc.name
                        ));
                    }
                    (
                        "service".to_string(),
                        Some(svc.name.clone()),
                        Some(svc.vip_v4.clone()),
                        Some(svc.fqdn.clone()),
                        WhyDiagCheck {
                            area: "resolution".into(),
                            label: "Target Resolution".into(),
                            state: if dns_warn {
                                WhyCheckState::Warn
                            } else {
                                WhyCheckState::Pass
                            },
                            summary: format!(
                                "Service '{}' -> {} ({}:{}, {})",
                                svc.name, svc.fqdn, svc.vip_v4, svc.listen_port, svc.proto
                            ),
                            detail: dns_summary.clone(),
                        },
                    )
                } else if is_temp_guest {
                    (
                        "unresolved".to_string(),
                        None,
                        None,
                        None,
                        WhyDiagCheck {
                            area: "resolution".into(),
                            label: "Target Resolution".into(),
                            state: WhyCheckState::Fail,
                            summary: format!(
                                "Service {raw_target:?} not visible — temporary guests receive zero org services"
                            ),
                            detail: dns_summary.clone(),
                        },
                    )
                } else {
                    push_hint(
                        "Run `mh service ls` to inspect published services or `mh expose` on the gateway host."
                            .into(),
                    );
                    (
                        "unresolved".to_string(),
                        None,
                        None,
                        None,
                        WhyDiagCheck {
                            area: "resolution".into(),
                            label: "Target Resolution".into(),
                            state: WhyCheckState::Fail,
                            summary: format!(
                                "No published service matches {raw_target:?} in live OverlayView.services"
                            ),
                            detail: dns_summary.clone(),
                        },
                    )
                }
            } else if let Some(p) = matched_peer {
                let fqdn = status
                    .dns
                    .as_ref()
                    .map(|d| format!("{}.{}", p.name, d.magic_domain));
                (
                    "peer".to_string(),
                    Some(p.name.clone()),
                    p.overlay_ip.clone(),
                    fqdn,
                    WhyDiagCheck {
                        area: "resolution".into(),
                        label: "Target Resolution".into(),
                        state: WhyCheckState::Pass,
                        summary: format!(
                            "Peer '{}' (node_id={}, overlay_ip={})",
                            p.name,
                            p.node_id,
                            p.overlay_ip.as_deref().unwrap_or("—")
                        ),
                        detail: dns_summary.clone(),
                    },
                )
            } else if mode == WhyMode::Auto && matched_service.is_some() {
                let svc = matched_service.as_ref().unwrap();
                (
                    "service".to_string(),
                    Some(svc.name.clone()),
                    Some(svc.vip_v4.clone()),
                    Some(svc.fqdn.clone()),
                    WhyDiagCheck {
                        area: "resolution".into(),
                        label: "Target Resolution".into(),
                        state: WhyCheckState::Pass,
                        summary: format!(
                            "Service '{}' -> {} ({}:{}, {})",
                            svc.name, svc.fqdn, svc.vip_v4, svc.listen_port, svc.proto
                        ),
                        detail: dns_summary.clone(),
                    },
                )
            } else if matched_self {
                (
                    "self".to_string(),
                    Some(status.name.clone()),
                    status.overlay_ip.clone(),
                    status
                        .dns
                        .as_ref()
                        .map(|d| format!("{}.{}", status.name, d.magic_domain)),
                    WhyDiagCheck {
                        area: "resolution".into(),
                        label: "Target Resolution".into(),
                        state: WhyCheckState::Pass,
                        summary: format!("Resolved to this device ({})", status.name),
                        detail: dns_summary.clone(),
                    },
                )
            } else {
                if !status.connected {
                    push_hint(
                        "Control connection is offline; check `mh status` and `mh peers`.".into(),
                    );
                } else {
                    push_hint(
                        "Run `mh peers` and `mh devices` to confirm the target name and visibility."
                            .into(),
                    );
                }
                (
                    "unresolved".to_string(),
                    None,
                    None,
                    None,
                    WhyDiagCheck {
                        area: "resolution".into(),
                        label: "Target Resolution".into(),
                        state: WhyCheckState::Fail,
                        summary: format!("No peer or service matches {raw_target:?}"),
                        detail: dns_summary.clone(),
                    },
                )
            };
        checks.push(res_check);

        // 3. Access Policy (Guest isolation / ACL / Zone / Firewall)
        let mut policy_parts: Vec<String> = Vec::new();
        let mut policy_state = WhyCheckState::Pass;
        if is_temp_guest {
            let grants = markers
                .get(meshharbor_node_core::device_invite::PRIMARY_KEY)
                .or_else(|| markers.get(&status.node_id))
                .map(|m| m.each())
                .unwrap_or_default();
            match mode {
                WhyMode::Service => {
                    policy_state = WhyCheckState::Fail;
                    policy_parts.push(
                        "guest isolation blocks org Service VIPs and service discovery".into(),
                    );
                }
                WhyMode::Ssh => {
                    if !grants.is_empty()
                        && grants
                            .iter()
                            .all(|g| g.features.as_ref().is_some_and(|f| !f.ssh))
                    {
                        policy_state = WhyCheckState::Fail;
                        policy_parts
                            .push("temporary invitation disables `ssh` capability".into());
                        push_hint(
                            "Ask the inviter or device owner to enable `ssh` on the invitation."
                                .into(),
                        );
                    } else {
                        policy_parts
                            .push("guest isolation: only explicitly invited peers permitted".into());
                    }
                }
                WhyMode::Cp => {
                    if !grants.is_empty()
                        && grants
                            .iter()
                            .all(|g| g.features.as_ref().is_some_and(|f| !f.files))
                    {
                        policy_state = WhyCheckState::Fail;
                        policy_parts
                            .push("temporary invitation disables `files` capability (`mh cp`)".into());
                        push_hint(
                            "Ask the inviter or device owner to enable `files` on the invitation."
                                .into(),
                        );
                    } else {
                        policy_parts
                            .push("guest isolation: `mh cp` scoped to invited grant".into());
                    }
                }
                WhyMode::Rc => {
                    if !grants.is_empty()
                        && grants
                            .iter()
                            .all(|g| g.features.as_ref().is_some_and(|f| !f.desktop_view))
                    {
                        policy_state = WhyCheckState::Fail;
                        policy_parts.push(
                            "temporary invitation disables `desktop_view` capability".into(),
                        );
                        push_hint(
                            "Enable `desktop_view` in invitation permissions before starting RC."
                                .into(),
                        );
                    } else {
                        policy_parts
                            .push("guest isolation: RC scoped to invitation features".into());
                    }
                }
                WhyMode::Auto => {
                    policy_parts
                        .push("guest isolation: org services and uninvited peers hidden".into());
                }
            }
        } else {
            policy_parts.push("permanent org identity (guest isolation: not restricted)".into());
        }

        if target_kind == "service"
            && let Some(ref svc) = matched_service
        {
            if !svc.healthy || svc.gateway_count == 0 {
                if policy_state == WhyCheckState::Pass {
                    policy_state = WhyCheckState::Warn;
                }
                policy_parts.push(format!(
                    "service '{}' healthy={} gateways={}",
                    svc.name, svc.healthy, svc.gateway_count
                ));
            } else {
                policy_parts.push(format!(
                    "service '{}' allowed for permanent org peers ({} gateway(s))",
                    svc.name, svc.gateway_count
                ));
            }
        }
        if let Some(ref eg) = status.egress {
            if let Some(ref z) = eg.zone_name.as_ref().or(eg.zone_id.as_ref()) {
                policy_parts.push(format!("zone={z}"));
            }
            if eg.default_route_vpn {
                policy_parts.push("OS default route on VPN/virtual interface".into());
            }
        }
        if let Some(ref refusal) = status.join_refusal
            && !status.connected
        {
            policy_state = WhyCheckState::Fail;
            policy_parts.push(format!("overlay join refused: {}", refusal.reason));
            push_hint(format!(
                "Overlay join refused ({}) — {}",
                refusal.reason, refusal.detail
            ));
        }
        if let Some(ref fw) = status.host_firewall
            && !fw.admits_all
        {
            if policy_state == WhyCheckState::Pass {
                policy_state = WhyCheckState::Warn;
            }
            policy_parts.push(format!(
                "host firewall ({}) restricts {} (admits: {})",
                fw.kind,
                fw.interface,
                if fw.admits.is_empty() {
                    "none".to_string()
                } else {
                    fw.admits.join(", ")
                }
            ));
            push_hint(format!(
                "Allow overlay traffic on {} in {} if inbound peers/gateways fail.",
                fw.interface, fw.kind
            ));
        }
        if matches!(mode, WhyMode::Ssh | WhyMode::Cp) && !status.connected {
            if overlay.self_ip.is_none() {
                policy_state = WhyCheckState::Fail;
                policy_parts.push(
                    "control WS disconnected and overlay inactive (cannot request SSH grant)"
                        .into(),
                );
                push_hint("Reconnect to the server or wait for overlay bring-up (`mh status`).".into());
            } else if policy_state == WhyCheckState::Pass {
                policy_state = WhyCheckState::Warn;
                policy_parts.push(
                    "control WS disconnected; SSH/CP uses offline P2P grant path if target peer is direct"
                        .into(),
                );
            }
        }
        if mode == WhyMode::Rc && !status.connected {
            policy_state = WhyCheckState::Fail;
            policy_parts.push("remote control requires active control WS signaling".into());
            push_hint("Restore server connectivity (`mh status`) before initiating RC.".into());
        }
        let policy_summary = Some(policy_parts.join("; "));
        checks.push(WhyDiagCheck {
            area: "policy".into(),
            label: "Access Policy".into(),
            state: policy_state,
            summary: policy_summary.clone().unwrap_or_default(),
            detail: None,
        });

        // 4. Transport Path (Direct / Relay / DERP / Stalled / Netcheck / Services)
        let mut peer_connection = None;
        let mut peer_rtt_ms = None;
        let mut peer_relay_kind = None;
        let mut peer_relay_server = None;

        let (transport_state, transport_summary, transport_detail) =
            if primary_overlay_mode.as_deref() == Some("off") && mode != WhyMode::Rc {
                push_hint(
                    "Primary overlay is OFF; run `mh config set overlay_mode netstack` (or `tun`) and restart daemon."
                        .into(),
                );
                (
                    WhyCheckState::Fail,
                    "Overlay is OFF (`overlay_mode = off`)".to_string(),
                    None,
                )
            } else if target_kind == "service"
                && let Some(ref svc) = matched_service
            {
                if svc.is_local_gateway {
                    (
                        WhyCheckState::Pass,
                        format!(
                            "Local device is a gateway for '{}' ({}:{}, {})",
                            svc.name, svc.vip_v4, svc.listen_port, svc.proto
                        ),
                        None,
                    )
                } else if !svc.healthy || svc.gateway_count == 0 {
                    push_hint(format!(
                        "Run `mh service status {}` to check which gateway is offline.",
                        svc.name
                    ));
                    (
                        WhyCheckState::Fail,
                        format!(
                            "Service '{}' has no healthy gateway (healthy={}, gateways={})",
                            svc.name, svc.healthy, svc.gateway_count
                        ),
                        None,
                    )
                } else if overlay.self_ip.is_none() {
                    push_hint("Wait for overlay IP assignment (`mh status`).".into());
                    (
                        WhyCheckState::Fail,
                        "Local overlay IP not assigned yet".to_string(),
                        None,
                    )
                } else {
                    let mode_word = if let Some(p) = socks5_port {
                        format!("netstack SOCKS5 127.0.0.1:{p}")
                    } else {
                        "OS TUN".to_string()
                    };
                    (
                        WhyCheckState::Pass,
                        format!(
                            "VIP {} reachable via {} healthy gateway(s) ({mode_word})",
                            svc.vip_v4, svc.gateway_count
                        ),
                        status.netcheck.as_ref().map(|nc| {
                            format!(
                                "netcheck: stun_udp={}, derp_ws_ok={}",
                                nc.stun_udp, nc.derp_ws_ok
                            )
                        }),
                    )
                }
            } else if let Some(p) = matched_peer {
                peer_connection = Some(p.connection);
                peer_rtt_ms = p.rtt_ms;
                peer_relay_kind = p.relay_kind.clone();
                peer_relay_server = p.relay_server.clone();

                let rtt_txt = p
                    .rtt_ms
                    .map(|ms| format!(" ({ms} ms)"))
                    .unwrap_or_default();
                let mut extra_notes: Vec<String> = Vec::new();
                if let Some(ref caps) = status.lan_captures
                    && !caps.is_empty()
                {
                    extra_notes.push(format!("{} LAN prefix(es) captured by VPN", caps.len()));
                    push_hint(
                        "VPN split-prefix capture blocks LAN direct path; allow local-LAN access in VPN profile."
                            .into(),
                    );
                }
                if let Some(ref srflx) = status.srflx
                    && srflx.candidates.is_empty()
                {
                    extra_notes.push("STUN/UDP blocked (srflx NONE)".into());
                }
                if let Some(ref nc) = status.netcheck {
                    extra_notes.push(format!(
                        "netcheck(stun_udp={}, derp_ws_ok={})",
                        nc.stun_udp, nc.derp_ws_ok
                    ));
                }

                if !p.online {
                    push_hint(format!(
                        "Target '{}' is offline; check its host service.",
                        p.name
                    ));
                    (
                        WhyCheckState::Fail,
                        format!("Peer '{}' is offline", p.name),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                } else if p.stalled {
                    push_hint(format!(
                        "Carrier to '{}' is stalled (one-way); run `mh why {}` for tier penalties.",
                        p.name, p.name
                    ));
                    (
                        WhyCheckState::Fail,
                        format!("Stalled carrier (one-way traffic){rtt_txt}"),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                } else if p.connection == ConnectionType::Blocked {
                    push_hint("All carriers blocked; run `mh netcheck` and check UDP/443 egress.".into());
                    (
                        WhyCheckState::Fail,
                        "All carriers blocked".to_string(),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                } else if p.connection == ConnectionType::Direct {
                    (
                        WhyCheckState::Pass,
                        format!("Direct P2P{rtt_txt}"),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                } else if p.connection == ConnectionType::Relay {
                    let kind = p.relay_kind.as_deref().unwrap_or("relay");
                    let xport = p
                        .relay_transport
                        .as_deref()
                        .map(|t| format!("/{t}"))
                        .unwrap_or_default();
                    let state = if kind == "derp" {
                        WhyCheckState::Warn
                    } else {
                        WhyCheckState::Pass
                    };
                    if kind == "derp" {
                        push_hint(format!(
                            "Traffic rides /derp fallback; run `mh why {}` (no flags) to see why direct/TURN were bypassed.",
                            p.name
                        ));
                    }
                    (
                        state,
                        format!("Relay via {kind}{xport}{rtt_txt}"),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                } else if p.connection == ConnectionType::Tunnel {
                    (
                        WhyCheckState::Pass,
                        format!("Tunnel carrier active{rtt_txt}"),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                } else {
                    push_hint(format!(
                        "No carrier active yet for '{}'; run `mh ping {}` or check `mh status`.",
                        p.name, p.name
                    ));
                    (
                        WhyCheckState::Warn,
                        "No active carrier established yet".to_string(),
                        (!extra_notes.is_empty()).then(|| extra_notes.join("; ")),
                    )
                }
            } else if mode == WhyMode::Rc {
                let mut rc_notes = Vec::new();
                if let Some(ref nc) = status.netcheck {
                    rc_notes.push(format!(
                        "stun_udp={}, relay_band_udp={:?}, derp_ws_ok={}",
                        nc.stun_udp, nc.relay_band_udp, nc.derp_ws_ok
                    ));
                }
                if let Some(ref wr) = status.warm_relay {
                    rc_notes.push(format!("warm_relay={}", wr.state));
                }
                if rc_notes.is_empty() {
                    (
                        if status.connected {
                            WhyCheckState::Warn
                        } else {
                            WhyCheckState::Fail
                        },
                        "Target peer not in local overlay view; RC will negotiate WebRTC ICE/TURN via control WS"
                            .to_string(),
                        None,
                    )
                } else {
                    (
                        WhyCheckState::Warn,
                        format!("RC media path indicators: {}", rc_notes.join(", ")),
                        None,
                    )
                }
            } else {
                (
                    WhyCheckState::Fail,
                    "Target unresolved — no transport path selected".to_string(),
                    None,
                )
            };

        checks.push(WhyDiagCheck {
            area: "transport".into(),
            label: "Transport Path".into(),
            state: transport_state,
            summary: transport_summary.clone(),
            detail: transport_detail,
        });

        let first_fail = checks.iter().find(|c| c.state == WhyCheckState::Fail);
        let first_warn = checks.iter().find(|c| c.state == WhyCheckState::Warn);
        let overall_status = if first_fail.is_some() {
            "blocked"
        } else if first_warn.is_some() {
            "degraded"
        } else {
            "ok"
        }
        .to_string();
        let blocking_reason = first_fail
            .or(first_warn)
            .map(|c| format!("{}: {}", c.label, c.summary));

        WhyDiagReport {
            target: target.to_string(),
            mode,
            status: overall_status,
            identity_kind,
            node_id: status.node_id,
            device_name: status.name,
            connected: status.connected,
            overlay_ip: status.overlay_ip,
            overlay_mode: primary_overlay_mode,
            overlay_socks5_port: socks5_port,
            is_temporary_guest: is_temp_guest,
            target_kind,
            resolved_name,
            resolved_ip,
            resolved_fqdn,
            dns_summary,
            policy_summary,
            transport_summary: Some(transport_summary),
            checks,
            blocking_reason,
            hints,
            matched_service,
            peer_connection,
            peer_rtt_ms,
            peer_relay_kind,
            peer_relay_server,
        }
    }
}

/// Retire a server-removed temporary invitation enrollment locally under
/// `write_lock` + `with_config_lock` using exact `(agent_id, server_url, agent_token)`
/// matching (`retire_matching_enrollment_locally`), clearing `PendingInviteCleanup`
/// ONLY once the local config write succeeds or disk no longer holds that exact
/// credential (e.g. a replacement credential was already installed).
/// Returns `Ok(retired_primary)` on success.
async fn retire_removed_invite_enrollment_locally(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    pending: &meshharbor_node_core::device_invite::PendingInviteCleanup,
) -> anyhow::Result<bool> {
    use meshharbor_node_core::device_invite::{self, LocalEnd};

    let aid = pending.agent_id.as_str();
    let (retired_primary, standby_cache) = {
        let _guard = match write_lock {
            Some(l) => Some(l.lock().await),
            None => None,
        };
        let pre_keys = crate::config::read_if_present(&config_path.to_path_buf())
            .filter(|c| {
                !c.is_standby()
                    && c.agent_id == aid
                    && !pending.agent_token.is_empty()
                    && c.agent_token == pending.agent_token
            })
            .map(|c| (c.org_runtime_key(), c.tenant_id.clone()));

        let done = if pending.agent_token.is_empty() {
            // Never retire by `agent_id` alone without an exact token match.
            LocalEnd::NotFound
        } else {
            device_invite::retire_matching_enrollment_locally(
                config_path,
                aid,
                &pending.server_url,
                &pending.agent_token,
            )?
        };
        match done {
            LocalEnd::SignedOut(_) => (true, pre_keys),
            LocalEnd::Promoted { .. } => (true, None),
            LocalEnd::OrgRemoved { .. } => (false, None),
            LocalEnd::NotFound => (false, None),
        }
    };

    if let Some((org_key, tenant_id)) = standby_cache {
        delete_overlay_cache_for_enrollment(config_path, &org_key, &tenant_id);
        crate::notify::clear_attention();
    }
    let _ = device_invite::clear_pending_cleanup(config_path, &pending.invite_id, aid);
    Ok(retired_primary)
}

/// Replacement-daemon startup reconciler for deferred feature ACKs (P1 #8).
///
/// Waits for `LocalApiState::access_ready(agent_id)` to confirm `ready: true`
/// (control WS connected AND fresh post-connect overlay netmap applied, when
/// overlay is required) BEFORE calling `device_invite::acknowledge_features`,
/// so the server never clears `revocation_pending` while a pre-reload or cached
/// overlay is active.
///
/// Runs a single pass over all currently persisted `PendingFeatureAck` entries.
pub async fn reconcile_pending_feature_acks(
    state: Arc<dyn LocalApiState>,
    config_path: std::path::PathBuf,
    write_lock: crate::config::WriteLock,
    restart: Option<RestartHandle>,
    shutdown: watch::Receiver<bool>,
) {
    let _ = reconcile_pending_feature_acks_once(state, config_path, write_lock, restart, shutdown)
        .await;
}

/// Long-running startup reconciler task for `main.rs`: retries transiently
/// failed deferred ACKs on exponential backoff until all clear or shutdown fires.
async fn run_pending_feature_acks_reconciler(
    startup: Vec<meshharbor_node_core::device_invite::PendingFeatureAck>,
    state: Arc<dyn LocalApiState>,
    config_path: std::path::PathBuf,
    write_lock: crate::config::WriteLock,
    restart: Option<RestartHandle>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_secs(5);
    loop {
        if *shutdown.borrow() {
            return;
        }
        // An older retry may still be asleep when this daemon writes a new
        // deferred ACK. Only records inherited at boot may pass this barrier.
        let pending = meshharbor_node_core::device_invite::load_pending_feature_acks(&config_path)
            .into_iter()
            .filter(|ack| startup.contains(ack))
            .collect();
        let has_retryable = reconcile_feature_acks_from(
            state.clone(),
            config_path.clone(),
            write_lock.clone(),
            restart.clone(),
            shutdown.clone(),
            pending,
        )
        .await;
        if !has_retryable {
            return;
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
        }
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

/// Single reconciliation pass over persisted `PendingFeatureAck` records.
/// Returns `true` if any pending ACK remains transiently unconfirmed for retry.
pub async fn reconcile_pending_feature_acks_once(
    state: Arc<dyn LocalApiState>,
    config_path: std::path::PathBuf,
    write_lock: crate::config::WriteLock,
    restart: Option<RestartHandle>,
    shutdown: watch::Receiver<bool>,
) -> bool {
    let pending = meshharbor_node_core::device_invite::load_pending_feature_acks(&config_path);
    reconcile_feature_acks_from(state, config_path, write_lock, restart, shutdown, pending).await
}

async fn reconcile_feature_acks_from(
    state: Arc<dyn LocalApiState>,
    config_path: std::path::PathBuf,
    write_lock: crate::config::WriteLock,
    restart: Option<RestartHandle>,
    mut shutdown: watch::Receiver<bool>,
    pending: Vec<meshharbor_node_core::device_invite::PendingFeatureAck>,
) -> bool {
    use meshharbor_node_core::device_invite;

    if pending.is_empty() {
        return false;
    }

    let mut any_retryable = false;

    for ack in pending {
        if *shutdown.borrow() {
            return any_retryable;
        }
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut ready = false;
        while Instant::now() < deadline {
            if *shutdown.borrow() {
                return any_retryable;
            }
            match state.access_ready(&ack.agent_id).await {
                Response::AccessReady {
                    ready: true,
                    agent_id,
                    ..
                } if agent_id == ack.agent_id => {
                    ready = true;
                    break;
                }
                Response::Error { message }
                    if message.contains("not in this daemon") =>
                {
                    let still_in_cfg = {
                        let _g = write_lock.lock().await;
                        crate::config::read_if_present(&config_path)
                            .is_some_and(|c| {
                                config_enrollments(&c)
                                    .iter()
                                    .any(|(_, _, _, aid, _, _)| aid == &ack.agent_id)
                            })
                    };
                    if !still_in_cfg {
                        let _ = device_invite::clear_pending_feature_ack(
                            &config_path,
                            &ack.invite_id,
                            &ack.agent_id,
                            ack.expected_revision,
                        );
                        state.notify_invitations_updated();
                    }
                    break;
                }
                _ => {}
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        return any_retryable;
                    }
                }
            }
        }
        if !ready {
            tracing::warn!(
                invite_id = %ack.invite_id,
                agent_id = %ack.agent_id,
                revision = ack.expected_revision,
                "deferred feature ACK: target enrollment did not reach AccessReady in time"
            );
            any_retryable = true;
            continue;
        }

        let cred = {
            let _g = write_lock.lock().await;
            crate::config::read_if_present(&config_path).and_then(|c| {
                config_enrollments(&c)
                    .into_iter()
                    .find(|(_, server, _, aid, _, _)| {
                        aid == &ack.agent_id && server == &ack.server_url
                    })
                    .map(|(_, server, _, _, token, primary)| (server, token, primary))
            })
        };
        let Some((server, token, primary)) = cred else {
            let _ = device_invite::clear_pending_feature_ack(
                &config_path,
                &ack.invite_id,
                &ack.agent_id,
                ack.expected_revision,
            );
            state.notify_invitations_updated();
            continue;
        };

        // P1.7: Persist durable exact-credential cleanup intent BEFORE sending
        // `acknowledge_features` (and BEFORE clearing `PendingFeatureAck`) so a
        // crash right after the server deletes the enrollment can never lose
        // local cleanup intent.
        let mut cleanup = device_invite::PendingInviteCleanup {
            invite_id: ack.invite_id.clone(),
            agent_id: ack.agent_id.clone(),
            server_url: server.clone(),
            agent_token: token.clone(),
            features_revision: ack.expected_revision,
            confirmed_deleted: false,
        };
        if let Err(e) = device_invite::record_pending_cleanup(&config_path, cleanup.clone()) {
            tracing::warn!(
                invite_id = %ack.invite_id,
                agent_id = %ack.agent_id,
                error = %e,
                "deferred feature ACK: could not persist cleanup intent before ACK; retrying later"
            );
            any_retryable = true;
            continue;
        }

        match device_invite::acknowledge_features(
            &server,
            &token,
            &ack.invite_id,
            ack.expected_revision,
        )
        .await
        {
            Ok(enrollment_removed) => {
                if enrollment_removed {
                    cleanup.confirmed_deleted = true;
                    let _ = device_invite::record_pending_cleanup(&config_path, cleanup.clone());
                    // `PendingInviteCleanup` is ALREADY durable on disk -> NOW
                    // clear `PendingFeatureAck` and perform exact local retirement.
                    let _ = device_invite::clear_pending_feature_ack(
                        &config_path,
                        &ack.invite_id,
                        &ack.agent_id,
                        ack.expected_revision,
                    );
                    match retire_removed_invite_enrollment_locally(
                        &config_path,
                        Some(&write_lock),
                        &cleanup,
                    )
                    .await
                    {
                        Ok(_) => {
                            state.notify_invitations_updated();
                            if let Some(ref r) = restart
                                && r.supervision().restart_by() == "supervisor"
                                && r.arm_from_within(
                                    "expired invitation removed after deferred readiness ACK",
                                )
                                .await
                                .is_ok()
                            {
                                r.commit();
                                return false;
                            }
                        }
                        Err(e) => {
                            state.notify_invitations_updated();
                            tracing::warn!(
                                invite_id = %ack.invite_id,
                                agent_id = %ack.agent_id,
                                error = %e,
                                "deferred feature ACK: server removed enrollment, local cleanup remains pending"
                            );
                        }
                    }
                } else {
                    match device_invite::self_status(&server, &token).await {
                        Ok(updated) => {
                            let marker_res = {
                                let _g = write_lock.lock().await;
                                device_invite::with_config_lock(&config_path, || {
                                    device_invite::write_marker_for(
                                        &config_path,
                                        &ack.agent_id,
                                        primary,
                                        updated.as_ref(),
                                    )
                                })
                            };
                            let _ = device_invite::clear_pending_cleanup(
                                &config_path,
                                &ack.invite_id,
                                &ack.agent_id,
                            );
                            match marker_res {
                                Ok(()) => {
                                    let _ = device_invite::clear_pending_feature_ack(
                                        &config_path,
                                        &ack.invite_id,
                                        &ack.agent_id,
                                        ack.expected_revision,
                                    );
                                    state.notify_invitations_updated();
                                }
                                Err(marker_err) => {
                                    tracing::warn!(
                                        invite_id = %ack.invite_id,
                                        agent_id = %ack.agent_id,
                                        revision = ack.expected_revision,
                                        error = %marker_err,
                                        "deferred feature ACK succeeded, but local marker refresh failed; preserving pending ACK for retry"
                                    );
                                    any_retryable = true;
                                }
                            }
                        }
                        Err(status_err) => {
                            if error_indicates_auth_rejected(&status_err) {
                                let _ = device_invite::clear_pending_feature_ack(
                                    &config_path,
                                    &ack.invite_id,
                                    &ack.agent_id,
                                    ack.expected_revision,
                                );
                                state.notify_invitations_updated();
                            } else {
                                let _ = device_invite::clear_pending_cleanup(
                                    &config_path,
                                    &ack.invite_id,
                                    &ack.agent_id,
                                );
                                tracing::warn!(
                                    invite_id = %ack.invite_id,
                                    agent_id = %ack.agent_id,
                                    revision = ack.expected_revision,
                                    error = %status_err,
                                    "deferred feature ACK succeeded, but follow-up self_status failed; preserving pending ACK for retry"
                                );
                                any_retryable = true;
                            }
                        }
                    }
                }
            }
            Err(e) => {
                // P1.8: Distinguish confirmed non-pending state from transient
                // failure. When BOTH `acknowledge_features` and `self_status`
                // fail transiently, NEVER drop the `PendingFeatureAck` record!
                match device_invite::self_status(&server, &token).await {
                    Ok(Some(info)) => {
                        let _ = device_invite::clear_pending_cleanup(
                            &config_path,
                            &ack.invite_id,
                            &ack.agent_id,
                        );
                        let still_pending = info.grants.iter().any(|g| {
                            g.invite_id == ack.invite_id
                                && g.features_revision == ack.expected_revision
                                && g.revocation_pending
                        });
                        if !still_pending {
                            let marker_res = {
                                let _g = write_lock.lock().await;
                                device_invite::with_config_lock(&config_path, || {
                                    device_invite::write_marker_for(
                                        &config_path,
                                        &ack.agent_id,
                                        primary,
                                        Some(&info),
                                    )
                                })
                            };
                            match marker_res {
                                Ok(()) => {
                                    let _ = device_invite::clear_pending_feature_ack(
                                        &config_path,
                                        &ack.invite_id,
                                        &ack.agent_id,
                                        ack.expected_revision,
                                    );
                                    state.notify_invitations_updated();
                                }
                                Err(marker_err) => {
                                    tracing::warn!(
                                        invite_id = %ack.invite_id,
                                        agent_id = %ack.agent_id,
                                        revision = ack.expected_revision,
                                        error = %marker_err,
                                        "deferred feature ACK: confirmed non-pending on server, but local marker refresh failed; preserving pending ACK for retry"
                                    );
                                    any_retryable = true;
                                }
                            }
                        } else {
                            tracing::warn!(
                                invite_id = %ack.invite_id,
                                agent_id = %ack.agent_id,
                                revision = ack.expected_revision,
                                error = %e,
                                "deferred feature ACK failed; grant still pending on server, keeping for retry"
                            );
                            any_retryable = true;
                        }
                    }
                    Ok(None) => {
                        // Server confirmed enrollment is no longer temporary: remove
                        // the local temporary marker FIRST before clearing pending work.
                        let marker_res = {
                            let _g = write_lock.lock().await;
                            device_invite::with_config_lock(&config_path, || {
                                device_invite::write_marker_for(
                                    &config_path,
                                    &ack.agent_id,
                                    primary,
                                    None,
                                )
                            })
                        };
                        let _ = device_invite::clear_pending_cleanup(
                            &config_path,
                            &ack.invite_id,
                            &ack.agent_id,
                        );
                        match marker_res {
                            Ok(()) => {
                                let _ = device_invite::clear_pending_feature_ack(
                                    &config_path,
                                    &ack.invite_id,
                                    &ack.agent_id,
                                    ack.expected_revision,
                                );
                                state.notify_invitations_updated();
                            }
                            Err(marker_err) => {
                                tracing::warn!(
                                    invite_id = %ack.invite_id,
                                    agent_id = %ack.agent_id,
                                    revision = ack.expected_revision,
                                    error = %marker_err,
                                    "deferred feature ACK: server confirmed non-temporary, but removing local marker failed; preserving pending ACK for retry"
                                );
                                any_retryable = true;
                            }
                        }
                    }
                    Err(status_err) => {
                        if error_indicates_auth_rejected(&status_err) {
                            // Server rejected bearer token (401/403) — enrollment
                            // was already deleted; keep `PendingInviteCleanup`
                            // durable and clear `PendingFeatureAck` so cleanup
                            // replays cleanly without hitting a dead token.
                            let _ = device_invite::clear_pending_feature_ack(
                                &config_path,
                                &ack.invite_id,
                                &ack.agent_id,
                                ack.expected_revision,
                            );
                            state.notify_invitations_updated();
                        } else {
                            // Transient network/HTTP failure on BOTH ACK and
                            // follow-up status check: clear unconfirmed cleanup
                            // intent and PRESERVE `PendingFeatureAck` for retry!
                            let _ = device_invite::clear_pending_cleanup(
                                &config_path,
                                &ack.invite_id,
                                &ack.agent_id,
                            );
                            tracing::warn!(
                                invite_id = %ack.invite_id,
                                agent_id = %ack.agent_id,
                                revision = ack.expected_revision,
                                ack_error = %e,
                                status_error = %status_err,
                                "deferred feature ACK and follow-up status check both failed transiently; preserving pending ACK for retry"
                            );
                            any_retryable = true;
                        }
                    }
                }
            }
        }
    }

    any_retryable
}

/// Optional caller-supplied expectation checked under the daemon's config lock
/// before retiring a personal enrollment (P1 #6).
#[derive(Debug, Clone, Copy, Default)]
pub struct SignOutExpectation<'a> {
    pub expected_agent_id: Option<&'a str>,
    pub expected_server_url: Option<&'a str>,
    pub expected_generation: Option<&'a str>,
}

/// Outcome of [`sign_out_personal_at_config`] / [`sign_out_personal_checked_at_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonalSignOutOutcome {
    pub signed_out: bool,
    pub stale: bool,
    pub promoted_temporary: bool,
    pub changed: bool,
}

/// Returns `true` if `requested` enables ANY capability not already enabled in
/// `current`. Treats `None` (legacy grant without feature metadata) as
/// `DeviceAccessFeatures::none()` so permission checks fail closed.
pub fn features_widen(
    current: Option<&meshharbor_remote_control::models::DeviceAccessFeatures>,
    requested: &meshharbor_remote_control::models::DeviceAccessFeatures,
) -> bool {
    let cur = current
        .copied()
        .unwrap_or_else(meshharbor_remote_control::models::DeviceAccessFeatures::none);
    (!cur.desktop_view && requested.desktop_view)
        || (!cur.desktop_control && requested.desktop_control)
        || (!cur.clipboard && requested.clipboard)
        || (!cur.files && requested.files)
        || (!cur.ssh && requested.ssh)
        || (!cur.exec && requested.exec)
        || (!cur.network && requested.network)
}

/// Retire the personal enrollment locally on `config_path` (100% offline).
///
/// - Idempotent when already in standby or invited-only (primary is temporary).
/// - Refuses when `cfg.protected == true`.
/// - Case D -> B (eligible surviving `[[orgs]]`): promotes an eligible temporary
///   org to primary, cleans/migrates `temporary.json` markers, removes
///   `config.toml.prev`, clears retired `name_sync`/`overlay_exit_node`/overlay
///   cache/attention/Windows SYSTEM exec anchor.
/// - Case C -> A (zero eligible surviving `[[orgs]]`): transitions `config.toml`
///   to credential-free standby, removes `config.toml.prev`, clears
///   `temporary.json`, clears retired overlay cache/attention/Windows anchor.
pub async fn sign_out_personal_at_config(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
) -> anyhow::Result<PersonalSignOutOutcome> {
    sign_out_personal_checked_at_config(config_path, write_lock, SignOutExpectation::default())
        .await
}

/// Like [`sign_out_personal_at_config`], but compares any supplied expected
/// primary `(agent_id, server_url, config_generation)` against the
/// authoritative on-disk config under the cross-process config lock BEFORE
/// mutating disk. On any mismatch, returns `PersonalSignOutOutcome { signed_out: false, stale: true, .. }`
/// and leaves the newer enrollment completely untouched.
pub async fn sign_out_personal_checked_at_config(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    expected: SignOutExpectation<'_>,
) -> anyhow::Result<PersonalSignOutOutcome> {
    use anyhow::Context as _;
    use meshharbor_node_core::device_invite;

    let _guard = match write_lock {
        Some(l) => Some(l.lock().await),
        None => None,
    };

    let (outcome, cleanup) = device_invite::with_config_lock(config_path, || {
        if !config_path.exists() {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: true,
                    stale: false,
                    promoted_temporary: false,
                    changed: false,
                },
                None,
            ));
        }
        let mut cfg = crate::config::load(&config_path.to_path_buf())
            .context("reading config for sign-out")?;
        let markers = device_invite::read_markers(config_path);
        let is_temp_primary = (!cfg.agent_id.is_empty() && markers.contains_key(&cfg.agent_id))
            || markers.contains_key(device_invite::PRIMARY_KEY);
        if cfg.is_standby()
            || cfg.agent_token.trim().is_empty()
            || is_temp_primary
            || cfg.guest_enrollment
        {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: true,
                    stale: false,
                    promoted_temporary: false,
                    changed: false,
                },
                None,
            ));
        }
        if let Some(exp_aid) = expected
            .expected_agent_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && cfg.agent_id != exp_aid
        {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: false,
                    stale: true,
                    promoted_temporary: false,
                    changed: false,
                },
                None,
            ));
        }
        if let Some(exp_srv) = expected
            .expected_server_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && cfg.server_url.trim().trim_end_matches('/') != exp_srv.trim_end_matches('/')
        {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: false,
                    stale: true,
                    promoted_temporary: false,
                    changed: false,
                },
                None,
            ));
        }
        if let Some(exp_gen) = expected
            .expected_generation
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && cfg.primary_config_generation().as_deref() != Some(exp_gen)
        {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: false,
                    stale: true,
                    promoted_temporary: false,
                    changed: false,
                },
                None,
            ));
        }
        if cfg.protected {
            anyhow::bail!(
                "This device is protected; turn off device protection before signing out."
            );
        }
        if meshharbor_node_core::device_move::two_factor_enabled_at(config_path) {
            anyhow::bail!(
                "This device asks for a two-factor code, so it cannot be signed out. \
                 Switch two-factor off first (on its organization's admin page, \
                 or `meshharbord two-factor reset` on the device), then try again."
            );
        }

        let now_ms = unix_now_ms() as i64;
        if let Some(perm_secondary) = cfg.orgs.iter().find(|o| {
            o.enabled
                && !o.agent_token.trim().is_empty()
                && !markers.contains_key(&o.agent_id)
                && !device_invite::is_known_expired_invite_agent(config_path, &o.agent_id, now_ms)
        }) {
            anyhow::bail!(
                "Cannot sign out personal account while permanent secondary organization {:?} \
                 is still enrolled; remove or disable that organization first.",
                perm_secondary.label
            );
        }

        let retired_agent_id = cfg.agent_id.clone();
        let retired_org_key = cfg.org_runtime_key();
        let retired_tenant_id = cfg.tenant_id.clone();

        cfg.name_sync = None;
        cfg.overlay_exit_node = None;
        cfg.ephemeral = false;

        let eligible_org = cfg
            .orgs
            .iter()
            .find(|o| {
                o.enabled
                    && !o.agent_token.trim().is_empty()
                    && markers
                        .get(&o.agent_id)
                        .is_some_and(|m| m.has_active_grant_at(now_ms))
            })
            .map(|o| (o.label.clone(), o.agent_id.clone()));

        let promoted_temporary = if let Some((promo_label, promo_aid)) = eligible_org {
            let demoted = if retired_agent_id.is_empty() {
                "ended-personal".to_string()
            } else {
                format!("ended-{}", &retired_agent_id[..retired_agent_id.len().min(8)])
            };
            crate::config::promote_keeping_mesh(&mut cfg, &promo_label, Some(&demoted))
                .context("promoting surviving temporary invitation to primary")?;
            cfg.orgs.retain(|o| {
                o.label != demoted
                    && (retired_agent_id.is_empty() || o.agent_id != retired_agent_id)
            });
            cfg.name_sync = None;
            cfg.overlay_exit_node = None;
            cfg.ephemeral = false;
            cfg.last_run_unhealthy = false;
            let _ = crate::org_join::heal_netstack_ports(&mut cfg);
            crate::config::save_without_prev(&config_path.to_path_buf(), &cfg)
                .context("saving promoted temporary config after personal sign-out")?;

            // Migrate any legacy `"primary"` marker to `promo_aid` if needed,
            // and drop any marker for the retired personal identity.
            let promo_marker = markers
                .get(&promo_aid)
                .or_else(|| markers.get(device_invite::PRIMARY_KEY));
            if let Some(info) = promo_marker {
                let _ = device_invite::write_marker_for(config_path, &promo_aid, true, Some(info));
            } else if markers.contains_key(device_invite::PRIMARY_KEY) {
                let _ = device_invite::write_marker_for(config_path, &retired_agent_id, true, None);
            }
            if !retired_agent_id.is_empty() && retired_agent_id != promo_aid {
                let _ =
                    device_invite::write_marker_for(config_path, &retired_agent_id, false, None);
            }
            true
        } else {
            device_invite::enter_standby_locally(config_path, &mut cfg)?;
            false
        };

        Ok((
            PersonalSignOutOutcome {
                signed_out: true,
                stale: false,
                promoted_temporary,
                changed: true,
            },
            Some((retired_agent_id, retired_org_key, retired_tenant_id)),
        ))
    })?;

    if let Some((retired_agent_id, retired_org_key, retired_tenant_id)) = cleanup {
        delete_overlay_cache_for_enrollment(config_path, &retired_org_key, &retired_tenant_id);
        clear_non_rollback_host_attention();
        crate::exec_service::invalidate_anchor_if_matching(&retired_agent_id);
    }

    Ok(outcome)
}

fn clear_non_rollback_host_attention() {
    if let Some(info) = meshharbor_node_core::notify::read_any_attention()
        && info.reason.as_deref() != Some("rollback_failed")
    {
        meshharbor_node_core::notify::clear_all_attention();
    } else {
        meshharbor_node_core::notify::clear_attention();
    }
}

fn sign_out_expectation_stale(
    cfg: &crate::config::AgentConfig,
    expected: SignOutExpectation<'_>,
) -> bool {
    if let Some(exp_aid) = expected
        .expected_agent_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && cfg.agent_id != exp_aid
    {
        return true;
    }
    if let Some(exp_srv) = expected
        .expected_server_url
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && cfg.server_url.trim().trim_end_matches('/') != exp_srv.trim_end_matches('/')
    {
        return true;
    }
    if let Some(exp_gen) = expected
        .expected_generation
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && cfg.primary_config_generation().as_deref() != Some(exp_gen)
    {
        return true;
    }
    false
}

enum SignOutClearGuestPreflight {
    AlreadyIdle,
    Stale,
    Proceed(Vec<(String, String, Vec<String>)>),
}

async fn preflight_sign_out_clear_guest(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    expected: SignOutExpectation<'_>,
) -> anyhow::Result<SignOutClearGuestPreflight> {
    use anyhow::Context as _;
    use meshharbor_node_core::device_invite;

    let _guard = match write_lock {
        Some(l) => Some(l.lock().await),
        None => None,
    };
    device_invite::with_config_lock(config_path, || {
        if !config_path.exists() {
            return Ok(SignOutClearGuestPreflight::AlreadyIdle);
        }
        let cfg = crate::config::load(&config_path.to_path_buf())
            .context("reading config for sign-out")?;
        let markers = device_invite::read_markers(config_path);
        let is_temp_primary = (!cfg.agent_id.is_empty() && markers.contains_key(&cfg.agent_id))
            || markers.contains_key(device_invite::PRIMARY_KEY);
        let has_personal_primary = !cfg.is_standby()
            && !cfg.agent_token.trim().is_empty()
            && !is_temp_primary
            && !cfg.guest_enrollment;

        if has_personal_primary {
            if sign_out_expectation_stale(&cfg, expected) {
                return Ok(SignOutClearGuestPreflight::Stale);
            }
            if cfg.protected {
                anyhow::bail!(
                    "This device is protected; turn off device protection before signing out."
                );
            }
            if meshharbor_node_core::device_move::two_factor_enabled_at(config_path) {
                anyhow::bail!(
                    "This device asks for a two-factor code, so it cannot be signed out. \
                     Switch two-factor off first (on its organization's admin page, \
                     or `meshharbord two-factor reset` on the device), then try again."
                );
            }
        }

        let now_ms = unix_now_ms() as i64;
        if let Some(perm_secondary) = cfg.orgs.iter().find(|o| {
            o.enabled
                && !o.agent_token.trim().is_empty()
                && !markers.contains_key(&o.agent_id)
                && !device_invite::is_known_expired_invite_agent(
                    config_path,
                    &o.agent_id,
                    now_ms,
                )
        }) {
            anyhow::bail!(
                "Cannot sign out personal account while permanent secondary organization {:?} \
                 is still enrolled; remove or disable that organization first.",
                perm_secondary.label
            );
        }

        if cfg.is_standby() && markers.is_empty() {
            return Ok(SignOutClearGuestPreflight::AlreadyIdle);
        }

        let mut leave_targets: Vec<(String, String, Vec<String>)> = Vec::new();
        for (_label, server, _tid, aid, tok, primary) in config_enrollments(&cfg) {
            let is_temp = if primary {
                is_temp_primary
            } else {
                markers.contains_key(&aid)
                    || device_invite::is_known_expired_invite_agent(config_path, &aid, now_ms)
            };
            if !is_temp {
                continue;
            }
            let marker_info = if primary {
                markers
                    .get(&aid)
                    .or_else(|| markers.get(device_invite::PRIMARY_KEY))
            } else {
                markers.get(&aid)
            };
            let invite_ids: Vec<String> = marker_info
                .map(|info| {
                    info.each()
                        .into_iter()
                        .map(|g| g.invite_id)
                        .filter(|id| !id.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            leave_targets.push((server, tok, invite_ids));
        }
        Ok(SignOutClearGuestPreflight::Proceed(leave_targets))
    })
}

async fn commit_sign_out_clear_guest(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    expected: SignOutExpectation<'_>,
) -> anyhow::Result<PersonalSignOutOutcome> {
    use anyhow::Context as _;
    use meshharbor_node_core::device_invite;

    let _guard = match write_lock {
        Some(l) => Some(l.lock().await),
        None => None,
    };
    let (outcome, retired) = device_invite::with_config_lock(config_path, || {
        if !config_path.exists() {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: true,
                    stale: false,
                    promoted_temporary: false,
                    changed: false,
                },
                Vec::new(),
            ));
        }
        let mut cfg = crate::config::load(&config_path.to_path_buf())
            .context("reading config for sign-out")?;
        let markers = device_invite::read_markers(config_path);
        let is_temp_primary = (!cfg.agent_id.is_empty() && markers.contains_key(&cfg.agent_id))
            || markers.contains_key(device_invite::PRIMARY_KEY);
        let has_personal_primary = !cfg.is_standby()
            && !cfg.agent_token.trim().is_empty()
            && !is_temp_primary
            && !cfg.guest_enrollment;
        if has_personal_primary {
            if sign_out_expectation_stale(&cfg, expected) {
                return Ok((
                    PersonalSignOutOutcome {
                        signed_out: false,
                        stale: true,
                        promoted_temporary: false,
                        changed: false,
                    },
                    Vec::new(),
                ));
            }
            if cfg.protected {
                anyhow::bail!(
                    "This device is protected; turn off device protection before signing out."
                );
            }
            if meshharbor_node_core::device_move::two_factor_enabled_at(config_path) {
                anyhow::bail!(
                    "This device asks for a two-factor code, so it cannot be signed out. \
                     Switch two-factor off first (on its organization's admin page, \
                     or `meshharbord two-factor reset` on the device), then try again."
                );
            }
        }
        let now_ms = unix_now_ms() as i64;
        if let Some(perm_secondary) = cfg.orgs.iter().find(|o| {
            o.enabled
                && !o.agent_token.trim().is_empty()
                && !markers.contains_key(&o.agent_id)
                && !device_invite::is_known_expired_invite_agent(config_path, &o.agent_id, now_ms)
        }) {
            anyhow::bail!(
                "Cannot sign out personal account while permanent secondary organization {:?} \
                 is still enrolled; remove or disable that organization first.",
                perm_secondary.label
            );
        }
        if cfg.is_standby() && markers.is_empty() {
            return Ok((
                PersonalSignOutOutcome {
                    signed_out: true,
                    stale: false,
                    promoted_temporary: false,
                    changed: false,
                },
                Vec::new(),
            ));
        }

        let mut retired_list: Vec<(String, String, String)> = Vec::new();
        if !cfg.agent_id.is_empty() || !cfg.tenant_id.is_empty() {
            retired_list.push((
                cfg.agent_id.clone(),
                cfg.org_runtime_key(),
                cfg.tenant_id.clone(),
            ));
        }
        for o in &cfg.orgs {
            let key = crate::config::AgentConfig::runtime_org_key(&o.tenant_id, &o.agent_id);
            retired_list.push((o.agent_id.clone(), key, o.tenant_id.clone()));
        }

        device_invite::enter_standby_locally(config_path, &mut cfg)?;
        for p in device_invite::load_pending_cleanups(config_path) {
            let _ = device_invite::clear_pending_cleanup(config_path, &p.invite_id, &p.agent_id);
        }
        for p in device_invite::load_pending_feature_acks(config_path) {
            let _ = device_invite::clear_pending_feature_ack(
                config_path,
                &p.invite_id,
                &p.agent_id,
                p.expected_revision,
            );
        }

        Ok((
            PersonalSignOutOutcome {
                signed_out: true,
                stale: false,
                promoted_temporary: false,
                changed: true,
            },
            retired_list,
        ))
    })?;

    if outcome.changed {
        if let Err(e) = meshharbor_node_core::profiles::mark_active_signed_out(config_path, true) {
            tracing::error!(
                error = %format!("{e:#}"),
                "sign_out_personal: failed to mark active profile signed out in manifest"
            );
            return Err(e).context("marking active profile signed out");
        }
        for (aid, org_key, tid) in retired {
            delete_overlay_cache_for_enrollment(config_path, &org_key, &tid);
            if !aid.is_empty() {
                crate::exec_service::invalidate_anchor_if_matching(&aid);
            }
        }
        if let Some(dir) = config_path.parent() {
            let _ = std::fs::remove_file(dir.join(meshharbor_node_core::notify::ATTENTION_FILENAME));
        }
        clear_non_rollback_host_attention();
    }

    Ok(outcome)
}

async fn best_effort_leave_guest_targets(leave_targets: Vec<(String, String, Vec<String>)>) {
    use meshharbor_node_core::device_invite;
    if leave_targets.is_empty() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        for (server, token, invite_ids) in leave_targets {
            if invite_ids.is_empty() {
                let _ = crate::enrollment::self_unenroll(&server, &token).await;
            } else {
                for invite_id in invite_ids {
                    let _ = device_invite::leave_one(&server, &token, &invite_id).await;
                }
            }
        }
    })
    .await;
}

/// Like [`sign_out_personal_checked_at_config`], and when `clear_guest_invites`
/// is `true`:
/// - marks any active profile `SignedOut` and deletes its saved secret,
/// - clears all temporary `[[orgs]]` entries, `temporary.json`, and overlay caches
///   without auto-promoting any guest invite, leaving the host cleanly in `Idle`,
/// - and only then performs a bounded 2s best-effort server leave on all held
///   standalone guest grants.
pub async fn sign_out_personal_with_options_at_config(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    expected: SignOutExpectation<'_>,
    clear_guest_invites: bool,
) -> anyhow::Result<PersonalSignOutOutcome> {
    use anyhow::Context as _;

    if !clear_guest_invites {
        let outcome =
            sign_out_personal_checked_at_config(config_path, write_lock, expected).await?;
        if outcome.changed {
            let _guard = match write_lock {
                Some(l) => Some(l.lock().await),
                None => None,
            };
            if let Err(e) =
                meshharbor_node_core::profiles::mark_active_signed_out(config_path, true)
            {
                tracing::error!(
                    error = %format!("{e:#}"),
                    "sign_out_personal: failed to mark active profile signed out in manifest"
                );
                return Err(e).context("marking active profile signed out");
            }
        }
        return Ok(outcome);
    }

    let leave_targets = match preflight_sign_out_clear_guest(config_path, write_lock, expected).await? {
        SignOutClearGuestPreflight::AlreadyIdle => {
            let _guard = match write_lock {
                Some(l) => Some(l.lock().await),
                None => None,
            };
            meshharbor_node_core::profiles::mark_active_signed_out(config_path, true)
                .context("marking active profile signed out")?;
            return Ok(PersonalSignOutOutcome {
                signed_out: true,
                stale: false,
                promoted_temporary: false,
                changed: false,
            });
        }
        SignOutClearGuestPreflight::Stale => {
            return Ok(PersonalSignOutOutcome {
                signed_out: false,
                stale: true,
                promoted_temporary: false,
                changed: false,
            });
        }
        SignOutClearGuestPreflight::Proceed(targets) => targets,
    };

    // Commit standby + manifest retirement + clear temporary.json BEFORE network leave.
    let outcome = commit_sign_out_clear_guest(config_path, write_lock, expected).await?;
    if outcome.stale {
        return Ok(outcome);
    }

    best_effort_leave_guest_targets(leave_targets).await;
    Ok(outcome)
}

/// Parse `Request::JoinInvite.features`: `None` ⇒ all features; JSON string ⇒
/// `device_invite::parse_features`; JSON object ⇒ `DeviceAccessFeatures`
/// (validated via `.valid()`).
pub fn parse_invite_features_value(
    raw: Option<&serde_json::Value>,
) -> anyhow::Result<meshharbor_remote_control::models::DeviceAccessFeatures> {
    use meshharbor_node_core::device_invite;
    use meshharbor_remote_control::models::DeviceAccessFeatures;

    match raw {
        None => Ok(DeviceAccessFeatures::all()),
        Some(serde_json::Value::String(s)) => device_invite::parse_features(s),
        Some(other) => {
            let f: DeviceAccessFeatures = serde_json::from_value(other.clone())
                .map_err(|e| anyhow::anyhow!("invalid invitation features: {e}"))?;
            if !f.valid() {
                anyhow::bail!("desktop control and clipboard require desktop view");
            }
            Ok(f)
        }
    }
}

/// Read active temporary invitations from `config_path` + sibling `temporary.json`.
pub fn list_invitations_at_config(
    config_path: &std::path::Path,
) -> anyhow::Result<tunnel_core::localapi::InvitationsInfo> {
    use meshharbor_node_core::device_invite;
    use tunnel_core::localapi::{InvitationGrantSummary, InvitationsInfo};

    if !config_path.exists() {
        return Ok(InvitationsInfo::default());
    }
    let cfg = crate::config::load(&config_path.to_path_buf())?;
    let markers = device_invite::read_markers(config_path);
    let own_account = !cfg.is_standby()
        && !cfg.guest_enrollment
        && !cfg.agent_id.is_empty()
        && !(markers.contains_key(&cfg.agent_id)
            || markers.contains_key(device_invite::PRIMARY_KEY));
    let mut grants = Vec::new();
    for (aid, info) in &markers {
        let resolved_aid = if aid == device_invite::PRIMARY_KEY {
            cfg.agent_id.clone()
        } else {
            aid.clone()
        };
        for g in info.each() {
            grants.push(InvitationGrantSummary {
                agent_id: resolved_aid.clone(),
                invite_id: g.invite_id,
                inviter: g.inviter,
                org: g.org,
                access_until_ms: g.access_until_ms,
                features: g.features.and_then(|f| serde_json::to_value(f).ok()),
                features_revision: g.features_revision,
                revocation_pending: g.revocation_pending,
            });
        }
    }
    grants.sort_by_key(|g| g.access_until_ms);
    Ok(InvitationsInfo {
        own_account,
        grants,
    })
}

fn config_enrollments(
    cfg: &crate::config::AgentConfig,
) -> Vec<(String, String, String, String, String, bool)> {
    let mut v = Vec::with_capacity(1 + cfg.orgs.len());
    if !cfg.agent_token.trim().is_empty() {
        v.push((
            crate::config::PRIMARY_ORG_LABEL.to_string(),
            cfg.server_url.clone(),
            cfg.tenant_id.clone(),
            cfg.agent_id.clone(),
            cfg.agent_token.clone(),
            true,
        ));
    }
    for o in &cfg.orgs {
        if o.agent_token.trim().is_empty() {
            continue;
        }
        v.push((
            o.label.clone(),
            o.server_url.clone(),
            o.tenant_id.clone(),
            o.agent_id.clone(),
            o.agent_token.clone(),
            false,
        ));
    }
    v
}

async fn link_history_for_config(config_path: &std::path::Path) {
    use meshharbor_node_core::device_invite;
    let history = device_invite::read_history(config_path);
    if history.is_empty() {
        return;
    }
    let Ok(cfg) = crate::config::load(&config_path.to_path_buf()) else {
        return;
    };
    let markers = device_invite::read_markers(config_path);
    for (label, server, _, agent_id, token, primary) in config_enrollments(&cfg) {
        let temporary = markers.contains_key(&agent_id)
            || (primary && markers.contains_key(device_invite::PRIMARY_KEY));
        if temporary {
            continue;
        }
        match device_invite::link(&server, &token, &history).await {
            Ok(n) if n > 0 => {
                tracing::info!(
                    org = %label,
                    linked = n,
                    "invitations linked to this machine's own organization"
                );
            }
            Ok(_) => {}
            Err(e) => tracing::debug!(org = %label, error = %e, "link: no answer"),
        }
    }
}

/// The caller holds the configuration file lock. A temporary credential
/// always has its matching marker before becoming the runnable identity.
fn persist_invitation(
    config_path: &std::path::Path,
    agent_id: &str,
    primary: bool,
    server: &str,
    redeemed: &meshharbor_node_core::device_invite::Redeemed,
    next_cfg_to_save: Option<(&crate::config::AgentConfig, &'static str)>,
) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use meshharbor_node_core::device_invite;

    let now_ms = unix_now_ms() as i64;
    let prev_marker = device_invite::marker_for(config_path, agent_id, primary);
    let prev_primary_legacy = if primary {
        device_invite::read_markers(config_path).remove(device_invite::PRIMARY_KEY)
    } else {
        None
    };
    let mut info = prev_marker.clone().unwrap_or(device_invite::TemporaryInfo {
        access_until_ms: 0,
        inviter: redeemed.inviter.clone(),
        org: redeemed.org.clone(),
        grants: Vec::new(),
    });
    info.grants
        .retain(|g| g.invite_id != redeemed.invite_id && !g.invite_id.is_empty());
    info.grants.push(device_invite::GrantInfo {
        invite_id: redeemed.invite_id.clone(),
        inviter: redeemed.inviter.clone(),
        org: redeemed.org.clone(),
        access_until_ms: redeemed.access_until_ms,
        features: redeemed.features,
        features_revision: redeemed.features_revision,
        revocation_pending: false,
    });
    info.access_until_ms = info.access_until_ms.max(redeemed.access_until_ms);

    // Persist the temporary marker BEFORE writing any guest credential
    // into config.toml so a crash or marker write failure can never
    // leave an unmarked guest credential that boots as personal.
    device_invite::write_marker_for(config_path, agent_id, primary, Some(&info))
        .context("recording the temporary invitation marker")?;

    if let Some((cfg, save_label)) = next_cfg_to_save
        && let Err(e) = crate::config::save(&config_path.to_path_buf(), cfg)
    {
        let _ = device_invite::write_marker_for(
            config_path,
            agent_id,
            primary,
            prev_marker.as_ref(),
        );
        if let Some(legacy_info) = prev_primary_legacy.as_ref() {
            let _ = device_invite::write_marker_for(
                config_path,
                device_invite::PRIMARY_KEY,
                false,
                Some(legacy_info),
            );
        }
        return Err(e).context(save_label);
    }

    if !redeemed.invite_id.is_empty()
        && let Err(e) = device_invite::append_history(
            config_path,
            device_invite::HistoryEntry {
                invite_id: redeemed.invite_id.clone(),
                proof: redeemed.device_proof.clone(),
                server_url: server.to_owned(),
                tenant_id: redeemed.tenant_id.clone(),
                agent_id: agent_id.to_owned(),
                org: redeemed.org.clone(),
                inviter: redeemed.inviter.clone(),
                access_until_ms: redeemed.access_until_ms,
                accepted_at_ms: now_ms,
                promoted_permanent: false,
            },
        )
    {
        tracing::warn!(error = %e, "join: could not record the invitation in the history");
    }
    Ok(())
}

type JoinInvitePrimarySnapshot = (bool, String, String, Option<String>);
type JoinInviteExpectedPrimary = (bool, JoinInvitePrimarySnapshot);

/// Verify that when `join_invite_at_config` planned to keep an existing
/// permanent/non-guest primary enrollment on disk, the live config re-read
/// under `device_invite::with_config_lock` still has that exact same primary
/// identity and generation (unless that primary was explicitly confirmed dead
/// and retired in memory).
fn validate_join_invite_locked_primary(
    config_path: &std::path::Path,
    pre_snapshot: Option<&JoinInviteExpectedPrimary>,
    confirmed_dead_primary: bool,
    current: Option<&crate::config::AgentConfig>,
) -> anyhow::Result<()> {
    let Some((was_guest, expected_snap)) = pre_snapshot else {
        return Ok(());
    };
    if *was_guest || expected_snap.0 || confirmed_dead_primary {
        return Ok(());
    }
    match current {
        Some(cur) if cur.primary_identity_snapshot() == *expected_snap => Ok(()),
        Some(_) => anyhow::bail!(
            "primary enrollment in {} changed concurrently while invitation acceptance was in flight; refusing to write",
            config_path.display()
        ),
        None => anyhow::bail!(
            "existing primary enrollment in {} disappeared concurrently while invitation acceptance was in flight; refusing to write",
            config_path.display()
        ),
    }
}

/// Redeem and apply a temporary invitation against `config_path` (used by both
/// LocalAPI `Request::JoinInvite` and the offline `meshharbord join` fallback).
///
/// - Only attaches to an existing enrollment in `(server, tenant_id)` that is
///   marked temporary in `temporary.json` (never attaches onto a personal org).
/// - On HTTP `401` from a stale/expired/revoked offline temporary enrollment,
///   clears the stale local entry/marker and retries fresh redemption + enroll.
/// - Every fresh non-attached invite mints a fresh random `machine_id` so it
///   never collides with a personal `(tenant_id, machine_id)` row.
#[allow(clippy::too_many_arguments)]
pub async fn join_invite_at_config(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    code: &str,
    device_name: Option<&str>,
    selected: meshharbor_remote_control::models::DeviceAccessFeatures,
    server_override: Option<&str>,
    allow_live_spawn: bool,
) -> anyhow::Result<JoinInviteOutcome> {
    use anyhow::Context as _;
    use meshharbor_node_core::device_invite;

    if let Some(raw_server) = server_override
        && raw_server.chars().any(char::is_control)
    {
        anyhow::bail!("invalid server URL: control characters are not allowed");
    }
    let explicit_name = match device_name {
        Some(raw) => {
            if raw.chars().any(char::is_control) {
                anyhow::bail!("device name must not contain control characters");
            }
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(device_invite::validate_device_name(trimmed)?)
            }
        }
        None => None,
    };

    let existing = {
        let _guard = match write_lock {
            Some(l) => Some(l.lock().await),
            None => None,
        };
        crate::config::read_strict_if_present(config_path)
            .context("reading existing config before joining invitation")?
    };
    let pre_snapshot: Option<JoinInviteExpectedPrimary> = existing
        .as_ref()
        .map(|c| (c.is_guest_only(), c.primary_identity_snapshot()));
    let allow_plaintext = existing.as_ref().is_some_and(|c| c.allow_plaintext_server);
    let raw_server = match (
        server_override.map(str::trim).filter(|s| !s.is_empty()),
        &existing,
    ) {
        (Some(s), Some(cfg))
            if s == meshharbor_node_core::device_login::DEFAULT_SERVER
                && !cfg.server_url.is_empty() =>
        {
            cfg.server_url.clone()
        }
        (Some(s), _) => s.to_string(),
        (None, Some(cfg)) if !cfg.server_url.is_empty() => cfg.server_url.clone(),
        (None, _) => meshharbor_node_core::device_login::DEFAULT_SERVER.to_string(),
    };
    let server = device_invite::validate_server_url(&raw_server, allow_plaintext)?;
    let name = match explicit_name {
        Some(n) => n,
        None => {
            let fallback = existing
                .as_ref()
                .map(|c| c.machine_name.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    crate::machine::hostname().unwrap_or_else(|_| "my-device".to_string())
                });
            device_invite::validate_device_name(&fallback)?
        }
    };
    let pv = device_invite::preview_with_plaintext(&server, code, allow_plaintext).await?;
    if !pv.features_supported {
        anyhow::bail!(
            "this server cannot enforce selected invitation capabilities; update it before accepting"
        );
    }

    // Only attach to an existing TEMPORARY enrollment in this org (never a personal enrollment).
    let mut markers = device_invite::read_markers(config_path);
    let mut confirmed_dead_primary: Option<(String, String)> = None;
    let mut confirmed_dead_attach: Option<(String, String, bool)> = None;
    // Before deciding whether to attach or append as a secondary org, check if
    // the primary enrollment looks like a stale/expired temporary invite.
    // NEVER delete it on local metadata alone (which can be stale after a
    // renewal or promotion): probe the server authoritatively first, and defer
    // actual retirement until AFTER the new invitation has been redeemed and
    // enrolled cleanly.
    if let Some(cfg) = existing
        .as_ref()
        .filter(|c| !c.is_standby() && !c.is_guest_only())
    {
        let now_ms = unix_now_ms() as i64;
        let primary_marker = markers
            .get(&cfg.agent_id)
            .or_else(|| markers.get(device_invite::PRIMARY_KEY));
        let looks_expired_temp = primary_marker.is_some_and(|m| m.is_expired_at(now_ms))
            || (primary_marker.is_none()
                && device_invite::is_known_expired_invite_agent(
                    config_path,
                    &cfg.agent_id,
                    now_ms,
                ));
        if looks_expired_temp {
            match device_invite::probe_self_auth(&cfg.server_url, &cfg.agent_token).await {
                device_invite::SelfAuthProbe::Rejected401 => {
                    tracing::warn!(
                        agent_id = %cfg.agent_id,
                        "join: server confirmed stale temporary primary is rejected (401); will retire after new invite succeeds"
                    );
                    confirmed_dead_primary = Some((cfg.agent_id.clone(), cfg.agent_token.clone()));
                }
                device_invite::SelfAuthProbe::Temporary(live_info) => {
                    // Renewed on the server while offline — refresh marker and keep primary!
                    let _ = device_invite::write_marker_for(
                        config_path,
                        &cfg.agent_id,
                        true,
                        Some(&live_info),
                    );
                    markers = device_invite::read_markers(config_path);
                }
                device_invite::SelfAuthProbe::Permanent => {
                    // Promoted to ordinary device — never treat as expired temporary!
                    device_invite::mark_history_promoted(config_path, &cfg.agent_id);
                    let _ = device_invite::write_marker_for(config_path, &cfg.agent_id, true, None);
                    markers = device_invite::read_markers(config_path);
                }
                device_invite::SelfAuthProbe::Indeterminate => {
                    tracing::debug!(
                        agent_id = %cfg.agent_id,
                        "join: could not verify primary status; preserving existing primary enrollment"
                    );
                }
            }
        }
    }
    let mut cleared_stale_local = false;
    let mut here = existing.as_ref().and_then(|cfg| {
        config_enrollments(cfg)
            .into_iter()
            .find(|(_, s, t, aid, _, primary)| {
                if confirmed_dead_primary
                    .as_ref()
                    .is_some_and(|(dead_aid, _)| dead_aid == aid)
                {
                    return false;
                }
                device_invite::base(s) == device_invite::base(&server)
                    && *t == pv.tenant_id
                    && (markers.contains_key(aid)
                        || (*primary && markers.contains_key(device_invite::PRIMARY_KEY)))
            })
    });
    let redeemed = if let Some((_, _, _, ref here_aid, ref here_tok, here_primary)) = here {
        match device_invite::redeem_checked_with_plaintext(
            &server,
            code,
            &name,
            Some(here_tok),
            selected,
            allow_plaintext,
        )
        .await
        {
            Ok(r) => r,
            Err((Some(401), attach_err)) => {
                // Verify the existing enrollment actually ended on the server
                // (not merely a renewable expired JWT) before retiring it.
                match device_invite::probe_self_auth(&server, here_tok).await {
                    device_invite::SelfAuthProbe::Rejected401 => {
                        tracing::warn!(
                            agent_id = %here_aid,
                            tenant_id = %pv.tenant_id,
                            "join: confirmed dead temporary enrollment rejected attach_token (401); retrying fresh before atomic replacement"
                        );
                        confirmed_dead_attach =
                            Some((here_aid.clone(), here_tok.clone(), here_primary));
                        here = None;
                        device_invite::redeem_with_plaintext(
                            &server,
                            code,
                            &name,
                            None,
                            selected,
                            allow_plaintext,
                        )
                        .await?
                    }
                    _ => return Err(attach_err),
                }
            }
            Err((_, e)) => return Err(e),
        }
    } else {
        device_invite::redeem_with_plaintext(&server, code, &name, None, selected, allow_plaintext)
            .await?
    };

    let fresh_enrollment = if redeemed.attached {
        None
    } else {
        let token = redeemed
            .enrollment_token
            .clone()
            .context("the server sent no enrollment token")?;
        // Fresh random machine_id so this invitation never collides with a
        // personal enrollment's `(tenant_id, machine_id)` on the server.
        let random_mid = hex::encode(rand::random::<[u8; 32]>());
        let install = crate::enrollment::resolve_install(None, None)?;
        let fresh = crate::enrollment::enroll_with_existing_identity(
            crate::enrollment::EnrollInputs {
                server_url: &server,
                enrollment_token: &token,
                machine_id: &random_mid,
                machine_name: &name,
                install: Some(install),
            },
            None,
        )
        .await
        .context("enrolling temporary invitation")?;
        Some(fresh)
    };

    let mut needs_restart = false;
    let (agent_id, spawned_secondary, fresh_primary, prior_guest) = {
        // Hold `write_lock` AND the cross-process config file lock across
        // in-memory dead-enrollment retirement + temporary marker write +
        // replacement save + history append so `temporary.json` is ALWAYS
        // durable BEFORE any guest credential is written to `config.toml`
        // (and rolled back if `config::save` fails).
        let _guard = match write_lock {
            Some(l) => Some(l.lock().await),
            None => None,
        };
        let (
            agent_id,
            spawned_secondary,
            is_fresh_primary,
            set_needs_restart,
            had_retired,
            prior_guest,
        ) = device_invite::with_config_lock(config_path, || -> anyhow::Result<_> {
                let mut current = crate::config::read_strict_if_present(config_path)
                    .context("re-reading config under lock before saving invitation")?;
                let mut retired: Vec<(String, bool)> = Vec::new();
                // Helper: remove a confirmed-dead enrollment IN MEMORY only if
                // its exact `(agent_id, agent_token)` still matches `current`.
                let mut retire_in_memory =
                    |dead_aid: &str, dead_tok: &str, expect_primary: bool| {
                        let Some(ref mut cur) = current else {
                            return;
                        };
                        if expect_primary && cur.agent_id == dead_aid && cur.agent_token == dead_tok
                        {
                            if cur.orgs.is_empty() {
                                current = None;
                            } else {
                                let cur_markers = device_invite::read_markers(config_path);
                                let now_ms = unix_now_ms() as i64;
                                let is_live_enabled = |o: &crate::config::OrgEntry| {
                                    o.enabled
                                        && !cur_markers
                                            .get(&o.agent_id)
                                            .is_some_and(|m| m.is_expired_at(now_ms))
                                };
                                let next = cur
                                    .orgs
                                    .iter()
                                    .find(|o| {
                                        is_live_enabled(o) && !cur_markers.contains_key(&o.agent_id)
                                    })
                                    .or_else(|| cur.orgs.iter().find(|o| is_live_enabled(o)))
                                    .or_else(|| cur.orgs.iter().find(|o| o.enabled))
                                    .or_else(|| cur.orgs.first())
                                    .map(|o| o.label.clone());
                                if let Some(next_label) = next {
                                    let demoted =
                                        format!("ended-{}", &dead_aid[..dead_aid.len().min(8)]);
                                    if crate::config::promote_keeping_mesh(
                                        cur,
                                        &next_label,
                                        Some(&demoted),
                                    )
                                    .is_ok()
                                    {
                                        cur.orgs.retain(|o| o.agent_id != dead_aid);
                                    } else {
                                        return;
                                    }
                                }
                            }
                            retired.push((dead_aid.to_string(), true));
                        } else if !expect_primary
                            && cur
                                .orgs
                                .iter()
                                .any(|o| o.agent_id == dead_aid && o.agent_token == dead_tok)
                        {
                            cur.orgs
                                .retain(|o| !(o.agent_id == dead_aid && o.agent_token == dead_tok));
                            retired.push((dead_aid.to_string(), false));
                        }
                    };

                if let Some((ref dead_aid, ref dead_tok)) = confirmed_dead_primary {
                    retire_in_memory(dead_aid, dead_tok, true);
                }
                if let Some((ref dead_aid, ref dead_tok, dead_primary)) = confirmed_dead_attach {
                    retire_in_memory(dead_aid, dead_tok, dead_primary);
                }

                validate_join_invite_locked_primary(
                    config_path,
                    pre_snapshot.as_ref(),
                    confirmed_dead_primary.is_some(),
                    current.as_ref(),
                )?;

                let prior_guest = if fresh_enrollment.is_some() {
                    current
                        .as_ref()
                        .filter(|c| c.is_guest_only())
                        .map(|c| (c.server_url.clone(), c.agent_token.clone()))
                } else {
                    None
                };

                let (
                    agent_id,
                    primary,
                    spawned_secondary,
                    next_cfg_to_save,
                    is_fresh_primary,
                    set_needs_restart,
                ) = if let Some(fresh) = fresh_enrollment {
                    let enrolled_aid = fresh.agent_id.clone();
                    let had_existing_enrollment = current
                        .as_ref()
                        .is_some_and(|c| !c.is_standby() && !c.is_guest_only());
                    let (mut cfg, _outcome) =
                        crate::enrollment::apply_enrollment(current, fresh, None, false)?;
                    if !had_existing_enrollment {
                        device_invite::apply_fresh_features(&mut cfg, &selected);
                        cfg.overlay_enabled = true;
                        let primary_aid = cfg.agent_id.clone();
                        (
                            primary_aid,
                            true,
                            None,
                            Some((cfg, "saving fresh invitation enrollment")),
                            true,
                            true,
                        )
                    } else {
                        let Some(pos) = cfg.orgs.iter().position(|o| o.agent_id == enrolled_aid)
                        else {
                            anyhow::bail!("the new invitation enrollment is not in the config");
                        };
                        cfg.orgs[pos].overlay_mode = crate::config::OrgOverlayMode::Netstack;
                        let _ = crate::org_join::heal_netstack_ports(&mut cfg);
                        let entry = cfg.orgs[pos].clone();
                        (
                            enrolled_aid,
                            false,
                            Some(entry),
                            Some((cfg, "saving updated multi-org invitation config")),
                            false,
                            false,
                        )
                    }
                } else {
                    let next_cfg = if !retired.is_empty() {
                        current.map(|cfg| (cfg, "saving config after retiring dead enrollment"))
                    } else {
                        None
                    };
                    let (_, _, _, aid, _, primary) =
                        here.clone().expect("attached to an enrollment we sent");
                    (aid, primary, None, next_cfg, false, false)
                };

                persist_invitation(
                    config_path, &agent_id, primary, &server, &redeemed,
                    next_cfg_to_save.as_ref().map(|(cfg, label)| (cfg, *label)),
                )?;
                if is_fresh_primary {
                    crate::notify::clear_attention();
                }
                let had_retired = !retired.is_empty();
                for (dead_aid, dead_primary) in retired {
                    if dead_aid != agent_id {
                        let _ = device_invite::write_marker_for(
                            config_path,
                            &dead_aid,
                            dead_primary,
                            None,
                        );
                    }
                    if dead_primary {
                        crate::notify::clear_attention();
                    }
                }

                Ok((
                    agent_id,
                    spawned_secondary,
                    is_fresh_primary,
                    set_needs_restart,
                    had_retired,
                    prior_guest,
                ))
            })?;

        if set_needs_restart {
            needs_restart = true;
        }
        if had_retired {
            cleared_stale_local = true;
        }
        (agent_id, spawned_secondary, is_fresh_primary, prior_guest)
    };

    // P1 #3 — Because invitation enrollments mint a fresh random `machine_id`,
    // server-side retirement by incoming `machine_id` cannot match the prior
    // Guest row. Retire the prior Guest row best-effort AFTER the new
    // invitation config is atomically persisted on disk, and prune any retired
    // Guest `.receive_only` disk markers so the replacement daemon starts clean.
    if let Some((guest_server, guest_token)) = prior_guest {
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        crate::overlay_cache::reconcile_receive_only_markers_from_config(config_path);
        if let Err(e) = crate::enrollment::self_unenroll(&guest_server, &guest_token).await {
            tracing::debug!(
                error = %e,
                "join_invite: best-effort self-unenroll of prior guest row did not succeed"
            );
        }
    }

    if !fresh_primary {
        link_history_for_config(config_path).await;
    }

    if cleared_stale_local {
        // The stale local enrollment was cleared from config.toml while its
        // supervisor loop may still be running in-process; force a clean
        // restart onto the reconciled config instead of live-spawning.
        needs_restart = true;
    } else if let Some(entry) = spawned_secondary {
        if allow_live_spawn {
            if !crate::org_join::spawn_org_live(entry) {
                needs_restart = true;
            }
        } else {
            needs_restart = true;
        }
    }

    Ok(JoinInviteOutcome {
        agent_id,
        invite_id: redeemed.invite_id,
        inviter: redeemed.inviter,
        org: redeemed.org,
        access_until_ms: redeemed.access_until_ms,
        attached: redeemed.attached,
        fresh_primary,
        needs_restart,
    })
}

/// Leave one (`invite_id`) or all (`all = true`) temporary invitations on
/// `config_path` (shared by LocalAPI `Request::LeaveInvite` and offline
/// `meshharbord leave` fallback).
pub async fn leave_invite_at_config(
    config_path: &std::path::Path,
    write_lock: Option<&crate::config::WriteLock>,
    invite: Option<&str>,
    all: bool,
) -> anyhow::Result<LeaveInviteOutcome> {
    use anyhow::Context as _;
    use meshharbor_node_core::device_invite;

    let cfg = {
        let _guard = match write_lock {
            Some(l) => Some(l.lock().await),
            None => None,
        };
        crate::config::load(&config_path.to_path_buf()).context("this machine is not signed in")?
    };

    // P1 #7: Check durable pending local cleanup records BEFORE attempting any
    // live server lookup with a deleted enrollment's dead bearer token.
    let pending_cleanups = device_invite::load_pending_cleanups(config_path);
    let matched_cleanups: Vec<device_invite::PendingInviteCleanup> = match (invite, all) {
        (Some(id), _) => pending_cleanups
            .iter()
            .filter(|p| p.invite_id == id)
            .cloned()
            .collect(),
        (None, true) => pending_cleanups.clone(),
        (None, false) if pending_cleanups.len() == 1 => pending_cleanups.clone(),
        (None, false) => Vec::new(),
    };
    let mut ended_enrollments: Vec<(String, String, String, bool)> = Vec::new();
    let mut left_inviters: Vec<String> = Vec::new();
    let mut resolved_cleanups: Vec<device_invite::PendingInviteCleanup> = Vec::new();
    let enrollments = config_enrollments(&cfg);
    for p in &matched_cleanups {
        let mut confirmed = p.confirmed_deleted;
        if !confirmed && !p.agent_token.is_empty() && !p.server_url.is_empty() {
            match device_invite::self_status(&p.server_url, &p.agent_token).await {
                Ok(Some(_)) => {
                    let _ = device_invite::clear_pending_cleanup(
                        config_path,
                        &p.invite_id,
                        &p.agent_id,
                    );
                    continue;
                }
                Ok(None) => confirmed = true,
                Err(err) if error_indicates_auth_rejected(&err) => confirmed = true,
                Err(_) => continue,
            }
        }
        if !confirmed {
            continue;
        }
        let matched = enrollments.iter().find(|(_, srv, _, aid, tok, _)| {
            aid == &p.agent_id
                && !p.agent_token.is_empty()
                && tok == &p.agent_token
                && srv.trim().trim_end_matches('/') == p.server_url.trim().trim_end_matches('/')
        });
        if let Some((_, srv, _, _, tok, primary)) = matched {
            if !ended_enrollments.iter().any(|(a, _, t, _)| a == &p.agent_id && t == tok) {
                ended_enrollments.push((p.agent_id.clone(), srv.clone(), tok.clone(), *primary));
            }
        }
        left_inviters.push("the organization".to_string());
        resolved_cleanups.push(p.clone());
    }

    // If a specific invite was requested and fully matched a pending cleanup,
    // skip live server queries entirely (its server-side enrollment is already gone).
    let skip_live_lookup = invite.is_some() && !resolved_cleanups.is_empty();
    let mut live_left = 0usize;
    if !skip_live_lookup {
        let mut held = Vec::new();
        for (label, server, _, agent_id, token, primary) in &enrollments {
            if resolved_cleanups.iter().any(|p| {
                p.agent_id == *agent_id
                    && !p.agent_token.is_empty()
                    && p.agent_token == *token
                    && p.server_url.trim().trim_end_matches('/')
                        == server.trim().trim_end_matches('/')
            }) {
                continue;
            }
            let info = match device_invite::self_status(server, token).await {
                Ok(i) => i,
                Err(_) => device_invite::marker_for(config_path, agent_id, *primary),
            };
            if let Some(info) = info {
                for g in info.each() {
                    if resolved_cleanups.iter().any(|p| p.invite_id == g.invite_id) {
                        continue;
                    }
                    held.push((
                        label.clone(),
                        server.clone(),
                        agent_id.clone(),
                        token.clone(),
                        *primary,
                        g,
                    ));
                }
            }
        }
        if held.is_empty() && resolved_cleanups.is_empty() {
            anyhow::bail!(
                "this machine holds no invitation; removing its own enrollment is the \
                 organization's call (an administrator removes it from the Devices page)"
            );
        }
        let chosen: Vec<_> = match (invite, all) {
            (Some(id), _) => held.iter().filter(|h| h.5.invite_id == id).collect(),
            (None, true) => held.iter().collect(),
            (None, false) if held.len() + resolved_cleanups.len() == 1 => held.iter().collect(),
            (None, false) => {
                anyhow::bail!(
                    "this machine holds {} invitations; specify invite_id or set all=true",
                    held.len() + resolved_cleanups.len()
                );
            }
        };
        if chosen.is_empty() && resolved_cleanups.is_empty() {
            anyhow::bail!(
                "this machine holds no invitation {:?}",
                invite.unwrap_or("")
            );
        }

        for h in &chosen {
            let gone = if h.5.invite_id.is_empty() {
                crate::enrollment::self_unenroll(&h.1, &h.3)
                    .await
                    .context("the server did not accept the leave")?;
                true
            } else {
                device_invite::leave_one(&h.1, &h.3, &h.5.invite_id).await?
            };
            left_inviters.push(if h.5.inviter.is_empty() {
                "the organization".to_string()
            } else {
                h.5.inviter.clone()
            });
            if gone && !ended_enrollments.iter().any(|(a, _, t, _)| a == &h.2 && t == &h.3) {
                ended_enrollments.push((h.2.clone(), h.1.clone(), h.3.clone(), h.4));
            }
        }
        for h in &chosen {
            if ended_enrollments.iter().any(|(a, _, t, _)| a == &h.2 && t == &h.3) {
                continue;
            }
            if let Ok(info) = device_invite::self_status(&h.1, &h.3).await {
                let _ = device_invite::write_marker_for(config_path, &h.2, h.4, info.as_ref());
            }
        }
        live_left = chosen.len();
    }
    let left = live_left + resolved_cleanups.len();
    if ended_enrollments.is_empty() {
        for p in &resolved_cleanups {
            let _ = device_invite::clear_pending_cleanup(config_path, &p.invite_id, &p.agent_id);
        }
        return Ok(LeaveInviteOutcome {
            left,
            left_inviters,
            ended_any_enrollment: false,
            ended_primary: false,
            signed_out: false,
            aside: None,
        });
    }

    let _guard = match write_lock {
        Some(l) => Some(l.lock().await),
        None => None,
    };
    let standby_cleanup = device_invite::with_config_lock(config_path, || {
        let mut latest_cfg = crate::config::load(&config_path.to_path_buf()).unwrap_or(cfg);
        let remaining = config_enrollments(&latest_cfg);
        let only = !remaining.is_empty()
            && remaining.iter().all(|(_, srv, _, aid, tok, _)| {
                ended_enrollments.iter().any(|(e_aid, e_srv, e_tok, _)| {
                    e_aid == aid
                        && e_tok == tok
                        && e_srv.trim().trim_end_matches('/')
                            == srv.trim().trim_end_matches('/')
                })
            });
        if only {
            let org_key = latest_cfg.org_runtime_key();
            let tenant_id = latest_cfg.tenant_id.clone();
            device_invite::enter_standby_locally(config_path, &mut latest_cfg)?;
            Ok(Some((org_key, tenant_id)))
        } else {
            Ok(None)
        }
    })?;
    if let Some((org_key, tenant_id)) = standby_cleanup {
        for p in &resolved_cleanups {
            let _ = device_invite::clear_pending_cleanup(config_path, &p.invite_id, &p.agent_id);
        }
        delete_overlay_cache_for_enrollment(config_path, &org_key, &tenant_id);
        crate::notify::clear_attention();
        return Ok(LeaveInviteOutcome {
            left,
            left_inviters,
            ended_any_enrollment: true,
            ended_primary: true,
            signed_out: true,
            aside: None,
        });
    }
    let mut ended_primary = ended_enrollments.iter().any(|(_, _, _, primary)| *primary);
    let mut signed_out = false;
    for (aid, srv, tok, _) in &ended_enrollments {
        let done =
            device_invite::retire_matching_enrollment_locally(config_path, aid, srv, tok)?;
        tracing::info!(?done, "leave: enrollment ended locally");
        match done {
            device_invite::LocalEnd::SignedOut(_) => {
                ended_primary = true;
                signed_out = true;
            }
            device_invite::LocalEnd::Promoted { .. } => {
                ended_primary = true;
            }
            device_invite::LocalEnd::OrgRemoved { .. }
            | device_invite::LocalEnd::NotFound => {}
        }
    }
    for p in &resolved_cleanups {
        let _ = device_invite::clear_pending_cleanup(config_path, &p.invite_id, &p.agent_id);
    }
    if let Ok(mut post_cfg) = crate::config::load(&config_path.to_path_buf()) {
        if crate::org_join::heal_netstack_ports(&mut post_cfg) {
            let _ = crate::config::save_without_prev(&config_path.to_path_buf(), &post_cfg);
        }
        #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
        if crate::overlay_cache::is_any_receive_only(config_path) {
            // Leaving an invitation NEVER lifts containment early: ensure any
            // surviving enrollment retains a receive-only marker before pruning
            // retired secondary markers so a future restore-trust on the
            // surviving enrollment cleanly unblocks the host.
            for (_, _, tid, aid, _, _) in config_enrollments(&post_cfg) {
                let ok = crate::config::AgentConfig::runtime_org_key(&tid, &aid);
                if !ok.is_empty() {
                    crate::overlay_cache::purge_and_suspend_receive_only(config_path, &ok, &tid);
                }
            }
            let active_keys = crate::overlay_cache::active_org_keys_for_config(&post_cfg);
            crate::overlay_cache::reconcile_receive_only_markers(config_path, &active_keys);
        }
    }
    Ok(LeaveInviteOutcome {
        left,
        left_inviters,
        ended_any_enrollment: true,
        ended_primary,
        signed_out,
        aside: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes unit tests in this module that touch the process-global
    /// `crate::ssh` / `crate::exec::shared()` admission latches so a test
    /// simulating a reload-requiring freeze cannot race another test asserting
    /// that a non-reloading edit leaves global exec admission open.
    static SHARED_ADMISSION_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    // Reload/retirement deliberately leaves admission closed until the process
    // restarts. Tests share a process, so restore normal admission after their
    // assertions and before releasing the lock to the next test.
    pub(super) struct ReloadAdmissionGuard {
        _lock: tokio::sync::MutexGuard<'static, ()>,
    }

    impl ReloadAdmissionGuard {
        pub(super) async fn acquire() -> Self {
            Self {
                _lock: SHARED_ADMISSION_TEST_LOCK.lock().await,
            }
        }
    }

    impl Drop for ReloadAdmissionGuard {
        fn drop(&mut self) {
            let ssh = crate::ssh::resume_after_close();
            let exec = crate::exec::shared().resume_after_close();
            if !std::thread::panicking() {
                ssh.expect("SSH cleanup must finish before the next test");
                exec.expect("command cleanup must finish before the next test");
            }
        }
    }

    #[test]
    fn post_restart_readiness_uses_applied_view_not_configured_overlay() {
        let mut view = OverlayView::default();
        assert_eq!(
            access_runtime_ready(true, false, "netstack", Some(&view), true, true),
            (false, true)
        );
        view.self_ip = Some("100.64.0.2".into());
        // P1.8: cached overlay IP BEFORE a live post-connect netmap is applied MUST NOT be ready!
        assert_eq!(
            access_runtime_ready(true, false, "netstack", Some(&view), false, true),
            (false, true)
        );
        assert_eq!(
            access_runtime_ready(true, false, "netstack", Some(&view), true, true),
            (true, true)
        );
        assert_eq!(
            access_runtime_ready(false, false, "netstack", Some(&view), true, true),
            (false, true)
        );
        assert_eq!(
            access_runtime_ready(true, true, "netstack", Some(&view), true, true),
            (false, true)
        );
        assert_eq!(
            access_runtime_ready(true, false, "off", None, false, true),
            (true, false)
        );
        assert_eq!(
            access_runtime_ready(true, false, "netstack", None, false, false),
            (true, false)
        );
    }

    use std::net::Ipv4Addr;
    use tunnel_core::localapi::ConnectionType;

    /// P8-cosmetics — the locale-tolerant ping-output parse: English, German,
    /// sub-millisecond, and Linux fractional forms all yield the right integer;
    /// output without a real measurement yields None.
    #[test]
    fn parse_ping_ms_is_locale_tolerant() {
        assert_eq!(
            parse_ping_ms("Reply from 100.64.0.1: bytes=32 time=4ms TTL=128"),
            Some(4)
        );
        assert_eq!(
            parse_ping_ms("Antwort von 100.64.0.1: Bytes=32 Zeit=101ms TTL=128"),
            Some(101)
        );
        assert_eq!(
            parse_ping_ms("Reply from 100.64.0.1: bytes=32 time<1ms TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse_ping_ms("64 bytes from 100.64.0.14: icmp_seq=1 ttl=64 time=0.523 ms"),
            Some(0)
        );
        assert_eq!(parse_ping_ms("Request timed out."), None);
        assert_eq!(parse_ping_ms("streams and other ms-free words"), None);
    }

    fn view() -> OverlayView {
        OverlayView {
            path_trials: None,
            self_ip: Some("100.64.0.2".into()),
            self_ip6: Some("fd72:6f6f:6d6c::6440:2".into()),
            overlay_socks5_port: None,
            peers: vec![PeerInfo {
                node_id: "n2".into(),
                name: "peer".into(),
                org: String::new(),
                overlay_ip: Some("100.64.0.1".into()),
                overlay_ip6: Some("fd72:6f6f:6d6c::6440:1".into()),
                online: true,
                connection: ConnectionType::Relay,
                upgrading: false,
                stalled: false,
                rtt_ms: None,
                last_seen_ms: None,
                agent_id: None,
                relay_local: Some("94.130.141.74:10850".into()),
                relay_dst: Some("5.9.157.226:12728".into()),
                relay_kind: None,
                relay_transport: None,
                relay_server: None,
                why: None,
                probes: Vec::new(),
                debug: None,
            }],
            exit_node: None,
            route_offer_withheld: None,
            host_firewall: None,
            dns: None,
            derp_inbound_drops: None,
            srflx: None,
            warm_relay: None,
            direct_socks: Vec::new(),
            services: Vec::new(),
        }
    }

    fn consent_broker(tag: &str) -> crate::consent::ConsentBroker {
        crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            std::env::temp_dir().join(format!(
                "meshharbor-las-consent-{tag}-{}",
                std::process::id()
            )),
        )
        .unwrap()
    }

    fn empty_rtt_cache() -> RttCache {
        Arc::new(Mutex::new(HashMap::new()))
    }

    /// `status` always names the account, and names the real one. Before
    /// this, `mh status` printed "service (SYSTEM)" for every daemon: a
    /// per-user Fedora install read as a system one (FR-93's lab, 0.4.128).
    /// The test process is the daemon's stand-in: unprivileged in CI's lib
    /// lane, root under its sudo step.
    #[tokio::test]
    async fn status_names_the_account_the_daemon_runs_as() {
        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("privileged"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        let s = st.status();
        #[cfg(unix)]
        // SAFETY: `geteuid` reads the caller's own credentials; it cannot fail.
        let expected = unsafe { libc::geteuid() == 0 };
        #[cfg(windows)]
        let expected = crate::win_identity::process_is_local_system();
        assert_eq!(s.privileged, Some(expected));
        // The kind of node does not follow the account.
        assert_eq!(s.mode, DaemonMode::Service);
    }

    #[tokio::test]
    async fn resolve_targets_and_ping_without_pinger_errors() {
        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("ping"),
            None, // no netstack pinger
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        // Resolve by peer name (from `view`), by first label, and by literal IP.
        assert_eq!(
            st.resolve_overlay("peer", false),
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        );
        assert_eq!(
            st.resolve_overlay("PEER.myorg.meshharbor.net", false),
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)))
        );
        assert_eq!(
            st.resolve_overlay("100.64.0.9", false),
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)))
        );
        // prefer_v6 picks the runtime-published derived v6 for a NAME target…
        assert_eq!(
            st.resolve_overlay("peer", true),
            Some("fd72:6f6f:6d6c::6440:1".parse().unwrap())
        );
        // …and a literal v6 target is accepted as-is.
        assert_eq!(
            st.resolve_overlay("fd72:6f6f:6d6c::6440:9", false),
            Some("fd72:6f6f:6d6c::6440:9".parse().unwrap())
        );
        assert_eq!(st.resolve_overlay("ghost", false), None);
        // With no pinger (not a netstack node) `ping` is a clean Error, not a Pong.
        assert!(matches!(
            st.ping("peer", 0, false).await,
            Response::Error { .. }
        ));
    }

    #[tokio::test]
    async fn ping_populates_rtt_cache_and_rejects_non_overlay_ips() {
        struct FixedPinger(Duration);
        #[async_trait]
        impl NetstackPinger for FixedPinger {
            async fn ping(&self, _dst: IpAddr, _timeout: Duration) -> Result<Duration, String> {
                Ok(self.0)
            }
        }

        let (_tx, rx) = watch::channel(view());
        let cache = empty_rtt_cache();
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("ping-cache"),
            Some(Arc::new(FixedPinger(Duration::from_millis(27)))),
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            cache.clone(),
        );

        // Non-overlay IPs (including IPv4-mapped loopback) are rejected even as literal IPs.
        assert_eq!(st.resolve_overlay("8.8.8.8", false), None);
        assert_eq!(st.resolve_overlay("169.254.169.254", false), None);
        assert_eq!(st.resolve_overlay("::ffff:127.0.0.1", false), None);
        assert!(matches!(
            st.ping("8.8.8.8", 0, false).await,
            Response::Error { .. }
        ));
        // IPv4-mapped overlay address canonicalizes to IPv4.
        assert_eq!(
            st.resolve_overlay("::ffff:100.64.0.9", false),
            Some(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 9)))
        );

        // Successful ping immediately refreshes rtt_cache so peers() reports it.
        assert_eq!(st.peers()[0].rtt_ms, None);
        match st.ping("peer", 0, false).await {
            Response::Pong {
                overlay_ip,
                rtt_micros,
                ..
            } => {
                assert_eq!(overlay_ip, "100.64.0.1");
                assert_eq!(rtt_micros, 27_000);
            }
            other => panic!("expected Pong, got {other:?}"),
        }
        assert_eq!(st.peers()[0].rtt_ms, Some(27));
    }

    #[test]
    fn consent_pending_scan_is_bounded() {
        let (_tx, rx) = watch::channel(view());
        let broker = consent_broker("cap");
        let dir = broker.sentinel_dir().to_path_buf();
        // Stuff the dir well past the cap with well-formed pending sentinels
        // (only the daemon writes here in production — this simulates a
        // corrupted / adversarially stuffed directory).
        for i in 0..80u32 {
            let req = tunnel_core::localapi::ConsentRequest {
                session_id: format!("{i:024x}"),
                controller_name: "x".into(),
                permissions: "VIEW_SCREEN".into(),
                timeout_secs: 30,
                kind: "rc".into(),
                detail: String::new(),
                expires_at_ms: 0,
                surface: String::new(),
                org: String::new(),
            };
            std::fs::write(
                dir.join(format!("{i:024x}.pending")),
                serde_json::to_string(&req).unwrap(),
            )
            .unwrap();
        }
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            broker,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        let pending = st.consent_pending();
        assert!(
            pending.len() <= 64,
            "consent_pending scan must be capped at 64, got {}",
            pending.len()
        );
        assert!(
            pending.len() >= 60,
            "the cap should still return a full page, got {}",
            pending.len()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn local_name_proposal_is_durable_without_claiming_server_acceptance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let mut cfg = crate::config::test_fixture();
        cfg.machine_name = "old-name".into();
        crate::config::save(&path, &cfg).unwrap();

        let (_tx, rx) = watch::channel(view());
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let st = DaemonState::new(
            "aid".into(),
            "old-name".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("rename"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(path.clone(), lock.clone())
        .with_remote_config(crate::remote_config::RemoteConfigServices::new(
            path.clone(),
            lock,
            false,
            false,
        ));

        // Rejections: empty + oversized names never touch the config.
        assert!(matches!(
            st.set_device_name("   ").await,
            Response::Error { .. }
        ));
        assert!(matches!(
            st.set_device_name(&"x".repeat(80)).await,
            Response::Error { .. }
        ));
        assert_eq!(crate::config::load(&path).unwrap().machine_name, "old-name");

        // Offline proposals must be durable but cannot claim a server rename.
        match st.set_device_name("  new-name  ").await {
            Response::DeviceNameSet { name, .. } => assert_eq!(name, "old-name"),
            other => panic!("expected DeviceNameSet, got {other:?}"),
        }
        assert_eq!(st.status().name, "old-name");
        assert_eq!(crate::config::load(&path).unwrap().machine_name, "old-name");
        assert!(std::fs::read_to_string(&path).unwrap().contains("new-name"));

        // Without a persist target the verb is a clean unsupported error.
        let (_tx2, rx2) = watch::channel(view());
        let bare = DaemonState::new(
            "aid".into(),
            "n".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx2,
            consent_broker("rename2"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        assert!(matches!(
            bare.set_device_name("x").await,
            Response::Error { .. }
        ));
    }

    #[tokio::test]
    async fn grants_pair_selects_only_a_unique_matching_live_enrollment() {
        use crate::self_view::OrgHttp;
        use meshharbor_node_core::device_invite::{TemporaryInfo, write_marker_for};
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        let (_tx, rx) = watch::channel(OverlayView::default());
        let runtime = |label: &str, tenant: &str, agent: &str, primary| OrgRuntime {
            label: label.into(),
            tenant_id: tenant.into(),
            agent_id: agent.into(),
            server_url: format!("https://{label}.invalid/meshharbor"),
            primary,
            enabled: true,
            connected: Arc::new(AtomicBool::new(true)),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Default::default(),
            overlay_mode: "netstack",
            token: crate::token_slot::TokenSlot::new(format!("test-{agent}")),
            live_netmap_applied: Arc::new(AtomicBool::new(true)),
        };
        let rows = vec![
            runtime("primary", "tenant-a", "agent-a", true),
            runtime("other", "tenant-b", "agent-b", false),
        ];
        let http = Arc::new(Mutex::new(
            rows.iter()
                .map(|row| OrgHttp {
                    label: row.label.clone(),
                    server_url: row.server_url.clone(),
                    primary: row.primary,
                    enabled: true,
                    token: row.token.clone(),
                })
                .collect::<Vec<_>>(),
        ));
        let orgs = Arc::new(Mutex::new(rows));
        let state = DaemonState::new(
            "agent-a".into(),
            "host".into(),
            DaemonMode::Service,
            Some("tenant-a".into()),
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("pair-org"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(config.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_orgs(orgs.clone())
        .with_org_http(http.clone());
        let primary = state.pairing_enrollment(None).unwrap();
        assert!(primary.same_enrollment(&state.pairing_enrollment(Some("tenant-a")).unwrap()));
        let secondary = || state.pairing_enrollment(Some("tenant-b"));
        let target = secondary().unwrap();
        assert_eq!(target.agent_id, "agent-b");
        assert_eq!(target.http.server_url, "https://other.invalid/meshharbor");
        assert!(!target.same_enrollment(&primary));
        for invalid in ["", " tenant-b", "other", "missing", "https://other.invalid"] {
            assert!(state.pairing_enrollment(Some(invalid)).is_err());
        }
        orgs.lock().unwrap()[1].enabled = false;
        assert!(secondary().is_err());
        orgs.lock().unwrap()[1].enabled = true;
        http.lock().unwrap()[1].enabled = false;
        assert!(secondary().is_err());
        http.lock().unwrap()[1].enabled = true;
        http.lock().unwrap()[1].server_url = "https://other.invalid/different".into();
        assert!(secondary().is_err());
        http.lock().unwrap()[1].server_url = target.http.server_url.clone();
        orgs.lock()
            .unwrap()
            .push(runtime("third", "tenant-b", "agent-c", false));
        assert!(secondary().is_err());
        orgs.lock().unwrap().pop();
        // During a re-join, the HTTP row may lag the live identity even if
        // the label, server and the token's text all stayed identical.
        let replacement = crate::token_slot::TokenSlot::new("test-agent-b");
        orgs.lock().unwrap()[1].token = replacement.clone();
        assert!(secondary().is_err());
        http.lock().unwrap()[1].token = replacement;
        assert!(!target.same_enrollment(&secondary().unwrap()));
        write_marker_for(
            &config,
            "agent-b",
            false,
            Some(&TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 60_000,
                inviter: "Inviter".into(),
                org: "Guest".into(),
                grants: vec![],
            }),
        )
        .unwrap();
        assert!(secondary().is_err());
        assert!(primary.same_enrollment(&state.pairing_enrollment(None).unwrap()));
    }

    /// FR-84 D5b — the verbs reach the self-view only when a registry was
    /// attached; without one the answer is the named `unsupported`, never a
    /// bare error a client could mistake for "no devices".
    #[tokio::test]
    async fn devices_and_mesh_route_through_the_attached_registry() {
        fn state(tag: &str) -> DaemonState {
            let (_tx, rx) = watch::channel(view());
            DaemonState::new(
                "aid".into(),
                "host".into(),
                DaemonMode::Service,
                None,
                Arc::new(AtomicBool::new(true)),
                rx,
                consent_broker(tag),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                empty_rtt_cache(),
            )
        }
        let q = tunnel_core::localapi::DevicesQuery::default();

        let bare = state("dv-bare");
        assert!(matches!(
            bare.devices("", &q).await,
            Response::Upstream { ref code, .. } if code == "unsupported"
        ));
        assert!(matches!(
            bare.mesh("").await,
            Response::Upstream { ref code, .. } if code == "unsupported"
        ));

        // With a registry, the org is resolved BEFORE any request: an unknown
        // label is named as such (no server is contacted — none exists here).
        let registry: crate::self_view::OrgHttpRegistry =
            Arc::new(Mutex::new(vec![crate::self_view::OrgHttp {
                label: "primary".into(),
                server_url: "https://example.invalid".into(),
                token: crate::token_slot::TokenSlot::new("tok"),
                primary: true,
                enabled: true,
            }]));
        let wired = state("dv-wired").with_org_http(registry);
        assert!(matches!(
            wired.devices("ghost", &q).await,
            Response::Upstream { ref code, .. } if code == "unknown_org"
        ));
    }

    /// FR-84 D4 — `files_dir` is gated in the daemon's `ConfigSet` BEFORE
    /// the save: a folder this writer would refuse at use time (a system
    /// root; a path that is a file) never reaches the config, the refusal
    /// travels verbatim, and nothing is re-seeded. An accepted folder is
    /// created, persisted, live for the next drop at once — which is why
    /// the surface reports the key `restart_required = false` — and shown
    /// on `status()`.
    #[tokio::test]
    async fn config_set_files_dir_is_gated_before_the_save_and_live_after_it() {
        let _lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
        crate::files::set_files_dir(None);
        // A privileged writer must stay inside its active profile even in a
        // test. Keep the file-vs-folder assertion behind the same placement gate.
        let writer = crate::files::writer_context();
        let dir = if writer.privileged {
            tempfile::tempdir_in(
                writer
                    .active_home
                    .expect("a privileged test runner has a home"),
            )
            .unwrap()
        } else {
            tempfile::tempdir().unwrap()
        };
        let path = dir.path().join("config.toml");
        crate::config::save(&path, &crate::config::test_fixture()).unwrap();
        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("files-dir"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        // Refused by placement: a system root. The surface would refuse this
        // too; the daemon refuses it first and persists nothing.
        let system_dir = if cfg!(windows) {
            r"C:\Windows\Temp\meshharbor-drops"
        } else {
            "/usr/meshharbor-drops"
        };
        match st.config_set("files_dir", Some(system_dir)).await {
            Response::Error { message } => {
                assert!(message.contains("must not be under"), "{message}")
            }
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(crate::config::load(&path).unwrap().files_dir, None);
        assert_eq!(crate::files::configured_files_dir(), None);

        // Refused by reality — something only the daemon's disk can tell:
        // the path exists and is a FILE.
        let blocker = dir.path().join("not-a-folder");
        std::fs::write(&blocker, b"x").unwrap();
        match st
            .config_set("files_dir", Some(&blocker.to_string_lossy()))
            .await
        {
            Response::Error { message } => assert!(message.contains("not a folder"), "{message}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert_eq!(crate::config::load(&path).unwrap().files_dir, None);

        // Accepted: created, persisted, live, on status.
        let good = dir.path().join("drops");
        let spelled = good.to_string_lossy().into_owned();
        match st.config_set("files_dir", Some(&spelled)).await {
            Response::ConfigUpdated { entry } => {
                assert!(!entry.restart_required, "files_dir is live");
                assert_eq!(entry.value.as_deref(), Some(spelled.as_str()));
            }
            other => panic!("expected ConfigUpdated, got {other:?}"),
        }
        assert!(good.is_dir(), "created at set time");
        assert_eq!(
            crate::config::load(&path).unwrap().files_dir.as_deref(),
            Some(spelled.as_str())
        );
        assert_eq!(
            crate::files::configured_files_dir().as_deref(),
            Some(spelled.as_str()),
            "re-seeded for the next drop without a restart"
        );
        assert_eq!(st.status().files_dir.as_deref(), Some(spelled.as_str()));

        // Cleared: back to the ladder, also live, and status still names
        // a folder.
        match st.config_set("files_dir", None).await {
            Response::ConfigUpdated { entry } => assert_eq!(entry.value, None),
            other => panic!("expected ConfigUpdated, got {other:?}"),
        }
        assert_eq!(crate::files::configured_files_dir(), None);
        let after = st.status().files_dir;
        assert!(after.is_some(), "the default ladder names a folder");
        assert_ne!(after.as_deref(), Some(spelled.as_str()));
    }

    #[test]
    fn consent_decide_hex_guard_rejects_unsafe_session_ids() {
        // The guard fires BEFORE any filesystem write, so a bad id is a pure
        // no-op — traversal / separators / wrong-length are all rejected.
        assert!(is_hex_object_id("0123456789abcdef01234567"));
        assert!(is_hex_object_id("6A11682E804368D30EDF57C6")); // upper-case hex ok
        assert!(!is_hex_object_id("6a11682e804368d30edf57c")); // 23 chars
        assert!(!is_hex_object_id("6a11682e804368d30edf57c6z")); // 25 / non-hex
        assert!(!is_hex_object_id("../../etc/passwd"));
        assert!(!is_hex_object_id("6a11682e804368d30edf57c6.approve"));
        assert!(!is_hex_object_id(""));
    }

    #[test]
    fn status_and_peers_track_connected_flag() {
        let connected = Arc::new(AtomicBool::new(false));
        let (_tx, rx) = watch::channel(view());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            std::env::temp_dir().join(format!("meshharbor-las-consent-{}", std::process::id())),
        )
        .unwrap();
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            Some("tid".into()),
            connected.clone(),
            rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );

        // Identity + overlay IP are always reported; connected reflects the flag.
        let s = st.status();
        assert_eq!(s.node_id, "aid");
        assert_eq!(s.name, "host");
        assert_eq!(s.tenant_id.as_deref(), Some("tid"));
        assert_eq!(s.overlay_ip.as_deref(), Some("100.64.0.2"));
        assert!(!s.connected);

        // Peers hidden while disconnected…
        assert!(st.peers().is_empty(), "no peers reported while WS is down");

        // …shown once connected.
        connected.store(true, Ordering::Relaxed);
        assert!(st.status().connected);
        let peers = st.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].connection, ConnectionType::Relay);

        // Flows are empty on the agent side in P1.
        assert!(st.flows().is_empty());
    }

    #[test]
    fn fr139_peers_retain_direct_peers_while_offline_and_drop_relay_peers() {
        let connected = Arc::new(AtomicBool::new(false));
        let mut v = view();
        let mut direct_peer = v.peers[0].clone();
        direct_peer.node_id = "peer-direct".into();
        direct_peer.agent_id = Some("agent-direct".into());
        direct_peer.name = "lan-peer".into();
        direct_peer.overlay_ip = Some("100.64.0.9".into());
        direct_peer.connection = ConnectionType::Direct;
        v.peers.push(direct_peer);
        let (_tx, rx) = watch::channel(v);
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            Some("tid".into()),
            connected,
            rx,
            consent_broker("fr139-direct-peers"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        let offline_peers = st.peers();
        assert_eq!(offline_peers.len(), 1);
        assert_eq!(offline_peers[0].node_id, "peer-direct");
        assert_eq!(offline_peers[0].connection, ConnectionType::Direct);
    }

    #[tokio::test]
    async fn fr139_offline_devices_synthesizes_direct_peers_without_5s_http_timeout() {
        let connected = Arc::new(AtomicBool::new(false));
        let mut v = view();
        let mut direct_peer = v.peers[0].clone();
        direct_peer.node_id = "peer-direct-2".into();
        direct_peer.agent_id = Some("agent-direct-2".into());
        direct_peer.name = "studio-lan".into();
        direct_peer.overlay_ip = Some("100.64.0.42".into());
        direct_peer.connection = ConnectionType::Direct;
        v.peers.push(direct_peer);
        let (_tx, rx) = watch::channel(v);
        let registry: crate::self_view::OrgHttpRegistry =
            Arc::new(Mutex::new(vec![crate::self_view::OrgHttp {
                label: "primary".into(),
                server_url: "https://192.0.2.1:9".into(),
                token: crate::token_slot::TokenSlot::new("tok"),
                primary: true,
                enabled: true,
            }]));
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            Some("tid-offline-dev".into()),
            connected,
            rx,
            consent_broker("fr139-offline-dev"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_org_http(registry);

        let q = tunnel_core::localapi::DevicesQuery {
            page: 1,
            per_page: 50,
            q: Some("100.64.0.42".into()),
            sort: None,
            dir: None,
            ..Default::default()
        };
        let started = Instant::now();
        let resp = st.devices("", &q).await;
        // Must bypass SelfView's 5 s HTTP connect timeout while disconnected.
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "offline devices() took too long: {:?}",
            started.elapsed()
        );
        match resp {
            Response::Devices(page) => {
                assert_eq!(page.items.len(), 1);
                assert_eq!(page.items[0].name, "studio-lan");
                assert_eq!(page.items[0].overlay_ip.as_deref(), Some("100.64.0.42"));
                assert!(page.items[0].reachable);
            }
            other => panic!("expected synthesized Devices page, got {other:?}"),
        }
    }

    #[test]
    fn peers_fill_rtt_from_fresh_cache_and_drop_stale() {
        // The `view()` peer is a Relay with overlay_ip 100.64.0.1.
        let (_tx, rx) = watch::channel(view());
        let cache = empty_rtt_cache();
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("rtt"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            cache.clone(),
        );

        // Fresh cache entry → surfaced as rtt_ms.
        cache
            .lock()
            .unwrap()
            .insert("100.64.0.1".into(), (52, Instant::now()));
        assert_eq!(st.peers()[0].rtt_ms, Some(52));

        // Stale entry (older than RTT_STALE) → dropped to None (fade to "—").
        let stale_at = Instant::now()
            .checked_sub(RTT_STALE + Duration::from_secs(1))
            .unwrap();
        cache
            .lock()
            .unwrap()
            .insert("100.64.0.1".into(), (52, stale_at));
        assert_eq!(st.peers()[0].rtt_ms, None);

        // Empty cache → None.
        cache.lock().unwrap().clear();
        assert_eq!(st.peers()[0].rtt_ms, None);
    }

    #[test]
    fn tunnel_override_only_fills_carrier_gaps_and_respects_precedence() {
        fn peer(agent: Option<&str>, conn: ConnectionType) -> PeerInfo {
            PeerInfo {
                node_id: "n".into(),
                name: "p".into(),
                org: String::new(),
                overlay_ip: None,
                overlay_ip6: None,
                online: true,
                connection: conn,
                upgrading: false,
                stalled: false,
                rtt_ms: None,
                last_seen_ms: None,
                agent_id: agent.map(|s| s.into()),
                relay_local: None,
                relay_dst: None,
                relay_kind: None,
                relay_transport: None,
                relay_server: None,
                why: None,
                probes: Vec::new(),
                debug: None,
            }
        }
        let tunneled: HashSet<String> = ["aid-1".to_string()].into_iter().collect();
        let mut peers = vec![
            peer(Some("aid-1"), ConnectionType::Blocked), // → Tunnel (gap + live flow)
            peer(Some("aid-1"), ConnectionType::Offline), // → Tunnel (gap + live flow)
            peer(Some("aid-1"), ConnectionType::Direct),  // stays Direct (carrier wins)
            peer(Some("aid-1"), ConnectionType::Relay),   // stays Relay (carrier wins)
            peer(Some("aid-2"), ConnectionType::Blocked), // stays Blocked (no flow)
            peer(None, ConnectionType::Blocked),          // stays Blocked (no agent_id)
        ];
        apply_tunnel_override(&mut peers, &tunneled);
        assert_eq!(peers[0].connection, ConnectionType::Tunnel);
        assert_eq!(peers[1].connection, ConnectionType::Tunnel);
        assert_eq!(peers[2].connection, ConnectionType::Direct);
        assert_eq!(peers[3].connection, ConnectionType::Relay);
        assert_eq!(peers[4].connection, ConnectionType::Blocked);
        assert_eq!(peers[5].connection, ConnectionType::Blocked);

        // Empty tunneled set → untouched.
        let mut p2 = vec![peer(Some("aid-1"), ConnectionType::Blocked)];
        apply_tunnel_override(&mut p2, &HashSet::new());
        assert_eq!(p2[0].connection, ConnectionType::Blocked);
    }

    // ── FR-84 D3: the restart verb, end to end on the daemon side ──────────

    use crate::supervision::{RESTART_RECORD_FILE, Supervision, SystemdUnit};

    /// A fresh config directory holding a real `config.toml` (the verb reads
    /// `local_restart_enabled` from the FILE), unique per test.
    fn restart_dir(tag: &str, enabled: bool) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "meshharbor-las-restart-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = crate::config::test_fixture();
        cfg.local_restart_enabled = enabled;
        crate::config::save(&dir.join("config.toml"), &cfg).unwrap();
        dir
    }

    /// A `DaemonState` wired the way `run_cmd` wires it for the verb — as a
    /// freshly started process would be (its own handle, its own shutdown
    /// channel), over the config in `dir`.
    fn restart_state(
        dir: &std::path::Path,
        supervision: Supervision,
    ) -> (DaemonState, RestartHandle, watch::Receiver<bool>) {
        let (_ov_tx, ov_rx) = watch::channel(view());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let config = dir.join("config.toml");
        let restart = RestartHandle::new(
            supervision,
            shutdown_tx,
            // Just started — which only FR-43's worker minds, and it has its
            // own test (`a_young_macos_worker_waits_out_the_fr43_threshold`).
            // Not `now - 1h`: that panics on a runner booted under an hour ago.
            Instant::now(),
            crate::supervision::restart_record_path(&config),
        );
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent_broker("restart"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(config, Arc::new(tokio::sync::Mutex::new(())))
        .with_restart(restart.clone());
        (st, restart, shutdown_rx)
    }

    fn refusal(resp: Response) -> String {
        match resp {
            Response::Error { message } => message,
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    /// The orphan `meshharbord run`: refused, nothing recorded, and even an
    /// explicit commit starts no shutdown — nothing was accepted.
    #[tokio::test]
    async fn restart_refused_when_unsupervised() {
        let dir = restart_dir("orphan", true);
        let (st, restart, shutdown) = restart_state(&dir, Supervision::None);
        let why = refusal(st.restart_daemon("apply").await);
        assert!(why.contains("not running under a service manager"), "{why}");
        assert!(
            !dir.join(RESTART_RECORD_FILE).exists(),
            "a refusal records nothing"
        );
        st.restart_commit();
        assert!(
            !*shutdown.borrow(),
            "a refused restart never shuts the daemon down"
        );
        assert_eq!(restart.accepted_exit_code(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `local_restart_enabled = false` in the file refuses — and the key is
    /// LIVE: turning it back on in the file is in force for the next request,
    /// no restart needed (which would be circular).
    #[tokio::test]
    async fn restart_refused_when_disabled_and_the_switch_is_live() {
        let _files_lock = crate::files::FILES_DIR_TEST_LOCK.lock().await;
        let dir = restart_dir("disabled", false);
        let (st, _restart, shutdown) = restart_state(&dir, Supervision::WindowsScm);
        let why = refusal(st.restart_daemon("apply").await);
        assert!(why.contains("local_restart_enabled = false"), "{why}");
        assert!(!*shutdown.borrow());
        // Same process, the file flipped back on through the LocalAPI.
        assert!(matches!(
            st.config_set("local_restart_enabled", Some("true")).await,
            Response::ConfigUpdated { .. }
        ));
        assert!(matches!(
            st.restart_daemon("apply").await,
            Response::DaemonRestarting { .. }
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Accepted: the answer names the supervisor's own exit code, the request
    /// is on disk BEFORE the answer, and the shutdown starts only at the
    /// commit — the LocalAPI loop's cue that the answer is out. A second ask
    /// in the same process is refused.
    #[tokio::test]
    async fn restart_accepted_records_first_and_shuts_down_only_on_commit() {
        let dir = restart_dir("accept", true);
        let (st, restart, shutdown) = restart_state(&dir, Supervision::WindowsScm);
        match st.restart_daemon("settings: overlay_enabled").await {
            Response::DaemonRestarting {
                supervisor,
                restart_by,
                exit_code,
                pid,
                started_at_ms,
                restart_within_s,
            } => {
                assert_eq!(supervisor, "scm");
                assert_eq!(restart_by, "supervisor");
                assert_eq!(exit_code, 0, "decide_exit_reaction(0) is Respawn");
                // #1684 — the SCM supervisor reports no stop+relaunch bound;
                // only systemd does. The caller keeps its fixed wait.
                assert_eq!(restart_within_s, None);
                // The same process identity `status` reports, so a waiting
                // caller can recognise the one that is leaving.
                let status = st.status();
                assert_eq!(Some(pid), status.pid);
                assert_eq!(Some(started_at_ms), status.started_at_ms);
            }
            other => panic!("expected DaemonRestarting, got {other:?}"),
        }
        let record = std::fs::read_to_string(dir.join(RESTART_RECORD_FILE)).unwrap();
        assert!(record.contains("settings: overlay_enabled"), "{record}");
        assert!(!*shutdown.borrow(), "armed, not yet committed");
        assert_eq!(restart.accepted_exit_code(), Some(0));
        st.restart_commit();
        assert!(
            *shutdown.borrow(),
            "the commit starts the internal shutdown"
        );
        let why = refusal(st.restart_daemon("again").await);
        assert!(why.contains("already under way"), "{why}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The loop bound survives the restart it bounds: the relaunched process
    /// (a new handle, nothing in memory) reads the record and refuses a
    /// second restart inside the window.
    #[tokio::test]
    async fn restart_rate_limit_binds_the_relaunched_process() {
        let dir = restart_dir("ratelimit", true);
        let (st, _restart, _shutdown) = restart_state(&dir, Supervision::WindowsTask);
        match st.restart_daemon("first").await {
            Response::DaemonRestarting {
                restart_by,
                exit_code,
                ..
            } => {
                assert_eq!(restart_by, "caller", "the task's restart is the caller's");
                assert_eq!(exit_code, crate::watchdog::RESTART_REQUESTED_EXIT_CODE);
            }
            other => panic!("expected DaemonRestarting, got {other:?}"),
        }
        drop(st);
        let (next, next_restart, next_shutdown) = restart_state(&dir, Supervision::WindowsTask);
        let why = refusal(next.restart_daemon("second").await);
        assert!(
            why.contains("s ago") && why.contains("try again in"),
            "{why}"
        );
        assert!(!*next_shutdown.borrow());
        assert_eq!(next_restart.accepted_exit_code(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Under systemd nothing is promised until systemd itself confirms it
    /// will restart THIS process. A test process is never a unit's main
    /// process (and on a host without systemd there is nobody to ask), so
    /// the answer here is always a refusal — the fail-closed direction.
    #[tokio::test]
    async fn systemd_restart_is_refused_unless_systemd_confirms() {
        let dir = restart_dir("systemd", true);
        let unit = SystemdUnit {
            name: "meshharbord.service",
            user: false,
        };
        let (st, restart, shutdown) = restart_state(&dir, Supervision::Systemd(unit));
        let why = refusal(st.restart_daemon("apply").await);
        assert!(why.contains("meshharbord.service"), "{why}");
        assert!(!dir.join(RESTART_RECORD_FILE).exists());
        assert!(!*shutdown.borrow());
        assert_eq!(restart.accepted_exit_code(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// FR-96 P2b — a restart the daemon decides itself (its binary was
    /// replaced) goes through the verb's own gates: never an orphan, and
    /// under systemd only once systemd confirms. Nothing is recorded or
    /// armed by a refusal.
    #[tokio::test]
    async fn a_self_decided_restart_passes_the_verbs_gates() {
        let unit = SystemdUnit {
            name: "meshharbor.service",
            user: true,
        };
        for (name, supervision, needle) in [
            (
                "self-orphan",
                Supervision::None,
                "not running under a service manager",
            ),
            (
                "self-systemd",
                Supervision::Systemd(unit),
                "meshharbor.service",
            ),
        ] {
            let dir = restart_dir(name, true);
            let (_st, restart, shutdown) = restart_state(&dir, supervision);
            let why = restart
                .arm_from_within("FR-96 P2b: replaced")
                .await
                .expect_err("refused");
            assert!(why.contains(needle), "{name}: {why}");
            assert!(!dir.join(RESTART_RECORD_FILE).exists(), "{name}");
            restart.commit();
            assert!(
                !*shutdown.borrow(),
                "{name}: nothing armed, nothing shut down"
            );
            assert_eq!(restart.accepted_exit_code(), None, "{name}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The one gate it does not share: `local_restart_enabled` is the owner's
    /// switch for restarts LOCAL CLIENTS ask for, and nobody is asking. It is
    /// recorded before it is armed, and shuts down only on the commit.
    #[tokio::test]
    async fn a_self_decided_restart_ignores_the_local_clients_switch() {
        let dir = restart_dir("self-switch", false);
        let (st, restart, shutdown) = restart_state(&dir, Supervision::WindowsScm);
        // The verb itself refuses on that switch…
        let why = refusal(st.restart_daemon("apply").await);
        assert!(why.contains("local_restart_enabled = false"), "{why}");
        // …the daemon's own restart does not.
        let plan = restart
            .arm_from_within("FR-96 P2b: replaced (0.4.1 -> 0.4.2)")
            .await
            .expect("armed");
        assert_eq!(plan.exit_code, 0, "the SCM's own respawn code");
        let record = std::fs::read_to_string(dir.join(RESTART_RECORD_FILE)).unwrap();
        assert!(record.contains("FR-96 P2b: replaced"), "{record}");
        assert_eq!(restart.accepted_exit_code(), Some(0));
        assert!(!*shutdown.borrow(), "armed, not yet committed");
        restart.commit();
        assert!(
            *shutdown.borrow(),
            "the commit starts the internal shutdown"
        );
        let why = restart.arm_from_within("again").await.expect_err("once");
        assert!(why.contains("already under way"), "{why}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The loop bound is SHARED: a restart "Apply now" made binds the
    /// relaunched process's own restart too, through the one record.
    #[tokio::test]
    async fn a_self_decided_restart_shares_the_rate_limit_record() {
        let dir = restart_dir("self-ratelimit", true);
        let (st, _restart, _shutdown) = restart_state(&dir, Supervision::WindowsTask);
        assert!(matches!(
            st.restart_daemon("apply").await,
            Response::DaemonRestarting { .. }
        ));
        drop(st);
        let (_next, next_restart, next_shutdown) = restart_state(&dir, Supervision::WindowsTask);
        let why = next_restart
            .arm_from_within("FR-96 P2b: replaced")
            .await
            .expect_err("inside the window");
        assert!(
            why.contains("s ago") && why.contains("try again in"),
            "{why}"
        );
        assert!(!*next_shutdown.borrow());
        assert_eq!(next_restart.accepted_exit_code(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A daemon built without the handle (older shapes, other tests) says it
    /// cannot restart, and `status` names the answering process.
    #[tokio::test]
    async fn restart_without_a_handle_is_unavailable_and_status_names_the_pid() {
        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("nohandle"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        assert!(refusal(st.restart_daemon("x").await).contains("not available"));
        st.restart_commit(); // no handle: a no-op, not a panic
        let status = st.status();
        assert_eq!(status.pid, Some(std::process::id()));
        assert!(status.started_at_ms.is_some_and(|t| t > 0));
    }

    /// FR-92 — a supervised Mac's root daemon answers the keep-busy verbs with
    /// its GUI WORKER's state. The worker here says "running", which this
    /// process's own engine (never started in a test) cannot say: an answer
    /// from the daemon's own engine reads `on: false` and fails this. Field,
    /// 0.4.126: a root `mh keep-busy off` answered "off" from the
    /// daemon's idle engine while the worker kept moving the pointer.
    #[tokio::test]
    async fn a_supervised_macs_daemon_answers_keep_busy_from_its_worker() {
        use crate::delegate::{DelegateFrame, DelegateHost, write_frame};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let host = DelegateHost::new();
        let secret = host.mint();
        let (client, server) = tokio::io::duplex(4096);
        let (rd, wr) = tokio::io::split(server);
        let h = host.clone();
        let serving =
            tokio::spawn(async move { h.serve(&secret, Box::new(rd), Box::new(wr)).await });
        let (crd, mut cwr) = tokio::io::split(client);
        let mut lines = BufReader::new(crd).lines();
        let greeting = lines.next_line().await.unwrap().expect("attached");
        assert!(greeting.contains("\"attached\""), "got {greeting}");
        // A ping answered: the daemon's frame loop, and its queue toward the
        // worker, are up.
        cwr.write_all(b"{\"t\":\"ping\"}\n").await.unwrap();
        assert!(
            lines
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .contains("\"pong\"")
        );

        let worker = tokio::spawn(async move {
            loop {
                let line = lines.next_line().await.unwrap().expect("a question");
                if let Ok(DelegateFrame::KeepBusyAsk { id, off }) = serde_json::from_str(&line) {
                    let info = tunnel_core::localapi::KeepBusyInfo {
                        available: true,
                        on: !off,
                        phase: if off { "off" } else { "running" }.into(),
                        pattern: "wander".into(),
                        set_by: Some("Alice".into()),
                        ..Default::default()
                    };
                    let told = DelegateFrame::KeepBusyTold {
                        id,
                        info: Box::new(info),
                    };
                    write_frame(&mut cwr, &told).await.unwrap();
                    if off {
                        return (lines, cwr);
                    }
                }
            }
        });

        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("keepbusy"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_keep_busy_worker(host.clone());

        match st.keep_busy_status().await {
            Response::KeepBusy(i) => assert_eq!(
                (i.on, i.phase.as_str(), i.set_by.as_deref()),
                (true, "running", Some("Alice")),
                "the status is the worker's"
            ),
            other => panic!("expected KeepBusy, got {other:?}"),
        }
        match st.keep_busy_off().await {
            Response::KeepBusy(i) => assert_eq!(
                (i.on, i.phase.as_str()),
                (false, "off"),
                "the worker was asked to stop, and said so"
            ),
            other => panic!("expected KeepBusy, got {other:?}"),
        }

        let (lines, cwr) = tokio::time::timeout(Duration::from_secs(5), worker)
            .await
            .expect("the fake worker answered both")
            .unwrap();
        drop(cwr);
        drop(lines);
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the daemon loop ends with its channel")
            .unwrap();
    }

    /// FR-43 P3 — a single-enrollment Mac's desktop app reaches only the
    /// daemon, while the delegated session lives in the worker: `RcSessions`
    /// lists the worker's sessions too, `RcDisconnect` on one of them reaches
    /// the worker as a `Disconnect`, and a worker that detaches takes its
    /// sessions off the list. Falsified: without the relay the list is empty
    /// and the Disconnect answers `false`.
    #[tokio::test]
    async fn a_supervised_macs_daemon_lists_and_ends_its_workers_sessions() {
        use crate::delegate::{DelegateFrame, DelegateHost, write_frame};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let host = DelegateHost::new();
        let secret = host.mint();
        let (client, server) = tokio::io::duplex(4096);
        let (rd, wr) = tokio::io::split(server);
        let h = host.clone();
        let serving =
            tokio::spawn(async move { h.serve(&secret, Box::new(rd), Box::new(wr)).await });
        let (crd, mut cwr) = tokio::io::split(client);
        let mut lines = BufReader::new(crd).lines();
        assert!(
            lines
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .contains("\"attached\"")
        );

        let sid = "000000000000000000000007";
        let held = tunnel_core::localapi::RcSessionInfo {
            session_id: sid.into(),
            controller_name: "Alice".into(),
            permissions: "VIEW".into(),
            ..Default::default()
        };
        write_frame(
            &mut cwr,
            &DelegateFrame::WorkerSessions {
                sessions: vec![held.clone()],
            },
        )
        .await
        .unwrap();
        // A ping round trip orders us after the daemon handled that frame.
        cwr.write_all(b"{\"t\":\"ping\"}\n").await.unwrap();
        assert!(
            lines
                .next_line()
                .await
                .unwrap()
                .unwrap()
                .contains("\"pong\"")
        );

        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("workersessions"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_keep_busy_worker(host.clone());

        assert_eq!(
            st.rc_sessions(),
            vec![held],
            "the worker's session is listed"
        );
        assert!(st.rc_disconnect(sid), "a Disconnect on it is relayed");
        let relayed = tokio::time::timeout(Duration::from_secs(5), lines.next_line())
            .await
            .expect("the worker hears it")
            .unwrap()
            .unwrap();
        match serde_json::from_str::<DelegateFrame>(&relayed) {
            Ok(DelegateFrame::Disconnect { session_id }) => assert_eq!(session_id, sid),
            other => panic!("expected a Disconnect, got {other:?}"),
        }
        assert!(
            !st.rc_disconnect("000000000000000000000008"),
            "a session nobody holds is not ended"
        );

        drop(cwr);
        drop(lines);
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .expect("the daemon loop ends with its channel")
            .unwrap();
        assert!(
            st.rc_sessions().is_empty(),
            "a detached worker holds no sessions"
        );
    }

    /// FR-43 P3 — the daemon's own entry wins over a worker's for one session id.
    #[test]
    fn the_daemons_own_session_is_listed_once() {
        let mine = tunnel_core::localapi::RcSessionInfo {
            session_id: "000000000000000000000009".into(),
            controller_name: "daemon".into(),
            ..Default::default()
        };
        let theirs = tunnel_core::localapi::RcSessionInfo {
            controller_name: "worker".into(),
            ..mine.clone()
        };
        let other = tunnel_core::localapi::RcSessionInfo {
            session_id: "00000000000000000000000a".into(),
            ..Default::default()
        };
        assert_eq!(
            merge_sessions(vec![mine.clone()], vec![theirs, other.clone()]),
            vec![mine, other]
        );
    }

    /// FR-52 P2c — set → persist → reload → clear, against a real config file,
    /// and **the password is never on disk**.
    ///
    /// The last assertion is the one worth the test. Everything else here would
    /// still pass if `set_password` stored the plaintext beside the record, or
    /// if a future "cache the password to avoid re-deriving" optimisation landed
    /// — and a config file is exactly what gets copied into a support ticket,
    /// a backup, or a crash bundle. The gate's entire claim is that the password
    /// exists nowhere the server or a file copy can reach, so it is asserted
    /// here rather than trusted. (Falsified: leaking the plaintext into any
    /// other config field turns this red.)
    ///
    /// Only compiled with the credential stack: without it `set` is a refusal,
    /// which the wire test already covers.
    #[cfg(feature = "external-access")]
    #[tokio::test]
    async fn an_external_password_persists_and_never_lands_in_the_config_file() {
        // Built, not written — a scanner cannot tell a KDF input in a test from
        // a leaked credential, and it is right to stop the ones it sees.
        let password = format!("fr52-{}-not-a-credential-p2c", "roundtrip");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        crate::config::save(&path, &crate::config::test_fixture()).unwrap();

        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "dev".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("extpw"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        // Nothing set yet.
        match st.external_password_status().await {
            Response::ExternalPassword(s) => {
                assert!(s.supported);
                assert!(!s.password_set);
                assert!(!s.enabled, "gate 3 is off by default");
            }
            other => panic!("expected ExternalPassword, got {other:?}"),
        }

        // A refused password must not touch the file — the same discipline
        // `set_device_name` has, and the reason the floor lives in the daemon.
        assert!(matches!(
            st.external_password_set(&Secret("short".into())).await,
            Response::Error { .. }
        ));
        assert!(
            crate::config::load(&path)
                .unwrap()
                .external_access_setup
                .is_none()
        );

        // Set it.
        match st.external_password_set(&Secret(password.clone())).await {
            Response::ExternalPassword(s) => assert!(s.password_set),
            other => panic!("expected ExternalPassword, got {other:?}"),
        }

        // It survives a reload — the daemon reads this file, not a snapshot.
        let stored = crate::config::load(&path).unwrap();
        let cred = crate::external_access::Credential {
            setup: stored.external_access_setup.clone().expect("setup"),
            verifier: stored.external_access_verifier.clone().expect("verifier"),
        };
        crate::external_access::parse(&cred).expect("the stored record must be readable back");
        assert!(
            !stored.external_access_enabled,
            "setting a password must not open gate 3"
        );

        // ⚠️ The plaintext is nowhere in the file. Checked against the RAW bytes,
        // not the parsed struct: a leak would most plausibly arrive as a new
        // field nobody thought to look at.
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains(&password),
            "the password reached the config file on disk"
        );

        // Clear drops BOTH halves.
        match st.external_password_clear().await {
            Response::ExternalPassword(s) => assert!(!s.password_set),
            other => panic!("expected ExternalPassword, got {other:?}"),
        }
        let cleared = crate::config::load(&path).unwrap();
        assert!(cleared.external_access_setup.is_none(), "setup cleared");
        assert!(
            cleared.external_access_verifier.is_none(),
            "a surviving setup would be silently reused by the next set, reviving the OPAQUE \
             identity of a credential the operator believed destroyed"
        );
    }

    /// FR-52 — a half-written record reports NOT set, and gate 4 never reports
    /// gate 3.
    ///
    /// The half-written case is not hypothetical bookkeeping: it is what a
    /// hand-edited config, a partial merge or a future writer that forgets one
    /// field produces. Reporting it as "set" would tell an operator the device
    /// is ready, and the failure would surface as an unexplained refusal at the
    /// moment someone outside the org is waiting on the phone.
    ///
    /// The last assertion is the one that would catch a "helpful" change: a set
    /// that also flipped `external_access_enabled` would admit outsiders at the
    /// instant the owner was still preparing to.
    #[test]
    fn a_half_written_password_record_reports_not_set() {
        let mut cfg = crate::config::test_fixture();
        assert!(!external_password_state(&cfg).password_set, "neither half");

        cfg.external_access_setup = Some("setup".into());
        assert!(
            !external_password_state(&cfg).password_set,
            "a setup without a verifier authenticates nobody"
        );

        cfg.external_access_setup = None;
        cfg.external_access_verifier = Some("verifier".into());
        assert!(
            !external_password_state(&cfg).password_set,
            "a verifier without its setup cannot be read back"
        );

        cfg.external_access_setup = Some("setup".into());
        let state = external_password_state(&cfg);
        assert!(state.password_set, "both halves");
        assert!(
            !state.enabled,
            "gate 4 must not report gate 3 — a stored password opens nothing on its own"
        );
    }

    #[test]
    fn rtt_prober_skips_dormant_peers_and_suppresses_when_on_demand_enabled() {
        use tunnel_core::localapi::PeerCarrierDebug;

        let mut v = view();
        let mut p2 = v.peers[0].clone();
        p2.node_id = "p2".into();
        p2.overlay_ip = Some("100.64.0.3".into());
        v.peers.push(p2);
        v.peers[0].debug = Some(PeerCarrierDebug {
            tier: "srflx".into(),
            path: None,
            initiated: true,
            hs_done: true,
            local: None,
            dst: None,
            tx: 2,
            rx: 2,
            last_rx_age_s: 0,
            relay_kind: None,
            rx_denied: 0,
            rx_denied_noroute: 0,
            rx_would_deny: 0,
        });
        v.peers[1].debug = Some(PeerCarrierDebug {
            tier: "relay".into(),
            path: None,
            initiated: false,
            hs_done: false,
            local: None,
            dst: None,
            tx: 0,
            rx: 0,
            last_rx_age_s: 0,
            relay_kind: Some("derp".into()),
            rx_denied: 0,
            rx_denied_noroute: 0,
            rx_would_deny: 0,
        });

        let normal_targets = rtt_prober_targets(&v, false);
        assert_eq!(
            normal_targets.len(),
            2,
            "when on-demand is disabled (default), all Direct/Relay peers (including hs_done=false) are probed"
        );
        assert_eq!(normal_targets[0].0, "n2");
        assert_eq!(normal_targets[1].0, "p2");

        let on_demand_targets = rtt_prober_targets(&v, true);
        assert!(
            on_demand_targets.is_empty(),
            "when B6 on-demand is enabled, background 15s ICMP RTT prober must not wake dormant peers or reset idle timers"
        );
    }

    #[tokio::test]
    async fn overlay_fallback_status_surfaces_effective_mode_and_socks5_port() {
        let tenant = "tenant-f1-status";
        let agent = "agent-f1-status";
        let org_key = crate::config::AgentConfig::runtime_org_key(tenant, agent);
        let connected = Arc::new(AtomicBool::new(true));
        let (_tx, rx) = watch::channel(OverlayView::default());
        let reg: OrgStatusRegistry = Arc::new(Mutex::new(vec![OrgRuntime {
            label: "primary".into(),
            server_url: "https://example.invalid".into(),
            tenant_id: tenant.into(),
            agent_id: agent.into(),
            primary: true,
            enabled: true,
            connected: connected.clone(),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            overlay_mode: "tun",
            token: crate::token_slot::TokenSlot::new("tok"),
            live_netmap_applied: Arc::new(AtomicBool::new(false)),
        }]));
        let state = DaemonState::new(
            agent.into(),
            "surface".into(),
            DaemonMode::Service,
            Some(tenant.into()),
            connected,
            rx,
            consent_broker("f1-status"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("0.1.0".into()),
            empty_rtt_cache(),
        )
        .with_orgs(reg);

        crate::overlay_supervision::record_overlay_running(
            &org_key,
            "shape-1",
            "netstack",
            Some(51080),
            true,
        );
        let st = state.status();
        assert_eq!(st.overlay_socks5_port, Some(51080));
        assert_eq!(st.orgs[0].overlay_mode, "netstack");

        crate::overlay_supervision::record_overlay_failure(
            &org_key,
            "shape-1",
            "Wintun driver missing".into(),
            Instant::now(),
        );
        let st_err = state.status();
        assert_eq!(
            st_err.orgs[0].overlay_mode,
            "error (attempt 1, backoff 30s: Wintun driver missing)"
        );

        crate::overlay_supervision::clear_org_state(&org_key);
    }

    #[tokio::test]
    async fn daemon_state_companion_hello_and_bye_drive_status_companion_version() {
        let (_tx, rx) = watch::channel(view());
        let st = DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("companion-ver"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        );
        // Clean baseline.
        let _ = st.companion_bye(None);
        assert_eq!(st.status().companion_version, None);

        assert!(st.companion_hello("0.4.214", Some(4242)));
        assert_eq!(st.status().companion_version.as_deref(), Some("0.4.214"));

        // Mismatched PID bye must not clear live companion.
        assert!(!st.companion_bye(Some(9999)));
        assert_eq!(st.status().companion_version.as_deref(), Some("0.4.214"));

        // Matching PID bye clears live companion back to None.
        assert!(st.companion_bye(Some(4242)));
        assert_eq!(st.status().companion_version, None);
    }

    /// Regression test for the Windows watchdog-of-watchdog (`code=2`) stall:
    /// `DaemonState::status()` previously evaluated `self.overlay.borrow()`
    /// eleven times directly inside a single `NodeStatus { ... }` struct
    /// literal. Because Rust keeps field-expression temporaries alive until the
    /// whole struct literal finishes, `tokio::sync::watch` (backed by
    /// writer-preferring non-reentrant `parking_lot::RwLock`) self-deadlocked
    /// as soon as `OverlayRuntime` called `send_modify`/`send_replace` between
    /// two `.borrow()` fields.
    #[test]
    fn status_does_not_deadlock_under_concurrent_overlay_updates() {
        let mut initial = view();
        initial.self_ip = Some("100.64.0.1".into());
        initial.derp_inbound_drops = Some((0, 0));
        let (tx, rx) = watch::channel(initial);
        let state = Arc::new(DaemonState::new(
            "aid".into(),
            "host".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(true)),
            rx,
            consent_broker("status-borrow-deadlock"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        ));

        let stop = Arc::new(AtomicBool::new(false));
        let reader_done = Arc::new(AtomicBool::new(false));
        let inconsistent = Arc::new(AtomicBool::new(false));

        let writer_stop = stop.clone();
        let writer = std::thread::spawn(move || {
            let mut gen_id: u64 = 0;
            while !writer_stop.load(Ordering::Relaxed) {
                gen_id = gen_id.wrapping_add(1);
                tx.send_modify(|v| {
                    v.self_ip = Some(format!("100.64.0.{}", gen_id % 200));
                    v.derp_inbound_drops = Some((gen_id % 200, gen_id % 200));
                });
                std::hint::spin_loop();
            }
        });

        let reader_state = state.clone();
        let reader_done_flag = reader_done.clone();
        let reader_inconsistent = inconsistent.clone();
        let _reader = std::thread::spawn(move || {
            for _ in 0..2_000 {
                let st = reader_state.status();
                if let (Some(ip), Some((drops, _))) =
                    (st.overlay_ip.as_deref(), st.derp_inbound_drops)
                    && ip != format!("100.64.0.{drops}")
                {
                    reader_inconsistent.store(true, Ordering::Relaxed);
                }
            }
            reader_done_flag.store(true, Ordering::Release);
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while !reader_done.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        stop.store(true, Ordering::Relaxed);
        let finished = reader_done.load(Ordering::Acquire);
        assert!(
            finished,
            "DaemonState::status() deadlocked against concurrent watch::Sender::send_modify"
        );
        let _ = writer.join();
        assert!(
            !inconsistent.load(Ordering::Relaxed),
            "DaemonState::status() observed a torn OverlayView across fields"
        );
    }

    /// Regression test for the multi-org AB-BA mutex lock inversion:
    /// `DaemonState::peers()` locked `org_views` then `orgs`, while
    /// `DaemonState::access_ready()` locked `orgs` then `org_views`.
    #[test]
    fn peers_and_access_ready_do_not_deadlock_across_orgs() {
        let (_primary_tx, primary_rx) = watch::channel(view());
        let (_sec_tx, sec_rx) = watch::channel(view());
        let reg: OrgStatusRegistry = Arc::new(Mutex::new(vec![
            OrgRuntime {
                label: "primary".into(),
                server_url: "https://primary.invalid".into(),
                tenant_id: "t1".into(),
                agent_id: "a1".into(),
                primary: true,
                enabled: true,
                connected: Arc::new(AtomicBool::new(true)),
                terminal_error: Arc::new(Mutex::new(None)),
                updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                overlay_mode: "netstack",
                token: crate::token_slot::TokenSlot::new("tok1"),
                live_netmap_applied: Arc::new(AtomicBool::new(true)),
            },
            OrgRuntime {
                label: "org-b".into(),
                server_url: "https://org-b.invalid".into(),
                tenant_id: "t2".into(),
                agent_id: "a2".into(),
                primary: false,
                enabled: true,
                connected: Arc::new(AtomicBool::new(true)),
                terminal_error: Arc::new(Mutex::new(None)),
                updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                overlay_mode: "netstack",
                token: crate::token_slot::TokenSlot::new("tok2"),
                live_netmap_applied: Arc::new(AtomicBool::new(true)),
            },
        ]));
        let org_views: OrgViewRegistry = Arc::new(Mutex::new(vec![("org-b".into(), sec_rx)]));
        let state = Arc::new(
            DaemonState::new(
                "a1".into(),
                "host".into(),
                DaemonMode::Service,
                Some("t1".into()),
                Arc::new(AtomicBool::new(true)),
                primary_rx,
                consent_broker("multi-org-abba"),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                empty_rtt_cache(),
            )
            .with_orgs(reg)
            .with_org_views(org_views),
        );

        let done_a = Arc::new(AtomicBool::new(false));
        let done_b = Arc::new(AtomicBool::new(false));

        let st_a = state.clone();
        let flag_a = done_a.clone();
        let _ta = std::thread::spawn(move || {
            for _ in 0..1_000 {
                let _ = st_a.peers();
            }
            flag_a.store(true, Ordering::Release);
        });

        let st_b = state.clone();
        let flag_b = done_b.clone();
        let _tb = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            for _ in 0..1_000 {
                let _ = rt.block_on(st_b.access_ready("a2"));
            }
            flag_b.store(true, Ordering::Release);
        });

        let deadline = Instant::now() + Duration::from_secs(3);
        while !(done_a.load(Ordering::Acquire) && done_b.load(Ordering::Acquire))
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            done_a.load(Ordering::Acquire) && done_b.load(Ordering::Acquire),
            "concurrent peers() and access_ready() deadlocked on org_views/orgs lock order"
        );
    }

    #[tokio::test]
    async fn temporary_enrollments_hide_inviter_peers_devices_mesh_and_gpus() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut cfg = crate::config::test_fixture();
        cfg.agent_id = "aid-personal".into();
        cfg.tenant_id = "tid-same".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        // Mark secondary enrollment "aid-invite" as temporary in temporary.json.
        device_invite::write_marker_for(
            &cfg_path,
            "aid-invite",
            false,
            Some(&TemporaryInfo {
                access_until_ms: 1_900_000_000_000,
                inviter: "Prof".into(),
                org: "Lab".into(),
                grants: vec![GrantInfo {
                    invite_id: "0123456789abcdef01234567".into(),
                    inviter: "Prof".into(),
                    org: "Lab".into(),
                    access_until_ms: 1_900_000_000_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();

        let mk_peer = |node_id: &str, name: &str, ip: &str| PeerInfo {
            node_id: node_id.into(),
            name: name.into(),
            org: String::new(),
            overlay_ip: Some(ip.into()),
            overlay_ip6: None,
            online: true,
            connection: ConnectionType::Direct,
            upgrading: false,
            stalled: false,
            rtt_ms: None,
            last_seen_ms: None,
            agent_id: None,
            relay_local: None,
            relay_dst: None,
            relay_kind: None,
            relay_transport: None,
            relay_server: None,
            why: None,
            probes: Vec::new(),
            debug: None,
        };
        let primary_view = OverlayView {
            self_ip: Some("100.64.0.10".into()),
            peers: vec![mk_peer("n-own", "own-box", "100.64.0.11")],
            ..Default::default()
        };
        let invite_view = OverlayView {
            self_ip: Some("100.64.9.10".into()),
            peers: vec![mk_peer("n-inviter", "inviter-secret-gpu", "100.64.9.99")],
            ..Default::default()
        };
        let (_ptx, prx) = watch::channel(primary_view);
        let (_itx, irx) = watch::channel(invite_view);
        let orgs: OrgStatusRegistry = Arc::new(Mutex::new(vec![
            OrgRuntime {
                label: "primary".into(),
                server_url: "https://example.invalid".into(),
                tenant_id: "tid-same".into(),
                agent_id: "aid-personal".into(),
                primary: true,
                enabled: true,
                connected: Arc::new(AtomicBool::new(true)),
                terminal_error: Arc::new(Mutex::new(None)),
                updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                overlay_mode: "tun",
                token: crate::token_slot::TokenSlot::new("tok-p"),
                live_netmap_applied: Arc::new(AtomicBool::new(true)),
            },
            OrgRuntime {
                label: "invite-lab".into(),
                server_url: "https://example.invalid".into(),
                tenant_id: "tid-same".into(),
                agent_id: "aid-invite".into(),
                primary: false,
                enabled: true,
                connected: Arc::new(AtomicBool::new(true)),
                terminal_error: Arc::new(Mutex::new(None)),
                updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                overlay_mode: "netstack",
                token: crate::token_slot::TokenSlot::new("tok-i"),
                live_netmap_applied: Arc::new(AtomicBool::new(true)),
            },
        ]));
        let org_views: OrgViewRegistry = Arc::new(Mutex::new(vec![("invite-lab".into(), irx)]));
        let state = DaemonState::new(
            "aid-personal".into(),
            "my-laptop".into(),
            DaemonMode::Service,
            Some("tid-same".into()),
            Arc::new(AtomicBool::new(true)),
            prx,
            consent_broker("temp-hide"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("0.1.0".into()),
            empty_rtt_cache(),
        )
        .with_orgs(orgs)
        .with_org_views(org_views)
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        // 1. status() stamps `temporary` accurately.
        let st = state.status();
        assert_eq!(st.personal_enrolled, Some(true));
        assert!(!st.orgs[0].temporary);
        assert!(st.orgs[1].temporary);

        // 2. peers() keeps personal primary peers and omits temporary secondary peers.
        let peers = state.peers();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].name, "own-box");

        // 3. Temporary org devices/mesh/gpu_fleet/gpu_users/offline fallback never expose inviter nodes.
        let dev_resp = state
            .devices(
                "invite-lab",
                &tunnel_core::localapi::DevicesQuery::default(),
            )
            .await;
        match dev_resp {
            Response::Devices(page) => {
                assert!(page.items.iter().all(|r| r.is_self));
                assert!(!page.items.iter().any(|r| r.name == "inviter-secret-gpu"));
            }
            other => panic!("expected Devices, got {other:?}"),
        }
        let offline = state
            .synthesize_offline_devices_page(
                "invite-lab",
                &tunnel_core::localapi::DevicesQuery::default(),
            )
            .await
            .unwrap();
        assert!(offline.items.iter().all(|r| r.is_self));
        assert!(matches!(
            state.mesh("invite-lab").await,
            Response::Mesh(m) if !m.enabled && m.nodes.is_empty()
        ));
        assert!(matches!(
            state.gpu_fleet("invite-lab", false, 0, &[], None).await,
            Response::GpuFleet(p) if p.hosts.is_empty()
        ));
        assert!(matches!(
            state.gpu_users("invite-lab", "24h").await,
            Response::GpuUsers(p) if p.users.is_empty()
        ));

        // 4. InvitationsList returns own_account=true and the active grant.
        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert!(info.own_account);
                assert_eq!(info.grants.len(), 1);
                assert_eq!(info.grants[0].agent_id, "aid-invite");
                assert_eq!(info.grants[0].invite_id, "0123456789abcdef01234567");
            }
            other => panic!("expected Invitations, got {other:?}"),
        }

        // 5. When primary ITSELF is temporary, peers() returns empty.
        device_invite::write_marker_for(
            &cfg_path,
            "aid-personal",
            true,
            Some(&TemporaryInfo {
                access_until_ms: 1_900_000_000_000,
                inviter: "Boss".into(),
                org: "Org".into(),
                grants: vec![],
            }),
        )
        .unwrap();
        assert!(state.peers().is_empty());
        assert!(state.status().orgs[0].temporary);
    }

    #[tokio::test]
    async fn join_invite_rejects_invalid_server_urls_and_device_names_before_network() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let features = meshharbor_remote_control::models::DeviceAccessFeatures::all();

        for bad_server in [
            "http://evil.example",
            "https://user:pass@host",
            "https://host/path?x=1",
            "https://host#frag",
            "ftp://host",
            "https://host\n",
        ] {
            let err = join_invite_at_config(
                &cfg_path,
                None,
                "1234-5678",
                Some("valid-box"),
                features,
                Some(bad_server),
                false,
            )
            .await
            .expect_err("invalid server URL must be rejected");
            let msg = format!("{err:#}");
            assert!(
                !msg.contains("could not reach"),
                "server {bad_server:?} attempted a network call: {msg}"
            );
        }

        let overlong = "a".repeat(129);
        for bad_name in ["bad\0name", "bad\nname", overlong.as_str()] {
            let err = join_invite_at_config(
                &cfg_path,
                None,
                "1234-5678",
                Some(bad_name),
                features,
                Some("https://meshharbor.example"),
                false,
            )
            .await
            .expect_err("invalid device_name must be rejected");
            let msg = format!("{err:#}");
            assert!(
                !msg.contains("could not reach"),
                "device_name {bad_name:?} attempted a network call: {msg}"
            );
        }
    }

    #[tokio::test]
    async fn leave_invite_concurrent_fatal_goodbye_does_not_sign_out_personal_enrollment() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let invite_id = "0123456789abcdef01234567";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-personal".into();
        cfg.agent_id = "aid-personal".into();
        cfg.agent_token = "tok-personal".into();
        cfg.orgs.push(crate::config::OrgEntry {
            label: "invite-lab".into(),
            server_url: server_url.clone(),
            ws_url: None,
            agent_token: "tok-invite".into(),
            agent_id: "aid-invite".into(),
            tenant_id: "tid-invite".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(1085),
            machine_id: Some("mid-invite".into()),
        });
        crate::config::save(&cfg_path, &cfg).unwrap();

        let temp_info = TemporaryInfo {
            access_until_ms: 1_900_000_000_000,
            inviter: "Prof".into(),
            org: "Lab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Prof".into(),
                org: "Lab".into(),
                access_until_ms: 1_900_000_000_000,
                features: None,
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-invite", false, Some(&temp_info)).unwrap();

        let cfg_path_for_srv = cfg_path.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let is_invite_tok = req.contains("Bearer tok-invite");
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    if is_invite_tok {
                        (
                            "200 OK",
                            format!(
                                r#"{{"temporary":true,"access_until_ms":1900000000000,"inviter":"Prof","org":"Lab","grants":[{{"invite_id":"{invite_id}","inviter":"Prof","org":"Lab","access_until_ms":1900000000000}}]}}"#
                            ),
                        )
                    } else {
                        ("200 OK", r#"{"temporary":false}"#.to_string())
                    }
                } else if first_line
                    .starts_with(&format!("POST /api/agent/self/temporary/{invite_id}/leave"))
                {
                    // Simulate a concurrent FatalGoodbye removing `aid-invite`
                    // from config.toml while the leave HTTP call is in flight!
                    let _ = device_invite::end_enrollment_locally(&cfg_path_for_srv, "aid-invite");
                    ("200 OK", r#"{"device_removed":true}"#.to_string())
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let outcome = leave_invite_at_config(&cfg_path, Some(&lock), Some(invite_id), false)
            .await
            .unwrap();
        server_task.abort();

        assert_eq!(outcome.left, 1);
        assert!(outcome.ended_any_enrollment);
        assert!(
            !outcome.signed_out,
            "concurrent FatalGoodbye removal of an invite must NOT sign out coexisting personal enrollment"
        );
        assert!(
            cfg_path.exists(),
            "personal enrollment config.toml must still exist"
        );
        let after = crate::config::load(&cfg_path).unwrap();
        assert_eq!(after.agent_id, "aid-personal");
        assert!(after.orgs.is_empty());
    }

    #[tokio::test]
    async fn standby_status_reports_disconnected_not_personal_enrolled_and_empty_orgs() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut cfg = crate::config::test_fixture();
        cfg.machine_name = "standby-box".into();
        cfg.clear_for_standby();
        crate::config::save_without_prev(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            String::new(),
            cfg.machine_name.clone(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(false)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path, Arc::new(tokio::sync::Mutex::new(())));

        let st = state.status();
        assert!(!st.connected);
        assert_eq!(st.personal_enrolled, Some(false));
        assert!(st.node_id.is_empty());
        assert!(st.tenant_id.is_none());
        assert!(st.orgs.is_empty());
        assert_eq!(st.name, "standby-box");

        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert!(!info.own_account);
                assert!(info.grants.is_empty());
            }
            other => panic!("expected Invitations, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn guest_status_reports_is_guest_true_connected_and_not_personal_enrolled() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let mut cfg = crate::config::test_fixture();
        cfg.machine_name = "guest-host".into();
        cfg.agent_id = "682300000000000000000091".into();
        cfg.tenant_id = "6823000000000000000000aa".into();
        cfg.agent_token = "guest-tok-live".into();
        cfg.guest_enrollment = true;
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_startup_config_generation(cfg.primary_config_generation())
        .with_config_persist(cfg_path, Arc::new(tokio::sync::Mutex::new(())))
        .with_guest_enrollment(cfg.is_guest_only());

        let st = state.status();
        assert!(st.is_guest);
        assert!(st.connected);
        assert_eq!(st.personal_enrolled, Some(false));
        assert_eq!(st.node_id, cfg.agent_id);

        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert!(
                    !info.own_account,
                    "guest enrollment must not report own_account=true"
                );
                assert!(info.grants.is_empty());
            }
            other => panic!("expected Invitations, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn fallback_devices_pages_populate_is_guest_and_filter_by_access() {
        use meshharbor_node_core::device_invite::{self, TemporaryInfo};
        use tunnel_core::localapi::{DeviceInviteWindow, DeviceRowLite, DevicesQuery};

        let dir = tempfile::tempdir().unwrap();
        let guest_cfg_path = dir.path().join("guest-config.toml");
        let mut guest_cfg = crate::config::test_fixture();
        guest_cfg.machine_name = "guest-fallback-host".into();
        guest_cfg.agent_id = "682300000000000000000095".into();
        guest_cfg.tenant_id = "6823000000000000000000ab".into();
        guest_cfg.agent_token = "guest-tok-fallback".into();
        guest_cfg.guest_enrollment = true;
        crate::config::save(&guest_cfg_path, &guest_cfg).unwrap();

        let (_guest_tx, guest_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.9.5".into()),
            ..Default::default()
        });
        let guest_state = DaemonState::new(
            guest_cfg.agent_id.clone(),
            guest_cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(guest_cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            guest_rx,
            consent_broker("guest-fallback"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(guest_cfg_path, Arc::new(tokio::sync::Mutex::new(())))
        .with_guest_enrollment(guest_cfg.is_guest_only());

        // 1. temporary_devices_page on a Guest device:
        //    - access=None keeps the self row with is_guest=true
        //    - access=guest / owned / invited / ephemeral all return 0 items
        let guest_default = guest_state.temporary_devices_page("", &DevicesQuery::default());
        assert_eq!(guest_default.total, 1);
        assert_eq!(guest_default.items.len(), 1);
        assert!(guest_default.items[0].is_self);
        assert!(guest_default.items[0].is_guest);

        for filter in ["guest", "owned", "invited", "ephemeral"] {
            let filtered = guest_state.temporary_devices_page(
                "",
                &DevicesQuery {
                    access: Some(filter.into()),
                    ..Default::default()
                },
            );
            assert_eq!(
                filtered.total, 0,
                "guest temporary_devices_page must return 0 for access={filter}"
            );
            assert!(filtered.items.is_empty());
        }

        // 2. temporary_devices_page on a temporary-invited (non-Guest) device:
        //    - access=None and access=invited keep self (with is_guest=false)
        //    - access=guest and access=owned return 0 items
        let inv_cfg_path = dir.path().join("invite-config.toml");
        let mut inv_cfg = crate::config::test_fixture();
        inv_cfg.machine_name = "invited-host".into();
        inv_cfg.agent_id = "682300000000000000000096".into();
        inv_cfg.tenant_id = "6823000000000000000000ac".into();
        inv_cfg.agent_token = "inv-tok".into();
        crate::config::save(&inv_cfg_path, &inv_cfg).unwrap();
        device_invite::write_marker_for(
            &inv_cfg_path,
            &inv_cfg.agent_id,
            true,
            Some(&TemporaryInfo {
                access_until_ms: 1_900_000_000_000,
                inviter: "Admin".into(),
                org: "Lab".into(),
                grants: vec![],
            }),
        )
        .unwrap();
        let (_inv_tx, inv_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.9.6".into()),
            ..Default::default()
        });
        let inv_state = DaemonState::new(
            inv_cfg.agent_id.clone(),
            inv_cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(inv_cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            inv_rx,
            consent_broker("inv-fallback"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(inv_cfg_path, Arc::new(tokio::sync::Mutex::new(())));

        let inv_default = inv_state.temporary_devices_page("", &DevicesQuery::default());
        assert_eq!(inv_default.total, 1);
        assert!(!inv_default.items[0].is_guest);
        let inv_invited = inv_state.temporary_devices_page(
            "",
            &DevicesQuery {
                access: Some("invited".into()),
                ..Default::default()
            },
        );
        assert_eq!(inv_invited.total, 1);
        assert!(!inv_invited.items[0].is_guest);
        for filter in ["guest", "owned"] {
            let empty = inv_state.temporary_devices_page(
                "",
                &DevicesQuery {
                    access: Some(filter.into()),
                    ..Default::default()
                },
            );
            assert_eq!(
                empty.total, 0,
                "invited temporary_devices_page must return 0 for access={filter}"
            );
        }

        // 3. synthesize_offline_devices_page on a normal owned device:
        //    - access=None and access=owned return self + direct peer (is_guest=false)
        //    - access=guest / invited / ephemeral return 0 items (no owned leakage)
        let owned_cfg_path = dir.path().join("owned-config.toml");
        let mut owned_cfg = crate::config::test_fixture();
        owned_cfg.machine_name = "owned-laptop".into();
        owned_cfg.agent_id = "682300000000000000000097".into();
        owned_cfg.tenant_id = "6823000000000000000000ad".into();
        owned_cfg.agent_token = "owned-tok".into();
        crate::config::save(&owned_cfg_path, &owned_cfg).unwrap();
        let (_own_tx, own_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.9.7".into()),
            peers: vec![PeerInfo {
                node_id: "node-peer-1".into(),
                name: "peer-box".into(),
                org: String::new(),
                overlay_ip: Some("100.64.9.8".into()),
                overlay_ip6: None,
                online: true,
                connection: ConnectionType::Direct,
                upgrading: false,
                stalled: false,
                rtt_ms: Some(5),
                last_seen_ms: None,
                agent_id: Some("682300000000000000000098".into()),
                relay_local: None,
                relay_dst: None,
                relay_kind: None,
                relay_transport: None,
                relay_server: None,
                why: None,
                probes: Vec::new(),
                debug: None,
            }],
            ..Default::default()
        });
        let owned_state = DaemonState::new(
            owned_cfg.agent_id.clone(),
            owned_cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(owned_cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(false)),
            own_rx,
            consent_broker("owned-offline"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(owned_cfg_path, Arc::new(tokio::sync::Mutex::new(())));

        let off_default = owned_state
            .synthesize_offline_devices_page("", &DevicesQuery::default())
            .await
            .unwrap();
        assert_eq!(off_default.total, 2);
        assert!(off_default.items.iter().all(|r| !r.is_guest));

        let off_guest = owned_state
            .synthesize_offline_devices_page(
                "",
                &DevicesQuery {
                    access: Some("guest".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(off_guest.total, 0);
        assert!(off_guest.items.is_empty());

        let off_owned = owned_state
            .synthesize_offline_devices_page(
                "",
                &DevicesQuery {
                    access: Some("owned".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(off_owned.total, 2);

        // 4. synthesize_offline_devices_page on a Guest device stamps is_guest=true
        //    on its self row and matches access=None and access=guest while excluding owned.
        let guest_off_default = guest_state
            .synthesize_offline_devices_page("", &DevicesQuery::default())
            .await
            .unwrap();
        assert_eq!(guest_off_default.total, 1);
        assert!(guest_off_default.items[0].is_self);
        assert!(guest_off_default.items[0].is_guest);

        let guest_off_guest = guest_state
            .synthesize_offline_devices_page(
                "",
                &DevicesQuery {
                    access: Some("guest".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(guest_off_guest.total, 1);
        assert!(guest_off_guest.items[0].is_guest);

        let guest_off_owned = guest_state
            .synthesize_offline_devices_page(
                "",
                &DevicesQuery {
                    access: Some("owned".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(guest_off_owned.total, 0);

        // 5. Scheme A invariant: offline_row_matches_access excludes non-self Guest rows
        //    under access=None, includes them only under access=guest, and separates
        //    owned / invited / ephemeral cleanly.
        let owned_row = DeviceRowLite {
            name: "owned".into(),
            ..Default::default()
        };
        let self_guest_row = DeviceRowLite {
            name: "self-guest".into(),
            is_self: true,
            is_guest: true,
            ..Default::default()
        };
        let peer_guest_row = DeviceRowLite {
            name: "peer-guest".into(),
            is_self: false,
            is_guest: true,
            ..Default::default()
        };
        let invited_row = DeviceRowLite {
            name: "invited".into(),
            invite: Some(DeviceInviteWindow {
                joined_at: "2026-01-01T00:00:00Z".into(),
                access_until: "2026-02-01T00:00:00Z".into(),
            }),
            ..Default::default()
        };
        let ephemeral_row = DeviceRowLite {
            name: "ephemeral".into(),
            ephemeral: true,
            ..Default::default()
        };

        assert!(DaemonState::offline_row_matches_access(&owned_row, None));
        assert!(DaemonState::offline_row_matches_access(
            &self_guest_row,
            None
        ));
        assert!(!DaemonState::offline_row_matches_access(
            &peer_guest_row,
            None
        ));
        assert!(DaemonState::offline_row_matches_access(
            &peer_guest_row,
            Some("guest")
        ));
        assert!(!DaemonState::offline_row_matches_access(
            &owned_row,
            Some("guest")
        ));
        assert!(DaemonState::offline_row_matches_access(
            &owned_row,
            Some("owned")
        ));
        assert!(!DaemonState::offline_row_matches_access(
            &peer_guest_row,
            Some("owned")
        ));
        assert!(!DaemonState::offline_row_matches_access(
            &invited_row,
            Some("owned")
        ));
        assert!(!DaemonState::offline_row_matches_access(
            &ephemeral_row,
            Some("owned")
        ));
        assert!(DaemonState::offline_row_matches_access(
            &invited_row,
            Some("invited")
        ));
        assert!(DaemonState::offline_row_matches_access(
            &ephemeral_row,
            Some("ephemeral")
        ));
    }

    #[tokio::test]
    async fn join_invite_at_config_from_guest_only_replaces_guest_primary() {
        use meshharbor_node_core::device_invite;
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let mut guest = crate::config::test_fixture();
        guest.server_url = server_url.clone();
        guest.tenant_id = "tid-guest-auto".into();
        guest.agent_id = "aid-guest-auto".into();
        guest.agent_token = "tok-guest-auto".into();
        guest.machine_name = "guest-box".into();
        guest.allow_plaintext_server = true;
        guest.guest_enrollment = true;
        guest.ssh_enabled = true;
        crate::config::save(&cfg_path, &guest).unwrap();

        let unenroll_auth = Arc::new(Mutex::new(None::<String>));
        let unenroll_auth_srv = unenroll_auth.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..5 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) =
                    if first_line.starts_with("POST /api/native/device-invite/preview") {
                        (
                            "200 OK",
                            r#"{"inviter":"Alice","org":"Acme","tenant_id":"tid-invite","access_until_ms":9999999999999,"features_supported":true}"#
                                .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/native/device-invite/redeem") {
                        (
                            "200 OK",
                            r#"{"invite_id":"abcdef0123456789abcdef02","device_proof":"proof-1","enrollment_token":"enroll-tok-inv","tenant_id":"tid-invite","inviter":"Alice","org":"Acme","access_until_ms":9999999999999,"attached":false,"features":{"desktop_view":true,"desktop_control":false,"clipboard":false,"files":false,"ssh":false,"exec":false,"network":false},"features_revision":1}"#
                                .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/agent/enroll") {
                        (
                            "200 OK",
                            r#"{"agent_id":"aid-invite-new","tenant_id":"tid-invite","agent_token":"tok-invite-new","ephemeral":false,"personal_device":false}"#
                                .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/agent/self/unenroll") {
                        let auth = req
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("authorization")
                                    .then(|| v.trim().to_string())
                            });
                        *unenroll_auth_srv.lock().unwrap() = auth;
                        ("200 OK", r#"{"ok":true}"#.to_string())
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let selected = DeviceAccessFeatures {
            desktop_view: true,
            desktop_control: false,
            clipboard: false,
            files: false,
            ssh: false,
            exec: false,
            network: false,
        };
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let outcome = join_invite_at_config(
            &cfg_path,
            Some(&lock),
            "1234-5678",
            None,
            selected,
            Some(&server_url),
            true,
        )
        .await
        .unwrap();
        server_task.abort();

        assert_eq!(
            unenroll_auth.lock().unwrap().as_deref(),
            Some("Bearer tok-guest-auto"),
            "Guest -> Invite transition must call /api/agent/self/unenroll with the prior Guest token"
        );

        assert!(outcome.fresh_primary);
        assert!(outcome.needs_restart);
        assert_eq!(outcome.agent_id, "aid-invite-new");

        let after = crate::config::load(&cfg_path).unwrap();
        assert!(!after.guest_enrollment);
        assert!(!after.guest_revoked);
        assert_eq!(after.agent_id, "aid-invite-new");
        assert_eq!(after.tenant_id, "tid-invite");
        assert!(
            after.orgs.is_empty(),
            "invitation join on Guest must replace Guest primary cleanly"
        );
        assert!(
            !after.ssh_enabled,
            "invitation features must override Guest's ssh_enabled=true"
        );
        assert!(after.overlay_enabled);
        let markers = device_invite::read_markers(&cfg_path);
        assert!(markers.contains_key("aid-invite-new"));
    }

    #[tokio::test]
    async fn sign_out_personal_c_to_a_enters_standby_removes_prev_and_is_idempotent() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://unreachable.invalid".into();
        cfg.tenant_id = "tid-personal".into();
        cfg.agent_id = "aid-personal".into();
        cfg.agent_token = "tok-personal".into();
        cfg.machine_name = "my-laptop".into();
        cfg.machine_id = "mid-stable-001".into();
        cfg.overlay_wg_secret_key = Some("secret-wg-key".into());
        cfg.overlay_exit_node = Some("exit-node-1".into());
        cfg.ephemeral = true;
        cfg.name_sync = Some(crate::config::DeviceNameJournal {
            server_url: cfg.server_url.clone(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: cfg.agent_id.clone(),
            revision: Some("3".into()),
            canonical_name: Some("my-laptop".into()),
            error: None,
            pending: None,
        });
        // Two saves populate config.toml.prev with personal credentials.
        crate::config::save(&cfg_path, &cfg).unwrap();
        crate::config::save(&cfg_path, &cfg).unwrap();
        assert!(crate::config::prev_path(&cfg_path).exists());

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        match state.sign_out_personal(None, None, None).await {
            Response::PersonalSignedOut(res) => {
                assert!(res.signed_out);
                assert!(!res.stale);
                assert!(!res.promoted_temporary);
                assert!(!res.restart_triggered);
                assert!(res.restart_needed);
            }
            other => panic!("expected PersonalSignedOut, got {other:?}"),
        }

        assert!(
            !crate::config::prev_path(&cfg_path).exists(),
            "config.toml.prev must be removed so old creds never resurrect"
        );
        assert!(
            !meshharbor_node_core::device_invite::marker_path(&cfg_path).exists(),
            "temporary.json must be absent in standby"
        );
        let after = crate::config::load(&cfg_path).expect("standby config must load cleanly");
        assert!(after.is_standby());
        assert_eq!(after.machine_name, "my-laptop");
        assert_eq!(after.machine_id, "mid-stable-001");
        assert!(after.overlay_wg_secret_key.is_none());
        assert!(after.overlay_exit_node.is_none());
        assert!(after.name_sync.is_none());
        assert!(!after.ephemeral);
        assert!(
            after.guest_revoked,
            "explicit sign-out must mark guest_revoked=true so standby stays quiet across restart"
        );
        assert!(
            !crate::guest_enroll::should_auto_enroll_with_env(&after, &cfg_path, false),
            "signed-out standby config must not auto-enroll as Guest"
        );

        // Second call is idempotent and does not request another restart.
        match state.sign_out_personal(None, None, None).await {
            Response::PersonalSignedOut(res) => {
                assert!(res.signed_out);
                assert!(!res.stale);
                assert!(!res.promoted_temporary);
                assert!(!res.restart_triggered);
                assert!(!res.restart_needed);
            }
            other => panic!("expected idempotent PersonalSignedOut, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sign_out_personal_d_to_b_promotes_eligible_temp_org_and_removes_prev() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://unreachable.invalid".into();
        cfg.tenant_id = "tid-personal".into();
        cfg.agent_id = "aid-personal".into();
        cfg.agent_token = "tok-personal".into();
        cfg.overlay_enabled = true;
        cfg.overlay_exit_node = Some("old-exit".into());
        // Disabled org — must be skipped.
        cfg.orgs.push(crate::config::OrgEntry {
            label: "disabled-org".into(),
            server_url: "https://unreachable.invalid".into(),
            ws_url: None,
            agent_token: "tok-disabled".into(),
            agent_id: "aid-disabled".into(),
            tenant_id: "tid-disabled".into(),
            enabled: false,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10801),
            machine_id: Some("mid-disabled".into()),
        });
        // Known-expired temporary org — must be skipped.
        cfg.orgs.push(crate::config::OrgEntry {
            label: "expired-temp".into(),
            server_url: "https://unreachable.invalid".into(),
            ws_url: None,
            agent_token: "tok-expired".into(),
            agent_id: "aid-expired".into(),
            tenant_id: "tid-expired".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10802),
            machine_id: Some("mid-expired".into()),
        });
        // Active eligible temporary org — MUST be promoted to primary!
        cfg.orgs.push(crate::config::OrgEntry {
            label: "active-temp".into(),
            server_url: "https://unreachable.invalid".into(),
            ws_url: None,
            agent_token: "tok-active-temp".into(),
            agent_id: "aid-active-temp".into(),
            tenant_id: "tid-active-temp".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10803),
            machine_id: Some("mid-active-temp".into()),
        });
        crate::config::save(&cfg_path, &cfg).unwrap();
        crate::config::save(&cfg_path, &cfg).unwrap();
        assert!(crate::config::prev_path(&cfg_path).exists());

        let expired_info = TemporaryInfo {
            access_until_ms: 1_000, // in the past
            inviter: "OldProf".into(),
            org: "OldLab".into(),
            grants: vec![GrantInfo {
                invite_id: "aaaaaaaaaaaaaaaaaaaaaaaa".into(),
                inviter: "OldProf".into(),
                org: "OldLab".into(),
                access_until_ms: 1_000,
                features: None,
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        let active_info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000, // far future
            inviter: "Prof".into(),
            org: "ActiveLab".into(),
            grants: vec![GrantInfo {
                invite_id: "bbbbbbbbbbbbbbbbbbbbbbbb".into(),
                inviter: "Prof".into(),
                org: "ActiveLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(meshharbor_remote_control::models::DeviceAccessFeatures::all()),
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-expired", false, Some(&expired_info))
            .unwrap();
        device_invite::write_marker_for(&cfg_path, "aid-active-temp", false, Some(&active_info))
            .unwrap();

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let outcome = sign_out_personal_at_config(&cfg_path, Some(&lock))
            .await
            .unwrap();
        assert!(outcome.signed_out);
        assert!(outcome.promoted_temporary);
        assert!(outcome.changed);
        assert!(
            !crate::config::prev_path(&cfg_path).exists(),
            "config.toml.prev must be removed on D->B sign-out"
        );

        let after = crate::config::load(&cfg_path).unwrap();
        assert!(!after.is_standby());
        assert_eq!(after.agent_id, "aid-active-temp");
        assert_eq!(after.tenant_id, "tid-active-temp");
        assert!(after.overlay_exit_node.is_none());
        assert!(
            !after.orgs.iter().any(|o| o.agent_id == "aid-personal"),
            "retired personal org must not remain in [[orgs]]"
        );
        let markers = device_invite::read_markers(&cfg_path);
        assert!(markers.contains_key("aid-active-temp"));
        assert!(!markers.contains_key("aid-personal"));
        assert!(!markers.contains_key(device_invite::PRIMARY_KEY));

        // Now in invited-only mode: another sign_out_personal is a no-op!
        let second = sign_out_personal_at_config(&cfg_path, Some(&lock))
            .await
            .unwrap();
        assert!(second.signed_out);
        assert!(!second.promoted_temporary);
        assert!(!second.changed);
    }

    #[tokio::test]
    async fn sign_out_personal_refuses_when_device_is_protected() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.agent_id = "aid-protected".into();
        cfg.agent_token = "tok-protected".into();
        cfg.protected = true;
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        match state.sign_out_personal(None, None, None).await {
            Response::Error { message } => {
                assert!(
                    message.contains("protected"),
                    "expected protected refusal message, got: {message}"
                );
            }
            other => panic!("expected Error refusal for protected device, got {other:?}"),
        }

        let after = crate::config::load(&cfg_path).unwrap();
        assert_eq!(after.agent_id, "aid-protected");
        assert!(!after.is_standby());
    }

    #[tokio::test]
    async fn leave_invite_last_enrollment_enters_standby_and_removes_prev() {
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let invite_id = "fedcba9876543210fedcba98";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-only-invite".into();
        cfg.agent_id = "aid-only-invite".into();
        cfg.agent_token = "tok-only-invite".into();
        cfg.machine_name = "guest-box".into();
        crate::config::save(&cfg_path, &cfg).unwrap();
        crate::config::save(&cfg_path, &cfg).unwrap();
        assert!(crate::config::prev_path(&cfg_path).exists());

        let temp_info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Host".into(),
            org: "GuestOrg".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Host".into(),
                org: "GuestOrg".into(),
                access_until_ms: 4_102_444_800_000,
                features: None,
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-only-invite", true, Some(&temp_info))
            .unwrap();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    (
                        "200 OK",
                        format!(
                            r#"{{"temporary":true,"access_until_ms":4102444800000,"inviter":"Host","org":"GuestOrg","grants":[{{"invite_id":"{invite_id}","inviter":"Host","org":"GuestOrg","access_until_ms":4102444800000}}]}}"#
                        ),
                    )
                } else if first_line
                    .starts_with(&format!("POST /api/agent/self/temporary/{invite_id}/leave"))
                {
                    ("200 OK", r#"{"device_removed":true}"#.to_string())
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let outcome = leave_invite_at_config(&cfg_path, Some(&lock), Some(invite_id), false)
            .await
            .unwrap();
        server_task.abort();

        assert_eq!(outcome.left, 1);
        assert!(outcome.ended_any_enrollment);
        assert!(outcome.signed_out);
        assert!(cfg_path.exists(), "standby config.toml must remain on disk");
        assert!(
            !crate::config::prev_path(&cfg_path).exists(),
            "config.toml.prev must be removed on final-invite standby"
        );
        assert!(
            !device_invite::marker_path(&cfg_path).exists(),
            "temporary.json must be cleared on final-invite standby"
        );
        let after = crate::config::load(&cfg_path).unwrap();
        assert!(after.is_standby());
        assert_eq!(after.machine_name, "guest-box");
    }

    #[tokio::test]
    async fn edit_invite_features_gates_widening_and_allows_narrowing() {
        let _adm_guard = SHARED_ADMISSION_TEST_LOCK.lock().await;
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Pure helper check: legacy None features fail closed.
        let mut ssh_only = DeviceAccessFeatures::none();
        ssh_only.ssh = true;
        assert!(features_widen(None, &ssh_only));
        assert!(!features_widen(None, &DeviceAccessFeatures::none()));

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let invite_id = "11223344556677889900aabb";

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = server_url.clone();
        cfg.allow_plaintext_server = true;
        cfg.tenant_id = "tid-inv".into();
        cfg.agent_id = "aid-inv".into();
        cfg.agent_token = "tok-inv".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let mut initial_features = DeviceAccessFeatures::none();
        initial_features.desktop_view = true;
        initial_features.ssh = true;

        let temp_info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Prof".into(),
            org: "Lab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Prof".into(),
                org: "Lab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(initial_features),
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-inv", true, Some(&temp_info)).unwrap();

        let current_state = Arc::new(tokio::sync::Mutex::new((initial_features, 1u32, false)));
        let srv_state = current_state.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let mut guard = srv_state.lock().await;
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    let (f, rev, pend) = *guard;
                    (
                        "200 OK",
                        serde_json::json!({
                            "temporary": true,
                            "access_until_ms": 4_102_444_800_000i64,
                            "inviter": "Prof",
                            "org": "Lab",
                            "grants": [{
                                "invite_id": invite_id,
                                "inviter": "Prof",
                                "org": "Lab",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features": f,
                                "features_revision": rev,
                                "revocation_pending": pend,
                            }]
                        })
                        .to_string(),
                    )
                } else if first_line
                    .starts_with(&format!("POST /api/agent/self/temporary/{invite_id}/features/ack"))
                {
                    guard.2 = false;
                    let rev = guard.1;
                    (
                        "200 OK",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features_revision": rev,
                            "revocation_pending": false,
                            "enrollment_removed": false,
                        })
                        .to_string(),
                    )
                } else if first_line
                    .starts_with(&format!("POST /api/agent/self/temporary/{invite_id}/features"))
                {
                    let payload: serde_json::Value =
                        serde_json::from_str(body_str).unwrap_or_default();
                    let next_f: DeviceAccessFeatures =
                        serde_json::from_value(payload["features"].clone()).unwrap();
                    let narrowed = (guard.0.desktop_view && !next_f.desktop_view)
                        || (guard.0.ssh && !next_f.ssh)
                        || (guard.0.exec && !next_f.exec);
                    guard.0 = next_f;
                    guard.1 += 1;
                    guard.2 = narrowed;
                    let (f, rev, pend) = *guard;
                    (
                        if pend { "202 Accepted" } else { "200 OK" },
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features": f,
                            "features_revision": rev,
                            "revocation_pending": pend,
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            cfg.machine_name.clone(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        // 1. Widening refused when allow_widen = false (including mixed narrow+widen).
        let mut mixed_widen = DeviceAccessFeatures::none();
        mixed_widen.desktop_view = true;
        mixed_widen.exec = true; // ssh removed, exec added -> STILL widens!
        match state
            .edit_invite_features(
                invite_id,
                &serde_json::to_value(mixed_widen).unwrap(),
                Some(1),
                false,
            )
            .await
        {
            Response::Error { message } => {
                assert!(
                    message.contains("Administrator rights are required"),
                    "unexpected refusal: {message}"
                );
            }
            other => panic!("expected widening refusal, got {other:?}"),
        }

        // 2. Narrowing allowed when allow_widen = false (drops ssh, keeps desktop_view).
        let mut narrowed = DeviceAccessFeatures::none();
        narrowed.desktop_view = true;
        match state
            .edit_invite_features(
                invite_id,
                &serde_json::to_value(narrowed).unwrap(),
                Some(1),
                false,
            )
            .await
        {
            Response::InviteFeaturesResult(res) => {
                assert_eq!(res.invite_id, invite_id);
                assert_eq!(res.features_revision, 2);
                assert!(!res.revocation_pending);
                assert!(!res.enrollment_removed);
            }
            other => panic!("expected InviteFeaturesResult on narrow, got {other:?}"),
        }

        // 3. Widening allowed when allow_widen = true (enables exec).
        let mut widened = narrowed;
        widened.exec = true;
        match state
            .edit_invite_features(
                invite_id,
                &serde_json::to_value(widened).unwrap(),
                Some(2),
                true,
            )
            .await
        {
            Response::InviteFeaturesResult(res) => {
                assert_eq!(res.invite_id, invite_id);
                assert_eq!(res.features_revision, 3);
                assert!(!res.revocation_pending);
            }
            other => panic!("expected InviteFeaturesResult on authorized widen, got {other:?}"),
        }

        server_task.abort();
        let markers = device_invite::read_markers(&cfg_path);
        let grant = &markers["aid-inv"].grants[0];
        assert_eq!(grant.features_revision, 3);
        assert_eq!(grant.features, Some(widened));
    }

    #[tokio::test]
    async fn join_invite_at_config_from_standby_installs_as_fresh_primary() {
        use meshharbor_node_core::device_invite;
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        // Start from a credential-free standby config.toml on disk.
        let mut standby = crate::config::test_fixture();
        standby.machine_name = "standby-box".into();
        standby.allow_plaintext_server = true;
        standby.clear_for_standby();
        crate::config::save_without_prev(&cfg_path, &standby).unwrap();

        let invite_id = "abcdef0123456789abcdef01";
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) =
                    if first_line.starts_with("POST /api/native/device-invite/preview") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "org": "GuestLab",
                                "tenant_id": "tid-guest",
                                "inviter": "Alice",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features_supported": true,
                            })
                            .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/native/device-invite/redeem") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "invite_id": invite_id,
                                "device_proof": "proof-secret",
                                "enrollment_token": "enroll-tok-guest",
                                "tenant_id": "tid-guest",
                                "org": "GuestLab",
                                "inviter": "Alice",
                                "access_until_ms": 4_102_444_800_000i64,
                                "attached": false,
                                "features": DeviceAccessFeatures::all(),
                                "features_revision": 1,
                            })
                            .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/agent/enroll") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "agent_id": "aid-guest-primary",
                            "tenant_id": "tid-guest",
                            "agent_token": "tok-guest-primary",
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let outcome = join_invite_at_config(
            &cfg_path,
            Some(&lock),
            "1234-5678",
            None,
            DeviceAccessFeatures::all(),
            Some(&server_url),
            true,
        )
        .await
        .unwrap();
        server_task.abort();

        assert!(outcome.fresh_primary);
        assert!(outcome.needs_restart);
        assert_eq!(outcome.agent_id, "aid-guest-primary");

        let after = crate::config::load(&cfg_path).unwrap();
        assert!(!after.is_standby());
        assert_eq!(after.agent_id, "aid-guest-primary");
        assert_eq!(after.tenant_id, "tid-guest");
        assert!(after.orgs.is_empty(), "must become primary, not secondary behind empty standby");
        assert!(after.overlay_enabled);
        let markers = device_invite::read_markers(&cfg_path);
        assert!(markers.contains_key("aid-guest-primary"));
    }

    #[tokio::test]
    async fn join_invite_at_config_aborts_without_saving_config_when_temporary_marker_write_fails()
    {
        use meshharbor_node_core::device_invite;
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        // Start from a credential-free standby config.toml on disk.
        let mut standby = crate::config::test_fixture();
        standby.machine_name = "standby-box".into();
        standby.allow_plaintext_server = true;
        standby.clear_for_standby();
        crate::config::save_without_prev(&cfg_path, &standby).unwrap();

        // Block `temporary.json` creation by placing a directory at its exact path.
        std::fs::create_dir_all(device_invite::marker_path(&cfg_path)).unwrap();

        let invite_id = "abcdef0123456789abcdef02";
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) =
                    if first_line.starts_with("POST /api/native/device-invite/preview") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "org": "GuestLab",
                                "tenant_id": "tid-guest",
                                "inviter": "Alice",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features_supported": true,
                            })
                            .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/native/device-invite/redeem") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "invite_id": invite_id,
                                "device_proof": "proof-secret",
                                "enrollment_token": "enroll-tok-guest",
                                "tenant_id": "tid-guest",
                                "org": "GuestLab",
                                "inviter": "Alice",
                                "access_until_ms": 4_102_444_800_000i64,
                                "attached": false,
                                "features": DeviceAccessFeatures::all(),
                                "features_revision": 1,
                            })
                            .to_string(),
                        )
                    } else if first_line.starts_with("POST /api/agent/enroll") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "agent_id": "aid-guest-primary",
                                "tenant_id": "tid-guest",
                                "agent_token": "tok-guest-primary",
                            })
                            .to_string(),
                        )
                    } else {
                        ("404 Not Found", "{}".to_string())
                    };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        let err = join_invite_at_config(
            &cfg_path,
            Some(&lock),
            "1234-5678",
            None,
            DeviceAccessFeatures::all(),
            Some(&server_url),
            true,
        )
        .await
        .unwrap_err();
        server_task.abort();

        assert!(
            format!("{err:#}").contains("temporary invitation marker"),
            "unexpected error: {err:#}"
        );
        let after = crate::config::load(&cfg_path).unwrap();
        assert!(
            after.is_standby(),
            "config.toml must remain untouched standby when temporary.json cannot be persisted"
        );
        assert!(after.agent_id.is_empty());
    }

    #[tokio::test]
    async fn leave_invite_returns_restart_contract_and_keeps_retiring_runtime_out_of_personal_status()
    {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let invite_id = "abababababababababababab";

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-temp-only".into();
        cfg.agent_id = "aid-temp-only".into();
        cfg.agent_token = "tok-temp-only".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Prof".into(),
            org: "TempLab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Prof".into(),
                org: "TempLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(meshharbor_remote_control::models::DeviceAccessFeatures::all()),
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-temp-only", true, Some(&info)).unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "temporary": true,
                            "access_until_ms": 4_102_444_800_000i64,
                            "inviter": "Prof",
                            "org": "TempLab",
                            "grants": [{
                                "invite_id": invite_id,
                                "inviter": "Prof",
                                "org": "TempLab",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features_revision": 1,
                                "revocation_pending": false,
                            }]
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with(&format!(
                    "POST /api/agent/self/temporary/{invite_id}/leave"
                )) {
                    (
                        "200 OK",
                        serde_json::json!({ "device_removed": true }).to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        // WindowsTask defers caller-driven restart -> restart_needed: true, restart_triggered: false.
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let restart = RestartHandle::new(
            crate::supervision::Supervision::WindowsTask,
            shutdown_tx,
            Instant::now() - Duration::from_secs(120),
            dir.path().join("restart-request.json"),
        );
        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "temp-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_restart(restart);

        assert_eq!(state.status().personal_enrolled, Some(false));

        match state.leave_invite(Some(invite_id), false).await {
            Response::LeaveInviteResult {
                left,
                signed_out,
                restart_triggered,
                restart_needed,
            } => {
                assert_eq!(left, 1);
                assert!(signed_out);
                assert!(!restart_triggered);
                assert!(
                    restart_needed,
                    "WindowsTask deferred leave must report restart_needed: true"
                );
            }
            other => panic!("expected LeaveInviteResult, got {other:?}"),
        }
        server_task.abort();

        // Temporary marker is now gone and standby config is on disk, yet the
        // retiring worker MUST stay out of `personal_enrolled: true` until reload!
        assert!(!device_invite::marker_path(&cfg_path).exists());
        assert_eq!(
            state.status().personal_enrolled,
            Some(false),
            "retiring worker must never flip to personal_enrolled: true after removing temporary marker"
        );
    }

    #[tokio::test]
    async fn sign_out_personal_blocks_two_factor_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.agent_id = "aid-2fa".into();
        cfg.agent_token = "tok-2fa".into();
        cfg.protected = false;
        crate::config::save(&cfg_path, &cfg).unwrap();

        // Presence of two-factor state file beside config.toml must block SignOutPersonal.
        let tf_path = meshharbor_node_core::two_factor::state_path(&cfg_path);
        std::fs::write(&tf_path, "{}\n").unwrap();

        let err = sign_out_personal_at_config(&cfg_path, None)
            .await
            .expect_err("two-factor protected device must refuse SignOutPersonal");
        assert!(
            format!("{err:#}").contains("two-factor"),
            "error must name two-factor protection: {err:#}"
        );
        let still_live = crate::config::load(&cfg_path).unwrap();
        assert!(!still_live.is_standby());
        assert_eq!(still_live.agent_id, "aid-2fa");
    }

    #[tokio::test]
    async fn sign_out_personal_refuses_unmarked_permanent_secondary_instead_of_promoting_as_temporary()
    {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://unreachable.invalid".into();
        cfg.tenant_id = "tid-personal".into();
        cfg.agent_id = "aid-personal".into();
        cfg.agent_token = "tok-personal".into();
        // Enabled permanent secondary organization (NO temporary marker!).
        cfg.orgs.push(crate::config::OrgEntry {
            label: "corp-secondary".into(),
            server_url: "https://unreachable.invalid".into(),
            ws_url: None,
            agent_token: "tok-corp".into(),
            agent_id: "aid-corp".into(),
            tenant_id: "tid-corp".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10805),
            machine_id: Some("mid-corp".into()),
        });
        crate::config::save(&cfg_path, &cfg).unwrap();

        let err = sign_out_personal_at_config(&cfg_path, None)
            .await
            .expect_err("unmarked permanent secondary must not be promoted as temporary or wiped");
        assert!(
            format!("{err:#}").contains("corp-secondary"),
            "error must identify the permanent secondary org: {err:#}"
        );
        // Config must remain completely intact.
        let after = crate::config::load(&cfg_path).unwrap();
        assert_eq!(after.agent_id, "aid-personal");
        assert_eq!(after.orgs.len(), 1);
        assert_eq!(after.orgs[0].agent_id, "aid-corp");
    }

    #[test]
    fn require_elevated_windows_invites_matches_scm_supervision() {
        let dir = tempfile::tempdir().unwrap();
        let make_state = |sup: Option<crate::supervision::Supervision>| {
            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let consent = crate::consent::ConsentBroker::new(
                crate::consent::Mode::AutoGrant,
                dir.path().to_path_buf(),
            )
            .unwrap();
            let base = DaemonState::new(
                "aid-1".into(),
                "box".into(),
                DaemonMode::Service,
                None,
                Arc::new(AtomicBool::new(false)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            );
            match sup {
                Some(s) => {
                    let (tx, _rx) = watch::channel(false);
                    base.with_restart(RestartHandle::new(
                        s,
                        tx,
                        Instant::now(),
                        dir.path().join("restart.json"),
                    ))
                }
                None => base,
            }
        };

        assert!(
            make_state(Some(crate::supervision::Supervision::WindowsScm))
                .require_elevated_windows_invites()
        );
        assert!(
            !make_state(Some(crate::supervision::Supervision::WindowsTask))
                .require_elevated_windows_invites()
        );
        assert!(
            !make_state(Some(crate::supervision::Supervision::None))
                .require_elevated_windows_invites()
        );
        assert!(!make_state(None).require_elevated_windows_invites());
    }

    #[tokio::test]
    async fn edit_invite_features_surfaces_cleanup_pending_when_local_retirement_write_fails() {
        let _adm_guard = SHARED_ADMISSION_TEST_LOCK.lock().await;
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let invite_id = "cccccccccccccccccccccccc";

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-edit".into();
        cfg.agent_id = "aid-edit".into();
        cfg.agent_token = "tok-edit".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let mut initial = DeviceAccessFeatures::none();
        initial.desktop_view = true;
        initial.ssh = true;
        let mut narrowed = DeviceAccessFeatures::none();
        narrowed.desktop_view = true;

        let info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Prof".into(),
            org: "EditLab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Prof".into(),
                org: "EditLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(initial),
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-edit", true, Some(&info)).unwrap();

        // Plant a directory at `config.toml.prev` so `save_without_prev` fails cleanly (even as root).
        std::fs::create_dir(crate::config::prev_path(&cfg_path)).unwrap();

        let narrowed_json = serde_json::to_value(narrowed).unwrap();
        let initial_json = serde_json::to_value(initial).unwrap();
        let server_task = tokio::spawn(async move {
            for _ in 0..6 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "temporary": true,
                            "access_until_ms": 4_102_444_800_000i64,
                            "inviter": "Prof",
                            "org": "EditLab",
                            "grants": [{
                                "invite_id": invite_id,
                                "inviter": "Prof",
                                "org": "EditLab",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features": initial_json,
                                "features_revision": 1,
                                "revocation_pending": false,
                            }]
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with(&format!(
                    "POST /api/agent/self/temporary/{invite_id}/features/ack"
                )) {
                    (
                        "200 OK",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features_revision": 2,
                            "revocation_pending": false,
                            "enrollment_removed": true,
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with(&format!(
                    "POST /api/agent/self/temporary/{invite_id}/features"
                )) {
                    (
                        "202 Accepted",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features": narrowed_json,
                            "features_revision": 2,
                            "revocation_pending": true,
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let (shutdown_tx, _shutdown_rx) = watch::channel(false);
        let restart = RestartHandle::new(
            crate::supervision::Supervision::Launchd,
            shutdown_tx,
            Instant::now() - Duration::from_secs(120),
            dir.path().join("restart-request.json"),
        );
        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "edit-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_restart(restart.clone());

        let resp = state
            .edit_invite_features(invite_id, &serde_json::to_value(narrowed).unwrap(), Some(1), false)
            .await;
        server_task.abort();

        match resp {
            Response::InviteFeaturesResult(res) => {
                assert!(
                    !res.enrollment_removed,
                    "must NOT claim enrollment_removed: true after local write failure"
                );
                assert!(
                    res.cleanup_pending,
                    "must set cleanup_pending: true when local config retirement fails"
                );
                assert!(
                    res.revocation_pending,
                    "must keep revocation_pending: true when local config retirement fails"
                );
                assert!(
                    !res.restart_triggered && !res.restart_needed,
                    "must NOT arm restart on failed local write"
                );
                assert!(
                    res.message.contains("local configuration cleanup failed"),
                    "message must explain server revocation vs local failure: {}",
                    res.message
                );
            }
            other => panic!("expected InviteFeaturesResult, got {other:?}"),
        }
        assert!(
            restart.accepted_exit_code().is_none(),
            "restart handle must NOT be armed when local retirement write failed"
        );
    }

    #[tokio::test]
    async fn retired_primary_blocks_ssh_exec_devices_mesh_gpu_peers_and_drains_primary_channel() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://unreachable.invalid".into();
        cfg.tenant_id = "tid-retire".into();
        cfg.agent_id = "aid-retire".into();
        cfg.agent_token = "tok-retire".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.9".into()),
            peers: vec![PeerInfo {
                node_id: "peer-1".into(),
                agent_id: Some("aid-peer-1".into()),
                name: "peer-one".into(),
                org: String::new(),
                overlay_ip: Some("100.64.0.10".into()),
                overlay_ip6: None,
                online: true,
                connection: ConnectionType::Direct,
                upgrading: false,
                stalled: false,
                rtt_ms: None,
                last_seen_ms: None,
                relay_local: None,
                relay_dst: None,
                relay_kind: None,
                relay_transport: None,
                relay_server: None,
                why: None,
                probes: Vec::new(),
                debug: None,
            }],
            ..Default::default()
        });
        let _keep_ov = ov_tx;

        let (retire_tx, mut retire_rx) = watch::channel(false);
        let (drained_tx, drained_rx) = watch::channel(false);
        let drain_task = tokio::spawn(async move {
            let _ = retire_rx.changed().await;
            assert!(*retire_rx.borrow());
            let _ = drained_tx.send(true);
        });

        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "retire-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_primary_retire(retire_tx, drained_rx);

        assert_eq!(state.peers().len(), 1);
        assert!(state.status().connected);
        assert_eq!(state.status().config_generation, cfg.primary_config_generation());

        // Sign out personal -> primary runtime drains and primary_retired is set.
        match state.sign_out_personal(None, None, None).await {
            Response::PersonalSignedOut(res) => assert!(res.signed_out && !res.stale),
            other => panic!("expected PersonalSignedOut, got {other:?}"),
        }
        drain_task.await.unwrap();

        let st = state.status();
        assert!(!st.connected);
        assert_eq!(st.personal_enrolled, Some(false));
        assert_eq!(st.config_generation, None);
        assert_eq!(st.overlay_ip, None);
        assert!(state.peers().is_empty(), "retired primary must expose no peers");
        assert!(state.flows().is_empty(), "retired primary must expose no flows");
        assert!(state.route_list().is_empty());
        assert!(state.gpu_alerts(0).alerts.is_empty());

        // Verify ssh_session (allowed on Scope::Person!) and exec_remote refuse immediately.
        match state.ssh_session("peer-one", "ssh-ed25519 AAAA", 60, None, true).await {
            Response::Error { message } => assert!(
                message.contains("signed out"),
                "ssh_session must refuse retired primary: {message}"
            ),
            other => panic!("expected Error from ssh_session after sign-out, got {other:?}"),
        }
        match state.exec_remote("peer-one", "sh", "id", 1000, None).await {
            Response::Error { message } => assert!(
                message.contains("signed out"),
                "exec_remote must refuse retired primary: {message}"
            ),
            other => panic!("expected Error from exec_remote after sign-out, got {other:?}"),
        }
        // Verify Scope::Person dispatch over LocalAPI wire stream blocks ssh_session too.
        {
            use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
            let (mut client_io, server_io) = tokio::io::duplex(4096);
            let req_line = serde_json::to_string(&tunnel_core::localapi::Request::SshSession {
                node: "peer-one".into(),
                public_key: "ssh-ed25519 AAAA".into(),
                session_secs: 60,
                two_factor_code: None,
                supports_shared_bridge: true,
                requested_account: None,
            })
            .unwrap();
            let (serve_res, client_res) = tokio::join!(
                tunnel_core::localapi::serve_connection_scoped(
                    server_io,
                    &state,
                    tunnel_core::localapi::ClientPeer::UNKNOWN,
                    tunnel_core::localapi::Scope::Person,
                ),
                async move {
                    client_io.write_all(req_line.as_bytes()).await.unwrap();
                    client_io.write_all(b"\n").await.unwrap();
                    client_io.flush().await.unwrap();
                    let mut reader = BufReader::new(client_io);
                    let mut resp_line = String::new();
                    reader.read_line(&mut resp_line).await.unwrap();
                    serde_json::from_str::<Response>(&resp_line).unwrap()
                }
            );
            serve_res.unwrap();
            assert!(
                matches!(client_res, Response::Error { ref message } if message.contains("signed out")),
                "Scope::Person SshSession must be refused after sign-out, got {client_res:?}"
            );
        }

        assert!(matches!(
            state.grants_pair(None).await,
            Response::Error { ref message } if message.contains("signed out")
        ));
        // Verify devices, mesh, gpu_fleet, gpu_users refuse for primary org.
        let dq = tunnel_core::localapi::DevicesQuery::default();
        assert!(matches!(
            state.devices("", &dq).await,
            Response::Upstream { ref code, status: Some(401), .. } if code == "unauthorized"
        ));
        assert!(matches!(
            state.mesh("primary").await,
            Response::Upstream { ref code, status: Some(401), .. } if code == "unauthorized"
        ));
        assert!(matches!(
            state.gpu_fleet("", false, 0, &[], None).await,
            Response::Upstream { ref code, status: Some(401), .. } if code == "unauthorized"
        ));
        assert!(matches!(
            state.gpu_users("primary", "24h").await,
            Response::Upstream { ref code, status: Some(401), .. } if code == "unauthorized"
        ));
        assert!(matches!(
            state.create_forward("peer-one", 0, "127.0.0.1:80", "auto", "auto").await,
            Response::Error { ref message } if message.contains("signed out")
        ));
        assert!(matches!(
            state.create_socks5("peer-one", 0, "auto").await,
            Response::Error { ref message } if message.contains("signed out")
        ));
        assert!(matches!(
            state.set_device_name("new-name").await,
            Response::Error { ref message } if message.contains("signed out")
        ));
    }

    #[tokio::test]
    async fn sign_out_personal_rejects_stale_identity_and_generation_under_config_lock() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg_a = crate::config::test_fixture();
        cfg_a.server_url = "https://app.example.com".into();
        cfg_a.tenant_id = "tid-a".into();
        cfg_a.agent_id = "aid-same".into();
        cfg_a.agent_token = "tok-account-a".into();
        crate::config::save(&cfg_path, &cfg_a).unwrap();
        let gen_a = cfg_a.primary_config_generation().unwrap();

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        // Old daemon started while Account A was loaded -> freezes `gen_a` at startup!
        let state = DaemonState::new(
            cfg_a.agent_id.clone(),
            "box".into(),
            DaemonMode::Service,
            Some(cfg_a.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_startup_config_generation(cfg_a.primary_config_generation())
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        // Simulate cross-process CLI re-enrollment installing Account B with
        // the SAME agent_id and server_url, but a rotated token (new generation).
        let mut cfg_b = cfg_a.clone();
        cfg_b.agent_token = "tok-account-b".into();
        crate::config::save(&cfg_path, &cfg_b).unwrap();
        let gen_b = cfg_b.primary_config_generation().unwrap();
        assert_ne!(gen_a, gen_b);

        // P1.6: Old daemon MUST still report its frozen startup generation (`gen_a`),
        // NEVER re-reading `gen_b` from disk as its own identity!
        assert_eq!(
            state.status().config_generation.as_deref(),
            Some(gen_a.as_str()),
            "old daemon must keep reporting its startup generation after same-ID replacement on disk"
        );

        // 1. Mismatched expected_agent_id refuses with stale: true.
        match state
            .sign_out_personal(Some("aid-other"), Some("https://app.example.com"), Some(&gen_b))
            .await
        {
            Response::PersonalSignedOut(res) => {
                assert!(!res.signed_out && res.stale);
            }
            other => panic!("expected stale PersonalSignedOut, got {other:?}"),
        }

        // 2. Mismatched expected_server_url refuses with stale: true.
        match state
            .sign_out_personal(Some("aid-same"), Some("https://other.example.com"), Some(&gen_b))
            .await
        {
            Response::PersonalSignedOut(res) => {
                assert!(!res.signed_out && res.stale);
            }
            other => panic!("expected stale PersonalSignedOut, got {other:?}"),
        }

        // 3. Same agent_id + server_url, but stale expected_generation (Account A) refuses!
        match state
            .sign_out_personal(Some("aid-same"), Some("https://app.example.com/"), Some(&gen_a))
            .await
        {
            Response::PersonalSignedOut(res) => {
                assert!(!res.signed_out && res.stale);
                assert!(!res.restart_triggered && !res.restart_needed);
            }
            other => panic!("expected stale PersonalSignedOut, got {other:?}"),
        }
        // Account B MUST remain completely intact on disk and runtime NOT retired!
        let still_b = crate::config::load(&cfg_path).unwrap();
        assert!(!still_b.is_standby());
        assert_eq!(still_b.agent_token, "tok-account-b");
        assert!(!state.is_primary_retired());

        // 4. Exact matching identity + generation succeeds and retires Account B.
        match state
            .sign_out_personal(Some("aid-same"), Some("https://app.example.com/"), Some(&gen_b))
            .await
        {
            Response::PersonalSignedOut(res) => {
                assert!(res.signed_out && !res.stale);
            }
            other => panic!("expected successful PersonalSignedOut, got {other:?}"),
        }
        assert!(crate::config::load(&cfg_path).unwrap().is_standby());
    }

    #[tokio::test]
    async fn pending_invitation_cleanup_recovers_via_edit_and_leave_without_live_server() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::device_invite::{self, PendingInviteCleanup};
        use meshharbor_remote_control::models::DeviceAccessFeatures;

        let invite_id = "dddddddddddddddddddddddd";

        // Part A: Retry recovery via `edit_invite_features` with unreachable server.
        {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = "http://127.0.0.1:1".into(); // closed port — NO live server!
            cfg.allow_plaintext_server = true;
            cfg.tenant_id = "tid-rec".into();
            cfg.agent_id = "aid-rec".into();
            cfg.agent_token = "tok-dead-bearer".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            device_invite::record_pending_cleanup(
                &cfg_path,
                PendingInviteCleanup {
                    invite_id: invite_id.into(),
                    agent_id: "aid-rec".into(),
                    server_url: cfg.server_url.clone(),
                    agent_token: cfg.agent_token.clone(),
                    features_revision: 4,
                    confirmed_deleted: true,
                },
            )
            .unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let consent = crate::consent::ConsentBroker::new(
                crate::consent::Mode::AutoGrant,
                dir.path().to_path_buf(),
            )
            .unwrap();
            let state = DaemonState::new(
                cfg.agent_id.clone(),
                "rec-box".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

            let resp = state
                .edit_invite_features(
                    invite_id,
                    &serde_json::to_value(DeviceAccessFeatures::none()).unwrap(),
                    Some(4),
                    false,
                )
                .await;
            match resp {
                Response::InviteFeaturesResult(res) => {
                    assert!(res.enrollment_removed);
                    assert!(!res.cleanup_pending);
                    assert!(!res.revocation_pending);
                    assert!(res.restart_needed);
                }
                other => panic!("expected offline cleanup recovery, got {other:?}"),
            }
            assert!(crate::config::load(&cfg_path).unwrap().is_standby());
            assert!(device_invite::load_pending_cleanups(&cfg_path).is_empty());
            assert!(state.is_primary_retired());
        }

        // Part B: Retry recovery via `leave_invite` with unreachable server.
        {
            let dir = tempfile::tempdir().unwrap();
            let cfg_path = dir.path().join("config.toml");

            let mut cfg = crate::config::test_fixture();
            cfg.server_url = "http://127.0.0.1:1".into(); // NO live server!
            cfg.allow_plaintext_server = true;
            cfg.tenant_id = "tid-rec2".into();
            cfg.agent_id = "aid-rec2".into();
            cfg.agent_token = "tok-dead-bearer-2".into();
            crate::config::save(&cfg_path, &cfg).unwrap();

            device_invite::record_pending_cleanup(
                &cfg_path,
                PendingInviteCleanup {
                    invite_id: invite_id.into(),
                    agent_id: "aid-rec2".into(),
                    server_url: cfg.server_url.clone(),
                    agent_token: cfg.agent_token.clone(),
                    features_revision: 5,
                    confirmed_deleted: true,
                },
            )
            .unwrap();

            let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
            let consent = crate::consent::ConsentBroker::new(
                crate::consent::Mode::AutoGrant,
                dir.path().to_path_buf(),
            )
            .unwrap();
            let state = DaemonState::new(
                cfg.agent_id.clone(),
                "rec-box-2".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

            match state.leave_invite(Some(invite_id), false).await {
                Response::LeaveInviteResult {
                    left,
                    signed_out,
                    restart_needed,
                    ..
                } => {
                    assert_eq!(left, 1);
                    assert!(signed_out);
                    assert!(restart_needed);
                }
                other => panic!("expected offline leave cleanup recovery, got {other:?}"),
            }
            assert!(crate::config::load(&cfg_path).unwrap().is_standby());
            assert!(device_invite::load_pending_cleanups(&cfg_path).is_empty());
            assert!(state.is_primary_retired());
        }
    }

    #[tokio::test]
    async fn edit_invite_features_defers_ack_when_overlay_reload_required_and_reconciles_after_access_ready()
    {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let invite_id = "eeeeeeeeeeeeeeeeeeeeeeee";

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-ov".into();
        cfg.agent_id = "aid-ov".into();
        cfg.agent_token = "tok-ov".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let initial = DeviceAccessFeatures::all();
        let mut narrowed = DeviceAccessFeatures::all();
        narrowed.network = false;

        let info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Prof".into(),
            org: "OvLab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Prof".into(),
                org: "OvLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(initial),
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-ov", true, Some(&info)).unwrap();

        let ack_hits = Arc::new(AtomicUsize::new(0));
        let ack_hits_srv = ack_hits.clone();
        let srv_state = Arc::new(tokio::sync::Mutex::new((initial, 1u32, false)));
        let srv_state_clone = srv_state.clone();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let body_str = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let mut guard = srv_state_clone.lock().await;
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    let (f, rev, pend) = *guard;
                    (
                        "200 OK",
                        serde_json::json!({
                            "temporary": true,
                            "access_until_ms": 4_102_444_800_000i64,
                            "inviter": "Prof",
                            "org": "OvLab",
                            "grants": [{
                                "invite_id": invite_id,
                                "inviter": "Prof",
                                "org": "OvLab",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features": f,
                                "features_revision": rev,
                                "revocation_pending": pend,
                            }]
                        })
                        .to_string(),
                    )
                } else if first_line
                    .starts_with(&format!("POST /api/agent/self/temporary/{invite_id}/features/ack"))
                {
                    ack_hits_srv.fetch_add(1, Ordering::SeqCst);
                    guard.2 = false;
                    let rev = guard.1;
                    (
                        "200 OK",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features_revision": rev,
                            "revocation_pending": false,
                            "enrollment_removed": false,
                        })
                        .to_string(),
                    )
                } else if first_line
                    .starts_with(&format!("POST /api/agent/self/temporary/{invite_id}/features"))
                {
                    let payload: serde_json::Value =
                        serde_json::from_str(body_str).unwrap_or_default();
                    let next_f: DeviceAccessFeatures =
                        serde_json::from_value(payload["features"].clone()).unwrap();
                    guard.0 = next_f;
                    guard.1 += 1;
                    guard.2 = true;
                    let (f, rev, pend) = *guard;
                    (
                        "202 Accepted",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features": f,
                            "features_revision": rev,
                            "revocation_pending": pend,
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let restart = RestartHandle::new(
            crate::supervision::Supervision::Launchd,
            shutdown_tx,
            Instant::now() - Duration::from_secs(120),
            dir.path().join("restart-request.json"),
        );

        // Old daemon has an active overlay (`self_ip: Some(...)`).
        let (_ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.2".into()),
            ..Default::default()
        });
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let old_state = DaemonState::new(
            cfg.agent_id.clone(),
            "ov-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), write_lock.clone())
        .with_restart(restart.clone());

        let resp = old_state
            .edit_invite_features(
                invite_id,
                &serde_json::to_value(narrowed).unwrap(),
                Some(1),
                false,
            )
            .await;
        match resp {
            Response::InviteFeaturesResult(res) => {
                assert_eq!(res.features_revision, 2);
                assert!(
                    res.revocation_pending,
                    "old daemon MUST NOT clear revocation_pending before reload confirms AccessReady"
                );
                assert!(res.restart_triggered);
                assert!(!res.enrollment_removed);
            }
            other => panic!("expected InviteFeaturesResult, got {other:?}"),
        }
        assert_eq!(
            ack_hits.load(Ordering::SeqCst),
            0,
            "old daemon MUST NOT call /features/ack before replacement daemon confirms AccessReady"
        );
        let pending_acks = device_invite::load_pending_feature_acks(&cfg_path);
        assert_eq!(pending_acks.len(), 1);
        assert_eq!(pending_acks[0].expected_revision, 2);

        // Simulate replacement daemon starting up and confirming AccessReady!
        let (rep_ov_tx, rep_ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.2".into()),
            ..Default::default()
        });
        let _keep_rep_ov = rep_ov_tx;
        let orgs: OrgStatusRegistry = Arc::new(Mutex::new(vec![OrgRuntime {
            label: crate::config::PRIMARY_ORG_LABEL.into(),
            server_url: server_url.clone(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: cfg.agent_id.clone(),
            primary: true,
            enabled: true,
            connected: Arc::new(AtomicBool::new(true)),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            overlay_mode: "netstack",
            token: crate::token_slot::TokenSlot::new(cfg.agent_token.clone()),
            live_netmap_applied: Arc::new(AtomicBool::new(true)),
        }]));
        let consent2 = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let replacement: Arc<dyn LocalApiState> = Arc::new(
            DaemonState::new(
                cfg.agent_id.clone(),
                "ov-box".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                rep_ov_rx,
                consent2,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), write_lock.clone())
            .with_orgs(orgs),
        );

        reconcile_pending_feature_acks(
            replacement,
            cfg_path.clone(),
            write_lock,
            None,
            shutdown_rx,
        )
        .await;
        server_task.abort();

        assert_eq!(
            ack_hits.load(Ordering::SeqCst),
            1,
            "replacement daemon must send /features/ack once AccessReady is confirmed"
        );
        assert!(device_invite::load_pending_feature_acks(&cfg_path).is_empty());
        let markers = device_invite::read_markers(&cfg_path);
        assert!(!markers["aid-ov"].grants[0].revocation_pending);
    }

    #[tokio::test]
    async fn primary_retirement_isolates_secondary_rc_sessions_and_reports_drain_failure() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.server_url = "https://primary.invalid".into();
        cfg.tenant_id = "tid-p".into();
        cfg.agent_id = "aid-p".into();
        cfg.agent_token = "tok-p".into();
        cfg.orgs.push(crate::config::OrgEntry {
            label: "secondary-org".into(),
            server_url: "https://secondary.invalid".into(),
            ws_url: None,
            tenant_id: "tid-s".into(),
            agent_id: "aid-s".into(),
            agent_token: "tok-s".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Off,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: None,
            machine_id: None,
        });
        crate::config::save(&cfg_path, &cfg).unwrap();

        let rc_reg = crate::rc_sessions::RcSessionRegistry::new();
        let (primary_kill_tx, mut primary_kill_rx) = tokio::sync::mpsc::channel(4);
        let (sec_kill_tx, mut sec_kill_rx) = tokio::sync::mpsc::channel(4);
        let primary_sid = meshharbor_id::ObjectId::new();
        let secondary_sid = meshharbor_id::ObjectId::new();
        rc_reg.insert(
            primary_sid,
            "PrimaryViewer".into(),
            "VIEW".into(),
            String::new(),
            primary_kill_tx,
        );
        rc_reg.insert(
            secondary_sid,
            "SecondaryViewer".into(),
            "VIEW".into(),
            "secondary-org".into(),
            sec_kill_tx,
        );
        let primary_ids = Arc::new(Mutex::new(std::collections::HashSet::from([primary_sid])));

        let (retire_tx, mut retire_rx) = watch::channel(false);
        let (drained_tx, drained_rx) = watch::channel(false);
        // Simulate drain channel closing WITHOUT confirming drained = true -> drain failure!
        let _fail_task = tokio::spawn(async move {
            let _ = retire_rx.changed().await;
            drop(drained_tx);
        });

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "iso-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_rc_sessions(rc_reg.clone())
        .with_primary_rc_session_ids(primary_ids)
        .with_primary_retire(retire_tx, drained_rx);

        // Retire primary runtime directly -> must report drain error (never ignore!)
        let err = state
            .retire_primary_runtime()
            .await
            .expect_err("unconfirmed drain must return Err instead of silently succeeding");
        assert!(err.contains("primary signaling loop"));
        assert!(state.is_primary_retired());

        // Primary RC session WAS disconnected, while secondary RC session stayed untouched!
        assert_eq!(primary_kill_rx.try_recv().ok(), Some(primary_sid));
        assert!(
            sec_kill_rx.try_recv().is_err(),
            "retiring primary MUST NOT disconnect surviving secondary org RC sessions"
        );
    }

    #[tokio::test]
    async fn pending_cleanup_replay_never_retires_same_id_replacement_credential() {
        use meshharbor_node_core::device_invite::{self, PendingInviteCleanup};
        use meshharbor_remote_control::models::DeviceAccessFeatures;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let invite_id = "ffffffffffffffffffffffff";

        // Disk now holds a REPLACEMENT credential with the SAME agent_id but a NEW token!
        let mut replacement = crate::config::test_fixture();
        replacement.server_url = "https://app.example.com".into();
        replacement.tenant_id = "tid-same".into();
        replacement.agent_id = "aid-reused".into();
        replacement.agent_token = "tok-replacement-fresh".into();
        crate::config::save(&cfg_path, &replacement).unwrap();

        // Stale pending cleanup references the OLD dead token for the same agent_id.
        device_invite::record_pending_cleanup(
            &cfg_path,
            PendingInviteCleanup {
                invite_id: invite_id.into(),
                agent_id: "aid-reused".into(),
                server_url: "https://app.example.com".into(),
                agent_token: "tok-old-revoked".into(),
                features_revision: 3,
                confirmed_deleted: true,
            },
        )
        .unwrap();

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            replacement.agent_id.clone(),
            "box".into(),
            DaemonMode::Service,
            Some(replacement.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        let _ = state
            .edit_invite_features(
                invite_id,
                &serde_json::to_value(DeviceAccessFeatures::none()).unwrap(),
                Some(3),
                false,
            )
            .await;

        // Replacement credential MUST remain intact on disk and NOT be retired!
        let still_disk = crate::config::load(&cfg_path).unwrap();
        assert!(!still_disk.is_standby(), "replacement credential must NOT be retired");
        assert_eq!(still_disk.agent_token, "tok-replacement-fresh");
        assert!(
            !state.is_primary_retired(),
            "stale cleanup replay must NOT retire the replacement runtime"
        );
        assert!(
            device_invite::load_pending_cleanups(&cfg_path).is_empty(),
            "obsolete cleanup record should be cleared after exact-credential mismatch"
        );
    }

    #[tokio::test]
    async fn access_ready_rejects_cached_ip_without_live_netmap_and_reconciler_preserves_ack_on_transient_error()
    {
        use meshharbor_node_core::device_invite::{self, PendingFeatureAck};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = "http://127.0.0.1:1".into(); // unreachable -> transient HTTP error!
        cfg.tenant_id = "tid-tr".into();
        cfg.agent_id = "aid-tr".into();
        cfg.agent_token = "tok-tr".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let live_flag = Arc::new(AtomicBool::new(false));
        let (_ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.9".into()), // cached IP BEFORE live netmap!
            ..Default::default()
        });
        let orgs: OrgStatusRegistry = Arc::new(Mutex::new(vec![OrgRuntime {
            label: crate::config::PRIMARY_ORG_LABEL.into(),
            server_url: cfg.server_url.clone(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: cfg.agent_id.clone(),
            primary: true,
            enabled: true,
            connected: Arc::new(AtomicBool::new(true)),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            overlay_mode: "netstack",
            token: crate::token_slot::TokenSlot::new(cfg.agent_token.clone()),
            live_netmap_applied: live_flag.clone(),
        }]));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state: Arc<dyn LocalApiState> = Arc::new(
            DaemonState::new(
                cfg.agent_id.clone(),
                "tr-box".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), write_lock.clone())
            .with_orgs(orgs),
        );

        // 1. Cached overlay IP + connected == true + live_netmap_applied == false -> NOT ready!
        if cfg!(any(feature = "overlay-l3", feature = "overlay-netstack")) {
            assert!(
                matches!(
                    state.access_ready("aid-tr").await,
                    Response::AccessReady { ready: false, overlay_required: true, .. }
                ),
                "cached overlay IP without live netmap must NOT report AccessReady"
            );
        }

        // Flip live_netmap_applied -> now AccessReady is true, so reconciler attempts ACK.
        live_flag.store(true, Ordering::SeqCst);
        assert!(matches!(
            state.access_ready("aid-tr").await,
            Response::AccessReady { ready: true, .. }
        ));

        // 2. Transient ACK + status error MUST preserve PendingFeatureAck on disk!
        let ack = PendingFeatureAck {
            invite_id: "1234567890abcdef12345678".into(),
            agent_id: "aid-tr".into(),
            server_url: cfg.server_url.clone(),
            expected_revision: 7,
        };
        device_invite::record_pending_feature_ack(&cfg_path, ack.clone()).unwrap();
        let (_sd_tx, sd_rx) = watch::channel(false);
        let retryable = reconcile_pending_feature_acks_once(
            state,
            cfg_path.clone(),
            write_lock,
            None,
            sd_rx,
        )
        .await;
        assert!(retryable, "transient ACK+status error must report retryable = true");
        assert_eq!(
            device_invite::load_pending_feature_acks(&cfg_path),
            vec![ack],
            "transient ACK+status failure MUST keep PendingFeatureAck persisted on disk"
        );
        assert!(
            device_invite::load_pending_cleanups(&cfg_path).is_empty(),
            "transient network error must not leave unconfirmed cleanup intent behind"
        );
    }

    #[tokio::test]
    async fn reconcile_pending_feature_acks_notifies_event_stream_on_completion() {
        use meshharbor_node_core::device_invite::{
            self, GrantInfo, PendingFeatureAck, TemporaryInfo,
        };
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let invite_id = "cdcdcdcdcdcdcdcdcdcdcdcd";

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-ev".into();
        cfg.agent_id = "aid-ev".into();
        cfg.agent_token = "tok-ev".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let mut narrowed = DeviceAccessFeatures::none();
        narrowed.desktop_view = true;

        // Seed stale temporary.json showing revocation_pending = true before ACK completes.
        let pending_info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Alice".into(),
            org: "MacLab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Alice".into(),
                org: "MacLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(narrowed),
                features_revision: 4,
                revocation_pending: true,
            }],
        };
        device_invite::write_marker_for(&cfg_path, &cfg.agent_id, true, Some(&pending_info))
            .unwrap();

        // Scenario selector for mock HTTP server:
        // 0 = ACK succeeds (200) -> self_status returns revocation_pending: false
        // 1 = ACK fails (500) -> self_status confirms revocation_pending: false
        // 2 = ACK fails (500) -> self_status returns temporary: false (Ok(None))
        let mode = Arc::new(AtomicUsize::new(0));
        let mode_srv = mode.clone();
        let inv_id_srv = invite_id.to_string();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let cur_mode = mode_srv.load(Ordering::SeqCst);
                let inv_id = inv_id_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/features/ack") {
                        if cur_mode == 0 {
                            (
                                "HTTP/1.1 200 OK",
                                serde_json::json!({ "enrollment_removed": false }).to_string(),
                            )
                        } else {
                            (
                                "HTTP/1.1 500 Internal Server Error",
                                serde_json::json!({ "error": "temporary ack failure" }).to_string(),
                            )
                        }
                    } else if cur_mode == 2 {
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({ "temporary": false }).to_string(),
                        )
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({
                                "temporary": true,
                                "access_until_ms": 4_102_444_800_000i64,
                                "inviter": "Alice",
                                "org": "MacLab",
                                "grants": [{
                                    "invite_id": inv_id,
                                    "inviter": "Alice",
                                    "org": "MacLab",
                                    "access_until_ms": 4_102_444_800_000i64,
                                    "features": {
                                        "desktop_view": true,
                                        "desktop_control": false,
                                        "clipboard": false,
                                        "files": false,
                                        "ssh": false,
                                        "exec": false,
                                        "network": false
                                    },
                                    "features_revision": 4,
                                    "revocation_pending": false
                                }]
                            })
                            .to_string(),
                        )
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (_ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.12".into()),
            ..Default::default()
        });
        let orgs: OrgStatusRegistry = Arc::new(Mutex::new(vec![OrgRuntime {
            label: crate::config::PRIMARY_ORG_LABEL.into(),
            server_url: cfg.server_url.clone(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: cfg.agent_id.clone(),
            primary: true,
            enabled: true,
            connected: Arc::new(AtomicBool::new(true)),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            overlay_mode: "netstack",
            token: crate::token_slot::TokenSlot::new(cfg.agent_token.clone()),
            live_netmap_applied: Arc::new(AtomicBool::new(true)),
        }]));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let daemon = Arc::new(
            DaemonState::new(
                cfg.agent_id.clone(),
                "ev-box".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), write_lock.clone())
            .with_orgs(orgs),
        );
        let state: Arc<dyn LocalApiState> = daemon.clone();
        let (_sd_tx, sd_rx) = watch::channel(false);

        let ack = PendingFeatureAck {
            invite_id: invite_id.into(),
            agent_id: cfg.agent_id.clone(),
            server_url: cfg.server_url.clone(),
            expected_revision: 4,
        };

        // 1) Normal Ok(false) ACK completion bumps config_rev & status_rev and serves fresh invitations_list.
        device_invite::record_pending_feature_ack(&cfg_path, ack.clone()).unwrap();
        let rev0 = daemon.event_revisions();
        let retryable = reconcile_pending_feature_acks_once(
            state.clone(),
            cfg_path.clone(),
            write_lock.clone(),
            None,
            sd_rx.clone(),
        )
        .await;
        assert!(!retryable);
        let rev1 = daemon.event_revisions();
        assert!(
            rev1.config_rev > rev0.config_rev && rev1.status_rev > rev0.status_rev,
            "Ok(false) deferred feature ACK must notify LocalAPI event stream (before={rev0:?}, after={rev1:?})"
        );
        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert_eq!(info.grants.len(), 1);
                assert!(!info.grants[0].revocation_pending);
                assert_eq!(info.grants[0].features_revision, 4);
            }
            other => panic!("expected Invitations response, got {other:?}"),
        }

        // 2) Err -> self_status confirmed !still_pending also bumps config_rev & status_rev.
        mode.store(1, Ordering::SeqCst);
        device_invite::write_marker_for(&cfg_path, &cfg.agent_id, true, Some(&pending_info))
            .unwrap();
        device_invite::record_pending_feature_ack(&cfg_path, ack.clone()).unwrap();
        let retryable = reconcile_pending_feature_acks_once(
            state.clone(),
            cfg_path.clone(),
            write_lock.clone(),
            None,
            sd_rx.clone(),
        )
        .await;
        assert!(!retryable);
        let rev2 = daemon.event_revisions();
        assert!(
            rev2.config_rev > rev1.config_rev && rev2.status_rev > rev1.status_rev,
            "Err -> confirmed non-pending self_status must notify LocalAPI event stream (before={rev1:?}, after={rev2:?})"
        );
        assert!(device_invite::load_pending_feature_acks(&cfg_path).is_empty());

        // 3) Err -> self_status Ok(None) also removes local marker, clears pending ACK, and notifies event stream.
        mode.store(2, Ordering::SeqCst);
        device_invite::record_pending_feature_ack(&cfg_path, ack).unwrap();
        let retryable = reconcile_pending_feature_acks_once(
            state.clone(),
            cfg_path.clone(),
            write_lock,
            None,
            sd_rx,
        )
        .await;
        assert!(!retryable);
        let rev3 = daemon.event_revisions();
        assert!(
            rev3.config_rev > rev2.config_rev && rev3.status_rev > rev2.status_rev,
            "Err -> Ok(None) self_status must notify LocalAPI event stream (before={rev2:?}, after={rev3:?})"
        );
        assert!(device_invite::load_pending_feature_acks(&cfg_path).is_empty());
        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert!(
                    info.grants.is_empty(),
                    "Err -> Ok(None) self_status must remove the stale temporary marker"
                );
            }
            other => panic!("expected Invitations response, got {other:?}"),
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn reconcile_pending_feature_acks_retains_ack_when_self_status_fails_after_ok_false() {
        use meshharbor_node_core::device_invite::{
            self, GrantInfo, PendingFeatureAck, TemporaryInfo,
        };
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use std::sync::atomic::AtomicBool;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let invite_id = "fefefefefefefefefefefefe";

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-retry".into();
        cfg.agent_id = "aid-retry".into();
        cfg.agent_token = "tok-retry".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let mut narrowed = DeviceAccessFeatures::none();
        narrowed.desktop_view = true;

        let pending_info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Alice".into(),
            org: "MacLab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Alice".into(),
                org: "MacLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(narrowed),
                features_revision: 6,
                revocation_pending: true,
            }],
        };
        device_invite::write_marker_for(&cfg_path, &cfg.agent_id, true, Some(&pending_info))
            .unwrap();

        let fail_status = Arc::new(AtomicBool::new(true));
        let fail_status_srv = fail_status.clone();
        let inv_id_srv = invite_id.to_string();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let should_fail = fail_status_srv.load(Ordering::SeqCst);
                let inv_id = inv_id_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status_line, body) = if req.contains("/features/ack") {
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({ "enrollment_removed": false }).to_string(),
                        )
                    } else if should_fail {
                        (
                            "HTTP/1.1 500 Internal Server Error",
                            serde_json::json!({ "error": "transient self_status failure" })
                                .to_string(),
                        )
                    } else {
                        (
                            "HTTP/1.1 200 OK",
                            serde_json::json!({
                                "temporary": true,
                                "access_until_ms": 4_102_444_800_000i64,
                                "inviter": "Alice",
                                "org": "MacLab",
                                "grants": [{
                                    "invite_id": inv_id,
                                    "inviter": "Alice",
                                    "org": "MacLab",
                                    "access_until_ms": 4_102_444_800_000i64,
                                    "features": {
                                        "desktop_view": true,
                                        "desktop_control": false,
                                        "clipboard": false,
                                        "files": false,
                                        "ssh": false,
                                        "exec": false,
                                        "network": false
                                    },
                                    "features_revision": 6,
                                    "revocation_pending": false
                                }]
                            })
                            .to_string(),
                        )
                    };
                    let resp = format!(
                        "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let (_ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.15".into()),
            ..Default::default()
        });
        let orgs: OrgStatusRegistry = Arc::new(Mutex::new(vec![OrgRuntime {
            label: crate::config::PRIMARY_ORG_LABEL.into(),
            server_url: cfg.server_url.clone(),
            tenant_id: cfg.tenant_id.clone(),
            agent_id: cfg.agent_id.clone(),
            primary: true,
            enabled: true,
            connected: Arc::new(AtomicBool::new(true)),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            overlay_mode: "netstack",
            token: crate::token_slot::TokenSlot::new(cfg.agent_token.clone()),
            live_netmap_applied: Arc::new(AtomicBool::new(true)),
        }]));
        let write_lock = Arc::new(tokio::sync::Mutex::new(()));
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let daemon = Arc::new(
            DaemonState::new(
                cfg.agent_id.clone(),
                "retry-box".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), write_lock.clone())
            .with_orgs(orgs),
        );
        let state: Arc<dyn LocalApiState> = daemon.clone();
        let (_sd_tx, sd_rx) = watch::channel(false);

        let ack = PendingFeatureAck {
            invite_id: invite_id.into(),
            agent_id: cfg.agent_id.clone(),
            server_url: cfg.server_url.clone(),
            expected_revision: 6,
        };
        device_invite::record_pending_feature_ack(&cfg_path, ack).unwrap();

        // Attempt 1: ACK returns Ok(false), but self_status fails (500).
        // Must retain PendingFeatureAck and report retryable == true!
        let rev0 = daemon.event_revisions();
        let retryable = reconcile_pending_feature_acks_once(
            state.clone(),
            cfg_path.clone(),
            write_lock.clone(),
            None,
            sd_rx.clone(),
        )
        .await;
        assert!(
            retryable,
            "transient self_status failure after Ok(false) ACK must remain retryable"
        );
        assert_eq!(
            device_invite::load_pending_feature_acks(&cfg_path).len(),
            1,
            "PendingFeatureAck must NOT be cleared before local marker refresh succeeds"
        );
        assert!(
            device_invite::load_pending_cleanups(&cfg_path).is_empty(),
            "unconfirmed cleanup intent should be cleared after Ok(false) ACK"
        );
        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert_eq!(info.grants.len(), 1);
                assert!(info.grants[0].revocation_pending);
            }
            other => panic!("expected Invitations response, got {other:?}"),
        }

        // Attempt 2: self_status recovers -> refreshes marker, clears PendingFeatureAck, notifies subscribers!
        fail_status.store(false, Ordering::SeqCst);
        let retryable_after = reconcile_pending_feature_acks_once(
            state.clone(),
            cfg_path.clone(),
            write_lock,
            None,
            sd_rx,
        )
        .await;
        assert!(!retryable_after);
        assert!(device_invite::load_pending_feature_acks(&cfg_path).is_empty());
        let rev1 = daemon.event_revisions();
        assert!(
            rev1.config_rev > rev0.config_rev && rev1.status_rev > rev0.status_rev,
            "recovered marker refresh must notify event stream"
        );
        match state.invitations_list().await {
            Response::Invitations(info) => {
                assert_eq!(info.grants.len(), 1);
                assert!(!info.grants[0].revocation_pending);
                assert_eq!(info.grants[0].features_revision, 6);
            }
            other => panic!("expected Invitations response, got {other:?}"),
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn overlay_off_ssh_narrowing_never_leaves_global_exec_admission_frozen() {
        let _adm_guard = SHARED_ADMISSION_TEST_LOCK.lock().await;
        // Ensure any earlier reload-simulating test did not leave process-global
        // admission closed before we test our non-reloading edit path.
        let _ = crate::ssh::resume_after_close();
        let _ = crate::exec::shared().resume_after_close();
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use meshharbor_remote_control::models::DeviceAccessFeatures;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");
        let invite_id = "abababababababababababab";

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = server_url.clone();
        cfg.tenant_id = "tid-off".into();
        cfg.agent_id = "aid-off".into();
        cfg.agent_token = "tok-off".into();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let mut initial = DeviceAccessFeatures::none();
        initial.desktop_view = true;
        initial.ssh = true;
        let mut narrowed = DeviceAccessFeatures::none();
        narrowed.desktop_view = true;

        let info = TemporaryInfo {
            access_until_ms: 4_102_444_800_000,
            inviter: "Prof".into(),
            org: "OffLab".into(),
            grants: vec![GrantInfo {
                invite_id: invite_id.into(),
                inviter: "Prof".into(),
                org: "OffLab".into(),
                access_until_ms: 4_102_444_800_000,
                features: Some(initial),
                features_revision: 1,
                revocation_pending: false,
            }],
        };
        device_invite::write_marker_for(&cfg_path, "aid-off", true, Some(&info)).unwrap();

        let server_task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line.starts_with("GET /api/agent/self/temporary") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "temporary": true,
                            "access_until_ms": 4_102_444_800_000i64,
                            "inviter": "Prof",
                            "org": "OffLab",
                            "grants": [{
                                "invite_id": invite_id,
                                "inviter": "Prof",
                                "org": "OffLab",
                                "access_until_ms": 4_102_444_800_000i64,
                                "features": initial,
                                "features_revision": 1,
                                "revocation_pending": false,
                            }]
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with(&format!(
                    "POST /api/agent/self/temporary/{invite_id}/features/ack"
                )) {
                    (
                        "200 OK",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features_revision": 2,
                            "revocation_pending": false,
                            "enrollment_removed": false,
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with(&format!(
                    "POST /api/agent/self/temporary/{invite_id}/features"
                )) {
                    (
                        "202 Accepted",
                        serde_json::json!({
                            "invite_id": invite_id,
                            "features": narrowed,
                            "features_revision": 2,
                            "revocation_pending": true,
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "off-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        let resp = state
            .edit_invite_features(
                invite_id,
                &serde_json::to_value(narrowed).unwrap(),
                Some(1),
                false,
            )
            .await;
        server_task.abort();

        match resp {
            Response::InviteFeaturesResult(res) => {
                assert!(!res.revocation_pending);
                assert!(!res.restart_triggered && !res.restart_needed);
            }
            other => panic!("expected InviteFeaturesResult, got {other:?}"),
        }

        // Process-wide exec admission MUST NOT be stuck frozen after a non-reloading return!
        let outcome = crate::exec::shared()
            .run(
                crate::exec::ExecRequest {
                    request_id: "post-narrow-exec-check".into(),
                    shell: if cfg!(windows) { "cmd".into() } else { "sh".into() },
                    command: "echo ok".into(),
                    timeout_ms: 5_000,
                    max_output_bytes: 4096,
                    cwd: None,
                    caller: "test".into(),
                    run_as: crate::exec::RunAs::default(),
                    start_in_home: false,
                    ..Default::default()
                },
                &crate::exec::Redactor::new(std::iter::empty::<String>()),
            )
            .await;
        assert!(
            outcome.error.is_none() && outcome.exit_code == Some(0),
            "global exec admission must NOT remain frozen after overlay-off feature edit: {outcome:?}"
        );
    }

    #[test]
    fn status_exposes_sibling_attention_sentinel_and_person_view_preserves_it() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cfg = crate::config::test_fixture();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg.agent_id.clone(),
            "attn-box".into(),
            DaemonMode::Service,
            Some(cfg.tenant_id.clone()),
            Arc::new(AtomicBool::new(false)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        let sentinel = meshharbor_node_core::notify::raise_attention_at_with_reason(
            dir.path(),
            meshharbor_node_core::notify::REASON_AUTH,
            "Device token revoked — sign in again",
        )
        .unwrap();

        let status = state.status();
        assert_eq!(
            status.attention_reason.as_deref(),
            Some(meshharbor_node_core::notify::REASON_AUTH)
        );
        assert_eq!(
            status.attention_message.as_deref(),
            Some("Device token revoked — sign in again")
        );

        let filtered = tunnel_core::localapi::person_view(Response::Status(Box::new(status)));
        match filtered {
            Response::Status(s) => {
                assert_eq!(
                    s.attention_reason.as_deref(),
                    Some(meshharbor_node_core::notify::REASON_AUTH)
                );
                assert_eq!(
                    s.attention_message.as_deref(),
                    Some("Device token revoked — sign in again")
                );
            }
            other => panic!("expected Response::Status from person_view, got {other:?}"),
        }

        // Removing the sibling sentinel clears the daemon-reported fields when no
        // host-level sentinel exists.
        std::fs::remove_file(&sentinel).unwrap();
        if meshharbor_node_core::notify::read_any_attention().is_none() {
            let cleared = state.status();
            assert_eq!(cleared.attention_reason, None);
            assert_eq!(cleared.attention_message, None);
        }
    }

    #[tokio::test]
    async fn retire_primary_runtime_clears_overlay_view_node_id_and_attention_for_idle() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cfg = crate::config::test_fixture();
        crate::config::save(&cfg_path, &cfg).unwrap();

        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.77".into()),
            ..Default::default()
        });
        let (retire_tx, mut retire_rx) = watch::channel(false);
        let (drained_tx, drained_rx) = watch::channel(false);
        tokio::spawn(async move {
            let _ = retire_rx.changed().await;
            let _ = drained_tx.send(true);
        });

        let sentinel = meshharbor_node_core::notify::raise_attention_at_with_reason(
            dir.path(),
            meshharbor_node_core::notify::REASON_AUTH,
            "Needs reauth",
        )
        .unwrap();
        assert!(sentinel.exists());

        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            "aid-live".into(),
            "idle-box".into(),
            DaemonMode::Service,
            Some("tid-live".into()),
            Arc::new(AtomicBool::new(true)),
            ov_rx.clone(),
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path, Arc::new(tokio::sync::Mutex::new(())))
        .with_overlay_view_tx(ov_tx)
        .with_primary_retire(retire_tx, drained_rx);

        assert_eq!(state.status().overlay_ip.as_deref(), Some("100.64.0.77"));
        assert!(state.status().connected);
        assert_eq!(state.status().node_id, "aid-live");

        state.retire_primary_runtime().await.unwrap();

        assert_eq!(ov_rx.borrow().self_ip, None);
        assert!(!sentinel.exists(), "sibling ATTENTION sentinel must be cleared");
        let after = state.status();
        assert_eq!(after.node_id, "");
        assert_eq!(after.tenant_id, None);
        assert!(!after.connected);
        assert_eq!(after.overlay_ip, None);
        assert_eq!(after.attention_reason, None);
        assert_eq!(after.attention_message, None);
    }

    #[tokio::test]
    async fn sign_out_with_clear_guest_invites_enters_idle_and_profile_verbs_manage_store() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use meshharbor_node_core::profiles::{self, ProfileCredentialState};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        // Save profile A and profile B, leaving profile A active on config.toml.
        let mut cfg_b = crate::config::test_fixture();
        cfg_b.server_url = "https://beta.example.com".into();
        cfg_b.tenant_id = "tid-b".into();
        cfg_b.agent_id = "aid-b".into();
        cfg_b.agent_token = "tok-b".into();
        cfg_b.machine_name = "workstation".into();
        crate::config::save(&cfg_path, &cfg_b).unwrap();
        let m_b = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("bob@example.com".into()),
            None,
            Some("Beta Org".into()),
            None,
        )
        .unwrap();
        let pid_b = m_b.active_profile_id.clone().unwrap();
        profiles::snapshot_active_profile_secret(&cfg_path, &pid_b, &cfg_b, Some("Beta Org".into()))
            .unwrap();

        let mut cfg_a = crate::config::test_fixture();
        cfg_a.server_url = "https://alpha.example.com".into();
        cfg_a.tenant_id = "tid-a".into();
        cfg_a.agent_id = "aid-a".into();
        cfg_a.agent_token = "tok-a".into();
        cfg_a.machine_name = "workstation".into();
        // Attach a live temporary guest invitation org onto cfg_a!
        cfg_a.orgs.push(crate::config::OrgEntry {
            label: "guest-org".into(),
            server_url: "http://127.0.0.1:1".into(),
            ws_url: None,
            tenant_id: "tid-guest".into(),
            agent_id: "aid-guest".into(),
            agent_token: "tok-guest".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10888),
            machine_id: None,
        });
        crate::config::save(&cfg_path, &cfg_a).unwrap();
        let m_a = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@example.com".into()),
            None,
            Some("Alpha Org".into()),
            Some("100.64.0.10".into()),
        )
        .unwrap();
        let pid_a = m_a.active_profile_id.clone().unwrap();
        profiles::snapshot_active_profile_secret(&cfg_path, &pid_a, &cfg_a, Some("Alpha Org".into()))
            .unwrap();

        device_invite::write_marker_for(
            &cfg_path,
            "aid-guest",
            false,
            Some(&TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest Lab".into(),
                grants: vec![GrantInfo {
                    invite_id: "c".repeat(24),
                    inviter: "Inviter".into(),
                    org: "Guest Lab".into(),
                    access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();

        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.10".into()),
            ..Default::default()
        });
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg_a.agent_id.clone(),
            "workstation".into(),
            DaemonMode::Service,
            Some(cfg_a.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_overlay_view_tx(ov_tx);

        // 1. ProfileList returns both profiles sorted with A active.
        let gen_before_switch = match state.profile_list().await {
            Response::ProfileList {
                active_profile_id,
                generation,
                profiles,
                transition_pending,
            } => {
                assert!(!transition_pending);
                assert_eq!(active_profile_id.as_deref(), Some(pid_a.as_str()));
                assert_eq!(profiles.len(), 2);
                assert!(profiles[0].active && profiles[0].profile_id == pid_a);
                assert!(!profiles[1].active && profiles[1].profile_id == pid_b);
                generation
            }
            other => panic!("expected ProfileList, got {other:?}"),
        };

        // 2. ProfileDelete refuses active profile A.
        assert!(matches!(
            state.profile_delete(&pid_a).await,
            Response::Error { .. }
        ));

        // 3. ProfileSwitch rejects stale generation, succeeds on current generation.
        assert!(matches!(
            state
                .profile_switch(&pid_b, Some(gen_before_switch + 99))
                .await,
            Response::Error { .. }
        ));
        let gen_after_switch = match state
            .profile_switch(&pid_b, Some(gen_before_switch))
            .await
        {
            Response::ProfileSwitched {
                active_profile_id,
                generation,
                ..
            } => {
                assert_eq!(active_profile_id, pid_b);
                assert!(generation > gen_before_switch);
                generation
            }
            other => panic!("expected ProfileSwitched, got {other:?}"),
        };
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().agent_id,
            "aid-b"
        );
        // Active B now, so A can be deleted, or sign-out clears active B.
        match state.profile_delete(&pid_a).await {
            Response::ProfileDeleted {
                profile_id,
                generation,
            } => {
                assert_eq!(profile_id, pid_a);
                assert!(generation > gen_after_switch);
            }
            other => panic!("expected ProfileDeleted, got {other:?}"),
        }

        // 4. Re-plant guest org on config.toml and test sign_out_personal_with_options(clear_guest_invites = true):
        //    must NEVER promote guest invite; must clear guest grants and enter Idle!
        let mut with_guest = crate::config::load(&cfg_path).unwrap();
        with_guest.orgs.push(cfg_a.orgs[0].clone());
        crate::config::save(&cfg_path, &with_guest).unwrap();
        device_invite::write_marker_for(
            &cfg_path,
            "aid-guest",
            false,
            Some(&TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest Lab".into(),
                grants: vec![],
            }),
        )
        .unwrap();

        match state
            .sign_out_personal_with_options(None, None, None, true)
            .await
        {
            Response::PersonalSignedOut(res) => {
                assert!(res.signed_out);
                assert!(!res.stale);
                assert!(
                    !res.promoted_temporary,
                    "clear_guest_invites=true must never auto-promote a guest invite"
                );
            }
            other => panic!("expected PersonalSignedOut, got {other:?}"),
        }

        let after_cfg = crate::config::load(&cfg_path).unwrap();
        assert!(after_cfg.is_standby(), "must land cleanly in Idle standby");
        assert!(after_cfg.orgs.is_empty(), "guest orgs must be cleared");
        assert!(
            !device_invite::marker_path(&cfg_path).exists(),
            "temporary.json must be cleared"
        );
        let manifest_after = profiles::load_manifest_for_config(&cfg_path).unwrap();
        assert_eq!(manifest_after.active_profile_id, None);
        let prof_b = manifest_after
            .profiles
            .iter()
            .find(|p| p.profile_id == pid_b)
            .unwrap();
        assert_eq!(prof_b.credential_state, ProfileCredentialState::SignedOut);
        assert!(!prof_b.has_saved_credentials);
    }

    #[tokio::test]
    async fn profile_switch_fences_and_drains_outgoing_a_before_committing_b_and_defers_commit_on_drain_err()
    {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::profiles;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg_a = crate::config::test_fixture();
        cfg_a.server_url = "https://alpha.example".into();
        cfg_a.tenant_id = "tid-a".into();
        cfg_a.agent_id = "aid-a".into();
        cfg_a.agent_token = "tok-a".into();
        crate::config::save(&cfg_path, &cfg_a).unwrap();
        let m_a = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("a@example.com".into()),
            Some("sub-a".into()),
            Some("Alpha".into()),
            None,
        )
        .unwrap();
        let pid_a = m_a.active_profile_id.clone().unwrap();

        let mut cfg_b = crate::config::test_fixture();
        cfg_b.server_url = "https://beta.example".into();
        cfg_b.tenant_id = "tid-b".into();
        cfg_b.agent_id = "aid-b".into();
        cfg_b.agent_token = "tok-b".into();
        let m_b = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("b@example.com".into()),
            Some("sub-b".into()),
            Some("Beta".into()),
            None,
        )
        .unwrap();
        let pid_b = m_b.active_profile_id.clone().unwrap();
        let (m_back, _sec_a) = profiles::activate_profile_in_config(&cfg_path, &pid_a, None).unwrap();
        let gen_a = m_back.generation;

        // Observe disk config AT THE EXACT MOMENT retire_primary_runtime begins draining A:
        // config.toml MUST STILL hold A (not B), and manifest MUST already have pending_transition!
        let (retire_tx, mut retire_rx) = watch::channel(false);
        let (drained_tx, drained_rx) = watch::channel(false);
        let cfg_path_obs = cfg_path.clone();
        let pid_b_obs = pid_b.clone();
        let obs_task = tokio::spawn(async move {
            let _ = retire_rx.changed().await;
            let disk_during_drain = crate::config::load(&cfg_path_obs).unwrap();
            assert_eq!(
                disk_during_drain.agent_id, "aid-a",
                "config.toml must still hold A while A is draining (fence & drain BEFORE commit)"
            );
            let manifest_during_drain = profiles::load_manifest_for_config(&cfg_path_obs).unwrap();
            assert_eq!(
                manifest_during_drain
                    .pending_transition
                    .as_ref()
                    .map(|p| p.target_profile_id.as_str()),
                Some(pid_b_obs.as_str()),
                "pending_transition must be recorded before draining A"
            );
            // Drop drained_tx WITHOUT setting true so retire_primary_runtime returns Err!
            drop(drained_tx);
        });

        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.10".into()),
            ..Default::default()
        });
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let restart = RestartHandle::new(
            crate::supervision::Supervision::Launchd,
            shutdown_tx,
            Instant::now(),
            crate::supervision::restart_record_path(&cfg_path),
        );
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg_a.agent_id.clone(),
            "switch-box".into(),
            DaemonMode::Service,
            Some(cfg_a.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_overlay_view_tx(ov_tx)
        .with_primary_retire(retire_tx, drained_rx)
        .with_restart(restart.clone());

        // When primary drain returns Err, profile_switch MUST NOT commit B over live A:
        // it leaves pending_transition durable, arms supervisor restart, and returns Response::Error.
        let resp = state.profile_switch(&pid_b, Some(gen_a)).await;
        obs_task.await.unwrap();
        match resp {
            Response::Error { message } => {
                assert!(
                    message.contains("drain") || message.contains("restarts"),
                    "unexpected error message: {message}"
                );
            }
            other => panic!("expected Response::Error on failed drain, got {other:?}"),
        }
        assert!(state.is_primary_retired());
        assert_eq!(
            crate::config::load(&cfg_path).unwrap().agent_id,
            "aid-a",
            "config.toml MUST still hold A when drain fails (never overwrite live A with B)"
        );
        let manifest_after = profiles::load_manifest_for_config(&cfg_path).unwrap();
        assert_eq!(
            manifest_after.active_profile_id.as_deref(),
            Some(pid_a.as_str())
        );
        assert_eq!(
            manifest_after
                .pending_transition
                .as_ref()
                .map(|p| p.target_profile_id.as_str()),
            Some(pid_b.as_str()),
            "pending_transition must stay durable so boot recovery finishes cleanly"
        );
        assert!(
            restart.accepted_exit_code().is_some(),
            "supervisor restart must be armed so boot recovery finishes"
        );
        tokio::time::timeout(Duration::from_secs(1), async {
            while !*shutdown_rx.borrow() {
                shutdown_rx.changed().await.unwrap();
            }
        })
        .await
        .expect("armed supervisor restart must commit shutdown");

        // Next startup boot recovery completes the deferred pending_transition cleanly.
        let recovered = profiles::recover_pending_transition(&cfg_path)
            .unwrap()
            .expect("pending_transition should recover at startup");
        assert_eq!(recovered.active_profile_id.as_deref(), Some(pid_b.as_str()));
        assert_eq!(recovered.pending_transition, None);
        assert_eq!(crate::config::load(&cfg_path).unwrap().agent_id, "aid-b");
    }

    #[tokio::test]
    async fn profile_switch_commits_b_after_clean_primary_drain() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::profiles;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg_a = crate::config::test_fixture();
        cfg_a.server_url = "https://alpha.example".into();
        cfg_a.tenant_id = "tid-a".into();
        cfg_a.agent_id = "aid-a".into();
        cfg_a.agent_token = "tok-a".into();
        crate::config::save(&cfg_path, &cfg_a).unwrap();
        let m_a = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("a@example.com".into()),
            Some("sub-a".into()),
            Some("Alpha".into()),
            None,
        )
        .unwrap();
        let pid_a = m_a.active_profile_id.clone().unwrap();

        let mut cfg_b = crate::config::test_fixture();
        cfg_b.server_url = "https://beta.example".into();
        cfg_b.tenant_id = "tid-b".into();
        cfg_b.agent_id = "aid-b".into();
        cfg_b.agent_token = "tok-b".into();
        let m_b = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("b@example.com".into()),
            Some("sub-b".into()),
            Some("Beta".into()),
            None,
        )
        .unwrap();
        let pid_b = m_b.active_profile_id.clone().unwrap();
        let (m_back, _sec_a) = profiles::activate_profile_in_config(&cfg_path, &pid_a, None).unwrap();
        let gen_a = m_back.generation;

        let (retire_tx, mut retire_rx) = watch::channel(false);
        let (drained_tx, drained_rx) = watch::channel(false);
        let cfg_path_obs = cfg_path.clone();
        let obs_task = tokio::spawn(async move {
            let _ = retire_rx.changed().await;
            assert_eq!(
                crate::config::load(&cfg_path_obs).unwrap().agent_id,
                "aid-a"
            );
            let _ = drained_tx.send(true);
        });

        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.10".into()),
            ..Default::default()
        });
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = DaemonState::new(
            cfg_a.agent_id.clone(),
            "switch-box".into(),
            DaemonMode::Service,
            Some(cfg_a.tenant_id.clone()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_overlay_view_tx(ov_tx)
        .with_primary_retire(retire_tx, drained_rx);

        let resp = state.profile_switch(&pid_b, Some(gen_a)).await;
        obs_task.await.unwrap();
        match resp {
            Response::ProfileSwitched {
                active_profile_id,
                generation,
                ..
            } => {
                assert_eq!(active_profile_id, pid_b);
                assert!(generation > gen_a);
            }
            other => panic!("expected Response::ProfileSwitched, got {other:?}"),
        }
        assert!(state.is_primary_retired());
        assert_eq!(crate::config::load(&cfg_path).unwrap().agent_id, "aid-b");
        let manifest_after = profiles::load_manifest_for_config(&cfg_path).unwrap();
        assert_eq!(manifest_after.active_profile_id.as_deref(), Some(pid_b.as_str()));
        assert_eq!(manifest_after.pending_transition, None);
    }

    #[tokio::test]
    async fn sign_out_clear_guest_cuts_local_access_and_commits_standby_before_network_leave() {
        let _adm_guard = ReloadAdmissionGuard::acquire().await;
        use meshharbor_node_core::device_invite::{self, GrantInfo, TemporaryInfo};
        use meshharbor_node_core::profiles;
        use tokio::io::AsyncWriteExt as _;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        // Bind a local TCP listener that accepts the HTTP leave request and stalls briefly
        // so we can observe local state BEFORE the network call finishes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (hit_tx, mut hit_rx) = tokio::sync::mpsc::channel::<()>(1);
        let srv_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let _ = hit_tx.send(()).await;
                tokio::time::sleep(Duration::from_millis(150)).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            }
        });

        let mut cfg = crate::config::test_fixture();
        cfg.allow_plaintext_server = true;
        cfg.server_url = format!("http://{addr}");
        cfg.tenant_id = "tid-p".into();
        cfg.agent_id = "aid-p".into();
        cfg.agent_token = "tok-p".into();
        cfg.orgs.push(crate::config::OrgEntry {
            label: "guest-sec".into(),
            server_url: format!("http://{addr}"),
            ws_url: None,
            tenant_id: "tid-g".into(),
            agent_id: "aid-g".into(),
            agent_token: "tok-g".into(),
            enabled: true,
            overlay_mode: crate::config::OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10899),
            machine_id: None,
        });
        crate::config::save(&cfg_path, &cfg).unwrap();
        let m = profiles::upsert_active_from_config(
            &cfg_path,
            &cfg,
            Some("p@example.com".into()),
            Some("sub-p".into()),
            Some("Primary".into()),
            None,
        )
        .unwrap();
        let pid = m.active_profile_id.unwrap();

        device_invite::write_marker_for(
            &cfg_path,
            "aid-g",
            false,
            Some(&TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest Sec".into(),
                grants: vec![GrantInfo {
                    invite_id: "d".repeat(24),
                    inviter: "Inviter".into(),
                    org: "Guest Sec".into(),
                    access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                    features: None,
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();

        let (sec_stop_tx, sec_stop_rx) = watch::channel(false);
        let org_stops: OrgStopRegistry = Arc::new(Mutex::new(std::collections::HashMap::from([(
            "guest-sec".into(),
            sec_stop_tx,
        )])));
        let org_reg: OrgStatusRegistry = Arc::new(Mutex::new(vec![OrgRuntime {
            label: "guest-sec".into(),
            server_url: format!("http://{addr}"),
            tenant_id: "tid-g".into(),
            agent_id: "aid-g".into(),
            primary: false,
            enabled: true,
            connected: Arc::new(AtomicBool::new(true)),
            terminal_error: Arc::new(Mutex::new(None)),
            updates_ignored: Arc::new(std::sync::atomic::AtomicU32::new(0)),
            overlay_mode: "netstack",
            token: crate::token_slot::TokenSlot::new("tok-g"),
            live_netmap_applied: Arc::new(AtomicBool::new(true)),
        }]));
        let org_http: crate::self_view::OrgHttpRegistry = Arc::new(Mutex::new(vec![
            crate::self_view::OrgHttp::secondary(
                &cfg.orgs[0],
                true,
                crate::token_slot::TokenSlot::new("tok-g"),
            ),
        ]));
        let (_sec_ov_tx, sec_ov_rx) = watch::channel(OverlayView::default());
        let org_views: OrgViewRegistry =
            Arc::new(Mutex::new(vec![("guest-sec".into(), sec_ov_rx)]));

        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.10".into()),
            ..Default::default()
        });
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();
        let state = Arc::new(
            DaemonState::new(
                cfg.agent_id.clone(),
                "box".into(),
                DaemonMode::Service,
                Some(cfg.tenant_id.clone()),
                Arc::new(AtomicBool::new(true)),
                ov_rx,
                consent,
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
            .with_overlay_view_tx(ov_tx)
            .with_orgs(org_reg.clone())
            .with_org_http(org_http.clone())
            .with_org_views(org_views.clone())
            .with_org_stops(org_stops),
        );

        let state_call = Arc::clone(&state);
        let call = tokio::spawn(async move {
            state_call
                .sign_out_personal_with_options(None, None, None, true)
                .await
        });

        // At the moment the HTTP leave arrives at the server, local access MUST ALREADY be cut!
        tokio::time::timeout(Duration::from_secs(2), hit_rx.recv())
            .await
            .expect("server should receive best-effort leave")
            .expect("hit_tx");
        assert!(state.is_primary_retired());
        assert!(*sec_stop_rx.borrow(), "secondary guest loop must be stopped before HTTP leave");
        assert!(org_reg.lock().unwrap().is_empty(), "orgs must be cleared before HTTP leave");
        assert!(org_http.lock().unwrap().is_empty(), "org_http must be cleared before HTTP leave");
        assert!(org_views.lock().unwrap().is_empty(), "org_views must be cleared before HTTP leave");
        assert!(
            crate::config::load(&cfg_path).unwrap().is_standby(),
            "config.toml must already be standby before HTTP leave"
        );
        assert!(
            !device_invite::marker_path(&cfg_path).exists(),
            "temporary.json must already be deleted before HTTP leave"
        );
        let m_during_http = profiles::load_manifest_for_config(&cfg_path).unwrap();
        assert_eq!(m_during_http.active_profile_id, None);
        assert_eq!(
            m_during_http
                .profiles
                .iter()
                .find(|p| p.profile_id == pid)
                .unwrap()
                .credential_state,
            profiles::ProfileCredentialState::SignedOut
        );

        let resp = call.await.unwrap();
        assert!(matches!(
            resp,
            Response::PersonalSignedOut(tunnel_core::localapi::PersonalSignOutResult {
                signed_out: true,
                stale: false,
                promoted_temporary: false,
                ..
            })
        ));
        let _ = srv_task.await;
    }

    #[test]
    fn daemon_state_encoder_caps_gates_standby_and_guest_states() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let consent = crate::consent::ConsentBroker::new(
            crate::consent::Mode::AutoGrant,
            dir.path().to_path_buf(),
        )
        .unwrap();

        // Standby (empty node_id) -> not_probed with empty capabilities.
        let standby = DaemonState::new(
            String::new(),
            "idle-box".into(),
            DaemonMode::Service,
            None,
            Arc::new(AtomicBool::new(false)),
            ov_rx.clone(),
            consent.clone(),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));
        let caps = standby.encoder_caps().unwrap();
        assert_eq!(caps.state, "not_probed");
        assert!(caps.cells.is_empty());
        assert!(caps.denied.is_empty());
        assert_eq!(caps.encoder_preference, None);

        // Invited-only guest primary -> not_probed.
        meshharbor_node_core::device_invite::write_marker_for(
            &cfg_path,
            "aid-guest-only",
            true,
            Some(&meshharbor_node_core::device_invite::TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest".into(),
                grants: vec![],
            }),
        )
        .unwrap();
        let guest = DaemonState::new(
            "aid-guest-only".into(),
            "guest-box".into(),
            DaemonMode::Service,
            Some("tid-g".into()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent,
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path, Arc::new(tokio::sync::Mutex::new(())))
        .with_startup_config_generation(Some("gen-1".into()));
        let guest_caps = guest.encoder_caps().unwrap();
        assert_eq!(guest_caps.state, "not_probed");
        assert!(guest_caps.cells.is_empty());
    }

    #[tokio::test]
    async fn service_http_proxy_offline_fallback_and_guest_isolation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut total = 0usize;
                    loop {
                        let Ok(n) = s.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        total += n;
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let cl = head
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            while total < pos + 4 + cl {
                                let Ok(m) = s.read(&mut buf[total..]).await else {
                                    return;
                                };
                                if m == 0 {
                                    break;
                                }
                                total += m;
                            }
                            break;
                        }
                    }
                    let req_text = String::from_utf8_lossy(&buf[..total]);
                    let first_line = req_text.lines().next().unwrap_or("");
                    assert!(
                        req_text.contains("authorization: Bearer tok-services")
                            || req_text.contains("Authorization: Bearer tok-services"),
                        "missing bearer auth: {req_text}"
                    );
                    let body = if first_line.starts_with("POST /api/agent/self/services ") {
                        serde_json::json!({
                            "service_id": "svc-pg-1",
                            "name": "pg",
                            "fqdn": "pg.svc.acme.meshharbor.net",
                            "vip_v4": "100.127.0.1",
                            "vip_v6": "fd72:6f6f:6d6c::7f00:1",
                            "listen_port": 5432,
                            "proto": "tcp",
                            "revision": 7
                        })
                        .to_string()
                    } else if first_line.starts_with("GET /api/agent/self/services/pg ") {
                        serde_json::json!({
                            "service_id": "svc-pg-1",
                            "name": "pg",
                            "fqdn": "pg.svc.acme.meshharbor.net",
                            "vip_v4": "100.127.0.1",
                            "vip_v6": null,
                            "listen_port": 5432,
                            "proto": "tcp",
                            "revision": 7,
                            "endpoints": [{
                                "gateway_node_id": "aid-perm",
                                "gateway_name": "db-box",
                                "gateway_overlay_ip": "100.64.0.2",
                                "enabled": true,
                                "online": true
                            }]
                        })
                        .to_string()
                    } else if first_line.starts_with("GET /api/agent/self/services ") {
                        serde_json::json!({
                            "services": [{
                                "service_id": "svc-pg-1",
                                "name": "pg",
                                "fqdn": "pg.svc.acme.meshharbor.net",
                                "vip_v4": "100.127.0.1",
                                "vip_v6": null,
                                "listen_port": 5432,
                                "proto": "tcp",
                                "gateway_count": 1,
                                "healthy": true,
                                "revision": 7,
                                "target_summary": "192.168.10.25:5432"
                            }]
                        })
                        .to_string()
                    } else if first_line.starts_with("DELETE /api/agent/self/services/pg ") {
                        serde_json::json!({
                            "removed": true,
                            "name": "pg"
                        })
                        .to_string()
                    } else {
                        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}";
                        let _ = s.write_all(resp.as_bytes()).await;
                        return;
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cached_svc = ServiceView {
            service_id: "svc-pg-1".into(),
            name: "pg".into(),
            fqdn: "pg.svc.acme.meshharbor.net".into(),
            vip_v4: "100.127.0.1".into(),
            vip_v6: None,
            listen_port: 5432,
            proto: "tcp".into(),
            healthy: true,
            gateway_count: 1,
            is_local_gateway: true,
            revision: 7,
        };
        let connected = Arc::new(AtomicBool::new(true));
        let (_ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.2".into()),
            services: vec![cached_svc.clone()],
            ..Default::default()
        });
        let registry: crate::self_view::OrgHttpRegistry =
            Arc::new(Mutex::new(vec![crate::self_view::OrgHttp {
                label: "primary".into(),
                server_url: format!("http://{addr}"),
                token: crate::token_slot::TokenSlot::new("tok-services"),
                primary: true,
                enabled: true,
            }]));
        let st = DaemonState::new(
            "aid-perm".into(),
            "db-box".into(),
            DaemonMode::Service,
            Some("tid-perm".into()),
            Arc::clone(&connected),
            ov_rx.clone(),
            consent_broker("services-perm"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_org_http(registry);

        assert!(matches!(
            st.grants_pair(None).await,
            Response::Error { ref message } if message.contains("HTTPS enrollment")
        ));
        match st
            .service_expose(
                "pg",
                "tcp",
                5432,
                "lan",
                Some("192.168.10.25"),
                Some(5432),
                None,
            )
            .await
        {
            Response::ServiceExposed {
                service_id,
                vip_v4,
                revision,
                ..
            } => {
                assert_eq!(service_id, "svc-pg-1");
                assert_eq!(vip_v4, "100.127.0.1");
                assert_eq!(revision, 7);
            }
            other => panic!("expected ServiceExposed, got {other:?}"),
        }

        match st.service_list().await {
            Response::ServiceList { services, cached } => {
                assert!(!cached);
                assert_eq!(services.len(), 1);
                assert!(services[0].is_local_gateway);
            }
            other => panic!("expected online ServiceList, got {other:?}"),
        }

        match st.service_status("pg").await {
            Response::ServiceStatus { endpoints, .. } => {
                assert_eq!(endpoints.len(), 1);
                assert_eq!(endpoints[0].gateway_name, "db-box");
            }
            other => panic!("expected ServiceStatus, got {other:?}"),
        }

        // Offline fallback to OverlayView.services when disconnected
        connected.store(false, Ordering::SeqCst);
        match st.service_list().await {
            Response::ServiceList { services, cached } => {
                assert!(cached);
                assert_eq!(services, vec![cached_svc]);
            }
            other => panic!("expected cached ServiceList, got {other:?}"),
        }
        connected.store(true, Ordering::SeqCst);

        match st.service_remove("pg").await {
            Response::ServiceRemoved { name, removed } => {
                assert_eq!(name, "pg");
                assert!(removed);
            }
            other => panic!("expected ServiceRemoved, got {other:?}"),
        }

        // Guest temporary enrollment must be isolated from pairing and org services.
        meshharbor_node_core::device_invite::write_marker_for(
            &cfg_path,
            "aid-perm",
            true,
            Some(&meshharbor_node_core::device_invite::TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest".into(),
                grants: vec![],
            }),
        )
        .unwrap();
        assert!(matches!(
            st.grants_pair(None).await,
            Response::Error { ref message } if message.contains("temporary guest")
        ));
        assert!(matches!(
            st.service_expose("pg", "tcp", 5432, "loopback", None, Some(5432), None)
                .await,
            Response::Error { .. }
        ));
        match st.service_list().await {
            Response::ServiceList { services, cached } => {
                assert!(services.is_empty());
                assert!(!cached);
            }
            other => panic!("expected empty ServiceList for guest, got {other:?}"),
        }

        srv.abort();
    }

    #[tokio::test]
    async fn public_ingress_expose_proxies_to_server_and_blocks_guests_and_retired() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let captured = Arc::new(Mutex::new(None::<serde_json::Value>));
        let captured_srv = Arc::clone(&captured);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let captured_req = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut total = 0usize;
                    let mut header_end = None;
                    let mut content_len = 0usize;
                    loop {
                        let n = match s.read(&mut buf[total..]).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        total += n;
                        if header_end.is_none()
                            && let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n")
                        {
                            header_end = Some(pos + 4);
                            let hdr = String::from_utf8_lossy(&buf[..pos]);
                            for line in hdr.lines() {
                                if let Some((k, v)) = line.split_once(':')
                                    && k.eq_ignore_ascii_case("content-length")
                                {
                                    content_len = v.trim().parse().unwrap_or(0);
                                }
                            }
                        }
                        if let Some(he) = header_end
                            && total >= he + content_len
                        {
                            break;
                        }
                    }
                    let req_text = String::from_utf8_lossy(&buf[..total]);
                    let first_line = req_text.lines().next().unwrap_or("");
                    assert!(
                        first_line.starts_with("POST /api/agent/self/public-ingress "),
                        "unexpected request line: {first_line}"
                    );
                    assert!(
                        req_text.contains("authorization: Bearer tok-ingress")
                            || req_text.contains("Authorization: Bearer tok-ingress"),
                        "missing bearer auth: {req_text}"
                    );
                    if let Some(he) = header_end {
                        let parsed: serde_json::Value =
                            serde_json::from_slice(&buf[he..he + content_len]).unwrap();
                        *captured_req.lock().unwrap() = Some(parsed);
                    }
                    let body = serde_json::json!({
                        "id": "676000000000000000000009",
                        "slug": "siat63-jupyter",
                        "public_url": "https://www.itachi.fans/meshharbor/s/siat63-jupyter/",
                        "custom_domain": "jupyter.itachi.fans",
                        "custom_domain_url": "https://jupyter.itachi.fans/",
                        "edge_display_name": "Isvoro(HK)",
                        "edge_public_ip": "38.76.210.186",
                        "vip_v4": "100.65.72.41",
                        "listen_port": 8888,
                        "access_mode": "password",
                        "expires_at": "2026-12-24T12:00:00Z",
                        "revision": 3
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let connected = Arc::new(AtomicBool::new(true));
        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let registry: crate::self_view::OrgHttpRegistry =
            Arc::new(Mutex::new(vec![crate::self_view::OrgHttp {
                label: "primary".into(),
                server_url: format!("http://{addr}"),
                token: crate::token_slot::TokenSlot::new("tok-ingress"),
                primary: true,
                enabled: true,
            }]));
        let retired = Arc::new(AtomicBool::new(false));
        let st = DaemonState::new(
            "aid-perm".into(),
            "siat63".into(),
            DaemonMode::Service,
            Some("tid-perm".into()),
            Arc::clone(&connected),
            ov_rx,
            consent_broker("ingress-perm"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_org_http(registry)
        .with_primary_retired_flag(Arc::clone(&retired));

        let valid_params = PublicIngressExposeParams {
            service_name: "jupyter".into(),
            display_name: "SIAT63 JupyterLab".into(),
            slug: "siat63-jupyter".into(),
            custom_domain: Some("jupyter.itachi.fans".into()),
            target: ServiceTargetWire::Loopback {
                port: 8888,
                bind_ip: None,
            },
            listen_port: 8888,
            edge: Some("isvoro-hk".into()),
            upstream_scheme: "http".into(),
            strip_prefix: true,
            access_mode: "password".into(),
            password: Some("s3cr3t".into()),
            ip_allowlist: vec!["203.0.113.0/24".into()],
            rate_limit_rpm: 600,
            expires_in_secs: Some(604_800),
        };

        // Invalid params rejected before hitting server.
        let mut missing_pw = valid_params.clone();
        missing_pw.password = None;
        assert!(matches!(
            st.public_ingress_expose(missing_pw).await,
            Response::Error { .. }
        ));
        assert!(captured.lock().unwrap().is_none());

        // Valid request succeeds and forwards exact contract JSON.
        match st.public_ingress_expose(valid_params.clone()).await {
            Response::PublicIngressExposed(info) => {
                assert_eq!(info.id, "676000000000000000000009");
                assert_eq!(info.slug, "siat63-jupyter");
                assert_eq!(
                    info.public_url,
                    "https://www.itachi.fans/meshharbor/s/siat63-jupyter/"
                );
                assert_eq!(info.custom_domain.as_deref(), Some("jupyter.itachi.fans"));
                assert_eq!(
                    info.custom_domain_url.as_deref(),
                    Some("https://jupyter.itachi.fans/")
                );
                assert_eq!(info.edge_display_name, "Isvoro(HK)");
                assert_eq!(info.edge_public_ip.as_deref(), Some("38.76.210.186"));
                assert_eq!(info.vip_v4, "100.65.72.41");
                assert_eq!(info.listen_port, 8888);
                assert_eq!(info.access_mode, "password");
                assert_eq!(info.expires_at.as_deref(), Some("2026-12-24T12:00:00Z"));
                assert_eq!(info.revision, 3);
            }
            other => panic!("expected PublicIngressExposed, got {other:?}"),
        }
        let sent = captured.lock().unwrap().clone().expect("captured payload");
        assert_eq!(sent["service_name"], "jupyter");
        assert_eq!(sent["slug"], "siat63-jupyter");
        assert_eq!(sent["target"]["kind"], "loopback");
        assert_eq!(sent["target"]["port"], 8888);
        assert_eq!(sent["access_mode"], "password");
        assert_eq!(sent["password"], "s3cr3t");
        assert_eq!(sent["expires_in_secs"], 604_800);

        // Temporary guest device must be refused.
        meshharbor_node_core::device_invite::write_marker_for(
            &cfg_path,
            "aid-perm",
            true,
            Some(&meshharbor_node_core::device_invite::TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest".into(),
                grants: vec![],
            }),
        )
        .unwrap();
        assert!(matches!(
            st.public_ingress_expose(valid_params.clone()).await,
            Response::Error { ref message } if message.contains("temporary guest")
        ));

        // Retired primary must be refused.
        retired.store(true, Ordering::SeqCst);
        assert!(matches!(
            st.public_ingress_expose(valid_params).await,
            Response::Error { .. }
        ));

        srv.abort();
    }

    #[tokio::test]
    async fn why_diag_inspects_identity_dns_socks5_guest_isolation_and_carrier() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut peer_relayed = PeerInfo {
            node_id: "n-ssh".into(),
            name: "build-box".into(),
            org: String::new(),
            overlay_ip: Some("100.64.0.8".into()),
            overlay_ip6: None,
            online: true,
            connection: ConnectionType::Relay,
            upgrading: false,
            stalled: false,
            relay_kind: Some("derp".into()),
            relay_transport: Some("tcp".into()),
            relay_server: Some("derp.example:443".into()),
            rtt_ms: Some(95),
            last_seen_ms: None,
            agent_id: None,
            relay_local: None,
            relay_dst: None,
            debug: None,
            why: None,
            probes: Vec::new(),
        };
        let svc = ServiceView {
            service_id: "svc-1".into(),
            name: "pg".into(),
            fqdn: "pg.svc.acme.meshharbor.net".into(),
            vip_v4: "100.127.0.1".into(),
            vip_v6: None,
            listen_port: 5432,
            proto: "tcp".into(),
            healthy: true,
            gateway_count: 1,
            is_local_gateway: false,
            revision: 1,
        };
        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.2".into()),
            overlay_socks5_port: Some(1089),
            peers: vec![peer_relayed.clone()],
            dns: Some(tunnel_core::localapi::DnsStatus {
                self_name: None,
                self_name_revision: None,
                magic_domain: "acme.meshharbor.net".into(),
                resolver_bound: true,
                os_steer_active: true,
                upstream: "1.1.1.1:53".into(),
                answer_aaaa: false,
                os_steer_bypassed: Some("static /etc/resolv.conf".into()),
            }),
            services: vec![svc],
            ..Default::default()
        });
        let st = DaemonState::new(
            "aid-perm".into(),
            "devbox".into(),
            DaemonMode::Service,
            Some("tid-perm".into()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent_broker("why-diag"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
        .with_startup_config_generation(Some("gen-1".into()));

        // Permanent device checking SSH onto a DERP-relayed peer
        let ssh_rep = st.build_why_diag("alice@build-box", WhyMode::Ssh);
        assert_eq!(ssh_rep.identity_kind, "permanent");
        assert_eq!(ssh_rep.target_kind, "peer");
        assert_eq!(ssh_rep.resolved_name.as_deref(), Some("build-box"));
        assert_eq!(ssh_rep.overlay_socks5_port, Some(1089));
        assert!(
            ssh_rep
                .dns_summary
                .as_deref()
                .is_some_and(|d| d.contains("BYPASSED") && d.contains("1089")),
            "{:?}",
            ssh_rep.dns_summary
        );
        assert_eq!(ssh_rep.status, "degraded"); // DERP fallback warning
        assert!(
            ssh_rep
                .transport_summary
                .as_deref()
                .is_some_and(|t| t.contains("derp")),
            "{:?}",
            ssh_rep.transport_summary
        );

        // Permanent device checking published service
        let svc_rep = st.build_why_diag("pg", WhyMode::Service);
        assert_eq!(svc_rep.target_kind, "service");
        assert_eq!(svc_rep.resolved_ip.as_deref(), Some("100.127.0.1"));
        assert_eq!(svc_rep.status, "ok");

        // Stalled peer blocks CP
        peer_relayed.stalled = true;
        ov_tx.send_modify(|v| v.peers = vec![peer_relayed]);
        let cp_rep = st.build_why_diag("build-box", WhyMode::Cp);
        assert_eq!(cp_rep.status, "blocked");
        assert!(
            cp_rep
                .blocking_reason
                .as_deref()
                .is_some_and(|b| b.contains("Stalled")),
            "{:?}",
            cp_rep.blocking_reason
        );

        // Temporary guest device isolated from services and with disabled `files`
        let mut guest_features = meshharbor_remote_control::models::DeviceAccessFeatures::all();
        guest_features.files = false;
        meshharbor_node_core::device_invite::write_marker_for(
            &cfg_path,
            "aid-perm",
            true,
            Some(&meshharbor_node_core::device_invite::TemporaryInfo {
                access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                inviter: "Inviter".into(),
                org: "Guest".into(),
                grants: vec![meshharbor_node_core::device_invite::GrantInfo {
                    invite_id: "65f000000000000000000011".into(),
                    inviter: "Inviter".into(),
                    org: "Guest".into(),
                    access_until_ms: (unix_now_ms() as i64) + 3_600_000,
                    features: Some(guest_features),
                    features_revision: 1,
                    revocation_pending: false,
                }],
            }),
        )
        .unwrap();

        let guest_svc = st.build_why_diag("pg", WhyMode::Service);
        assert_eq!(guest_svc.identity_kind, "guest_temporary");
        assert!(guest_svc.is_temporary_guest);
        assert_eq!(guest_svc.status, "blocked");
        assert_eq!(guest_svc.target_kind, "unresolved");

        let guest_cp = st.build_why_diag("build-box", WhyMode::Cp);
        assert_eq!(guest_cp.status, "blocked");
        assert!(
            guest_cp
                .policy_summary
                .as_deref()
                .is_some_and(|p| p.contains("disables `files`")),
            "{:?}",
            guest_cp.policy_summary
        );
    }

    #[tokio::test]
    async fn why_diag_service_mode_uses_service_not_same_named_peer() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut peer_named_pg = PeerInfo {
            node_id: "n-pg".into(),
            name: "pg".into(),
            org: String::new(),
            overlay_ip: Some("100.64.0.99".into()),
            overlay_ip6: None,
            online: false,
            connection: ConnectionType::Blocked,
            upgrading: false,
            stalled: true,
            relay_kind: None,
            relay_transport: None,
            relay_server: None,
            rtt_ms: None,
            last_seen_ms: None,
            agent_id: None,
            relay_local: None,
            relay_dst: None,
            debug: None,
            why: None,
            probes: Vec::new(),
        };
        let mut svc_pg = ServiceView {
            service_id: "svc-pg".into(),
            name: "pg".into(),
            fqdn: "pg.svc.acme.meshharbor.net".into(),
            vip_v4: "100.127.0.10".into(),
            vip_v6: None,
            listen_port: 5432,
            proto: "tcp".into(),
            healthy: true,
            gateway_count: 1,
            is_local_gateway: false,
            revision: 3,
        };
        let (ov_tx, ov_rx) = watch::channel(OverlayView {
            self_ip: Some("100.64.0.2".into()),
            overlay_socks5_port: Some(1089),
            peers: vec![peer_named_pg.clone()],
            services: vec![svc_pg.clone()],
            ..Default::default()
        });
        let st = DaemonState::new(
            "aid-perm".into(),
            "devbox".into(),
            DaemonMode::Service,
            Some("tid-perm".into()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent_broker("why-diag-collision"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(cfg_path, Arc::new(tokio::sync::Mutex::new(())))
        .with_startup_config_generation(Some("gen-1".into()));

        // Case 1: peer `pg` is offline/stalled/blocked, service `pg` is healthy -> WhyMode::Service must pass!
        let rep_ok = st.build_why_diag("pg", WhyMode::Service);
        assert_eq!(rep_ok.target_kind, "service");
        assert_eq!(rep_ok.status, "ok");
        assert_eq!(rep_ok.resolved_ip.as_deref(), Some("100.127.0.10"));
        assert!(rep_ok.peer_connection.is_none());
        assert!(
            rep_ok
                .transport_summary
                .as_deref()
                .is_some_and(|t| t.contains("VIP 100.127.0.10 reachable")),
            "{:?}",
            rep_ok.transport_summary
        );

        // Case 2: peer `pg` is healthy Direct, service `pg` has no healthy gateway -> WhyMode::Service must fail!
        peer_named_pg.online = true;
        peer_named_pg.stalled = false;
        peer_named_pg.connection = ConnectionType::Direct;
        svc_pg.healthy = false;
        ov_tx.send_modify(|v| {
            v.peers = vec![peer_named_pg];
            v.services = vec![svc_pg];
        });
        let rep_fail = st.build_why_diag("pg", WhyMode::Service);
        assert_eq!(rep_fail.target_kind, "service");
        assert_eq!(rep_fail.status, "blocked");
        assert!(rep_fail.peer_connection.is_none());
        assert!(
            rep_fail
                .transport_summary
                .as_deref()
                .is_some_and(|t| t.contains("no healthy gateway")),
            "{:?}",
            rep_fail.transport_summary
        );
    }

    #[tokio::test]
    async fn service_expose_preserves_loopback_bind_ip_and_rejects_udp_unix_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(tokio::sync::Mutex::new(Vec::<serde_json::Value>::new()));
        let captured_srv = Arc::clone(&captured);

        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let captured_conn = Arc::clone(&captured_srv);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let mut total = 0usize;
                    loop {
                        let Ok(n) = s.read(&mut buf[total..]).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        total += n;
                        if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                            let headers = String::from_utf8_lossy(&buf[..pos]);
                            let cl = headers
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.trim()
                                        .eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse::<usize>().ok())
                                        .flatten()
                                })
                                .unwrap_or(0);
                            while total < pos + 4 + cl {
                                let Ok(m) = s.read(&mut buf[total..]).await else {
                                    return;
                                };
                                if m == 0 {
                                    break;
                                }
                                total += m;
                            }
                            let parsed: serde_json::Value =
                                serde_json::from_slice(&buf[pos + 4..pos + 4 + cl]).unwrap();
                            captured_conn.lock().await.push(parsed);
                            break;
                        }
                    }
                    let body = serde_json::json!({
                        "service_id": "svc-loop-1",
                        "name": "web",
                        "fqdn": "web.svc.acme.meshharbor.net",
                        "vip_v4": "100.127.0.5",
                        "vip_v6": null,
                        "listen_port": 3000,
                        "proto": "tcp",
                        "revision": 1
                    })
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let (_ov_tx, ov_rx) = watch::channel(OverlayView::default());
        let registry: crate::self_view::OrgHttpRegistry =
            Arc::new(Mutex::new(vec![crate::self_view::OrgHttp {
                label: "primary".into(),
                server_url: format!("http://{addr}"),
                token: crate::token_slot::TokenSlot::new("tok-loop"),
                primary: true,
                enabled: true,
            }]));
        let st = DaemonState::new(
            "aid-perm".into(),
            "db-box".into(),
            DaemonMode::Service,
            Some("tid-perm".into()),
            Arc::new(AtomicBool::new(true)),
            ov_rx,
            consent_broker("services-loop"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            empty_rtt_cache(),
        )
        .with_config_persist(cfg_path, Arc::new(tokio::sync::Mutex::new(())))
        .with_org_http(registry);

        // Explicit [::1] and 127.0.0.2 loopback addresses must preserve `bind_ip`.
        assert!(matches!(
            st.service_expose("web", "tcp", 3000, "loopback", Some("::1"), Some(3000), None)
                .await,
            Response::ServiceExposed { .. }
        ));
        assert!(matches!(
            st.service_expose(
                "web2",
                "tcp",
                3001,
                "loopback",
                Some("127.0.0.2"),
                Some(3001),
                None
            )
            .await,
            Response::ServiceExposed { .. }
        ));

        // UDP + unix_socket and non-loopback bind_ip must fail before HTTP.
        match st
            .service_expose(
                "sock",
                "udp",
                8080,
                "unix_socket",
                None,
                None,
                Some("/var/run/app.sock"),
            )
            .await
        {
            Response::Error { message } => assert!(message.contains("UDP"), "{message}"),
            other => panic!("expected Error for udp+unix_socket, got {other:?}"),
        }
        assert!(matches!(
            st.service_expose(
                "badloop",
                "tcp",
                3000,
                "loopback",
                Some("192.168.1.5"),
                Some(3000),
                None
            )
            .await,
            Response::Error { .. }
        ));

        let sent = captured.lock().await;
        assert_eq!(sent.len(), 2);
        assert_eq!(
            sent[0]["target"],
            serde_json::json!({ "kind": "loopback", "port": 3000, "bind_ip": "::1" })
        );
        assert_eq!(
            sent[1]["target"],
            serde_json::json!({ "kind": "loopback", "port": 3001, "bind_ip": "127.0.0.2" })
        );

        srv.abort();
    }

    #[tokio::test]
    async fn daemon_state_event_stream_pushes_overlay_and_bumps_and_suppresses_noise() {
        let connected = Arc::new(AtomicBool::new(true));
        let (overlay_tx, overlay_rx) = watch::channel(OverlayView::default());
        let state = Arc::new(
            DaemonState::new(
                "507f1f77bcf86cd799439011".into(),
                "devbox".into(),
                DaemonMode::Service,
                Some("t1".into()),
                connected,
                overlay_rx,
                consent_broker("event-stream"),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_event_admission(EventAdmission::new(2)),
        );

        let st_snap = state.status();
        assert!(st_snap.supports_event_stream);
        assert_eq!(st_snap.revisions, Some(EventRevisions::default()));

        let (c_io, s_io) = tokio::io::duplex(8192);
        let st_srv = state.clone();
        let srv = tokio::spawn(async move {
            tunnel_core::localapi::serve_connection(s_io, &*st_srv).await
        });

        let mut stream = tunnel_core::localapi::Client::from_stream(c_io)
            .into_event_stream()
            .await
            .unwrap();
        let initial = stream.next().await.unwrap().unwrap();
        assert_eq!(initial, EventRevisions::default());

        // Direct bump helpers push immediately.
        state.bump_vpn();
        let after_vpn = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(after_vpn.vpn_rev, 1);
        assert_eq!(after_vpn.status_rev, 0);

        // Non-semantic OverlayView noise (e.g. direct_socks rx_pkts) must NOT bump status_rev.
        overlay_tx.send_modify(|v| {
            v.direct_socks.push(tunnel_core::localapi::DirectSockStatus {
                local: "0.0.0.0:12345".into(),
                rx_pkts: 42,
                last_rx_age_s: Some(1),
            });
        });
        let noise_res = tokio::time::timeout(Duration::from_millis(120), stream.next()).await;
        assert!(
            noise_res.is_err(),
            "non-semantic direct_socks counter update must not trigger spurious status_rev push"
        );

        // Semantic OverlayView update (self_ip assigned) MUST bump status_rev immediately.
        overlay_tx.send_modify(|v| {
            v.self_ip = Some("100.64.0.9".into());
        });
        let after_overlay = tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(after_overlay.status_rev, 1);

        // Clean disconnect releases admission permit immediately.
        drop(stream);
        tokio::time::timeout(Duration::from_secs(2), srv)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(state.event_admission.active(), 0);
    }

    #[test]
    fn vpn_semantic_hash_ignores_traffic_counters_and_rtt_jitter() {
        let base = LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            bytes_tx: 100,
            bytes_rx: 200,
            active_flows_tcp: 2,
            active_paths: vec![tunnel_core::localapi::LocalVpnActivePath {
                group: "Auto".into(),
                target: "HK-1".into(),
                exit_node_id: "exit-1".into(),
                rtt_ms: Some(25),
                healthy: true,
                ..Default::default()
            }],
            groups: serde_json::json!([
                {
                    "name": "Auto",
                    "selected": "HK-1",
                    "members": [
                        { "name": "HK-1", "rtt_ms": 25 },
                        { "name": "SG-1", "rtt_ms": 40 }
                    ]
                }
            ]),
            ..Default::default()
        };
        let mut noisy = base.clone();
        noisy.bytes_tx = 999_999;
        noisy.bytes_rx = 888_888;
        noisy.active_flows_tcp = 15;
        noisy.active_paths[0].rtt_ms = Some(31);
        noisy.groups = serde_json::json!([
            {
                "name": "Auto",
                "selected": "HK-1",
                "members": [
                    { "name": "HK-1", "rtt_ms": 31 },
                    { "name": "SG-1", "rtt_ms": 44 }
                ]
            }
        ]);
        assert_eq!(vpn_semantic_hash(&base), vpn_semantic_hash(&noisy));

        let mut switched = base.clone();
        switched.active_paths[0].target = "SG-1".into();
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&switched));
    }

    #[test]
    fn vpn_semantic_hash_detects_mihomo_object_group_selection_and_ignores_rtt_jitter() {
        let base = LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            groups: serde_json::json!({
                "groups": [
                    {
                        "name": "♻️ 自动选择",
                        "type": "url-test",
                        "selected": "HK-01",
                        "members": [
                            { "name": "HK-01", "rtt_ms": 25, "error": null },
                            { "name": "JP-01", "rtt_ms": 55, "error": null }
                        ]
                    }
                ],
                "outbounds": [
                    { "name": "HK-01", "type": "Socks5", "rtt_ms": 25 },
                    { "name": "JP-01", "type": "Socks5", "rtt_ms": 55 }
                ]
            }),
            ..Default::default()
        };

        // RTT jitter inside both `groups[*].members[*].rtt_ms` and `outbounds[*].rtt_ms`
        // must NOT change the semantic hash.
        let mut jittered = base.clone();
        jittered.groups = serde_json::json!({
            "groups": [
                {
                    "name": "♻️ 自动选择",
                    "type": "url-test",
                    "selected": "HK-01",
                    "members": [
                        { "name": "HK-01", "rtt_ms": 38, "error": null },
                        { "name": "JP-01", "rtt_ms": 49, "error": null }
                    ]
                }
            ],
            "outbounds": [
                { "name": "HK-01", "type": "Socks5", "rtt_ms": 38 },
                { "name": "JP-01", "type": "Socks5", "rtt_ms": 49 }
            ]
        });
        assert_eq!(vpn_semantic_hash(&base), vpn_semantic_hash(&jittered));

        // Automatic UrlTest / Fallback selection change MUST alter the hash so `vpn_rev` bumps!
        let mut auto_switched = base.clone();
        auto_switched.groups["groups"][0]["selected"] = serde_json::json!("JP-01");
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&auto_switched));

        // Outbound topology change MUST also alter the hash.
        let mut outbound_added = base.clone();
        outbound_added.groups["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({ "name": "US-01", "type": "Socks5", "rtt_ms": 130 }));
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&outbound_added));
    }

    #[test]
    fn vpn_semantic_hash_tracks_ordered_custom_and_active_rules() {
        let base = LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            custom_rules: Some(vec![
                "DOMAIN-SUFFIX,a.example,DIRECT".into(),
                "DOMAIN-SUFFIX,b.example,REJECT".into(),
            ]),
            active_rules: vec![
                "DOMAIN-SUFFIX,a.example,DIRECT".into(),
                "DOMAIN-SUFFIX,b.example,REJECT".into(),
                "MATCH,🐟 漏网之鱼".into(),
            ],
            ..Default::default()
        };

        // Counter/RTT noise with identical rules must not alter the hash.
        let mut noisy = base.clone();
        noisy.bytes_tx = 42_000;
        noisy.bytes_rx = 99_000;
        noisy.active_flows_tcp = 7;
        assert_eq!(vpn_semantic_hash(&base), vpn_semantic_hash(&noisy));

        // Adding a custom rule must alter the hash.
        let mut custom_added = base.clone();
        custom_added
            .custom_rules
            .as_mut()
            .unwrap()
            .push("MATCH,DIRECT".into());
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&custom_added));

        // Reordering custom rules must alter the hash (rule precedence is order-sensitive).
        let mut custom_reordered = base.clone();
        custom_reordered.custom_rules = Some(vec![
            "DOMAIN-SUFFIX,b.example,REJECT".into(),
            "DOMAIN-SUFFIX,a.example,DIRECT".into(),
        ]);
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&custom_reordered));

        // `None` vs `Some([])` custom rules must be distinguished.
        let mut custom_none = base.clone();
        custom_none.custom_rules = None;
        let mut custom_empty = base.clone();
        custom_empty.custom_rules = Some(vec![]);
        assert_ne!(
            vpn_semantic_hash(&custom_none),
            vpn_semantic_hash(&custom_empty)
        );

        // Mutating or reordering active rules alone must alter the hash.
        let mut active_changed = base.clone();
        active_changed.active_rules[2] = "MATCH,DIRECT".into();
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&active_changed));

        let mut active_reordered = base.clone();
        active_reordered.active_rules.swap(0, 1);
        assert_ne!(vpn_semantic_hash(&base), vpn_semantic_hash(&active_reordered));
    }

    /// P1-3-01 — A state transition occurring immediately after
    /// `subscribe_events()` returns (BEFORE `run_event_observer` has even been
    /// polled once) must NEVER be silently absorbed as the observer's initial
    /// baseline.
    #[tokio::test]
    async fn p1_3_01_event_observer_never_absorbs_transition_after_subscribe() {
        let connected = Arc::new(AtomicBool::new(true));
        let (_overlay_tx, overlay_rx) = watch::channel(OverlayView::default());
        let state = Arc::new(
            DaemonState::new(
                "507f1f77bcf86cd799439022".into(),
                "race-box".into(),
                DaemonMode::Service,
                Some("t1".into()),
                connected.clone(),
                overlay_rx,
                consent_broker("event-stream-startup-race"),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_event_admission(EventAdmission::new(2)),
        );

        let mut sub = state.subscribe_events().expect("subscribe_events");
        // Immediately flip `connected` BEFORE yielding to the runtime so the
        // spawned `run_event_observer` task has not executed yet.
        connected.store(false, Ordering::SeqCst);

        // The observer must detect the flip against its synchronously-captured
        // pre-return baseline and bump `status_rev` right away.
        tokio::time::timeout(Duration::from_secs(1), sub.rx.changed())
            .await
            .expect("observer must publish status_rev instead of absorbing startup transition")
            .unwrap();
        let revs = *sub.rx.borrow();
        assert_eq!(revs.status_rev, 1);
    }

    #[cfg(feature = "vpn-client")]
    #[tokio::test]
    async fn vpn_probe_with_options_skips_bump_vpn_for_single_proxy_only() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let resp = if path.starts_with("/group/") {
                        let body = r#"{"hk-1":25}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        let body = r#"{"delay":25}"#;
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let connected = Arc::new(AtomicBool::new(true));
        let (_overlay_tx, overlay_rx) = watch::channel(OverlayView::default());
        let cfg = crate::config::test_fixture();
        let vpn = crate::vpn::VpnRuntimeManager::new(&cfg, overlay_rx.clone(), None);
        vpn.attach_test_mihomo_controller(port).await;
        let state = Arc::new(
            DaemonState::new(
                "507f1f77bcf86cd799439023".into(),
                "probe-box".into(),
                DaemonMode::Service,
                Some("t1".into()),
                connected,
                overlay_rx,
                consent_broker("vpn-probe-bump"),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_vpn(vpn),
        );

        let rev0 = state.status().revisions.unwrap().vpn_rev;
        // Single-proxy probe must NOT bump vpn_rev.
        match state
            .vpn_probe_with_options("Auto", Some("hk-1"), None, Some(3_000))
            .await
        {
            Response::VpnProbe(items) => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].rtt_ms, Some(25));
            }
            other => panic!("expected VpnProbe, got {other:?}"),
        }
        let rev1 = state.status().revisions.unwrap().vpn_rev;
        assert_eq!(
            rev1, rev0,
            "single-proxy streaming probe must not bump vpn_rev"
        );

        // Group batch probe (`proxy: None`) MUST still bump vpn_rev.
        match state.vpn_probe_with_options("Auto", None, None, Some(3_000)).await {
            Response::VpnProbe(items) => {
                assert_eq!(items.len(), 1);
                assert_eq!(items[0].rtt_ms, Some(25));
            }
            other => panic!("expected VpnProbe, got {other:?}"),
        }
        let rev2 = state.status().revisions.unwrap().vpn_rev;
        assert_eq!(rev2, rev0 + 1, "group batch probe must bump vpn_rev");

        srv.abort();
    }

    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn daemon_state_receive_only_blocks_outbound_and_redacts_discovery_across_reconnect() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let connected = Arc::new(AtomicBool::new(true));
        let mut ov = OverlayView::default();
        ov.self_ip = Some("100.64.0.2".into());
        ov.peers = vec![serde_json::from_str::<PeerInfo>(
            r#"{"node_id":"peer-1","name":"secret-prod","overlay_ip":"100.64.0.9","online":true,"connection":"direct"}"#,
        )
        .unwrap()];
        let (_overlay_tx, overlay_rx) = watch::channel(ov);
        let tenant = format!("t-ro-{}", meshharbor_id::ObjectId::new().to_hex());
        let node_id = "507f1f77bcf86cd799439029".to_string();
        let org_key = crate::config::AgentConfig::runtime_org_key(&tenant, &node_id);

        let state = DaemonState::new(
            node_id.clone(),
            "box-b".into(),
            DaemonMode::Service,
            Some(tenant.clone()),
            connected.clone(),
            overlay_rx,
            consent_broker("ro-state"),
            None,
            crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
            RttCache::default(),
        )
        .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())));

        assert!(!state.is_receive_only());
        assert_eq!(state.peers().len(), 1);

        // Engage containment via overlay_cache marker (exact path signaling.rs triggers).
        crate::overlay_cache::purge_and_suspend_receive_only(&cfg_path, &org_key, &tenant);
        assert!(state.is_receive_only());

        // Simulate transient WS disconnect/reconnect: containment MUST NOT flicker off!
        connected.store(false, Ordering::SeqCst);
        assert!(state.is_receive_only());
        connected.store(true, Ordering::SeqCst);
        assert!(state.is_receive_only());

        // Direct DaemonState defense-in-depth guards:
        assert!(state.peers().is_empty());
        assert!(state.peers_view().await.is_empty());
        match state
            .devices("", &tunnel_core::localapi::DevicesQuery::default())
            .await
        {
            Response::Devices(page) => {
                assert_eq!(page.overlay, "receive_only");
                assert!(page.items.iter().all(|r| r.is_self));
            }
            other => panic!("expected self-only Devices, got {other:?}"),
        }
        match state.mesh("").await {
            Response::Mesh(m) => {
                assert!(!m.enabled);
                assert_eq!(m.overlay, "receive_only");
            }
            other => panic!("expected empty Mesh, got {other:?}"),
        }
        for resp in [
            state.grants_pair(None).await,
            state.ssh_session("prod", "ssh-ed25519 AAAA", 60, None, true).await,
            state.exec_remote("prod", "sh", "id", 1000, None).await,
            state.ping("prod", 500, false).await,
            state.gpu_fleet("", false, 0, &[], None).await,
            state.join_invite("12345678", None, None, None).await,
            state.profile_switch("p2", None).await,
            state.vpn_status().await,
            state.config_entries().await,
        ] {
            match resp {
                Response::Error { message } => {
                    assert!(
                        message.contains(tunnel_core::localapi::RECEIVE_ONLY_ERROR_CODE),
                        "expected receive-only error, got {message}"
                    );
                }
                other => panic!("expected receive-only refusal, got {other:?}"),
            }
        }

        // Invitation management (`invitations_list`, `leave_invite`, `edit_invite_features`)
        // MUST NOT be blocked by receive-only containment, and leaving never clears containment.
        match state.invitations_list().await {
            Response::Invitations(_) => {}
            Response::Error { message } => assert!(
                !message.contains(tunnel_core::localapi::RECEIVE_ONLY_ERROR_CODE),
                "invitations_list must not fail with receive-only refusal: {message}"
            ),
            other => panic!("unexpected invitations_list response: {other:?}"),
        }
        match state.leave_invite(None, true).await {
            Response::LeaveInviteResult { .. } => {}
            Response::Error { message } => assert!(
                !message.contains(tunnel_core::localapi::RECEIVE_ONLY_ERROR_CODE),
                "leave_invite must not fail with receive-only refusal: {message}"
            ),
            other => panic!("unexpected leave_invite response: {other:?}"),
        }
        assert!(
            state.is_receive_only(),
            "leave_invite must never auto-restore receive-only containment"
        );
        match state
            .edit_invite_features(
                "660000000000000000000001",
                &serde_json::json!("none"),
                None,
                true,
            )
            .await
        {
            Response::InviteFeaturesResult(_) => {}
            Response::Error { message } => assert!(
                !message.contains(tunnel_core::localapi::RECEIVE_ONLY_ERROR_CODE),
                "edit_invite_features must not fail with receive-only refusal: {message}"
            ),
            other => panic!("unexpected edit_invite_features response: {other:?}"),
        }

        // Lift containment -> normal state resumes.
        crate::overlay_cache::clear_receive_only_for_org(&cfg_path, &org_key);
        assert!(!state.is_receive_only());
        assert_eq!(state.peers().len(), 1);
    }

    #[cfg(any(feature = "overlay-l3", feature = "overlay-netstack"))]
    #[tokio::test]
    async fn live_receive_only_guest_daemon_allows_join_invite_while_blocking_outbound() {
        use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        let guest_tenant = format!("tid-guest-live-{}", meshharbor_id::ObjectId::new().to_hex());
        let guest_agent = "507f1f77bcf86cd799439088".to_string();
        let guest_org_key =
            crate::config::AgentConfig::runtime_org_key(&guest_tenant, &guest_agent);

        let mut guest = crate::config::test_fixture();
        guest.server_url = server_url.clone();
        guest.tenant_id = guest_tenant.clone();
        guest.agent_id = guest_agent.clone();
        guest.agent_token = "tok-guest-live-ro".into();
        guest.machine_name = "guest-ro-box".into();
        guest.allow_plaintext_server = true;
        guest.guest_enrollment = true;
        guest.ssh_enabled = true;
        guest.exec_enabled = true;
        guest.overlay_enabled = true;
        crate::config::save(&cfg_path, &guest).unwrap();

        let unenroll_auth = Arc::new(Mutex::new(None::<String>));
        let unenroll_auth_srv = unenroll_auth.clone();
        let server_task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let (status, body) = if first_line
                    .starts_with("POST /api/native/device-invite/preview")
                {
                    (
                        "200 OK",
                        r#"{"inviter":"Bob","org":"Lab","tenant_id":"tid-invite-live","access_until_ms":9999999999999,"features_supported":true}"#
                            .to_string(),
                    )
                } else if first_line.starts_with("POST /api/native/device-invite/redeem") {
                    (
                        "200 OK",
                        r#"{"invite_id":"abcdef0123456789abcdef99","device_proof":"proof-live","enrollment_token":"enroll-tok-live","tenant_id":"tid-invite-live","inviter":"Bob","org":"Lab","access_until_ms":9999999999999,"attached":false,"features":{"desktop_view":true,"desktop_control":false,"clipboard":false,"files":false,"ssh":false,"exec":false,"network":false},"features_revision":1}"#
                            .to_string(),
                    )
                } else if first_line.starts_with("POST /api/agent/enroll") {
                    (
                        "200 OK",
                        r#"{"agent_id":"507f1f77bcf86cd799439099","tenant_id":"tid-invite-live","agent_token":"tok-invite-live","ephemeral":false,"personal_device":false}"#
                            .to_string(),
                    )
                } else if first_line.starts_with("POST /api/agent/self/unenroll") {
                    let auth = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("authorization")
                            .then(|| v.trim().to_string())
                    });
                    *unenroll_auth_srv.lock().unwrap() = auth;
                    ("200 OK", r#"{"ok":true}"#.to_string())
                } else {
                    ("404 Not Found", "{}".to_string())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let connected = Arc::new(AtomicBool::new(true));
        let (_overlay_tx, overlay_rx) = watch::channel(OverlayView::default());
        let state = Arc::new(
            DaemonState::new(
                guest_agent.clone(),
                "guest-ro-box".into(),
                DaemonMode::Service,
                Some(guest_tenant.clone()),
                connected,
                overlay_rx,
                consent_broker("guest-ro-join-invite"),
                None,
                crate::tunnel::client_mgr::TunnelClientHub::new("test".into()),
                RttCache::default(),
            )
            .with_config_persist(cfg_path.clone(), Arc::new(tokio::sync::Mutex::new(())))
            .with_guest_enrollment(true),
        );

        // Engage ReceiveOnly containment exactly as live signaling does for Guests.
        crate::p2pctl::set_org_receive_only(&guest_org_key, true);
        crate::overlay_cache::purge_and_suspend_receive_only(
            &cfg_path,
            &guest_org_key,
            &guest_tenant,
        );
        assert!(state.is_receive_only());
        assert!(state.is_guest_only());

        // Drive real LocalAPI wire dispatch over duplex stream with an
        // authorized local admin/console peer.
        let (client, server_side) = tokio::io::duplex(64 * 1024);
        let dyn_state: Arc<dyn LocalApiState> = state.clone();
        let peer = tunnel_core::localapi::ClientPeer {
            uid: Some(0),
            elevated: Some(true),
            ..tunnel_core::localapi::ClientPeer::UNKNOWN
        };
        let serve_task = tokio::spawn(async move {
            let _ = tunnel_core::localapi::serve_connection_as(
                server_side,
                dyn_state.as_ref(),
                peer,
            )
            .await;
        });

        let (rd, mut wr) = tokio::io::split(client);
        let mut lines = BufReader::new(rd).lines();

        // 1. Outbound verbs remain strictly blocked by ReceiveOnly containment.
        let exec_req = serde_json::to_string(&tunnel_core::localapi::Request::ExecRemote {
            node: "prod".into(),
            shell: "sh".into(),
            command: "id".into(),
            timeout_ms: 1000,
            two_factor_code: None,
        })
        .unwrap();
        wr.write_all(format!("{exec_req}\n").as_bytes()).await.unwrap();
        wr.flush().await.unwrap();
        let exec_resp: Response =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        match exec_resp {
            Response::Error { message } => assert!(
                message.contains(tunnel_core::localapi::RECEIVE_ONLY_ERROR_CODE),
                "outbound exec must stay blocked on ReceiveOnly Guest: {message}"
            ),
            other => panic!("expected receive-only refusal for ExecRemote, got {other:?}"),
        }

        // 2. JoinInvite succeeds over LocalAPI on the live ReceiveOnly Guest daemon!
        let join_req = serde_json::to_string(&tunnel_core::localapi::Request::JoinInvite {
            code: "1234-5678".into(),
            device_name: None,
            features: Some(serde_json::json!({"desktop_view": true})),
            server: Some(server_url.clone()),
        })
        .unwrap();
        wr.write_all(format!("{join_req}\n").as_bytes()).await.unwrap();
        wr.flush().await.unwrap();
        let join_resp: Response =
            serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
        match join_resp {
            Response::JoinInviteResult(res) => {
                assert_eq!(res.agent_id, "507f1f77bcf86cd799439099");
                assert!(res.restart_needed, "Guest -> Invite must request reload");
            }
            other => panic!("expected JoinInviteResult on ReceiveOnly Guest, got {other:?}"),
        }

        drop(wr);
        drop(lines);
        let _ = serve_task.await;
        server_task.abort();

        // Clean up process-global p2pctl test state.
        crate::p2pctl::set_org_receive_only(&guest_org_key, false);

        assert_eq!(
            unenroll_auth.lock().unwrap().as_deref(),
            Some("Bearer tok-guest-live-ro"),
            "live ReceiveOnly Guest -> Invite must retire the prior Guest row"
        );
        let saved = crate::config::load(&cfg_path).unwrap();
        assert!(!saved.guest_enrollment);
        assert!(!saved.guest_revoked);
        assert_eq!(saved.agent_id, "507f1f77bcf86cd799439099");
        assert_eq!(saved.tenant_id, "tid-invite-live");
        assert!(
            !crate::overlay_cache::is_any_receive_only(&cfg_path),
            "retired Guest .receive_only marker on disk must be reconciled after Guest -> Invite"
        );
    }

    #[test]
    fn validate_join_invite_locked_primary_rejects_concurrent_signout_or_replacement() {
        let p = std::path::Path::new("/tmp/join-invite-guard.toml");

        let mut primary_a = crate::config::test_fixture();
        primary_a.server_url = "https://a.example".into();
        primary_a.agent_id = "aid-personal-a".into();
        primary_a.agent_token = "tok-personal-a".into();

        let mut primary_b = primary_a.clone();
        primary_b.agent_token = "tok-personal-b".into();

        let mut standby = primary_a.clone();
        standby.clear_for_standby();

        let mut guest = primary_a.clone();
        guest.guest_enrollment = true;

        let snap_primary_a = (false, primary_a.primary_identity_snapshot());
        // Unchanged permanent primary -> allowed.
        assert!(
            validate_join_invite_locked_primary(p, Some(&snap_primary_a), false, Some(&primary_a))
                .is_ok()
        );
        // Concurrent sign-out to standby -> rejected.
        assert!(
            validate_join_invite_locked_primary(p, Some(&snap_primary_a), false, Some(&standby))
                .is_err()
        );
        // Concurrent config deletion -> rejected.
        assert!(
            validate_join_invite_locked_primary(p, Some(&snap_primary_a), false, None).is_err()
        );
        // Concurrent token/account replacement -> rejected.
        assert!(
            validate_join_invite_locked_primary(p, Some(&snap_primary_a), false, Some(&primary_b))
                .is_err()
        );
        // Explicitly confirmed dead temporary primary retired -> allowed.
        assert!(validate_join_invite_locked_primary(p, Some(&snap_primary_a), true, None).is_ok());
        // Pre-HTTP Guest or Standby or absent -> allowed.
        let snap_guest = (true, guest.primary_identity_snapshot());
        assert!(
            validate_join_invite_locked_primary(p, Some(&snap_guest), false, Some(&standby))
                .is_ok()
        );
        assert!(validate_join_invite_locked_primary(p, None, false, Some(&primary_a)).is_ok());
    }

    #[test]
    fn vpn_semantic_hash_tracks_all_advanced_settings_and_recovery_state() {
        let base = LocalVpnStatus {
            running: true,
            gateway_mode: "proxy".into(),
            route_mode: "rule".into(),
            system_proxy_bypass: vec!["127.0.0.1".into(), "localhost".into()],
            tun_stack: "mixed".into(),
            tun_strict_route: true,
            tun_mtu: 1500,
            dns_enhanced_mode: "fake-ip".into(),
            unified_delay: true,
            tcp_concurrent: true,
            log_level: "warning".into(),
            keep_core_running: false,
            ..Default::default()
        };
        let h0 = vpn_semantic_hash(&base);

        let mut s = base.clone();
        s.system_proxy_bypass.push("*.corp".into());
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.system_proxy_recovery_pending = true;
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.tun_stack = "gvisor".into();
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.tun_strict_route = false;
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.tun_mtu = 1420;
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.dns_enhanced_mode = "redir-host".into();
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.unified_delay = false;
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.tcp_concurrent = false;
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.log_level = "debug".into();
        assert_ne!(h0, vpn_semantic_hash(&s));

        let mut s = base.clone();
        s.keep_core_running = true;
        assert_ne!(h0, vpn_semantic_hash(&s));
    }
}
