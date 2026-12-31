// SPDX-License-Identifier: MPL-2.0
//! GUI-only user session. Daemon IPC never enters this module; public callers
//! receive only a loopback launch URL or status — with ONE exception,
//! [`mint_promotion_token`]: a single-use enrollment token, minted under this
//! session, handed straight to this device's own system promotion.
use meshharbor_node_core::desktop_state;
use meshharbor_node_core::user_session::{
    self, NativeSession, UserProfile, WebTarget,
    vault::{self, SavedSession},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::future::Future;
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

const VAULT_BINDINGS_STATE_KEY: &str = "vault_session_bindings";
const VAULT_PROFILE_BINDINGS_STATE_KEY: &str = "vault_profile_bindings";

/// Non-secret desktop binding tying a vault session for `server` to the active
/// personal enrollment identity (`bound_device_id` + `bound_user_id`).
/// Persisted in `desktop-state.json` (never contains tokens or secrets) so a
/// newly enrolled account B on the same server can never inherit A's vault
/// session even if A's vault deletion failed or an external CLI switch occurred.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VaultSessionBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bound_user_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_profile_id: Option<String>,
}

/// Non-secret desktop binding mapping a saved `profile_id` to its server and
/// device/user identity so per-profile vault sessions stay strictly isolated
/// across multiple accounts on the same server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct VaultProfileBinding {
    pub server: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bound_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bound_user_id: String,
}

#[derive(Clone, Debug, Default)]
struct Badge {
    server: String,
    email: Option<String>,
    bound_device_id: Option<String>,
    verified_now: bool,
    checked_at: Option<std::time::Instant>,
}
static BADGE: LazyLock<Mutex<Badge>> = LazyLock::new(|| Mutex::new(Badge::default()));
static SESSION_BINDINGS: LazyLock<Mutex<Option<HashMap<String, VaultSessionBinding>>>> =
    LazyLock::new(|| Mutex::new(None));
static PROFILE_BINDINGS: LazyLock<Mutex<Option<HashMap<String, VaultProfileBinding>>>> =
    LazyLock::new(|| Mutex::new(None));
static SESSION_OP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Waits until no use of the saved session is under way. A profile switch or
/// sign-out calls it right after marking itself applying: every use runs
/// under `SESSION_OP` (a restore is checked again, and a Connect hands the
/// session off, before it is released), so a restore either completes before
/// the transition reaches the daemon or starts after the mark and declines.
pub(crate) async fn drain_session_users() {
    drop(SESSION_OP.lock().await);
}

const REMOTE_REVOKE_TIMEOUT: Duration = Duration::from_secs(5);

fn normalize_server(server: &str) -> String {
    server.trim().trim_end_matches('/').to_string()
}

fn normalize_device_id(device_id: Option<&str>) -> Option<String> {
    device_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Fail-closed identity binding check: when an active personal `device_id` is
/// known, the stored vault session MUST carry a matching `bound_device_id`
/// (mismatched or unbound sessions are rejected as unauthenticated).
pub(crate) fn binding_matches_active_identity(
    bound_device_id: Option<&str>,
    expected_device_id: Option<&str>,
) -> bool {
    match normalize_device_id(expected_device_id) {
        Some(active) => normalize_device_id(bound_device_id).as_deref() == Some(active.as_str()),
        None => true,
    }
}

fn load_bindings_from_disk() -> HashMap<String, VaultSessionBinding> {
    let state = desktop_state::load();
    state
        .extra
        .get(VAULT_BINDINGS_STATE_KEY)
        .cloned()
        .and_then(|v| serde_json::from_value::<HashMap<String, VaultSessionBinding>>(v).ok())
        .unwrap_or_default()
}

fn save_bindings_to_disk(bindings: &HashMap<String, VaultSessionBinding>) {
    if let Err(err) = desktop_state::update(|state| {
        if bindings.is_empty() {
            state.extra.remove(VAULT_BINDINGS_STATE_KEY);
        } else if let Ok(val) = serde_json::to_value(bindings) {
            state.extra.insert(VAULT_BINDINGS_STATE_KEY.to_string(), val);
        }
    }) {
        tracing::warn!(error = %err, "failed to persist desktop vault identity binding");
    }
}

fn get_binding_from(
    store: &Mutex<Option<HashMap<String, VaultSessionBinding>>>,
    server: &str,
    load_disk: impl FnOnce() -> HashMap<String, VaultSessionBinding>,
) -> Option<VaultSessionBinding> {
    let norm = normalize_server(server);
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(load_disk);
    map.get(&norm).cloned()
}

fn set_binding_in(
    store: &Mutex<Option<HashMap<String, VaultSessionBinding>>>,
    server: &str,
    binding: Option<VaultSessionBinding>,
    load_disk: impl FnOnce() -> HashMap<String, VaultSessionBinding>,
    save_disk: impl FnOnce(&HashMap<String, VaultSessionBinding>),
) {
    let norm = normalize_server(server);
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(load_disk);
    match binding {
        Some(b) => {
            map.insert(norm, b);
        }
        None => {
            map.remove(&norm);
        }
    }
    let snapshot = map.clone();
    save_disk(&snapshot);
}

fn get_binding(server: &str) -> Option<VaultSessionBinding> {
    get_binding_from(&SESSION_BINDINGS, server, load_bindings_from_disk)
}

fn set_binding(server: &str, binding: Option<VaultSessionBinding>) {
    set_binding_in(
        &SESSION_BINDINGS,
        server,
        binding,
        load_bindings_from_disk,
        save_bindings_to_disk,
    );
}

fn clear_all_bindings() {
    let mut guard = SESSION_BINDINGS.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(HashMap::new());
    let snapshot = HashMap::new();
    save_bindings_to_disk(&snapshot);
}

fn load_profile_bindings_from_disk() -> HashMap<String, VaultProfileBinding> {
    let state = desktop_state::load();
    state
        .extra
        .get(VAULT_PROFILE_BINDINGS_STATE_KEY)
        .cloned()
        .and_then(|v| serde_json::from_value::<HashMap<String, VaultProfileBinding>>(v).ok())
        .unwrap_or_default()
}

fn save_profile_bindings_to_disk(bindings: &HashMap<String, VaultProfileBinding>) {
    if let Err(err) = desktop_state::update(|state| {
        if bindings.is_empty() {
            state.extra.remove(VAULT_PROFILE_BINDINGS_STATE_KEY);
        } else if let Ok(val) = serde_json::to_value(bindings) {
            state
                .extra
                .insert(VAULT_PROFILE_BINDINGS_STATE_KEY.to_string(), val);
        }
    }) {
        tracing::warn!(error = %err, "failed to persist desktop profile vault bindings");
    }
}

fn get_profile_binding(profile_id: &str) -> Option<VaultProfileBinding> {
    let pid = profile_id.trim();
    if pid.is_empty() {
        return None;
    }
    let mut guard = PROFILE_BINDINGS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(load_profile_bindings_from_disk);
    map.get(pid).cloned()
}

fn set_profile_binding_in(
    store: &Mutex<Option<HashMap<String, VaultProfileBinding>>>,
    profile_id: &str,
    binding: Option<VaultProfileBinding>,
    load_disk: impl FnOnce() -> HashMap<String, VaultProfileBinding>,
    save_disk: impl FnOnce(&HashMap<String, VaultProfileBinding>),
) {
    let pid = profile_id.trim();
    if pid.is_empty() {
        return;
    }
    let mut guard = store.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(load_disk);
    match binding {
        Some(b) => {
            map.insert(pid.to_string(), b);
        }
        None => {
            map.remove(pid);
        }
    }
    let snapshot = map.clone();
    save_disk(&snapshot);
}

fn set_profile_binding(profile_id: &str, binding: Option<VaultProfileBinding>) {
    set_profile_binding_in(
        &PROFILE_BINDINGS,
        profile_id,
        binding,
        load_profile_bindings_from_disk,
        save_profile_bindings_to_disk,
    );
}

fn resolve_active_profile_id(server: &str, expected_device_id: Option<&str>) -> Option<String> {
    let norm = normalize_server(server);
    let expected = normalize_device_id(expected_device_id);
    if let Some(binding) = get_binding(&norm)
        && binding_matches_active_identity(binding.bound_device_id.as_deref(), expected.as_deref())
        && let Some(pid) = binding.bound_profile_id.filter(|p| !p.trim().is_empty())
    {
        return Some(pid);
    }
    let dev = expected?;
    let mut guard = PROFILE_BINDINGS.lock().unwrap_or_else(|e| e.into_inner());
    let map = guard.get_or_insert_with(load_profile_bindings_from_disk);
    map.iter()
        .find(|(_, pb)| {
            normalize_server(&pb.server) == norm
                && normalize_device_id(pb.bound_device_id.as_deref()).as_deref()
                    == Some(dev.as_str())
        })
        .map(|(pid, _)| pid.clone())
}

/// The daemon's account of its active profile (`commands::active_profile_facts`):
/// the only source a cleared server-level binding may be restored from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActiveProfileFacts {
    pub profile_id: String,
    pub server_url: String,
    pub node_id: Option<String>,
    /// As the daemon sent it, NOT normalized: anything but `active`, an
    /// unknown or empty state included, refuses a restore.
    pub credential_state: String,
    /// The account the profile was signed in as (the manifest's `subject_id`).
    /// `None` from a daemon that does not report it refuses a restore.
    pub subject_id: Option<String>,
    /// The profile manifest's generation; a committed switch or sign-out
    /// advances it.
    pub generation: u64,
    /// A switch is recorded but not committed: the listed active profile is
    /// on its way out, so nothing is restored from it.
    pub transition_pending: bool,
}

fn same_server(a: &str, b: &str) -> bool {
    let a = meshharbor_node_core::profiles::canonicalize_server_url(a);
    !a.is_empty() && a == meshharbor_node_core::profiles::canonicalize_server_url(b)
}

/// The server-level binding to restore into an EMPTY slot, or `None`.
///
/// `deactivate_active_session` clears every server-level binding when the tray
/// reads an identity change, and up to 0.6.0 a daemon that was only unreachable
/// for a moment (an MSI upgrade, "Apply now", a crash) read as one. Nothing
/// rebound it when the same enrollment came back, so every use of the saved
/// session, Connect included, failed closed with "belongs to a different
/// account". The tray no longer clears on an outage
/// (`commands::notify_external_auth_change`); this heals a slot already
/// emptied, and one any other path empties.
///
/// Restores only what the daemon itself names:
/// - the slot is empty. A present binding, matching or not, is never replaced:
///   a request still carrying the previous identity must keep failing;
/// - the active device id is known;
/// - the daemon's ACTIVE profile is exactly `active`, on this server, on this
///   device, with no switch pending. Two accounts can share one enrollment
///   (a user sign-in does not re-enroll), so "a profile saved on this device"
///   is not enough;
/// - that profile's own saved binding names this server, this device and the
///   user the daemon records as the profile's account (`subject_id`).
///
/// The caller reads that profile's own vault slot, checks its user against the
/// binding's, and hands the session out only after it proved valid; the
/// binding is never written back ([`refreshed_io`]).
fn restorable_binding(
    current: Option<&VaultSessionBinding>,
    active: Option<&ActiveProfileFacts>,
    profiles: &HashMap<String, VaultProfileBinding>,
    server: &str,
    expected_device_id: Option<&str>,
) -> Option<VaultSessionBinding> {
    if current.is_some() {
        return None;
    }
    let dev = normalize_device_id(expected_device_id)?;
    let active = active?;
    let pid = active.profile_id.trim();
    if pid.is_empty()
        || active.transition_pending
        || active.credential_state != "active"
        || !same_server(&active.server_url, server)
        || normalize_device_id(active.node_id.as_deref()).as_deref() != Some(dev.as_str())
    {
        return None;
    }
    let saved = profiles.get(pid)?;
    let user = saved.bound_user_id.trim();
    if !same_server(&saved.server, server)
        || normalize_device_id(saved.bound_device_id.as_deref()).as_deref() != Some(dev.as_str())
        || user.is_empty()
        || active.subject_id.as_deref().map(str::trim) != Some(user)
    {
        return None;
    }
    Some(VaultSessionBinding {
        bound_device_id: Some(dev),
        bound_user_id: saved.bound_user_id.clone(),
        bound_profile_id: Some(pid.to_string()),
    })
}

/// The binding a use of the saved session is checked against.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Selection {
    binding: Option<VaultSessionBinding>,
    /// `Some((generation, epoch))` when `binding` is a restore: the daemon's
    /// profile generation it was read at, and the desktop's auth epoch read
    /// BEFORE the daemon was asked.
    restored_at: Option<(u64, u64)>,
}

impl Selection {
    fn restored(&self) -> bool {
        self.restored_at.is_some()
    }
}

/// The stored binding, else one [`restorable_binding`] allows. The daemon is
/// asked only when the slot is empty and the active device is known.
async fn session_binding_with<ActFut>(
    current: Option<VaultSessionBinding>,
    server: &str,
    expected_device_id: Option<&str>,
    auth_epoch: u64,
    fetch_active: impl FnOnce() -> ActFut,
    saved_profiles: impl FnOnce() -> HashMap<String, VaultProfileBinding>,
) -> Selection
where
    ActFut: Future<Output = Option<ActiveProfileFacts>>,
{
    if current.is_some() || normalize_device_id(expected_device_id).is_none() {
        return Selection {
            binding: current,
            restored_at: None,
        };
    }
    let active = fetch_active().await;
    let profiles = saved_profiles();
    match (
        restorable_binding(None, active.as_ref(), &profiles, server, expected_device_id),
        active,
    ) {
        (Some(restored), Some(active)) => Selection {
            binding: Some(restored),
            restored_at: Some((active.generation, auth_epoch)),
        },
        _ => Selection::default(),
    }
}

/// How long a restore waits for the daemon's profile list. It runs under
/// `SESSION_OP`, and a LocalAPI request has no deadline of its own.
const PROFILE_LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// What a use of the saved session reads and writes beyond its arguments.
/// Production is [`LiveIo`]; the tests inject a fake, so the restore path is
/// exercised as `prepare` and Connect run it.
trait SessionIo: Sync {
    fn auth_epoch(&self) -> u64;
    /// A switch or sign-out started on this desktop is applying.
    fn transition_applying(&self) -> bool;
    fn current_binding(&self, server: &str) -> Option<VaultSessionBinding>;
    fn active_profile(&self) -> impl Future<Output = Option<ActiveProfileFacts>> + Send;
    fn saved_profiles(&self) -> HashMap<String, VaultProfileBinding>;
    fn resolve_profile(&self, server: &str, expected_device_id: Option<&str>) -> Option<String>;
    fn clear_bindings(&self, server: &str, profile_id: Option<&str>);
    fn load_vault(
        &self,
        scope: String,
        profile_id: Option<String>,
        allow_legacy: bool,
    ) -> impl Future<Output = Result<Option<SavedSession>, String>> + Send;
    fn save_vault(
        &self,
        stored: SavedSession,
        profile_id: Option<String>,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn delete_vault(
        &self,
        scope: String,
        profile_id: Option<String>,
    ) -> impl Future<Output = Result<(), String>> + Send;
    fn refresh(
        &self,
        server: String,
        refresh_token: String,
    ) -> impl Future<Output = anyhow::Result<NativeSession>> + Send;
}

struct LiveIo;

impl SessionIo for LiveIo {
    fn auth_epoch(&self) -> u64 {
        crate::commands::current_auth_epoch()
    }

    fn transition_applying(&self) -> bool {
        crate::commands::auth_transition_applying()
    }

    fn current_binding(&self, server: &str) -> Option<VaultSessionBinding> {
        get_binding(server)
    }

    async fn active_profile(&self) -> Option<ActiveProfileFacts> {
        tokio::time::timeout(
            PROFILE_LOOKUP_TIMEOUT,
            crate::commands::active_profile_facts(),
        )
        .await
        .ok()
        .flatten()
    }

    fn saved_profiles(&self) -> HashMap<String, VaultProfileBinding> {
        let mut guard = PROFILE_BINDINGS.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get_or_insert_with(load_profile_bindings_from_disk)
            .clone()
    }

    fn resolve_profile(&self, server: &str, expected_device_id: Option<&str>) -> Option<String> {
        resolve_active_profile_id(server, expected_device_id)
    }

    fn clear_bindings(&self, server: &str, profile_id: Option<&str>) {
        set_binding(server, None);
        if let Some(pid) = profile_id {
            set_profile_binding(pid, None);
        }
    }

    async fn load_vault(
        &self,
        scope: String,
        profile_id: Option<String>,
        allow_legacy: bool,
    ) -> Result<Option<SavedSession>, String> {
        tokio::task::spawn_blocking(move || {
            load_vault_for_scope_sync(&scope, profile_id.as_deref(), allow_legacy)
        })
        .await
        .map_err(|_| "OS credential read task failed".to_string())?
        .map_err(|e| e.to_string())
    }

    async fn save_vault(
        &self,
        stored: SavedSession,
        profile_id: Option<String>,
    ) -> Result<(), String> {
        tokio::task::spawn_blocking(move || match profile_id.as_deref() {
            Some(pid) => vault::save_for_profile(&stored.server, pid, &stored),
            None => vault::save(&stored),
        })
        .await
        .map_err(|_| "OS credential update task failed".to_string())?
        .map_err(|_| "Cannot persist the refreshed user session in the OS vault".to_string())
    }

    async fn delete_vault(&self, scope: String, profile_id: Option<String>) -> Result<(), String> {
        tokio::task::spawn_blocking(move || match profile_id.as_deref() {
            Some(pid) => vault::clear_for_profile(&scope, pid),
            None => vault::delete(&scope),
        })
        .await
        .map_err(|_| "OS credential removal task failed".to_string())?
        .map_err(|e| e.to_string())
    }

    async fn refresh(
        &self,
        server: String,
        refresh_token: String,
    ) -> anyhow::Result<NativeSession> {
        user_session::refresh(&server, &refresh_token).await
    }
}

async fn session_binding(
    io: &impl SessionIo,
    server: &str,
    expected_device_id: Option<&str>,
) -> Selection {
    let auth_epoch = io.auth_epoch();
    let current = io.current_binding(server);
    if current.is_none() && io.transition_applying() {
        return Selection::default();
    }
    session_binding_with(
        current,
        server,
        expected_device_id,
        auth_epoch,
        || io.active_profile(),
        || io.saved_profiles(),
    )
    .await
}

/// A restore decided before the refresh still holds after it: read again, the
/// daemon yields the very same binding into a still-empty slot, at the same
/// profile generation (no switch or sign-out committed meanwhile, none
/// pending now), and the desktop's auth epoch has not moved.
fn still_restorable(decided: &Selection, again: &Selection) -> bool {
    decided.restored() && again == decided
}

/// The vault slot a session use reads: a restored binding's own profile, else
/// the existing resolution.
fn profile_for_use(
    io: &impl SessionIo,
    selection: &Selection,
    server: &str,
    expected_device_id: Option<&str>,
) -> Option<String> {
    if selection.restored() {
        selection
            .binding
            .as_ref()
            .and_then(|b| b.bound_profile_id.clone())
    } else {
        io.resolve_profile(server, expected_device_id)
    }
}

fn load_vault_for_scope_sync(
    server: &str,
    profile_id: Option<&str>,
    allow_legacy_fallback: bool,
) -> anyhow::Result<Option<SavedSession>> {
    if let Some(pid) = profile_id.map(str::trim).filter(|p| !p.is_empty()) {
        if let Some(saved) = vault::load_for_profile(server, pid)? {
            return Ok(Some(saved));
        }
        if !allow_legacy_fallback {
            return Ok(None);
        }
    }
    vault::load(server)
}

fn set_badge(
    target: &Mutex<Badge>,
    server: &str,
    user: Option<&UserProfile>,
    bound_device_id: Option<String>,
    fresh: bool,
) {
    if let Ok(mut value) = target.lock() {
        *value = Badge {
            server: normalize_server(server),
            email: user.map(|u| u.email.clone()),
            bound_device_id: user.and_then(|_| normalize_device_id(bound_device_id.as_deref())),
            verified_now: fresh,
            checked_at: Some(std::time::Instant::now()),
        };
    }
}

fn badge(server: &str, user: Option<&UserProfile>, bound_device_id: Option<String>, fresh: bool) {
    set_badge(&BADGE, server, user, bound_device_id, fresh);
}

fn clear_badge_state(target: &Mutex<Badge>) {
    if let Ok(mut value) = target.lock() {
        *value = Badge::default();
    }
}

pub fn has_identity_for(server: &str, expected_device_id: Option<&str>) -> bool {
    let norm = normalize_server(server);
    BADGE.lock().ok().is_some_and(|v| {
        v.server == norm
            && v.email.is_some()
            && binding_matches_active_identity(v.bound_device_id.as_deref(), expected_device_id)
    })
}

/// Deterministic privacy-preserving partition key (`32` hex chars of 128-bit FNV-1a over
/// `server|email`) for per-account desktop local storage (e.g. Safe Browser profiles).
/// Returns `None` when signed out so switching accounts never exposes another account's
/// isolated browser profiles or cookies on disk.
pub fn active_account_partition_key() -> Option<String> {
    let (server, email) = BADGE.lock().ok().and_then(|v| {
        let srv = v.server.trim();
        let em = v.email.as_deref()?.trim();
        if srv.is_empty() || em.is_empty() {
            return None;
        }
        Some((srv.to_ascii_lowercase(), em.to_ascii_lowercase()))
    })?;
    const FNV1A_128_OFFSET: u128 = 0x6c62272e07bb014262b821756295c58d;
    const FNV1A_128_PRIME: u128 = 0x0000000001000000000000000000013b;
    let mut h = FNV1A_128_OFFSET;
    for &b in server.as_bytes().iter().chain(b"|").chain(email.as_bytes()) {
        h ^= u128::from(b);
        h = h.wrapping_mul(FNV1A_128_PRIME);
    }
    Some(format!("{h:032x}"))
}

pub fn cached_email_for(
    server: Option<&str>,
    expected_device_id: Option<&str>,
) -> Option<String> {
    let target = server.map(normalize_server)?;
    if target.is_empty() {
        return None;
    }
    BADGE
        .lock()
        .ok()
        .filter(|v| {
            v.server == target
                && binding_matches_active_identity(v.bound_device_id.as_deref(), expected_device_id)
        })
        .and_then(|v| v.email.clone())
}

/// Fast local-only cached email lookup (never performs network I/O) so initial
/// UI snapshots can populate the account email immediately on cold startup.
/// Rejects any cached or vaulted session whose bound `device_id` does not match
/// `expected_device_id`.
pub async fn peek_cached_email(
    server: &str,
    expected_device_id: Option<&str>,
) -> Option<String> {
    let norm = normalize_server(server);
    if norm.is_empty() {
        return None;
    }
    let expected = normalize_device_id(expected_device_id);
    if let Ok(v) = BADGE.lock()
        && v.server == norm
        && v.checked_at.is_some()
    {
        return if binding_matches_active_identity(
            v.bound_device_id.as_deref(),
            expected.as_deref(),
        ) {
            v.email.clone()
        } else {
            None
        };
    }
    let Ok(_operation) = SESSION_OP.try_lock() else {
        return cached_email_for(Some(&norm), expected.as_deref());
    };
    if let Ok(v) = BADGE.lock()
        && v.server == norm
        && v.checked_at.is_some()
    {
        return if binding_matches_active_identity(
            v.bound_device_id.as_deref(),
            expected.as_deref(),
        ) {
            v.email.clone()
        } else {
            None
        };
    }
    let binding = get_binding(&norm);
    let bound_device_id = binding.as_ref().and_then(|b| b.bound_device_id.clone());
    if !binding_matches_active_identity(bound_device_id.as_deref(), expected.as_deref()) {
        badge(&norm, None, None, false);
        return None;
    }
    let resolved_profile_id = resolve_active_profile_id(&norm, expected.as_deref());
    let allow_legacy = binding
        .as_ref()
        .is_none_or(|b| b.bound_profile_id.is_none());
    let scope = norm.clone();
    match tokio::task::spawn_blocking(move || {
        load_vault_for_scope_sync(&scope, resolved_profile_id.as_deref(), allow_legacy)
    })
    .await
    {
        Ok(Ok(Some(saved))) => {
            if let Some(ref b) = binding
                && !b.bound_user_id.is_empty()
                && b.bound_user_id != saved.user.id
            {
                badge(&norm, None, None, false);
                return None;
            }
            let email = saved.user.email.clone();
            badge(&norm, Some(&saved.user), bound_device_id, false);
            Some(email)
        }
        Ok(Ok(None)) => {
            badge(&norm, None, None, false);
            None
        }
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "OS credential read failed during email peek; will retry");
            None
        }
        Err(_) => None,
    }
}

#[cfg(test)]
pub fn label(server: &str, connected: bool) -> (String, bool) {
    label_in(server, None, connected, crate::tray_i18n::Lang::En)
}
pub fn label_in(
    server: &str,
    expected_device_id: Option<&str>,
    connected: bool,
    lang: crate::tray_i18n::Lang,
) -> (String, bool) {
    let value = BADGE.lock().ok();
    label_for(value.as_deref(), server, expected_device_id, connected, lang)
}
fn label_for(
    value: Option<&Badge>,
    server: &str,
    expected_device_id: Option<&str>,
    connected: bool,
    lang: crate::tray_i18n::Lang,
) -> (String, bool) {
    let norm = normalize_server(server);
    match value
        .filter(|v| {
            v.server == norm
                && binding_matches_active_identity(v.bound_device_id.as_deref(), expected_device_id)
        })
        .and_then(|v| v.email.as_ref().map(|email| (v, email)))
    {
        Some((value, email))
            if value.verified_now
                && connected
                && value.checked_at.is_some_and(|t| t.elapsed().as_secs() < 90) =>
        {
            (crate::tray_i18n::signed_in_as(lang, email), false)
        }
        Some((_, email)) => (crate::tray_i18n::session_unconfirmed(lang, email), true),
        None => (crate::tray_i18n::sign_in_ellipsis(lang).into(), true),
    }
}

async fn load_cached_identity_with<LoadFut, RefFut>(
    badge_state: &Mutex<Badge>,
    server: &str,
    expected_device_id: Option<&str>,
    binding: Option<VaultSessionBinding>,
    load_vault: impl FnOnce(String) -> LoadFut,
    refresh_session: impl FnOnce(String) -> RefFut,
) where
    LoadFut: Future<Output = Result<Option<SavedSession>, String>>,
    RefFut: Future<Output = Result<NativeSession, String>>,
{
    let norm = normalize_server(server);
    let expected = normalize_device_id(expected_device_id);
    let bound_device_id = binding.as_ref().and_then(|b| b.bound_device_id.clone());
    if !binding_matches_active_identity(bound_device_id.as_deref(), expected.as_deref()) {
        set_badge(badge_state, &norm, None, None, false);
        return;
    }
    let cached_state = badge_state.lock().ok().and_then(|v| {
        if v.server == norm
            && v.checked_at.is_some()
            && binding_matches_active_identity(v.bound_device_id.as_deref(), expected.as_deref())
        {
            let due =
                v.email.is_some() && v.checked_at.is_none_or(|t| t.elapsed().as_secs() >= 60);
            Some(due)
        } else {
            None
        }
    });
    if let Some(due) = cached_state {
        if due {
            let _ = refresh_session(norm).await;
        }
        return;
    }
    match load_vault(norm.clone()).await {
        Ok(Some(saved)) => {
            if let Some(ref b) = binding
                && !b.bound_user_id.is_empty()
                && b.bound_user_id != saved.user.id
            {
                set_badge(badge_state, &norm, None, None, false);
                return;
            }
            set_badge(badge_state, &norm, Some(&saved.user), bound_device_id, false);
            let _ = refresh_session(norm).await;
        }
        Ok(None) => {
            // Only cache `email = None` when the vault confirms the entry is absent.
            set_badge(badge_state, &norm, None, None, false);
        }
        Err(err) => {
            // Transient keyring lock / read error: do NOT cache `email = None` so
            // subsequent polls recover automatically once the keyring unlocks.
            tracing::warn!(error = %err, "OS credential read failed while loading cached identity; will retry");
        }
    }
}

pub async fn load_cached_identity(server: String, expected_device_id: Option<String>) {
    let _operation = SESSION_OP.lock().await;
    let io = LiveIo;
    // ONE selection for the peek and the refresh after it; a restore is
    // checked again by `refreshed_io` and never written back.
    let selection = session_binding(&io, &server, expected_device_id.as_deref()).await;
    let resolved_profile_id =
        profile_for_use(&io, &selection, &server, expected_device_id.as_deref());
    let allow_legacy = selection
        .binding
        .as_ref()
        .is_none_or(|b| b.bound_profile_id.is_none());
    let expected_for_refresh = expected_device_id.clone();
    let for_refresh = selection.clone();
    load_cached_identity_with(
        &BADGE,
        &server,
        expected_device_id.as_deref(),
        selection.binding,
        move |scope| async move {
            LiveIo
                .load_vault(scope, resolved_profile_id, allow_legacy)
                .await
        },
        move |srv| async move {
            refreshed_io(
                &LiveIo,
                &BADGE,
                &srv,
                expected_for_refresh.as_deref(),
                Some(for_refresh),
            )
            .await
        },
    )
    .await;
}

async fn best_effort_revoke_refresh_token(server: String, refresh_token: String) {
    let work = async {
        match user_session::refresh(&server, &refresh_token).await {
            Ok(prior) => {
                if let Err(error) = user_session::revoke(&server, &prior.access_token).await
                    && error
                        .downcast_ref::<user_session::SessionDenied>()
                        .is_none()
                {
                    tracing::warn!(error = %error, "best-effort remote session revoke failed");
                }
            }
            Err(error)
                if error
                    .downcast_ref::<user_session::SessionDenied>()
                    .is_some() => {}
            Err(error) => {
                tracing::warn!(error = %error, "best-effort remote session refresh before revoke failed");
            }
        }
    };
    if tokio::time::timeout(REMOTE_REVOKE_TIMEOUT, work)
        .await
        .is_err()
    {
        tracing::warn!("best-effort remote session revoke timed out");
    }
}

async fn save_login_with<LoadFut, RevokeFut, SaveFut>(
    badge_state: &Mutex<Badge>,
    server: String,
    session: NativeSession,
    bound_device_id: Option<String>,
    set_binding_fn: impl FnOnce(&str, VaultSessionBinding),
    load_vault: impl FnOnce(String) -> LoadFut,
    revoke_old: impl FnOnce(String, String) -> RevokeFut,
    save_vault: impl FnOnce(SavedSession) -> SaveFut,
) -> Result<(), String>
where
    LoadFut: Future<Output = Result<Option<SavedSession>, String>>,
    RevokeFut: Future<Output = ()>,
    SaveFut: Future<Output = Result<(), String>>,
{
    session.validate().map_err(|e| e.to_string())?;
    let norm = normalize_server(&server);
    let bound_device_id = normalize_device_id(bound_device_id.as_deref());
    let old = match load_vault(norm.clone()).await {
        Ok(v) => v,
        Err(err) => {
            tracing::warn!(error = %err, "could not read previous OS credential before login save; continuing");
            None
        }
    };
    let profile = session.user.clone();
    save_vault(SavedSession {
        server: norm.clone(),
        refresh_token: session.refresh_token.clone(),
        user: session.user,
    })
    .await?;
    set_binding_fn(
        &norm,
        VaultSessionBinding {
            bound_device_id: bound_device_id.clone(),
            bound_user_id: profile.id.clone(),
            bound_profile_id: None,
        },
    );
    set_badge(badge_state, &norm, Some(&profile), bound_device_id, true);
    if let Some(old) = old
        && old.refresh_token != session.refresh_token
    {
        revoke_old(norm, old.refresh_token).await;
    }
    Ok(())
}

pub async fn save_login_for_profile(
    server: String,
    profile_id: Option<String>,
    session: NativeSession,
    bound_device_id: Option<String>,
) -> Result<(), String> {
    let _operation = SESSION_OP.lock().await;
    let clean_profile_id = profile_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let profile_for_binding = clean_profile_id.clone();
    let profile_for_load = clean_profile_id.clone();
    let profile_for_save = clean_profile_id.clone();
    save_login_with(
        &BADGE,
        server,
        session,
        bound_device_id,
        move |srv, mut binding| {
            binding.bound_profile_id = profile_for_binding.clone();
            if let Some(pid) = profile_for_binding {
                set_profile_binding(
                    &pid,
                    Some(VaultProfileBinding {
                        server: srv.to_string(),
                        bound_device_id: binding.bound_device_id.clone(),
                        bound_user_id: binding.bound_user_id.clone(),
                    }),
                );
            }
            set_binding(srv, Some(binding));
        },
        move |scope| async move {
            tokio::task::spawn_blocking(move || match profile_for_load {
                Some(pid) => vault::load_for_profile(&scope, &pid),
                None => vault::load(&scope),
            })
            .await
            .map_err(|_| "OS credential read task failed".to_string())?
            .map_err(|e| e.to_string())
        },
        |srv, old_refresh| async move {
            // Revoking the old session must never block or abort saving the new login.
            tokio::spawn(best_effort_revoke_refresh_token(srv, old_refresh));
        },
        move |stored| async move {
            tokio::task::spawn_blocking(move || match profile_for_save {
                Some(pid) => vault::save_for_profile(&stored.server, &pid, &stored),
                None => vault::save(&stored),
            })
            .await
            .map_err(|_| "OS credential save task failed".to_string())?
            .map_err(|_| {
                "User approval succeeded, but the OS credential store could not save it. Unlock the OS vault and sign in again."
                    .to_string()
            })
        },
    )
    .await
}

#[allow(dead_code)]
pub async fn save_login(
    server: String,
    session: NativeSession,
    bound_device_id: Option<String>,
) -> Result<(), String> {
    save_login_for_profile(server, None, session, bound_device_id).await
}

async fn refreshed_with<LoadFut, RefreshFut, SaveFut, DeleteFut>(
    badge_state: &Mutex<Badge>,
    server: &str,
    expected_device_id: Option<&str>,
    binding: Option<VaultSessionBinding>,
    clear_binding_fn: impl FnOnce(&str),
    load_vault: impl FnOnce(String) -> LoadFut,
    refresh_remote: impl FnOnce(String, String) -> RefreshFut,
    save_vault: impl FnOnce(SavedSession) -> SaveFut,
    delete_vault: impl FnOnce(String) -> DeleteFut,
) -> Result<NativeSession, String>
where
    LoadFut: Future<Output = Result<Option<SavedSession>, String>>,
    RefreshFut: Future<Output = Result<NativeSession, anyhow::Error>>,
    SaveFut: Future<Output = Result<(), String>>,
    DeleteFut: Future<Output = Result<(), String>>,
{
    let norm = normalize_server(server);
    let expected = normalize_device_id(expected_device_id);
    let bound_device_id = binding.as_ref().and_then(|b| b.bound_device_id.clone());
    if !binding_matches_active_identity(bound_device_id.as_deref(), expected.as_deref()) {
        set_badge(badge_state, &norm, None, None, false);
        return Err("Stored desktop session belongs to a different account or device enrollment; sign in again.".into());
    }
    let saved = match load_vault(norm.clone()).await? {
        Some(saved) => saved,
        None => {
            set_badge(badge_state, &norm, None, None, false);
            return Err("Sign in to your account once from the tray before opening a web session. Device enrollment is not a user login.".into());
        }
    };
    if let Some(ref b) = binding
        && !b.bound_user_id.is_empty()
        && b.bound_user_id != saved.user.id
    {
        set_badge(badge_state, &norm, None, None, false);
        return Err("Stored desktop session identity does not match the active enrollment; sign in again.".into());
    }
    match refresh_remote(norm.clone(), saved.refresh_token.clone()).await {
        Ok(session) => {
            if session.user.id != saved.user.id {
                set_badge(badge_state, &norm, None, None, false);
                return Err("Refreshed account identity did not match the stored authorization; sign in again".into());
            }
            let stored = SavedSession {
                server: norm.clone(),
                refresh_token: session.refresh_token.clone(),
                user: session.user.clone(),
            };
            save_vault(stored).await?;
            set_badge(badge_state, &norm, Some(&session.user), bound_device_id, true);
            Ok(session)
        }
        Err(error) => match error.downcast_ref::<user_session::SessionDenied>() {
            // The refresh token is invalid or revoked: the saved session is gone.
            Some(user_session::SessionDenied(401)) => {
                clear_binding_fn(&norm);
                set_badge(badge_state, &norm, None, None, false);
                let _ = delete_vault(norm).await;
                Err(error.to_string())
            }
            // A 403 is an answer, not an expired credential (CLAUDE.md): the
            // account may not be used right now (approval pending, account
            // unavailable). The session and its bindings stay, so it works
            // again once the refusal is lifted.
            Some(user_session::SessionDenied(status)) => {
                set_badge(
                    badge_state,
                    &norm,
                    Some(&saved.user),
                    bound_device_id,
                    false,
                );
                Err(format!(
                    "The account server refused this account (HTTP {status}); it stays signed in here. Ask the organization's administrator."
                ))
            }
            None => {
                set_badge(
                    badge_state,
                    &norm,
                    Some(&saved.user),
                    bound_device_id,
                    false,
                );
                Err(error.to_string())
            }
        },
    }
}

async fn refreshed(
    server: &str,
    expected_device_id: Option<&str>,
) -> Result<NativeSession, String> {
    refreshed_io(&LiveIo, &BADGE, server, expected_device_id, None).await
}

/// [`refreshed_with`] on the binding [`session_binding`] selects (or the
/// caller already selected), deriving a cleared one from the daemon's active
/// profile: that profile's own vault slot, no legacy fallback, handed out only
/// once the refreshed session proved to be its user and the daemon, asked
/// again, still names the same profile.
///
/// A derived binding is NOT written back. The slot stays empty, so every use
/// asks the daemon afresh: a switch made from outside this desktop right after
/// the daemon's last answer can mislead that one use (as it can a use of a
/// present binding), but it can never leave a stored choice behind for the
/// uses after it.
async fn refreshed_io(
    io: &impl SessionIo,
    badge_state: &Mutex<Badge>,
    server: &str,
    expected_device_id: Option<&str>,
    selected: Option<Selection>,
) -> Result<NativeSession, String> {
    let selection = match selected {
        Some(selection) => selection,
        None => session_binding(io, server, expected_device_id).await,
    };
    let resolved_profile_id = profile_for_use(io, &selection, server, expected_device_id);
    let binding = selection.binding.clone();
    let derived = binding.clone().filter(|_| selection.restored());
    let allow_legacy = binding
        .as_ref()
        .is_none_or(|b| b.bound_profile_id.is_none());
    let pid = resolved_profile_id;
    let result = refreshed_with(
        badge_state,
        server,
        expected_device_id,
        binding,
        |srv| io.clear_bindings(srv, pid.as_deref()),
        |scope| io.load_vault(scope, pid.clone(), allow_legacy),
        |srv, token| io.refresh(srv, token),
        |stored| io.save_vault(stored, pid.clone()),
        |scope| io.delete_vault(scope, pid.clone()),
    )
    .await;
    if let (Ok(session), Some(binding)) = (&result, derived) {
        // Read the daemon's active profile again: a switch or sign-out made
        // or begun while the refresh was in flight (`mh`, the tray, another
        // process) must not bind the account that was active before it.
        let again = session_binding(io, server, expected_device_id).await;
        if session.user.id != binding.bound_user_id
            || !still_restorable(&selection, &again)
            || io.transition_applying()
        {
            tracing::warn!(
                server = %normalize_server(server),
                profile_id = ?binding.bound_profile_id,
                "desktop session not derived: the daemon's active profile changed during the refresh"
            );
            set_badge(badge_state, &normalize_server(server), None, None, false);
            return Err("Stored desktop session belongs to a different account or device enrollment; sign in again.".into());
        }
        tracing::debug!(
            server = %normalize_server(server),
            profile_id = ?binding.bound_profile_id,
            "desktop session derived from the daemon's active profile"
        );
    }
    result
}

/// The pairing token each organization's last paired handoff answered with,
/// kept for this process only so later windows reuse one pairing. Keyed by
/// server, account and organization: another account's token is never sent.
static PAIRINGS: LazyLock<Mutex<HashMap<(String, String, String), meshharbor_localapi::Secret>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// An organization with device grants admits a remote session only from a
/// window paired to one of the account's own devices. On that refusal this
/// device's daemon mints a one-time code and the server redeems it with the
/// handoff, so the window opens already paired.
async fn paired_handoff(
    server: &str,
    session: &NativeSession,
    target: &WebTarget,
    port: u16,
) -> anyhow::Result<user_session::Handoff> {
    use user_session::{HandoffPairing, HandoffRefused};
    let ask = |pairing| user_session::handoff(server, &session.access_token, target, port, pairing);
    let WebTarget::Remote { tenant_id, .. } = target else {
        return ask(None).await;
    };
    let refused = |e: &anyhow::Error| {
        matches!(
            e.downcast_ref::<HandoffRefused>(),
            Some(HandoffRefused(403))
        )
    };
    let key = (
        normalize_server(server),
        session.user.id.clone(),
        tenant_id.clone(),
    );
    let known = PAIRINGS.lock().ok().and_then(|m| m.get(&key).cloned());
    let first = match &known {
        Some(token) => ask(Some(HandoffPairing::Token(token.expose()))).await,
        None => ask(None).await,
    };
    let mut cache_pairing_token = true;
    let handoff = match first {
        Err(e) if refused(&e) => {
            let Some((code, used_primary_fallback)) = pairing_code(tenant_id).await else {
                return Err(e);
            };
            // Cross-tenant target-scoped superadmin remote opens must always
            // redeem a fresh one-time pairing_code so the server atomically
            // mints a target-scoped `__Secure-mh_remote_scope` cookie for that
            // exact `(tenant_id, agent_id)`. Never cache a reused token under
            // a foreign tenant key.
            if used_primary_fallback {
                cache_pairing_token = false;
            }
            // A second refusal keeps the first answer and the cached pairing:
            // the target may be one this device is not granted, and a server
            // before 7.13 rejects the pairing field itself.
            match ask(Some(HandoffPairing::Code(code.expose()))).await {
                Ok(handoff) => handoff,
                Err(_) => return Err(e),
            }
        }
        other => other?,
    };
    if cache_pairing_token
        && let (Some(token), Ok(mut m)) = (&handoff.pairing_token, PAIRINGS.lock())
    {
        m.insert(key, meshharbor_localapi::Secret(token.clone()));
    }
    Ok(handoff)
}

/// A one-time management pairing code from this device's own daemon for
/// `tenant_id`, falling back to the primary enrollment (`Request::GrantsPair`)
/// when `tenant_id` is a foreign organization for a superadmin management
/// device. Returns `(code, used_primary_fallback)`.
pub(crate) async fn pairing_code(tenant_id: &str) -> Option<(meshharbor_localapi::Secret, bool)> {
    let reply = crate::localapi_pool::with_client(|c| {
        let request = meshharbor_localapi::Request::GrantsPairForTenant {
            tenant_id: tenant_id.to_owned(),
        };
        Box::pin(async move { c.request(&request).await })
    })
    .await;
    match reply {
        Ok(meshharbor_localapi::Response::GrantsPair(pair)) if pair.is_valid() => {
            return Some((pair.code, false));
        }
        Ok(_) => {}
        Err(_) => return None,
    }
    let fallback = crate::localapi_pool::with_client(|c| {
        let request = meshharbor_localapi::Request::GrantsPair;
        Box::pin(async move { c.request(&request).await })
    })
    .await;
    match fallback {
        Ok(meshharbor_localapi::Response::GrantsPair(pair)) if pair.is_valid() => {
            Some((pair.code, true))
        }
        Ok(_) => {
            tracing::warn!("this device's daemon did not issue a management pairing code");
            None
        }
        Err(_) => None,
    }
}

pub async fn prepare(
    server: &str,
    expected_device_id: Option<&str>,
    target: WebTarget,
) -> Result<String, String> {
    let _operation = SESSION_OP.lock().await;
    let session = refreshed(server, expected_device_id).await?;
    let listener = user_session::BrowserHandoff::bind()
        .await
        .map_err(|_| "Cannot bind the private account handoff listener")?;
    let port = listener
        .port()
        .map_err(|_| "Account listener unavailable")?;
    let handoff = paired_handoff(server, &session, &target, port).await;
    let handoff = handoff.map_err(|e| e.to_string())?;
    let url = listener.launch_url();
    let handle = listener.serve(handoff);
    tauri::async_runtime::spawn(async move {
        // Never log ticket, HTTP body, refresh token, or launch route.
        if !matches!(handle.await, Ok(Ok(()))) {
            tracing::warn!("account handoff did not reach its browser before expiry");
        }
    });
    Ok(url)
}

/// The error text [`mint_promotion_token`] returns when no account is signed
/// in here; the UI matches on it to point at the tray's "Sign in…", which
/// grants the same rights as part of signing in.
pub const NO_ACCOUNT_SESSION: &str = "no_account_session";

/// Whether a user session for `server` is saved in the OS vault AND matches
/// `expected_device_id` when known (not whether the server still honours it).
pub async fn has_saved_session(server: &str, expected_device_id: Option<&str>) -> bool {
    let norm = normalize_server(server);
    let binding = get_binding(&norm);
    let bound_device_id = binding.as_ref().and_then(|b| b.bound_device_id.clone());
    if !binding_matches_active_identity(bound_device_id.as_deref(), expected_device_id) {
        return false;
    }
    let resolved_profile_id = resolve_active_profile_id(&norm, expected_device_id);
    let allow_legacy = binding
        .as_ref()
        .is_none_or(|b| b.bound_profile_id.is_none());
    let scope = norm;
    matches!(
        tokio::task::spawn_blocking(move || {
            load_vault_for_scope_sync(&scope, resolved_profile_id.as_deref(), allow_legacy)
        })
        .await,
        Ok(Ok(Some(_)))
    )
}

/// A single-use enrollment token for `tenant_id`, minted with the saved
/// session (`MANAGE_AGENTS`, the same right a device-login approval needs).
/// Its only caller promotes this device to its system service.
pub async fn mint_promotion_token(
    server: &str,
    expected_device_id: Option<&str>,
    tenant_id: &str,
) -> Result<String, String> {
    let _operation = SESSION_OP.lock().await;
    // The status probe stays read-only, so a binding cleared under a saved
    // session reads "none" there; the explicit command may still restore it.
    let selection = if has_saved_session(server, expected_device_id).await {
        None
    } else {
        let selection = session_binding(&LiveIo, server, expected_device_id).await;
        if !selection.restored() {
            return Err(NO_ACCOUNT_SESSION.into());
        }
        Some(selection)
    };
    let session = refreshed_io(&LiveIo, &BADGE, server, expected_device_id, selection).await?;
    user_session::mint_promotion_enrollment(server, &session.access_token, tenant_id)
        .await
        .map_err(|e| e.to_string())
}

/// FR-133 — whether the account signed in here belongs to `tenant_id`.
pub async fn is_member_of(
    server: &str,
    expected_device_id: Option<&str>,
    tenant_id: &str,
) -> Result<bool, String> {
    let _operation = SESSION_OP.lock().await;
    let session = refreshed(server, expected_device_id).await?;
    user_session::member_tenant_ids(server, &session.access_token)
        .await
        .map(|ids| ids.iter().any(|id| id == tenant_id))
        .map_err(|e| e.to_string())
}

async fn sign_out_with<LoadFut, DeleteFut, RevokeFut>(
    badge_state: &Mutex<Badge>,
    server: &str,
    clear_binding_fn: impl FnOnce(&str),
    load_vault: impl FnOnce(String) -> LoadFut,
    delete_vault: impl FnOnce(String) -> DeleteFut,
    revoke_remote: impl FnOnce(String, String) -> RevokeFut,
) -> Result<(), String>
where
    LoadFut: Future<Output = Result<Option<SavedSession>, String>>,
    DeleteFut: Future<Output = Result<(), String>>,
    RevokeFut: Future<Output = ()>,
{
    let norm = normalize_server(server);
    let saved = match load_vault(norm.clone()).await {
        Ok(s) => s,
        Err(err) => {
            tracing::warn!(error = %err, "OS credential read failed during sign-out; proceeding with local cleanup");
            None
        }
    };
    // Always clear identity binding, delete the local OS keyring entry, and
    // reset BADGE FIRST so offline, locked-vault, or 5xx remote failures never
    // leave the old session active or inheritable by another account.
    clear_binding_fn(&norm);
    if let Err(err) = delete_vault(norm.clone()).await {
        tracing::warn!(error = %err, "OS credential delete failed during sign-out");
    }
    set_badge(badge_state, &norm, None, None, false);
    if let Some(saved) = saved {
        revoke_remote(norm, saved.refresh_token).await;
    }
    Ok(())
}

async fn sign_out_locked(server: &str) -> Result<(), String> {
    sign_out_with(
        &BADGE,
        server,
        |srv| set_binding(srv, None),
        |scope| async move {
            tokio::task::spawn_blocking(move || vault::load(&scope))
                .await
                .map_err(|_| "OS credential read task failed".to_string())?
                .map_err(|e| e.to_string())
        },
        |scope| async move {
            tokio::task::spawn_blocking(move || vault::delete(&scope))
                .await
                .map_err(|_| "OS credential removal task failed".to_string())?
                .map_err(|e| e.to_string())
        },
        |srv, refresh_token| async move {
            tokio::spawn(best_effort_revoke_refresh_token(srv, refresh_token));
        },
    )
    .await
}

#[allow(dead_code)]
pub async fn sign_out(server: &str) -> Result<(), String> {
    let _operation = SESSION_OP.lock().await;
    sign_out_locked(server).await
}

fn known_sign_out_servers(hint: Option<&str>, badge_server: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let candidates = [
        hint,
        badge_server,
        Some(meshharbor_node_core::device_login::DEFAULT_SERVER),
    ];
    for candidate in candidates.into_iter().flatten() {
        let norm = normalize_server(candidate);
        if (norm.starts_with("https://") || norm.starts_with("http://")) && !out.contains(&norm) {
            out.push(norm);
        }
    }
    out
}

async fn sign_out_profile_locked(server: &str, profile_id: &str) -> Result<(), String> {
    let norm = normalize_server(server);
    let pid = profile_id.trim().to_string();
    if pid.is_empty() {
        return Ok(());
    }
    let active_binding = get_binding(&norm);
    let should_clear_legacy = active_binding
        .as_ref()
        .is_some_and(|b| b.bound_profile_id.is_none());

    let norm_load = norm.clone();
    let pid_load = pid.clone();
    let saved = tokio::task::spawn_blocking(move || {
        load_vault_for_scope_sync(&norm_load, Some(&pid_load), should_clear_legacy)
    })
    .await
    .map_err(|_| "OS credential read task failed".to_string())
    .and_then(|r| r.map_err(|e| e.to_string()))
    .unwrap_or(None);

    set_profile_binding(&pid, None);
    if active_binding
        .as_ref()
        .is_some_and(|b| b.bound_profile_id.as_deref() == Some(pid.as_str()) || b.bound_profile_id.is_none())
    {
        set_binding(&norm, None);
    }

    let norm_del = norm.clone();
    let pid_del = pid.clone();
    let _ = tokio::task::spawn_blocking(move || {
        let _ = vault::clear_for_profile(&norm_del, &pid_del);
        if should_clear_legacy {
            let _ = vault::delete(&norm_del);
        }
    })
    .await;

    if BADGE.lock().ok().is_some_and(|b| b.server == norm) {
        clear_badge_state(&BADGE);
    }
    if let Some(saved) = saved {
        tokio::spawn(best_effort_revoke_refresh_token(norm, saved.refresh_token));
    }
    Ok(())
}

/// Clear ONLY the specified profile's vault entry and binding (never touching
/// other saved profiles on the same server).
pub async fn clear_profile_vault_session(server_url: &str, profile_id: &str) -> Result<(), String> {
    let _operation = SESSION_OP.lock().await;
    let norm = normalize_server(server_url);
    let pid = profile_id.trim().to_string();
    if norm.is_empty() || pid.is_empty() {
        return Ok(());
    }
    let active_binding = get_binding(&norm);
    set_profile_binding(&pid, None);
    if active_binding
        .as_ref()
        .is_some_and(|b| b.bound_profile_id.as_deref() == Some(pid.as_str()))
    {
        set_binding(&norm, None);
        if BADGE.lock().ok().is_some_and(|b| b.server == norm) {
            clear_badge_state(&BADGE);
        }
    }
    let norm_del = norm.clone();
    let pid_del = pid.clone();
    tokio::task::spawn_blocking(move || vault::clear_for_profile(&norm_del, &pid_del))
        .await
        .map_err(|_| "OS credential removal task failed".to_string())?
        .map_err(|e| e.to_string())
}

/// Load a saved profile's OS vault session, falling back to a legacy
/// server-keyed vault entry only when bound to that identity/unmigrated.
#[allow(dead_code)]
pub async fn load_profile_vault_session(
    server_url: &str,
    profile_id: &str,
) -> Result<Option<SavedSession>, String> {
    let _operation = SESSION_OP.lock().await;
    let norm = normalize_server(server_url);
    let pid = profile_id.trim().to_string();
    if norm.is_empty() || pid.is_empty() {
        return Ok(None);
    }
    let active_binding = get_binding(&norm);
    let profile_binding = get_profile_binding(&pid);
    let allow_legacy = active_binding.as_ref().is_some_and(|b| {
        b.bound_profile_id.as_deref() == Some(pid.as_str()) || b.bound_profile_id.is_none()
    });
    let expected_user = profile_binding
        .map(|pb| pb.bound_user_id)
        .or_else(|| active_binding.map(|b| b.bound_user_id))
        .unwrap_or_default();
    let norm_load = norm.clone();
    let pid_load = pid.clone();
    let loaded = tokio::task::spawn_blocking(move || {
        load_vault_for_scope_sync(&norm_load, Some(&pid_load), allow_legacy)
    })
    .await
    .map_err(|_| "OS credential read task failed".to_string())?
    .map_err(|e| e.to_string())?;
    Ok(loaded.filter(|saved| expected_user.is_empty() || saved.user.id == expected_user))
}

/// Switch the desktop's active session binding + cached badge to `profile_id`
/// using its preserved per-profile vault session, without clearing any other
/// saved profile's credentials.
pub async fn activate_profile_session(
    server_url: &str,
    profile_id: &str,
    device_id: Option<&str>,
) -> Option<String> {
    let _operation = SESSION_OP.lock().await;
    clear_badge_state(&BADGE);
    let norm = normalize_server(server_url);
    let pid = profile_id.trim().to_string();
    if norm.is_empty() || pid.is_empty() {
        return None;
    }
    let bound_device_id = normalize_device_id(device_id);
    let active_binding = get_binding(&norm);
    let allow_legacy = active_binding.as_ref().is_some_and(|b| {
        b.bound_profile_id.as_deref() == Some(pid.as_str())
            || (b.bound_profile_id.is_none()
                && binding_matches_active_identity(
                    b.bound_device_id.as_deref(),
                    bound_device_id.as_deref(),
                ))
    });
    let norm_load = norm.clone();
    let pid_load = pid.clone();
    let saved = tokio::task::spawn_blocking(move || {
        load_vault_for_scope_sync(&norm_load, Some(&pid_load), allow_legacy)
    })
    .await
    .ok()
    .and_then(|r| r.ok())
    .flatten();
    if let Some(saved) = saved {
        let email = saved.user.email.clone();
        set_profile_binding(
            &pid,
            Some(VaultProfileBinding {
                server: norm.clone(),
                bound_device_id: bound_device_id.clone(),
                bound_user_id: saved.user.id.clone(),
            }),
        );
        set_binding(
            &norm,
            Some(VaultSessionBinding {
                bound_device_id: bound_device_id.clone(),
                bound_user_id: saved.user.id.clone(),
                bound_profile_id: Some(pid),
            }),
        );
        badge(&norm, Some(&saved.user), bound_device_id, false);
        Some(email)
    } else {
        set_binding(&norm, None);
        None
    }
}

/// Deactivate the active in-memory badge and server-level active binding on
/// switch/external change WITHOUT wiping saved per-profile vault entries!
pub async fn deactivate_active_session(_server_hint: Option<&str>) {
    let _operation = SESSION_OP.lock().await;
    clear_all_bindings();
    clear_badge_state(&BADGE);
}

/// Sign out ONLY the outgoing active profile (or legacy server-keyed entry when
/// no `profile_id` is known), leaving all other saved profiles' vault tokens
/// intact on the same server.
pub async fn sign_out_profile(
    server_hint: Option<&str>,
    profile_id: Option<&str>,
) -> Result<(), String> {
    let _operation = SESSION_OP.lock().await;
    if let Some(pid) = profile_id.map(str::trim).filter(|p| !p.is_empty()) {
        let server = server_hint
            .map(normalize_server)
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .or_else(|| get_profile_binding(pid).map(|pb| normalize_server(&pb.server)))
            .or_else(|| {
                BADGE
                    .lock()
                    .ok()
                    .map(|b| b.server.clone())
                    .filter(|s| !s.is_empty())
            });
        if let Some(srv) = server {
            let _ = sign_out_profile_locked(&srv, pid).await;
        } else {
            set_profile_binding(pid, None);
            clear_badge_state(&BADGE);
        }
        clear_all_bindings();
        clear_badge_state(&BADGE);
        return Ok(());
    }
    sign_out_legacy_locked(server_hint).await
}

async fn sign_out_legacy_locked(hint: Option<&str>) -> Result<(), String> {
    let badge_server = BADGE
        .lock()
        .ok()
        .map(|v| v.server.clone())
        .filter(|s| !s.is_empty());
    let mut servers = known_sign_out_servers(hint, badge_server.as_deref());
    let bound_entries: Vec<(String, VaultSessionBinding)> = {
        let mut guard = SESSION_BINDINGS.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get_or_insert_with(load_bindings_from_disk)
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    for (srv, binding) in bound_entries {
        if let Some(pid) = binding.bound_profile_id {
            let _ = sign_out_profile_locked(&srv, &pid).await;
        } else if !servers.contains(&srv) {
            servers.push(srv);
        }
    }
    for server in servers {
        let has_bound_profile = get_binding(&server).is_some_and(|b| b.bound_profile_id.is_some());
        if !has_bound_profile {
            let _ = sign_out_locked(&server).await;
        }
    }
    clear_all_bindings();
    clear_badge_state(&BADGE);
    Ok(())
}

/// Clear the OS vault, identity bindings, and cached badge across `hint`,
/// any previously bound servers, the currently cached badge server, and
/// `DEFAULT_SERVER`. Always succeeds locally (even offline or when the daemon
/// is stopped / unenrolled) and fires bounded best-effort remote revocation in
/// the background. Preserves per-profile entries belonging to inactive profiles.
#[allow(dead_code)]
pub async fn sign_out_any_known_server(hint: Option<&str>) -> Result<(), String> {
    let _operation = SESSION_OP.lock().await;
    sign_out_legacy_locked(hint).await
}

/// Called on external identity changes (e.g. CLI `mh login` / `mh logout`):
/// if the device is no longer personally enrolled (`active_device_id == None`)
/// or the stored vault binding does not match `(server_hint, active_device_id)`,
/// immediately invalidate the stale active desktop vault binding and badge so
/// the new identity can never inherit the previous user's session, without
/// destroying inactive saved profiles' credentials.
pub async fn invalidate_if_identity_mismatch(
    server_hint: Option<&str>,
    active_device_id: Option<&str>,
) {
    let active = normalize_device_id(active_device_id);
    if active.is_none() {
        deactivate_active_session(server_hint).await;
        return;
    }
    let Some(srv) = server_hint
        .map(normalize_server)
        .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
    else {
        deactivate_active_session(server_hint).await;
        return;
    };
    let binding = get_binding(&srv);
    let bound_dev = binding.as_ref().and_then(|b| b.bound_device_id.as_deref());
    if !binding_matches_active_identity(bound_dev, active.as_deref()) {
        deactivate_active_session(Some(&srv)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    };

    fn sample_user(id: &str, email: &str) -> UserProfile {
        UserProfile {
            id: id.into(),
            email: email.into(),
            email_verified: true,
        }
    }

    fn sample_saved(server: &str, email: &str, refresh: &str) -> SavedSession {
        SavedSession {
            server: server.into(),
            refresh_token: refresh.into(),
            user: sample_user("65f000000000000000000001", email),
        }
    }

    #[test]
    fn enrollment_alone_has_no_signed_in_identity() {
        assert_eq!(
            super::label("https://fresh-test.invalid", true),
            ("Sign in…".into(), true)
        );
    }

    #[test]
    fn verified_email_label_has_offline_expiry_and_origin_fences() {
        let mut badge = super::Badge {
            server: "https://example.com/base".into(),
            email: Some("person@example.com".into()),
            bound_device_id: Some("dev-a".into()),
            verified_now: true,
            checked_at: Some(std::time::Instant::now()),
        };
        assert_eq!(
            super::label_for(
                Some(&badge),
                &badge.server,
                Some("dev-a"),
                true,
                crate::tray_i18n::Lang::En
            ),
            ("Signed in as person@example.com".into(), false)
        );
        assert_eq!(
            super::label_for(
                Some(&badge),
                &badge.server,
                Some("dev-b"),
                true,
                crate::tray_i18n::Lang::En
            ),
            ("Sign in…".into(), true)
        );
        assert_eq!(
            super::label_for(
                Some(&badge),
                &badge.server,
                Some("dev-a"),
                true,
                crate::tray_i18n::Lang::ZhCn
            ),
            ("已登录：person@example.com".into(), false)
        );
        assert!(
            super::label_for(
                Some(&badge),
                &badge.server,
                Some("dev-a"),
                false,
                crate::tray_i18n::Lang::En
            )
            .0
            .contains("session unconfirmed")
        );
        assert!(
            super::label_for(
                Some(&badge),
                &badge.server,
                Some("dev-a"),
                false,
                crate::tray_i18n::Lang::ZhCn
            )
            .0
            .contains("未确认")
        );
        assert_eq!(
            super::label_for(
                Some(&badge),
                "https://example.com/other",
                Some("dev-a"),
                true,
                crate::tray_i18n::Lang::En
            ),
            ("Sign in…".into(), true)
        );
        assert_eq!(
            super::label_for(
                Some(&badge),
                "https://example.com/other",
                Some("dev-a"),
                true,
                crate::tray_i18n::Lang::ZhCn
            ),
            ("登录账号…".into(), true)
        );
        badge.checked_at = Some(std::time::Instant::now() - std::time::Duration::from_secs(91));
        assert!(
            super::label_for(
                Some(&badge),
                &badge.server,
                Some("dev-a"),
                true,
                crate::tray_i18n::Lang::En
            )
            .0
            .contains("session unconfirmed")
        );
    }

    #[tokio::test]
    async fn offline_sign_out_deletes_vault_and_clears_badge_before_remote_revoke() {
        let badge_state = Mutex::new(Badge {
            server: "https://mesh.example".into(),
            email: Some("alice@example.com".into()),
            bound_device_id: Some("dev-alice".into()),
            verified_now: true,
            checked_at: Some(std::time::Instant::now()),
        });
        let events = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let deleted = Arc::new(AtomicBool::new(false));
        let revoked = Arc::new(AtomicBool::new(false));
        let cleared_binding = Arc::new(AtomicBool::new(false));

        let ev_del = events.clone();
        let del_flag = deleted.clone();
        let ev_rev = events.clone();
        let rev_flag = revoked.clone();
        let cb_flag = cleared_binding.clone();
        let ev_bind = events.clone();

        let res = sign_out_with(
            &badge_state,
            "https://mesh.example/",
            move |_| {
                ev_bind.lock().unwrap().push("clear_binding");
                cb_flag.store(true, Ordering::SeqCst);
            },
            |_| async { Ok(Some(sample_saved("https://mesh.example", "alice@example.com", "rt-old"))) },
            move |_| async move {
                ev_del.lock().unwrap().push("delete_vault");
                del_flag.store(true, Ordering::SeqCst);
                Ok(())
            },
            move |srv, token| async move {
                assert_eq!(srv, "https://mesh.example");
                assert_eq!(token, "rt-old");
                ev_rev.lock().unwrap().push("revoke_remote");
                rev_flag.store(true, Ordering::SeqCst);
            },
        )
        .await;

        assert!(res.is_ok(), "offline sign-out must always succeed locally");
        assert!(cleared_binding.load(Ordering::SeqCst), "binding must be cleared");
        assert!(deleted.load(Ordering::SeqCst), "vault must be deleted");
        assert!(revoked.load(Ordering::SeqCst), "best-effort revoke must be invoked");
        assert_eq!(
            *events.lock().unwrap(),
            vec!["clear_binding", "delete_vault", "revoke_remote"],
            "binding clear and vault deletion must happen before remote revocation"
        );
        let b = badge_state.lock().unwrap();
        assert_eq!(b.email, None, "badge email must be cleared");
        assert_eq!(b.bound_device_id, None, "badge device_id must be cleared");
        assert!(!b.verified_now);
    }

    #[tokio::test]
    async fn transient_vault_read_error_retries_instead_of_sticking_none() {
        let badge_state = Mutex::new(Badge::default());
        let attempts = Arc::new(AtomicUsize::new(0));
        let binding = Some(VaultSessionBinding {
            bound_device_id: Some("dev-bob".into()),
            bound_user_id: "65f000000000000000000001".into(),
            bound_profile_id: None,
        });

        // First call: transient keyring lock error -> must NOT cache email=None.
        let a1 = attempts.clone();
        load_cached_identity_with(
            &badge_state,
            "https://mesh.example",
            Some("dev-bob"),
            binding.clone(),
            move |_| async move {
                a1.fetch_add(1, Ordering::SeqCst);
                Err("keyring locked".to_string())
            },
            |_| async { Err("should not refresh on vault err".to_string()) },
        )
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(
            badge_state.lock().unwrap().checked_at.is_none(),
            "transient error must not mark badge as checked"
        );

        // Second call: keyring unlocked -> retries vault::load and recovers identity!
        let a2 = attempts.clone();
        load_cached_identity_with(
            &badge_state,
            "https://mesh.example",
            Some("dev-bob"),
            binding,
            move |_| async move {
                a2.fetch_add(1, Ordering::SeqCst);
                Ok(Some(sample_saved(
                    "https://mesh.example",
                    "bob@example.com",
                    "rt-bob",
                )))
            },
            |_| async { Err("offline refresh".to_string()) },
        )
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(
            badge_state.lock().unwrap().email.as_deref(),
            Some("bob@example.com")
        );
    }

    const SRV: &str = "https://mesh.example";
    const USER_A: &str = "65f0000000000000000000aa";
    const USER_B: &str = "65f0000000000000000000bb";

    /// The daemon's active profile; its account is A for `pid-a`, B for `pid-b`.
    fn active(pid: &str, node: &str, state: &str) -> ActiveProfileFacts {
        let subject = match pid {
            "pid-a" => Some(USER_A.to_string()),
            "pid-b" => Some(USER_B.to_string()),
            _ => None,
        };
        ActiveProfileFacts {
            profile_id: pid.into(),
            server_url: format!("{SRV}/"),
            node_id: Some(node.into()),
            credential_state: state.into(),
            subject_id: subject,
            generation: 7,
            transition_pending: false,
        }
    }

    fn profile(device: &str, user: &str) -> VaultProfileBinding {
        VaultProfileBinding {
            server: SRV.into(),
            bound_device_id: Some(device.into()),
            bound_user_id: user.into(),
        }
    }

    /// A [`SessionIo`] whose vault is keyed by profile slot (`"legacy"` for
    /// the unscoped entry) and whose daemon answers are queued (the last one
    /// repeats). It records what the code under test read and wrote.
    #[derive(Default)]
    struct FakeIo {
        epoch: AtomicU64,
        applying: AtomicBool,
        /// A desktop switch or sign-out is marked applying while the refresh
        /// is in flight.
        applying_during_refresh: bool,
        current: Mutex<Option<VaultSessionBinding>>,
        answers: Mutex<std::collections::VecDeque<Option<ActiveProfileFacts>>>,
        asked: AtomicUsize,
        profiles: HashMap<String, VaultProfileBinding>,
        vault: HashMap<String, (&'static str, &'static str)>,
        resolved: Option<String>,
        refresh_denied: Option<u16>,
        /// The desktop advances its auth epoch (a sign-out, a switch) while
        /// the refresh is in flight.
        epoch_moves_during_refresh: bool,
        reads: Mutex<Vec<(Option<String>, bool)>>,
        cleared: Mutex<Vec<Option<String>>>,
        deleted: Mutex<Vec<Option<String>>>,
    }

    impl SessionIo for FakeIo {
        fn auth_epoch(&self) -> u64 {
            self.epoch.load(Ordering::SeqCst)
        }
        fn transition_applying(&self) -> bool {
            self.applying.load(Ordering::SeqCst)
        }
        fn current_binding(&self, _server: &str) -> Option<VaultSessionBinding> {
            self.current.lock().unwrap().clone()
        }
        async fn active_profile(&self) -> Option<ActiveProfileFacts> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            let mut q = self.answers.lock().unwrap();
            if q.len() > 1 {
                q.pop_front().flatten()
            } else {
                q.front().cloned().flatten()
            }
        }
        fn saved_profiles(&self) -> HashMap<String, VaultProfileBinding> {
            self.profiles.clone()
        }
        fn resolve_profile(&self, _server: &str, _dev: Option<&str>) -> Option<String> {
            self.resolved.clone()
        }
        fn clear_bindings(&self, _server: &str, profile_id: Option<&str>) {
            *self.current.lock().unwrap() = None;
            self.cleared
                .lock()
                .unwrap()
                .push(profile_id.map(str::to_string));
        }
        async fn load_vault(
            &self,
            _scope: String,
            profile_id: Option<String>,
            allow_legacy: bool,
        ) -> Result<Option<SavedSession>, String> {
            self.reads
                .lock()
                .unwrap()
                .push((profile_id.clone(), allow_legacy));
            let slot = profile_id.unwrap_or_else(|| "legacy".into());
            Ok(self.vault.get(&slot).map(|(id, email)| SavedSession {
                server: SRV.into(),
                refresh_token: format!("rt-{id}"),
                user: sample_user(id, email),
            }))
        }
        async fn save_vault(
            &self,
            _stored: SavedSession,
            _profile_id: Option<String>,
        ) -> Result<(), String> {
            Ok(())
        }
        async fn delete_vault(
            &self,
            _scope: String,
            profile_id: Option<String>,
        ) -> Result<(), String> {
            self.deleted.lock().unwrap().push(profile_id);
            Ok(())
        }
        async fn refresh(
            &self,
            _server: String,
            refresh_token: String,
        ) -> anyhow::Result<NativeSession> {
            if self.epoch_moves_during_refresh {
                self.epoch.fetch_add(1, Ordering::SeqCst);
            }
            if self.applying_during_refresh {
                self.applying.store(true, Ordering::SeqCst);
            }
            if let Some(status) = self.refresh_denied {
                return Err(user_session::SessionDenied(status).into());
            }
            let id = refresh_token.trim_start_matches("rt-").to_string();
            let email = if id == USER_A {
                "a@example.com"
            } else {
                "b@example.com"
            };
            Ok(NativeSession {
                access_token: "at".into(),
                refresh_token,
                expires_in: 3600,
                user: sample_user(&id, email),
            })
        }
    }

    /// Accounts A (`pid-a`) and B (`pid-b`) both signed in on device `dev-d`,
    /// each with its own saved binding and vault slot; no server-level binding.
    fn two_accounts(answers: Vec<Option<ActiveProfileFacts>>) -> FakeIo {
        FakeIo {
            answers: Mutex::new(answers.into()),
            profiles: HashMap::from([
                ("pid-a".to_string(), profile("dev-d", USER_A)),
                ("pid-b".to_string(), profile("dev-d", USER_B)),
            ]),
            vault: HashMap::from([
                ("pid-a".to_string(), (USER_A, "a@example.com")),
                ("pid-b".to_string(), (USER_B, "b@example.com")),
            ]),
            ..FakeIo::default()
        }
    }

    fn restored(user: &str, pid: &str) -> VaultSessionBinding {
        VaultSessionBinding {
            bound_device_id: Some("dev-d".into()),
            bound_user_id: user.into(),
            bound_profile_id: Some(pid.into()),
        }
    }

    async fn use_session(io: &FakeIo) -> Result<NativeSession, String> {
        let badge_state = Mutex::new(Badge::default());
        refreshed_io(io, &badge_state, SRV, Some("dev-d"), None).await
    }

    /// 0.6.0 field bug: the server-level binding was cleared while the daemon
    /// was briefly unreachable, the same enrollment came back, and Connect
    /// failed closed with "belongs to a different account". The daemon's
    /// active profile restores it, through the production `refreshed` path:
    /// that profile's own slot, no legacy fallback; the slot is not written,
    /// so the next use asks the daemon again.
    #[tokio::test]
    async fn a_cleared_binding_is_restored_from_the_daemons_active_profile() {
        let io = two_accounts(vec![None]);
        let err = use_session(&io).await.unwrap_err();
        assert!(err.contains("belongs to a different account"), "{err}");
        assert!(io.reads.lock().unwrap().is_empty());
        assert!(io.current.lock().unwrap().is_none());

        let io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        assert_eq!(use_session(&io).await.unwrap().user.id, USER_A);
        assert_eq!(
            *io.reads.lock().unwrap(),
            vec![(Some("pid-a".to_string()), false)]
        );
        assert_eq!(
            io.asked.load(Ordering::SeqCst),
            2,
            "selected, then rechecked"
        );
        assert!(io.current.lock().unwrap().is_none(), "never written back");
        assert_eq!(use_session(&io).await.unwrap().user.id, USER_A);
        assert_eq!(io.asked.load(Ordering::SeqCst), 4, "asked afresh");
    }

    /// Two accounts on ONE enrollment (a user sign-in does not re-enroll): the
    /// daemon's active profile decides, never "a profile on this device".
    #[tokio::test]
    async fn two_accounts_on_one_device_restore_the_active_one() {
        let io = two_accounts(vec![Some(active("pid-b", "dev-d", "active"))]);
        assert_eq!(use_session(&io).await.unwrap().user.id, USER_B);
        assert!(io.current.lock().unwrap().is_none());

        let io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        assert_eq!(use_session(&io).await.unwrap().user.id, USER_A);
    }

    /// A present binding, matching or not, is never replaced, and the daemon is
    /// not even asked: a request still carrying the previous identity fails.
    #[tokio::test]
    async fn a_present_binding_is_never_replaced() {
        let other = VaultSessionBinding {
            bound_device_id: Some("dev-other".into()),
            bound_user_id: USER_B.into(),
            bound_profile_id: Some("pid-b".into()),
        };
        let io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        *io.current.lock().unwrap() = Some(other.clone());
        let err = use_session(&io).await.unwrap_err();
        assert!(err.contains("belongs to a different account"), "{err}");
        assert_eq!(*io.current.lock().unwrap(), Some(other));
        assert_eq!(
            io.asked.load(Ordering::SeqCst),
            0,
            "the daemon must not be asked when a binding is present"
        );
    }

    /// Nothing is restored unless every fact agrees.
    #[test]
    fn restore_requires_every_fact_to_agree() {
        let profiles = HashMap::from([("pid-a".to_string(), profile("dev-d", USER_A))]);
        let ok = active("pid-a", "dev-d", "active");
        let restore = |facts: Option<&ActiveProfileFacts>,
                       profiles: &HashMap<String, VaultProfileBinding>,
                       server: &str,
                       dev: Option<&str>| {
            restorable_binding(None, facts, profiles, server, dev)
        };
        assert!(restore(Some(&ok), &profiles, SRV, Some("dev-d")).is_some());

        // the daemon names no active profile, or one that is signed out / needs reauth
        assert!(restore(None, &profiles, SRV, Some("dev-d")).is_none());
        for state in ["signedOut", "reauthRequired", "", "Active", "suspended"] {
            let f = active("pid-a", "dev-d", state);
            assert!(
                restore(Some(&f), &profiles, SRV, Some("dev-d")).is_none(),
                "{state}"
            );
        }
        // the active profile is on another device or server
        let f = active("pid-a", "dev-x", "active");
        assert!(restore(Some(&f), &profiles, SRV, Some("dev-d")).is_none());
        assert!(restore(Some(&ok), &profiles, "https://other.example", Some("dev-d")).is_none());
        // the active device is unknown, or is another one
        assert!(restore(Some(&ok), &profiles, SRV, None).is_none());
        assert!(restore(Some(&ok), &profiles, SRV, Some("dev-x")).is_none());
        // the active profile has no saved binding, or one for another device / no user
        assert!(restore(Some(&ok), &HashMap::new(), SRV, Some("dev-d")).is_none());
        let other_dev = HashMap::from([("pid-a".to_string(), profile("dev-x", USER_A))]);
        assert!(restore(Some(&ok), &other_dev, SRV, Some("dev-d")).is_none());
        let no_user = HashMap::from([("pid-a".to_string(), profile("dev-d", " "))]);
        assert!(restore(Some(&ok), &no_user, SRV, Some("dev-d")).is_none());
        // a switch away from the active profile is pending
        let pending = ActiveProfileFacts {
            transition_pending: true,
            ..ok.clone()
        };
        assert!(restore(Some(&pending), &profiles, SRV, Some("dev-d")).is_none());
        // the daemon does not report the profile's account, or names another one
        let no_subject = ActiveProfileFacts {
            subject_id: None,
            ..ok.clone()
        };
        assert!(restore(Some(&no_subject), &profiles, SRV, Some("dev-d")).is_none());
        let other_subject = ActiveProfileFacts {
            subject_id: Some(USER_B.into()),
            ..ok.clone()
        };
        assert!(restore(Some(&other_subject), &profiles, SRV, Some("dev-d")).is_none());
        // a present binding is never replaced
        let present = VaultSessionBinding::default();
        assert!(
            restorable_binding(Some(&present), Some(&ok), &profiles, SRV, Some("dev-d")).is_none()
        );
    }

    /// The daemon switched profile, signed out or went away while the refresh
    /// was in flight: the session is not handed out. That includes a switch A -> B that is
    /// recorded but not committed, while the daemon still lists A as active,
    /// and one committed back to A (same profile, newer generation).
    #[tokio::test]
    async fn a_profile_switch_during_the_refresh_is_not_bound() {
        let pending_a = ActiveProfileFacts {
            transition_pending: true,
            ..active("pid-a", "dev-d", "active")
        };
        let newer_a = ActiveProfileFacts {
            generation: 8,
            ..active("pid-a", "dev-d", "active")
        };
        for after in [
            Some(active("pid-b", "dev-d", "active")),
            Some(active("pid-a", "dev-d", "signedOut")),
            None,
            Some(pending_a.clone()),
            Some(newer_a),
        ] {
            let io = two_accounts(vec![
                Some(active("pid-a", "dev-d", "active")),
                after.clone(),
            ]);
            let err = use_session(&io).await.unwrap_err();
            assert!(
                err.contains("belongs to a different account"),
                "{after:?}: {err}"
            );
            assert!(io.current.lock().unwrap().is_none(), "{after:?}");
        }
    }

    /// A switch already pending at the first read: nothing is restored.
    #[tokio::test]
    async fn nothing_is_restored_while_a_switch_is_pending() {
        let pending_a = ActiveProfileFacts {
            transition_pending: true,
            ..active("pid-a", "dev-d", "active")
        };
        let io = two_accounts(vec![Some(pending_a)]);
        let err = use_session(&io).await.unwrap_err();
        assert!(err.contains("belongs to a different account"), "{err}");
        assert!(io.reads.lock().unwrap().is_empty());
        assert!(io.current.lock().unwrap().is_none());
    }

    /// The desktop's own auth epoch moved (its sign-out or switch) while the
    /// refresh was in flight: the session is not handed out.
    #[tokio::test]
    async fn a_desktop_auth_transition_during_the_refresh_is_not_bound() {
        let mut io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        io.epoch_moves_during_refresh = true;
        assert!(use_session(&io).await.is_err());
        assert!(io.current.lock().unwrap().is_none());
    }

    /// A switch or sign-out started on this desktop: nothing is restored while
    /// it applies (the daemon is not even asked), and a restore it overtakes
    /// during the refresh is not handed out.
    #[tokio::test]
    async fn nothing_is_restored_while_a_desktop_transition_applies() {
        let io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        io.applying.store(true, Ordering::SeqCst);
        assert!(use_session(&io).await.is_err());
        assert_eq!(io.asked.load(Ordering::SeqCst), 0);
        assert!(io.reads.lock().unwrap().is_empty());

        let mut io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        io.applying_during_refresh = true;
        assert!(use_session(&io).await.is_err());
        assert!(io.current.lock().unwrap().is_none());
    }

    /// A 403 is an answer, not an expired credential: the saved session and
    /// its bindings stay. A 401 (revoked) clears that profile's.
    #[tokio::test]
    async fn a_refresh_refusal_keeps_the_session_only_on_403() {
        let mut io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        io.refresh_denied = Some(403);
        let err = use_session(&io).await.unwrap_err();
        assert!(err.contains("HTTP 403"), "{err}");
        assert!(io.cleared.lock().unwrap().is_empty());
        assert!(io.deleted.lock().unwrap().is_empty());
        assert!(io.current.lock().unwrap().is_none());

        let mut io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        *io.current.lock().unwrap() = Some(restored(USER_A, "pid-a"));
        io.resolved = Some("pid-a".into());
        io.refresh_denied = Some(403);
        assert!(use_session(&io).await.unwrap_err().contains("HTTP 403"));
        assert_eq!(*io.current.lock().unwrap(), Some(restored(USER_A, "pid-a")));
        assert!(io.deleted.lock().unwrap().is_empty());

        let mut io = two_accounts(vec![Some(active("pid-a", "dev-d", "active"))]);
        io.refresh_denied = Some(401);
        assert!(use_session(&io).await.is_err());
        assert_eq!(*io.cleared.lock().unwrap(), vec![Some("pid-a".to_string())]);
        assert_eq!(*io.deleted.lock().unwrap(), vec![Some("pid-a".to_string())]);
    }

    #[tokio::test]
    async fn refreshed_clears_badge_when_vault_returns_ok_none() {
        let badge_state = Mutex::new(Badge {
            server: "https://mesh.example".into(),
            email: Some("stale@example.com".into()),
            bound_device_id: Some("dev-stale".into()),
            verified_now: true,
            checked_at: Some(std::time::Instant::now()),
        });

        let err = refreshed_with(
            &badge_state,
            "https://mesh.example",
            Some("dev-stale"),
            Some(VaultSessionBinding {
                bound_device_id: Some("dev-stale".into()),
                bound_user_id: "65f000000000000000000001".into(),
                bound_profile_id: None,
            }),
            |_| {},
            |_| async { Ok(None) },
            |_, _| async { unreachable!("must not call refresh when vault is empty") },
            |_| async { Ok(()) },
            |_| async { Ok(()) },
        )
        .await
        .unwrap_err();

        assert!(err.contains("Sign in"), "unexpected err: {err}");
        let b = badge_state.lock().unwrap();
        assert_eq!(
            b.email, None,
            "refreshed() must clear BADGE when vault::load returns Ok(None)"
        );
        assert!(!b.verified_now);
    }

    #[tokio::test]
    async fn save_login_proceeds_when_old_session_read_fails() {
        let badge_state = Mutex::new(Badge::default());
        let saved_ok = Arc::new(AtomicBool::new(false));
        let flag = saved_ok.clone();
        let saved_binding: Arc<Mutex<Option<VaultSessionBinding>>> = Arc::new(Mutex::new(None));
        let sb_clone = saved_binding.clone();
        let session = NativeSession {
            access_token: "at-new".into(),
            refresh_token: "rt-new".into(),
            expires_in: 3600,
            user: sample_user("65f000000000000000000002", "new@example.com"),
        };

        let res = save_login_with(
            &badge_state,
            "https://mesh.example/".into(),
            session,
            Some("dev-new".into()),
            move |_, b| {
                *sb_clone.lock().unwrap() = Some(b);
            },
            |_| async { Err("transient old read error".into()) },
            |_, _| async {},
            move |_| async move {
                flag.store(true, Ordering::SeqCst);
                Ok(())
            },
        )
        .await;

        assert!(res.is_ok());
        assert!(saved_ok.load(Ordering::SeqCst));
        assert_eq!(
            badge_state.lock().unwrap().email.as_deref(),
            Some("new@example.com")
        );
        assert_eq!(
            badge_state.lock().unwrap().bound_device_id.as_deref(),
            Some("dev-new")
        );
        assert_eq!(
            saved_binding
                .lock()
                .unwrap()
                .as_ref()
                .and_then(|b| b.bound_device_id.as_deref()),
            Some("dev-new")
        );
    }

    #[tokio::test]
    async fn vault_session_identity_binding_refuses_cross_account_same_server_lookup() {
        // Account A saved a session on https://mesh.example bound to device dev-A.
        let binding_a = Some(VaultSessionBinding {
            bound_device_id: Some("dev-A".into()),
            bound_user_id: "65f000000000000000000001".into(),
            bound_profile_id: None,
        });
        let badge_state = Mutex::new(Badge {
            server: "https://mesh.example".into(),
            email: Some("alice@example.com".into()),
            bound_device_id: Some("dev-A".into()),
            verified_now: true,
            checked_at: Some(std::time::Instant::now()),
        });

        // 1. Direct binding check rejects B and rejects unbound sessions when B is active.
        assert!(binding_matches_active_identity(Some("dev-A"), Some("dev-A")));
        assert!(!binding_matches_active_identity(Some("dev-A"), Some("dev-B")));
        assert!(!binding_matches_active_identity(None, Some("dev-B")));

        // 2. Refresh/handoff lookup for dev-B on the SAME server MUST fail closed
        //    without even touching the vault or remote refresh, and must clear BADGE.
        let err = refreshed_with(
            &badge_state,
            "https://mesh.example",
            Some("dev-B"),
            binding_a.clone(),
            |_| {},
            |_| async { unreachable!("must not load vault for mismatched device_id") },
            |_, _| async { unreachable!("must not refresh A's token for B") },
            |_| async { Ok(()) },
            |_| async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("different account") || err.contains("sign in again"),
            "unexpected error: {err}"
        );
        assert_eq!(badge_state.lock().unwrap().email, None);

        // 3. load_cached_identity_with for dev-B must also refuse A's same-server session.
        let vault_called = Arc::new(AtomicBool::new(false));
        let vc = vault_called.clone();
        load_cached_identity_with(
            &badge_state,
            "https://mesh.example",
            Some("dev-B"),
            binding_a,
            move |_| async move {
                vc.store(true, Ordering::SeqCst);
                Ok(Some(sample_saved(
                    "https://mesh.example",
                    "alice@example.com",
                    "rt-alice",
                )))
            },
            |_| async { unreachable!("must not refresh mismatched identity") },
        )
        .await;
        assert!(!vault_called.load(Ordering::SeqCst));
        assert_eq!(badge_state.lock().unwrap().email, None);

        // 4. Unbound session (bound_device_id: None) is also refused when active device is known.
        let err_unbound = refreshed_with(
            &badge_state,
            "https://mesh.example",
            Some("dev-B"),
            None,
            |_| {},
            |_| async { unreachable!("must not load unbound vault when device_id is known") },
            |_, _| async { unreachable!() },
            |_| async { Ok(()) },
            |_| async { Ok(()) },
        )
        .await
        .unwrap_err();
        assert!(err_unbound.contains("sign in again"));
    }

    #[test]
    fn known_sign_out_servers_deduplicates_hint_badge_and_default() {
        let servers = known_sign_out_servers(
            Some("https://custom.example/"),
            Some("https://custom.example"),
        );
        assert_eq!(
            servers,
            vec![
                "https://custom.example".to_string(),
                meshharbor_node_core::device_login::DEFAULT_SERVER.to_string(),
            ]
        );
        let fallback = known_sign_out_servers(None, None);
        assert_eq!(
            fallback,
            vec![meshharbor_node_core::device_login::DEFAULT_SERVER.to_string()]
        );
    }

    #[test]
    fn profile_bindings_keep_multiple_accounts_on_same_server_isolated() {
        let store: Mutex<Option<HashMap<String, VaultProfileBinding>>> = Mutex::new(None);
        let disk: Mutex<HashMap<String, VaultProfileBinding>> = Mutex::new(HashMap::new());
        let load = || disk.lock().unwrap().clone();
        let save = |m: &HashMap<String, VaultProfileBinding>| {
            *disk.lock().unwrap() = m.clone();
        };

        set_profile_binding_in(
            &store,
            "prof-a",
            Some(VaultProfileBinding {
                server: "https://mesh.example".into(),
                bound_device_id: Some("dev-a".into()),
                bound_user_id: "user-a".into(),
            }),
            load,
            save,
        );
        set_profile_binding_in(
            &store,
            "prof-b",
            Some(VaultProfileBinding {
                server: "https://mesh.example".into(),
                bound_device_id: Some("dev-b".into()),
                bound_user_id: "user-b".into(),
            }),
            load,
            save,
        );
        assert_eq!(disk.lock().unwrap().len(), 2);

        // Clearing prof-a leaves prof-b intact on the exact same server.
        set_profile_binding_in(&store, "prof-a", None, load, save);
        let remaining = disk.lock().unwrap();
        assert!(!remaining.contains_key("prof-a"));
        assert_eq!(
            remaining.get("prof-b").and_then(|b| b.bound_device_id.as_deref()),
            Some("dev-b")
        );
    }
}
