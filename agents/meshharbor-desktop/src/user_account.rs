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
    let binding = get_binding(&server);
    let resolved_profile_id = resolve_active_profile_id(&server, expected_device_id.as_deref());
    let allow_legacy = binding
        .as_ref()
        .is_none_or(|b| b.bound_profile_id.is_none());
    let expected_for_refresh = expected_device_id.clone();
    load_cached_identity_with(
        &BADGE,
        &server,
        expected_device_id.as_deref(),
        binding,
        move |scope| async move {
            tokio::task::spawn_blocking(move || {
                load_vault_for_scope_sync(&scope, resolved_profile_id.as_deref(), allow_legacy)
            })
            .await
            .map_err(|_| "OS credential read task failed".to_string())?
            .map_err(|e| e.to_string())
        },
        move |srv| async move { refreshed(&srv, expected_for_refresh.as_deref()).await },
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
        Err(error) => {
            if error
                .downcast_ref::<user_session::SessionDenied>()
                .is_some()
            {
                clear_binding_fn(&norm);
                set_badge(badge_state, &norm, None, None, false);
                let _ = delete_vault(norm).await;
            } else {
                set_badge(badge_state, &norm, Some(&saved.user), bound_device_id, false);
            }
            Err(error.to_string())
        }
    }
}

async fn refreshed(server: &str, expected_device_id: Option<&str>) -> Result<NativeSession, String> {
    let binding = get_binding(server);
    let resolved_profile_id = resolve_active_profile_id(server, expected_device_id);
    let allow_legacy = binding
        .as_ref()
        .is_none_or(|b| b.bound_profile_id.is_none());
    let pid_for_clear_binding = resolved_profile_id.clone();
    let pid_for_load = resolved_profile_id.clone();
    let pid_for_save = resolved_profile_id.clone();
    let pid_for_delete = resolved_profile_id;
    refreshed_with(
        &BADGE,
        server,
        expected_device_id,
        binding,
        move |srv| {
            set_binding(srv, None);
            if let Some(pid) = pid_for_clear_binding.as_deref() {
                set_profile_binding(pid, None);
            }
        },
        move |scope| async move {
            tokio::task::spawn_blocking(move || {
                load_vault_for_scope_sync(&scope, pid_for_load.as_deref(), allow_legacy)
            })
            .await
            .map_err(|_| "OS credential read task failed".to_string())?
            .map_err(|_| {
                "Cannot read the OS credential store; unlock it and sign in again".to_string()
            })
        },
        |srv, token| async move { user_session::refresh(&srv, &token).await },
        move |stored| async move {
            tokio::task::spawn_blocking(move || match pid_for_save.as_deref() {
                Some(pid) => vault::save_for_profile(&stored.server, pid, &stored),
                None => vault::save(&stored),
            })
            .await
            .map_err(|_| "OS credential update task failed".to_string())?
            .map_err(|_| "Cannot persist the refreshed user session in the OS vault".to_string())
        },
        move |scope| async move {
            tokio::task::spawn_blocking(move || match pid_for_delete.as_deref() {
                Some(pid) => vault::clear_for_profile(&scope, pid),
                None => vault::delete(&scope),
            })
            .await
            .map_err(|_| "OS credential removal task failed".to_string())?
            .map_err(|e| e.to_string())
        },
    )
    .await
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
    let handoff = user_session::handoff(
        server,
        &session.access_token,
        &target,
        listener
            .port()
            .map_err(|_| "Account listener unavailable")?,
    )
    .await
    .map_err(|e| e.to_string())?;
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
    if !has_saved_session(server, expected_device_id).await {
        return Err(NO_ACCOUNT_SESSION.into());
    }
    let session = refreshed(server, expected_device_id).await?;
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
        atomic::{AtomicBool, AtomicUsize, Ordering},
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
