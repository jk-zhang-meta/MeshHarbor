// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Multi-account profile manifest and daemon-only secret snapshot store.
//!
//! Layout beside `<config_dir>/config.toml`:
//! - `<config_dir>/profiles.v1.json` — non-secret profile manifest (`0600` on Unix)
//! - `<config_dir>/profile-secrets/<profile_id>.toml` — daemon-only credential
//!   snapshot (`0700` dir, `0600` file on Unix)
//!
//! All mutating operations acquire [`crate::device_invite::with_config_lock`]
//! and write atomically via a same-directory private temp file + `sync_all()` +
//! atomic rename + parent directory `sync_all()`.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::config::AgentConfig;

const MANIFEST_FILE_NAME: &str = "profiles.v1.json";
const SECRETS_DIR_NAME: &str = "profile-secrets";
const MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAX_PROFILE_ID_LEN: usize = 128;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProfileCredentialState {
    Active,
    SignedOut,
    ReauthRequired,
}

impl ProfileCredentialState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::SignedOut => "signedOut",
            Self::ReauthRequired => "reauthRequired",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedProfileRecord {
    pub profile_id: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<String>,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
    pub server_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_ip: Option<String>,
    pub credential_state: ProfileCredentialState,
    pub last_used_at_ms: u64,
    #[serde(default)]
    pub has_saved_credentials: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProfileTransition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_profile_id: Option<String>,
    pub target_profile_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileManifest {
    pub schema_version: u32,
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_profile_id: Option<String>,
    #[serde(default)]
    pub profiles: Vec<SavedProfileRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_transition: Option<PendingProfileTransition>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending_secret_deletions: Vec<String>,
}

impl Default for ProfileManifest {
    fn default() -> Self {
        Self {
            schema_version: MANIFEST_SCHEMA_VERSION,
            generation: 0,
            active_profile_id: None,
            profiles: Vec::new(),
            pending_transition: None,
            pending_secret_deletions: Vec::new(),
        }
    }
}

/// Daemon-only secret snapshot stored at `<dir>/profile-secrets/<profile_id>.toml` (0600 on Unix).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSecretSnapshot {
    pub profile_id: String,
    pub server_url: String,
    pub ws_url: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub agent_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_wg_secret_key: Option<String>,
    #[serde(default)]
    pub overlay_wg_key_epoch: u32,
    #[serde(default)]
    pub overlay_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlay_exit_node: Option<String>,
    #[serde(default, alias = "overlay_advertise_exit_node")]
    pub overlay_exit_node_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlay_advertised_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnel_routes: Vec<meshharbor_localapi::RouteDescriptor>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netstack_socks_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_name: Option<String>,
}

impl std::fmt::Debug for ProfileSecretSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileSecretSnapshot")
            .field("profile_id", &self.profile_id)
            .field("server_url", &self.server_url)
            .field("ws_url", &self.ws_url)
            .field("tenant_id", &self.tenant_id)
            .field("agent_id", &self.agent_id)
            .field("agent_token", &"<redacted>")
            .field(
                "overlay_wg_secret_key",
                &self.overlay_wg_secret_key.as_ref().map(|_| "<redacted>"),
            )
            .field("overlay_wg_key_epoch", &self.overlay_wg_key_epoch)
            .field("overlay_enabled", &self.overlay_enabled)
            .field("overlay_exit_node", &self.overlay_exit_node)
            .field("overlay_exit_node_enabled", &self.overlay_exit_node_enabled)
            .field("overlay_advertised_routes", &self.overlay_advertised_routes)
            .field("tunnel_routes", &self.tunnel_routes)
            .field("netstack_socks_port", &self.netstack_socks_port)
            .field("advertise_routes", &self.advertise_routes)
            .field("machine_name", &self.machine_name)
            .field("machine_id", &self.machine_id)
            .field("org_name", &self.org_name)
            .finish()
    }
}

/// Validate that `profile_id` is a safe ASCII UUID/token with no path
/// separators, dot-segments, NULs, or whitespace.
pub(crate) fn validate_profile_id(profile_id: &str) -> Result<&str> {
    if profile_id.is_empty() || profile_id.len() > MAX_PROFILE_ID_LEN {
        bail!("invalid profile_id length");
    }
    if !profile_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("invalid profile_id: must contain only ASCII [A-Za-z0-9_-]");
    }
    Ok(profile_id)
}

fn beside_config(config_path: &Path, name: &str) -> PathBuf {
    match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(name),
        _ => PathBuf::from(name),
    }
}

fn secrets_dir_for_config(config_path: &Path) -> PathBuf {
    beside_config(config_path, SECRETS_DIR_NAME)
}

pub fn manifest_path_for_config(config_path: &Path) -> PathBuf {
    beside_config(config_path, MANIFEST_FILE_NAME)
}

pub fn secret_path_for_config(config_path: &Path, profile_id: &str) -> Result<PathBuf> {
    let pid = validate_profile_id(profile_id)?;
    let secrets_dir = secrets_dir_for_config(config_path);
    reject_symlink_dir(&secrets_dir, "profile-secrets directory")?;
    let secret_path = secrets_dir.join(format!("{pid}.toml"));
    reject_symlink_file(&secret_path, "profile secret file")?;
    Ok(secret_path)
}

/// Canonicalize a server base URL: lowercase scheme + host, preserve deployment
/// path, strip trailing `/`, and strip query, fragment, and userinfo.
pub fn canonicalize_server_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(mut url) = reqwest::Url::parse(trimmed) {
        if !url.cannot_be_a_base() && url.host_str().is_some() {
            let _ = url.set_username("");
            let _ = url.set_password(None);
            url.set_query(None);
            url.set_fragment(None);
            let cleaned_path = url.path().trim_end_matches('/').to_owned();
            url.set_path(&cleaned_path);
            return url.as_str().trim_end_matches('/').to_string();
        }
    }
    trimmed
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string()
}

pub fn load_manifest_for_config(config_path: &Path) -> Result<ProfileManifest> {
    load_manifest_unlocked(config_path)
}

pub fn sorted_profiles(manifest: &ProfileManifest) -> Vec<SavedProfileRecord> {
    let mut out = manifest.profiles.clone();
    let active_id = manifest.active_profile_id.as_deref();
    out.sort_by(|a, b| {
        let a_active = active_id == Some(a.profile_id.as_str());
        let b_active = active_id == Some(b.profile_id.as_str());
        b_active
            .cmp(&a_active)
            .then_with(|| b.last_used_at_ms.cmp(&a.last_used_at_ms))
            .then_with(|| a.profile_id.cmp(&b.profile_id))
    });
    out
}

pub fn upsert_active_from_config(
    config_path: &Path,
    cfg: &AgentConfig,
    email: Option<String>,
    subject_id: Option<String>,
    org_name: Option<String>,
    overlay_ip: Option<String>,
) -> Result<ProfileManifest> {
    crate::device_invite::with_config_lock(config_path, || {
        upsert_active_from_config_unlocked(config_path, cfg, email, subject_id, org_name, overlay_ip)
    })
}

pub fn snapshot_active_profile_secret(
    config_path: &Path,
    profile_id: &str,
    cfg: &AgentConfig,
    org_name: Option<String>,
) -> Result<()> {
    crate::device_invite::with_config_lock(config_path, || {
        snapshot_active_profile_secret_unlocked(config_path, profile_id, cfg, org_name)
    })
}

pub fn load_profile_secret(
    config_path: &Path,
    profile_id: &str,
) -> Result<Option<ProfileSecretSnapshot>> {
    let pid = validate_profile_id(profile_id)?;
    if let Ok(Some(manifest)) = load_manifest_raw_unlocked(config_path)
        && manifest.pending_secret_deletions.iter().any(|t| t == pid)
    {
        return Ok(None);
    }
    load_profile_secret_unlocked(config_path, pid)
}

pub fn prepare_profile_switch(
    config_path: &Path,
    profile_id: &str,
    expected_generation: Option<u64>,
) -> Result<(ProfileManifest, ProfileSecretSnapshot)> {
    crate::device_invite::with_config_lock(config_path, || {
        prepare_profile_switch_unlocked(config_path, profile_id, expected_generation)
    })
}

pub fn commit_profile_switch(config_path: &Path, profile_id: &str) -> Result<ProfileManifest> {
    crate::device_invite::with_config_lock(config_path, || {
        commit_profile_switch_unlocked(config_path, profile_id)
    })
}

pub fn recover_pending_transition(config_path: &Path) -> Result<Option<ProfileManifest>> {
    crate::device_invite::with_config_lock(config_path, || {
        recover_pending_transition_unlocked(config_path)
    })
}

pub fn activate_profile_in_config(
    config_path: &Path,
    profile_id: &str,
    expected_generation: Option<u64>,
) -> Result<(ProfileManifest, ProfileSecretSnapshot)> {
    crate::device_invite::with_config_lock(config_path, || {
        let (_prepared, secret) =
            prepare_profile_switch_unlocked(config_path, profile_id, expected_generation)?;
        let committed = commit_profile_switch_unlocked(config_path, profile_id)?;
        Ok((committed, secret))
    })
}

pub fn rotate_active_profile_token(
    config_path: &Path,
    expected_agent_id: &str,
    new_token: &str,
) -> Result<bool> {
    crate::device_invite::with_config_lock(config_path, || {
        rotate_active_profile_token_unlocked(config_path, expected_agent_id, new_token)
    })
}

pub fn mark_active_signed_out(
    config_path: &Path,
    delete_active_secret: bool,
) -> Result<ProfileManifest> {
    crate::device_invite::with_config_lock(config_path, || {
        mark_active_signed_out_unlocked(config_path, delete_active_secret)
    })
}

pub fn mark_profile_reauth_required(
    config_path: &Path,
    profile_id: Option<&str>,
) -> Result<ProfileManifest> {
    crate::device_invite::with_config_lock(config_path, || {
        mark_profile_reauth_required_unlocked(config_path, profile_id)
    })
}

pub fn delete_saved_profile(config_path: &Path, profile_id: &str) -> Result<ProfileManifest> {
    crate::device_invite::with_config_lock(config_path, || {
        delete_saved_profile_unlocked(config_path, profile_id)
    })
}

// ─── Internal unlocked operations ────────────────────────────────────────────

fn upsert_active_from_config_unlocked(
    config_path: &Path,
    cfg: &AgentConfig,
    email: Option<String>,
    subject_id: Option<String>,
    org_name: Option<String>,
    overlay_ip: Option<String>,
) -> Result<ProfileManifest> {
    let canonical_server = canonicalize_server_url(&cfg.server_url);
    if canonical_server.is_empty() || cfg.agent_token.trim().is_empty() {
        bail!("cannot upsert active profile without server_url and agent_token");
    }

    let mut manifest = load_manifest_unlocked(config_path)?;
    let inc_email = clean_opt(email);
    let inc_subject = clean_opt(subject_id);
    let inc_org_name = clean_opt(org_name);
    let inc_overlay_ip = clean_opt(overlay_ip);
    let inc_agent_id = cfg.agent_id.trim();
    let ts = next_timestamp_ms(&manifest);

    let existing_idx = manifest.profiles.iter().position(|r| {
        profile_matches_identity(
            r,
            &canonical_server,
            &cfg.tenant_id,
            inc_subject.as_deref(),
            inc_email.as_deref(),
            inc_agent_id,
        )
    });

    let (profile_id, resolved_org_name) = if let Some(idx) = existing_idx {
        let rec = &mut manifest.profiles[idx];
        if inc_email.is_some() {
            rec.email = inc_email;
        }
        if inc_subject.is_some() {
            rec.subject_id = inc_subject;
        }
        if inc_org_name.is_some() {
            rec.org_name = inc_org_name;
        }
        if inc_overlay_ip.is_some() {
            rec.overlay_ip = inc_overlay_ip;
        }
        rec.server_url = canonical_server.clone();
        rec.tenant_id = cfg.tenant_id.clone();
        rec.node_id = non_empty_owned(&cfg.agent_id);
        rec.device_name = non_empty_owned(&cfg.machine_name);
        rec.label = pick_label(
            rec.email.as_deref(),
            rec.org_name.as_deref(),
            &cfg.machine_name,
            &cfg.agent_id,
            &canonical_server,
        );
        rec.credential_state = ProfileCredentialState::Active;
        rec.last_used_at_ms = ts;
        (rec.profile_id.clone(), rec.org_name.clone())
    } else {
        let profile_id = new_uuid_v4();
        let label = pick_label(
            inc_email.as_deref(),
            inc_org_name.as_deref(),
            &cfg.machine_name,
            &cfg.agent_id,
            &canonical_server,
        );
        let rec = SavedProfileRecord {
            profile_id: profile_id.clone(),
            label,
            email: inc_email,
            subject_id: inc_subject,
            tenant_id: cfg.tenant_id.clone(),
            org_name: inc_org_name.clone(),
            server_url: canonical_server,
            node_id: non_empty_owned(&cfg.agent_id),
            device_name: non_empty_owned(&cfg.machine_name),
            overlay_ip: inc_overlay_ip,
            credential_state: ProfileCredentialState::Active,
            last_used_at_ms: ts,
            has_saved_credentials: false,
        };
        manifest.profiles.push(rec);
        (profile_id, inc_org_name)
    };

    // If this profile was previously tombstoned for secret deletion, ensure the
    // stale secret file is removed and the tombstone is cleared before writing
    // fresh credentials.
    if manifest.pending_secret_deletions.iter().any(|t| t == &profile_id) {
        remove_secret_file(config_path, &profile_id)?;
        manifest.pending_secret_deletions.retain(|t| t != &profile_id);
    }

    snapshot_active_profile_secret_unlocked(config_path, &profile_id, cfg, resolved_org_name)?;

    manifest.active_profile_id = Some(profile_id);
    manifest.pending_transition = None;
    manifest.generation = manifest.generation.saturating_add(1);
    refresh_saved_credentials(config_path, &mut manifest);
    save_manifest_unlocked(config_path, &manifest)?;
    let _ = purge_pending_secret_deletions_unlocked(config_path, &mut manifest);
    Ok(manifest)
}

fn snapshot_active_profile_secret_unlocked(
    config_path: &Path,
    profile_id: &str,
    cfg: &AgentConfig,
    org_name: Option<String>,
) -> Result<()> {
    let pid = validate_profile_id(profile_id)?;
    let canonical_server = canonicalize_server_url(&cfg.server_url);
    if canonical_server.is_empty() || cfg.agent_token.trim().is_empty() {
        bail!("cannot snapshot profile secret without server_url and agent_token");
    }

    let secret_path = secret_path_for_config(config_path, pid)?;
    let secrets_dir = secrets_dir_for_config(config_path);
    ensure_private_dir(&secrets_dir, "profile-secrets directory")?;

    let snapshot = ProfileSecretSnapshot {
        profile_id: pid.to_string(),
        server_url: canonical_server,
        ws_url: cfg.ws_url(),
        tenant_id: cfg.tenant_id.clone(),
        agent_id: cfg.agent_id.clone(),
        agent_token: cfg.agent_token.clone(),
        overlay_wg_secret_key: cfg.overlay_wg_secret_key.clone(),
        overlay_wg_key_epoch: cfg.overlay_wg_key_epoch,
        overlay_enabled: cfg.overlay_enabled,
        overlay_exit_node: clean_opt(cfg.overlay_exit_node.clone()),
        overlay_exit_node_enabled: cfg.overlay_exit_node_enabled,
        overlay_advertised_routes: cfg.overlay_advertised_routes.clone(),
        tunnel_routes: cfg.tunnel_routes.clone(),
        netstack_socks_port: cfg.netstack_socks_port,
        advertise_routes: cfg.advertise_routes.clone(),
        machine_name: non_empty_owned(&cfg.machine_name),
        machine_id: non_empty_owned(&cfg.machine_id),
        org_name: clean_opt(org_name),
    };
    let serialized =
        toml::to_string_pretty(&snapshot).context("serializing profile secret snapshot")?;
    write_private_atomic(&secret_path, serialized.as_bytes(), "profile secret snapshot")
}

fn load_profile_secret_unlocked(
    config_path: &Path,
    profile_id: &str,
) -> Result<Option<ProfileSecretSnapshot>> {
    let path = secret_path_for_config(config_path, profile_id)?;
    let Some(raw) = read_private_file_if_present(&path, "profile secret")? else {
        return Ok(None);
    };
    let snapshot: ProfileSecretSnapshot = toml::from_str(&raw)
        .with_context(|| format!("parsing profile secret at {}", path.display()))?;
    if snapshot.profile_id != profile_id {
        bail!(
            "profile secret id mismatch at {} (expected {profile_id}, got {})",
            path.display(),
            snapshot.profile_id
        );
    }
    Ok(Some(snapshot))
}

fn validate_switch_target(
    config_path: &Path,
    manifest: &ProfileManifest,
    pid: &str,
) -> Result<(usize, ProfileSecretSnapshot)> {
    let idx = manifest
        .profiles
        .iter()
        .position(|p| p.profile_id == pid)
        .with_context(|| format!("saved profile {pid} not found"))?;
    let rec = &manifest.profiles[idx];
    if rec.credential_state != ProfileCredentialState::Active {
        bail!(
            "saved profile {pid} is not active ({}); sign in again",
            rec.credential_state.as_str()
        );
    }
    if manifest.pending_secret_deletions.iter().any(|t| t == pid) {
        bail!("saved credentials retired for profile {pid}; sign in again");
    }
    let secret = load_profile_secret_unlocked(config_path, pid)?
        .filter(|s| !s.agent_token.trim().is_empty() && !s.server_url.trim().is_empty())
        .with_context(|| format!("saved credentials missing for profile {pid}; sign in again"))?;
    Ok((idx, secret))
}

fn prepare_profile_switch_unlocked(
    config_path: &Path,
    profile_id: &str,
    expected_generation: Option<u64>,
) -> Result<(ProfileManifest, ProfileSecretSnapshot)> {
    let pid = validate_profile_id(profile_id)?;
    let mut manifest = load_manifest_unlocked(config_path)?;
    if let Some(expected) = expected_generation
        && manifest.generation != expected
    {
        bail!(
            "profile manifest generation mismatch: expected {expected}, found {}",
            manifest.generation
        );
    }

    if let Some(existing_pt) = manifest.pending_transition.as_ref()
        && existing_pt.target_profile_id != pid
    {
        bail!(
            "another profile transition is already pending (target {})",
            existing_pt.target_profile_id
        );
    }

    let (_idx, secret) = validate_switch_target(config_path, &manifest, pid)?;

    let desired_pt = PendingProfileTransition {
        from_profile_id: manifest.active_profile_id.clone(),
        target_profile_id: pid.to_string(),
        generation: manifest.generation,
    };
    if manifest.pending_transition.as_ref() != Some(&desired_pt) {
        manifest.pending_transition = Some(desired_pt);
        save_manifest_unlocked(config_path, &manifest)?;
    }

    Ok((manifest, secret))
}

fn commit_profile_switch_unlocked(
    config_path: &Path,
    profile_id: &str,
) -> Result<ProfileManifest> {
    let pid = validate_profile_id(profile_id)?;
    let mut manifest = load_manifest_unlocked(config_path)?;

    if let Some(pt) = manifest.pending_transition.as_ref() {
        if pt.target_profile_id != pid {
            bail!(
                "pending profile transition targets {}, not {pid}",
                pt.target_profile_id
            );
        }
        if pt.generation != manifest.generation {
            bail!(
                "pending profile transition generation mismatch: expected {}, found {}",
                pt.generation,
                manifest.generation
            );
        }
    }

    let (idx, secret) = validate_switch_target(config_path, &manifest, pid)?;
    let target_device_name = manifest.profiles[idx].device_name.clone();
    write_activated_config(config_path, &secret, target_device_name.as_deref())?;

    let ts = next_timestamp_ms(&manifest);
    {
        let rec = &mut manifest.profiles[idx];
        rec.credential_state = ProfileCredentialState::Active;
        rec.last_used_at_ms = ts;
        rec.has_saved_credentials = true;
        rec.server_url = canonicalize_server_url(&secret.server_url);
        rec.tenant_id = secret.tenant_id.clone();
        rec.node_id = non_empty_owned(&secret.agent_id);
        if rec.device_name.is_none() {
            rec.device_name = clean_opt(secret.machine_name.clone());
        }
        if rec.org_name.is_none() && secret.org_name.is_some() {
            rec.org_name = secret.org_name.clone();
        }
    }
    manifest.active_profile_id = Some(pid.to_string());
    manifest.pending_transition = None;
    manifest.generation = manifest.generation.saturating_add(1);
    refresh_saved_credentials(config_path, &mut manifest);
    save_manifest_unlocked(config_path, &manifest)?;
    let _ = purge_pending_secret_deletions_unlocked(config_path, &mut manifest);

    Ok(manifest)
}

fn recover_pending_transition_unlocked(config_path: &Path) -> Result<Option<ProfileManifest>> {
    let mut manifest = load_manifest_unlocked(config_path)?;
    let Some(pt) = manifest.pending_transition.clone() else {
        if !manifest.pending_secret_deletions.is_empty() {
            let _ = purge_pending_secret_deletions_unlocked(config_path, &mut manifest);
            return Ok(Some(manifest));
        }
        return Ok(None);
    };

    if validate_switch_target(config_path, &manifest, &pt.target_profile_id).is_ok() {
        let committed = commit_profile_switch_unlocked(config_path, &pt.target_profile_id)?;
        return Ok(Some(committed));
    }

    // Target is no longer activatable; clear the pending transition and restore
    // `from_profile_id` if it is still Active with a valid secret and config.toml
    // no longer matches it.
    if let Some(from_id) = pt.from_profile_id.as_deref()
        && let Ok((_idx, from_secret)) = validate_switch_target(config_path, &manifest, from_id)
    {
        let config_matches_from = std::fs::symlink_metadata(config_path).is_ok()
            && crate::config::load(&config_path.to_path_buf())
                .ok()
                .is_some_and(|disk| {
                    canonicalize_server_url(&disk.server_url)
                        == canonicalize_server_url(&from_secret.server_url)
                        && disk.tenant_id == from_secret.tenant_id
                        && disk.agent_id == from_secret.agent_id
                });
        if !config_matches_from {
            let from_device_name = manifest
                .profiles
                .iter()
                .find(|p| p.profile_id == from_id)
                .and_then(|p| p.device_name.clone());
            write_activated_config(config_path, &from_secret, from_device_name.as_deref())?;
        }
        manifest.active_profile_id = Some(from_id.to_string());
    }

    manifest.pending_transition = None;
    manifest.generation = manifest.generation.saturating_add(1);
    refresh_saved_credentials(config_path, &mut manifest);
    save_manifest_unlocked(config_path, &manifest)?;
    let _ = purge_pending_secret_deletions_unlocked(config_path, &mut manifest);
    Ok(Some(manifest))
}

fn rotate_active_profile_token_unlocked(
    config_path: &Path,
    expected_agent_id: &str,
    new_token: &str,
) -> Result<bool> {
    let expected_aid = expected_agent_id.trim();
    let fresh_token = new_token.trim();
    if fresh_token.is_empty() {
        bail!("cannot rotate profile token to an empty token");
    }
    if expected_aid.is_empty() {
        return Ok(false);
    }

    let mut manifest = load_manifest_unlocked(config_path)?;
    let mut candidates: Vec<usize> = Vec::new();
    if let Some(active_id) = manifest.active_profile_id.as_deref()
        && let Some(idx) = manifest
            .profiles
            .iter()
            .position(|p| p.profile_id == active_id)
    {
        candidates.push(idx);
    }
    for (idx, rec) in manifest.profiles.iter().enumerate() {
        if !candidates.contains(&idx) && rec.node_id.as_deref() == Some(expected_aid) {
            candidates.push(idx);
        }
    }

    for idx in candidates {
        let rec = &manifest.profiles[idx];
        if rec.credential_state != ProfileCredentialState::Active {
            continue;
        }
        if manifest
            .pending_secret_deletions
            .iter()
            .any(|t| t == &rec.profile_id)
        {
            continue;
        }
        let pid = rec.profile_id.clone();
        let Some(mut snapshot) = load_profile_secret_unlocked(config_path, &pid)? else {
            continue;
        };
        if snapshot.agent_id.trim() != expected_aid {
            continue;
        }
        if snapshot.agent_token != fresh_token {
            snapshot.agent_token = fresh_token.to_string();
            let secret_path = secret_path_for_config(config_path, &pid)?;
            let secrets_dir = secrets_dir_for_config(config_path);
            ensure_private_dir(&secrets_dir, "profile-secrets directory")?;
            let serialized = toml::to_string_pretty(&snapshot)
                .context("serializing rotated profile secret snapshot")?;
            write_private_atomic(
                &secret_path,
                serialized.as_bytes(),
                "profile secret snapshot",
            )?;
        }
        if !manifest.profiles[idx].has_saved_credentials {
            manifest.profiles[idx].has_saved_credentials = true;
            save_manifest_unlocked(config_path, &manifest)?;
        }
        return Ok(true);
    }

    Ok(false)
}

fn write_activated_config(
    config_path: &Path,
    secret: &ProfileSecretSnapshot,
    fallback_device_name: Option<&str>,
) -> Result<()> {
    let config_pb = config_path.to_path_buf();
    reject_symlink_file(config_path, "config.toml")?;
    let existing = if std::fs::symlink_metadata(config_path).is_ok() {
        Some(
            crate::config::load(&config_pb)
                .context("loading existing config.toml before activating profile")?,
        )
    } else {
        None
    };

    let mut cfg = default_agent_config_from_secret(secret)?;
    if cfg.machine_name.trim().is_empty()
        && let Some(dn) = fallback_device_name.map(str::trim).filter(|s| !s.is_empty())
    {
        cfg.machine_name = dn.to_owned();
    }

    let markers = crate::device_invite::read_markers(config_path);
    let mut dropped_temp_ids: Vec<String> = Vec::new();
    let mut old_primary_id: Option<String> = None;

    if let Some(prev) = existing.as_ref() {
        copy_machine_local_preferences(&mut cfg, prev);
        let prev_mid = prev.machine_id.trim();
        if !prev.agent_id.trim().is_empty() {
            old_primary_id = Some(prev.agent_id.clone());
        }
        for mut org in prev.orgs.iter().cloned() {
            if markers.contains_key(&org.agent_id) {
                dropped_temp_ids.push(org.agent_id);
                continue;
            }
            if cfg.is_same_enrollment_as_primary(&org.server_url, &org.tenant_id, &org.agent_id) {
                continue;
            }
            if org.machine_id.as_deref().is_none_or(|s| s.trim().is_empty())
                && !prev_mid.is_empty()
                && prev_mid != cfg.machine_id.trim()
            {
                org.machine_id = Some(prev_mid.to_owned());
            }
            cfg.orgs.push(org);
        }
    }

    crate::config::save_without_prev(&config_pb, &cfg)
        .context("writing activated profile into config.toml")?;

    // Clear temporary markers for the outgoing primary and any dropped temporary
    // secondary orgs while leaving any unrelated entries untouched.
    if !markers.is_empty() {
        let mut clear_err: Option<anyhow::Error> = None;
        if let Some(prev_aid) = old_primary_id.as_deref() {
            if let Err(e) = crate::device_invite::write_marker_for(config_path, prev_aid, true, None)
            {
                clear_err = Some(e);
            }
        } else if markers.contains_key(crate::device_invite::PRIMARY_KEY)
            && let Err(e) = crate::device_invite::write_marker_for(
                config_path,
                &cfg.agent_id,
                true,
                None,
            )
        {
            clear_err = Some(e);
        }
        for temp_aid in dropped_temp_ids {
            if let Err(e) =
                crate::device_invite::write_marker_for(config_path, &temp_aid, false, None)
                && clear_err.is_none()
            {
                clear_err = Some(e);
            }
        }
        if markers.contains_key(&cfg.agent_id)
            && let Err(e) =
                crate::device_invite::write_marker_for(config_path, &cfg.agent_id, true, None)
            && clear_err.is_none()
        {
            clear_err = Some(e);
        }
        if let Some(e) = clear_err {
            tracing::warn!(error = %format!("{e:#}"), "clearing outgoing temporary markers during profile switch");
        }
    }

    Ok(())
}

fn mark_active_signed_out_unlocked(
    config_path: &Path,
    delete_active_secret: bool,
) -> Result<ProfileManifest> {
    let mut manifest = load_manifest_unlocked(config_path)?;
    let Some(active_id) = manifest.active_profile_id.take() else {
        refresh_saved_credentials(config_path, &mut manifest);
        if !manifest.pending_secret_deletions.is_empty() {
            purge_pending_secret_deletions_unlocked(config_path, &mut manifest)?;
        }
        return Ok(manifest);
    };

    if let Some(rec) = manifest
        .profiles
        .iter_mut()
        .find(|p| p.profile_id == active_id)
    {
        rec.credential_state = ProfileCredentialState::SignedOut;
        if delete_active_secret {
            rec.has_saved_credentials = false;
        }
    }

    if delete_active_secret && !manifest.pending_secret_deletions.iter().any(|t| t == &active_id)
    {
        manifest.pending_secret_deletions.push(active_id.clone());
    }
    if manifest
        .pending_transition
        .as_ref()
        .is_some_and(|pt| pt.target_profile_id == active_id || pt.from_profile_id.as_deref() == Some(&active_id))
    {
        manifest.pending_transition = None;
    }

    manifest.generation = manifest.generation.saturating_add(1);
    refresh_saved_credentials(config_path, &mut manifest);
    // Commit manifest (with tombstone) FIRST so a disk unlink failure can
    // never leave active_profile_id or a loadable secret behind.
    save_manifest_unlocked(config_path, &manifest)?;

    if !manifest.pending_secret_deletions.is_empty() {
        purge_pending_secret_deletions_unlocked(config_path, &mut manifest)?;
    }

    Ok(manifest)
}

fn mark_profile_reauth_required_unlocked(
    config_path: &Path,
    profile_id: Option<&str>,
) -> Result<ProfileManifest> {
    if let Some(id) = profile_id {
        validate_profile_id(id)?;
    }
    let mut manifest = load_manifest_unlocked(config_path)?;
    let target_id = profile_id
        .map(str::to_owned)
        .or_else(|| manifest.active_profile_id.clone());

    let Some(target_id) = target_id else {
        refresh_saved_credentials(config_path, &mut manifest);
        return Ok(manifest);
    };

    let Some(rec) = manifest
        .profiles
        .iter_mut()
        .find(|p| p.profile_id == target_id)
    else {
        if profile_id.is_some() {
            bail!("saved profile {target_id} not found");
        }
        refresh_saved_credentials(config_path, &mut manifest);
        return Ok(manifest);
    };

    rec.credential_state = ProfileCredentialState::ReauthRequired;
    manifest.generation = manifest.generation.saturating_add(1);
    refresh_saved_credentials(config_path, &mut manifest);
    save_manifest_unlocked(config_path, &manifest)?;
    Ok(manifest)
}

fn delete_saved_profile_unlocked(
    config_path: &Path,
    profile_id: &str,
) -> Result<ProfileManifest> {
    let pid = validate_profile_id(profile_id)?;
    let mut manifest = load_manifest_unlocked(config_path)?;
    if manifest.active_profile_id.as_deref() == Some(pid) {
        bail!("cannot delete active profile {pid}; sign out or switch accounts first");
    }

    let before_len = manifest.profiles.len();
    manifest.profiles.retain(|p| p.profile_id != pid);
    if manifest.profiles.len() == before_len {
        bail!("saved profile {pid} not found");
    }

    if !manifest.pending_secret_deletions.iter().any(|t| t == pid) {
        manifest.pending_secret_deletions.push(pid.to_string());
    }
    if manifest
        .pending_transition
        .as_ref()
        .is_some_and(|pt| pt.target_profile_id == pid)
    {
        manifest.pending_transition = None;
    }

    manifest.generation = manifest.generation.saturating_add(1);
    refresh_saved_credentials(config_path, &mut manifest);
    // Commit manifest (removing profile + recording tombstone) FIRST before
    // unlinking the secret blob.
    save_manifest_unlocked(config_path, &manifest)?;

    purge_pending_secret_deletions_unlocked(config_path, &mut manifest)?;
    Ok(manifest)
}

fn purge_pending_secret_deletions_unlocked(
    config_path: &Path,
    manifest: &mut ProfileManifest,
) -> Result<()> {
    if manifest.pending_secret_deletions.is_empty() {
        return Ok(());
    }
    let mut remaining = Vec::new();
    let mut first_err: Option<anyhow::Error> = None;
    let initial_len = manifest.pending_secret_deletions.len();

    for tombstone in manifest.pending_secret_deletions.drain(..) {
        match remove_secret_file(config_path, &tombstone) {
            Ok(()) => {}
            Err(e) => {
                remaining.push(tombstone);
                if first_err.is_none() {
                    first_err = Some(e);
                }
            }
        }
    }
    manifest.pending_secret_deletions = remaining;
    if manifest.pending_secret_deletions.len() != initial_len {
        save_manifest_unlocked(config_path, manifest)?;
    }
    if let Some(err) = first_err {
        return Err(err);
    }
    Ok(())
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn profile_matches_identity(
    existing: &SavedProfileRecord,
    server_url: &str,
    tenant_id: &str,
    inc_subject: Option<&str>,
    inc_email: Option<&str>,
    inc_agent_id: &str,
) -> bool {
    if canonicalize_server_url(&existing.server_url) != server_url
        || existing.tenant_id != tenant_id
    {
        return false;
    }

    let existing_subject = existing.subject_id.as_deref().filter(|s| !s.trim().is_empty());
    let existing_email = existing.email.as_deref().filter(|s| !s.trim().is_empty());

    // When subject_id is present on either side, deduplicate STRICTLY by
    // (canonical_server_url, tenant_id, subject_id); never fall back to email or node_id.
    if existing_subject.is_some() || inc_subject.is_some() {
        return matches!(
            (existing_subject, inc_subject),
            (Some(ex_sub), Some(in_sub)) if ex_sub == in_sub
        );
    }

    // Subjectless legacy/daemon-only records only deduplicate when neither side
    // carries an email and the non-empty node_id matches.
    if existing_email.is_none()
        && inc_email.is_none()
        && !inc_agent_id.is_empty()
        && existing.node_id.as_deref() == Some(inc_agent_id)
    {
        return true;
    }
    false
}

fn default_agent_config_from_secret(secret: &ProfileSecretSnapshot) -> Result<AgentConfig> {
    let mut cfg = crate::config::unenrolled()?;
    cfg.server_url = canonicalize_server_url(&secret.server_url);
    cfg.ws_url = non_empty_owned(&secret.ws_url);
    cfg.tenant_id = secret.tenant_id.clone();
    cfg.agent_id = secret.agent_id.clone();
    cfg.agent_token = secret.agent_token.clone();
    cfg.machine_id = clean_opt(secret.machine_id.clone()).unwrap_or_default();
    cfg.machine_name = clean_opt(secret.machine_name.clone()).unwrap_or_default();
    cfg.overlay_enabled = secret.overlay_enabled;
    cfg.overlay_wg_secret_key = secret.overlay_wg_secret_key.clone();
    cfg.overlay_wg_key_epoch = secret.overlay_wg_key_epoch;
    cfg.overlay_exit_node = clean_opt(secret.overlay_exit_node.clone());
    cfg.overlay_exit_node_enabled = secret.overlay_exit_node_enabled;
    cfg.overlay_advertised_routes = secret.overlay_advertised_routes.clone();
    cfg.tunnel_routes = secret.tunnel_routes.clone();
    cfg.netstack_socks_port = secret.netstack_socks_port;
    cfg.advertise_routes = secret.advertise_routes.clone();
    cfg.name_sync = None;
    cfg.ephemeral = false;
    cfg.last_run_unhealthy = false;
    Ok(cfg)
}

/// Copy ONLY an explicit allowlist of machine-local device preferences from
/// `src` onto `dst`. Never copies identity (`machine_id`, `machine_name`,
/// `agent_id`, `agent_token`, `tenant_id`, `server_url`, `ws_url`) or network /
/// overlay / tunnel settings (`overlay_wg_*`, `overlay_exit_node*`,
/// `overlay_advertised_routes`, `tunnel_routes`, `netstack_socks_port`,
/// `advertise_routes`).
fn copy_machine_local_preferences(dst: &mut AgentConfig, src: &AgentConfig) {
    // Files, remote browse, access gates, consent, protection
    dst.files_dir = src.files_dir.clone();
    dst.enable_remote_browse = src.enable_remote_browse;
    dst.auto_grant_session = src.auto_grant_session;
    dst.exec_enabled = src.exec_enabled;
    dst.protected = src.protected;
    dst.remote_config_enabled = src.remote_config_enabled;
    dst.local_restart_enabled = src.local_restart_enabled;
    dst.rdp_over_mesh = src.rdp_over_mesh;
    dst.external_access_enabled = src.external_access_enabled;
    dst.external_access_setup = src.external_access_setup.clone();
    dst.external_access_verifier = src.external_access_verifier.clone();
    dst.external_consent_mode = src.external_consent_mode.clone();
    dst.external_max_permissions = src.external_max_permissions.clone();
    dst.keep_busy_enabled = src.keep_busy_enabled;
    dst.privacy_mode_allowed = src.privacy_mode_allowed;
    dst.lock_on_end = src.lock_on_end;
    dst.display_match = src.display_match;
    dst.peer_auth = src.peer_auth;
    dst.rc_clipboard = src.rc_clipboard;
    dst.rc_files = src.rc_files;
    dst.rc_audio = src.rc_audio;
    dst.rc_max_sessions = src.rc_max_sessions;
    dst.rc_sessions_survive_reattach = src.rc_sessions_survive_reattach;
    dst.virtual_desktop_apps = src.virtual_desktop_apps.clone();

    // Screen recordings (`record_*`)
    dst.record_dir = src.record_dir.clone();
    dst.record_remote_enabled = src.record_remote_enabled;
    dst.record_remote_audio = src.record_remote_audio;

    // LocalAPI, service, companion, updates, logging, transport posture
    dst.localapi_pipe_pool = src.localapi_pipe_pool;
    dst.macos_supervise_gui_worker = src.macos_supervise_gui_worker;
    dst.power_policy = src.power_policy.clone();
    dst.companion_autostart = src.companion_autostart;
    dst.update_check_interval_h = src.update_check_interval_h;
    dst.auto_update = src.auto_update;
    dst.logs_upload_disabled = src.logs_upload_disabled;
    dst.allow_plaintext_server = src.allow_plaintext_server;
    dst.use_system_proxy = src.use_system_proxy;
    dst.last_known_good_version = src.last_known_good_version.clone();
    dst.config_schema_version = src.config_schema_version.clone();

    // MeshHarbor SSH (`ssh_*`)
    dst.ssh_enabled = src.ssh_enabled;
    dst.ssh_port = src.ssh_port;
    dst.ssh_authorized_keys = src.ssh_authorized_keys.clone();
    dst.ssh_host_key = src.ssh_host_key.clone();
    dst.ssh_account_mode = src.ssh_account_mode.clone();
    dst.ssh_max_privilege = src.ssh_max_privilege.clone();
    dst.ssh_activity_log = src.ssh_activity_log;
    dst.ssh_exec_streaming = src.ssh_exec_streaming;

    // Hive & Vault (`hive_*`, `vault_*`)
    dst.hive_enabled = src.hive_enabled;
    dst.hive_accounts = src.hive_accounts.clone();
    dst.hive_roots = src.hive_roots.clone();
    dst.hive_max_sessions = src.hive_max_sessions;
    dst.hive_harness = src.hive_harness.clone();
    dst.hive_api_key_helper = src.hive_api_key_helper.clone();
    dst.hive_api_workspace_id = src.hive_api_workspace_id.clone();
    dst.hive_update_wait_secs = src.hive_update_wait_secs;
    dst.hive_core_memory = src.hive_core_memory;
    dst.hive_adopt = src.hive_adopt;
    dst.hive_allow_passwordless_sudo = src.hive_allow_passwordless_sudo;
    dst.hive_replica = src.hive_replica;
    dst.hive_archive = src.hive_archive;
    dst.hive_store_quota_mib = src.hive_store_quota_mib;
    dst.vault_enabled = src.vault_enabled;
    dst.vault_activity_log = src.vault_activity_log;
    dst.hive_net = src.hive_net;
    dst.hive_ssh = src.hive_ssh;

    // Local capture, encoder, GPU, and media hardware preferences
    dst.encoder_preference = src.encoder_preference;
    dst.encoder_cells_deny = src.encoder_cells_deny.clone();
    dst.fps_deny = src.fps_deny.clone();
    dst.fps_high = src.fps_high;
    dst.caps_cache = src.caps_cache;
    dst.gpu_telemetry = src.gpu_telemetry;
    dst.gpu_processes = src.gpu_processes;
    dst.gpu_backends_deny = src.gpu_backends_deny.clone();
    dst.gpu_metrics_listen = src.gpu_metrics_listen.clone();
    dst.vaapi_device = src.vaapi_device.clone();
    dst.d3d12_adapter = src.d3d12_adapter.clone();
    dst.vulkan_device = src.vulkan_device.clone();
    dst.drm_capture = src.drm_capture;
    dst.uinput = src.uinput;
    dst.portal_capture = src.portal_capture;
    dst.portal_input = src.portal_input;
    dst.mutter_capture = src.mutter_capture;
    dst.window_capture = src.window_capture;
    dst.wayland_aware = src.wayland_aware;
    dst.wayland_auto = src.wayland_auto;
    dst.wayland_auto_system = src.wayland_auto_system;
    dst.x11_auto_system = src.x11_auto_system;
    dst.mutter_input = src.mutter_input;
    dst.x11_damage = src.x11_damage;
    dst.text_mod_neutralize = src.text_mod_neutralize;
    dst.shared_encoder = src.shared_encoder;
    dst.media_thread = src.media_thread;
    dst.scale_threads = src.scale_threads;
    dst.gpu_scale = src.gpu_scale;
    dst.lanczos_min_pct = src.lanczos_min_pct;
    dst.nvenc_spatial_aq = src.nvenc_spatial_aq;
    dst.par_convert = src.par_convert;
    dst.fps_pace = src.fps_pace;
    dst.bg_rebuild = src.bg_rebuild;
    dst.bg_rebuild_constrained = src.bg_rebuild_constrained;
    dst.idle_refine = src.idle_refine;
    dst.idle_refine_balanced = src.idle_refine_balanced;
    dst.idle_refine_max_edge = src.idle_refine_max_edge;
    dst.idle_refine_min_frame_kb = src.idle_refine_min_frame_kb;
    dst.idle_refine_major_area_permille = src.idle_refine_major_area_permille;
    dst.idle_refine_settle_ms = src.idle_refine_settle_ms;
    dst.idle_refine_settle_constrained_ms = src.idle_refine_settle_constrained_ms;
    dst.scale_cq_boost = src.scale_cq_boost;
    dst.constrained_cq_relief = src.constrained_cq_relief;
    dst.constrained_queue_ms = src.constrained_queue_ms;
    dst.constrained_hrd_pct = src.constrained_hrd_pct;
    dst.direct_queue_ms = src.direct_queue_ms;
    dst.direct_hrd_pct = src.direct_hrd_pct;
    dst.area_min_bitrate = src.area_min_bitrate;
    dst.measured_ceiling = src.measured_ceiling;
    dst.slow_link_floor = src.slow_link_floor;
    dst.slow_link_min_bitrate = src.slow_link_min_bitrate;
    dst.constrained_queue_measured = src.constrained_queue_measured;
    dst.seed_contradiction = src.seed_contradiction;
    dst.viewer_rate_clamp = src.viewer_rate_clamp;
    dst.queue_drain = src.queue_drain;
    dst.slow_link_profile = src.slow_link_profile;
    dst.slow_link_profile_bps = src.slow_link_profile_bps;
    dst.rate_slow_start = src.rate_slow_start;
    dst.encoder_inplace_rate = src.encoder_inplace_rate;
    dst.priority_res_cap = src.priority_res_cap;
    dst.smoother_rate_pct = src.smoother_rate_pct;
    dst.balanced_rate_pct = src.balanced_rate_pct;
    dst.pump_stall_watch = src.pump_stall_watch;
    dst.pump_stall_warn_ms = src.pump_stall_warn_ms;
    dst.send_stall_ms = src.send_stall_ms;
    dst.rate_factor_h264 = src.rate_factor_h264;
    dst.rate_factor_hevc = src.rate_factor_hevc;
    dst.rate_factor_vp9 = src.rate_factor_vp9;
    dst.rate_factor_av1 = src.rate_factor_av1;
    dst.rate_factor_h264_444 = src.rate_factor_h264_444;
    dst.rate_factor_hevc_444 = src.rate_factor_hevc_444;
    dst.rate_factor_vp9_444 = src.rate_factor_vp9_444;
}

fn load_manifest_raw_unlocked(config_path: &Path) -> Result<Option<ProfileManifest>> {
    let path = manifest_path_for_config(config_path);
    reject_symlink_file(&path, "profile manifest")?;
    let Some(raw) = read_private_file_if_present(&path, "profile manifest")? else {
        return Ok(None);
    };
    let manifest: ProfileManifest = serde_json::from_str(&raw)
        .with_context(|| format!("parsing profile manifest at {}", path.display()))?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        bail!(
            "unsupported profile manifest schema_version {} at {}",
            manifest.schema_version,
            path.display()
        );
    }
    for rec in &manifest.profiles {
        validate_profile_id(&rec.profile_id)?;
    }
    if let Some(active) = manifest.active_profile_id.as_deref() {
        validate_profile_id(active)?;
    }
    if let Some(pt) = manifest.pending_transition.as_ref() {
        validate_profile_id(&pt.target_profile_id)?;
        if let Some(from) = pt.from_profile_id.as_deref() {
            validate_profile_id(from)?;
        }
    }
    for tombstone in &manifest.pending_secret_deletions {
        validate_profile_id(tombstone)?;
    }
    Ok(Some(manifest))
}

fn load_manifest_unlocked(config_path: &Path) -> Result<ProfileManifest> {
    let Some(mut manifest) = load_manifest_raw_unlocked(config_path)? else {
        return Ok(ProfileManifest::default());
    };
    refresh_saved_credentials(config_path, &mut manifest);
    Ok(manifest)
}

fn save_manifest_unlocked(config_path: &Path, manifest: &ProfileManifest) -> Result<()> {
    let path = manifest_path_for_config(config_path);
    reject_symlink_file(&path, "profile manifest")?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        ensure_private_dir(parent, "profile manifest directory")?;
    }
    let json = serde_json::to_vec_pretty(manifest).context("serializing profile manifest")?;
    write_private_atomic(&path, &json, "profile manifest")
}

fn refresh_saved_credentials(config_path: &Path, manifest: &mut ProfileManifest) {
    for rec in &mut manifest.profiles {
        if manifest
            .pending_secret_deletions
            .iter()
            .any(|t| t == &rec.profile_id)
        {
            rec.has_saved_credentials = false;
            continue;
        }
        rec.has_saved_credentials = matches!(
            load_profile_secret_unlocked(config_path, &rec.profile_id),
            Ok(Some(snap)) if !snap.agent_token.trim().is_empty()
        );
    }
}

fn remove_secret_file(config_path: &Path, profile_id: &str) -> Result<()> {
    let path = secret_path_for_config(config_path, profile_id)?;
    match std::fs::remove_file(&path) {
        Ok(()) => sync_parent_dir(&path),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("removing profile secret {}", path.display())),
    }
}

fn reject_symlink_dir(path: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlinked {label} at {}", path.display());
            }
            if !meta.is_dir() {
                bail!("{label} at {} is not a directory", path.display());
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting {label} {}", path.display())),
    }
}

fn reject_symlink_file(path: &Path, label: &str) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                bail!("refusing symlinked {label} at {}", path.display());
            }
            if !meta.is_file() {
                bail!("{label} at {} is not a regular file", path.display());
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("inspecting {label} {}", path.display())),
    }
}

fn ensure_private_dir(dir: &Path, label: &str) -> Result<()> {
    reject_symlink_dir(dir, label)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        match builder.create(dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(e).with_context(|| format!("creating {label} {}", dir.display()));
            }
        }
        reject_symlink_dir(dir, label)?;
        let dir_fd = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .with_context(|| format!("opening {label} {}", dir.display()))?;
        let dir_meta = dir_fd
            .metadata()
            .with_context(|| format!("stat {label} {}", dir.display()))?;
        if !dir_meta.is_dir() {
            bail!("{label} at {} is not a directory", dir.display());
        }
        if dir.file_name().is_some_and(|n| n == SECRETS_DIR_NAME) {
            dir_fd
                .set_permissions(std::fs::Permissions::from_mode(0o700))
                .with_context(|| format!("setting 0700 on {label} {}", dir.display()))?;
            let verified = dir_fd
                .metadata()
                .with_context(|| format!("verifying 0700 on {label} {}", dir.display()))?;
            if (verified.permissions().mode() & 0o077) != 0 {
                bail!(
                    "{label} at {} retains non-owner permissions ({:o})",
                    dir.display(),
                    verified.permissions().mode() & 0o777
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        if !dir.exists() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("creating {label} {}", dir.display()))?;
        }
    }
    Ok(())
}

fn read_private_file_if_present(path: &Path, label: &str) -> Result<Option<String>> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("opening {label} {}", path.display())),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file
            .metadata()
            .with_context(|| format!("inspecting {label} {}", path.display()))?;
        if !meta.is_file() || meta.nlink() != 1 {
            bail!(
                "refusing {label} at {}: must be a single-link regular file (nlink={})",
                path.display(),
                meta.nlink()
            );
        }
    }
    let mut buf = String::new();
    file.read_to_string(&mut buf)
        .with_context(|| format!("reading {label} {}", path.display()))?;
    Ok(Some(buf))
}

fn write_private_atomic(path: &Path, bytes: &[u8], label: &str) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && parent.file_name().is_some_and(|n| n == SECRETS_DIR_NAME)
    {
        ensure_private_dir(parent, "profile-secrets directory")?;
    }
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = {
        let mut os = path.as_os_str().to_os_string();
        os.push(format!(".tmp.{}.{seq}", std::process::id()));
        PathBuf::from(os)
    };
    crate::config::write_private_temp_and_sync_with_observer(&tmp, bytes, |_p, file| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let meta = file
                .metadata()
                .with_context(|| format!("inspecting temp {label} before write"))?;
            if !meta.is_file() || meta.nlink() != 1 {
                bail!("temp {label} must be a single-link regular file");
            }
        }
        #[cfg(not(unix))]
        let _ = file;
        Ok(())
    })
    .with_context(|| format!("writing {label}"))?;
    std::fs::rename(&tmp, path).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("placing {label} at {}", path.display())
    })?;
    sync_parent_dir(path)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent)
        .with_context(|| format!("opening parent dir {} for sync", parent.display()))?;
    dir.sync_all()
        .with_context(|| format!("syncing parent dir {}", parent.display()))?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_parent_dir(_path: &Path) -> Result<()> {
    Ok(())
}

fn next_timestamp_ms(manifest: &ProfileManifest) -> u64 {
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1)
        .max(1);
    let prev_max = manifest
        .profiles
        .iter()
        .map(|p| p.last_used_at_ms)
        .max()
        .unwrap_or(0);
    wall.max(prev_max.saturating_add(1))
}

fn clean_opt(val: Option<String>) -> Option<String> {
    val.and_then(|s| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    })
}

fn non_empty_owned(val: &str) -> Option<String> {
    let t = val.trim();
    (!t.is_empty()).then(|| t.to_owned())
}

fn pick_label(
    email: Option<&str>,
    org_name: Option<&str>,
    machine_name: &str,
    agent_id: &str,
    server_url: &str,
) -> String {
    if let Some(em) = email.filter(|s| !s.trim().is_empty()) {
        return em.to_owned();
    }
    if let Some(org) = org_name.filter(|s| !s.trim().is_empty()) {
        return org.to_owned();
    }
    if !machine_name.trim().is_empty() {
        return machine_name.trim().to_owned();
    }
    if !agent_id.trim().is_empty() {
        return agent_id.trim().to_owned();
    }
    server_url.to_owned()
}

fn new_uuid_v4() -> String {
    let mut b = rand::random::<[u8; 16]>();
    b[6] = (b[6] & 0x0f) | 0x40; // version 4
    b[8] = (b[8] & 0x3f) | 0x80; // variant RFC 4122
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_for(server: &str, tenant: &str, agent_id: &str, token: &str) -> AgentConfig {
        let mut c = crate::config::test_fixture();
        c.server_url = server.into();
        c.tenant_id = tenant.into();
        c.agent_id = agent_id.into();
        c.agent_token = token.into();
        c
    }

    #[test]
    fn canonicalize_server_url_normalizes_scheme_host_path_and_strips_extras() {
        assert_eq!(
            canonicalize_server_url("HTTPS://User:Pass@MeshHarbor.Example.COM:443/sub/app/?q=1#frag"),
            "https://meshharbor.example.com/sub/app"
        );
        assert_eq!(
            canonicalize_server_url("  https://Example.COM/// "),
            "https://example.com"
        );
        assert_eq!(
            canonicalize_server_url("HTTP://127.0.0.1:8080/api/"),
            "http://127.0.0.1:8080/api"
        );
        assert_eq!(
            canonicalize_server_url("https://[::1]:8443/base/?x=1#y"),
            "https://[::1]:8443/base"
        );
        assert_eq!(canonicalize_server_url("   "), "");
    }

    #[test]
    fn multi_profile_upsert_on_same_server_isolates_distinct_users_and_updates_same_user() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let cfg_alice = cfg_for("https://Control.Example.COM/", "tenant-1", "aid-alice", "tok-alice");
        let m1 = upsert_active_from_config(
            &cfg_path,
            &cfg_alice,
            Some("alice@example.com".into()),
            Some("sub-alice".into()),
            Some("Acme".into()),
            Some("100.64.0.1".into()),
        )
        .unwrap();
        assert_eq!(m1.profiles.len(), 1);
        let alice_id = m1.active_profile_id.clone().unwrap();
        assert!(m1.profiles[0].has_saved_credentials);

        let cfg_bob = cfg_for("https://control.example.com", "tenant-1", "aid-bob", "tok-bob");
        let m2 = upsert_active_from_config(
            &cfg_path,
            &cfg_bob,
            Some("bob@example.com".into()),
            Some("sub-bob".into()),
            Some("Acme".into()),
            Some("100.64.0.2".into()),
        )
        .unwrap();
        assert_eq!(m2.profiles.len(), 2);
        let bob_id = m2.active_profile_id.clone().unwrap();
        assert_ne!(alice_id, bob_id);

        // Re-upserting Alice (with rotated token & new agent_id) updates Alice's row in-place.
        let cfg_alice_2 = cfg_for("https://control.example.com", "tenant-1", "aid-alice-2", "tok-alice-2");
        let m3 = upsert_active_from_config(
            &cfg_path,
            &cfg_alice_2,
            Some("alice@example.com".into()),
            Some("sub-alice".into()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(m3.profiles.len(), 2);
        assert_eq!(m3.active_profile_id.as_deref(), Some(alice_id.as_str()));
        let alice_rec = m3.profiles.iter().find(|p| p.profile_id == alice_id).unwrap();
        assert_eq!(alice_rec.node_id.as_deref(), Some("aid-alice-2"));
        assert_eq!(alice_rec.org_name.as_deref(), Some("Acme"));

        // Different tenant on same server and same subject creates a distinct profile.
        let cfg_alice_t2 = cfg_for("https://control.example.com", "tenant-2", "aid-alice-t2", "tok-t2");
        let m4 = upsert_active_from_config(
            &cfg_path,
            &cfg_alice_t2,
            Some("alice@example.com".into()),
            Some("sub-alice".into()),
            Some("Beta".into()),
            None,
        )
        .unwrap();
        assert_eq!(m4.profiles.len(), 3);
    }

    #[test]
    fn sorted_profiles_orders_active_first_then_last_used_desc_then_id_asc() {
        let manifest = ProfileManifest {
            schema_version: 1,
            generation: 5,
            active_profile_id: Some("p-active-older".into()),
            profiles: vec![
                SavedProfileRecord {
                    profile_id: "p-tie-b".into(),
                    label: "b".into(),
                    email: None,
                    subject_id: None,
                    tenant_id: "t".into(),
                    org_name: None,
                    server_url: "https://s".into(),
                    node_id: None,
                    device_name: None,
                    overlay_ip: None,
                    credential_state: ProfileCredentialState::Active,
                    last_used_at_ms: 500,
                    has_saved_credentials: true,
                },
                SavedProfileRecord {
                    profile_id: "p-tie-a".into(),
                    label: "a".into(),
                    email: None,
                    subject_id: None,
                    tenant_id: "t".into(),
                    org_name: None,
                    server_url: "https://s".into(),
                    node_id: None,
                    device_name: None,
                    overlay_ip: None,
                    credential_state: ProfileCredentialState::SignedOut,
                    last_used_at_ms: 500,
                    has_saved_credentials: false,
                },
                SavedProfileRecord {
                    profile_id: "p-active-older".into(),
                    label: "active".into(),
                    email: None,
                    subject_id: None,
                    tenant_id: "t".into(),
                    org_name: None,
                    server_url: "https://s".into(),
                    node_id: None,
                    device_name: None,
                    overlay_ip: None,
                    credential_state: ProfileCredentialState::Active,
                    last_used_at_ms: 100,
                    has_saved_credentials: true,
                },
                SavedProfileRecord {
                    profile_id: "p-newer".into(),
                    label: "newer".into(),
                    email: None,
                    subject_id: None,
                    tenant_id: "t".into(),
                    org_name: None,
                    server_url: "https://s".into(),
                    node_id: None,
                    device_name: None,
                    overlay_ip: None,
                    credential_state: ProfileCredentialState::Active,
                    last_used_at_ms: 900,
                    has_saved_credentials: true,
                },
            ],
            pending_transition: None,
            pending_secret_deletions: Vec::new(),
        };

        let ids: Vec<String> = sorted_profiles(&manifest)
            .into_iter()
            .map(|p| p.profile_id)
            .collect();
        assert_eq!(ids, vec!["p-active-older", "p-newer", "p-tie-a", "p-tie-b"]);
    }

    #[test]
    fn activate_profile_switches_atomically_preserving_machine_local_settings_and_checks_generation() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let mut cfg_a = cfg_for("https://a.example", "t-a", "aid-a", "tok-a");
        cfg_a.files_dir = Some("/srv/shared-files".into());
        cfg_a.exec_enabled = true;
        cfg_a.record_dir = Some("/var/rec".into());
        cfg_a.record_remote_enabled = true;
        cfg_a.record_remote_audio = true;
        cfg_a.protected = true;
        cfg_a.localapi_pipe_pool = Some(8);
        cfg_a.machine_id = "machine-mid-stable".into();
        cfg_a.machine_name = "workstation-1".into();
        cfg_a.overlay_wg_secret_key = Some("wg-key-a".into());
        cfg_a.overlay_enabled = true;
        crate::config::save(&cfg_path, &cfg_a).unwrap();

        let m_a = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@a.example".into()),
            Some("sub-a".into()),
            Some("OrgA".into()),
            None,
        )
        .unwrap();
        let id_a = m_a.active_profile_id.clone().unwrap();

        let mut cfg_b = cfg_for("https://b.example", "t-b", "aid-b", "tok-b");
        cfg_b.overlay_wg_secret_key = Some("wg-key-b".into());
        cfg_b.overlay_enabled = false;
        let m_b = upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("bob@b.example".into()),
            Some("sub-b".into()),
            Some("OrgB".into()),
            None,
        )
        .unwrap();
        let id_b = m_b.active_profile_id.clone().unwrap();
        let gen_b = m_b.generation;

        // Stale expected_generation must fail before touching config.toml.
        let err = activate_profile_in_config(&cfg_path, &id_a, Some(gen_b - 1)).unwrap_err();
        assert!(format!("{err:#}").contains("generation mismatch"));

        // Valid generation switches back to A while keeping machine-local settings.
        let (switched_manifest, snap_a) =
            activate_profile_in_config(&cfg_path, &id_a, Some(gen_b)).unwrap();
        assert_eq!(switched_manifest.active_profile_id.as_deref(), Some(id_a.as_str()));
        assert_eq!(switched_manifest.generation, gen_b + 1);
        assert_eq!(snap_a.agent_token, "tok-a");

        let disk_cfg = crate::config::load(&cfg_path).unwrap();
        assert_eq!(disk_cfg.server_url, "https://a.example");
        assert_eq!(disk_cfg.agent_id, "aid-a");
        assert_eq!(disk_cfg.agent_token, "tok-a");
        assert_eq!(disk_cfg.overlay_wg_secret_key.as_deref(), Some("wg-key-a"));
        assert!(disk_cfg.overlay_enabled);
        assert_eq!(disk_cfg.files_dir.as_deref(), Some("/srv/shared-files"));
        assert!(disk_cfg.exec_enabled);
        assert_eq!(disk_cfg.record_dir.as_deref(), Some("/var/rec"));
        assert!(disk_cfg.record_remote_enabled);
        assert!(disk_cfg.record_remote_audio);
        assert!(disk_cfg.protected);
        assert_eq!(disk_cfg.localapi_pipe_pool, Some(8));
        assert_eq!(disk_cfg.machine_id, "machine-mid-stable");
        assert_eq!(disk_cfg.machine_name, "workstation-1");

        // B stays intact and usable.
        let m_loaded = load_manifest_for_config(&cfg_path).unwrap();
        let b_rec = m_loaded.profiles.iter().find(|p| p.profile_id == id_b).unwrap();
        assert_eq!(b_rec.credential_state, ProfileCredentialState::Active);
        assert!(b_rec.has_saved_credentials);
    }

    #[test]
    fn sign_out_reauth_and_delete_preserve_other_profiles_and_enforce_active_guard() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let cfg_a = cfg_for("https://s.example", "t-1", "aid-a", "tok-a");
        let m1 = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("a@s.example".into()),
            Some("u-a".into()),
            None,
            None,
        )
        .unwrap();
        let id_a = m1.active_profile_id.clone().unwrap();

        let cfg_b = cfg_for("https://s.example", "t-1", "aid-b", "tok-b");
        let m2 = upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("b@s.example".into()),
            Some("u-b".into()),
            None,
            None,
        )
        .unwrap();
        let id_b = m2.active_profile_id.clone().unwrap();

        // Active profile cannot be deleted.
        let del_active_err = delete_saved_profile(&cfg_path, &id_b).unwrap_err();
        assert!(format!("{del_active_err:#}").contains("active profile"));

        // Mark active (B) reauth required.
        let m_reauth = mark_profile_reauth_required(&cfg_path, None).unwrap();
        assert_eq!(m_reauth.active_profile_id.as_deref(), Some(id_b.as_str()));
        assert_eq!(
            m_reauth
                .profiles
                .iter()
                .find(|p| p.profile_id == id_b)
                .unwrap()
                .credential_state,
            ProfileCredentialState::ReauthRequired
        );

        // Sign out B with delete_active_secret = true -> A remains Active and usable!
        let m_signed_out = mark_active_signed_out(&cfg_path, true).unwrap();
        assert_eq!(m_signed_out.active_profile_id, None);
        let b_rec = m_signed_out.profiles.iter().find(|p| p.profile_id == id_b).unwrap();
        assert_eq!(b_rec.credential_state, ProfileCredentialState::SignedOut);
        assert!(!b_rec.has_saved_credentials);
        assert!(load_profile_secret(&cfg_path, &id_b).unwrap().is_none());

        let a_rec = m_signed_out.profiles.iter().find(|p| p.profile_id == id_a).unwrap();
        assert_eq!(a_rec.credential_state, ProfileCredentialState::Active);
        assert!(a_rec.has_saved_credentials);
        assert!(load_profile_secret(&cfg_path, &id_a).unwrap().is_some());

        // Switching to signed-out B without saved credentials fails cleanly.
        assert!(activate_profile_in_config(&cfg_path, &id_b, None).is_err());

        // Inactive profile B can now be deleted; A stays intact.
        let m_deleted = delete_saved_profile(&cfg_path, &id_b).unwrap();
        assert_eq!(m_deleted.profiles.len(), 1);
        assert_eq!(m_deleted.profiles[0].profile_id, id_a);
        assert!(load_profile_secret(&cfg_path, &id_a).unwrap().is_some());
    }

    #[test]
    fn profile_id_traversal_and_symlinks_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        for bad in ["", "../etc/passwd", "a/b", "a\\b", "..", ".", "id\0x", "bad id", "a.b"] {
            assert!(
                secret_path_for_config(&cfg_path, bad).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
        assert!(secret_path_for_config(&cfg_path, "550e8400-e29b-41d4-a716-446655440000").is_ok());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let cfg_ok = cfg_for("https://s.example", "t-1", "aid-1", "tok-1");
            let valid_id = "550e8400-e29b-41d4-a716-446655440000";
            snapshot_active_profile_secret(&cfg_path, valid_id, &cfg_ok, None).unwrap();

            let s_dir = secrets_dir_for_config(&cfg_path);
            let s_file = secret_path_for_config(&cfg_path, valid_id).unwrap();
            assert_eq!(
                std::fs::symlink_metadata(&s_dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                std::fs::symlink_metadata(&s_file).unwrap().permissions().mode() & 0o777,
                0o600
            );

            // Symlinked secret file must be rejected.
            let target = dir.path().join("victim.toml");
            std::fs::write(&target, "agent_token = 'x'\n").unwrap();
            let sym_id = "550e8400-e29b-41d4-a716-446655440001";
            std::os::unix::fs::symlink(&target, s_dir.join(format!("{sym_id}.toml"))).unwrap();
            assert!(secret_path_for_config(&cfg_path, sym_id).is_err());
            assert!(load_profile_secret(&cfg_path, sym_id).is_err());

            // Symlinked secrets directory must be rejected.
            let dir2 = tempfile::tempdir().unwrap();
            let cfg2 = dir2.path().join("config.toml");
            let outside = dir2.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            std::os::unix::fs::symlink(&outside, dir2.path().join("profile-secrets")).unwrap();
            assert!(secret_path_for_config(&cfg2, valid_id).is_err());
            assert!(snapshot_active_profile_secret(&cfg2, valid_id, &cfg_ok, None).is_err());

            // Symlinked profiles.v1.json manifest must be rejected.
            let dir3 = tempfile::tempdir().unwrap();
            let cfg3 = dir3.path().join("config.toml");
            let victim_manifest = dir3.path().join("victim.json");
            std::fs::write(&victim_manifest, "{}").unwrap();
            std::os::unix::fs::symlink(&victim_manifest, manifest_path_for_config(&cfg3)).unwrap();
            assert!(load_manifest_for_config(&cfg3).is_err());
        }
    }

    #[test]
    fn serde_camel_case_strict_dedup_signed_out_guard_and_absent_config_activation() {
        assert_eq!(
            serde_json::to_string(&ProfileCredentialState::Active).unwrap(),
            "\"active\""
        );
        assert_eq!(
            serde_json::to_string(&ProfileCredentialState::SignedOut).unwrap(),
            "\"signedOut\""
        );
        assert_eq!(
            serde_json::to_string(&ProfileCredentialState::ReauthRequired).unwrap(),
            "\"reauthRequired\""
        );

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        // Subjectless daemon-only row stays sealed when a browser approval arrives
        // with an immutable subject_id, even with matching node_id.
        let cfg_daemon = cfg_for("https://s.example", "t-1", "aid-1", "tok-1");
        let m1 = upsert_active_from_config(&cfg_path, &cfg_daemon, None, None, None, None).unwrap();
        assert_eq!(m1.profiles.len(), 1);
        let pid_legacy = m1.active_profile_id.clone().unwrap();

        let m2 = upsert_active_from_config(
            &cfg_path,
            &cfg_daemon,
            Some("alice@s.example".into()),
            Some("sub-1".into()),
            Some("Org1".into()),
            None,
        )
        .unwrap();
        assert_eq!(m2.profiles.len(), 2);
        let pid_alice = m2.active_profile_id.clone().unwrap();
        assert_ne!(pid_legacy, pid_alice);

        // Same email + same node_id but DIFFERENT subject_id is NEVER merged.
        let m3 = upsert_active_from_config(
            &cfg_path,
            &cfg_daemon,
            Some("alice@s.example".into()),
            Some("sub-2".into()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(m3.profiles.len(), 3);
        let pid_other = m3.active_profile_id.clone().unwrap();
        assert_ne!(pid_other, pid_alice);

        // Legacy email-only row is NOT overwritten by a subject_id approval with the same email.
        let m_email_legacy = upsert_active_from_config(
            &cfg_path,
            &cfg_daemon,
            Some("shared@s.example".into()),
            None,
            None,
            None,
        )
        .unwrap();
        let pid_email_legacy = m_email_legacy.active_profile_id.clone().unwrap();
        let m_email_sub = upsert_active_from_config(
            &cfg_path,
            &cfg_daemon,
            Some("shared@s.example".into()),
            Some("sub-shared".into()),
            None,
            None,
        )
        .unwrap();
        assert_ne!(m_email_sub.active_profile_id.as_deref(), Some(pid_email_legacy.as_str()));

        // Activating a SignedOut profile (even with secret still on disk) MUST fail.
        let m4 = mark_active_signed_out(&cfg_path, false).unwrap();
        assert_eq!(m4.active_profile_id, None);
        assert!(!cfg_path.exists());
        assert!(activate_profile_in_config(&cfg_path, &m_email_sub.active_profile_id.unwrap(), None).is_err());

        // Activating an Active profile when config.toml does not exist builds a valid config.toml.
        let (m5, _snap) = activate_profile_in_config(&cfg_path, &pid_alice, None).unwrap();
        assert_eq!(m5.active_profile_id.as_deref(), Some(pid_alice.as_str()));
        let loaded_cfg = crate::config::load(&cfg_path).unwrap();
        assert_eq!(loaded_cfg.agent_id, "aid-1");
        assert_eq!(loaded_cfg.agent_token, "tok-1");
    }

    #[test]
    fn switch_isolates_identity_and_network_settings_and_preserves_non_temporary_orgs() {
        use crate::config::{OrgEntry, OrgOverlayMode};
        use crate::device_invite::{self, TemporaryInfo};
        use meshharbor_localapi::{FlowKind, RouteDescriptor};

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let route_a = RouteDescriptor {
            id: "r-a".into(),
            kind: FlowKind::Forward,
            node: "aid-peer-a".into(),
            local: 15432,
            remote: Some("127.0.0.1:5432".into()),
            transport: String::new(),
            enabled: true,
            org: None,
        };

        let mut cfg_a = cfg_for("https://a.example", "t-a", "aid-a", "tok-a");
        cfg_a.machine_id = "mid-a".into();
        cfg_a.machine_name = "host-a".into();
        cfg_a.overlay_enabled = true;
        cfg_a.overlay_wg_secret_key = Some("wg-a".into());
        cfg_a.overlay_wg_key_epoch = 7;
        cfg_a.overlay_exit_node = Some("exit-a".into());
        cfg_a.overlay_exit_node_enabled = true;
        cfg_a.overlay_advertised_routes = vec!["10.10.0.0/16".into()];
        cfg_a.tunnel_routes = vec![route_a];
        cfg_a.netstack_socks_port = Some(10911);
        cfg_a.advertise_routes = vec!["10.11.0.0/16".into()];
        cfg_a.advertise_local_subnets = false;
        // Machine-local preferences
        cfg_a.files_dir = Some("/srv/files".into());
        cfg_a.exec_enabled = true;
        cfg_a.ssh_enabled = true;
        cfg_a.ssh_authorized_keys = vec!["ssh-ed25519 AAAAC3Nza user@host".into()];
        cfg_a.ssh_account_mode = Some("console_user".into());
        cfg_a.hive_enabled = true;
        cfg_a.hive_roots = vec!["/srv/work".into()];
        cfg_a.logs_upload_disabled = Some(true);
        cfg_a.protected = true;
        // Managed non-temporary secondary org + temporary guest secondary org
        let managed_org = OrgEntry {
            label: "corp-secondary".into(),
            server_url: "https://corp.example".into(),
            ws_url: None,
            agent_token: "tok-corp".into(),
            agent_id: "aid-corp".into(),
            tenant_id: "t-corp".into(),
            enabled: true,
            overlay_mode: OrgOverlayMode::Off,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: None,
            machine_id: None,
        };
        let guest_org = OrgEntry {
            label: "guest-temp".into(),
            server_url: "https://guest.example".into(),
            ws_url: None,
            agent_token: "tok-guest".into(),
            agent_id: "aid-guest".into(),
            tenant_id: "t-guest".into(),
            enabled: true,
            overlay_mode: OrgOverlayMode::Netstack,
            overlay_wg_secret_key: None,
            overlay_wg_key_epoch: 0,
            overlay_advertised_routes: Vec::new(),
            overlay_exit_node_enabled: false,
            advertise_routes: Vec::new(),
            netstack_socks_port: Some(10888),
            machine_id: Some("mid-guest".into()),
        };

        let m_a = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@a.example".into()),
            Some("sub-a".into()),
            Some("OrgA".into()),
            None,
        )
        .unwrap();
        let id_a = m_a.active_profile_id.clone().unwrap();

        let mut cfg_b = cfg_for("https://b.example", "t-b", "aid-b", "tok-b");
        cfg_b.machine_id = "mid-b".into();
        cfg_b.machine_name = "host-b".into();
        cfg_b.overlay_enabled = false;
        cfg_b.overlay_wg_secret_key = Some("wg-b".into());
        cfg_b.overlay_wg_key_epoch = 2;
        cfg_b.overlay_exit_node = Some("exit-b".into());
        cfg_b.overlay_exit_node_enabled = false;
        cfg_b.overlay_advertised_routes = vec!["192.168.50.0/24".into()];
        cfg_b.netstack_socks_port = Some(10922);
        let m_b = upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("bob@b.example".into()),
            Some("sub-b".into()),
            Some("OrgB".into()),
            None,
        )
        .unwrap();
        let id_b = m_b.active_profile_id.clone().unwrap();

        // Put A on disk with both managed_org and guest_org + guest marker, then switch A -> B.
        cfg_a.orgs = vec![managed_org, guest_org];
        crate::config::save(&cfg_path, &cfg_a).unwrap();
        device_invite::write_marker_for(
            &cfg_path,
            "aid-guest",
            false,
            Some(&TemporaryInfo {
                access_until_ms: 9_999_999_999_999,
                inviter: "Inviter".into(),
                org: "Guest".into(),
                grants: Vec::new(),
            }),
        )
        .unwrap();

        let (_m_switched, _snap_b) = activate_profile_in_config(&cfg_path, &id_b, None).unwrap();
        let disk_b = crate::config::load(&cfg_path).unwrap();

        // B has ONLY B's identity and network settings — NEVER A's.
        assert_eq!(disk_b.server_url, "https://b.example");
        assert_eq!(disk_b.agent_id, "aid-b");
        assert_eq!(disk_b.agent_token, "tok-b");
        assert_eq!(disk_b.machine_id, "mid-b");
        assert_eq!(disk_b.machine_name, "host-b");
        assert!(!disk_b.overlay_enabled);
        assert_eq!(disk_b.overlay_wg_secret_key.as_deref(), Some("wg-b"));
        assert_eq!(disk_b.overlay_wg_key_epoch, 2);
        assert_eq!(disk_b.overlay_exit_node.as_deref(), Some("exit-b"));
        assert!(!disk_b.overlay_exit_node_enabled);
        assert_eq!(disk_b.overlay_advertised_routes, vec!["192.168.50.0/24"]);
        assert!(disk_b.tunnel_routes.is_empty());
        assert_eq!(disk_b.netstack_socks_port, Some(10922));
        assert!(disk_b.advertise_routes.is_empty());
        assert!(disk_b.advertise_local_subnets);

        // Machine-local preferences ARE preserved.
        assert_eq!(disk_b.files_dir.as_deref(), Some("/srv/files"));
        assert!(disk_b.exec_enabled);
        assert!(disk_b.ssh_enabled);
        assert_eq!(disk_b.ssh_authorized_keys, vec!["ssh-ed25519 AAAAC3Nza user@host"]);
        assert_eq!(disk_b.ssh_account_mode.as_deref(), Some("console_user"));
        assert!(disk_b.hive_enabled);
        assert_eq!(disk_b.hive_roots, vec!["/srv/work"]);
        assert_eq!(disk_b.logs_upload_disabled, Some(true));
        assert!(disk_b.protected);

        // Non-temporary managed secondary org is preserved (and keeps A's machine_id pinned),
        // while temporary guest secondary org is removed and its marker cleaned up.
        assert_eq!(disk_b.orgs.len(), 1);
        assert_eq!(disk_b.orgs[0].label, "corp-secondary");
        assert_eq!(disk_b.orgs[0].machine_id.as_deref(), Some("mid-a"));
        assert!(!device_invite::marker_path(&cfg_path).exists());

        // Switching back to A restores A's network settings + tunnel_routes cleanly.
        let (_m_a2, _) = activate_profile_in_config(&cfg_path, &id_a, None).unwrap();
        let disk_a2 = crate::config::load(&cfg_path).unwrap();
        assert_eq!(disk_a2.machine_id, "mid-a");
        assert_eq!(disk_a2.overlay_wg_key_epoch, 7);
        assert_eq!(disk_a2.overlay_exit_node.as_deref(), Some("exit-a"));
        assert!(disk_a2.overlay_exit_node_enabled);
        assert_eq!(disk_a2.overlay_advertised_routes, vec!["10.10.0.0/16"]);
        assert_eq!(disk_a2.tunnel_routes.len(), 1);
        assert_eq!(disk_a2.tunnel_routes[0].id, "r-a");
        assert_eq!(disk_a2.netstack_socks_port, Some(10911));
        assert_eq!(disk_a2.orgs.len(), 1);
        assert_eq!(disk_a2.orgs[0].label, "corp-secondary");
    }

    #[test]
    fn prepare_commit_recover_and_token_rotation_lifecycle() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let cfg_a = cfg_for("https://a.example", "t-a", "aid-a", "tok-a-v1");
        crate::config::save(&cfg_path, &cfg_a).unwrap();
        let m_a = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@a.example".into()),
            Some("sub-a".into()),
            None,
            None,
        )
        .unwrap();
        let id_a = m_a.active_profile_id.clone().unwrap();

        // Rotate A's token in profile secret snapshot.
        assert!(rotate_active_profile_token(&cfg_path, "aid-a", "tok-a-v2").unwrap());
        assert!(!rotate_active_profile_token(&cfg_path, "aid-missing", "tok-x").unwrap());
        assert_eq!(
            load_profile_secret(&cfg_path, &id_a).unwrap().unwrap().agent_token,
            "tok-a-v2"
        );

        let cfg_b = cfg_for("https://b.example", "t-b", "aid-b", "tok-b");
        let m_b = upsert_active_from_config(
            &cfg_path,
            &cfg_b,
            Some("bob@b.example".into()),
            Some("sub-b".into()),
            None,
            None,
        )
        .unwrap();
        let id_b = m_b.active_profile_id.clone().unwrap();
        let gen_b = m_b.generation;

        // Nothing pending initially.
        assert!(recover_pending_transition(&cfg_path).unwrap().is_none());

        // Prepare switch B -> A: writes pending_transition BEFORE mutating config.toml.
        crate::config::save(&cfg_path, &cfg_b).unwrap();
        let (prepared, snap_a) = prepare_profile_switch(&cfg_path, &id_a, Some(gen_b)).unwrap();
        assert_eq!(snap_a.agent_token, "tok-a-v2");
        let pt = prepared.pending_transition.as_ref().unwrap();
        assert_eq!(pt.from_profile_id.as_deref(), Some(id_b.as_str()));
        assert_eq!(pt.target_profile_id, id_a);
        assert_eq!(pt.generation, gen_b);
        assert_eq!(crate::config::load(&cfg_path).unwrap().agent_id, "aid-b");

        // Conflicting prepare for B while A is pending is rejected.
        assert!(prepare_profile_switch(&cfg_path, &id_b, Some(gen_b)).is_err());

        // Simulate crash before commit: boot recovery completes switch to A cleanly!
        let recovered = recover_pending_transition(&cfg_path).unwrap().unwrap();
        assert_eq!(recovered.active_profile_id.as_deref(), Some(id_a.as_str()));
        assert!(recovered.pending_transition.is_none());
        assert_eq!(recovered.generation, gen_b + 1);
        let disk_cfg = crate::config::load(&cfg_path).unwrap();
        assert_eq!(disk_cfg.agent_id, "aid-a");
        assert_eq!(disk_cfg.agent_token, "tok-a-v2");

        // Mark B ReauthRequired -> prepare/activate must refuse B.
        mark_profile_reauth_required(&cfg_path, Some(&id_b)).unwrap();
        assert!(prepare_profile_switch(&cfg_path, &id_b, None).is_err());
        assert!(activate_profile_in_config(&cfg_path, &id_b, None).is_err());

        // Prepare A -> B while B is active, then B becomes ReauthRequired before recovery:
        // boot recovery clears pending_transition and preserves A.
        let m_c_cfg = cfg_for("https://c.example", "t-c", "aid-c", "tok-c");
        let m_c = upsert_active_from_config(
            &cfg_path,
            &m_c_cfg,
            Some("carol@c.example".into()),
            Some("sub-c".into()),
            None,
            None,
        )
        .unwrap();
        let id_c = m_c.active_profile_id.clone().unwrap();
        prepare_profile_switch(&cfg_path, &id_a, None).unwrap();
        mark_profile_reauth_required(&cfg_path, Some(&id_a)).unwrap();
        let recovered_fail = recover_pending_transition(&cfg_path).unwrap().unwrap();
        assert!(recovered_fail.pending_transition.is_none());
        assert_eq!(recovered_fail.active_profile_id.as_deref(), Some(id_c.as_str()));
    }

    #[test]
    fn tombstones_block_secret_loads_and_retry_physical_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");

        let cfg_a = cfg_for("https://a.example", "t-a", "aid-a", "tok-a");
        let m_a = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@a.example".into()),
            Some("sub-a".into()),
            None,
            None,
        )
        .unwrap();
        let id_a = m_a.active_profile_id.clone().unwrap();

        // Inject a tombstone directly into manifest while the secret file still sits on disk.
        let mut manifest = load_manifest_for_config(&cfg_path).unwrap();
        manifest.pending_secret_deletions.push(id_a.clone());
        save_manifest_unlocked(&cfg_path, &manifest).unwrap();

        assert!(load_profile_secret(&cfg_path, &id_a).unwrap().is_none());
        assert!(prepare_profile_switch(&cfg_path, &id_a, None).is_err());

        // Boot recovery purges leftover tombstone secret files and clears the tombstone list.
        let cleaned = recover_pending_transition(&cfg_path).unwrap().unwrap();
        assert!(cleaned.pending_secret_deletions.is_empty());
        assert!(!secret_path_for_config(&cfg_path, &id_a).unwrap().exists());
    }

    #[cfg(unix)]
    #[test]
    fn unix_nlink_and_secrets_dir_permissions_are_enforced() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let s_dir = secrets_dir_for_config(&cfg_path);
        std::fs::create_dir_all(&s_dir).unwrap();
        std::fs::set_permissions(&s_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

        let cfg_a = cfg_for("https://a.example", "t-a", "aid-a", "tok-a");
        let pid = "550e8400-e29b-41d4-a716-446655440099";
        snapshot_active_profile_secret(&cfg_path, pid, &cfg_a, None).unwrap();

        // Permissive pre-existing 0755 profile-secrets dir must be tightened to 0700.
        assert_eq!(
            std::fs::symlink_metadata(&s_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Hard-linked secret file (nlink == 2) must be rejected on read.
        let s_file = secret_path_for_config(&cfg_path, pid).unwrap();
        let hardlink = dir.path().join("secret-hardlink.toml");
        std::fs::hard_link(&s_file, &hardlink).unwrap();
        let err = load_profile_secret(&cfg_path, pid).unwrap_err();
        assert!(format!("{err:#}").contains("single-link"));
        let _ = std::fs::remove_file(&hardlink);

        // Hard-linked manifest (nlink == 2) must be rejected on read.
        let _ = upsert_active_from_config(
            &cfg_path,
            &cfg_a,
            Some("alice@a.example".into()),
            Some("sub-a".into()),
            None,
            None,
        )
        .unwrap();
        let m_path = manifest_path_for_config(&cfg_path);
        let m_hardlink = dir.path().join("manifest-hardlink.json");
        std::fs::hard_link(&m_path, &m_hardlink).unwrap();
        let err = load_manifest_for_config(&cfg_path).unwrap_err();
        assert!(format!("{err:#}").contains("single-link"));
    }
}
