// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! MeshHarbor v7.18 — Automatic Guest enrollment for fresh unenrolled devices.
//!
//! When `meshharbord` boots in credential-free standby mode on a brand-new
//! machine (`!config_path.exists()` or a pre-seeded standby config with a
//! non-empty `server_url`, zero secondary orgs, zero temporary invitations,
//! `!cfg.guest_revoked`, and `MESHHARBOR_DISABLE_GUEST_AUTO_ENROLL` not
//! enabled), a cancel-aware background task posts
//! `POST {server_url}/api/agent/guest-enroll` with the host's real
//! `machine_id`, hostname, OS, arch, version, install info, pre-minted
//! Ed25519 SSH host public key, and a durably persisted `enrollment_nonce`
//! (so an interrupted HTTP response or save retries idempotently).
//!
//! On `200 OK`, the task coordinates with any active LocalAPI enrollment gate
//! (`EnrollmentGate`), then strictly re-reads `config.toml` and
//! `temporary.json` under the daemon write lock + cross-process config lock to
//! guarantee no user login, invitation acceptance, revocation, or corrupt file
//! is ever overwritten. If still eligible, it atomically persists the Guest
//! credentials with `guest_enrollment = true`, `guest_revoked = false`,
//! `overlay_enabled = true`, `exec_enabled = true`, `ssh_enabled = true`
//! (leaving `ssh_authorized_keys` empty so ONLY server-authorized super-admin
//! SSH grants are accepted), deletes `.guest-enroll-pending.json`, and
//! notifies standby mode to reload immediately into active runtime.
//!
//! If a super-admin later revokes/deletes the Guest device,
//! [`retire_revoked_guest_locally`] clears the Guest credentials
//! (`clear_for_standby()`), sets `guest_revoked = true`, and atomically saves
//! without `.prev` so standby stays quiet instead of respawning in a loop.

#![forbid(unsafe_code)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use meshharbor_node_core::config::{self, AgentConfig, WriteLock};
use meshharbor_node_core::device_invite;
use meshharbor_node_core::device_login::DEFAULT_SERVER;
use meshharbor_node_core::enrollment::{self, InstallInfo, InstallMethod, InstallScope};
use meshharbor_node_core::machine;
use meshharbor_node_core::personal_system;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;

/// Environment variable that disables automatic Guest enrollment from standby
/// when set to `"1"`, `"true"`, or `"yes"` (case-insensitive).
pub const DISABLE_AUTO_ENROLL_ENV: &str = "MESHHARBOR_DISABLE_GUEST_AUTO_ENROLL";

/// Polite retry backoff schedule in seconds: `2s -> 5s -> 15s -> 60s -> 300s`.
pub const BACKOFF_SCHEDULE_SECS: &[u64] = &[2, 5, 15, 60, 300];

/// Sibling state file holding the in-flight `enrollment_nonce` for lost-response
/// recovery (deleted once Guest enrollment succeeds, conflicts, or is discarded).
pub const PENDING_NONCE_FILENAME: &str = ".guest-enroll-pending.json";

/// Maximum age (15 minutes) for reusing a persisted pending `enrollment_nonce`.
const PENDING_NONCE_TTL_MS: i64 = 15 * 60 * 1000;

const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

/// Shared coordination mutex between LocalAPI enrollment mutations (`JoinInvite`,
/// `JoinManaged`, `SignOutPersonal`, `ProfileSwitch`) and background standby
/// Guest auto-enrollment so standby never tears down LocalAPI mid-enrollment.
pub type EnrollmentGate = Arc<tokio::sync::Mutex<()>>;

#[derive(Debug, Serialize)]
struct GuestEnrollRequest<'a> {
    machine_id: &'a str,
    name: &'a str,
    os: &'a str,
    arch: &'a str,
    agent_version: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    install: Option<InstallInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssh_host_pubkey: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enrollment_nonce: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
pub struct GuestEnrollResponse {
    pub agent_id: String,
    pub tenant_id: String,
    pub agent_token: String,
    #[serde(default)]
    pub is_guest: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct PendingGuestEnroll {
    server_url: String,
    machine_id: String,
    enrollment_nonce: String,
    created_at_ms: i64,
}

/// Result of a single `POST /api/agent/guest-enroll` attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestEnrollStep {
    /// Guest credentials were validated and persisted atomically to disk.
    Enrolled {
        agent_id: String,
        tenant_id: String,
    },
    /// User login, invitation acceptance, revocation, legacy intentional
    /// standby, or an unreadable/corrupt file prevented Guest persistence.
    DiscardedMidFlight,
    /// Server responded `409 Conflict` (device `machine_id` already has an
    /// active enrollment); stop auto-retrying cleanly.
    ConflictStop,
    /// Transient failure, active LocalAPI enrollment in progress, `429 Too Many
    /// Requests`, or `503 Service Unavailable`; caller should sleep the next
    /// backoff interval and retry.
    RetryLater { reason: String },
}

/// Result of retiring a permanently revoked/deleted Guest enrollment on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestRetireOutcome {
    /// Guest primary cleared via `clear_for_standby()`, `guest_revoked = true`,
    /// saved atomically without `.prev`.
    RetiredToStandby,
    /// A secondary org existed and was promoted to primary; `guest_revoked`
    /// recorded on disk without `.prev`.
    Promoted { label: String },
    /// On-disk config was missing, already standby, not Guest, or already
    /// replaced by another enrollment / rotated token — preserved untouched.
    AlreadyChanged,
}

/// Sibling path of `.guest-enroll-pending.json` next to `config_path`.
pub fn pending_nonce_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|d| d.join(PENDING_NONCE_FILENAME))
        .unwrap_or_else(|| PathBuf::from(PENDING_NONCE_FILENAME))
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn is_valid_nonce_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn remove_pending_nonce(config_path: &Path) {
    let path = pending_nonce_path(config_path);
    if let Err(e) = std::fs::remove_file(&path)
        && e.kind() != std::io::ErrorKind::NotFound
    {
        tracing::debug!(path = %path.display(), error = %e, "guest_enroll: could not remove pending nonce file");
    }
}

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent dir {}", parent.display()))?;
    }
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("removing stale temp file {}", tmp.display()));
        }
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp)
        .with_context(|| format!("creating private temp file {}", tmp.display()))?;
    let write_res = (|| -> Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("writing {}", tmp.display()));
    }
    drop(file);
    std::fs::rename(&tmp, path).with_context(|| {
        let _ = std::fs::remove_file(&tmp);
        format!("renaming {} to {}", tmp.display(), path.display())
    })?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Load a reusable pending `enrollment_nonce` for `(server_url, machine_id)`
/// (age < 15 minutes) or mint and atomically persist a fresh 64-hex nonce
/// under the cross-process config lock.
fn load_or_create_pending_nonce(
    config_path: &Path,
    server_url: &str,
    machine_id: &str,
) -> Result<String> {
    let path = pending_nonce_path(config_path);
    let now_ms = now_unix_ms();
    if let Ok(raw) = std::fs::read_to_string(&path)
        && let Ok(pending) = serde_json::from_str::<PendingGuestEnroll>(&raw)
    {
        let age_ms = now_ms.saturating_sub(pending.created_at_ms);
        if pending.server_url == server_url
            && pending.machine_id == machine_id
            && (0..PENDING_NONCE_TTL_MS).contains(&age_ms)
            && is_valid_nonce_hex(&pending.enrollment_nonce)
        {
            return Ok(pending.enrollment_nonce);
        }
    }

    let nonce = hex::encode(rand::random::<[u8; 32]>());
    let pending = PendingGuestEnroll {
        server_url: server_url.to_string(),
        machine_id: machine_id.to_string(),
        enrollment_nonce: nonce.clone(),
        created_at_ms: now_ms,
    };
    let bytes = serde_json::to_vec(&pending).context("serializing pending guest nonce")?;
    write_private_file_atomic(&path, &bytes).context("persisting pending guest nonce")?;
    Ok(nonce)
}

/// Parse `MESHHARBOR_DISABLE_GUEST_AUTO_ENROLL`: `"1"`, `"true"`, or `"yes"`
/// (case-insensitive, trimmed) disables automatic Guest enrollment.
pub fn is_disable_env_value(raw: Option<&str>) -> bool {
    raw.is_some_and(|v| {
        matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes"
        )
    })
}

/// Whether the process environment disables automatic Guest enrollment.
pub fn auto_enroll_disabled_by_env() -> bool {
    let val = std::env::var(DISABLE_AUTO_ENROLL_ENV).ok();
    is_disable_env_value(val.as_deref())
}

/// On-disk eligibility check for an existing `config.toml`:
/// - `None` (no `config.toml` on disk) => genuinely fresh install => eligible.
/// - `Some(disk)` => eligible ONLY when standby, zero secondary orgs,
///   `!disk.guest_revoked`, AND `!disk.server_url.trim().is_empty()`.
///   A pre-v7.18 intentional standby config created by `clear_for_standby()`
///   has `server_url = ""` and omits `guest_revoked`; treating empty
///   `server_url` on an existing file as intentional standby prevents upgraded
///   v7.17 signed-out hosts from silently re-enrolling as Guest.
fn disk_config_allows_guest_auto_enroll(disk: Option<&AgentConfig>) -> bool {
    match disk {
        None => true,
        Some(cfg) => {
            cfg.is_standby()
                && cfg.orgs.is_empty()
                && !cfg.guest_revoked
                && !cfg.server_url.trim().is_empty()
        }
    }
}

/// Pure eligibility predicate (used by both production startup and tests).
///
/// Fails closed on unreadable, truncated, or malformed `config.toml` or
/// `temporary.json`, and respects both `guest_revoked = true` and legacy v7.17
/// intentional standby configs (`server_url = ""` on disk).
pub fn should_auto_enroll_with_env(
    cfg: &AgentConfig,
    config_path: &Path,
    disabled_by_env: bool,
) -> bool {
    if disabled_by_env {
        return false;
    }
    if !cfg.is_standby() || !cfg.orgs.is_empty() || cfg.guest_revoked {
        return false;
    }
    match device_invite::read_markers_strict(config_path) {
        Ok(None) => {}
        Ok(Some(markers)) if markers.is_empty() => {}
        Ok(Some(_)) => return false,
        Err(e) => {
            tracing::warn!(
                path = %config_path.display(),
                error = %format!("{e:#}"),
                "guest_enroll: temporary.json unreadable/corrupt; skipping auto-guest enrollment"
            );
            return false;
        }
    }
    match config::read_strict_if_present(config_path) {
        Ok(disk) => disk_config_allows_guest_auto_enroll(disk.as_ref()),
        Err(e) => {
            tracing::warn!(
                path = %config_path.display(),
                error = %format!("{e:#}"),
                "guest_enroll: config.toml unreadable/corrupt; refusing auto-guest enrollment"
            );
            false
        }
    }
}

/// Decide whether `run_standby_mode` should spawn background automatic Guest
/// enrollment.
///
/// Disabled by default under `#[cfg(test)]` so existing standby unit tests
/// never make real outbound network requests; tests invoke
/// [`run_standby_auto_enroll_with_backoff`] or [`attempt_guest_enroll_once`]
/// directly against a local mock HTTP server.
pub fn should_auto_enroll(cfg: &AgentConfig, config_path: &Path) -> bool {
    if cfg!(test) {
        return false;
    }
    should_auto_enroll_with_env(cfg, config_path, auto_enroll_disabled_by_env())
}

/// Resolve the target MeshHarbor server URL for Guest enrollment:
/// `cfg.server_url` when non-empty, else [`DEFAULT_SERVER`].
pub fn resolve_server_url(cfg: &AgentConfig) -> String {
    let raw = cfg.server_url.trim();
    let base = if raw.is_empty() { DEFAULT_SERVER } else { raw };
    if cfg.allow_plaintext_server {
        base.trim_end_matches('/').to_string()
    } else {
        enrollment::normalize_server_url(base)
    }
}

fn detect_os_wire() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// Best-effort install provenance matching `POST /api/agent/enroll`'s
/// `InstallInfo` shape.
pub fn resolve_guest_install_info(config_path: &Path) -> Option<InstallInfo> {
    let mut info = enrollment::resolve_install(None, None).ok()?;
    let existing_win = crate::install_detect::detect_existing_install();
    if info.scope == InstallScope::Unknown.wire() {
        let inferred = match existing_win {
            crate::install_detect::ExistingInstall::PerMachine(_) => InstallScope::System,
            crate::install_detect::ExistingInstall::PerUser(_) => InstallScope::PerUser,
            _ => {
                if personal_system::is_system_config_path(config_path) {
                    InstallScope::System
                } else {
                    InstallScope::PerUser
                }
            }
        };
        info.scope = inferred.wire().to_string();
    }
    if info.method == InstallMethod::Manual.wire()
        && matches!(
            existing_win,
            crate::install_detect::ExistingInstall::PerMachine(_)
                | crate::install_detect::ExistingInstall::PerUser(_)
        )
    {
        info.method = InstallMethod::Msi.wire().to_string();
    }
    Some(info)
}

/// Reuse an existing usable SSH host private key or pre-mint a fresh Ed25519
/// host key so its public key can be sent during `POST /api/agent/guest-enroll`
/// and the matching private key persisted atomically with the Guest config.
#[cfg(feature = "ssh-server")]
fn prepare_ssh_host_key(cfg: &AgentConfig) -> (Option<String>, Option<String>) {
    if crate::ssh::stored_host_key_is_usable(cfg) {
        let pubkey = crate::ssh::host_public_key(cfg);
        let pubkey = (!pubkey.trim().is_empty()).then_some(pubkey);
        return (cfg.ssh_host_key.clone(), pubkey);
    }
    match crate::ssh::generate_host_key() {
        Ok(pem) => {
            let pubkey = russh::keys::ssh_key::PrivateKey::from_openssh(&pem)
                .ok()
                .and_then(|k| k.public_key().to_openssh().ok())
                .filter(|s| !s.trim().is_empty());
            (Some(pem), pubkey)
        }
        Err(e) => {
            tracing::warn!(error = %e, "guest_enroll: failed to pre-mint SSH host key");
            (None, None)
        }
    }
}

#[cfg(not(feature = "ssh-server"))]
fn prepare_ssh_host_key(cfg: &AgentConfig) -> (Option<String>, Option<String>) {
    (cfg.ssh_host_key.clone(), None)
}

fn build_http_client() -> Result<reqwest::Client> {
    meshharbor_node_core::http_client::builder()
        .timeout(HTTP_TIMEOUT)
        .build()
        .context("building guest-enroll HTTP client")
}

/// Perform a single Guest auto-enrollment HTTP round-trip and, on `200 OK`,
/// atomically persist the Guest config under `enrollment_gate`, `write_lock`,
/// and the cross-process config lock iff the machine is still eligible standby.
pub async fn attempt_guest_enroll_once(
    config_path: &Path,
    initial_cfg: &AgentConfig,
    write_lock: &WriteLock,
    enrollment_gate: &EnrollmentGate,
) -> GuestEnrollStep {
    // If a user-driven LocalAPI enrollment mutation (`JoinInvite`, etc.) is
    // actively in flight, yield quietly without issuing a Guest request or
    // disrupting the user's connection.
    {
        let Ok(_gate) = enrollment_gate.try_lock() else {
            return GuestEnrollStep::RetryLater {
                reason: "user LocalAPI enrollment is currently in progress".to_string(),
            };
        };
    }

    let server_url = resolve_server_url(initial_cfg);
    let url = format!("{server_url}/api/agent/guest-enroll");
    let machine_id = if !initial_cfg.machine_id.trim().is_empty() {
        initial_cfg.machine_id.trim().to_string()
    } else {
        machine::derive_machine_id(config_path)
    };
    let name = if !initial_cfg.machine_name.trim().is_empty() {
        initial_cfg.machine_name.trim().to_string()
    } else {
        machine::hostname().unwrap_or_else(|_| "my-device".to_string())
    };
    let os = detect_os_wire();
    let (arch, _) = crate::arch::native();
    let agent_version = env!("CARGO_PKG_VERSION");
    let install = resolve_guest_install_info(config_path);
    let (pre_minted_key, ssh_host_pubkey) = prepare_ssh_host_key(initial_cfg);

    // Pre-check eligibility and load/persist the durable `enrollment_nonce`
    // under the config lock BEFORE issuing the HTTP POST so a lost response or
    // interrupted local save can retry idempotently.
    let enrollment_nonce = {
        let _guard = write_lock.lock().await;
        match device_invite::with_config_lock(config_path, || -> Result<Option<String>> {
            match device_invite::read_markers_strict(config_path) {
                Ok(None) => {}
                Ok(Some(markers)) if markers.is_empty() => {}
                Ok(Some(_)) | Err(_) => {
                    remove_pending_nonce(config_path);
                    return Ok(None);
                }
            }
            let disk_cfg = match config::read_strict_if_present(config_path) {
                Ok(cfg) => cfg,
                Err(_) => {
                    remove_pending_nonce(config_path);
                    return Ok(None);
                }
            };
            if !disk_config_allows_guest_auto_enroll(disk_cfg.as_ref()) {
                remove_pending_nonce(config_path);
                return Ok(None);
            }
            let nonce = load_or_create_pending_nonce(config_path, &server_url, &machine_id)?;
            Ok(Some(nonce))
        }) {
            Ok(Some(nonce)) => nonce,
            Ok(None) => return GuestEnrollStep::DiscardedMidFlight,
            Err(e) => {
                return GuestEnrollStep::RetryLater {
                    reason: format!("failed to prepare pending guest nonce: {e:#}"),
                };
            }
        }
    };

    let client = match build_http_client() {
        Ok(c) => c,
        Err(e) => {
            return GuestEnrollStep::RetryLater {
                reason: format!("{e:#}"),
            };
        }
    };

    let payload = GuestEnrollRequest {
        machine_id: &machine_id,
        name: &name,
        os,
        arch: &arch,
        agent_version,
        install,
        ssh_host_pubkey: ssh_host_pubkey.as_deref(),
        enrollment_nonce: Some(&enrollment_nonce),
    };

    let resp = match client.post(&url).json(&payload).send().await {
        Ok(r) => r,
        Err(e) => {
            return GuestEnrollStep::RetryLater {
                reason: format!("request failed: {e}"),
            };
        }
    };

    let status = resp.status();
    if status == reqwest::StatusCode::CONFLICT {
        tracing::info!(
            %url,
            "guest_enroll: server answered 409 Conflict (device already enrolled); stopping auto-guest retries"
        );
        let _guard = write_lock.lock().await;
        let _ = device_invite::with_config_lock(config_path, || {
            remove_pending_nonce(config_path);
            Ok(())
        });
        return GuestEnrollStep::ConflictStop;
    }
    if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
        return GuestEnrollStep::RetryLater {
            reason: "503 Service Unavailable (guest enrollment disabled on server)".to_string(),
        };
    }
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return GuestEnrollStep::RetryLater {
            reason: "429 Too Many Requests (rate limited)".to_string(),
        };
    }
    if !status.is_success() {
        let body = resp.text().await.unwrap_or_default();
        return GuestEnrollStep::RetryLater {
            reason: format!(
                "HTTP {status}: {}",
                body.chars().take(200).collect::<String>()
            ),
        };
    }

    let body: GuestEnrollResponse = match resp.json().await {
        Ok(b) => b,
        Err(e) => {
            return GuestEnrollStep::RetryLater {
                reason: format!("invalid guest-enroll JSON response: {e}"),
            };
        }
    };
    if body.agent_id.trim().is_empty()
        || body.tenant_id.trim().is_empty()
        || body.agent_token.trim().is_empty()
    {
        return GuestEnrollStep::RetryLater {
            reason: "server returned empty guest credentials".to_string(),
        };
    }

    // Coordinate with any in-flight LocalAPI enrollment BEFORE writing or
    // signaling standby reload: if a user `JoinInvite` started while our HTTP
    // POST was in flight, wait for it to finish, then re-read strictly under
    // both locks and discard cleanly without disturbing the user's enrollment.
    let persist = {
        let _enroll_gate_guard = enrollment_gate.lock().await;
        let _guard = write_lock.lock().await;
        device_invite::with_config_lock(config_path, || -> Result<GuestEnrollStep> {
            match device_invite::read_markers_strict(config_path) {
                Ok(None) => {}
                Ok(Some(markers)) if markers.is_empty() => {}
                Ok(Some(_)) => {
                    remove_pending_nonce(config_path);
                    return Ok(GuestEnrollStep::DiscardedMidFlight);
                }
                Err(e) => {
                    tracing::warn!(
                        path = %config_path.display(),
                        error = %format!("{e:#}"),
                        "guest_enroll: refusing to overwrite config because temporary.json is unreadable/corrupt"
                    );
                    remove_pending_nonce(config_path);
                    return Ok(GuestEnrollStep::DiscardedMidFlight);
                }
            }
            let disk_cfg = match config::read_strict_if_present(config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    tracing::warn!(
                        path = %config_path.display(),
                        error = %format!("{e:#}"),
                        "guest_enroll: refusing to overwrite unreadable/corrupt config.toml"
                    );
                    remove_pending_nonce(config_path);
                    return Ok(GuestEnrollStep::DiscardedMidFlight);
                }
            };
            if !disk_config_allows_guest_auto_enroll(disk_cfg.as_ref()) {
                remove_pending_nonce(config_path);
                return Ok(GuestEnrollStep::DiscardedMidFlight);
            }

            let mut next = disk_cfg.unwrap_or_else(|| initial_cfg.clone());
            next.server_url = server_url.clone();
            next.ws_url = None;
            next.agent_id = body.agent_id.clone();
            next.tenant_id = body.tenant_id.clone();
            next.agent_token = body.agent_token.clone();
            if next.machine_id.trim().is_empty() {
                next.machine_id = machine_id.clone();
            }
            if next.machine_name.trim().is_empty() {
                next.machine_name = name.clone();
            }
            next.name_sync = None;
            next.ephemeral = false;
            next.guest_enrollment = true;
            next.guest_revoked = false;
            // Enable overlay + exec + in-process SSH (with empty authorized_keys)
            // so super-admins can manage the Guest device over native SSH, exec,
            // and remote desktop using server-authorized grants only.
            next.overlay_enabled = true;
            next.exec_enabled = true;
            next.ssh_enabled = true;
            next.ssh_authorized_keys.clear();
            if next.ssh_host_key.is_none() {
                next.ssh_host_key = pre_minted_key.clone();
            }

            config::save(&config_path.to_path_buf(), &next).context("saving guest config.toml")?;
            remove_pending_nonce(config_path);
            Ok(GuestEnrollStep::Enrolled {
                agent_id: body.agent_id.clone(),
                tenant_id: body.tenant_id.clone(),
            })
        })
    };

    match persist {
        Ok(GuestEnrollStep::DiscardedMidFlight) => {
            // Locks are released; retire the newly minted server Guest row
            // best-effort so a mid-flight user login never leaves an orphan
            // Guest device on the server.
            if let Err(e) = enrollment::self_unenroll(&server_url, &body.agent_token).await {
                tracing::debug!(
                    error = %e,
                    "guest_enroll: best-effort self-unenroll of mid-flight discarded guest row did not succeed"
                );
            }
            GuestEnrollStep::DiscardedMidFlight
        }
        Ok(step) => step,
        Err(e) => GuestEnrollStep::RetryLater {
            reason: format!("failed to persist guest config: {e:#}"),
        },
    }
}

/// Background standby task that retries Guest auto-enrollment with the
/// production backoff schedule (`2s -> 5s -> 15s -> 60s -> 300s`) until
/// enrolled, permanently stopped (`409 Conflict` / mid-flight user login), or
/// cancelled via `shutdown_rx`.
pub async fn run_standby_auto_enroll(
    config_path: PathBuf,
    cfg: AgentConfig,
    write_lock: WriteLock,
    enrollment_gate: EnrollmentGate,
    shutdown_rx: watch::Receiver<bool>,
    enrolled_tx: watch::Sender<bool>,
) {
    let schedule: Vec<Duration> = BACKOFF_SCHEDULE_SECS
        .iter()
        .copied()
        .map(Duration::from_secs)
        .collect();
    run_standby_auto_enroll_with_backoff(
        config_path,
        cfg,
        write_lock,
        enrollment_gate,
        shutdown_rx,
        enrolled_tx,
        schedule,
    )
    .await;
}

/// Testable core loop accepting an explicit retry backoff ladder.
pub async fn run_standby_auto_enroll_with_backoff(
    config_path: PathBuf,
    cfg: AgentConfig,
    write_lock: WriteLock,
    enrollment_gate: EnrollmentGate,
    mut shutdown_rx: watch::Receiver<bool>,
    enrolled_tx: watch::Sender<bool>,
    backoff_ladder: Vec<Duration>,
) {
    let mut attempt: usize = 0;
    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let step = tokio::select! {
            biased;
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    return;
                }
                continue;
            }
            outcome = attempt_guest_enroll_once(&config_path, &cfg, &write_lock, &enrollment_gate) => outcome,
        };

        match step {
            GuestEnrollStep::Enrolled {
                agent_id,
                tenant_id,
            } => {
                // Re-acquire enrollment_gate briefly before signaling reload so
                // a LocalAPI enrollment cannot slip in between save and reload.
                let _gate = enrollment_gate.lock().await;
                let still_guest = config::read_strict_if_present(&config_path)
                    .ok()
                    .flatten()
                    .is_some_and(|c| c.is_guest_only() && c.agent_id == agent_id);
                if !still_guest {
                    tracing::info!(
                        %agent_id,
                        path = %config_path.display(),
                        "guest_enroll: config changed before standby reload; skipping reload signal"
                    );
                    return;
                }
                tracing::info!(
                    %agent_id,
                    %tenant_id,
                    path = %config_path.display(),
                    "guest_enroll: auto-enrolled fresh device as Guest; signaling standby reload"
                );
                let _ = enrolled_tx.send(true);
                return;
            }
            GuestEnrollStep::DiscardedMidFlight => {
                tracing::info!(
                    path = %config_path.display(),
                    "guest_enroll: config became ineligible/enrolled/revoked; stopping auto-guest task"
                );
                return;
            }
            GuestEnrollStep::ConflictStop => {
                return;
            }
            GuestEnrollStep::RetryLater { reason } => {
                let delay = if backoff_ladder.is_empty() {
                    Duration::from_secs(300)
                } else {
                    backoff_ladder[attempt.min(backoff_ladder.len() - 1)]
                };
                attempt = attempt.saturating_add(1);
                tracing::debug!(
                    attempt,
                    retry_in_ms = delay.as_millis() as u64,
                    %reason,
                    "guest_enroll: backing off quietly before retry"
                );
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
        }
    }
}

/// Atomically retire a permanently revoked/deleted Guest enrollment on disk.
///
/// Compares the exact `(guest_enrollment == true, agent_id, agent_token)` under
/// the cross-process config lock before clearing credentials, so a concurrent
/// user login or invitation upgrade is NEVER overwritten. On match:
/// - clears credentials via [`AgentConfig::clear_for_standby()`],
/// - sets `guest_revoked = true` so standby will NOT respawn Guest in a loop,
/// - saves atomically via [`config::save_without_prev`] so `.prev` cannot
///   resurrect revoked credentials.
pub fn retire_revoked_guest_locally(
    config_path: &Path,
    expected_agent_id: &str,
    expected_token: &str,
) -> Result<GuestRetireOutcome> {
    if expected_agent_id.trim().is_empty() || expected_token.trim().is_empty() {
        return Ok(GuestRetireOutcome::AlreadyChanged);
    }
    device_invite::with_config_lock(config_path, || {
        let path = config_path.to_path_buf();
        let Some(mut cfg) = config::read_strict_if_present(&path)? else {
            return Ok(GuestRetireOutcome::AlreadyChanged);
        };
        if cfg.is_standby()
            || !cfg.guest_enrollment
            || cfg.agent_id != expected_agent_id
            || cfg.agent_token != expected_token
        {
            return Ok(GuestRetireOutcome::AlreadyChanged);
        }

        if cfg.orgs.is_empty() {
            cfg.clear_for_standby();
            cfg.guest_revoked = true;
            config::save_without_prev(&path, &cfg)
                .context("saving revoked guest standby config")?;
            remove_pending_nonce(config_path);
            return Ok(GuestRetireOutcome::RetiredToStandby);
        }

        let next_label = cfg
            .orgs
            .iter()
            .find(|o| o.enabled && !o.agent_token.trim().is_empty())
            .or_else(|| cfg.orgs.first())
            .map(|o| o.label.clone())
            .expect("orgs is non-empty");
        let demoted = format!(
            "ended-{}",
            &expected_agent_id[..expected_agent_id.len().min(8)]
        );
        config::promote_keeping_mesh(&mut cfg, &next_label, Some(&demoted))
            .context("promoting remaining org after guest revocation")?;
        cfg.orgs.retain(|o| o.agent_id != expected_agent_id);
        cfg.exec_enabled = false;
        cfg.ssh_enabled = false;
        cfg.ssh_authorized_keys.clear();
        cfg.guest_enrollment = false;
        cfg.guest_revoked = true;
        config::save_without_prev(&path, &cfg)
            .context("saving promoted config after guest revocation")?;
        remove_pending_nonce(config_path);
        Ok(GuestRetireOutcome::Promoted { label: next_label })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use hyper::body::Incoming;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex, Notify};

    async fn spawn_mock_server<F, Fut>(handler: F) -> (String, tokio::task::JoinHandle<()>)
    where
        F: Fn(Request<Bytes>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let handler = handler.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let handler = handler.clone();
                        async move {
                            let (parts, body) = req.into_parts();
                            let bytes = body
                                .collect()
                                .await
                                .map(|c| c.to_bytes())
                                .unwrap_or_default();
                            let full_req = Request::from_parts(parts, bytes);
                            Ok::<_, std::convert::Infallible>(handler(full_req).await)
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });
        (format!("http://{addr}"), task)
    }

    fn json_resp(status: StatusCode, body: serde_json::Value) -> Response<Full<Bytes>> {
        Response::builder()
            .status(status)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .unwrap()
    }

    fn standby_cfg(server_url: &str) -> AgentConfig {
        let mut cfg = config::test_fixture();
        cfg.clear_for_standby();
        cfg.server_url = server_url.to_string();
        cfg.machine_id = "mid-guest-test-0001".to_string();
        cfg.machine_name = "guest-box".to_string();
        cfg.overlay_enabled = false;
        cfg.exec_enabled = false;
        cfg.ssh_enabled = false;
        cfg.ssh_host_key = None;
        cfg.ssh_authorized_keys.clear();
        cfg
    }

    fn new_gate() -> EnrollmentGate {
        Arc::new(tokio::sync::Mutex::new(()))
    }

    #[test]
    fn disable_env_parsing_and_eligibility_gate() {
        assert!(!is_disable_env_value(None));
        assert!(!is_disable_env_value(Some("")));
        assert!(!is_disable_env_value(Some("0")));
        assert!(!is_disable_env_value(Some("false")));
        assert!(is_disable_env_value(Some("1")));
        assert!(is_disable_env_value(Some("true")));
        assert!(is_disable_env_value(Some("TRUE")));
        assert!(is_disable_env_value(Some(" yes ")));

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let mut cfg = standby_cfg("http://127.0.0.1:9999");

        // `should_auto_enroll` is disabled by default under #[cfg(test)].
        assert!(!should_auto_enroll(&cfg, &cfg_path));
        // Pure helper validates all eligibility gates (no config.toml on disk => fresh install).
        assert!(should_auto_enroll_with_env(&cfg, &cfg_path, false));
        assert!(!should_auto_enroll_with_env(&cfg, &cfg_path, true));

        cfg.guest_revoked = true;
        assert!(!should_auto_enroll_with_env(&cfg, &cfg_path, false));
        cfg.guest_revoked = false;

        // Active invitation marker blocks Guest auto-enroll.
        let marker = device_invite::TemporaryInfo {
            access_until_ms: i64::MAX,
            inviter: "alice".into(),
            org: "acme".into(),
            grants: Vec::new(),
        };
        device_invite::write_marker_for(&cfg_path, "aid-temp", true, Some(&marker)).unwrap();
        assert!(!should_auto_enroll_with_env(&cfg, &cfg_path, false));
        device_invite::clear_markers(&cfg_path);
        assert!(should_auto_enroll_with_env(&cfg, &cfg_path, false));

        // Non-standby config never auto-enrolls.
        cfg.agent_token = "tok-real".into();
        assert!(!should_auto_enroll_with_env(&cfg, &cfg_path, false));
    }

    #[tokio::test]
    async fn fresh_standby_auto_enrolls_guest_with_overlay_exec_ssh_and_host_key() {
        let seen_req = Arc::new(Mutex::new(None::<(String, serde_json::Value)>));
        let seen_clone = seen_req.clone();
        let (server_url, server_task) = spawn_mock_server(move |req| {
            let seen_clone = seen_clone.clone();
            async move {
                let path = req.uri().path().to_string();
                let body: serde_json::Value =
                    serde_json::from_slice(req.body()).unwrap_or_default();
                *seen_clone.lock().await = Some((path, body));
                json_resp(
                    StatusCode::OK,
                    serde_json::json!({
                        "agent_id": "682300000000000000000011",
                        "tenant_id": "6823000000000000000000aa",
                        "agent_token": "guest-jwt-token-1",
                        "is_guest": true
                    }),
                )
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (enrolled_tx, enrolled_rx) = watch::channel(false);

        run_standby_auto_enroll_with_backoff(
            cfg_path.clone(),
            cfg,
            write_lock,
            gate,
            shutdown_rx,
            enrolled_tx,
            vec![Duration::from_millis(10)],
        )
        .await;

        assert!(*enrolled_rx.borrow(), "must signal standby reload on 200 OK");
        assert!(
            !pending_nonce_path(&cfg_path).exists(),
            "pending nonce file must be deleted after Guest enrollment commits"
        );

        let (path, req_json) = seen_req.lock().await.clone().expect("server received POST");
        assert_eq!(path, "/api/agent/guest-enroll");
        assert_eq!(req_json["machine_id"], "mid-guest-test-0001");
        assert_eq!(req_json["name"], "guest-box");
        assert_eq!(req_json["os"], detect_os_wire());
        assert!(!req_json["arch"].as_str().unwrap_or("").is_empty());
        assert_eq!(req_json["agent_version"], env!("CARGO_PKG_VERSION"));
        assert!(req_json.get("install").is_some());
        let nonce = req_json["enrollment_nonce"]
            .as_str()
            .expect("enrollment_nonce must be sent");
        assert!(is_valid_nonce_hex(nonce));

        let saved = config::load(&cfg_path).expect("guest config persisted");
        assert!(saved.guest_enrollment);
        assert!(!saved.guest_revoked);
        assert!(saved.is_guest_only());
        assert_eq!(saved.agent_id, "682300000000000000000011");
        assert_eq!(saved.tenant_id, "6823000000000000000000aa");
        assert_eq!(saved.agent_token, "guest-jwt-token-1");
        assert_eq!(saved.server_url, server_url);
        assert!(saved.overlay_enabled, "Guest config must enable overlay");
        assert!(saved.exec_enabled, "Guest config must enable exec");
        assert!(saved.ssh_enabled, "Guest config must enable ssh");
        assert!(
            saved.ssh_authorized_keys.is_empty(),
            "guest mode must keep ssh_authorized_keys empty"
        );
        #[cfg(feature = "ssh-server")]
        {
            assert!(
                crate::ssh::stored_host_key_is_usable(&saved),
                "pre-minted SSH host key must be persisted atomically"
            );
            let saved_pub = crate::ssh::host_public_key(&saved);
            assert_eq!(
                req_json["ssh_host_pubkey"].as_str(),
                Some(saved_pub.as_str()),
                "server must receive the exact SSH host pubkey saved to config.toml"
            );
        }

        server_task.abort();
    }

    #[tokio::test]
    async fn interrupted_response_retries_with_same_persisted_enrollment_nonce_and_cleans_up() {
        let seen_nonces = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = seen_nonces.clone();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let (server_url, server_task) = spawn_mock_server(move |req| {
            let seen_srv = seen_srv.clone();
            let hits_srv = hits_srv.clone();
            async move {
                let body: serde_json::Value =
                    serde_json::from_slice(req.body()).unwrap_or_default();
                if let Some(n) = body["enrollment_nonce"].as_str() {
                    seen_srv.lock().await.push(n.to_string());
                }
                let n = hits_srv.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // Simulate lost/interrupted HTTP response before local save.
                    json_resp(
                        StatusCode::BAD_GATEWAY,
                        serde_json::json!({"error": "upstream_interrupted"}),
                    )
                } else {
                    json_resp(
                        StatusCode::OK,
                        serde_json::json!({
                            "agent_id": "682300000000000000000019",
                            "tenant_id": "6823000000000000000000aa",
                            "agent_token": "guest-jwt-retried",
                            "is_guest": true
                        }),
                    )
                }
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();

        // Attempt 1 fails -> pending nonce file MUST stay persisted on disk.
        let step1 = attempt_guest_enroll_once(&cfg_path, &cfg, &write_lock, &gate).await;
        assert!(matches!(step1, GuestEnrollStep::RetryLater { .. }));
        assert!(
            pending_nonce_path(&cfg_path).exists(),
            "pending nonce file must persist across interrupted response"
        );
        assert!(!cfg_path.exists());

        // Attempt 2 retries -> MUST send the exact same enrollment_nonce and then clean up.
        let step2 = attempt_guest_enroll_once(&cfg_path, &cfg, &write_lock, &gate).await;
        assert!(matches!(step2, GuestEnrollStep::Enrolled { .. }));
        assert!(
            !pending_nonce_path(&cfg_path).exists(),
            "pending nonce file must be removed once Guest config is persisted"
        );

        let nonces = seen_nonces.lock().await.clone();
        assert_eq!(nonces.len(), 2);
        assert_eq!(
            nonces[0], nonces[1],
            "retry after interrupted response must reuse the exact persisted enrollment_nonce"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn mid_flight_user_login_prevents_guest_from_overwriting_config() {
        let req_arrived = Arc::new(Notify::new());
        let release_resp = Arc::new(Notify::new());
        let unenroll_auth = Arc::new(Mutex::new(None::<String>));
        let req_arrived_srv = req_arrived.clone();
        let release_resp_srv = release_resp.clone();
        let unenroll_auth_srv = unenroll_auth.clone();

        let (server_url, server_task) = spawn_mock_server(move |req| {
            let req_arrived_srv = req_arrived_srv.clone();
            let release_resp_srv = release_resp_srv.clone();
            let unenroll_auth_srv = unenroll_auth_srv.clone();
            async move {
                if req.uri().path() == "/api/agent/self/unenroll" {
                    let auth = req
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    *unenroll_auth_srv.lock().await = auth;
                    return json_resp(StatusCode::OK, serde_json::json!({"ok": true}));
                }
                req_arrived_srv.notify_one();
                release_resp_srv.notified().await;
                json_resp(
                    StatusCode::OK,
                    serde_json::json!({
                        "agent_id": "682300000000000000000022",
                        "tenant_id": "6823000000000000000000bb",
                        "agent_token": "guest-jwt-stale",
                        "is_guest": true
                    }),
                )
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (enrolled_tx, enrolled_rx) = watch::channel(false);

        let enroll_handle = tokio::spawn(run_standby_auto_enroll_with_backoff(
            cfg_path.clone(),
            cfg,
            write_lock.clone(),
            gate,
            shutdown_rx,
            enrolled_tx,
            vec![Duration::from_millis(10)],
        ));

        // Wait until the Guest POST is actively in flight.
        req_arrived.notified().await;

        // Simulate a user signing into their personal account mid-flight.
        {
            let _g = write_lock.lock().await;
            let mut user_cfg = config::test_fixture();
            user_cfg.server_url = "https://user.example".into();
            user_cfg.tenant_id = "6823000000000000000000ff".into();
            user_cfg.agent_id = "682300000000000000000099".into();
            user_cfg.agent_token = "personal-user-token".into();
            user_cfg.guest_enrollment = false;
            config::save(&cfg_path, &user_cfg).unwrap();
        }

        // Now let the mock server answer 200 OK to the in-flight Guest request.
        release_resp.notify_one();
        enroll_handle.await.unwrap();

        assert!(
            !*enrolled_rx.borrow(),
            "discarded Guest response must NOT trigger standby reload"
        );
        assert!(
            !pending_nonce_path(&cfg_path).exists(),
            "pending nonce must be cleaned up when discarded mid-flight"
        );
        assert_eq!(
            unenroll_auth.lock().await.as_deref(),
            Some("Bearer guest-jwt-stale"),
            "discarded mid-flight Guest response must call POST /api/agent/self/unenroll with the discarded Guest token"
        );
        let on_disk = config::load(&cfg_path).unwrap();
        assert_eq!(on_disk.agent_id, "682300000000000000000099");
        assert_eq!(on_disk.agent_token, "personal-user-token");
        assert!(!on_disk.guest_enrollment);

        server_task.abort();
    }

    #[tokio::test]
    async fn active_enrollment_gate_yields_guest_auto_enroll_without_making_request() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let (server_url, server_task) = spawn_mock_server(move |_req| {
            let hits_srv = hits_srv.clone();
            async move {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                json_resp(
                    StatusCode::OK,
                    serde_json::json!({
                        "agent_id": "682300000000000000000023",
                        "tenant_id": "6823000000000000000000bb",
                        "agent_token": "guest-jwt-never",
                        "is_guest": true
                    }),
                )
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();

        let _user_in_flight = gate.lock().await;
        let step = attempt_guest_enroll_once(&cfg_path, &cfg, &write_lock, &gate).await;
        assert!(matches!(step, GuestEnrollStep::RetryLater { .. }));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "guest enroll must yield without hitting server while a user enrollment holds the gate"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn conflict_409_stops_retry_cleanly_after_single_request() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let (server_url, server_task) = spawn_mock_server(move |_req| {
            let hits_srv = hits_srv.clone();
            async move {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                json_resp(
                    StatusCode::CONFLICT,
                    serde_json::json!({"error": "already_enrolled"}),
                )
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (enrolled_tx, enrolled_rx) = watch::channel(false);

        run_standby_auto_enroll_with_backoff(
            cfg_path.clone(),
            cfg,
            write_lock,
            gate,
            shutdown_rx,
            enrolled_tx,
            vec![Duration::from_millis(5)],
        )
        .await;

        assert_eq!(hits.load(Ordering::SeqCst), 1, "409 must stop immediately");
        assert!(!*enrolled_rx.borrow());
        assert!(!cfg_path.exists());
        assert!(
            !pending_nonce_path(&cfg_path).exists(),
            "409 must remove pending nonce file"
        );

        server_task.abort();
    }

    #[tokio::test]
    async fn transient_503_and_429_back_off_then_enroll_on_recovery() {
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let (server_url, server_task) = spawn_mock_server(move |_req| {
            let hits_srv = hits_srv.clone();
            async move {
                let n = hits_srv.fetch_add(1, Ordering::SeqCst);
                match n {
                    0 => json_resp(
                        StatusCode::SERVICE_UNAVAILABLE,
                        serde_json::json!({"error": "guest_disabled"}),
                    ),
                    1 => json_resp(
                        StatusCode::TOO_MANY_REQUESTS,
                        serde_json::json!({"error": "rate_limited"}),
                    ),
                    _ => json_resp(
                        StatusCode::OK,
                        serde_json::json!({
                            "agent_id": "682300000000000000000033",
                            "tenant_id": "6823000000000000000000cc",
                            "agent_token": "guest-jwt-recovered",
                            "is_guest": true
                        }),
                    ),
                }
            }
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();
        let (_shutdown_tx, shutdown_rx) = watch::channel(false);
        let (enrolled_tx, enrolled_rx) = watch::channel(false);

        run_standby_auto_enroll_with_backoff(
            cfg_path.clone(),
            cfg,
            write_lock,
            gate,
            shutdown_rx,
            enrolled_tx,
            vec![Duration::from_millis(5), Duration::from_millis(10)],
        )
        .await;

        assert_eq!(hits.load(Ordering::SeqCst), 3);
        assert!(*enrolled_rx.borrow());
        let saved = config::load(&cfg_path).unwrap();
        assert!(saved.is_guest_only());
        assert_eq!(saved.agent_token, "guest-jwt-recovered");

        server_task.abort();
    }

    #[test]
    fn revocation_sets_guest_revoked_and_prevents_auto_respawn() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");

        let mut guest = config::test_fixture();
        guest.server_url = "https://mh.example".into();
        guest.tenant_id = "6823000000000000000000aa".into();
        guest.agent_id = "682300000000000000000044".into();
        guest.agent_token = "guest-tok-revoked".into();
        guest.guest_enrollment = true;
        guest.guest_revoked = false;
        guest.ssh_enabled = true;
        config::save(&cfg_path, &guest).unwrap();
        // Also write a second save to create `.prev` and ensure revocation removes it.
        config::save(&cfg_path, &guest).unwrap();
        assert!(config::prev_path(&cfg_path).exists());

        // Mismatched token must NOT retire (race guard against concurrent upgrade).
        let wrong = retire_revoked_guest_locally(
            &cfg_path,
            "682300000000000000000044",
            "some-other-token",
        )
        .unwrap();
        assert_eq!(wrong, GuestRetireOutcome::AlreadyChanged);
        assert!(!config::load(&cfg_path).unwrap().is_standby());

        // Exact Guest credential match retires cleanly to quiet standby.
        let outcome = retire_revoked_guest_locally(
            &cfg_path,
            "682300000000000000000044",
            "guest-tok-revoked",
        )
        .unwrap();
        assert_eq!(outcome, GuestRetireOutcome::RetiredToStandby);
        assert!(
            !config::prev_path(&cfg_path).exists(),
            "revocation must remove .prev so old Guest token cannot resurrect"
        );

        let after = config::load(&cfg_path).unwrap();
        assert!(after.is_standby());
        assert!(!after.guest_enrollment);
        assert!(after.guest_revoked);
        assert!(
            !should_auto_enroll_with_env(&after, &cfg_path, false),
            "guest_revoked=true must prevent standby auto-respawn"
        );
    }

    #[test]
    fn guest_to_account_and_invite_upgrade_replaces_primary_and_clears_guest_flags() {
        let mut guest = config::test_fixture();
        guest.server_url = "https://mh.example".into();
        guest.tenant_id = "6823000000000000000000aa".into();
        guest.agent_id = "682300000000000000000055".into();
        guest.agent_token = "guest-tok-55".into();
        guest.guest_enrollment = true;
        guest.guest_revoked = false;
        guest.overlay_enabled = true;
        guest.exec_enabled = true;
        guest.ssh_enabled = true;
        assert!(guest.is_guest_only());

        // 1. Account login upgrades Guest -> Personal account primary.
        let mut account = config::test_fixture();
        account.server_url = "https://mh.example".into();
        account.tenant_id = "6823000000000000000000ee".into();
        account.agent_id = "682300000000000000000066".into();
        account.agent_token = "user-tok-66".into();
        account.ssh_enabled = true;
        account.exec_enabled = true;

        let (upgraded, outcome) =
            enrollment::apply_enrollment(Some(guest.clone()), account, None, false).unwrap();
        assert_eq!(outcome, enrollment::EnrollOutcome::FreshPrimary);
        assert_eq!(upgraded.agent_id, "682300000000000000000066");
        assert!(upgraded.orgs.is_empty());
        assert!(!upgraded.guest_enrollment);
        assert!(!upgraded.guest_revoked);
        assert!(upgraded.ssh_enabled);
        assert!(upgraded.exec_enabled);

        // 2. Invitation join replaces Guest primary cleanly without appending secondary.
        let mut invite = config::test_fixture();
        invite.server_url = "https://mh.example".into();
        invite.tenant_id = "6823000000000000000000dd".into();
        invite.agent_id = "682300000000000000000077".into();
        invite.agent_token = "invite-tok-77".into();
        invite.ssh_enabled = false;
        invite.exec_enabled = false;

        let (invited, inv_outcome) =
            enrollment::apply_enrollment(Some(guest), invite, None, false).unwrap();
        assert_eq!(inv_outcome, enrollment::EnrollOutcome::FreshPrimary);
        assert_eq!(invited.agent_id, "682300000000000000000077");
        assert!(invited.orgs.is_empty());
        assert!(!invited.guest_enrollment);
        assert!(!invited.guest_revoked);
    }

    #[tokio::test]
    async fn corrupt_config_corrupt_markers_and_zero_byte_markers_refuse_guest_overwrite() {
        let (server_url, server_task) = spawn_mock_server(move |_req| async move {
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "agent_id": "682300000000000000000088",
                    "tenant_id": "6823000000000000000000aa",
                    "agent_token": "guest-jwt-should-not-overwrite",
                    "is_guest": true
                }),
            )
        })
        .await;

        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();

        // (a) Corrupt config.toml on disk must NOT be mistaken for standby or overwritten.
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let corrupt_toml = "<<< not valid toml >>> = [\n";
        std::fs::write(&cfg_path, corrupt_toml).unwrap();

        let cfg = standby_cfg(&server_url);
        assert!(
            !should_auto_enroll_with_env(&cfg, &cfg_path, false),
            "corrupt config.toml must disable auto-guest eligibility"
        );
        let step = attempt_guest_enroll_once(&cfg_path, &cfg, &write_lock, &gate).await;
        assert_eq!(step, GuestEnrollStep::DiscardedMidFlight);
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            corrupt_toml,
            "corrupt config.toml must remain untouched on disk"
        );

        // (b) Corrupt temporary.json on disk must also fail closed without writing config.toml.
        let tmp_m = tempfile::tempdir().unwrap();
        let cfg_path_m = tmp_m.path().join("config.toml");
        let marker_file = device_invite::marker_path(&cfg_path_m);
        std::fs::write(&marker_file, "{corrupt json").unwrap();

        assert!(
            !should_auto_enroll_with_env(&cfg, &cfg_path_m, false),
            "corrupt temporary.json must disable auto-guest eligibility"
        );
        let step_m = attempt_guest_enroll_once(&cfg_path_m, &cfg, &write_lock, &gate).await;
        assert_eq!(step_m, GuestEnrollStep::DiscardedMidFlight);
        assert!(
            !cfg_path_m.exists(),
            "guest enroll must refuse to create config.toml when temporary.json is corrupt"
        );

        // (c) P2-1: zero-byte truncated temporary.json must fail closed too!
        let tmp_z = tempfile::tempdir().unwrap();
        let cfg_path_z = tmp_z.path().join("config.toml");
        let zero_marker = device_invite::marker_path(&cfg_path_z);
        std::fs::write(&zero_marker, "").unwrap();
        assert!(
            device_invite::read_markers_strict(&cfg_path_z).is_err(),
            "0-byte temporary.json must be rejected by read_markers_strict"
        );
        assert!(
            !should_auto_enroll_with_env(&cfg, &cfg_path_z, false),
            "0-byte temporary.json must disable auto-guest eligibility"
        );
        let step_z = attempt_guest_enroll_once(&cfg_path_z, &cfg, &write_lock, &gate).await;
        assert_eq!(step_z, GuestEnrollStep::DiscardedMidFlight);
        assert!(!cfg_path_z.exists());

        server_task.abort();
    }

    #[tokio::test]
    async fn legacy_v717_standby_and_intentional_standby_stay_quiet_while_fresh_install_enrolls() {
        let (server_url, server_task) = spawn_mock_server(move |_req| async move {
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "agent_id": "682300000000000000000079",
                    "tenant_id": "6823000000000000000000aa",
                    "agent_token": "guest-jwt-fresh",
                    "is_guest": true
                }),
            )
        })
        .await;

        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();

        // 1. P1-6: Legacy v7.17 intentional standby TOML (omits `guest_revoked`,
        // has empty `server_url = ""`) MUST stay quiet and NOT re-enroll as Guest.
        let tmp_v717 = tempfile::tempdir().unwrap();
        let v717_path = tmp_v717.path().join("config.toml");
        let v717_standby_toml = r#"
server_url = ""
agent_token = ""
agent_id = ""
tenant_id = ""
machine_id = "mid-v717-signed-out"
machine_name = "legacy-signed-out-box"
"#;
        std::fs::write(&v717_path, v717_standby_toml).unwrap();
        let v717_loaded = config::load(&v717_path).unwrap();
        assert!(v717_loaded.is_standby());
        assert!(!v717_loaded.guest_revoked);
        assert!(
            !should_auto_enroll_with_env(&v717_loaded, &v717_path, false),
            "legacy v7.17 standby config with empty server_url must NOT auto-enroll as Guest"
        );
        let step_v717 =
            attempt_guest_enroll_once(&v717_path, &v717_loaded, &write_lock, &gate).await;
        assert_eq!(step_v717, GuestEnrollStep::DiscardedMidFlight);
        assert!(config::load(&v717_path).unwrap().is_standby());

        // 2. v7.18 intentional standby via enter_standby_locally sets `guest_revoked = true`.
        let tmp_signed_out = tempfile::tempdir().unwrap();
        let signed_out_path = tmp_signed_out.path().join("config.toml");
        let mut enrolled = config::test_fixture();
        enrolled.server_url = server_url.clone();
        device_invite::enter_standby_locally(&signed_out_path, &mut enrolled).unwrap();
        let reloaded = config::load(&signed_out_path).unwrap();
        assert!(reloaded.is_standby());
        assert!(reloaded.guest_revoked);
        assert!(!should_auto_enroll_with_env(
            &reloaded,
            &signed_out_path,
            false
        ));

        // 3. Fresh install (no config.toml on disk yet) IS eligible and auto-enrolls cleanly.
        let tmp_fresh = tempfile::tempdir().unwrap();
        let fresh_path = tmp_fresh.path().join("config.toml");
        assert!(!fresh_path.exists());
        let fresh_cfg = standby_cfg(&server_url);
        assert!(should_auto_enroll_with_env(&fresh_cfg, &fresh_path, false));

        let step = attempt_guest_enroll_once(&fresh_path, &fresh_cfg, &write_lock, &gate).await;
        assert!(matches!(step, GuestEnrollStep::Enrolled { .. }));
        let saved = config::load(&fresh_path).unwrap();
        assert!(saved.is_guest_only());

        server_task.abort();
    }

    #[tokio::test]
    async fn revoked_guest_retirement_resets_auto_enabled_capabilities_before_future_ordinary_enroll()
    {
        let (server_url, server_task) = spawn_mock_server(move |_req| async move {
            json_resp(
                StatusCode::OK,
                serde_json::json!({
                    "agent_id": "682300000000000000000061",
                    "tenant_id": "6823000000000000000000aa",
                    "agent_token": "guest-jwt-cap-reset",
                    "is_guest": true
                }),
            )
        })
        .await;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let cfg = standby_cfg(&server_url);
        let write_lock: WriteLock = Arc::new(tokio::sync::Mutex::new(()));
        let gate = new_gate();

        // 1. Auto-enroll as Guest -> overlay, exec, ssh auto-enabled.
        let step = attempt_guest_enroll_once(&cfg_path, &cfg, &write_lock, &gate).await;
        assert!(matches!(step, GuestEnrollStep::Enrolled { .. }));
        let guest_disk = config::load(&cfg_path).unwrap();
        assert!(guest_disk.guest_enrollment);
        assert!(guest_disk.overlay_enabled);
        assert!(guest_disk.exec_enabled);
        assert!(guest_disk.ssh_enabled);

        // 2. Super-admin deletes/revokes Guest -> retired to quiet standby with
        //    Guest-enabled capabilities reset to false.
        let outcome = retire_revoked_guest_locally(
            &cfg_path,
            "682300000000000000000061",
            "guest-jwt-cap-reset",
        )
        .unwrap();
        assert_eq!(outcome, GuestRetireOutcome::RetiredToStandby);

        let standby_disk = config::load(&cfg_path).unwrap();
        assert!(standby_disk.is_standby());
        assert!(!standby_disk.guest_enrollment);
        assert!(standby_disk.guest_revoked);
        assert!(!standby_disk.exec_enabled);
        assert!(!standby_disk.ssh_enabled);
        assert!(!standby_disk.overlay_enabled);
        assert!(standby_disk.ssh_authorized_keys.is_empty());

        // 3. Later enrolling into an ordinary org via preserve_operator_config
        //    must NOT inherit Guest's auto-enabled exec/ssh/overlay capabilities.
        let mut fresh_ordinary = config::test_fixture();
        fresh_ordinary.server_url = "https://corp.example".into();
        fresh_ordinary.tenant_id = "6823000000000000000000cc".into();
        fresh_ordinary.agent_id = "682300000000000000000062".into();
        fresh_ordinary.agent_token = "tok-corp-ordinary".into();
        fresh_ordinary.exec_enabled = false;
        fresh_ordinary.ssh_enabled = false;
        fresh_ordinary.overlay_enabled = false;
        let (enrolled, enroll_outcome) =
            enrollment::apply_enrollment(Some(standby_disk), fresh_ordinary, None, false).unwrap();
        assert_eq!(enroll_outcome, enrollment::EnrollOutcome::FreshPrimary);
        assert!(!enrolled.exec_enabled);
        assert!(!enrolled.ssh_enabled);
        assert!(!enrolled.overlay_enabled);
        assert!(!enrolled.guest_enrollment);
        assert!(!enrolled.guest_revoked);

        server_task.abort();
    }
}
