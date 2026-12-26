//! Persistent multi-account & VPN configuration store with atomic 0600 JSON writes.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Once;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{MobileError, Result};
use crate::types::{AccountProfile, VpnStartConfig};

/// Mobile agent version reported during enrollment and `rc:agent.hello`.
pub const MOBILE_AGENT_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "-mobile");

const CONFIG_FILENAME: &str = "mobile_accounts.json";
const CONFIG_SCHEMA_VERSION: u32 = 1;

static CRYPTO_INIT: Once = Once::new();

/// Install `rustls` ring crypto provider once per process so TLS never panics.
pub fn ensure_crypto_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Non-secret account view returned to mobile UI layers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountSummary {
    pub id: String,
    pub label: String,
    pub server_url: String,
    pub email: Option<String>,
    pub user_id: Option<String>,
    pub tenant_id: Option<String>,
    pub agent_id: Option<String>,
    pub machine_id: String,
    pub device_name: String,
    pub is_invite_only: bool,
    pub invite_id: Option<String>,
    pub invite_access_until_ms: Option<i64>,
    pub has_user_session: bool,
    pub has_agent_credential: bool,
    pub active: bool,
}

impl AccountSummary {
    pub fn from_profile(p: &AccountProfile, active: bool) -> Self {
        Self {
            id: p.id.clone(),
            label: p.label.clone(),
            server_url: p.server_url.clone(),
            email: p.email.clone(),
            user_id: p.user_id.clone(),
            tenant_id: p.tenant_id.clone(),
            agent_id: p.agent_id.clone(),
            machine_id: p.machine_id.clone(),
            device_name: p.device_name.clone(),
            is_invite_only: p.is_invite_only,
            invite_id: p.invite_id.clone(),
            invite_access_until_ms: p.invite_access_until_ms,
            has_user_session: p
                .user_access_token
                .as_deref()
                .is_some_and(|t| !t.is_empty()),
            has_agent_credential: p.agent_token.as_deref().is_some_and(|t| !t.is_empty()),
            active,
        }
    }
}

/// On-disk state persisted atomically in `storage_dir/mobile_accounts.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedConfig {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub active_account_id: Option<String>,
    #[serde(default)]
    pub accounts: Vec<AccountProfile>,
    #[serde(default)]
    pub vpn: VpnStartConfig,
}

fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

impl Default for PersistedConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            active_account_id: None,
            accounts: Vec::new(),
            vpn: VpnStartConfig::default(),
        }
    }
}

/// Thread-safe multi-account & settings store backed by atomic 0600 JSON files.
pub struct ConfigStore {
    storage_dir: PathBuf,
    config_path: PathBuf,
    state: RwLock<PersistedConfig>,
}

impl ConfigStore {
    /// Open or initialize the store under `storage_dir`.
    pub fn open(storage_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = storage_dir.as_ref().to_path_buf();
        if dir.as_os_str().is_empty() {
            return Err(MobileError::Config("storage_dir cannot be empty".into()));
        }
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
        }

        let config_path = dir.join(CONFIG_FILENAME);
        let mut state = if config_path.exists() {
            let bytes = fs::read(&config_path)?;
            serde_json::from_slice::<PersistedConfig>(&bytes).map_err(|e| {
                MobileError::Config(format!("failed to parse {}: {e}", config_path.display()))
            })?
        } else {
            PersistedConfig::default()
        };

        // Defense-in-depth WireGuard key repair: backfill missing/blank keys atomically per
        // account on startup; never silently clobber a non-empty malformed key without warning.
        let mut repaired_missing_wg_keys = false;
        for acc in &mut state.accounts {
            match acc.wg_private_key_b64.as_deref().map(str::trim) {
                None | Some("") => {
                    acc.wg_private_key_b64 = Some(generate_wg_private_key_b64());
                    repaired_missing_wg_keys = true;
                    tracing::info!(
                        account_id = %acc.id,
                        "config: backfilled missing/blank WireGuard private key for stored account"
                    );
                }
                Some(raw) => {
                    if let Err(e) = decode_wg_key(raw) {
                        tracing::warn!(
                            account_id = %acc.id,
                            error = %e,
                            "config: stored account has malformed non-empty WireGuard private key (not clobbering)"
                        );
                    }
                }
            }
        }

        let store = Self {
            storage_dir: dir,
            config_path,
            state: RwLock::new(state),
        };
        if repaired_missing_wg_keys {
            let snapshot = store.state.read().clone();
            store.persist_snapshot(&snapshot)?;
        }

        Ok(store)
    }

    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// Return the currently active account profile, if any.
    pub fn active_account(&self) -> Option<AccountProfile> {
        let guard = self.state.read();
        let active_id = guard.active_account_id.as_deref()?;
        guard.accounts.iter().find(|a| a.id == active_id).cloned()
    }

    /// Return the active account ID, if any.
    pub fn active_account_id(&self) -> Option<String> {
        self.state.read().active_account_id.clone()
    }

    /// Look up an account by ID.
    pub fn get_account(&self, account_id: &str) -> Option<AccountProfile> {
        self.state
            .read()
            .accounts
            .iter()
            .find(|a| a.id == account_id)
            .cloned()
    }

    /// List all stored accounts with secret tokens redacted.
    pub fn list_account_summaries(&self) -> Vec<AccountSummary> {
        let guard = self.state.read();
        let active = guard.active_account_id.as_deref();
        guard
            .accounts
            .iter()
            .map(|a| AccountSummary::from_profile(a, active == Some(a.id.as_str())))
            .collect()
    }

    /// Insert or update an account profile, ensuring unique per-account machine_id
    /// and Curve25519 WireGuard private key (never shared across orgs/accounts).
    pub fn upsert_account(
        &self,
        mut profile: AccountProfile,
        make_active: bool,
    ) -> Result<AccountProfile> {
        if profile.id.trim().is_empty() {
            profile.id = Uuid::new_v4().to_string();
        }
        profile.server_url = normalize_server_url(&profile.server_url)?;
        if profile.machine_id.trim().is_empty() {
            profile.machine_id = Uuid::new_v4().to_string();
        }
        if profile
            .wg_private_key_b64
            .as_deref()
            .is_none_or(|k| decode_wg_key(k).is_err())
        {
            profile.wg_private_key_b64 = Some(generate_wg_private_key_b64());
        }

        let snapshot = {
            let mut guard = self.state.write();
            if let Some(existing) = guard.accounts.iter_mut().find(|a| a.id == profile.id) {
                *existing = profile.clone();
            } else {
                guard.accounts.push(profile.clone());
            }
            if make_active || guard.active_account_id.is_none() {
                guard.active_account_id = Some(profile.id.clone());
            }
            guard.clone()
        };

        self.persist_snapshot(&snapshot)?;
        Ok(profile)
    }

    /// Switch the active account by ID.
    pub fn switch_account(&self, account_id: &str) -> Result<AccountProfile> {
        let (profile, snapshot) = {
            let mut guard = self.state.write();
            let found = guard
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .cloned()
                .ok_or_else(|| {
                    MobileError::Config(format!("account '{account_id}' does not exist"))
                })?;
            guard.active_account_id = Some(found.id.clone());
            (found, guard.clone())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(profile)
    }

    /// Remove an account (or clear active tokens if `remove_entry` is false).
    /// Returns the removed/cleared account profile.
    pub fn remove_account(&self, account_id: &str) -> Result<Option<AccountProfile>> {
        let (removed, snapshot) = {
            let mut guard = self.state.write();
            let pos = guard.accounts.iter().position(|a| a.id == account_id);
            let removed = pos.map(|idx| guard.accounts.remove(idx));
            if guard.active_account_id.as_deref() == Some(account_id) {
                guard.active_account_id = guard.accounts.first().map(|a| a.id.clone());
            }
            (removed, guard.clone())
        };
        if removed.is_some() {
            self.persist_snapshot(&snapshot)?;
        }
        Ok(removed)
    }

    /// Clear tokens on an account while retaining its profile row (e.g. re-auth needed).
    pub fn clear_tokens(&self, account_id: &str) -> Result<Option<AccountProfile>> {
        let (updated, snapshot) = {
            let mut guard = self.state.write();
            let mut updated = None;
            if let Some(acc) = guard.accounts.iter_mut().find(|a| a.id == account_id) {
                if let Some(ref mut t) = acc.user_access_token {
                    t.zeroize();
                }
                if let Some(ref mut t) = acc.user_refresh_token {
                    t.zeroize();
                }
                if let Some(ref mut t) = acc.agent_token {
                    t.zeroize();
                }
                acc.user_access_token = None;
                acc.user_refresh_token = None;
                acc.agent_token = None;
                updated = Some(acc.clone());
            }
            if guard.active_account_id.as_deref() == Some(account_id) {
                guard.active_account_id = None;
            }
            (updated, guard.clone())
        };
        if updated.is_some() {
            self.persist_snapshot(&snapshot)?;
        }
        Ok(updated)
    }

    /// Ensure an account has a valid Curve25519 WG keypair persisted and return `(priv, pub)`.
    pub fn ensure_wg_keypair(&self, account_id: &str) -> Result<([u8; 32], [u8; 32])> {
        if let Some(acc) = self.get_account(account_id)
            && let Some(ref key_b64) = acc.wg_private_key_b64
            && let Ok(priv_bytes) = decode_wg_key(key_b64)
        {
            return Ok((priv_bytes, derive_wg_public_key(&priv_bytes)));
        }

        let new_b64 = generate_wg_private_key_b64();
        let priv_bytes = decode_wg_key(&new_b64)?;
        let pub_bytes = derive_wg_public_key(&priv_bytes);

        let snapshot = {
            let mut guard = self.state.write();
            let acc = guard
                .accounts
                .iter_mut()
                .find(|a| a.id == account_id)
                .ok_or_else(|| {
                    MobileError::Config(format!("account '{account_id}' does not exist"))
                })?;
            acc.wg_private_key_b64 = Some(new_b64);
            guard.clone()
        };
        self.persist_snapshot(&snapshot)?;
        Ok((priv_bytes, pub_bytes))
    }

    /// Read current persisted VPN config.
    pub fn vpn_config(&self) -> VpnStartConfig {
        self.state.read().vpn.clone()
    }

    /// Update and persist VPN config atomically.
    pub fn set_vpn_config(&self, cfg: VpnStartConfig) -> Result<()> {
        let snapshot = {
            let mut guard = self.state.write();
            guard.vpn = cfg;
            guard.clone()
        };
        self.persist_snapshot(&snapshot)
    }

    /// Clear the persisted compiled subscription profile (e.g., on account switch or sign-out)
    /// so a replacement account can never inherit the previous account's routing profile (P1-18).
    pub fn clear_compiled_vpn_profile(&self) -> Result<VpnStartConfig> {
        let (cfg, snapshot) = {
            let mut guard = self.state.write();
            guard.vpn.compiled_profile_json = None;
            (guard.vpn.clone(), guard.clone())
        };
        self.persist_snapshot(&snapshot)?;
        Ok(cfg)
    }

    fn persist_snapshot(&self, snapshot: &PersistedConfig) -> Result<()> {
        let encoded = serde_json::to_vec_pretty(snapshot)?;
        write_atomic_private(&self.config_path, &encoded)
    }
}

/// Normalize and validate a MeshHarbor server base URL (`http://` or `https://`).
pub fn normalize_server_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(MobileError::InvalidArgument(
            "server_url cannot be empty".into(),
        ));
    }
    let parsed = Url::parse(trimmed)?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(MobileError::InvalidArgument(
            "server_url must use http or https".into(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(MobileError::InvalidArgument(
            "server_url must not contain embedded credentials".into(),
        ));
    }
    if parsed.fragment().is_some() || parsed.query().is_some() {
        return Err(MobileError::InvalidArgument(
            "server_url must not include query or fragment".into(),
        ));
    }
    if parsed.host_str().is_none() {
        return Err(MobileError::InvalidArgument(
            "server_url is missing host".into(),
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Convert an HTTP(S) base URL to its WS(S) equivalent (preserving base path prefix if any).
pub fn http_to_ws_base(server_url: &str) -> Result<String> {
    let normalized = normalize_server_url(server_url)?;
    if let Some(rest) = normalized.strip_prefix("https://") {
        Ok(format!("wss://{rest}"))
    } else if let Some(rest) = normalized.strip_prefix("http://") {
        Ok(format!("ws://{rest}"))
    } else {
        Err(MobileError::InvalidArgument(
            "unsupported server_url scheme".into(),
        ))
    }
}

/// Generate a fresh random Curve25519 private key encoded as standard base64.
pub fn generate_wg_private_key_b64() -> String {
    let mut raw: [u8; 32] = rand::random();
    let secret = boringtun::x25519::StaticSecret::from(raw);
    let encoded = BASE64.encode(secret.to_bytes());
    raw.zeroize();
    encoded
}

/// Decode a base64-encoded 32-byte Curve25519 key.
pub fn decode_wg_key(b64: &str) -> Result<[u8; 32]> {
    let bytes = BASE64
        .decode(b64.trim())
        .map_err(|e| MobileError::Crypto(format!("invalid base64 WireGuard key: {e}")))?;
    <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| MobileError::Crypto("WireGuard key must be exactly 32 bytes".into()))
}

/// Derive the 32-byte Curve25519 public key from a 32-byte private key.
pub fn derive_wg_public_key(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = boringtun::x25519::StaticSecret::from(*priv_bytes);
    boringtun::x25519::PublicKey::from(&secret).to_bytes()
}

/// Sanitize a mobile device name to satisfy server constraints (`1..=64`, trimmed, no controls).
pub fn sanitize_device_name(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    let trimmed = cleaned.trim().to_string();
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed
    }
}

/// Atomically write `data` to `path` with `0o600` permissions on Unix (no backup files left behind).
pub fn write_atomic_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| MobileError::Config("config path has no parent directory".into()))?;
    fs::create_dir_all(parent)?;

    let tmp_name = format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config"),
        Uuid::new_v4().simple()
    );
    let tmp_path = parent.join(tmp_name);

    let write_res = (|| -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn atomic_store_persists_multi_account_and_switches_cleanly() {
        let tmp = TempDir::new().unwrap();
        let store = ConfigStore::open(tmp.path()).unwrap();
        assert!(store.active_account().is_none());

        let acc1 = store
            .upsert_account(
                AccountProfile {
                    id: "acc-1".into(),
                    label: "Personal".into(),
                    server_url: "https://meshharbor.itachi.fans/".into(),
                    email: Some("alice@example.com".into()),
                    user_id: Some("u1".into()),
                    tenant_id: Some("t1".into()),
                    user_access_token: Some("user-jwt-1".into()),
                    user_refresh_token: Some("refresh-1".into()),
                    agent_id: Some("a1".into()),
                    agent_token: Some("agent-jwt-1".into()),
                    machine_id: String::new(),
                    device_name: "Pixel 9".into(),
                    is_invite_only: false,
                    invite_id: None,
                    invite_access_until_ms: None,
                    wg_private_key_b64: None,
                },
                true,
            )
            .unwrap();

        assert_eq!(acc1.server_url, "https://meshharbor.itachi.fans");
        assert!(!acc1.machine_id.is_empty());
        assert!(acc1.wg_private_key_b64.is_some());

        let acc2 = store
            .upsert_account(
                AccountProfile {
                    id: "acc-2".into(),
                    label: "Guest".into(),
                    server_url: "https://example.org".into(),
                    device_name: "iPhone".into(),
                    is_invite_only: true,
                    ..Default::default()
                },
                true,
            )
            .unwrap();

        // Separate per-account WG keys (multi-org invariant).
        assert_ne!(acc1.wg_private_key_b64, acc2.wg_private_key_b64);
        assert_eq!(store.active_account_id().as_deref(), Some("acc-2"));

        // Switch back to acc-1.
        let switched = store.switch_account("acc-1").unwrap();
        assert_eq!(switched.id, "acc-1");
        assert_eq!(store.active_account_id().as_deref(), Some("acc-1"));

        // Verify 0600 permissions on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.config_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Reload from disk and verify persistence.
        let reloaded = ConfigStore::open(tmp.path()).unwrap();
        assert_eq!(reloaded.active_account_id().as_deref(), Some("acc-1"));
        assert_eq!(reloaded.list_account_summaries().len(), 2);

        // Remove acc-1 -> active falls over to acc-2.
        let removed = reloaded.remove_account("acc-1").unwrap();
        assert!(removed.is_some());
        assert_eq!(reloaded.active_account_id().as_deref(), Some("acc-2"));
    }

    #[test]
    fn url_normalization_rejects_bad_inputs() {
        assert_eq!(
            normalize_server_url("https://www.itachi.fans/meshharbor/").unwrap(),
            "https://www.itachi.fans/meshharbor"
        );
        assert_eq!(
            http_to_ws_base("https://www.itachi.fans/meshharbor").unwrap(),
            "wss://www.itachi.fans/meshharbor"
        );
        assert!(normalize_server_url("ftp://example.com").is_err());
        assert!(normalize_server_url("https://user:pass@example.com").is_err());
        assert!(normalize_server_url("https://example.com?a=1").is_err());
    }

    #[test]
    fn open_backfills_blank_or_missing_wg_keys_and_preserves_valid_or_malformed_keys() {
        let tmp = TempDir::new().unwrap();
        let valid_key = generate_wg_private_key_b64();
        let malformed_key = "not-valid-wg-key!!!".to_string();

        let seeded = PersistedConfig {
            version: CONFIG_SCHEMA_VERSION,
            active_account_id: Some("acc-none".into()),
            accounts: vec![
                AccountProfile {
                    id: "acc-none".into(),
                    label: "Missing Key".into(),
                    server_url: "https://example.com".into(),
                    machine_id: "m-none".into(),
                    device_name: "Phone 1".into(),
                    wg_private_key_b64: None,
                    ..Default::default()
                },
                AccountProfile {
                    id: "acc-blank".into(),
                    label: "Blank Key".into(),
                    server_url: "https://example.com".into(),
                    machine_id: "m-blank".into(),
                    device_name: "Phone 2".into(),
                    wg_private_key_b64: Some("   \t  ".into()),
                    ..Default::default()
                },
                AccountProfile {
                    id: "acc-valid".into(),
                    label: "Valid Key".into(),
                    server_url: "https://example.com".into(),
                    machine_id: "m-valid".into(),
                    device_name: "Phone 3".into(),
                    wg_private_key_b64: Some(valid_key.clone()),
                    ..Default::default()
                },
                AccountProfile {
                    id: "acc-malformed".into(),
                    label: "Malformed Key".into(),
                    server_url: "https://example.com".into(),
                    machine_id: "m-bad".into(),
                    device_name: "Phone 4".into(),
                    wg_private_key_b64: Some(malformed_key.clone()),
                    ..Default::default()
                },
            ],
            vpn: VpnStartConfig::default(),
        };
        let cfg_path = tmp.path().join(CONFIG_FILENAME);
        write_atomic_private(&cfg_path, &serde_json::to_vec_pretty(&seeded).unwrap()).unwrap();

        let store = ConfigStore::open(tmp.path()).unwrap();
        let k_none = store
            .get_account("acc-none")
            .unwrap()
            .wg_private_key_b64
            .expect("missing WG key must be backfilled");
        let k_blank = store
            .get_account("acc-blank")
            .unwrap()
            .wg_private_key_b64
            .expect("blank WG key must be backfilled");
        assert!(decode_wg_key(&k_none).is_ok());
        assert!(decode_wg_key(&k_blank).is_ok());
        assert_ne!(k_none, k_blank, "each account must receive a unique WG key");
        assert_eq!(
            store.get_account("acc-valid").unwrap().wg_private_key_b64.as_deref(),
            Some(valid_key.as_str())
        );
        assert_eq!(
            store.get_account("acc-malformed").unwrap().wg_private_key_b64.as_deref(),
            Some(malformed_key.as_str()),
            "malformed non-empty key must not be silently clobbered"
        );

        // Verify persisted atomically on disk across a fresh ConfigStore::open().
        let reloaded = ConfigStore::open(tmp.path()).unwrap();
        assert_eq!(
            reloaded.get_account("acc-none").unwrap().wg_private_key_b64.as_deref(),
            Some(k_none.as_str())
        );
        assert_eq!(
            reloaded.get_account("acc-blank").unwrap().wg_private_key_b64.as_deref(),
            Some(k_blank.as_str())
        );
    }
}
