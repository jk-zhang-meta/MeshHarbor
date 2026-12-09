// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! FR-84 D6 — the desktop companion's own per-user state: has this person
//! been through the Welcome tour, and did they turn "Start MeshHarbor at login"
//! off for their account.
//!
//! It lives here rather than in the companion because TWO processes read it:
//! the companion, which owns it, and `meshharbord service install` on a per-user
//! Windows install, which registers the login start and must not put it back
//! for someone who turned it off.
//!
//! The file is `<per-user data dir>/desktop/desktop-state.json`, next to the
//! companion's own log (`desktop_log.rs`). A missing, unreadable or corrupt
//! file is a FIRST RUN — the Welcome shows — and never an error: the worst a
//! bad file can cost is one more look at the tour.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// File name inside the companion's data dir.
pub const FILE_NAME: &str = "desktop-state.json";

/// The per-user state. Unknown keys a newer companion wrote are carried
/// through a load/save by an older one (`extra`), so a downgrade cannot
/// quietly erase a choice.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DesktopState {
    /// The person finished (or explicitly skipped) the Welcome tour.
    #[serde(default)]
    pub first_run_done: bool,
    /// The person turned "Start MeshHarbor at login" off for their account.
    #[serde(default)]
    pub autostart_opt_out: bool,
    /// Preferred companion UI language (`"en"` or `"zh-CN"`). `None` follows the OS locale.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_language: Option<String>,
    /// Preferred companion UI appearance (`"system"`, `"light"`, or `"dark"`).
    /// `None` defaults to `"system"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ui_appearance: Option<String>,
    /// Preferred default MeshHarbor server URL for new sign-ins/actions. `None` when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_server_url: Option<String>,
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// Default UI appearance when unset or invalid.
pub const DEFAULT_UI_APPEARANCE: &str = "system";

static STATE_UPDATE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static TEMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Validate and normalize an appearance mode (`"system"`, `"light"`, or `"dark"`).
pub fn parse_ui_appearance(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system" => Some("system"),
        "light" => Some("light"),
        "dark" => Some("dark"),
        _ => None,
    }
}

/// Read the saved UI appearance from `state`, falling back to `"system"`.
pub fn ui_appearance_in(state: &DesktopState) -> String {
    state
        .ui_appearance
        .as_deref()
        .and_then(parse_ui_appearance)
        .unwrap_or(DEFAULT_UI_APPEARANCE)
        .to_string()
}

/// Read the saved UI appearance from `path`, defaulting to `"system"`.
pub fn ui_appearance_from(path: &Path) -> String {
    ui_appearance_in(&load_from(path))
}

/// Read `"ui_appearance"` from `desktop-state.json`, validated as
/// `"system" | "light" | "dark"`, defaulting to `"system"`.
pub fn ui_appearance() -> String {
    default_path()
        .map(|p| ui_appearance_from(&p))
        .unwrap_or_else(|| DEFAULT_UI_APPEARANCE.to_string())
}

/// Validate and atomically persist `"ui_appearance"` to `path`.
pub fn set_ui_appearance_to(path: &Path, mode: &str) -> Result<String, String> {
    let canonical = parse_ui_appearance(mode).ok_or_else(|| {
        format!("unsupported ui_appearance {mode:?}: expected \"system\", \"light\", or \"dark\"")
    })?;
    update_at(path, |state| {
        state.ui_appearance = Some(canonical.to_string());
    })
    .map_err(|e| format!("saving the desktop state: {e}"))?;
    Ok(canonical.to_string())
}

/// Validate and atomically persist `"ui_appearance"` to `desktop-state.json`.
pub fn set_ui_appearance(mode: &str) -> Result<String, String> {
    let path = default_path().ok_or_else(|| "no per-user data directory".to_string())?;
    set_ui_appearance_to(&path, mode)
}

/// Strictly validate and normalize a default server URL (HTTPS or literal
/// loopback HTTP only; rejects query strings, fragments, embedded credentials,
/// control characters, internal whitespace, and non-loopback HTTP).
pub fn parse_default_server_url(raw: &str) -> Result<String, String> {
    if raw.chars().any(char::is_control) {
        return Err("invalid server URL: control characters are not allowed".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err("invalid server URL".to_string());
    }
    if trimmed.contains('?') {
        return Err("invalid server URL: query strings are not allowed".to_string());
    }
    if trimmed.contains('#') {
        return Err("invalid server URL: fragments are not allowed".to_string());
    }
    let Some((_, after_scheme)) = trimmed.split_once("://") else {
        return Err("invalid server URL: must start with https:// or http://".to_string());
    };
    let authority = after_scheme.split('/').next().unwrap_or_default();
    if authority.contains('@') || authority.contains('\\') {
        return Err("invalid server URL: embedded credentials are not allowed".to_string());
    }
    let url = crate::user_session::trusted_base(trimmed).map_err(|e| e.to_string())?;
    Ok(url.as_str().trim_end_matches('/').to_string())
}

/// Read the validated `"default_server_url"` from `state`, returning `None` if unset or invalid.
pub fn default_server_url_in(state: &DesktopState) -> Option<String> {
    state
        .default_server_url
        .as_deref()
        .and_then(|raw| parse_default_server_url(raw).ok())
}

/// Read `"default_server_url"` from `path`, returning `None` if unset or invalid.
pub fn default_server_url_from(path: &Path) -> Option<String> {
    default_server_url_in(&load_from(path))
}

/// Read `"default_server_url"` from `desktop-state.json`.
pub fn default_server_url() -> Option<String> {
    default_path().and_then(|p| default_server_url_from(&p))
}

/// Validate and atomically persist (or clear with `None`/blank) `"default_server_url"` to `path`.
pub fn set_default_server_url_to(
    path: &Path,
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    let normalized = match raw {
        Some(url) if url.chars().any(char::is_control) => {
            return Err("invalid server URL: control characters are not allowed".to_string());
        }
        Some(url) => {
            let trimmed = url.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(parse_default_server_url(trimmed)?)
            }
        }
        None => None,
    };
    update_at(path, |state| {
        state.default_server_url = normalized.clone();
    })
    .map_err(|e| format!("saving the desktop state: {e}"))?;
    Ok(normalized)
}

/// Validate and atomically persist (or clear with `None`/blank) `"default_server_url"` to `desktop-state.json`.
pub fn set_default_server_url(raw: Option<&str>) -> Result<Option<String>, String> {
    let path = default_path().ok_or_else(|| "no per-user data directory".to_string())?;
    set_default_server_url_to(&path, raw)
}

/// Atomically read-modify-write `path` under `STATE_UPDATE_LOCK`.
pub fn update_at<T>(path: &Path, f: impl FnOnce(&mut DesktopState) -> T) -> std::io::Result<T> {
    let _guard = STATE_UPDATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut state = load_from(path);
    let result = f(&mut state);
    write_atomic_unlocked(path, &state)?;
    Ok(result)
}

/// Atomically read-modify-write `desktop-state.json` under `STATE_UPDATE_LOCK`.
pub fn update<T>(f: impl FnOnce(&mut DesktopState) -> T) -> std::io::Result<T> {
    let path = default_path().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no per-user data directory")
    })?;
    update_at(&path, f)
}

/// `<per-user data dir>/desktop/desktop-state.json`; `None` when the
/// platform exposes no data dir at all.
pub fn default_path() -> Option<PathBuf> {
    crate::appdirs::project_dirs().map(|d| d.data_local_dir().join("desktop").join(FILE_NAME))
}

/// Read the state. Missing, unreadable or corrupt ⇒ the default, which is a
/// first run.
pub fn load_from(path: &Path) -> DesktopState {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return DesktopState::default();
    };
    match serde_json::from_str::<DesktopState>(&raw) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                path = %path.display(),
                error = %e,
                "desktop state unreadable — treating this as a first run"
            );
            DesktopState::default()
        }
    }
}

/// Write the state atomically (exclusive unique temp file + sync + rename)
/// under `STATE_UPDATE_LOCK`, creating the directory.
pub fn save_to(path: &Path, state: &DesktopState) -> std::io::Result<()> {
    let _guard = STATE_UPDATE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    write_atomic_unlocked(path, state)
}

fn write_atomic_unlocked(path: &Path, state: &DesktopState) -> std::io::Result<()> {
    use std::io::Write as _;

    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec_pretty(state).map_err(std::io::Error::other)?;

    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("desktop-state");
    let pid = std::process::id();

    let mut tmp_and_file = None;
    for _ in 0..16 {
        let seq = TEMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!("{stem}.{pid}.{seq}.tmp"));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
        }
        match opts.open(&candidate) {
            Ok(file) => {
                tmp_and_file = Some((candidate, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (tmp, mut file) = tmp_and_file.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "exhausted unique temp filenames for desktop state",
        )
    })?;

    if let Err(e) = (|| -> std::io::Result<()> {
        file.write_all(&json)?;
        file.sync_all()?;
        Ok(())
    })() {
        drop(file);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);

    // `rename` replaces an existing target on every platform we ship to
    // (`MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on Windows).
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })?;
    #[cfg(unix)]
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// [`load_from`] at [`default_path`]; the default when there is no path.
pub fn load() -> DesktopState {
    default_path().map(|p| load_from(&p)).unwrap_or_default()
}

/// [`save_to`] at [`default_path`].
pub fn save(state: &DesktopState) -> std::io::Result<()> {
    let path = default_path().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no per-user data directory")
    })?;
    save_to(&path, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_is_a_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let s = load_from(&dir.path().join("desktop").join(FILE_NAME));
        assert!(!s.first_run_done, "no file ⇒ show the Welcome");
        assert!(!s.autostart_opt_out, "no file ⇒ nobody opted out");
    }

    /// A half-written or hand-mangled file must neither crash the companion
    /// nor be read as "done": both would take the Welcome away from someone
    /// who never saw it.
    #[test]
    fn a_corrupt_file_is_a_first_run_not_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        for junk in [
            "",
            "{",
            "not json at all",
            "[1,2,3]",
            "{\"first_run_done\": \"yes\"}",
        ] {
            std::fs::write(&path, junk).unwrap();
            let s = load_from(&path);
            assert_eq!(
                s,
                DesktopState::default(),
                "{junk:?} must read as a first run"
            );
        }
    }

    #[test]
    fn state_round_trips_and_creates_its_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop").join(FILE_NAME);
        let s = DesktopState {
            first_run_done: true,
            autostart_opt_out: true,
            ..DesktopState::default()
        };
        save_to(&path, &s).unwrap();
        assert_eq!(load_from(&path), s);
        // No temp file is left behind by the atomic write.
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, [FILE_NAME]);
    }

    /// A newer companion's keys survive an older one's save.
    #[test]
    fn unknown_keys_survive_a_save() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        std::fs::write(
            &path,
            r#"{"first_run_done":false,"welcome_step":3,"autostart_opt_out":false}"#,
        )
        .unwrap();
        let mut s = load_from(&path);
        s.first_run_done = true;
        save_to(&path, &s).unwrap();
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["welcome_step"], 3);
        assert_eq!(raw["first_run_done"], true);
    }

    #[test]
    fn ui_language_round_trips_and_omits_when_none() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let default_state = DesktopState::default();
        save_to(&path, &default_state).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(!raw.contains("ui_language"));

        let mut zh = load_from(&path);
        zh.ui_language = Some("zh-CN".to_string());
        save_to(&path, &zh).unwrap();
        assert_eq!(load_from(&path).ui_language.as_deref(), Some("zh-CN"));
    }

    #[test]
    fn ui_appearance_defaults_to_system_and_persists_valid_modes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop").join(FILE_NAME);

        // Missing file defaults to "system".
        assert_eq!(ui_appearance_from(&path), "system");

        // Pre-existing state keys survive appearance updates.
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            r#"{"first_run_done":true,"ui_language":"zh-CN","welcome_step":2}"#,
        )
        .unwrap();
        assert_eq!(ui_appearance_from(&path), "system");

        for (input, want) in [
            ("dark", "dark"),
            ("light", "light"),
            ("system", "system"),
            ("  Dark ", "dark"),
        ] {
            let saved = set_ui_appearance_to(&path, input).unwrap();
            assert_eq!(saved, want);
            assert_eq!(ui_appearance_from(&path), want);
        }

        let persisted = load_from(&path);
        assert!(persisted.first_run_done);
        assert_eq!(persisted.ui_language.as_deref(), Some("zh-CN"));
        assert_eq!(persisted.extra.get("welcome_step").and_then(|v| v.as_i64()), Some(2));
        assert_eq!(persisted.ui_appearance.as_deref(), Some("dark"));
    }

    #[test]
    fn ui_appearance_rejects_invalid_inputs_and_sanitizes_corrupt_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        set_ui_appearance_to(&path, "dark").unwrap();

        for bad in ["", "   ", "auto", "midnight", "high-contrast", "true"] {
            let err = set_ui_appearance_to(&path, bad).unwrap_err();
            assert!(err.contains("unsupported ui_appearance"), "bad={bad:?}: {err}");
            // Prior valid value must remain untouched on disk.
            assert_eq!(ui_appearance_from(&path), "dark");
        }

        // Hand-edited invalid value on disk falls back safely to "system".
        std::fs::write(&path, r#"{"first_run_done":true,"ui_appearance":"neon"}"#).unwrap();
        assert_eq!(ui_appearance_from(&path), "system");
    }

    #[test]
    fn default_server_url_strict_validation_persistence_and_sanitization() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop").join(FILE_NAME);

        assert_eq!(default_server_url_from(&path), None);

        // Rejects insecure HTTP (non-loopback), query strings, fragments, userinfo, and garbage.
        for bad in [
            "http://example.com",
            "http://localhost:8080",
            "https://user:pass@example.com",
            "https://user@example.com",
            "https://example.com?q=1",
            "https://example.com?",
            "https://example.com/#frag",
            "https://example.com#",
            "ftp://example.com",
            "example.com",
            "https://example.com\n",
            "https://exa mple.com",
        ] {
            assert!(
                set_default_server_url_to(&path, Some(bad)).is_err(),
                "expected {bad:?} to be rejected"
            );
            assert_eq!(default_server_url_from(&path), None);
        }

        // Accepts and canonicalizes HTTPS and literal loopback HTTP.
        let saved =
            set_default_server_url_to(&path, Some("  HTTPS://Control.Example.COM/base/  ")).unwrap();
        assert_eq!(saved.as_deref(), Some("https://control.example.com/base"));
        assert_eq!(
            default_server_url_from(&path).as_deref(),
            Some("https://control.example.com/base")
        );

        let saved_loopback =
            set_default_server_url_to(&path, Some("http://127.0.0.1:8080/")).unwrap();
        assert_eq!(saved_loopback.as_deref(), Some("http://127.0.0.1:8080"));
        let saved_v6 = set_default_server_url_to(&path, Some("http://[::1]:8443/app/")).unwrap();
        assert_eq!(saved_v6.as_deref(), Some("http://[::1]:8443/app"));

        // Clearing with None or blank clears the key cleanly.
        assert_eq!(set_default_server_url_to(&path, Some("   ")).unwrap(), None);
        assert_eq!(default_server_url_from(&path), None);
        set_default_server_url_to(&path, Some("https://control.example.com")).unwrap();
        assert_eq!(set_default_server_url_to(&path, None).unwrap(), None);
        assert_eq!(default_server_url_from(&path), None);

        // Hand-edited invalid value on disk is ignored by reader.
        std::fs::write(&path, r#"{"default_server_url":"http://insecure.example"}"#).unwrap();
        assert_eq!(default_server_url_from(&path), None);
    }

    #[test]
    fn concurrent_updates_serialize_cleanly_without_losing_fields_or_temp_collisions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop").join(FILE_NAME);
        let path_a = path.clone();
        let path_b = path.clone();
        let path_c = path.clone();
        let path_d = path.clone();

        let t1 = std::thread::spawn(move || {
            for i in 0..20 {
                let lang = if i % 2 == 0 { "en" } else { "zh-CN" };
                update_at(&path_a, |s| {
                    s.ui_language = Some(lang.to_string());
                })
                .unwrap();
            }
        });
        let t2 = std::thread::spawn(move || {
            for _ in 0..20 {
                set_ui_appearance_to(&path_b, "dark").unwrap();
            }
        });
        let t3 = std::thread::spawn(move || {
            for _ in 0..20 {
                set_default_server_url_to(&path_c, Some("https://mesh.example.com/")).unwrap();
            }
        });
        let t4 = std::thread::spawn(move || {
            for _ in 0..20 {
                update_at(&path_d, |s| {
                    s.first_run_done = true;
                })
                .unwrap();
            }
        });

        t1.join().unwrap();
        t2.join().unwrap();
        t3.join().unwrap();
        t4.join().unwrap();

        let final_state = load_from(&path);
        assert!(final_state.first_run_done);
        assert_eq!(final_state.ui_language.as_deref(), Some("zh-CN"));
        assert_eq!(final_state.ui_appearance.as_deref(), Some("dark"));
        assert_eq!(
            final_state.default_server_url.as_deref(),
            Some("https://mesh.example.com")
        );

        let leftover: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftover, [FILE_NAME]);
    }
}
