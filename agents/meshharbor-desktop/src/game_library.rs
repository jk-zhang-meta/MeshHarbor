// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Scheme A Windows Local Game Discovery (`MeshHarbor 8.6.0`).
//!
//! Security & Architecture Invariants:
//! - ZERO external network requests and ZERO bundled cover images.
//! - Local Steam cover art (`appcache/librarycache`) is strictly contained inside
//!   the canonical `librarycache` directory (rejecting symlinks/reparse points,
//!   UNC/device paths, check-then-open TOCTOU races, and non-image payloads),
//!   derives MIME strictly from JPEG/PNG/WebP magic bytes, bounds EVERY complete
//!   `data:<mime>;base64,...` URL to `<= 256 KiB`, and enforces an aggregate
//!   `<= 4 MiB` cover payload budget across the full scan response (installed
//!   games + cached curated presets).
//! - Bounded scan budgets everywhere (max 32 Steam libraries, max 4096 manifests,
//!   max 1 MiB per metadata file, max 256 pre-dedup results, max 48 final games).
//! - Riot Games requires actual installed product metadata/directories (never
//!   inferred from Riot Client launcher presence alone).
//! - Windows Uninstall Registry reads both HKCU & HKLM across both 64-bit and
//!   32-bit views with read-only handles and bounded UTF-16 reads; never executes
//!   registry command strings.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use meshharbor_node_core::vpn_policy::{
    GameBoostPreset, MAX_PROCESS_NAME_LEN, builtin_game_boost_presets,
};
use serde::{Deserialize, Serialize};

pub const MAX_STEAM_LIBRARIES: usize = 32;
pub const MAX_STEAM_MANIFESTS: usize = 4096;
pub const MAX_METADATA_FILE_BYTES: u64 = 1024 * 1024; // 1 MiB per metadata file
pub const MAX_SCAN_RESULTS: usize = 256;
pub const MAX_DETECTED_GAMES: usize = 48;
pub const MAX_COVER_DATA_URL_BYTES: usize = 256 * 1024; // 256 KiB complete data URL
pub const MAX_AGGREGATE_COVER_BYTES: usize = 4 * 1024 * 1024; // 4 MiB aggregate cover budget
const MAX_COVER_HASH_SUBDIRS: usize = 16;
const MAX_COVER_SUBDIR_SCAN_ENTRIES: usize = 64;
const MAX_EPIC_MANIFESTS: usize = 128;
const MAX_EXE_SCAN_DEPTH: usize = 2;
const MAX_EXE_SCAN_DIRS: usize = 64;
const MAX_EXE_PER_GAME: usize = 6;
#[cfg(target_os = "windows")]
const MAX_REG_UNINSTALL_SUBKEYS: usize = 2048;
#[cfg(target_os = "windows")]
const MAX_REG_STRING_WCHARS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedLocalGame {
    pub id: String,
    pub preset_id: Option<String>,
    pub name: String,
    pub source: String, // "steam" | "epic" | "riot" | "registry" | "custom"
    pub steam_app_id: Option<String>,
    pub install_dir: Option<String>,
    pub processes: Vec<String>,
    pub cover_data_url: Option<String>, // Scheme A local data:image/(jpeg|png|webp);base64,... <= 256 KiB
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameLibraryScanResponse {
    pub supported: bool,
    pub os: String, // "windows" | "macos" | "linux"
    pub games: Vec<DetectedLocalGame>,
    #[serde(default)]
    pub preset_covers: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SteamAppManifest {
    pub appid: String,
    pub name: String,
    pub installdir: Option<String>,
}

pub fn current_os_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// Top-level async entry point for `cmd_game_library_scan`.
pub async fn scan_local_games() -> GameLibraryScanResponse {
    #[cfg(target_os = "windows")]
    {
        tokio::task::spawn_blocking(scan_windows_local_games_sync)
            .await
            .unwrap_or_else(|_| GameLibraryScanResponse {
                supported: true,
                os: current_os_name().to_string(),
                games: Vec::new(),
                preset_covers: HashMap::new(),
            })
    }
    #[cfg(not(target_os = "windows"))]
    {
        GameLibraryScanResponse {
            supported: false,
            os: current_os_name().to_string(),
            games: Vec::new(),
            preset_covers: HashMap::new(),
        }
    }
}

/// Canonical Steam AppIDs for our Steam-distributed curated presets.
pub const STEAM_PRESET_APPIDS: &[(&str, &[&str])] = &[
    ("cs2", &["730"]),
    ("dota2", &["570"]),
    ("apex", &["1172470"]),
    ("pubg", &["578080"]),
    ("delta_force", &["2507950"]),
    ("cod", &["1938090"]),
    ("overwatch", &["2357570"]),
    ("r6s", &["359550"]),
    ("naraka", &["1203220"]),
    ("marvel_rivals", &["2767030"]),
    ("mhwilds", &["2246340"]),
    ("helldivers2", &["553850"]),
    ("poe2", &["2694490"]),
    ("gta_online", &["271590", "3240220"]),
];

/// Map canonical Steam AppIDs to our built-in 22-preset IDs.
pub fn steam_appid_to_preset(appid: &str) -> Option<&'static str> {
    let trimmed = appid.trim();
    STEAM_PRESET_APPIDS
        .iter()
        .find(|(_, ids)| ids.contains(&trimmed))
        .map(|(preset_id, _)| *preset_id)
}

fn find_builtin_preset(preset_id: &str) -> Option<GameBoostPreset> {
    builtin_game_boost_presets()
        .into_iter()
        .find(|p| p.id.eq_ignore_ascii_case(preset_id))
}

fn preset_rank(preset_id: &str) -> usize {
    builtin_game_boost_presets()
        .iter()
        .position(|p| p.id.eq_ignore_ascii_case(preset_id))
        .unwrap_or(usize::MAX)
}

pub fn is_valid_steam_appid(appid: &str) -> bool {
    (1..=12).contains(&appid.len()) && appid.bytes().all(|b| b.is_ascii_digit())
}

fn is_safe_single_dir_name(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains('/')
        && !s.contains('\\')
        && !s.contains('\0')
        && !s.chars().any(|c| c.is_control())
}

fn is_valid_process_token(raw: &str) -> bool {
    let s = raw.trim();
    !s.is_empty()
        && s.len() <= MAX_PROCESS_NAME_LEN
        && s == raw
        && s != "."
        && s != ".."
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '\r' | '\n' | '\0' | '/' | '\\'))
}

fn extract_basename_cross_platform(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('"');
    let base = trimmed.rsplit(['/', '\\']).next()?.trim();
    if is_valid_process_token(base) {
        Some(base.to_string())
    } else {
        None
    }
}

fn is_unsafe_device_or_unc_path(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.starts_with(r"\\.\")
        || lower.starts_with(r"\\?\unc\")
        || lower.starts_with(r"\\?\globalroot")
        || lower.starts_with(r"\device\")
        || (raw.starts_with(r"\\") && !raw.starts_with(r"\\?\"))
}

fn read_bounded_utf8_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let file = std::fs::File::open(path).ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.is_file() || open_meta.len() > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(open_meta.len().min(max_bytes) as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

// ─── Valve KeyValues (VDF / ACF) Tokenizer & Parsers ────────────────────────

#[derive(Debug, PartialEq, Eq)]
enum VdfToken {
    Str(String),
    LBrace,
    RBrace,
}

fn tokenize_vdf(input: &str) -> Vec<VdfToken> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() || c == '\u{feff}' {
            i += 1;
            continue;
        }
        // Line comment `// ...`
        if c == '/' && i + 1 < chars.len() && chars[i + 1] == '/' {
            i += 2;
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '{' {
            tokens.push(VdfToken::LBrace);
            i += 1;
            continue;
        }
        if c == '}' {
            tokens.push(VdfToken::RBrace);
            i += 1;
            continue;
        }
        if c == '"' {
            i += 1;
            let mut s = String::new();
            let mut closed = false;
            while i < chars.len() {
                let ch = chars[i];
                if ch == '\\' && i + 1 < chars.len() {
                    i += 1;
                    match chars[i] {
                        '\\' => s.push('\\'),
                        '"' => s.push('"'),
                        'n' => s.push('\n'),
                        't' => s.push('\t'),
                        other => s.push(other),
                    }
                    i += 1;
                } else if ch == '"' {
                    closed = true;
                    i += 1;
                    break;
                } else {
                    s.push(ch);
                    i += 1;
                }
            }
            if !closed {
                // Truncated/malformed trailing string: stop safely.
                break;
            }
            tokens.push(VdfToken::Str(s));
            continue;
        }
        // Unquoted token fallback
        let mut s = String::new();
        while i < chars.len() {
            let ch = chars[i];
            if ch.is_whitespace() || ch == '{' || ch == '}' || ch == '"' {
                break;
            }
            s.push(ch);
            i += 1;
        }
        if !s.is_empty() {
            tokens.push(VdfToken::Str(s));
        }
    }
    tokens
}

/// Parse Steam `libraryfolders.vdf` (both modern `"0" { "path" "..." }` and legacy
/// `"1" "D:\\SteamLibrary"` formats), returning up to `MAX_STEAM_LIBRARIES` unique paths.
pub fn parse_steam_library_folders_vdf(content: &str) -> Vec<PathBuf> {
    let tokens = tokenize_vdf(content);
    let mut libs = Vec::new();
    let mut seen_lower = HashSet::new();
    let mut depth: usize = 0;
    let mut i = 0;

    let mut push_lib = |raw: &str| {
        if libs.len() >= MAX_STEAM_LIBRARIES {
            return;
        }
        let cleaned = raw.trim().trim_end_matches(['/', '\\']);
        if cleaned.is_empty()
            || cleaned.chars().any(|c| c.is_control())
            || is_unsafe_device_or_unc_path(cleaned)
        {
            return;
        }
        let key = cleaned.to_ascii_lowercase();
        if seen_lower.insert(key) {
            libs.push(PathBuf::from(cleaned));
        }
    };

    while i < tokens.len() {
        match &tokens[i] {
            VdfToken::LBrace => {
                depth = depth.saturating_add(1).min(32);
                i += 1;
            }
            VdfToken::RBrace => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            VdfToken::Str(key) => {
                if i + 1 < tokens.len() {
                    match &tokens[i + 1] {
                        VdfToken::LBrace => {
                            depth = depth.saturating_add(1).min(32);
                            i += 2;
                        }
                        VdfToken::Str(val) => {
                            // Modern VDF: depth 2 inside `"libraryfolders" { "<idx>" { "path" "..." } }`
                            if depth == 2 && key.eq_ignore_ascii_case("path") {
                                push_lib(val);
                            } else if depth == 1
                                && !key.is_empty()
                                && key.bytes().all(|b| b.is_ascii_digit())
                            {
                                // Legacy VDF: depth 1 `"LibraryFolders" { "1" "D:\\SteamLibrary" }`
                                push_lib(val);
                            }
                            i += 2;
                        }
                        VdfToken::RBrace => {
                            i += 1;
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }
    libs
}

/// Parse Steam `appmanifest_<appid>.acf`, reading top-level `"AppState"` key-value pairs only.
/// Rejects malformed manifests, non-numeric `appid`, Steamworks Common Redistributables (`228980`),
/// path-traversal `installdir`, and explicitly uninstalled `StateFlags` (`(flags & 4) == 0`).
pub fn parse_steam_appmanifest_acf(content: &str) -> Option<SteamAppManifest> {
    let tokens = tokenize_vdf(content);
    let mut depth: usize = 0;
    let mut i = 0;

    let mut appid: Option<String> = None;
    let mut name: Option<String> = None;
    let mut installdir: Option<String> = None;
    let mut state_flags: Option<u32> = None;

    while i < tokens.len() {
        match &tokens[i] {
            VdfToken::LBrace => {
                depth = depth.saturating_add(1).min(32);
                i += 1;
            }
            VdfToken::RBrace => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            VdfToken::Str(key) => {
                if i + 1 < tokens.len() {
                    match &tokens[i + 1] {
                        VdfToken::LBrace => {
                            depth = depth.saturating_add(1).min(32);
                            i += 2;
                        }
                        VdfToken::Str(val) => {
                            if depth == 1 {
                                if key.eq_ignore_ascii_case("appid") {
                                    appid = Some(val.trim().to_string());
                                } else if key.eq_ignore_ascii_case("name") {
                                    name = Some(val.trim().to_string());
                                } else if key.eq_ignore_ascii_case("installdir") {
                                    installdir = Some(val.trim().to_string());
                                } else if key.eq_ignore_ascii_case("StateFlags") {
                                    state_flags = val.trim().parse::<u32>().ok();
                                }
                            }
                            i += 2;
                        }
                        VdfToken::RBrace => {
                            i += 1;
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    let appid = appid?;
    if !is_valid_steam_appid(&appid) || appid == "228980" {
        return None;
    }
    // If StateFlags is present, bit 4 (StateFullyInstalled) must be set.
    if let Some(flags) = state_flags
        && (flags & 4) == 0
    {
        return None;
    }
    let name = name.filter(|n| !n.is_empty() && !n.chars().any(|c| c.is_control()))?;
    let installdir = match installdir {
        Some(dir) if !dir.is_empty() => {
            if !is_safe_single_dir_name(&dir) {
                return None;
            }
            Some(dir)
        }
        _ => None,
    };

    Some(SteamAppManifest {
        appid,
        name,
        installdir,
    })
}

// ─── Scheme A Local Steam Cover Art (Strict Containment + Size Bounds) ──────

fn detect_image_mime_from_magic(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some("image/jpeg");
    }
    if bytes.len() >= 8 && bytes[0..8] == [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Some("image/png");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

/// Exact maximum raw byte count whose `data:<mime>;base64,...` encoding fits within
/// `MAX_COVER_DATA_URL_BYTES` (`256 KiB`), accounting for base64 4/3 expansion + prefix length.
pub const fn max_cover_raw_bytes_for_prefix(prefix_len: usize) -> usize {
    if prefix_len >= MAX_COVER_DATA_URL_BYTES {
        return 0;
    }
    3 * ((MAX_COVER_DATA_URL_BYTES - prefix_len) / 4)
}

#[cfg(target_os = "windows")]
fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt as _;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(target_os = "windows"))]
fn is_windows_reparse_point(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(target_os = "windows")]
fn final_path_from_handle(file: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle as _;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_NAME_NORMALIZED, GetFinalPathNameByHandleW,
    };

    let handle = file.as_raw_handle() as HANDLE;
    // SAFETY: `handle` is borrowed from a live `File`; first call queries required length.
    let needed = unsafe {
        GetFinalPathNameByHandleW(handle, std::ptr::null_mut(), 0, FILE_NAME_NORMALIZED)
    };
    if needed == 0 || needed > 4096 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    // SAFETY: `buf` has capacity `needed` UTF-16 code units.
    let written = unsafe {
        GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, FILE_NAME_NORMALIZED)
    };
    if written == 0 || written >= needed {
        return None;
    }
    String::from_utf16(&buf[..written as usize]).ok()
}

#[cfg(target_os = "windows")]
fn normalize_windows_final_path(raw: &str) -> Option<String> {
    if is_unsafe_device_or_unc_path(raw) {
        return None;
    }
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if is_unsafe_device_or_unc_path(stripped) {
        return None;
    }
    Some(stripped.trim_end_matches('\\').to_ascii_lowercase())
}

fn is_sha1_hex_dir_name(name: &str) -> bool {
    name.len() == 40 && name.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_disallowed_cover_filename(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.contains("_blur") || lower.ends_with(".svg")
}

fn open_contained_regular_cover_file(
    canon_root: &Path,
    rel_dirs: &[&str],
    file_name: &str,
) -> Option<(std::fs::File, std::fs::Metadata)> {
    if !is_safe_single_dir_name(file_name) || is_disallowed_cover_filename(file_name) {
        return None;
    }

    let mut cur_dir = canon_root.to_path_buf();
    for dir_name in rel_dirs {
        if !is_safe_single_dir_name(dir_name) {
            return None;
        }
        cur_dir.push(dir_name);
        let dir_meta = std::fs::symlink_metadata(&cur_dir).ok()?;
        if !dir_meta.is_dir()
            || dir_meta.file_type().is_symlink()
            || is_windows_reparse_point(&dir_meta)
        {
            return None;
        }
    }

    let candidate = cur_dir.join(file_name);
    let sym_meta = std::fs::symlink_metadata(&candidate).ok()?;
    if sym_meta.file_type().is_symlink()
        || !sym_meta.file_type().is_file()
        || is_windows_reparse_point(&sym_meta)
    {
        return None;
    }

    let file = std::fs::File::open(&candidate).ok()?;
    let open_meta = file.metadata().ok()?;
    if !open_meta.is_file() || is_windows_reparse_point(&open_meta) {
        return None;
    }

    // Verify containment against the OPENED file handle / inode (closes check-then-open TOCTOU).
    #[cfg(target_os = "windows")]
    {
        let root_norm = normalize_windows_final_path(&canon_root.to_string_lossy())?;
        let final_path = final_path_from_handle(&file)?;
        let file_norm = normalize_windows_final_path(&final_path)?;
        let expected_prefix = format!("{root_norm}\\");
        if !file_norm.starts_with(&expected_prefix) {
            return None;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (open_meta.dev(), open_meta.ino()) != (sym_meta.dev(), sym_meta.ino()) {
            return None;
        }
        let canon_cand = std::fs::canonicalize(&candidate).ok()?;
        if !canon_cand.starts_with(canon_root) || canon_cand == canon_root {
            return None;
        }
    }

    Some((file, open_meta))
}

fn try_read_contained_cover_data_url(
    canon_root: &Path,
    rel_dirs: &[&str],
    file_name: &str,
    max_possible_raw: usize,
) -> Option<String> {
    let (file, open_meta) = open_contained_regular_cover_file(canon_root, rel_dirs, file_name)?;
    if open_meta.len() == 0 || open_meta.len() > max_possible_raw as u64 {
        return None;
    }
    let mut bytes = Vec::with_capacity(open_meta.len().min(max_possible_raw as u64) as usize);
    file.take(max_possible_raw as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.is_empty() || bytes.len() > max_possible_raw {
        return None;
    }
    let mime = detect_image_mime_from_magic(&bytes)?;
    let prefix = format!("data:{mime};base64,");
    let raw_limit = max_cover_raw_bytes_for_prefix(prefix.len());
    if bytes.len() > raw_limit {
        return None;
    }
    let b64 = crate::route_b_bridge::encode_base64_std(&bytes);
    let data_url = format!("{prefix}{b64}");
    if data_url.len() <= MAX_COVER_DATA_URL_BYTES {
        Some(data_url)
    } else {
        None
    }
}

/// Enumerate bounded depth-1 safe subdirectories inside `<librarycache>/<appid>/`
/// (modern Steam 2025/2026 stores cover art under 40-hex SHA-1 subdirectories).
fn collect_safe_appid_subdirs(canon_root: &Path, appid: &str) -> Vec<String> {
    let appid_dir = canon_root.join(appid);
    let Ok(dir_meta) = std::fs::symlink_metadata(&appid_dir) else {
        return Vec::new();
    };
    if !dir_meta.is_dir()
        || dir_meta.file_type().is_symlink()
        || is_windows_reparse_point(&dir_meta)
    {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&appid_dir) else {
        return Vec::new();
    };

    let mut subdirs = Vec::new();
    for entry in entries.flatten().take(MAX_COVER_SUBDIR_SCAN_ENTRIES) {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_safe_single_dir_name(&name) {
            continue;
        }
        let Ok(sym_meta) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !sym_meta.is_dir()
            || sym_meta.file_type().is_symlink()
            || is_windows_reparse_point(&sym_meta)
        {
            continue;
        }
        subdirs.push(name);
    }

    // Prioritize 40-hex SHA-1 content-addressed dirs first, then deterministic lexicographic order.
    subdirs.sort_by(|a, b| {
        is_sha1_hex_dir_name(b)
            .cmp(&is_sha1_hex_dir_name(a))
            .then_with(|| a.cmp(b))
    });
    subdirs.truncate(MAX_COVER_HASH_SUBDIRS);
    subdirs
}

/// Scheme A: read local Steam cover art from `<steam>/appcache/librarycache` with strict
/// path containment, magic-byte MIME detection, and an exact `<= 256 KiB` complete data-URL cap.
///
/// Supports both legacy flat layouts (`<appid>_header.jpg`, `<appid>/header.jpg`) and modern
/// Steam 2025/2026 SHA-1 hash subdirectories (`<appid>/<40-hex>/library_header.jpg`, etc.),
/// prioritizing crisp landscape header banners before portrait capsules or logos.
pub fn read_safe_local_cover_data_url(librarycache_dir: &Path, appid: &str) -> Option<String> {
    if !is_valid_steam_appid(appid) {
        return None;
    }
    if is_unsafe_device_or_unc_path(&librarycache_dir.to_string_lossy()) {
        return None;
    }
    let canon_root = std::fs::canonicalize(librarycache_dir).ok()?;
    let root_meta = std::fs::metadata(&canon_root).ok()?;
    if !root_meta.is_dir() || is_windows_reparse_point(&root_meta) {
        return None;
    }

    // Shortest valid prefix is `"data:image/png;base64,"` (22 bytes).
    let max_possible_raw = max_cover_raw_bytes_for_prefix("data:image/png;base64,".len());

    // Tier 1a: Flat & `<appid>/` landscape header artwork (ideal 460:215 ratio).
    let flat_landscape: [(&[&str], String); 5] = [
        (&[], format!("{appid}_header.jpg")),
        (&[appid], "library_header.jpg".to_string()),
        (&[appid], "header.jpg".to_string()),
        (&[], format!("{appid}_capsule_616x353.jpg")),
        (&[appid], "capsule_616x353.jpg".to_string()),
    ];
    for (rel_dirs, file_name) in &flat_landscape {
        if let Some(url) =
            try_read_contained_cover_data_url(&canon_root, rel_dirs, file_name, max_possible_raw)
        {
            return Some(url);
        }
    }

    // Tier 1b: Modern Steam `<appid>/<hash>/` landscape header artwork.
    let subdirs = collect_safe_appid_subdirs(&canon_root, appid);
    for file_name in ["library_header.jpg", "header.jpg", "capsule_616x353.jpg"] {
        for sub in &subdirs {
            if let Some(url) = try_read_contained_cover_data_url(
                &canon_root,
                &[appid, sub.as_str()],
                file_name,
                max_possible_raw,
            ) {
                return Some(url);
            }
        }
    }

    // Tier 2a: Flat & `<appid>/` capsule / portrait / logo fallbacks.
    let flat_fallback: [(&[&str], String); 5] = [
        (&[], format!("{appid}_library_capsule.jpg")),
        (&[], format!("{appid}_library_600x900.jpg")),
        (&[appid], "library_capsule.jpg".to_string()),
        (&[appid], "library_600x900.jpg".to_string()),
        (&[appid], "logo.png".to_string()),
    ];
    for (rel_dirs, file_name) in &flat_fallback {
        if let Some(url) =
            try_read_contained_cover_data_url(&canon_root, rel_dirs, file_name, max_possible_raw)
        {
            return Some(url);
        }
    }

    // Tier 2b: Modern Steam `<appid>/<hash>/` capsule / portrait / logo fallbacks.
    for file_name in ["library_capsule.jpg", "library_600x900.jpg", "logo.png"] {
        for sub in &subdirs {
            if let Some(url) = try_read_contained_cover_data_url(
                &canon_root,
                &[appid, sub.as_str()],
                file_name,
                max_possible_raw,
            ) {
                return Some(url);
            }
        }
    }

    None
}

/// Scan Steam `appcache/librarycache` for cached artwork of Steam-distributed curated presets
/// (including uninstalled titles whose store/library art is cached locally), staying strictly
/// within the remaining aggregate cover budget after installed `games`.
pub fn scan_steam_preset_covers(
    librarycache_dir: &Path,
    games: &[DetectedLocalGame],
    max_total_bytes: usize,
) -> HashMap<String, String> {
    let mut used_bytes: usize = games
        .iter()
        .filter_map(|g| g.cover_data_url.as_ref().map(String::len))
        .sum();
    let covered_presets: HashSet<String> = games
        .iter()
        .filter(|g| g.cover_data_url.is_some())
        .filter_map(|g| g.preset_id.as_ref().map(|p| p.trim().to_ascii_lowercase()))
        .collect();

    let mut out = HashMap::new();
    if used_bytes >= max_total_bytes || !librarycache_dir.is_dir() {
        return out;
    }

    for &(preset_id, appids) in STEAM_PRESET_APPIDS {
        if covered_presets.contains(preset_id) {
            continue;
        }
        for &appid in appids {
            let Some(url) = read_safe_local_cover_data_url(librarycache_dir, appid) else {
                continue;
            };
            if used_bytes.saturating_add(url.len()) <= max_total_bytes {
                used_bytes += url.len();
                out.insert(preset_id.to_string(), url);
            }
            break;
        }
    }
    out
}

// ─── Steam Executable Discovery & Root Directory Scanner ────────────────────

fn is_excluded_helper_exe(filename_lower: &str) -> bool {
    filename_lower.starts_with("unins")
        || filename_lower.contains("uninstall")
        || filename_lower.contains("crash")
        || filename_lower.contains("redist")
        || filename_lower.starts_with("vc_redist")
        || filename_lower.starts_with("dxsetup")
        || filename_lower.contains("easyanticheat_eos_setup")
        || filename_lower.contains("easyanticheat_setup")
        || filename_lower.contains("install_battleye")
        || filename_lower == "setup.exe"
        || filename_lower.ends_with("_setup.exe")
}

/// Inspect immediate top-level `*.exe` in a game install directory (max depth 2,
/// bounded directory budget, excluding installers/crash reporters/redistributables).
pub fn discover_game_executables(game_dir: &Path) -> Vec<String> {
    if !game_dir.is_dir() {
        return Vec::new();
    }
    let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
    queue.push_back((game_dir.to_path_buf(), 1));
    let mut dirs_visited = 0usize;
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut seen_lower = HashSet::new();

    while let Some((dir, depth)) = queue.pop_front() {
        if dirs_visited >= MAX_EXE_SCAN_DIRS {
            break;
        }
        dirs_visited += 1;

        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                if depth < MAX_EXE_SCAN_DEPTH && dirs_visited + queue.len() < MAX_EXE_SCAN_DIRS {
                    queue.push_back((path, depth + 1));
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !lower.ends_with(".exe")
                || is_excluded_helper_exe(&lower)
                || !is_valid_process_token(&name)
            {
                continue;
            }
            if seen_lower.insert(lower) {
                found.push((depth, name));
            }
        }
    }

    found.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.to_ascii_lowercase().cmp(&b.1.to_ascii_lowercase()))
    });
    found
        .into_iter()
        .take(MAX_EXE_PER_GAME)
        .map(|(_, name)| name)
        .collect()
}

/// Scan a Steam root directory (and all valid libraries declared in `steamapps/libraryfolders.vdf`).
/// Cross-platform pure function for unit testing with `tempfile` fixtures.
pub fn scan_steam_root_dir(steam_root: &Path) -> Vec<DetectedLocalGame> {
    if !steam_root.is_dir() {
        return Vec::new();
    }

    let mut libraries: Vec<PathBuf> = Vec::new();
    let mut seen_libs = HashSet::new();
    let mut add_lib = |p: PathBuf| {
        if libraries.len() >= MAX_STEAM_LIBRARIES {
            return;
        }
        let norm = p
            .to_string_lossy()
            .trim_end_matches(['/', '\\'])
            .to_ascii_lowercase();
        if !norm.is_empty() && seen_libs.insert(norm) {
            libraries.push(p);
        }
    };

    add_lib(steam_root.to_path_buf());
    let vdf_path = steam_root.join("steamapps").join("libraryfolders.vdf");
    if let Some(vdf_content) = read_bounded_utf8_file(&vdf_path, MAX_METADATA_FILE_BYTES) {
        for lib in parse_steam_library_folders_vdf(&vdf_content) {
            add_lib(lib);
        }
    }

    struct RawSteamCandidate {
        manifest: SteamAppManifest,
        preset_id: Option<&'static str>,
        install_path: Option<PathBuf>,
    }

    let mut raw_candidates: Vec<RawSteamCandidate> = Vec::new();
    let mut manifests_scanned = 0usize;
    let mut seen_appids = HashSet::new();

    'libs: for lib in &libraries {
        let steamapps = lib.join("steamapps");
        let Ok(entries) = std::fs::read_dir(&steamapps) else {
            continue;
        };
        let common_dir = steamapps.join("common");
        for entry in entries.flatten() {
            if manifests_scanned >= MAX_STEAM_MANIFESTS {
                break 'libs;
            }
            let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let lower = fname.to_ascii_lowercase();
            if !lower.starts_with("appmanifest_") || !lower.ends_with(".acf") {
                continue;
            }
            manifests_scanned += 1;

            let Some(acf_text) = read_bounded_utf8_file(&entry.path(), MAX_METADATA_FILE_BYTES)
            else {
                continue;
            };
            let Some(manifest) = parse_steam_appmanifest_acf(&acf_text) else {
                continue;
            };
            if !seen_appids.insert(manifest.appid.clone()) {
                continue;
            }
            // Skip stale manifests whose declared `installdir` no longer exists on disk.
            let install_path = if let Some(ref dir_name) = manifest.installdir {
                let full = common_dir.join(dir_name);
                if !full.is_dir() {
                    continue;
                }
                Some(full)
            } else {
                None
            };
            let preset_id = steam_appid_to_preset(&manifest.appid);
            raw_candidates.push(RawSteamCandidate {
                manifest,
                preset_id,
                install_path,
            });
        }
    }

    // Prioritize matched presets first before capping pre-dedup results and reading cover art.
    raw_candidates.sort_by(|a, b| {
        b.preset_id
            .is_some()
            .cmp(&a.preset_id.is_some())
            .then_with(|| {
                a.manifest
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.manifest.name.to_ascii_lowercase())
            })
            .then_with(|| a.manifest.appid.cmp(&b.manifest.appid))
    });
    raw_candidates.truncate(MAX_SCAN_RESULTS);

    let librarycache_dir = steam_root.join("appcache").join("librarycache");
    let mut games = Vec::with_capacity(raw_candidates.len());

    for cand in raw_candidates {
        let cover_data_url =
            read_safe_local_cover_data_url(&librarycache_dir, &cand.manifest.appid);
        let (id, name, processes) = if let Some(pid) = cand.preset_id {
            if let Some(preset) = find_builtin_preset(pid) {
                (pid.to_string(), preset.name, preset.processes)
            } else {
                (
                    pid.to_string(),
                    cand.manifest.name.clone(),
                    cand.install_path
                        .as_deref()
                        .map(discover_game_executables)
                        .unwrap_or_default(),
                )
            }
        } else {
            let procs = cand
                .install_path
                .as_deref()
                .map(discover_game_executables)
                .unwrap_or_default();
            (
                format!("steam:{}", cand.manifest.appid),
                cand.manifest.name.clone(),
                procs,
            )
        };

        games.push(DetectedLocalGame {
            id,
            preset_id: cand.preset_id.map(str::to_string),
            name,
            source: "steam".to_string(),
            steam_app_id: Some(cand.manifest.appid),
            install_dir: cand.install_path.map(|p| p.to_string_lossy().into_owned()),
            processes,
            cover_data_url,
        });
    }

    games
}

// ─── Preset Name Matching (Epic / Registry) ─────────────────────────────────

/// Strictly match known game/platform display names (and optional executable basename)
/// against our canonical 22 presets. Never matches unrelated Windows applications.
pub fn match_known_preset_by_name(display_name: &str, exe_name: Option<&str>) -> Option<String> {
    let lower = display_name.trim().to_ascii_lowercase();
    let exe_lower = exe_name.map(|e| e.trim().to_ascii_lowercase());

    if let Some(ref exe) = exe_lower {
        for preset in builtin_game_boost_presets() {
            if preset
                .processes
                .iter()
                .any(|p| p.eq_ignore_ascii_case(exe))
            {
                return Some(preset.id);
            }
        }
    }

    if lower.is_empty() {
        return None;
    }

    // Strict exclusions for non-game redistributables / companion services
    if lower.contains("steamworks")
        || lower.contains("steamvr")
        || lower.contains("epic online services")
        || lower.contains("redistributable")
    {
        return None;
    }

    let matched: Option<&'static str> = if lower == "counter-strike 2" || lower.starts_with("counter-strike 2 ") {
        Some("cs2")
    } else if lower == "valorant" || lower.starts_with("valorant ") {
        Some("valorant")
    } else if lower == "apex legends" || lower.starts_with("apex legends ") {
        Some("apex")
    } else if lower.starts_with("pubg") || lower.contains("playerunknown's battlegrounds") {
        Some("pubg")
    } else if lower == "delta force" || lower.starts_with("delta force:") || lower.starts_with("delta force ") {
        Some("delta_force")
    } else if lower == "call of duty" || lower.starts_with("call of duty:") || lower.starts_with("call of duty ") {
        Some("cod")
    } else if lower == "overwatch" || lower == "overwatch 2" || lower.starts_with("overwatch 2 ") {
        Some("overwatch")
    } else if lower.contains("escape from tarkov") {
        Some("tarkov")
    } else if lower.contains("rainbow six siege") || lower.contains("rainbow six: siege") {
        Some("r6s")
    } else if lower == "league of legends" || lower.starts_with("league of legends ") {
        Some("lol")
    } else if lower == "dota 2" {
        Some("dota2")
    } else if lower.contains("naraka: bladepoint") || lower.contains("naraka bladepoint") {
        Some("naraka")
    } else if lower == "marvel rivals" || lower.starts_with("marvel rivals ") {
        Some("marvel_rivals")
    } else if lower.contains("monster hunter wilds") {
        Some("mhwilds")
    } else if lower == "helldivers 2" || lower == "helldivers™ 2" || lower.starts_with("helldivers 2 ") {
        Some("helldivers2")
    } else if lower == "path of exile 2" || lower.starts_with("path of exile 2 ") {
        Some("poe2")
    } else if lower.contains("grand theft auto v")
        || lower == "gta v"
        || lower == "gta online"
    {
        Some("gta_online")
    } else if lower == "minecraft"
        || lower == "minecraft launcher"
        || lower.starts_with("minecraft:")
        || lower.starts_with("minecraft for windows")
    {
        Some("minecraft")
    } else if lower == "steam" {
        Some("steam")
    } else if lower == "epic games launcher" || lower == "fortnite" {
        Some("epic")
    } else if lower == "battle.net" || lower == "blizzard battle.net" {
        Some("battlenet")
    } else if lower == "discord" || lower == "discord ptb" || lower == "discord canary" {
        Some("discord")
    } else {
        None
    };
    matched.map(str::to_string)
}

// ─── Epic Games `.item` Manifest Parser ─────────────────────────────────────

fn slugify_game_id(name: &str) -> String {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    slug.trim_end_matches('-').to_string()
}

/// Parse one Epic Games Launcher `.item` manifest JSON document.
pub fn parse_epic_manifest_item(content: &str) -> Option<DetectedLocalGame> {
    let val: serde_json::Value = serde_json::from_str(content).ok()?;
    if val
        .get("bIsIncompleteInstall")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return None;
    }
    let display_name = val
        .get("DisplayName")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()))?;

    let install_location = val
        .get("InstallLocation")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()))
        .map(str::to_string);

    let launch_exe = val
        .get("LaunchExecutable")
        .and_then(|v| v.as_str())
        .and_then(extract_basename_cross_platform);

    let preset_id = match_known_preset_by_name(display_name, launch_exe.as_deref());

    let (id, name, processes) = if let Some(ref pid) = preset_id {
        if let Some(preset) = find_builtin_preset(pid) {
            let mut procs = preset.processes;
            if let Some(exe) = launch_exe
                && !procs.iter().any(|p| p.eq_ignore_ascii_case(&exe))
            {
                procs.push(exe);
            }
            (pid.clone(), preset.name, procs)
        } else {
            (
                pid.clone(),
                display_name.to_string(),
                launch_exe.into_iter().collect(),
            )
        }
    } else {
        let app_key = val
            .get("AppName")
            .and_then(|v| v.as_str())
            .map(slugify_game_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| slugify_game_id(display_name));
        let id = if app_key.is_empty() {
            "epic:game".to_string()
        } else {
            format!("epic:{app_key}")
        };
        (
            id,
            display_name.to_string(),
            launch_exe.into_iter().collect(),
        )
    };

    Some(DetectedLocalGame {
        id,
        preset_id,
        name,
        source: "epic".to_string(),
        steam_app_id: None,
        install_dir: install_location,
        processes,
        cover_data_url: None,
    })
}

pub fn scan_epic_manifests_dir(manifests_dir: &Path) -> Vec<DetectedLocalGame> {
    let Ok(entries) = std::fs::read_dir(manifests_dir) else {
        return Vec::new();
    };
    let mut games = Vec::new();
    for entry in entries.flatten().take(MAX_EPIC_MANIFESTS) {
        let Some(fname) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !fname.to_ascii_lowercase().ends_with(".item") {
            continue;
        }
        let Some(text) = read_bounded_utf8_file(&entry.path(), MAX_METADATA_FILE_BYTES) else {
            continue;
        };
        let Some(game) = parse_epic_manifest_item(&text) else {
            continue;
        };
        // Skip stale `.item` manifests whose install directory no longer exists on disk.
        if let Some(ref dir) = game.install_dir
            && !Path::new(dir).is_dir()
        {
            continue;
        }
        games.push(game);
        if games.len() >= MAX_SCAN_RESULTS {
            break;
        }
    }
    games
}

// ─── Riot Games Parser & Metadata Scanner ───────────────────────────────────

fn match_riot_product_path(path_raw: &str) -> Option<&'static str> {
    let lower = path_raw.to_ascii_lowercase();
    if lower.contains("valorant") {
        Some("valorant")
    } else if lower.contains("league of legends") || lower.contains("league_of_legends") {
        Some("lol")
    } else {
        None
    }
}

fn detected_from_preset(
    preset_id: &str,
    source: &'static str,
    install_dir: Option<String>,
) -> Option<DetectedLocalGame> {
    let preset = find_builtin_preset(preset_id)?;
    Some(DetectedLocalGame {
        id: preset.id.clone(),
        preset_id: Some(preset.id),
        name: preset.name,
        source: source.to_string(),
        steam_app_id: None,
        install_dir,
        processes: preset.processes,
        cover_data_url: None,
    })
}

/// Parse `C:\ProgramData\Riot Games\RiotClientInstalls.json`.
/// Strictly inspects `associated_client` product entries only — NEVER infers Valorant
/// or League of Legends solely from Riot Client launcher (`rc_live`/`rc_default`) presence.
pub fn parse_riot_installs_json(content: &str) -> Vec<DetectedLocalGame> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return Vec::new();
    };
    let Some(assoc) = val.get("associated_client").and_then(|v| v.as_object()) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut seen_presets = HashSet::new();
    for (install_path, _client_exe) in assoc {
        let trimmed = install_path.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            continue;
        }
        let Some(pid) = match_riot_product_path(trimmed) else {
            continue;
        };
        if !seen_presets.insert(pid) {
            continue;
        }
        if let Some(game) = detected_from_preset(pid, "riot", Some(trimmed.to_string())) {
            out.push(game);
        }
    }
    out
}

/// Extract `product_install_full_path` from Riot `*.product_settings.yaml`.
pub fn parse_riot_product_settings_yaml(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("product_install_full_path:") {
            let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
            if !val.is_empty() && !val.chars().any(|c| c.is_control()) {
                return Some(val.to_string());
            }
        }
    }
    None
}

/// Scan `C:\ProgramData\Riot Games` requiring actual existing product install directories
/// or product metadata files — never infers games from Riot Client launcher presence alone.
pub fn scan_riot_program_data_dir(riot_dir: &Path) -> Vec<DetectedLocalGame> {
    let mut games = Vec::new();
    let mut seen = HashSet::new();

    let installs_path = riot_dir.join("RiotClientInstalls.json");
    if let Some(text) = read_bounded_utf8_file(&installs_path, MAX_METADATA_FILE_BYTES) {
        for game in parse_riot_installs_json(&text) {
            let dir_exists = game
                .install_dir
                .as_deref()
                .is_some_and(|d| Path::new(d).is_dir());
            if !dir_exists {
                continue;
            }
            if let Some(ref pid) = game.preset_id
                && seen.insert(pid.clone())
            {
                games.push(game);
            }
        }
    }

    let metadata_dir = riot_dir.join("Metadata");
    for (product_dir, settings_file, preset_id) in [
        ("valorant.live", "valorant.live.product_settings.yaml", "valorant"),
        (
            "league_of_legends.live",
            "league_of_legends.live.product_settings.yaml",
            "lol",
        ),
    ] {
        if seen.contains(preset_id) {
            continue;
        }
        let yaml_path = metadata_dir.join(product_dir).join(settings_file);
        let Some(yaml) = read_bounded_utf8_file(&yaml_path, MAX_METADATA_FILE_BYTES) else {
            continue;
        };
        let Some(install_path) = parse_riot_product_settings_yaml(&yaml) else {
            continue;
        };
        if !Path::new(&install_path).is_dir() {
            continue;
        }
        if let Some(game) = detected_from_preset(preset_id, "riot", Some(install_path)) {
            seen.insert(preset_id.to_string());
            games.push(game);
        }
    }

    games
}

// ─── Deduplication, Sorting & Aggregate Cover Budget ────────────────────────

fn source_priority(source: &str) -> u8 {
    match source {
        "steam" => 4,
        "riot" => 3,
        "epic" => 2,
        "registry" => 1,
        _ => 0,
    }
}

fn merge_detected_game(existing: DetectedLocalGame, incoming: DetectedLocalGame) -> DetectedLocalGame {
    let incoming_preferred = (
        incoming.cover_data_url.is_some(),
        source_priority(&incoming.source),
        !incoming.processes.is_empty(),
        incoming.install_dir.is_some(),
    ) > (
        existing.cover_data_url.is_some(),
        source_priority(&existing.source),
        !existing.processes.is_empty(),
        existing.install_dir.is_some(),
    );

    let (mut winner, loser) = if incoming_preferred {
        (incoming, existing)
    } else {
        (existing, incoming)
    };

    if winner.cover_data_url.is_none() {
        winner.cover_data_url = loser.cover_data_url;
    }
    if winner.steam_app_id.is_none() {
        winner.steam_app_id = loser.steam_app_id;
    }
    if winner.install_dir.is_none() {
        winner.install_dir = loser.install_dir;
    }
    for proc_name in loser.processes {
        if !winner
            .processes
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&proc_name))
        {
            winner.processes.push(proc_name);
        }
    }
    winner
}

/// Enforce the aggregate cover base64 budget (`max_total_bytes`) across sorted games so
/// highest-priority games retain covers first and excess lower-priority games gracefully
/// fall back to `cover_data_url: None` without dropping the game entries.
pub fn apply_aggregate_cover_budget(games: &mut [DetectedLocalGame], max_total_bytes: usize) {
    let mut used = 0usize;
    for game in games.iter_mut() {
        if let Some(ref url) = game.cover_data_url {
            if used.saturating_add(url.len()) <= max_total_bytes {
                used += url.len();
            } else {
                game.cover_data_url = None;
            }
        }
    }
}

/// Deduplicate cleanly by `preset_id` (or `steam_app_id` / normalized name for unmatched games),
/// sort matched presets with covers -> matched presets -> other installed games, cap to
/// `MAX_DETECTED_GAMES`, and enforce `MAX_AGGREGATE_COVER_BYTES`.
pub fn dedup_and_sort_detected_games(games: Vec<DetectedLocalGame>) -> Vec<DetectedLocalGame> {
    let mut by_preset: HashMap<String, DetectedLocalGame> = HashMap::new();
    let mut unmatched: HashMap<String, DetectedLocalGame> = HashMap::new();

    for game in games {
        if let Some(ref pid) = game.preset_id {
            let key = pid.trim().to_ascii_lowercase();
            if let Some(prev) = by_preset.remove(&key) {
                by_preset.insert(key, merge_detected_game(prev, game));
            } else {
                by_preset.insert(key, game);
            }
        } else {
            let key = game
                .steam_app_id
                .as_deref()
                .map(|id| format!("steam:{id}"))
                .unwrap_or_else(|| format!("name:{}", game.name.trim().to_ascii_lowercase()));
            if let Some(prev) = unmatched.remove(&key) {
                unmatched.insert(key, merge_detected_game(prev, game));
            } else {
                unmatched.insert(key, game);
            }
        }
    }

    let mut combined: Vec<DetectedLocalGame> = by_preset
        .into_values()
        .chain(unmatched.into_values())
        .collect();

    combined.sort_by(|a, b| {
        let tier = |g: &DetectedLocalGame| -> u8 {
            match (g.preset_id.is_some(), g.cover_data_url.is_some()) {
                (true, true) => 0,
                (true, false) => 1,
                (false, true) => 2,
                (false, false) => 3,
            }
        };
        tier(a)
            .cmp(&tier(b))
            .then_with(|| match (&a.preset_id, &b.preset_id) {
                (Some(pa), Some(pb)) => preset_rank(pa).cmp(&preset_rank(pb)),
                _ => std::cmp::Ordering::Equal,
            })
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.id.cmp(&b.id))
    });

    combined.truncate(MAX_DETECTED_GAMES);
    apply_aggregate_cover_budget(&mut combined, MAX_AGGREGATE_COVER_BYTES);
    combined
}

// ─── Windows Native Registry & Combined Sync Scan ───────────────────────────

#[cfg(target_os = "windows")]
mod win_scan {
    use super::*;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY,
        REG_SAM_FLAGS, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ, RegCloseKey, RegEnumKeyExW,
        RegGetValueW, RegOpenKeyExW,
    };

    struct RegKeyGuard(HKEY);

    impl Drop for RegKeyGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened via `RegOpenKeyExW` and is owned uniquely.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn open_reg_key_ro(root: HKEY, subkey: &str, sam: REG_SAM_FLAGS) -> Option<RegKeyGuard> {
        let wide = to_wide_nul(subkey);
        let mut hkey: HKEY = std::ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated UTF-16; `hkey` receives an opened read-only handle.
        let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, sam, &mut hkey) };
        if rc == ERROR_SUCCESS && !hkey.is_null() {
            Some(RegKeyGuard(hkey))
        } else {
            None
        }
    }

    fn read_reg_string_bounded(hkey: HKEY, subkey: Option<&str>, value_name: &str) -> Option<String> {
        let sub_wide = subkey.map(to_wide_nul);
        let val_wide = to_wide_nul(value_name);
        let mut buf = vec![0u16; MAX_REG_STRING_WCHARS];
        let mut byte_len: u32 = (buf.len() * std::mem::size_of::<u16>()) as u32;
        // SAFETY: `buf` is valid writable UTF-16 storage bounded by `byte_len`;
        // `RegGetValueW` always NUL-terminates string results on success.
        let rc = unsafe {
            RegGetValueW(
                hkey,
                sub_wide
                    .as_ref()
                    .map_or(std::ptr::null(), |v| v.as_ptr()),
                val_wide.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut byte_len,
            )
        };
        if rc != ERROR_SUCCESS || byte_len < 2 {
            return None;
        }
        let max_units = ((byte_len as usize) / 2).min(buf.len());
        let nul_pos = buf[..max_units]
            .iter()
            .position(|&u| u == 0)
            .unwrap_or(max_units);
        let text = String::from_utf16(&buf[..nul_pos]).ok()?;
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    pub fn resolve_windows_steam_root() -> PathBuf {
        if let Some(path) =
            read_reg_string_bounded(HKEY_CURRENT_USER, Some(r"Software\Valve\Steam"), "SteamPath")
        {
            return PathBuf::from(path);
        }
        if let Some(key) = open_reg_key_ro(
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Valve\Steam",
            KEY_READ | KEY_WOW64_32KEY,
        ) && let Some(path) = read_reg_string_bounded(key.0, None, "InstallPath")
        {
            return PathBuf::from(path);
        }
        PathBuf::from(r"C:\Program Files (x86)\Steam")
    }

    pub fn scan_windows_uninstall_registry() -> Vec<DetectedLocalGame> {
        const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        let views: [(HKEY, REG_SAM_FLAGS); 4] = [
            (HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_64KEY),
            (HKEY_LOCAL_MACHINE, KEY_READ | KEY_WOW64_32KEY),
            (HKEY_CURRENT_USER, KEY_READ | KEY_WOW64_64KEY),
            (HKEY_CURRENT_USER, KEY_READ | KEY_WOW64_32KEY),
        ];

        let mut games = Vec::new();
        let mut seen_presets = HashSet::new();

        for (hive, sam) in views {
            let Some(root_guard) = open_reg_key_ro(hive, UNINSTALL_KEY, sam) else {
                continue;
            };
            let mut name_buf = vec![0u16; 256];
            for idx in 0..MAX_REG_UNINSTALL_SUBKEYS as u32 {
                let mut name_len: u32 = name_buf.len() as u32;
                // SAFETY: `root_guard.0` is an open read-only HKEY; `name_buf` is valid for `name_len` UTF-16 units.
                let rc = unsafe {
                    RegEnumKeyExW(
                        root_guard.0,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if rc == ERROR_NO_MORE_ITEMS {
                    break;
                }
                if rc != ERROR_SUCCESS || name_len == 0 {
                    continue;
                }
                let Ok(subkey_name) = String::from_utf16(&name_buf[..name_len as usize]) else {
                    continue;
                };
                let Some(sub_guard) = open_reg_key_ro(root_guard.0, &subkey_name, sam) else {
                    continue;
                };
                // Read ONLY DisplayName & InstallLocation — NEVER execute UninstallString or command lines.
                let Some(display_name) = read_reg_string_bounded(sub_guard.0, None, "DisplayName")
                else {
                    continue;
                };
                let Some(preset_id) = match_known_preset_by_name(&display_name, None) else {
                    continue;
                };
                if !seen_presets.insert(preset_id.clone()) {
                    continue;
                }
                let install_dir = read_reg_string_bounded(sub_guard.0, None, "InstallLocation");
                if let Some(game) = detected_from_preset(&preset_id, "registry", install_dir) {
                    games.push(game);
                }
                if games.len() >= MAX_SCAN_RESULTS {
                    return games;
                }
            }
        }
        games
    }
}

#[cfg(target_os = "windows")]
fn scan_windows_local_games_sync() -> GameLibraryScanResponse {
    let mut all = Vec::new();

    let steam_root = win_scan::resolve_windows_steam_root();
    all.extend(scan_steam_root_dir(&steam_root));

    all.extend(scan_epic_manifests_dir(Path::new(
        r"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests",
    )));

    all.extend(scan_riot_program_data_dir(Path::new(
        r"C:\ProgramData\Riot Games",
    )));

    all.extend(win_scan::scan_windows_uninstall_registry());

    let games = dedup_and_sort_detected_games(all);
    let librarycache_dir = steam_root.join("appcache").join("librarycache");
    let preset_covers =
        scan_steam_preset_covers(&librarycache_dir, &games, MAX_AGGREGATE_COVER_BYTES);

    GameLibraryScanResponse {
        supported: true,
        os: current_os_name().to_string(),
        games,
        preset_covers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_new_and_legacy_steam_library_folders_vdf() {
        let modern_vdf = r#"
// Steam modern libraryfolders.vdf
"libraryfolders"
{
    "0"
    {
        "path"      "C:\\Program Files (x86)\\Steam"
        "label"     ""
        "apps"
        {
            "730"   "123456"
        }
    }
    "1"
    {
        "path"      "D:\\SteamLibrary"
        "label"     "NVMe"
    }
    "2"
    {
        "path"      "d:\\steamlibrary\\"
    }
}
"#;
        let libs = parse_steam_library_folders_vdf(modern_vdf);
        assert_eq!(
            libs,
            vec![
                PathBuf::from(r"C:\Program Files (x86)\Steam"),
                PathBuf::from(r"D:\SteamLibrary"),
            ]
        );

        let legacy_vdf = r#"
"LibraryFolders"
{
    "TimeNextStatsReport"   "1600000000"
    "ContentStatsID"        "-987654321"
    "1"                     "E:\\OldSteamLib"
    "2"                     "F:\\Games\\Steam"
}
"#;
        let legacy_libs = parse_steam_library_folders_vdf(legacy_vdf);
        assert_eq!(
            legacy_libs,
            vec![
                PathBuf::from(r"E:\OldSteamLib"),
                PathBuf::from(r"F:\Games\Steam"),
            ]
        );

        // Malformed / truncated / UNC paths are skipped safely without panicking
        let bad_vdf = "\"libraryfolders\" { \"0\" { \"path\" \"\\\\\\\\evil-server\\\\share\" } \"1\" { \"path\" \"unterminated";
        assert!(parse_steam_library_folders_vdf(bad_vdf).is_empty());
    }

    #[test]
    fn parses_steam_acf_and_rejects_malformed_or_uninstalled_manifests() {
        let valid_acf = r#"
"AppState"
{
    "appid"         "730"
    "Universe"      "1"
    "name"          "Counter-Strike 2"
    "StateFlags"    "4"
    "installdir"    "Counter-Strike Global Offensive"
    "UserConfig"
    {
        "name"      "should-not-overwrite-top-level"
    }
}
"#;
        let parsed = parse_steam_appmanifest_acf(valid_acf).unwrap();
        assert_eq!(parsed.appid, "730");
        assert_eq!(parsed.name, "Counter-Strike 2");
        assert_eq!(
            parsed.installdir.as_deref(),
            Some("Counter-Strike Global Offensive")
        );
        assert_eq!(steam_appid_to_preset(&parsed.appid), Some("cs2"));

        // Uninstalled manifest (StateFlags = 2, bit 4 not set) rejected
        let uninstalled = r#"
"AppState"
{
    "appid"         "570"
    "name"          "Dota 2"
    "StateFlags"    "2"
    "installdir"    "dota 2 beta"
}
"#;
        assert!(parse_steam_appmanifest_acf(uninstalled).is_none());

        // Steamworks Common Redistributables (228980) rejected
        let redist = r#"
"AppState"
{
    "appid"         "228980"
    "name"          "Steamworks Common Redistributables"
    "StateFlags"    "4"
    "installdir"    "Steamworks Shared"
}
"#;
        assert!(parse_steam_appmanifest_acf(redist).is_none());

        // Path traversal in installdir or non-digit appid rejected
        let traversal = r#"
"AppState"
{
    "appid"         "730"
    "name"          "Evil"
    "StateFlags"    "4"
    "installdir"    "../../Windows"
}
"#;
        assert!(parse_steam_appmanifest_acf(traversal).is_none());

        let bad_appid = r#"
"AppState"
{
    "appid"         "../730"
    "name"          "Evil"
}
"#;
        assert!(parse_steam_appmanifest_acf(bad_appid).is_none());
    }

    #[test]
    fn local_cover_reader_enforces_magic_containment_and_exact_256kib_data_url_bound() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("librarycache");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        // 1. Valid JPEG header
        let jpeg_bytes = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];
        std::fs::write(cache.join("730_header.jpg"), jpeg_bytes).unwrap();
        let url = read_safe_local_cover_data_url(&cache, "730").unwrap();
        assert!(url.starts_with("data:image/jpeg;base64,"));
        assert!(url.len() <= MAX_COVER_DATA_URL_BYTES);

        // 2. Valid PNG in newer `<appid>/header.jpg` subdir (MIME derived from magic bytes, NOT extension!)
        let png_bytes = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00];
        std::fs::create_dir_all(cache.join("570")).unwrap();
        std::fs::write(cache.join("570").join("header.jpg"), png_bytes).unwrap();
        let png_url = read_safe_local_cover_data_url(&cache, "570").unwrap();
        assert!(png_url.starts_with("data:image/png;base64,"));

        // 3. Valid WebP
        let webp_bytes = *b"RIFF\x24\x00\x00\x00WEBPVP8 ";
        std::fs::write(cache.join("578080_library_600x900.jpg"), webp_bytes).unwrap();
        let webp_url = read_safe_local_cover_data_url(&cache, "578080").unwrap();
        assert!(webp_url.starts_with("data:image/webp;base64,"));

        // 4. Non-image fake `.jpg` rejected
        std::fs::write(cache.join("111_header.jpg"), b"<html>not an image</html>").unwrap();
        assert_eq!(read_safe_local_cover_data_url(&cache, "111"), None);

        // 5. Non-digit appid (`../etc`, empty, too long) & UNC/device roots rejected
        assert_eq!(read_safe_local_cover_data_url(&cache, "../outside"), None);
        assert_eq!(read_safe_local_cover_data_url(&cache, ""), None);
        assert_eq!(read_safe_local_cover_data_url(&cache, "1234567890123"), None);
        assert!(is_unsafe_device_or_unc_path(r"\\.\PhysicalDrive0"));
        assert!(is_unsafe_device_or_unc_path(r"\\?\UNC\server\share\cache"));
        assert!(is_unsafe_device_or_unc_path(r"\\server\share\cache"));
        assert_eq!(
            read_safe_local_cover_data_url(Path::new(r"\\?\UNC\server\share"), "730"),
            None
        );

        // 6. Exact 256 KiB complete data-URL boundary check
        let jpeg_prefix_len = "data:image/jpeg;base64,".len();
        let exact_max_raw = max_cover_raw_bytes_for_prefix(jpeg_prefix_len);
        let mut exact_ok = vec![0xABu8; exact_max_raw];
        exact_ok[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        std::fs::write(cache.join("222_header.jpg"), &exact_ok).unwrap();
        let exact_url = read_safe_local_cover_data_url(&cache, "222").unwrap();
        assert!(exact_url.len() <= MAX_COVER_DATA_URL_BYTES);
        assert!(exact_url.len() >= MAX_COVER_DATA_URL_BYTES - 4);

        // One byte over exact_max_raw pushes data URL over 262,144 bytes -> MUST reject!
        let mut one_over = vec![0xABu8; exact_max_raw + 1];
        one_over[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        std::fs::write(cache.join("223_header.jpg"), &one_over).unwrap();
        assert_eq!(read_safe_local_cover_data_url(&cache, "223"), None);

        // 7. Symlink escape outside `librarycache` MUST be rejected
        #[cfg(unix)]
        {
            let secret_img = outside.join("secret.jpg");
            std::fs::write(&secret_img, jpeg_bytes).unwrap();
            std::os::unix::fs::symlink(&secret_img, cache.join("999_header.jpg")).unwrap();
            assert_eq!(read_safe_local_cover_data_url(&cache, "999"), None);

            // Symlinked `<appid>` directory escape also rejected
            std::os::unix::fs::symlink(&outside, cache.join("998")).unwrap();
            std::fs::write(outside.join("header.jpg"), jpeg_bytes).unwrap();
            assert_eq!(read_safe_local_cover_data_url(&cache, "998"), None);
        }

        // 8. NTFS directory junction reparse-point escape MUST be rejected on Windows
        #[cfg(target_os = "windows")]
        {
            std::fs::write(outside.join("header.jpg"), jpeg_bytes).unwrap();
            let junction = cache.join("998");
            let status = std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &junction.to_string_lossy(),
                    &outside.to_string_lossy(),
                ])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if status.is_ok_and(|s| s.success()) {
                assert_eq!(read_safe_local_cover_data_url(&cache, "998"), None);
                let _ = std::fs::remove_dir(&junction);
            }
        }
    }

    #[test]
    fn scans_steam_root_with_multi_library_stale_manifest_skip_and_exe_filter() {
        let tmp = tempfile::tempdir().unwrap();
        let steam_root = tmp.path().join("Steam");
        let second_lib = tmp.path().join("SteamLibrary2");

        std::fs::create_dir_all(steam_root.join("steamapps/common/Counter-Strike Global Offensive"))
            .unwrap();
        std::fs::create_dir_all(steam_root.join("appcache/librarycache")).unwrap();
        std::fs::create_dir_all(second_lib.join("steamapps/common/Hades/x64")).unwrap();

        let vdf = format!(
            r#"
"libraryfolders"
{{
    "0" {{ "path" "{}" }}
    "1" {{ "path" "{}" }}
}}
"#,
            steam_root.to_string_lossy().replace('\\', "\\\\"),
            second_lib.to_string_lossy().replace('\\', "\\\\")
        );
        std::fs::write(steam_root.join("steamapps/libraryfolders.vdf"), vdf).unwrap();

        // Installed preset game (CS2) with valid local cover
        std::fs::write(
            steam_root.join("steamapps/appmanifest_730.acf"),
            r#""AppState" { "appid" "730" "name" "Counter-Strike 2" "StateFlags" "4" "installdir" "Counter-Strike Global Offensive" }"#,
        )
        .unwrap();
        std::fs::write(
            steam_root.join("appcache/librarycache/730_header.jpg"),
            [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10],
        )
        .unwrap();

        // Stale manifest whose installdir was deleted -> MUST be skipped
        std::fs::write(
            steam_root.join("steamapps/appmanifest_570.acf"),
            r#""AppState" { "appid" "570" "name" "Dota 2" "StateFlags" "4" "installdir" "deleted-dota-dir" }"#,
        )
        .unwrap();

        // Unmatched game in second library with good exe + excluded helper exes
        std::fs::write(
            second_lib.join("steamapps/appmanifest_1145360.acf"),
            r#""AppState" { "appid" "1145360" "name" "Hades" "StateFlags" "4" "installdir" "Hades" }"#,
        )
        .unwrap();
        let hades_dir = second_lib.join("steamapps/common/Hades");
        std::fs::write(hades_dir.join("unins000.exe"), b"MZ").unwrap();
        std::fs::write(hades_dir.join("vc_redist.x64.exe"), b"MZ").unwrap();
        std::fs::write(hades_dir.join("CrashReportClient.exe"), b"MZ").unwrap();
        std::fs::write(hades_dir.join("EasyAntiCheat_EOS_Setup.exe"), b"MZ").unwrap();
        std::fs::write(hades_dir.join("DXSETUP.exe"), b"MZ").unwrap();
        std::fs::write(hades_dir.join("x64/Hades.exe"), b"MZ").unwrap();

        let scanned = dedup_and_sort_detected_games(scan_steam_root_dir(&steam_root));
        assert_eq!(scanned.len(), 2);

        // Matched preset with cover sorted first
        assert_eq!(scanned[0].id, "cs2");
        assert_eq!(scanned[0].preset_id.as_deref(), Some("cs2"));
        assert!(scanned[0].cover_data_url.is_some());
        assert!(scanned[0].processes.contains(&"cs2.exe".to_string()));

        // Unmatched Steam game keeps ONLY real game exe, excluding all installer/crash helpers
        assert_eq!(scanned[1].id, "steam:1145360");
        assert_eq!(scanned[1].preset_id, None);
        assert_eq!(scanned[1].processes, vec!["Hades.exe".to_string()]);
    }

    #[test]
    fn parses_epic_manifest_and_riot_partial_installs_without_false_inferences() {
        // Epic matched + unmatched + incomplete skipped
        let epic_gta = r#"{
            "bIsIncompleteInstall": false,
            "DisplayName": "Grand Theft Auto V",
            "InstallLocation": "C:\\Program Files\\Epic Games\\GTAV",
            "LaunchExecutable": "PlayGTAV.exe",
            "AppName": "9d2d0eb64d5c44529cece33fe2a46482"
        }"#;
        let g1 = parse_epic_manifest_item(epic_gta).unwrap();
        assert_eq!(g1.preset_id.as_deref(), Some("gta_online"));
        assert_eq!(g1.source, "epic");
        assert!(g1.processes.contains(&"GTA5.exe".to_string()));

        let epic_rl = r#"{
            "bIsIncompleteInstall": false,
            "DisplayName": "Rocket League",
            "InstallLocation": "C:\\Program Files\\Epic Games\\rocketleague",
            "LaunchExecutable": "Binaries\\Win64\\RocketLeague.exe",
            "AppName": "Sugar"
        }"#;
        let g2 = parse_epic_manifest_item(epic_rl).unwrap();
        assert_eq!(g2.preset_id, None);
        assert_eq!(g2.id, "epic:sugar");
        assert_eq!(g2.processes, vec!["RocketLeague.exe".to_string()]);

        let epic_incomplete = r#"{ "bIsIncompleteInstall": true, "DisplayName": "Fortnite" }"#;
        assert!(parse_epic_manifest_item(epic_incomplete).is_none());

        // Riot: launcher-only JSON MUST return 0 games (never infer Valorant + LoL!)
        let riot_launcher_only = r#"{
            "associated_client": {},
            "rc_default": "C:/Riot Games/Riot Client/RiotClientServices.exe",
            "rc_live": "C:/Riot Games/Riot Client/RiotClientServices.exe"
        }"#;
        assert!(parse_riot_installs_json(riot_launcher_only).is_empty());

        // Riot: Valorant-only install emits ONLY valorant, NOT lol
        let tmp = tempfile::tempdir().unwrap();
        let riot_dir = tmp.path().join("Riot Games");
        let val_install = tmp.path().join("VALORANT/live");
        std::fs::create_dir_all(&riot_dir).unwrap();
        std::fs::create_dir_all(&val_install).unwrap();

        let riot_partial = serde_json::json!({
            "associated_client": {
                val_install.to_string_lossy().to_string(): "C:/Riot Games/Riot Client/RiotClientServices.exe",
                tmp.path().join("League of Legends/deleted").to_string_lossy().to_string(): "C:/Riot Games/Riot Client/RiotClientServices.exe"
            },
            "rc_live": "C:/Riot Games/Riot Client/RiotClientServices.exe"
        });
        std::fs::write(
            riot_dir.join("RiotClientInstalls.json"),
            serde_json::to_string(&riot_partial).unwrap(),
        )
        .unwrap();

        let riot_games = scan_riot_program_data_dir(&riot_dir);
        assert_eq!(riot_games.len(), 1);
        assert_eq!(riot_games[0].preset_id.as_deref(), Some("valorant"));
        assert_eq!(riot_games[0].source, "riot");

        // Riot Metadata YAML fallback detects LoL when product_settings.yaml points to an existing dir
        let lol_install = tmp.path().join("League of Legends");
        std::fs::create_dir_all(&lol_install).unwrap();
        let lol_meta_dir = riot_dir.join("Metadata/league_of_legends.live");
        std::fs::create_dir_all(&lol_meta_dir).unwrap();
        std::fs::write(
            lol_meta_dir.join("league_of_legends.live.product_settings.yaml"),
            format!(
                "product_install_full_path: \"{}\"\n",
                lol_install.to_string_lossy()
            ),
        )
        .unwrap();
        let riot_both = scan_riot_program_data_dir(&riot_dir);
        assert_eq!(riot_both.len(), 2);
        assert!(riot_both.iter().any(|g| g.preset_id.as_deref() == Some("valorant")));
        assert!(riot_both.iter().any(|g| g.preset_id.as_deref() == Some("lol")));

        // Registry matcher strictly ignores unrelated Windows apps
        assert_eq!(match_known_preset_by_name("Google Chrome", None), None);
        assert_eq!(match_known_preset_by_name("Visual Studio Code", None), None);
        assert_eq!(match_known_preset_by_name("Epic Online Services", None), None);
        assert_eq!(
            match_known_preset_by_name("Steamworks Common Redistributables", None),
            None
        );
        assert_eq!(match_known_preset_by_name("Battle.net", None).as_deref(), Some("battlenet"));
        assert_eq!(
            match_known_preset_by_name("Escape from Tarkov", None).as_deref(),
            Some("tarkov")
        );
        assert_eq!(
            match_known_preset_by_name("Minecraft Launcher", None).as_deref(),
            Some("minecraft")
        );
    }

    #[test]
    fn dedup_sort_and_aggregate_cover_budget_keep_highest_priority_covers() {
        let big_cover = format!("data:image/jpeg;base64,{}", "A".repeat(200_000));
        let mut games = Vec::new();

        // Duplicate `cs2` from registry (no cover) and steam (with cover) -> must merge to 1 entry with cover!
        games.push(DetectedLocalGame {
            id: "cs2".into(),
            preset_id: Some("cs2".into()),
            name: "Counter-Strike 2".into(),
            source: "registry".into(),
            steam_app_id: None,
            install_dir: None,
            processes: vec!["cs2.exe".into()],
            cover_data_url: None,
        });
        games.push(DetectedLocalGame {
            id: "cs2".into(),
            preset_id: Some("cs2".into()),
            name: "Counter-Strike 2".into(),
            source: "steam".into(),
            steam_app_id: Some("730".into()),
            install_dir: Some("C:\\Steam\\cs2".into()),
            processes: vec!["cs2.exe".into(), "cs2".into()],
            cover_data_url: Some(big_cover.clone()),
        });

        // Add 24 unmatched games each with a ~200 KiB cover (> 4 MiB total)
        for i in 0..24 {
            games.push(DetectedLocalGame {
                id: format!("steam:{}", 10000 + i),
                preset_id: None,
                name: format!("Indie Game {i:02}"),
                source: "steam".into(),
                steam_app_id: Some(format!("{}", 10000 + i)),
                install_dir: None,
                processes: vec![format!("game{i}.exe")],
                cover_data_url: Some(big_cover.clone()),
            });
        }

        let res = dedup_and_sort_detected_games(games);
        // 1 deduped cs2 + 24 unmatched = 25 games total (none dropped by cover cap)
        assert_eq!(res.len(), 25);
        assert_eq!(res[0].id, "cs2");
        assert_eq!(res[0].source, "steam");
        assert!(res[0].cover_data_url.is_some());

        let total_cover_bytes: usize = res
            .iter()
            .filter_map(|g| g.cover_data_url.as_ref().map(String::len))
            .sum();
        assert!(total_cover_bytes <= MAX_AGGREGATE_COVER_BYTES);
        // Lower-priority tail games had their cover stripped to stay within MAX_AGGREGATE_COVER_BYTES
        assert!(res.last().unwrap().cover_data_url.is_none());
    }

    #[test]
    fn local_cover_reader_scans_modern_steam_hashed_subdirs_and_enforces_security() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("librarycache");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let jpeg_header = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'H', b'D', b'R', b'1'];
        let png_capsule = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0xCA, 0xFE];
        let webp_header = *b"RIFF\x24\x00\x00\x00WEBPVP8 ";

        // 1. Modern Steam Dota 2 layout: portrait capsule in one 40-hex subdir,
        //    landscape `library_header.jpg` in another 40-hex subdir -> MUST pick landscape header!
        let dota_capsule_dir = cache
            .join("570")
            .join("3840dc9a0398f9e8224be14d7c320bb53e22d169");
        let dota_header_dir = cache
            .join("570")
            .join("af9f249ce0b6e7a0ed003285290c69b8b7ae1c16");
        std::fs::create_dir_all(&dota_capsule_dir).unwrap();
        std::fs::create_dir_all(&dota_header_dir).unwrap();
        std::fs::write(dota_capsule_dir.join("library_capsule.jpg"), png_capsule).unwrap();
        std::fs::write(dota_header_dir.join("library_header.jpg"), jpeg_header).unwrap();

        let dota_url = read_safe_local_cover_data_url(&cache, "570").unwrap();
        assert!(
            dota_url.starts_with("data:image/jpeg;base64,"),
            "should prefer landscape library_header.jpg over portrait library_capsule.jpg"
        );

        // 2. Modern Steam CS2 layout: `<appid>/<40-hex>/header.jpg`
        let cs2_dir = cache
            .join("730")
            .join("162664aa5da85f418105350c5d67ca565f6c3713");
        std::fs::create_dir_all(&cs2_dir).unwrap();
        std::fs::write(cs2_dir.join("header.jpg"), webp_header).unwrap();
        let cs2_url = read_safe_local_cover_data_url(&cache, "730").unwrap();
        assert!(cs2_url.starts_with("data:image/webp;base64,"));

        // 3. Oversized `library_header.jpg` (> 256 KiB data URL) cleanly falls back to `header.jpg`
        let over_dir = cache
            .join("578080")
            .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        std::fs::create_dir_all(&over_dir).unwrap();
        let mut oversized = vec![0xABu8; MAX_COVER_DATA_URL_BYTES];
        oversized[0..3].copy_from_slice(&[0xFF, 0xD8, 0xFF]);
        std::fs::write(over_dir.join("library_header.jpg"), &oversized).unwrap();
        std::fs::write(over_dir.join("header.jpg"), jpeg_header).unwrap();
        let pubg_url = read_safe_local_cover_data_url(&cache, "578080").unwrap();
        assert!(pubg_url.starts_with("data:image/jpeg;base64,"));
        assert!(pubg_url.len() <= MAX_COVER_DATA_URL_BYTES);

        // 4. Blur / SVG-only hashed subdirs MUST be ignored (returns None)
        let blur_dir = cache
            .join("444")
            .join("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        std::fs::create_dir_all(&blur_dir).unwrap();
        std::fs::write(blur_dir.join("library_hero_blur.jpg"), jpeg_header).unwrap();
        std::fs::write(blur_dir.join("logo.svg"), b"<svg xmlns='http://www.w3.org/2000/svg'/>").unwrap();
        assert_eq!(read_safe_local_cover_data_url(&cache, "444"), None);

        // 5. Symlinked hashed subdir OR symlinked image inside hashed subdir MUST be rejected
        #[cfg(unix)]
        {
            std::fs::write(outside.join("library_header.jpg"), jpeg_header).unwrap();
            std::fs::create_dir_all(cache.join("888")).unwrap();
            std::os::unix::fs::symlink(
                &outside,
                cache
                    .join("888")
                    .join("cccccccccccccccccccccccccccccccccccccccc"),
            )
            .unwrap();
            assert_eq!(read_safe_local_cover_data_url(&cache, "888"), None);

            let safe_sub = cache
                .join("889")
                .join("dddddddddddddddddddddddddddddddddddddddd");
            std::fs::create_dir_all(&safe_sub).unwrap();
            std::os::unix::fs::symlink(
                outside.join("library_header.jpg"),
                safe_sub.join("library_header.jpg"),
            )
            .unwrap();
            assert_eq!(read_safe_local_cover_data_url(&cache, "889"), None);
        }
    }

    #[test]
    fn scans_steam_preset_covers_for_uninstalled_curated_presets_within_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path().join("librarycache");
        let jpeg_bytes = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F'];

        // CS2 (already covered in installed games) + Dota 2 & GTA Online (uninstalled, hashed cache)
        let cs2_sub = cache
            .join("730")
            .join("162664aa5da85f418105350c5d67ca565f6c3713");
        let dota_sub = cache
            .join("570")
            .join("af9f249ce0b6e7a0ed003285290c69b8b7ae1c16");
        let gta_sub = cache
            .join("3240220")
            .join("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
        std::fs::create_dir_all(&cs2_sub).unwrap();
        std::fs::create_dir_all(&dota_sub).unwrap();
        std::fs::create_dir_all(&gta_sub).unwrap();
        std::fs::write(cs2_sub.join("header.jpg"), jpeg_bytes).unwrap();
        std::fs::write(dota_sub.join("library_header.jpg"), jpeg_bytes).unwrap();
        std::fs::write(gta_sub.join("header.jpg"), jpeg_bytes).unwrap();

        let existing_games = vec![DetectedLocalGame {
            id: "cs2".into(),
            preset_id: Some("cs2".into()),
            name: "Counter-Strike 2".into(),
            source: "steam".into(),
            steam_app_id: Some("730".into()),
            install_dir: None,
            processes: vec!["cs2.exe".into()],
            cover_data_url: Some("data:image/jpeg;base64,/9j/4AAQ".into()),
        }];

        let covers = scan_steam_preset_covers(&cache, &existing_games, MAX_AGGREGATE_COVER_BYTES);
        assert!(!covers.contains_key("cs2"), "already covered in games");
        assert!(covers.get("dota2").is_some_and(|u| u.starts_with("data:image/jpeg;base64,")));
        assert!(covers.get("gta_online").is_some_and(|u| u.starts_with("data:image/jpeg;base64,")));

        // Tight budget caps preset_covers strictly
        let tight = scan_steam_preset_covers(&cache, &existing_games, 40);
        assert!(tight.is_empty());
    }

    #[tokio::test]
    async fn scan_local_games_enforces_platform_contract_and_size_invariants() {
        let resp = scan_local_games().await;
        assert_eq!(resp.os, current_os_name());
        #[cfg(not(target_os = "windows"))]
        {
            assert!(!resp.supported);
            assert!(resp.games.is_empty());
            assert!(resp.preset_covers.is_empty());
        }
        #[cfg(target_os = "windows")]
        {
            assert!(resp.supported);
            assert!(resp.games.len() <= MAX_DETECTED_GAMES);
            let mut total_cover_bytes = 0usize;
            for g in &resp.games {
                assert!(!g.id.is_empty());
                assert!(!g.name.is_empty());
                if let Some(ref url) = g.cover_data_url {
                    assert!(
                        url.starts_with("data:image/jpeg;base64,")
                            || url.starts_with("data:image/png;base64,")
                            || url.starts_with("data:image/webp;base64,")
                    );
                    assert!(url.len() <= MAX_COVER_DATA_URL_BYTES);
                    total_cover_bytes += url.len();
                }
            }
            for url in resp.preset_covers.values() {
                assert!(
                    url.starts_with("data:image/jpeg;base64,")
                        || url.starts_with("data:image/png;base64,")
                        || url.starts_with("data:image/webp;base64,")
                );
                assert!(url.len() <= MAX_COVER_DATA_URL_BYTES);
                total_cover_bytes += url.len();
            }
            assert!(total_cover_bytes <= MAX_AGGREGATE_COVER_BYTES);
        }
    }
}
