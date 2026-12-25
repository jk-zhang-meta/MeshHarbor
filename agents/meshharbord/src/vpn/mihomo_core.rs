// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Managed custom Mihomo core (`Edition: itachi-tls-fallback`) downloader,
//! Ed25519 PGP signature verifier, gzip unpacker, and local cache manager.

use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Maximum accepted uncompressed Mihomo binary size (128 MiB decompression-bomb cap).
const MAX_MIHOMO_BINARY_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum accepted compressed `.gz` download size (64 MiB).
const MAX_MIHOMO_COMPRESSED_BYTES: usize = 64 * 1024 * 1024;
/// Maximum accepted GeoIP.dat / GeoSite.dat download size (64 MiB).
const MAX_GEODATA_BYTES: usize = 64 * 1024 * 1024;
/// Default GeoIP/GeoSite URLs mirrored on `itachi.fans`.
pub const DEFAULT_GEOIP_URL: &str = "https://www.itachi.fans/rules/geoip.dat";
pub const DEFAULT_GEOSITE_URL: &str = "https://www.itachi.fans/rules/geosite.dat";

/// Truthful outcome of refreshing local `GeoIP.dat` and `GeoSite.dat` files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeodataRefreshOutcome {
    /// At least one geodata file was downloaded and atomically updated on disk.
    Updated,
    /// Both geodata files are already present and match the current remote content.
    AlreadyCurrent,
    /// Download or validation failed for one or more geodata files.
    Failed(String),
}

/// One platform artifact entry inside `/api/vpn/core/manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MihomoCoreArtifact {
    pub filename: String,
    pub sig_filename: String,
    pub binary_sha256: String,
    pub compressed_sha256: String,
    #[serde(default)]
    pub binary_size_bytes: u64,
    #[serde(default)]
    pub compressed_size_bytes: u64,
}

/// Signed core release manifest served by `GET /api/vpn/core/manifest`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MihomoCoreManifest {
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub engine: String,
    #[serde(default)]
    pub edition: String,
    pub version: String,
    #[serde(default)]
    pub git_commit: Option<String>,
    #[serde(default)]
    pub artifacts: HashMap<String, MihomoCoreArtifact>,
}

/// Persisted metadata for the locally verified Mihomo core binary (`core-meta.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstalledCoreMeta {
    pub engine: String,
    pub edition: String,
    pub version: String,
    pub platform: String,
    pub binary_filename: String,
    pub binary_sha256: String,
}

impl InstalledCoreMeta {
    pub fn display_version(&self) -> String {
        let ver = self.version.trim();
        let ed = self.edition.trim();
        if ed.is_empty() {
            ver.to_string()
        } else {
            format!("{ver} ({ed})")
        }
    }
}

/// Verified locally installed Mihomo binary + working home directory.
#[derive(Debug, Clone)]
pub struct InstalledMihomoCore {
    pub binary_path: PathBuf,
    pub home_dir: PathBuf,
    pub meta: InstalledCoreMeta,
}

impl InstalledMihomoCore {
    /// Download and atomically update `GeoIP.dat` and `GeoSite.dat` in `self.home_dir`.
    pub async fn refresh_geodata_files(&self, force_download: bool) -> Result<GeodataRefreshOutcome> {
        refresh_geodata_files_in_dir(&self.home_dir, force_download).await
    }
}

/// Resolve the release artifact platform token for the current host OS + architecture.
pub fn platform_token() -> Result<&'static str> {
    platform_token_for(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn platform_token_for(os: &str, arch: &str) -> Result<&'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("linux-amd64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("macos", "aarch64") => Ok("darwin-arm64"),
        ("windows", "x86_64") => Ok("windows-amd64"),
        _ => bail!("managed Mihomo core is not published for platform {os}/{arch}"),
    }
}

pub fn cores_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("cores")
}

pub fn mihomo_home_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("mihomo-home")
}

pub fn core_meta_path(data_dir: &Path) -> PathBuf {
    cores_dir(data_dir).join("core-meta.json")
}

fn sanitize_version_for_filename(version: &str) -> String {
    let mut out = String::with_capacity(version.len());
    for ch in version.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn binary_filename_for_version(version: &str, os: &str) -> String {
    let safe_ver = sanitize_version_for_filename(version);
    if os == "windows" {
        format!("mihomo-itachi-{safe_ver}.exe")
    } else {
        format!("mihomo-itachi-{safe_ver}")
    }
}

fn is_safe_single_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && !name.chars().any(char::is_control)
}

pub fn sha256_bytes_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub fn sha256_file_hex(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)
        .with_context(|| format!("open {} for sha256", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f
            .read(&mut buf)
            .with_context(|| format!("read {} for sha256", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verify detached Ed25519 PGP signature over `manifest.json` bytes and parse the manifest.
pub fn verify_and_parse_manifest(
    manifest_bytes: &[u8],
    manifest_asc: &str,
) -> Result<MihomoCoreManifest> {
    crate::pgp_verify::verify_release_artifact(manifest_bytes, manifest_asc)
        .context("Mihomo core manifest.json failed PGP signature verification")?;
    let manifest: MihomoCoreManifest =
        serde_json::from_slice(manifest_bytes).context("parse Mihomo core manifest.json")?;
    if manifest.version.trim().is_empty() {
        bail!("Mihomo core manifest missing version");
    }
    if manifest.artifacts.is_empty() {
        bail!("Mihomo core manifest contains no platform artifacts");
    }
    Ok(manifest)
}

/// Verify detached PGP signature + compressed SHA-256, gunzip to a temp file, verify
/// uncompressed SHA-256, apply Unix `0755`, and atomically rename to `dest_path`.
pub fn verify_and_extract_artifact(
    gz_bytes: &[u8],
    sig_asc: &str,
    artifact: &MihomoCoreArtifact,
    dest_path: &Path,
) -> Result<()> {
    if gz_bytes.len() > MAX_MIHOMO_COMPRESSED_BYTES {
        bail!(
            "Mihomo core compressed archive ({} bytes) exceeds limit ({MAX_MIHOMO_COMPRESSED_BYTES} bytes)",
            gz_bytes.len()
        );
    }
    crate::pgp_verify::verify_release_artifact(gz_bytes, sig_asc).with_context(|| {
        format!(
            "Mihomo core artifact {} failed PGP signature verification",
            artifact.filename
        )
    })?;

    let actual_gz_sha = sha256_bytes_hex(gz_bytes);
    if !actual_gz_sha.eq_ignore_ascii_case(artifact.compressed_sha256.trim()) {
        bail!(
            "Mihomo core compressed SHA-256 mismatch for {}: expected {}, got {}",
            artifact.filename,
            artifact.compressed_sha256,
            actual_gz_sha
        );
    }

    let parent = dest_path
        .parent()
        .ok_or_else(|| anyhow!("dest_path {} has no parent directory", dest_path.display()))?;
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create cores dir {}", parent.display()))?;

    let tmp_name = format!(
        ".{}.tmp-{}",
        dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("mihomo"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);

    let extract_res = (|| -> Result<String> {
        let mut decoder = GzDecoder::new(gz_bytes);
        let mut out_file = std::fs::File::create(&tmp_path)
            .with_context(|| format!("create temp binary {}", tmp_path.display()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total_written: u64 = 0;

        loop {
            let n = decoder
                .read(&mut buf)
                .with_context(|| format!("gunzip {}", artifact.filename))?;
            if n == 0 {
                break;
            }
            total_written = total_written.saturating_add(n as u64);
            if total_written > MAX_MIHOMO_BINARY_BYTES {
                bail!(
                    "Mihomo core decompressed binary exceeds maximum safe size ({MAX_MIHOMO_BINARY_BYTES} bytes)"
                );
            }
            std::io::Write::write_all(&mut out_file, &buf[..n])
                .with_context(|| format!("write temp binary {}", tmp_path.display()))?;
            hasher.update(&buf[..n]);
        }
        std::io::Write::flush(&mut out_file)?;
        drop(out_file);

        let actual_bin_sha = hex::encode(hasher.finalize());
        if !actual_bin_sha.eq_ignore_ascii_case(artifact.binary_sha256.trim()) {
            bail!(
                "Mihomo core binary SHA-256 mismatch for {}: expected {}, got {}",
                artifact.filename,
                artifact.binary_sha256,
                actual_bin_sha
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&tmp_path)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&tmp_path, perms)?;
        }

        Ok(actual_bin_sha)
    })();

    if let Err(e) = extract_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, dest_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "atomic rename {} -> {}",
                tmp_path.display(),
                dest_path.display()
            )
        });
    }

    Ok(())
}

/// Fast local check for an already verified Mihomo core on disk (ZERO network calls).
pub fn inspect_cached_core(data_dir: &Path) -> Option<InstalledMihomoCore> {
    let meta_file = core_meta_path(data_dir);
    let raw = std::fs::read_to_string(&meta_file).ok()?;
    let meta: InstalledCoreMeta = serde_json::from_str(&raw).ok()?;
    if !is_safe_single_filename(&meta.binary_filename) {
        return None;
    }
    let bin_path = cores_dir(data_dir).join(&meta.binary_filename);
    if !bin_path.is_file() {
        return None;
    }
    let actual_sha = sha256_file_hex(&bin_path).ok()?;
    if !actual_sha.eq_ignore_ascii_case(meta.binary_sha256.trim()) {
        tracing::warn!(
            path = %bin_path.display(),
            expected = %meta.binary_sha256,
            actual = %actual_sha,
            "vpn-core: cached Mihomo binary SHA-256 mismatch; invalidating cache"
        );
        return None;
    }
    Some(InstalledMihomoCore {
        binary_path: bin_path,
        home_dir: mihomo_home_dir(data_dir),
        meta,
    })
}

fn write_core_meta_atomic(data_dir: &Path, meta: &InstalledCoreMeta) -> Result<()> {
    let dir = cores_dir(data_dir);
    std::fs::create_dir_all(&dir)?;
    let dest = core_meta_path(data_dir);
    let tmp = dir.join(format!(".core-meta.json.tmp-{}", std::process::id()));
    let bytes = serde_json::to_vec_pretty(meta)?;
    std::fs::write(&tmp, bytes)?;
    if let Err(e) = std::fs::rename(&tmp, &dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.into());
    }
    Ok(())
}

fn prune_old_core_binaries(data_dir: &Path, keep_filename: &str) {
    let dir = cores_dir(data_dir);
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == keep_filename || name_str == "core-meta.json" {
            continue;
        }
        if name_str.starts_with("mihomo-itachi-") {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Ensure the custom server-hosted Mihomo core binary (`Edition: itachi-tls-fallback`)
/// is present and cryptographically verified on disk.
///
/// - On a warm cache (`!force_sync`) where `core-meta.json` and binary SHA-256 match,
///   returns immediately with **0 network calls**.
/// - Otherwise fetches `manifest.json` + `manifest.json.asc`, PGP-verifies the manifest,
///   fetches the platform `.gz` + `.asc`, PGP-verifies + SHA-256-verifies + gunzips into
///   `<data_dir>/cores/mihomo-itachi-<version>[.exe]`, and best-effort pre-fetches
///   `GeoIP.dat` & `GeoSite.dat` into `<data_dir>/mihomo-home/`.
pub async fn ensure_mihomo_core(
    server_base_url: &str,
    data_dir: &Path,
    force_sync: bool,
) -> Result<InstalledMihomoCore> {
    if !force_sync {
        if let Some(installed) = inspect_cached_core(data_dir) {
            let _ = std::fs::create_dir_all(&installed.home_dir);
            return Ok(installed);
        }
    }

    let platform = platform_token()?;
    let base = server_base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        bail!("cannot download Mihomo core: server_url is empty");
    }

    let http = meshharbor_node_core::http_client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(60))
        .build()
        .context("build HTTP client for Mihomo core download")?;

    let manifest_url = format!("{base}/api/vpn/core/manifest");
    let manifest_sig_url = format!("{base}/api/vpn/core/artifacts/manifest.json.asc");

    let manifest_resp = http
        .get(&manifest_url)
        .send()
        .await
        .with_context(|| format!("fetch Mihomo manifest {manifest_url}"))?;
    if !manifest_resp.status().is_success() {
        bail!(
            "Mihomo manifest request {manifest_url} returned HTTP {}",
            manifest_resp.status()
        );
    }
    let manifest_bytes = manifest_resp
        .bytes()
        .await
        .context("read Mihomo manifest body")?;

    let sig_resp = http
        .get(&manifest_sig_url)
        .send()
        .await
        .with_context(|| format!("fetch Mihomo manifest signature {manifest_sig_url}"))?;
    if !sig_resp.status().is_success() {
        bail!(
            "Mihomo manifest signature {manifest_sig_url} returned HTTP {}",
            sig_resp.status()
        );
    }
    let manifest_asc = sig_resp
        .text()
        .await
        .context("read Mihomo manifest signature body")?;

    let manifest = verify_and_parse_manifest(&manifest_bytes, &manifest_asc)?;
    let artifact = manifest
        .artifacts
        .get(platform)
        .ok_or_else(|| anyhow!("Mihomo manifest has no artifact for platform '{platform}'"))?;
    if !is_safe_single_filename(&artifact.filename)
        || !is_safe_single_filename(&artifact.sig_filename)
    {
        bail!("Mihomo manifest contains unsafe artifact filename");
    }

    let bin_filename = binary_filename_for_version(&manifest.version, std::env::consts::OS);
    let dest_path = cores_dir(data_dir).join(&bin_filename);
    let home_dir = mihomo_home_dir(data_dir);
    std::fs::create_dir_all(&home_dir)
        .with_context(|| format!("create mihomo home dir {}", home_dir.display()))?;

    let already_matches = dest_path.is_file()
        && sha256_file_hex(&dest_path)
            .ok()
            .is_some_and(|sha| sha.eq_ignore_ascii_case(artifact.binary_sha256.trim()));

    if !already_matches {
        let art_url = format!("{base}/api/vpn/core/artifacts/{}", artifact.filename);
        let art_sig_url = format!("{base}/api/vpn/core/artifacts/{}", artifact.sig_filename);

        let art_resp = http
            .get(&art_url)
            .send()
            .await
            .with_context(|| format!("download Mihomo core {art_url}"))?;
        if !art_resp.status().is_success() {
            bail!(
                "Mihomo core download {art_url} returned HTTP {}",
                art_resp.status()
            );
        }
        let gz_bytes = art_resp
            .bytes()
            .await
            .context("read Mihomo core archive body")?;

        let art_sig_resp = http
            .get(&art_sig_url)
            .send()
            .await
            .with_context(|| format!("download Mihomo core signature {art_sig_url}"))?;
        if !art_sig_resp.status().is_success() {
            bail!(
                "Mihomo core signature download {art_sig_url} returned HTTP {}",
                art_sig_resp.status()
            );
        }
        let art_sig_asc = art_sig_resp
            .text()
            .await
            .context("read Mihomo core signature body")?;

        let dest_clone = dest_path.clone();
        let artifact_clone = artifact.clone();
        tokio::task::spawn_blocking(move || {
            verify_and_extract_artifact(&gz_bytes, &art_sig_asc, &artifact_clone, &dest_clone)
        })
        .await
        .context("join Mihomo extraction task")??;
    }

    let meta = InstalledCoreMeta {
        engine: if manifest.engine.trim().is_empty() {
            "mihomo-itachi".to_string()
        } else {
            manifest.engine.clone()
        },
        edition: if manifest.edition.trim().is_empty() {
            "itachi-tls-fallback".to_string()
        } else {
            manifest.edition.clone()
        },
        version: manifest.version.clone(),
        platform: platform.to_string(),
        binary_filename: bin_filename.clone(),
        binary_sha256: artifact.binary_sha256.clone(),
    };
    write_core_meta_atomic(data_dir, &meta)?;
    prune_old_core_binaries(data_dir, &bin_filename);

    // Best-effort pre-fetch of GeoIP.dat / GeoSite.dat (non-fatal if offline).
    prefetch_geodata_best_effort(&home_dir).await;

    Ok(InstalledMihomoCore {
        binary_path: dest_path,
        home_dir,
        meta,
    })
}

/// Download and atomically install/update `GeoIP.dat` and `GeoSite.dat` inside `home_dir`
/// with HTTP status, size, and non-HTML validation. Never silently claims `Updated` when
/// files were skipped, unchanged, or failed.
pub async fn refresh_geodata_files_in_dir(
    home_dir: &Path,
    force_download: bool,
) -> Result<GeodataRefreshOutcome> {
    refresh_geodata_files_with_urls(
        home_dir,
        force_download,
        &[
            ("GeoIP.dat", DEFAULT_GEOIP_URL),
            ("GeoSite.dat", DEFAULT_GEOSITE_URL),
        ],
    )
    .await
}

async fn refresh_geodata_files_with_urls(
    home_dir: &Path,
    force_download: bool,
    pairs: &[(&str, &str)],
) -> Result<GeodataRefreshOutcome> {
    std::fs::create_dir_all(home_dir)
        .with_context(|| format!("create mihomo home dir {}", home_dir.display()))?;

    let targets: Vec<(&str, &str)> = if force_download {
        pairs.to_vec()
    } else {
        pairs
            .iter()
            .copied()
            .filter(|(file, _)| {
                let p = home_dir.join(file);
                !p.is_file() || std::fs::metadata(&p).map(|m| m.len() == 0).unwrap_or(true)
            })
            .collect()
    };
    if targets.is_empty() {
        return Ok(GeodataRefreshOutcome::AlreadyCurrent);
    }

    let http = meshharbor_node_core::http_client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(30))
        .build()
        .context("build HTTP client for geodata refresh")?;

    let mut any_updated = false;
    let mut failures: Vec<String> = Vec::new();
    for (filename, url) in targets {
        let dest = home_dir.join(filename);
        let existing_sha = dest.is_file().then(|| sha256_file_hex(&dest).ok()).flatten();
        match http.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Some(cl) = resp.content_length()
                    && cl as usize > MAX_GEODATA_BYTES
                {
                    failures.push(format!(
                        "{filename}: response size {cl} exceeds {MAX_GEODATA_BYTES} byte limit"
                    ));
                    continue;
                }
                match resp.bytes().await {
                    Ok(bytes) => {
                        if bytes.is_empty() {
                            failures.push(format!("{filename}: empty response body"));
                            continue;
                        }
                        if bytes.len() > MAX_GEODATA_BYTES {
                            failures.push(format!(
                                "{filename}: downloaded size {} exceeds {MAX_GEODATA_BYTES} byte limit",
                                bytes.len()
                            ));
                            continue;
                        }
                        let prefix: Vec<u8> = bytes
                            .iter()
                            .copied()
                            .skip_while(|b| b.is_ascii_whitespace())
                            .take(16)
                            .map(|b| b.to_ascii_lowercase())
                            .collect();
                        if prefix.starts_with(b"<!doctype") || prefix.starts_with(b"<html") {
                            failures.push(format!(
                                "{filename}: upstream returned HTML error page instead of binary dat"
                            ));
                            continue;
                        }
                        let new_sha = sha256_bytes_hex(&bytes);
                        if existing_sha
                            .as_deref()
                            .is_some_and(|old| old.eq_ignore_ascii_case(&new_sha))
                        {
                            continue;
                        }
                        let tmp = home_dir.join(format!(".{filename}.tmp-{}", std::process::id()));
                        let write_res = (|| -> std::io::Result<()> {
                            use std::io::Write as _;
                            let mut f = std::fs::File::create(&tmp)?;
                            f.write_all(&bytes)?;
                            f.sync_all()?;
                            std::fs::rename(&tmp, &dest)?;
                            Ok(())
                        })();
                        if let Err(e) = write_res {
                            let _ = std::fs::remove_file(&tmp);
                            failures.push(format!("{filename}: atomic write failed: {e}"));
                        } else {
                            any_updated = true;
                        }
                    }
                    Err(e) => failures.push(format!("{filename}: read body failed: {e}")),
                }
            }
            Ok(resp) => failures.push(format!("{filename}: HTTP {}", resp.status())),
            Err(e) => failures.push(format!("{filename}: request failed: {e}")),
        }
    }

    if !failures.is_empty() {
        return Ok(GeodataRefreshOutcome::Failed(failures.join("; ")));
    }
    if any_updated {
        Ok(GeodataRefreshOutcome::Updated)
    } else {
        Ok(GeodataRefreshOutcome::AlreadyCurrent)
    }
}

async fn prefetch_geodata_best_effort(home_dir: &Path) {
    match refresh_geodata_files_in_dir(home_dir, false).await {
        Ok(GeodataRefreshOutcome::Updated | GeodataRefreshOutcome::AlreadyCurrent) => {}
        Ok(GeodataRefreshOutcome::Failed(reason)) => {
            tracing::debug!(
                reason = %reason,
                "vpn-core: best-effort geodata prefetch skipped; Mihomo will fetch on demand"
            );
        }
        Err(e) => {
            tracing::debug!(
                %e,
                "vpn-core: best-effort geodata prefetch error; Mihomo will fetch on demand"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn platform_token_maps_supported_targets() {
        assert_eq!(platform_token_for("linux", "x86_64").unwrap(), "linux-amd64");
        assert_eq!(platform_token_for("linux", "aarch64").unwrap(), "linux-arm64");
        assert_eq!(platform_token_for("macos", "aarch64").unwrap(), "darwin-arm64");
        assert_eq!(
            platform_token_for("windows", "x86_64").unwrap(),
            "windows-amd64"
        );
        assert!(platform_token_for("freebsd", "riscv64").is_err());
    }

    #[test]
    fn manifest_parsing_and_pgp_rejection_on_tampered_bytes() {
        let sample_manifest = r#"{
            "schema_version": 1,
            "engine": "mihomo-itachi",
            "edition": "itachi-tls-fallback",
            "version": "v1.19.32-agg-v3-discovery-dns",
            "git_commit": "2750a2ef400f3c86862141b8d38e830fc48d888d",
            "artifacts": {
                "linux-amd64": {
                    "filename": "mihomo-itachi-v1.19.32-linux-amd64.gz",
                    "sig_filename": "mihomo-itachi-v1.19.32-linux-amd64.gz.asc",
                    "binary_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "compressed_sha256": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
                    "binary_size_bytes": 41000000,
                    "compressed_size_bytes": 15000000
                }
            }
        }"#;
        let parsed: MihomoCoreManifest = serde_json::from_str(sample_manifest).unwrap();
        assert_eq!(parsed.engine, "mihomo-itachi");
        assert_eq!(parsed.edition, "itachi-tls-fallback");
        assert_eq!(parsed.version, "v1.19.32-agg-v3-discovery-dns");
        assert!(parsed.artifacts.contains_key("linux-amd64"));

        // Unsigned / forged signature MUST be rejected fail-closed!
        assert!(verify_and_parse_manifest(sample_manifest.as_bytes(), "not-a-valid-pgp-sig").is_err());

        // If the real signed release bundle is staged locally, verify BOTH real signature acceptance
        // AND immediate rejection when even a single byte of manifest.json is tampered!
        let staged_dir = Path::new("/mnt/c/Users/jesus/.agent-work/runtime/vpn-cores-v1.19.32");
        let real_manifest_path = staged_dir.join("manifest.json");
        let real_sig_path = staged_dir.join("manifest.json.asc");
        if real_manifest_path.is_file() && real_sig_path.is_file() {
            let mut real_bytes = std::fs::read(&real_manifest_path).unwrap();
            let real_asc = std::fs::read_to_string(&real_sig_path).unwrap();
            let verified = verify_and_parse_manifest(&real_bytes, &real_asc)
                .expect("real staged manifest.json must pass PGP verification");
            assert_eq!(verified.engine, "mihomo-itachi");
            assert_eq!(verified.edition, "itachi-tls-fallback");
            assert!(verified.artifacts.contains_key("linux-amd64"));

            // Flip 1 byte -> PGP MUST reject!
            real_bytes[0] ^= 0x01;
            assert!(
                verify_and_parse_manifest(&real_bytes, &real_asc).is_err(),
                "tampered manifest.json MUST fail PGP verification"
            );
        }
    }

    #[tokio::test]
    async fn warm_cache_returns_immediately_without_network_and_rejects_tampered_binary() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path();
        let bin_name = binary_filename_for_version("v1.19.32-agg-v3-discovery-dns", std::env::consts::OS);
        let bin_path = cores_dir(data_dir).join(&bin_name);
        std::fs::create_dir_all(cores_dir(data_dir)).unwrap();
        std::fs::write(&bin_path, b"fake-mihomo-binary-bytes").unwrap();
        let sha = sha256_bytes_hex(b"fake-mihomo-binary-bytes");

        let meta = InstalledCoreMeta {
            engine: "mihomo-itachi".into(),
            edition: "itachi-tls-fallback".into(),
            version: "v1.19.32-agg-v3-discovery-dns".into(),
            platform: "linux-amd64".into(),
            binary_filename: bin_name,
            binary_sha256: sha,
        };
        write_core_meta_atomic(data_dir, &meta).unwrap();

        // Warm start succeeds with empty server_url (proving 0 network calls!).
        let installed = ensure_mihomo_core("", data_dir, false)
            .await
            .expect("warm cache must succeed without network");
        assert_eq!(installed.binary_path, bin_path);
        assert_eq!(
            installed.meta.display_version(),
            "v1.19.32-agg-v3-discovery-dns (itachi-tls-fallback)"
        );

        // Tamper binary on disk -> inspect_cached_core rejects immediately!
        std::fs::write(&bin_path, b"tampered-bytes").unwrap();
        assert!(inspect_cached_core(data_dir).is_none());
    }

    #[tokio::test]
    async fn refresh_geodata_files_reports_updated_already_current_and_failed_truthfully() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fail_geosite = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let fail_srv = std::sync::Arc::clone(&fail_geosite);

        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let resp = if path == "/geoip.dat" {
                    let body = b"GEOIP_BIN_V1";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        std::str::from_utf8(body).unwrap()
                    )
                } else if path == "/geosite.dat" {
                    if fail_srv.load(std::sync::atomic::Ordering::SeqCst) {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                    } else {
                        let body = b"GEOSITE_BIN_V1";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            std::str::from_utf8(body).unwrap()
                        )
                    }
                } else {
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        .to_string()
                };
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });

        let tmp = tempfile::tempdir().unwrap();
        let geoip_url = format!("http://127.0.0.1:{port}/geoip.dat");
        let geosite_url = format!("http://127.0.0.1:{port}/geosite.dat");
        let pairs = [
            ("GeoIP.dat", geoip_url.as_str()),
            ("GeoSite.dat", geosite_url.as_str()),
        ];

        // 1. Fresh download -> Updated
        let out1 = refresh_geodata_files_with_urls(tmp.path(), true, &pairs)
            .await
            .unwrap();
        assert_eq!(out1, GeodataRefreshOutcome::Updated);
        assert_eq!(
            std::fs::read(tmp.path().join("GeoIP.dat")).unwrap(),
            b"GEOIP_BIN_V1"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("GeoSite.dat")).unwrap(),
            b"GEOSITE_BIN_V1"
        );

        // 2. Second forced download with identical bytes -> AlreadyCurrent
        let out2 = refresh_geodata_files_with_urls(tmp.path(), true, &pairs)
            .await
            .unwrap();
        assert_eq!(out2, GeodataRefreshOutcome::AlreadyCurrent);

        // 3. Upstream 503 on GeoSite -> Failed (never silently reports success!)
        fail_geosite.store(true, std::sync::atomic::Ordering::SeqCst);
        let out3 = refresh_geodata_files_with_urls(tmp.path(), true, &pairs)
            .await
            .unwrap();
        match out3 {
            GeodataRefreshOutcome::Failed(reason) => {
                assert!(reason.contains("GeoSite.dat"), "unexpected reason: {reason}");
            }
            other => panic!("expected Failed on HTTP 503, got {other:?}"),
        }

        srv.abort();
    }
}
