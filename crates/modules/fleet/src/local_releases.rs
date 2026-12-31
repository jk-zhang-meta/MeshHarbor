// SPDX-License-Identifier: AGPL-3.0-only
//! The server's own release directory — releases served from OUR domain with
//! no GitHub in the path (`releases.local_dir`, `docs/self-hosted-releases.md`).
//!
//! Layout: `<dir>/<tag>/<file>`, where `<tag>` is an `agent-v*` / `tunnel-v*`
//! / `setup-v*` release tag and every artifact sits next to its detached
//! `<file>.asc`. A scan turns that tree into the same [`AgentRelease`] list
//! the GitHub cache produces, so every route, filter and picker downstream is
//! unchanged; only [`crate::release_delivery`] learns to stream from disk.
//!
//! ⚠️ This directory is a DELIVERY channel, never a trust anchor. The digest a
//! scan computes is a transport check computed by the same server that serves
//! the bytes — exactly the same-origin "proof" the agents already refuse to
//! trust on its own. What makes an artifact installable is its `.asc`
//! verifying against the key compiled into the agent (`pgp_verify`), and
//! `release_delivery` refuses to serve an artifact whose `.asc` is absent.
//!
//! What a scan admits, and why each rule exists:
//! - Tag directories and file names must pass `release_delivery::validate_path`
//!   — the same token rules as the GitHub path, so neither can carry a
//!   separator, a dot segment or an unknown family.
//! - Symlinks are skipped, never followed: whoever can drop a symlink into the
//!   directory must not get the server to stream an arbitrary file.
//! - Hidden entries (`.staging-*`, editor droppings) are skipped, so a publish
//!   that stages into a dot-directory and renames it into place is atomic from
//!   the reader's point of view.

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use meshharbor_core::ApiError;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::agent_release::{AgentRelease, AgentReleaseAsset, EdgeReleaseObject};

/// How long one scan is reused. Short on purpose: there is no GitHub quota to
/// protect, and a release dropped into the directory should reach the fleet
/// within one agent check, without a refresh call.
pub(crate) const SCAN_TTL: Duration = Duration::from_secs(30);

/// Bounds on one scan, so a mis-pointed directory cannot make every release
/// request walk an unbounded tree.
const MAX_RELEASES: usize = 512;
/// How many tag directories one pass looks at (names only). Larger than
/// [`MAX_RELEASES`] so the cut below drops the OLDEST, never the newest.
const MAX_TAG_DIRS: usize = 8192;
const MAX_ASSETS_PER_RELEASE: usize = 64;
const MANIFEST_FILENAME: &str = "release-manifest.json";
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_ASC_BYTES: u64 = 1024 * 1024;
const MAX_BINARY_ASSET_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct ReleaseManifest {
    schema_version: u32,
    tag_name: String,
    #[serde(default)]
    published_at: Option<String>,
    namespace: String,
    assets: Vec<ReleaseManifestAsset>,
}

#[derive(Debug, Deserialize)]
struct ReleaseManifestAsset {
    name: String,
    size: u64,
    sha256: String,
    object_key: String,
    asc_sha256: String,
}

fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_namespace(ns: &str) -> bool {
    !ns.is_empty()
        && ns.len() <= 64
        && ns
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("stat {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(format!(
            "{} size {} outside 1..={max_bytes}",
            path.display(),
            meta.len()
        ));
    }
    let file = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {}: {e}", path.display()))?;
    if buf.is_empty() || (buf.len() as u64) > max_bytes || (buf.len() as u64) != meta.len() {
        return Err(format!("{} changed size while reading", path.display()));
    }
    Ok(buf)
}

fn scan_manifest_release(tag: &str, tag_dir: &Path, manifest_path: &Path) -> Result<AgentRelease, String> {
    let raw = read_regular_bounded(manifest_path, MAX_MANIFEST_BYTES)?;
    let manifest: ReleaseManifest =
        serde_json::from_slice(&raw).map_err(|e| format!("invalid manifest JSON: {e}"))?;
    if manifest.schema_version != 1 {
        return Err(format!(
            "unsupported schema_version {} (expected 1)",
            manifest.schema_version
        ));
    }
    if manifest.tag_name != tag {
        return Err(format!(
            "manifest tag_name {:?} does not match directory {:?}",
            manifest.tag_name, tag
        ));
    }
    if !valid_namespace(&manifest.namespace) {
        return Err(format!("invalid manifest namespace {:?}", manifest.namespace));
    }
    if manifest.assets.is_empty() || manifest.assets.len() * 2 > MAX_ASSETS_PER_RELEASE {
        return Err(format!(
            "manifest asset count {} outside 1..={}",
            manifest.assets.len(),
            MAX_ASSETS_PER_RELEASE / 2
        ));
    }
    let mut seen_names = HashSet::with_capacity(manifest.assets.len());
    let mut assets = Vec::with_capacity(manifest.assets.len() * 2);
    for entry in manifest.assets {
        if entry.name.starts_with('.')
            || entry.name.ends_with(".asc")
            || entry.name == MANIFEST_FILENAME
            || crate::release_delivery::validate_path(tag, &entry.name).is_err()
        {
            return Err(format!("invalid manifest asset name {:?}", entry.name));
        }
        if !seen_names.insert(entry.name.clone()) {
            return Err(format!("duplicate manifest asset name {:?}", entry.name));
        }
        if entry.size == 0 || entry.size > MAX_BINARY_ASSET_BYTES {
            return Err(format!(
                "invalid size {} for manifest asset {:?}",
                entry.size, entry.name
            ));
        }
        if !is_hex64_lower(&entry.sha256) {
            return Err(format!(
                "invalid sha256 for manifest asset {:?}",
                entry.name
            ));
        }
        if !is_hex64_lower(&entry.asc_sha256) {
            return Err(format!(
                "invalid asc_sha256 for manifest asset {:?}",
                entry.name
            ));
        }
        let expected_key = format!("{tag}/{}", entry.name);
        if entry.object_key != expected_key {
            return Err(format!(
                "object_key {:?} must equal {:?}",
                entry.object_key, expected_key
            ));
        }
        let asc_name = format!("{}.asc", entry.name);
        if crate::release_delivery::validate_path(tag, &asc_name).is_err() {
            return Err(format!("invalid companion signature name {:?}", asc_name));
        }
        let asc_path = tag_dir.join(&asc_name);
        let asc_bytes = read_regular_bounded(&asc_path, MAX_ASC_BYTES)?;
        let actual_asc_sha = hex::encode(Sha256::digest(&asc_bytes));
        if actual_asc_sha != entry.asc_sha256 {
            return Err(format!(
                "{} sha256 mismatch: expected {}, got {}",
                asc_name, entry.asc_sha256, actual_asc_sha
            ));
        }
        assets.push(AgentReleaseAsset {
            browser_download_url: format!("edge-release:{tag}/{}", entry.name),
            name: entry.name,
            size: entry.size,
            digest: Some(format!("sha256:{}", entry.sha256)),
            local_path: None,
            edge_object: Some(EdgeReleaseObject {
                namespace: manifest.namespace.clone(),
                object_key: entry.object_key,
                sha256: entry.sha256,
            }),
        });
        assets.push(AgentReleaseAsset {
            browser_download_url: format!("local-release:{tag}/{asc_name}"),
            name: asc_name,
            size: asc_bytes.len() as u64,
            digest: Some(format!("sha256:{actual_asc_sha}")),
            local_path: Some(asc_path),
            edge_object: None,
        });
    }
    assets.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(AgentRelease {
        tag_name: tag.to_string(),
        draft: false,
        prerelease: false,
        published_at: manifest.published_at,
        assets,
    })
}

struct Scan {
    at: Instant,
    releases: Vec<AgentRelease>,
}

fn scans() -> &'static tokio::sync::Mutex<HashMap<PathBuf, Scan>> {
    static S: OnceLock<tokio::sync::Mutex<HashMap<PathBuf, Scan>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

/// Per file: the `(size, mtime)` it was hashed at and its `"sha256:<hex>"`.
type DigestMemo = HashMap<PathBuf, (u64, SystemTime, String)>;

/// So a rescan hashes only what changed: a replaced file changes size or
/// mtime and is hashed again.
fn digests() -> &'static Mutex<DigestMemo> {
    static D: OnceLock<Mutex<DigestMemo>> = OnceLock::new();
    D.get_or_init(Default::default)
}

/// The releases in `dir`, rescanned at most every [`SCAN_TTL`]. A failed
/// rescan serves the previous scan rather than break every client at once —
/// the same stale-on-error rule as the GitHub cache.
pub(crate) async fn cached(dir: &str) -> Result<Vec<AgentRelease>, ApiError> {
    let dir = PathBuf::from(dir);
    let mut guard = scans().lock().await;
    if let Some(s) = guard.get(&dir)
        && s.at.elapsed() < SCAN_TTL
    {
        return Ok(s.releases.clone());
    }
    let scan_dir = dir.clone();
    let result = tokio::task::spawn_blocking(move || scan(&scan_dir))
        .await
        .map_err(|_| ApiError::Internal("local release scan task failed".into()))?;
    match result {
        Ok(releases) => {
            guard.insert(
                dir,
                Scan {
                    at: Instant::now(),
                    releases: releases.clone(),
                },
            );
            Ok(releases)
        }
        Err(e) => {
            tracing::warn!(error = %e, "local release directory scan failed; serving the previous scan if any");
            guard
                .get(&dir)
                .map(|s| s.releases.clone())
                .ok_or_else(|| ApiError::Internal("local release directory unreadable".into()))
        }
    }
}

fn plain_name(entry: &std::fs::DirEntry) -> Option<String> {
    let name = entry.file_name().into_string().ok()?;
    (!name.starts_with('.')).then_some(name)
}

/// One synchronous pass over `dir`. Blocking I/O (it may hash new files):
/// call it from `spawn_blocking`.
///
/// Newest first, the order GitHub lists releases in: every reader that takes
/// "the first release with a match" (`?version=latest` on the installer and
/// its health route) depends on it. `read_dir` order is the filesystem's, so
/// the tags are ordered here by [`crate::agent::release_ord`] — the same
/// ordering `/api/agent/latest-release` sorts by — before the
/// [`MAX_RELEASES`] cut, and only the kept tags are read.
pub(crate) fn scan(dir: &Path) -> std::io::Result<Vec<AgentRelease>> {
    let mut tags = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // `DirEntry::file_type` does not follow symlinks: a symlinked tag
        // directory is skipped, not resolved.
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let Some(tag) = plain_name(&entry) else {
            continue;
        };
        if crate::release_delivery::validate_path(&tag, "probe").is_err() {
            continue;
        }
        tags.push((tag, entry.path()));
        if tags.len() >= MAX_TAG_DIRS {
            break;
        }
    }
    // Unparseable tags sort last; equal versions keep a stable name order.
    tags.sort_by(|(a, _), (b, _)| {
        crate::agent::release_ord(b)
            .cmp(&crate::agent::release_ord(a))
            .then_with(|| a.cmp(b))
    });
    tags.truncate(MAX_RELEASES);
    let mut releases = Vec::with_capacity(tags.len());
    for (tag, tag_dir) in tags {
        let manifest_path = tag_dir.join(MANIFEST_FILENAME);
        match std::fs::symlink_metadata(&manifest_path) {
            Ok(_) => match scan_manifest_release(&tag, &tag_dir, &manifest_path) {
                Ok(release) => releases.push(release),
                Err(reason) => {
                    tracing::warn!(
                        tag = %tag,
                        path = %manifest_path.display(),
                        error = %reason,
                        "rejecting invalid release-manifest.json tag directory (fail-closed)"
                    );
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut assets = Vec::new();
                for file in std::fs::read_dir(&tag_dir)? {
                    let file = file?;
                    if !file.file_type()?.is_file() {
                        continue;
                    }
                    let Some(name) = plain_name(&file) else {
                        continue;
                    };
                    if crate::release_delivery::validate_path(&tag, &name).is_err() {
                        continue;
                    }
                    let path = file.path();
                    let meta = file.metadata()?;
                    let digest = digest_of(&path, meta.len(), meta.modified()?)?;
                    assets.push(AgentReleaseAsset {
                        // Never served: `release_delivery::own_urls` rewrites every
                        // URL to the center's own `/api/agent/artifacts/...` before a
                        // client sees it. A marker, not a filesystem path.
                        browser_download_url: format!("local-release:{tag}/{name}"),
                        name,
                        size: meta.len(),
                        digest: Some(digest),
                        local_path: Some(path),
                        edge_object: None,
                    });
                    if assets.len() >= MAX_ASSETS_PER_RELEASE {
                        break;
                    }
                }
                assets.sort_by(|a, b| a.name.cmp(&b.name));
                releases.push(AgentRelease {
                    tag_name: tag,
                    draft: false,
                    prerelease: false,
                    published_at: None,
                    assets,
                });
            }
            Err(e) => {
                tracing::warn!(
                    tag = %tag,
                    path = %manifest_path.display(),
                    error = %e,
                    "cannot inspect release-manifest.json; skipping tag directory (fail-closed)"
                );
            }
        }
    }
    Ok(releases)
}

fn digest_of(path: &Path, size: u64, mtime: SystemTime) -> std::io::Result<String> {
    if let Some((s, m, d)) = digests().lock().expect("digest memo").get(path)
        && *s == size
        && *m == mtime
    {
        return Ok(d.clone());
    }
    let mut hasher = Sha256::new();
    let mut f = std::fs::File::open(path)?;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = format!("sha256:{}", hex::encode(hasher.finalize()));
    digests()
        .lock()
        .expect("digest memo")
        .insert(path.to_path_buf(), (size, mtime, digest.clone()));
    Ok(digest)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::path::{Path, PathBuf};

    /// Self-removing scratch directory (the crate carries no `tempfile`).
    pub(crate) struct TempDir(PathBuf);
    impl TempDir {
        pub(crate) fn new() -> Self {
            let p =
                std::env::temp_dir().join(format!("mh-local-releases-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::TempDir;
    use super::*;

    fn write(p: &Path, bytes: &[u8]) {
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    #[test]
    fn a_scan_lists_tag_dirs_with_their_files_digests_and_local_paths() {
        let d = TempDir::new();
        let deb = d
            .path()
            .join("agent-v0.4.152/meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb");
        write(&deb, b"deb bytes");
        write(
            &d.path()
                .join("agent-v0.4.152/meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb.asc"),
            b"sig",
        );
        let releases = scan(d.path()).unwrap();
        assert_eq!(releases.len(), 1);
        let r = &releases[0];
        assert_eq!(r.tag_name, "agent-v0.4.152");
        assert!(!r.draft && !r.prerelease);
        assert_eq!(r.assets.len(), 2);
        let a = &r.assets[0];
        assert_eq!(a.name, "meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb");
        assert_eq!(a.size, 9);
        assert_eq!(
            a.digest.as_deref(),
            Some(format!("sha256:{}", hex::encode(Sha256::digest(b"deb bytes"))).as_str())
        );
        assert_eq!(a.local_path.as_deref(), Some(deb.as_path()));
        assert_eq!(
            r.assets[1].name,
            "meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb.asc"
        );
    }

    /// T7-1 — newest first whatever order the filesystem lists the tags in
    /// (`?version=latest` takes the first), by version and not by name
    /// (0.4.10 is newer than 0.4.9).
    #[test]
    fn releases_are_listed_newest_first_by_version() {
        let d = TempDir::new();
        for patch in [9, 152, 10, 151, 0, 99, 100, 1, 150, 11] {
            write(&d.path().join(format!("agent-v0.4.{patch}/x.deb")), b"x");
        }
        let tags: Vec<_> = scan(d.path())
            .unwrap()
            .into_iter()
            .map(|r| r.tag_name)
            .collect();
        assert_eq!(
            tags,
            [
                "agent-v0.4.152",
                "agent-v0.4.151",
                "agent-v0.4.150",
                "agent-v0.4.100",
                "agent-v0.4.99",
                "agent-v0.4.11",
                "agent-v0.4.10",
                "agent-v0.4.9",
                "agent-v0.4.1",
                "agent-v0.4.0",
            ]
        );
    }

    /// T7-1 — more tags than [`MAX_RELEASES`]: the cut drops the oldest, so
    /// the newest release is always served.
    #[test]
    fn the_release_cap_never_cuts_the_newest() {
        let d = TempDir::new();
        let n = MAX_RELEASES + 88;
        // Created in a scrambled order (389 is coprime with n), so no
        // filesystem's listing order (tmpfs lists newest-created first,
        // ext4 by hash) happens to be the version order.
        for k in 0..n {
            let patch = (k * 389) % n;
            std::fs::create_dir_all(d.path().join(format!("agent-v0.4.{patch}"))).unwrap();
        }
        let releases = scan(d.path()).unwrap();
        assert_eq!(releases.len(), MAX_RELEASES);
        assert_eq!(releases[0].tag_name, format!("agent-v0.4.{}", n - 1));
        assert_eq!(
            releases[MAX_RELEASES - 1].tag_name,
            format!("agent-v0.4.{}", n - MAX_RELEASES)
        );
    }

    #[test]
    fn hidden_unknown_family_and_unsafe_entries_are_skipped() {
        let d = TempDir::new();
        // A staging dir being published is invisible until it is renamed.
        write(&d.path().join(".staging-agent-v0.4.153/x.deb"), b"x");
        // Not a release family the routes serve.
        write(&d.path().join("vendored-ffmpeg-9/x.tar.gz"), b"x");
        // A loose file at the top level is not a release.
        write(&d.path().join("agent-v0.4.150.deb"), b"x");
        // Hidden file inside a real release.
        write(&d.path().join("agent-v0.4.152/.x.deb.swp"), b"x");
        write(&d.path().join("agent-v0.4.152/ok.deb"), b"ok");
        let releases = scan(d.path()).unwrap();
        assert_eq!(releases.len(), 1);
        assert_eq!(releases[0].tag_name, "agent-v0.4.152");
        let names: Vec<_> = releases[0].assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["ok.deb"]);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_never_followed() {
        let d = TempDir::new();
        let outside = TempDir::new();
        write(&outside.path().join("secret"), b"not a release");
        std::fs::create_dir_all(d.path().join("agent-v0.4.152")).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("secret"),
            d.path().join("agent-v0.4.152/meshharbord.deb"),
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), d.path().join("agent-v0.4.153")).unwrap();
        let releases = scan(d.path()).unwrap();
        assert_eq!(releases.len(), 1, "the symlinked tag dir is skipped");
        assert!(
            releases[0].assets.is_empty(),
            "the symlinked file is skipped"
        );
    }

    #[test]
    fn a_replaced_file_is_hashed_again() {
        let d = TempDir::new();
        let p = d.path().join("agent-v0.4.152/a.deb");
        write(&p, b"one");
        let first = scan(d.path()).unwrap()[0].assets[0].digest.clone();
        write(&p, b"second version");
        let second = scan(d.path()).unwrap()[0].assets[0].digest.clone();
        assert_ne!(first, second);
        assert_eq!(
            second.as_deref(),
            Some(format!("sha256:{}", hex::encode(Sha256::digest(b"second version"))).as_str())
        );
    }

    /// The security property of `local_path`: it can be SET only by a scan.
    /// Deserialising a GitHub-shaped asset never yields one, and serialising a
    /// scanned asset never reveals one.
    #[test]
    fn local_path_never_crosses_serde_in_either_direction() {
        let parsed: AgentReleaseAsset = serde_json::from_str(
            r#"{"name":"a.deb","browser_download_url":"https://x/a.deb","size":1,"local_path":"/etc/shadow"}"#,
        )
        .unwrap();
        assert!(parsed.local_path.is_none());
        let d = TempDir::new();
        write(&d.path().join("agent-v0.4.152/a.deb"), b"a");
        let scanned = scan(d.path()).unwrap();
        let json = serde_json::to_string(&scanned).unwrap();
        assert!(!json.contains("local_path"), "{json}");
        assert!(!json.contains(d.path().to_str().unwrap()), "{json}");
    }

    #[tokio::test]
    async fn cached_serves_a_fresh_scan_and_reuses_it_within_the_ttl() {
        let d = TempDir::new();
        write(&d.path().join("agent-v0.4.152/a.deb"), b"a");
        let dir = d.path().to_str().unwrap().to_string();
        let first = cached(&dir).await.unwrap();
        assert_eq!(first.len(), 1);
        // Added inside the TTL: not visible yet, by design (bounded rescans).
        write(&d.path().join("agent-v0.4.153/a.deb"), b"a");
        assert_eq!(cached(&dir).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_unreadable_directory_with_no_previous_scan_is_an_error() {
        let d = TempDir::new();
        let missing = d.path().join("does-not-exist");
        assert!(cached(missing.to_str().unwrap()).await.is_err());
    }

    fn write_manifest(dir: &Path, tag: &str, body: &str) {
        write(&dir.join(tag).join(MANIFEST_FILENAME), body.as_bytes());
    }

    #[test]
    fn manifest_scan_emits_edge_binary_and_local_asc_and_hides_edge_object_from_serde() {
        let d = TempDir::new();
        let asc_bytes = b"-----BEGIN PGP SIGNATURE-----\nfake-sig\n-----END PGP SIGNATURE-----\n";
        let asc_sha = hex::encode(Sha256::digest(asc_bytes));
        let bin_sha = "a".repeat(64);
        write(
            &d.path()
                .join("agent-v9.6.0/meshharbor_9.6.0_amd64.deb.asc"),
            asc_bytes,
        );
        write_manifest(
            d.path(),
            "agent-v9.6.0",
            &serde_json::json!({
                "schema_version": 1,
                "tag_name": "agent-v9.6.0",
                "published_at": "2026-12-31T08:00:00Z",
                "namespace": "meshharbor-releases",
                "assets": [{
                    "name": "meshharbor_9.6.0_amd64.deb",
                    "size": 108_855_348u64,
                    "sha256": bin_sha,
                    "object_key": "agent-v9.6.0/meshharbor_9.6.0_amd64.deb",
                    "asc_sha256": asc_sha,
                }]
            })
            .to_string(),
        );

        let releases = scan(d.path()).unwrap();
        assert_eq!(releases.len(), 1);
        let r = &releases[0];
        assert_eq!(r.tag_name, "agent-v9.6.0");
        assert_eq!(r.published_at.as_deref(), Some("2026-12-31T08:00:00Z"));
        assert_eq!(r.assets.len(), 2);

        let bin = r
            .assets
            .iter()
            .find(|a| a.name == "meshharbor_9.6.0_amd64.deb")
            .unwrap();
        assert!(bin.local_path.is_none());
        assert_eq!(bin.size, 108_855_348);
        assert_eq!(bin.digest.as_deref(), Some(format!("sha256:{bin_sha}").as_str()));
        let edge = bin.edge_object.as_ref().expect("edge_object populated");
        assert_eq!(edge.namespace, "meshharbor-releases");
        assert_eq!(edge.object_key, "agent-v9.6.0/meshharbor_9.6.0_amd64.deb");
        assert_eq!(edge.sha256, bin_sha);

        let asc = r
            .assets
            .iter()
            .find(|a| a.name == "meshharbor_9.6.0_amd64.deb.asc")
            .unwrap();
        assert!(asc.edge_object.is_none());
        assert!(asc.local_path.is_some());
        assert_eq!(asc.size, asc_bytes.len() as u64);

        // Anti-injection & anti-leakage serde property for edge_object.
        let json = serde_json::to_string(&releases).unwrap();
        assert!(!json.contains("edge_object"), "{json}");
        assert!(!json.contains("meshharbor-releases"), "{json}");
        assert!(!json.contains("object_key"), "{json}");
        let parsed: AgentReleaseAsset = serde_json::from_str(
            r#"{"name":"a.deb","browser_download_url":"https://x/a.deb","size":1,"edge_object":{"namespace":"x","object_key":"k","sha256":"0"}}"#,
        )
        .unwrap();
        assert!(parsed.edge_object.is_none());
    }

    #[test]
    fn manifest_missing_asc_or_asc_sha_mismatch_or_bad_schema_fails_closed() {
        let asc_bytes = b"sig-bytes";
        let asc_sha = hex::encode(Sha256::digest(asc_bytes));
        let bin_sha = "b".repeat(64);

        // 1. Missing companion .asc
        let d1 = TempDir::new();
        write_manifest(
            d1.path(),
            "agent-v9.6.0",
            &serde_json::json!({
                "schema_version": 1,
                "tag_name": "agent-v9.6.0",
                "namespace": "meshharbor-releases",
                "assets": [{
                    "name": "a.deb",
                    "size": 100,
                    "sha256": bin_sha,
                    "object_key": "agent-v9.6.0/a.deb",
                    "asc_sha256": asc_sha,
                }]
            })
            .to_string(),
        );
        assert!(scan(d1.path()).unwrap().is_empty());

        // 2. Mismatched asc_sha256
        let d2 = TempDir::new();
        write(&d2.path().join("agent-v9.6.0/a.deb.asc"), b"tampered-sig");
        write_manifest(
            d2.path(),
            "agent-v9.6.0",
            &serde_json::json!({
                "schema_version": 1,
                "tag_name": "agent-v9.6.0",
                "namespace": "meshharbor-releases",
                "assets": [{
                    "name": "a.deb",
                    "size": 100,
                    "sha256": bin_sha,
                    "object_key": "agent-v9.6.0/a.deb",
                    "asc_sha256": asc_sha,
                }]
            })
            .to_string(),
        );
        assert!(scan(d2.path()).unwrap().is_empty());

        // 3. Wrong tag_name or object_key or schema_version
        for (schema, tag_name, obj_key) in [
            (2u32, "agent-v9.6.0", "agent-v9.6.0/a.deb"),
            (1u32, "agent-v9.5.0", "agent-v9.6.0/a.deb"),
            (1u32, "agent-v9.6.0", "agent-v9.5.0/a.deb"),
        ] {
            let d = TempDir::new();
            write(&d.path().join("agent-v9.6.0/a.deb.asc"), asc_bytes);
            write_manifest(
                d.path(),
                "agent-v9.6.0",
                &serde_json::json!({
                    "schema_version": schema,
                    "tag_name": tag_name,
                    "namespace": "meshharbor-releases",
                    "assets": [{
                        "name": "a.deb",
                        "size": 100,
                        "sha256": bin_sha,
                        "object_key": obj_key,
                        "asc_sha256": asc_sha,
                    }]
                })
                .to_string(),
            );
            assert!(
                scan(d.path()).unwrap().is_empty(),
                "schema={schema} tag_name={tag_name} obj_key={obj_key} must fail closed"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn symlink_manifest_or_symlink_asc_fails_closed_without_falling_back() {
        let asc_bytes = b"sig-bytes";
        let asc_sha = hex::encode(Sha256::digest(asc_bytes));
        let bin_sha = "c".repeat(64);
        let manifest_json = serde_json::json!({
            "schema_version": 1,
            "tag_name": "agent-v9.6.0",
            "namespace": "meshharbor-releases",
            "assets": [{
                "name": "a.deb",
                "size": 100,
                "sha256": bin_sha,
                "object_key": "agent-v9.6.0/a.deb",
                "asc_sha256": asc_sha,
            }]
        })
        .to_string();

        // Symlinked release-manifest.json must fail closed and NOT fall back to plain files.
        let outside = TempDir::new();
        let ext_manifest = outside.path().join(MANIFEST_FILENAME);
        write(&ext_manifest, manifest_json.as_bytes());
        let d1 = TempDir::new();
        write(&d1.path().join("agent-v9.6.0/a.deb"), b"plain");
        write(&d1.path().join("agent-v9.6.0/a.deb.asc"), asc_bytes);
        std::os::unix::fs::symlink(&ext_manifest, d1.path().join("agent-v9.6.0").join(MANIFEST_FILENAME))
            .unwrap();
        assert!(scan(d1.path()).unwrap().is_empty());

        // Symlinked companion .asc must fail closed.
        let ext_asc = outside.path().join("a.deb.asc");
        write(&ext_asc, asc_bytes);
        let d2 = TempDir::new();
        write_manifest(d2.path(), "agent-v9.6.0", &manifest_json);
        std::os::unix::fs::symlink(&ext_asc, d2.path().join("agent-v9.6.0/a.deb.asc")).unwrap();
        assert!(scan(d2.path()).unwrap().is_empty());
    }
}
