// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 G ROX EOOD
//! Pure-Rust glob matching (`**`, `*`, `?`, `[...]`), `--include`/`--exclude`
//! filter evaluation, incompressible-extension detection, and local glob expansion.

use std::path::{Path, PathBuf};

use anyhow::{Result, bail};

use super::endpoint::{has_glob_meta, normalize_rel_path, split_glob_prefix};

/// Match a single path segment (no `/`) against a glob pattern (`*`, `?`, `[...]`).
pub fn glob_match_segment(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_seg_inner(&p, &t)
}

fn glob_seg_inner(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    star_pi = Some(pi);
                    star_ti = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == t[ti] {
                        pi += 2;
                        ti += 1;
                        continue;
                    }
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_char_class(&p[pi..], t[ti])
                        && matched
                    {
                        pi += next_pi;
                        ti += 1;
                        continue;
                    }
                }
                c if c == t[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Parse `[...]` character class at `p[0] == '['`. Returns `Some((matched, consumed_len))`
/// or `None` if no closing `]` exists.
fn match_char_class(p: &[char], ch: char) -> Option<(bool, usize)> {
    if p.first().copied() != Some('[') || p.len() < 2 {
        return None;
    }
    let mut i = 1usize;
    let negate = matches!(p.get(i), Some('!') | Some('^'));
    if negate {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < p.len() {
        if p[i] == ']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let lo = p[i];
            let hi = p[i + 2];
            if lo <= ch && ch <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if p[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// Match a normalized forward-slash relative path against a path glob (`**`, `*`, `?`, `[...]`).
pub fn glob_match_path(pattern: &str, path: &str) -> bool {
    let norm_pat = pattern.replace('\\', "/");
    let norm_pat = norm_pat.trim_matches('/');
    let norm_path = normalize_rel_path(path);

    if norm_pat.is_empty() {
        return norm_path.is_empty();
    }
    let pat_segs: Vec<&str> = norm_pat.split('/').filter(|s| !s.is_empty()).collect();
    let path_segs: Vec<&str> = if norm_path.is_empty() {
        Vec::new()
    } else {
        norm_path.split('/').collect()
    };
    glob_segs_match(&pat_segs, &path_segs)
}

fn glob_segs_match(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        // Collapse consecutive `**`
        let mut next = 1;
        while next < pat.len() && pat[next] == "**" {
            next += 1;
        }
        if next == pat.len() {
            return true;
        }
        for i in 0..=path.len() {
            if glob_segs_match(&pat[next..], &path[i..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    glob_match_segment(pat[0], path[0]) && glob_segs_match(&pat[1..], &path[1..])
}

/// Filter rule set evaluated against normalized tree-relative paths.
#[derive(Debug, Clone, Default)]
pub struct FilterSet {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
}

impl FilterSet {
    pub fn new(include: Vec<String>, exclude: Vec<String>) -> Self {
        Self { include, exclude }
    }

    pub fn is_empty(&self) -> bool {
        self.include.is_empty() && self.exclude.is_empty()
    }

    fn pattern_matches(pattern: &str, rel_path: &str, is_dir: bool) -> bool {
        let p = pattern.replace('\\', "/");
        let p_trimmed = p.trim_matches('/');
        if p_trimmed.is_empty() {
            return false;
        }
        let rel = normalize_rel_path(rel_path);
        let base = rel.rsplit('/').next().unwrap_or(&rel);

        if p_trimmed.contains('/') || p_trimmed.contains("**") {
            if glob_match_path(p_trimmed, &rel) {
                return true;
            }
            // Also match `dir/**` against `dir` itself when checking directory descent/exclusion.
            if is_dir
                && let Some(dir_prefix) = p_trimmed.strip_suffix("/**")
                && glob_match_path(dir_prefix, &rel)
            {
                return true;
            }
            // Allow `*.ext` / `**/*.ext` style patterns.
            false
        } else {
            glob_match_segment(p_trimmed, base) || glob_match_path(p_trimmed, &rel)
        }
    }

    /// Whether a directory at `rel_path` should be descended into.
    /// Note: when `--include` is also set alongside catch-all `--exclude '*'`,
    /// directories are still traversed so nested included files can be found.
    pub fn should_descend_dir(&self, rel_path: &str) -> bool {
        let rel = normalize_rel_path(rel_path);
        if rel.is_empty() {
            return true;
        }
        if self
            .include
            .iter()
            .any(|p| Self::pattern_matches(p, &rel, true))
        {
            return true;
        }
        for pat in &self.exclude {
            let trimmed = pat.trim_matches('/');
            // Do not prune directories on wildcard file globs like `*` or `*.log` when `--include` is present.
            if !self.include.is_empty() && !trimmed.contains('/') && !trimmed.contains("**") {
                if trimmed == "*" || trimmed.contains('.') {
                    continue;
                }
            }
            if Self::pattern_matches(pat, &rel, true) {
                return false;
            }
        }
        true
    }

    /// Whether a file (or symlink) at `rel_path` should be included in the transfer/listing.
    pub fn should_include_file(&self, rel_path: &str) -> bool {
        let rel = normalize_rel_path(rel_path);
        if rel.is_empty() {
            return true;
        }
        let inc_match = self
            .include
            .iter()
            .any(|p| Self::pattern_matches(p, &rel, false));
        let exc_match = self
            .exclude
            .iter()
            .any(|p| Self::pattern_matches(p, &rel, false));

        match (self.include.is_empty(), self.exclude.is_empty()) {
            (true, true) => true,
            (false, true) => inc_match,
            (true, false) => !exc_match,
            (false, false) => inc_match || !exc_match,
        }
    }
}

/// Returns `true` for extensions that are already compressed or packed binary
/// formats where deflate compression (`-z`) yields negative or negligible gain.
pub fn is_already_compressed_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    const MULTI_EXTS: &[&str] = &[".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tar.lz4"];
    if MULTI_EXTS.iter().any(|ext| name.ends_with(ext)) {
        return true;
    }
    let Some((_, ext)) = name.rsplit_once('.') else {
        return false;
    };
    matches!(
        ext,
        "gz" | "gzip"
            | "tgz"
            | "bz2"
            | "tbz2"
            | "xz"
            | "txz"
            | "zst"
            | "zstd"
            | "lz4"
            | "lzma"
            | "zip"
            | "7z"
            | "rar"
            | "jar"
            | "whl"
            | "deb"
            | "rpm"
            | "apk"
            | "dmg"
            | "mp4"
            | "m4v"
            | "mkv"
            | "webm"
            | "mov"
            | "avi"
            | "mp3"
            | "aac"
            | "ogg"
            | "opus"
            | "flac"
            | "jpg"
            | "jpeg"
            | "png"
            | "webp"
            | "avif"
            | "heic"
            | "gif"
            | "woff"
            | "woff2"
            | "parquet"
            | "safetensors"
            | "npz"
    )
}

/// Expand a local path pattern containing wildcard metacharacters (`*`, `?`, `[...]`).
pub fn expand_local_glob(raw: &str) -> Result<Vec<PathBuf>> {
    if !has_glob_meta(raw) {
        return Ok(vec![PathBuf::from(raw)]);
    }
    let (prefix_str, tail_pat) = split_glob_prefix(raw);
    let root = if prefix_str.is_empty() {
        PathBuf::from(".")
    } else if prefix_str.len() == 2
        && prefix_str.as_bytes()[0].is_ascii_alphabetic()
        && prefix_str.as_bytes()[1] == b':'
    {
        PathBuf::from(format!("{prefix_str}/"))
    } else {
        PathBuf::from(&prefix_str)
    };
    if !root.exists() {
        bail!("no local files match pattern {raw:?}");
    }
    let pat_segs: Vec<&str> = tail_pat.split('/').filter(|s| !s.is_empty()).collect();
    let mut matches = Vec::new();
    expand_local_step(&root, &pat_segs, &mut matches)?;
    matches.sort();
    matches.dedup();
    if matches.is_empty() {
        bail!("no local files match pattern {raw:?}");
    }
    Ok(matches)
}

fn expand_local_step(dir: &Path, pat_segs: &[&str], out: &mut Vec<PathBuf>) -> Result<()> {
    if pat_segs.is_empty() {
        out.push(dir.to_path_buf());
        return Ok(());
    }
    if pat_segs[0] == "**" {
        let mut next = 1;
        while next < pat_segs.len() && pat_segs[next] == "**" {
            next += 1;
        }
        // Zero segments matched by `**`:
        expand_local_step(dir, &pat_segs[next..], out)?;
        // Recurse into subdirectories:
        if let Ok(rd) = std::fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                    expand_local_step(&p, &pat_segs[next - 1..], out)?;
                }
            }
        }
        return Ok(());
    }

    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let seg = pat_segs[0];
    let rest = &pat_segs[1..];
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if glob_match_segment(seg, name_str) {
            let p = entry.path();
            if rest.is_empty() {
                out.push(p);
            } else if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
                expand_local_step(&p, rest, out)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob_matching_handles_stars_double_star_qmark_and_char_classes() {
        assert!(glob_match_segment("*.rs", "main.rs"));
        assert!(!glob_match_segment("*.rs", "main.py"));
        assert!(glob_match_segment("log-??.txt", "log-01.txt"));
        assert!(!glob_match_segment("log-??.txt", "log-1.txt"));
        assert!(glob_match_segment("ckpt-[0-9][0-9].pt", "ckpt-42.pt"));
        assert!(!glob_match_segment("ckpt-[!0-9].pt", "ckpt-5.pt"));
        assert!(glob_match_segment("ckpt-[!0-9].pt", "ckpt-a.pt"));

        assert!(glob_match_path("**/*.rs", "main.rs"));
        assert!(glob_match_path("**/*.rs", "a/b/c/main.rs"));
        assert!(glob_match_path("src/**/mod.rs", "src/mod.rs"));
        assert!(glob_match_path("src/**/mod.rs", "src/cp/mod.rs"));
        assert!(!glob_match_path("src/*/mod.rs", "src/a/b/mod.rs"));
    }

    #[test]
    fn filter_set_include_and_exclude_precedence() {
        let f = FilterSet::new(vec!["*.rs".into()], vec!["*".into()]);
        assert!(f.should_descend_dir("src"));
        assert!(f.should_include_file("src/main.rs"));
        assert!(!f.should_include_file("src/notes.txt"));

        let f2 = FilterSet::new(
            vec!["critical.log".into()],
            vec!["*.log".into(), "target/**".into()],
        );
        assert!(!f2.should_descend_dir("target"));
        assert!(f2.should_descend_dir("logs"));
        assert!(f2.should_include_file("logs/critical.log"));
        assert!(!f2.should_include_file("logs/debug.log"));
        assert!(f2.should_include_file("README.md"));
    }

    #[test]
    fn detects_already_compressed_extensions() {
        assert!(is_already_compressed_path("weights/model.safetensors"));
        assert!(is_already_compressed_path("/data/train.parquet"));
        assert!(is_already_compressed_path("archive.tar.gz"));
        assert!(is_already_compressed_path("PHOTO.JPG"));
        assert!(is_already_compressed_path("dump.zst"));
        assert!(!is_already_compressed_path("logs/train.log"));
        assert!(!is_already_compressed_path("dataset/corpus.jsonl"));
        assert!(!is_already_compressed_path("src/main.rs"));
    }

    #[test]
    fn local_glob_expansion_finds_matching_files() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(tmp.path().join("a.log"), b"1").unwrap();
        std::fs::write(tmp.path().join("b.txt"), b"2").unwrap();
        std::fs::write(sub.join("c.log"), b"3").unwrap();

        let pat1 = format!("{}/*.log", tmp.path().display());
        let got1 = expand_local_glob(&pat1).unwrap();
        assert_eq!(got1, vec![tmp.path().join("a.log")]);

        let pat2 = format!("{}/**/*.log", tmp.path().display());
        let got2 = expand_local_glob(&pat2).unwrap();
        assert_eq!(got2, vec![tmp.path().join("a.log"), sub.join("c.log")]);
    }
}
