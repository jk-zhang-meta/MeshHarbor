#!/usr/bin/env python3
"""Publish MeshHarbor release artifacts to PersonalWeb distributed download edges.

Workflow:
  1. Sign every artifact locally with the pinned GPG subkey and verify every
     detached `.asc` against the committed public key (private key never leaves
     the build host).
  2. Upload all binary artifacts via PersonalWeb Direct-to-Shield resumable
     16 MiB PATCH chunks (`namespace="meshharbor-releases"`, `object_key="<tag>/<name>"`,
     `replication_policy="eager_all"`) — 0 bulk bytes through `isvoro-hk`.
  3. Optionally upload the 3 public installers to `namespace="applications"`,
     `application="MeshHarbor"` with `replace_target` (preserving tags and series
     download counts; PersonalWeb CAS automatically deduplicates identical SHA-256
     blobs across all edges).
  4. Enforce the mandatory convergence gate against `GET /api/admin/download-edges`
     and `GET /api/admin/download-cas/matrix` BEFORE exposing the manifest:
       - primary_shield (`hyonix-hk`) ready, AND
       - >= 1 healthy non_cn edge ready, AND
       - >= 1 healthy CN-eligible port-443 edge ready.
  5. Atomically deploy `<10 KB` (`release-manifest.json` + `.asc` files) into
     `isvoro-hk:/opt/meshharbor/releases-local/<tag>` (or `--local-release-dir`).
  6. Separate delayed retirement via `--prune-old-releases --keep <tag>` calling
     `DELETE /api/admin/downloads/objects/<object_id>` on strictly older
     same-family `meshharbor-releases` objects only (verifying retained tags exist
     and meet the 15-minute drain window, and never touching `applications`).
"""
from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import http.cookiejar
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.parse
import urllib.request


DEFAULT_PERSONALWEB_URL = "https://www.itachi.fans"
DEFAULT_NAMESPACE = "meshharbor-releases"
DEFAULT_REMOTE_HOST = "isvoro-hk"
DEFAULT_REMOTE_RELEASE_DIR = "/opt/meshharbor/releases-local"
DEFAULT_SUBKEY_FPR = "C1C8755E7D7FAB495FEA70D59E801C82C6280A46"
DEFAULT_CONVERGENCE_TIMEOUT = 90
DEFAULT_PRUNE_MIN_AGE_MINUTES = 15
CONVERGENCE_POLL_INTERVAL = 3.0
DEFAULT_CHUNK_SIZE = 16 * 1024 * 1024
MIN_CLIENT_CHUNK_SIZE = 64 * 1024
DEFAULT_CLIENT_CHUNK_SIZE = 4 * 1024 * 1024
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_ASC_BYTES = 1024 * 1024
MAX_RELEASE_METADATA_BYTES = 64 * 1024  # Total manifest + all .asc deployed to center
MAX_BINARY_ASSET_BYTES = 512 * 1024 * 1024
MAX_MANIFEST_ASSETS = 32  # Mirrors Rust local_releases MAX_ASSETS_PER_RELEASE / 2
DEFAULT_AGENT_INVENTORY_COUNT = 10  # Standard full agent release inventory
MAX_UPLOAD_STALL_RETRIES = 24
MAX_CHUNK_ATTEMPTS = 6

_TOKEN_RE = re.compile(r"^[A-Za-z0-9._+-]{1,240}$")
_TAG_RE = re.compile(r"^(agent|tunnel|setup)-v([0-9][A-Za-z0-9._+-]{0,220})$")
_NS_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_VALID_ROLES = frozenset({"primary_shield", "secondary_shield", "edge"})
_VALID_CLIENT_ZONES = frozenset({"cn", "non_cn", "both"})


class PublishError(RuntimeError):
    """Fail-closed release publishing error."""


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def validate_token(token: str) -> None:
    if not token or token in (".", "..") or token.startswith(".") or not _TOKEN_RE.fullmatch(token):
        raise PublishError(f"invalid release path token: {token!r}")


def validate_tag(tag: str) -> str:
    validate_token(tag)
    if not _TAG_RE.fullmatch(tag):
        raise PublishError(f"invalid release tag {tag!r} (expected agent-v*/tunnel-v*/setup-v*)")
    return tag


def validate_namespace(ns: str) -> str:
    """Validate namespace verbatim without trimming or case-folding (mirrors Rust local_releases.rs)."""
    if not isinstance(ns, str) or not _NS_RE.fullmatch(ns):
        raise PublishError(f"invalid namespace {ns!r}")
    return ns


def tag_version(tag: str) -> str:
    validate_tag(tag)
    return tag.split("-v", 1)[1]


def parse_tag_family_version(tag: str) -> Optional[Tuple[str, Tuple[int, int, int, int]]]:
    """Parse `(family, (major, minor, patch, pre_rank))` mirroring Rust `parse_version`."""
    m = _TAG_RE.fullmatch(tag)
    if not m:
        return None
    family, ver = m.group(1), m.group(2)
    core, pre = (ver.split("-", 1) + [None])[:2]
    parts = core.split(".")
    if len(parts) < 3:
        return None
    try:
        major = int(parts[0])
        minor = int(parts[1])
        patch_digits = re.match(r"^[0-9]+", parts[2])
        if not patch_digits:
            return None
        patch = int(patch_digits.group(0))
    except ValueError:
        return None

    final_rank = (1 << 64) - 1
    pre_rank = final_rank
    if pre is not None:
        rc_m = re.fullmatch(r"rc[.-]?([0-9]+)", pre)
        if rc_m:
            pre_rank = int(rc_m.group(1))
    return family, (major, minor, patch, pre_rank)


_DAEMON_COMPONENTS = ("meshharbor", "meshharbord", "meshharbor-agent")
_OTHER_FAMILY_COMPONENTS = ("meshharbor-cli", "meshharbor-setup", "meshharbor-tunnel")

_DAEMON_TARGET_SUFFIXES = (
    r"amd64\.deb",
    r"arm64\.deb",
    r"x86_64-unknown-linux-gnu\.(?:deb|rpm|tar\.gz|tgz)",
    r"aarch64-unknown-linux-gnu\.(?:deb|rpm|tar\.gz|tgz)",
    r"x86_64-unknown-linux-musl\.(?:tar\.gz|tgz|tar\.xz)",
    r"aarch64-unknown-linux-musl\.(?:tar\.gz|tgz|tar\.xz)",
    r"aarch64-apple-darwin\.(?:pkg|tar\.gz|tgz)",
    r"x86_64-apple-darwin\.(?:pkg|tar\.gz|tgz)",
    r"arm64\.pkg",
    r"perMachine-x86_64-pc-windows-msvc\.msi",
    r"perUser-x86_64-pc-windows-msvc\.msi",
    r"x86_64-pc-windows-msvc(?:-perMachine|-perUser)?\.msi",
    r"perMachine-x64\.msi",
    r"perUser-x64\.msi",
    r"x64(?:-perMachine|-perUser)?\.msi",
)
_DESKTOP_TARGET_SUFFIXES = (
    r"amd64\.deb",
    r"arm64\.deb",
    r"x86_64-unknown-linux-gnu\.(?:deb|rpm)",
    r"aarch64-unknown-linux-gnu\.(?:deb|rpm)",
    r"x86_64-pc-windows-msvc\.exe",
    r"x64\.exe",
)
_ROUTER_TARGET_SUFFIXES = (
    r"aarch64-unknown-linux-musl\.(?:tar\.gz|tgz|tar\.xz)",
    r"x86_64-unknown-linux-musl\.(?:tar\.gz|tgz|tar\.xz)",
)
_OTHER_FAMILY_SUFFIXES = (
    r"x86_64-unknown-linux-(?:gnu|musl)\.(?:deb|rpm|tar\.gz|tgz|tar\.xz)",
    r"aarch64-unknown-linux-(?:gnu|musl)\.(?:deb|rpm|tar\.gz|tgz|tar\.xz)",
    r"(?:aarch64|x86_64|universal)-apple-darwin\.(?:pkg|tar\.gz|tgz|dmg)",
    r"x86_64-pc-windows-msvc\.(?:msi|exe|zip)",
)

_AGENT_ARTIFACT_PATTERNS = (
    r"^(?:" + "|".join(_DAEMON_COMPONENTS) + r")[_-]{version}[_-](?:" + "|".join(_DAEMON_TARGET_SUFFIXES) + r")$",
    r"^meshharbor-desktop[_-]{version}[_-](?:" + "|".join(_DESKTOP_TARGET_SUFFIXES) + r")$",
    r"^meshharbor-router[_-]{version}[_-](?:" + "|".join(_ROUTER_TARGET_SUFFIXES) + r")$",
)
_NON_AGENT_ARTIFACT_PATTERN = (
    r"^(?:" + "|".join(_OTHER_FAMILY_COMPONENTS) + r")[_-]{version}[_-](?:" + "|".join(_OTHER_FAMILY_SUFFIXES) + r")$"
)


def filename_carries_exact_version(filename: str, version: str, *, family: Optional[str] = None) -> bool:
    """Require canonical MeshHarbor component + exact `version` + component-appropriate target suffix."""
    ver = re.escape(version)
    if family == "agent":
        patterns = _AGENT_ARTIFACT_PATTERNS
    elif family in ("tunnel", "setup"):
        patterns = (_NON_AGENT_ARTIFACT_PATTERN,)
    else:
        patterns = (*_AGENT_ARTIFACT_PATTERNS, _NON_AGENT_ARTIFACT_PATTERN)
    return any(re.fullmatch(pat.format(version=ver), filename) for pat in patterns)


def is_canonical_release_artifact_name(filename: str, version: str, *, family: str = "agent") -> bool:
    """Validate canonical component + exact version + target suffix for `family`."""
    return filename_carries_exact_version(filename, version, family=family)


def sha256_file(path: Path) -> Tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as fh:
        while True:
            buf = fh.read(1024 * 1024)
            if not buf:
                break
            h.update(buf)
            total += len(buf)
    return h.hexdigest(), total


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_manifest_dict(data: Any, expected_tag: str) -> Dict[str, Any]:
    """Strict manifest validator shared by publishing and verification (mirrors Rust `local_releases.rs`)."""
    expected_tag = validate_tag(expected_tag)
    if not isinstance(data, dict):
        raise PublishError("release-manifest.json must be a JSON object")
    schema_version = data.get("schema_version")
    if type(schema_version) is not int or schema_version != 1:
        raise PublishError(f"unsupported release-manifest.json schema_version: {schema_version!r}")
    tag_name = data.get("tag_name")
    if not isinstance(tag_name, str) or tag_name != expected_tag:
        raise PublishError(f"manifest tag_name {tag_name!r} does not match expected tag {expected_tag!r}")
    namespace = data.get("namespace")
    if not isinstance(namespace, str):
        raise PublishError("manifest namespace must be a string")
    ns = validate_namespace(namespace)
    published_at = data.get("published_at")
    if published_at is not None and not isinstance(published_at, str):
        raise PublishError("manifest published_at must be a string when present")
    assets = data.get("assets")
    if not isinstance(assets, list) or not (1 <= len(assets) <= MAX_MANIFEST_ASSETS):
        raise PublishError(
            f"manifest asset count must be in 1..={MAX_MANIFEST_ASSETS}, got "
            f"{len(assets) if isinstance(assets, list) else type(assets).__name__}"
        )

    seen: set[str] = set()
    normalized_assets: List[Dict[str, Any]] = []
    for item in assets:
        if not isinstance(item, dict):
            raise PublishError("each manifest asset must be a JSON object")
        name = item.get("name")
        if not isinstance(name, str):
            raise PublishError("manifest asset name must be a string")
        validate_token(name)
        validate_token(f"{name}.asc")
        if name.endswith(".asc") or name == "release-manifest.json":
            raise PublishError(f"invalid binary asset name in manifest: {name!r}")
        if name in seen:
            raise PublishError(f"duplicate asset name in manifest: {name!r}")
        seen.add(name)
        size = item.get("size")
        if type(size) is not int or not (1 <= size <= MAX_BINARY_ASSET_BYTES):
            raise PublishError(f"asset {name!r} size {size!r} outside 1..={MAX_BINARY_ASSET_BYTES}")
        sha = item.get("sha256")
        if not isinstance(sha, str) or not _HEX64_RE.fullmatch(sha):
            raise PublishError(f"asset {name!r} has invalid lowercase 64-hex sha256: {sha!r}")
        asc_sha = item.get("asc_sha256")
        if not isinstance(asc_sha, str) or not _HEX64_RE.fullmatch(asc_sha):
            raise PublishError(f"asset {name!r} has invalid lowercase 64-hex asc_sha256: {asc_sha!r}")
        obj_key = item.get("object_key")
        expected_key = f"{expected_tag}/{name}"
        if not isinstance(obj_key, str) or obj_key != expected_key:
            raise PublishError(f"asset {name!r} object_key {obj_key!r} must equal {expected_key!r}")
        normalized_assets.append({
            "name": name,
            "size": size,
            "sha256": sha,
            "object_key": obj_key,
            "asc_sha256": asc_sha,
        })
    normalized_assets.sort(key=lambda e: e["name"])
    out: Dict[str, Any] = {
        "schema_version": 1,
        "tag_name": expected_tag,
        "namespace": ns,
        "assets": normalized_assets,
    }
    if published_at is not None:
        out["published_at"] = published_at
    return out


def build_release_manifest(
    *,
    tag: str,
    namespace: str,
    published_at: str,
    assets: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    raw = {
        "schema_version": 1,
        "tag_name": tag,
        "published_at": published_at,
        "namespace": namespace,
        "assets": [
            {
                "name": item["name"],
                "size": item["size"],
                "sha256": str(item["sha256"]).lower(),
                "object_key": item.get("object_key") or f"{tag}/{item['name']}",
                "asc_sha256": str(item["asc_sha256"]).lower(),
            }
            for item in assets
        ],
    }
    return validate_manifest_dict(raw, tag)


def _is_https_port_443(public_base_url: str) -> bool:
    parsed = urllib.parse.urlparse(str(public_base_url or "").strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return False
    port = parsed.port
    return port is None or port == 443


def evaluate_convergence(
    edges: Sequence[Mapping[str, Any]],
    matrix: Sequence[Mapping[str, Any]],
    required_artifacts: Sequence[Tuple[str, str, str]],
) -> Dict[str, Any]:
    """Evaluate mandatory convergence gate for all required artifacts.

    Hard minimum floor (fail-closed if unmet for ANY artifact):
      - >= 1 healthy enabled primary_shield ready (hyonix-hk), AND
      - >= 1 healthy enabled non_cn-eligible edge ready, AND
      - >= 1 healthy enabled CN-eligible port-443 edge ready.
    Incomplete or untyped edge metadata is strictly ignored (never defaulted to 'both').
    """
    healthy_edges: Dict[str, Mapping[str, Any]] = {}
    shield_ids: set[str] = set()
    non_cn_ids: set[str] = set()
    cn_443_ids: set[str] = set()

    for edge in edges:
        if not isinstance(edge, Mapping):
            continue
        eid = str(edge.get("edge_id") or "").strip().lower()
        if not eid:
            continue
        enabled = edge.get("enabled")
        draining = edge.get("draining")
        healthy = edge.get("healthy")
        public_healthy = edge.get("public_healthy")
        if not (
            isinstance(enabled, bool)
            and isinstance(draining, bool)
            and isinstance(healthy, bool)
            and isinstance(public_healthy, bool)
        ):
            continue
        if not (enabled and not draining and healthy and public_healthy):
            continue
        role = str(edge.get("role") or "").strip().lower()
        zone = str(edge.get("client_zone") or "").strip().lower()
        if role not in _VALID_ROLES or zone not in _VALID_CLIENT_ZONES:
            continue
        healthy_edges[eid] = edge
        if role == "primary_shield":
            shield_ids.add(eid)
        if zone in ("non_cn", "both"):
            non_cn_ids.add(eid)
        if zone in ("cn", "both") and _is_https_port_443(str(edge.get("public_base_url") or "")):
            cn_443_ids.add(eid)

    matrix_by_key: Dict[Tuple[str, str], Mapping[str, Any]] = {}
    for row in matrix:
        if not isinstance(row, Mapping):
            continue
        ns = str(row.get("namespace") or "").strip().lower()
        okey = str(row.get("object_key") or "").strip()
        if ns and okey:
            matrix_by_key[(ns, okey)] = row

    all_floor_met = True
    all_healthy_ready = True
    details: List[Dict[str, Any]] = []

    for ns, okey, expected_sha in required_artifacts:
        row = matrix_by_key.get((ns.lower(), okey))
        row_sha = str(row.get("sha256") or "").lower() if row else ""
        replicas = row.get("replicas") if isinstance(row, Mapping) else None
        ready_ids: set[str] = set()
        if row and row_sha == expected_sha.lower() and isinstance(replicas, Mapping):
            for eid, rep in replicas.items():
                if isinstance(rep, Mapping) and str(rep.get("state") or "").lower() == "ready":
                    ready_ids.add(str(eid).strip().lower())

        ready_healthy = ready_ids & set(healthy_edges.keys())
        has_shield = bool(ready_healthy & shield_ids)
        has_non_cn = bool(ready_healthy & non_cn_ids)
        has_cn_443 = bool(ready_healthy & cn_443_ids)
        floor_met = has_shield and has_non_cn and has_cn_443
        full_met = floor_met and (len(healthy_edges) > 0) and (ready_healthy == set(healthy_edges.keys()))

        if not floor_met:
            all_floor_met = False
        if not full_met:
            all_healthy_ready = False

        missing_healthy = sorted(set(healthy_edges.keys()) - ready_healthy)
        details.append({
            "namespace": ns,
            "object_key": okey,
            "sha_matches": bool(row and row_sha == expected_sha.lower()),
            "ready_healthy_count": len(ready_healthy),
            "total_healthy_count": len(healthy_edges),
            "has_primary_shield": has_shield,
            "has_non_cn": has_non_cn,
            "has_cn_443": has_cn_443,
            "floor_met": floor_met,
            "full_met": full_met,
            "missing_healthy": missing_healthy,
        })

    return {
        "floor_met": all_floor_met and bool(required_artifacts),
        "all_healthy_ready": all_healthy_ready and bool(required_artifacts),
        "healthy_edge_count": len(healthy_edges),
        "shield_edges": sorted(shield_ids),
        "non_cn_edges": sorted(non_cn_ids),
        "cn_443_edges": sorted(cn_443_ids),
        "artifacts": details,
    }


def select_public_installers(tag: str, artifacts: Sequence[Path]) -> List[Tuple[Path, str, str]]:
    """Map release binaries to the 3 public PersonalWeb `applications/MeshHarbor` filenames.

    Requires EXACTLY ONE unambiguous match for every one of the 3 platforms
    (Linux x86_64 `.deb`, macOS arm64 `.pkg`, Windows x64 perUser `.msi`).
    """
    version = tag_version(tag)
    linux_debs: List[Path] = []
    macos_pkgs: List[Path] = []
    win_msis: List[Path] = []

    for path in artifacts:
        name = path.name
        lower = name.lower()
        if not filename_carries_exact_version(name, version, family="agent"):
            continue
        is_non_daemon = any(tok in lower for tok in ("desktop", "router", "cli", "setup", "tunnel"))
        if is_non_daemon:
            continue
        if (
            (lower.startswith("meshharbor_") or lower.startswith("meshharbor-") or lower.startswith("meshharbord-"))
            and lower.endswith(".deb")
            and ("amd64" in lower or "x86_64" in lower)
            and "arm64" not in lower
            and "aarch64" not in lower
        ):
            linux_debs.append(path)
        elif (
            (lower.startswith("meshharbord-") or lower.startswith("meshharbor-"))
            and lower.endswith(".pkg")
            and ("aarch64" in lower or "arm64" in lower)
            and "x86_64" not in lower
            and "amd64" not in lower
        ):
            macos_pkgs.append(path)
        elif (
            (lower.startswith("meshharbor-") or lower.startswith("meshharbord-"))
            and lower.endswith(".msi")
            and ("x86_64" in lower or "x64" in lower)
            and "arm64" not in lower
            and "aarch64" not in lower
            and "permachine" not in lower
        ):
            win_msis.append(path)

    errors: List[str] = []
    if len(linux_debs) != 1:
        errors.append(f"Linux x86_64 .deb: expected 1, found {len(linux_debs)} ({[p.name for p in linux_debs]})")
    if len(macos_pkgs) != 1:
        errors.append(f"macOS arm64 .pkg: expected 1, found {len(macos_pkgs)} ({[p.name for p in macos_pkgs]})")
    if len(win_msis) != 1:
        errors.append(f"Windows x64 perUser .msi: expected 1, found {len(win_msis)} ({[p.name for p in win_msis]})")
    if errors:
        raise PublishError("incomplete or ambiguous public installer set: " + "; ".join(errors))

    return [
        (linux_debs[0], f"MeshHarbor-{version}-Linux-x86_64.deb", "-Linux-x86_64.deb"),
        (macos_pkgs[0], f"MeshHarbor-{version}-macOS-arm64.pkg", "-macOS-arm64.pkg"),
        (win_msis[0], f"MeshHarbor-{version}-Windows-x64.msi", "-Windows-x64.msi"),
    ]


def validate_agent_release_inventory(
    tag: str,
    artifacts: Sequence[Path],
    *,
    expected_count: int = DEFAULT_AGENT_INVENTORY_COUNT,
    allow_partial: bool = False,
) -> None:
    """Enforce complete canonical artifact inventory for immutable agent-v* releases."""
    version = tag_version(tag)
    if not tag.startswith("agent-v"):
        return
    seen_names: set[str] = set()
    for path in artifacts:
        if path.name in seen_names:
            raise PublishError(f"duplicate artifact in {tag} inventory: {path.name!r}")
        seen_names.add(path.name)
        if not is_canonical_release_artifact_name(path.name, version, family="agent"):
            raise PublishError(
                f"artifact {path.name!r} does not match canonical MeshHarbor agent release naming for {tag}"
            )
    if allow_partial:
        return
    if expected_count < DEFAULT_AGENT_INVENTORY_COUNT:
        raise PublishError(
            f"invalid --expected-artifacts value {expected_count}: must be >= {DEFAULT_AGENT_INVENTORY_COUNT}"
        )
    if len(artifacts) != expected_count:
        raise PublishError(
            f"refusing incomplete {tag} release: expected {expected_count} canonical agent artifacts, "
            f"got {len(artifacts)} (pass --allow-partial-inventory only for non-production partial builds)"
        )
    # Require the 3 core public installers plus Linux arm64 daemon .deb and Windows perMachine MSI.
    select_public_installers(tag, artifacts)
    lower_names = [p.name.lower() for p in artifacts]
    has_linux_arm64_deb = any(
        not any(tok in n for tok in ("desktop", "router", "cli", "setup", "tunnel"))
        and n.endswith(".deb")
        and ("arm64" in n or "aarch64" in n)
        for n in lower_names
    )
    has_win_permachine_msi = any(
        not any(tok in n for tok in ("desktop", "router", "cli", "setup", "tunnel"))
        and n.endswith(".msi")
        and "permachine" in n
        and "peruser" not in n
        for n in lower_names
    )
    if not has_linux_arm64_deb:
        raise PublishError(f"incomplete {tag} agent inventory: missing Linux arm64 daemon .deb")
    if not has_win_permachine_msi:
        raise PublishError(f"incomplete {tag} agent inventory: missing Windows x64 perMachine .msi")


def _kept_min_version_by_family(keep_tags: Iterable[str]) -> Tuple[set[str], Dict[str, Tuple[int, int, int, int]]]:
    keep: set[str] = set()
    min_by_family: Dict[str, Tuple[int, int, int, int]] = {}
    for raw in keep_tags:
        tag = validate_tag(raw)
        parsed = parse_tag_family_version(tag)
        if parsed is None:
            raise PublishError(f"--keep tag has unparseable semver: {tag!r}")
        family, ver = parsed
        keep.add(tag)
        prev = min_by_family.get(family)
        if prev is None or ver < prev:
            min_by_family[family] = ver
    if not keep:
        raise PublishError("at least one --keep <tag> is required when pruning")
    return keep, min_by_family


def select_prunable_objects(
    objects: Sequence[Mapping[str, Any]],
    *,
    namespace: str,
    keep_tags: Iterable[str],
    kept_manifests: Optional[Mapping[str, Mapping[str, Any]]] = None,
    require_kept_present: bool = True,
) -> List[Dict[str, str]]:
    """Select strictly older same-family objects in `namespace`.

    - Strictly refuses `namespace == "applications"`.
    - When `kept_manifests` is provided (always required by `cmd_prune`), verifies
      EVERY asset of EVERY `--keep` tag is present in PersonalWeb CAS with matching
      `namespace`, `object_key`, and `sha256` before returning any deletions.
    - Never prunes other product families (e.g. keeping `agent-v9.6.0` never
      touches `tunnel-v*` or `setup-v*`) and never prunes newer versions.
    """
    ns = validate_namespace(namespace)
    if ns == "applications":
        raise PublishError("refusing to prune namespace='applications'")
    keep, min_by_family = _kept_min_version_by_family(keep_tags)

    present_tags: set[str] = set()
    live_by_key: Dict[str, str] = {}
    candidates: List[Dict[str, str]] = []
    for obj in objects:
        if not isinstance(obj, Mapping):
            continue
        obj_ns = str(obj.get("namespace") or "")
        if obj_ns != ns:
            continue
        okey = str(obj.get("object_key") or "").strip()
        oid = str(obj.get("object_id") or "").strip()
        if not oid or "/" not in okey:
            continue
        obj_tag = okey.split("/", 1)[0]
        parsed = parse_tag_family_version(obj_tag)
        if parsed is None:
            continue
        present_tags.add(obj_tag)
        live_by_key[okey] = str(obj.get("sha256") or "").lower()
        family, ver = parsed
        if obj_tag in keep:
            continue
        if family not in min_by_family:
            continue
        if ver >= min_by_family[family]:
            continue
        candidates.append({
            "object_id": oid,
            "namespace": obj_ns,
            "object_key": okey,
            "tag": obj_tag,
        })

    if kept_manifests is not None:
        for tag in sorted(keep):
            manifest = kept_manifests.get(tag)
            if not isinstance(manifest, Mapping):
                raise PublishError(f"refusing to prune: verified manifest missing for retained tag {tag!r}")
            if manifest.get("namespace") != ns:
                raise PublishError(
                    f"refusing to prune: retained tag {tag!r} manifest namespace "
                    f"{manifest.get('namespace')!r} != {ns!r}"
                )
            assets = manifest.get("assets")
            if not isinstance(assets, list) or not assets:
                raise PublishError(f"refusing to prune: retained tag {tag!r} manifest has no assets")
            for asset in assets:
                okey = str(asset["object_key"])
                expected_sha = str(asset["sha256"]).lower()
                live_sha = live_by_key.get(okey)
                if live_sha is None:
                    raise PublishError(
                        f"refusing to prune: retained release {tag!r} is incomplete in CAS "
                        f"(missing {ns}/{okey})"
                    )
                if live_sha != expected_sha:
                    raise PublishError(
                        f"refusing to prune: retained release {tag!r} CAS sha256 mismatch for {okey}: "
                        f"manifest={expected_sha}, cas={live_sha}"
                    )
    elif require_kept_present:
        missing = sorted(keep - present_tags)
        if missing:
            raise PublishError(
                f"refusing to prune: retained tag(s) not found in PersonalWeb {ns}: {missing}"
            )

    candidates.sort(key=lambda item: (item["tag"], item["object_key"]))
    return candidates


def select_prunable_local_dirs(
    dir_entries: Mapping[str, bool],
    keep_tags: Iterable[str],
    *,
    prune_legacy_dirs: Iterable[str] = (),
    require_kept_present: bool = True,
) -> List[str]:
    """Select strictly older same-family manifest-mode directories (plus explicit legacy opt-ins).

    `dir_entries` maps directory name -> `has_manifest_json` (True iff a regular
    non-symlink `release-manifest.json` exists inside the directory). Plain-file
    release directories (`has_manifest_json == False`) are NEVER pruned unless
    explicitly listed in `prune_legacy_dirs` (for the one-time 9.5.0 migration).
    """
    keep, min_by_family = _kept_min_version_by_family(keep_tags)
    existing = {name: bool(has_m) for name, has_m in dir_entries.items() if not name.startswith(".")}
    if require_kept_present:
        missing = sorted(tag for tag in keep if not existing.get(tag, False))
        if missing:
            raise PublishError(
                f"refusing to prune release directories: retained manifest tag dir(s) missing: {missing}"
            )

    explicit_legacy: set[str] = set()
    for raw in prune_legacy_dirs:
        tag = validate_tag(raw)
        if tag in keep:
            raise PublishError(f"refusing to prune legacy dir {tag!r}: also listed in --keep")
        parsed = parse_tag_family_version(tag)
        if parsed is None:
            raise PublishError(f"--prune-legacy-dir tag has unparseable semver: {tag!r}")
        family, ver = parsed
        if family not in min_by_family or ver >= min_by_family[family]:
            raise PublishError(
                f"refusing to prune legacy dir {tag!r}: must be strictly older than retained {family}-v* tag"
            )
        if tag not in existing:
            raise PublishError(f"refusing to prune legacy dir {tag!r}: directory not found")
        if existing[tag]:
            raise PublishError(
                f"refusing to treat {tag!r} as legacy plain-file dir: it contains release-manifest.json"
            )
        explicit_legacy.add(tag)

    out: List[str] = []
    for name in sorted(existing):
        if name in keep:
            continue
        if name in explicit_legacy:
            out.append(name)
            continue
        if not existing[name]:
            # Never remove unrelated plain-file release directories by default!
            continue
        parsed = parse_tag_family_version(name)
        if parsed is None:
            continue
        family, ver = parsed
        if family in min_by_family and ver < min_by_family[family]:
            out.append(name)
    return out


def _parse_iso_utc(raw: str) -> Optional[datetime]:
    val = str(raw or "").strip()
    if not val:
        return None
    if val.endswith("Z"):
        val = val[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(val)
    except ValueError:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def check_drain_window(
    kept_published_timestamps: Mapping[str, Optional[datetime]],
    min_age_minutes: int,
    *,
    now_utc: Optional[datetime] = None,
) -> None:
    if type(min_age_minutes) is not int or min_age_minutes < DEFAULT_PRUNE_MIN_AGE_MINUTES:
        raise PublishError(
            f"refusing to prune: --min-age-minutes must be >= {DEFAULT_PRUNE_MIN_AGE_MINUTES} "
            f"(got {min_age_minutes!r})"
        )
    ref = now_utc or datetime.now(timezone.utc)
    cutoff = ref - timedelta(minutes=min_age_minutes)
    for tag, ts in sorted(kept_published_timestamps.items()):
        if ts is None:
            raise PublishError(
                f"refusing to prune: cannot verify post-deployment timestamp of retained release {tag!r}"
            )
        if ts > cutoff:
            age_secs = max(0, int((ref - ts).total_seconds()))
            raise PublishError(
                f"refusing to prune: retained release {tag!r} is only {age_secs}s old "
                f"(minimum drain window is {min_age_minutes * 60}s)"
            )


class PersonalWebAdminClient:
    """Stdlib HTTP client for PersonalWeb admin session + Direct-to-Shield uploads."""

    def __init__(
        self,
        base_url: str,
        timeout: float = 60.0,
        max_chunk_size: Optional[int] = DEFAULT_CLIENT_CHUNK_SIZE,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        if max_chunk_size is not None and (
            isinstance(max_chunk_size, bool) or int(max_chunk_size) < MIN_CLIENT_CHUNK_SIZE
        ):
            raise PublishError(
                f"invalid max_chunk_size {max_chunk_size!r}: must be >= {MIN_CLIENT_CHUNK_SIZE}"
            )
        self.max_chunk_size: Optional[int] = int(max_chunk_size) if max_chunk_size is not None else None
        self.cookie_jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.cookie_jar)
        )
        self.csrf_token: str = ""
        self._logged_in = False

    def _request_json(
        self,
        method: str,
        url: str,
        payload: Optional[Mapping[str, Any]] = None,
        *,
        include_csrf: bool = False,
        extra_headers: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> Tuple[int, Dict[str, str], Any]:
        headers: Dict[str, str] = {"Accept": "application/json"}
        data: Optional[bytes] = None
        if payload is not None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if include_csrf and self.csrf_token:
            headers["X-CSRF-Token"] = self.csrf_token
        if extra_headers:
            headers.update(extra_headers)
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout or self.timeout) as resp:
                raw = resp.read()
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                body = json.loads(raw.decode("utf-8")) if raw else None
                return resp.status, resp_headers, body
        except urllib.error.HTTPError as err:
            raw = err.read()
            resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
            try:
                body = json.loads(raw.decode("utf-8")) if raw else None
            except ValueError:
                body = raw.decode("utf-8", errors="replace")
            return err.code, resp_headers, body

    def login(self, admin_password: str) -> None:
        if not admin_password:
            raise PublishError("PersonalWeb admin password is required")
        status, _, body = self._request_json(
            "POST",
            f"{self.base_url}/api/auth/login",
            {"password": admin_password},
        )
        if status != 200 or not isinstance(body, dict) or not body.get("data", {}).get("authenticated"):
            raise PublishError(f"PersonalWeb admin login failed (HTTP {status})")
        csrf = str(body["data"].get("csrf_token") or "")
        if not csrf:
            raise PublishError("PersonalWeb admin login succeeded without csrf_token")
        self.csrf_token = csrf
        self._logged_in = True

    def logout(self) -> None:
        if not self._logged_in:
            return
        try:
            self._request_json("POST", f"{self.base_url}/api/auth/logout", {}, include_csrf=True)
        except Exception:
            pass
        finally:
            self._logged_in = False

    def list_objects(self, namespace: str, *, timeout: Optional[float] = None) -> List[Dict[str, Any]]:
        qs = urllib.parse.urlencode({"namespace": namespace})
        status, _, body = self._request_json(
            "GET", f"{self.base_url}/api/admin/downloads/objects?{qs}", timeout=timeout
        )
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("data"), list):
            raise PublishError(f"GET /api/admin/downloads/objects failed (HTTP {status}): {body}")
        return body["data"]

    def list_edges_and_matrix(
        self, *, deadline_mono: Optional[float] = None
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        def _req_timeout() -> float:
            if deadline_mono is None:
                return self.timeout
            rem = deadline_mono - time.monotonic()
            if rem <= 0:
                raise PublishError("convergence gate timed out before polling")
            return min(30.0, max(1.0, rem))

        st_e, _, body_e = self._request_json(
            "GET", f"{self.base_url}/api/admin/download-edges", timeout=_req_timeout()
        )
        if st_e != 200 or not isinstance(body_e, dict) or not isinstance(body_e.get("data"), dict):
            raise PublishError(f"GET /api/admin/download-edges failed (HTTP {st_e}): {body_e}")
        edges = body_e["data"].get("edges")
        if not isinstance(edges, list):
            raise PublishError("malformed edges payload from /api/admin/download-edges")

        st_m, _, body_m = self._request_json(
            "GET", f"{self.base_url}/api/admin/download-cas/matrix", timeout=_req_timeout()
        )
        if st_m != 200 or not isinstance(body_m, dict) or not isinstance(body_m.get("data"), list):
            raise PublishError(f"GET /api/admin/download-cas/matrix failed (HTTP {st_m}): {body_m}")
        return edges, body_m["data"]

    def delete_object(self, object_id: str) -> None:
        enc = urllib.parse.quote(object_id, safe="")
        status, _, body = self._request_json(
            "DELETE",
            f"{self.base_url}/api/admin/downloads/objects/{enc}",
            include_csrf=True,
        )
        if status not in (200, 204):
            raise PublishError(f"DELETE /api/admin/downloads/objects/{object_id} failed (HTTP {status}): {body}")

    def init_upload(self, payload: Mapping[str, Any]) -> Dict[str, Any]:
        status, _, body = self._request_json(
            "POST",
            f"{self.base_url}/api/admin/downloads/uploads/init",
            payload,
            include_csrf=True,
        )
        if status != 201 or not isinstance(body, dict) or not isinstance(body.get("data"), dict):
            raise PublishError(f"uploads/init failed (HTTP {status}): {body}")
        return body["data"]

    def renew_upload(self, upload_id: str) -> Dict[str, Any]:
        status, _, body = self._request_json(
            "POST",
            f"{self.base_url}/api/admin/downloads/uploads/{upload_id}/renew",
            {},
            include_csrf=True,
        )
        if status != 200 or not isinstance(body, dict) or not isinstance(body.get("data"), dict):
            raise PublishError(f"uploads/{upload_id}/renew failed (HTTP {status}): {body}")
        return body["data"]

    def abort_upload(self, upload_id: str, upload_url: Optional[str] = None) -> None:
        if upload_url:
            try:
                req = urllib.request.Request(upload_url, method="DELETE")
                with urllib.request.urlopen(req, timeout=15):
                    pass
            except Exception:
                pass
        try:
            self._request_json(
                "DELETE",
                f"{self.base_url}/api/admin/downloads/uploads/{upload_id}",
                include_csrf=True,
            )
        except Exception:
            pass

    def _probe_upload_offset(self, upload_url: str, upload_id: str) -> Tuple[str, Optional[int]]:
        """Query Shield `GET upload_url` to re-sync actual committed offset (renewing URL on 403)."""
        cur_url = upload_url
        for probe_try in range(2):
            try:
                with urllib.request.urlopen(
                    urllib.request.Request(cur_url, method="GET"),
                    timeout=20,
                ) as st_resp:
                    raw = st_resp.read()
                    st_data = json.loads(raw.decode("utf-8")) if raw else {}
                    if isinstance(st_data, dict) and "offset" in st_data:
                        return cur_url, int(st_data["offset"])
                    hdr = st_resp.headers.get("Upload-Offset")
                    if hdr is not None and hdr.strip() != "":
                        return cur_url, int(hdr.strip())
                    return cur_url, None
            except urllib.error.HTTPError as st_err:
                _ = st_err.read()
                if st_err.code == 403 and probe_try == 0:
                    renewed = self.renew_upload(upload_id)
                    new_url = str(renewed.get("upload_url") or "").strip()
                    if not new_url:
                        raise PublishError("uploads/renew returned empty upload_url during offset probe") from st_err
                    cur_url = new_url
                    continue
                return cur_url, None
            except Exception:
                return cur_url, None
        return cur_url, None

    def direct_upload_file(
        self,
        *,
        local_path: Path,
        sha256_hex: str,
        size_bytes: int,
        init_payload: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Execute a Direct-to-Shield resumable PATCH upload + complete."""
        session = self.init_upload(init_payload)
        upload_id = str(session.get("upload_id") or "").strip()
        if not upload_id:
            raise PublishError("uploads/init response missing upload_id")

        upload_url: Optional[str] = None
        completed = False
        try:
            raw_url = str(session.get("upload_url") or "").strip()
            if not raw_url:
                raise PublishError("uploads/init response missing upload_url")
            upload_url = raw_url
            raw_chunk = session.get("chunk_size", DEFAULT_CHUNK_SIZE)
            if isinstance(raw_chunk, bool):
                raise PublishError("uploads/init returned boolean chunk_size")
            server_chunk_size = int(raw_chunk or DEFAULT_CHUNK_SIZE)
            if server_chunk_size <= 0:
                raise PublishError(f"uploads/init returned invalid chunk_size: {server_chunk_size}")
            chunk_size = (
                min(server_chunk_size, self.max_chunk_size)
                if self.max_chunk_size is not None
                else server_chunk_size
            )
            if chunk_size <= 0:
                raise PublishError(f"resolved invalid effective chunk_size: {chunk_size}")

            offset = 0
            stall_retries = 0
            with local_path.open("rb") as fh:
                while offset < size_bytes:
                    fh.seek(offset)
                    chunk = fh.read(chunk_size)
                    if not chunk:
                        raise PublishError(f"unexpected EOF reading {local_path} at offset {offset}")
                    max_next_offset = min(size_bytes, offset + len(chunk))

                    advanced = False
                    for attempt in range(1, MAX_CHUNK_ATTEMPTS + 1):
                        req = urllib.request.Request(
                            upload_url,
                            data=chunk,
                            method="PATCH",
                            headers={
                                "Content-Type": "application/octet-stream",
                                "Content-Length": str(len(chunk)),
                                "Upload-Offset": str(offset),
                            },
                        )
                        try:
                            with urllib.request.urlopen(req, timeout=120) as resp:
                                raw = resp.read()
                                data = json.loads(raw.decode("utf-8")) if raw else {}
                                new_off = int(
                                    data.get("offset")
                                    if isinstance(data, dict) and "offset" in data
                                    else resp.headers.get("Upload-Offset", offset + len(chunk))
                                )
                                if not (offset < new_off <= max_next_offset):
                                    raise PublishError(
                                        f"Shield returned invalid Upload-Offset {new_off} for {local_path.name} "
                                        f"(expected {offset + 1}..={max_next_offset})"
                                    )
                                offset = new_off
                                advanced = True
                                break
                        except urllib.error.HTTPError as err:
                            raw = err.read()
                            try:
                                err_body = json.loads(raw.decode("utf-8")) if raw else {}
                            except ValueError:
                                err_body = {}
                            if err.code == 409 and isinstance(err_body, dict) and "offset" in err_body:
                                srv_off = int(err_body["offset"])
                                if not (0 <= srv_off <= size_bytes):
                                    raise PublishError(
                                        f"Shield returned out-of-range 409 offset {srv_off} for {local_path.name}"
                                    ) from err
                                if srv_off > max_next_offset:
                                    raise PublishError(
                                        f"Shield 409 offset {srv_off} skipped beyond submitted chunk end {max_next_offset}"
                                    ) from err
                                if srv_off <= offset:
                                    stall_retries += 1
                                    if stall_retries > MAX_UPLOAD_STALL_RETRIES:
                                        raise PublishError(
                                            f"Direct-to-Shield upload exceeded stall retry cap for {local_path.name}"
                                        ) from err
                                offset = srv_off
                                advanced = True
                                break
                            if err.code == 403 and attempt < MAX_CHUNK_ATTEMPTS:
                                stall_retries += 1
                                if stall_retries > MAX_UPLOAD_STALL_RETRIES:
                                    raise PublishError(
                                        f"Direct-to-Shield upload exceeded stall retry cap on 403 for {local_path.name}"
                                    ) from err
                                renewed = self.renew_upload(upload_id)
                                upload_url = str(renewed.get("upload_url") or "").strip()
                                if not upload_url:
                                    raise PublishError("uploads/renew returned empty upload_url") from err
                                upload_url, srv_off = self._probe_upload_offset(upload_url, upload_id)
                                if srv_off is not None:
                                    if srv_off > max_next_offset or srv_off < 0:
                                        raise PublishError(
                                            f"Shield probe offset {srv_off} out of range for {local_path.name}"
                                        ) from err
                                    if srv_off != offset:
                                        offset = srv_off
                                        advanced = True
                                        break
                                continue
                            if err.code in (429, 500, 502, 503, 504) and attempt < MAX_CHUNK_ATTEMPTS:
                                stall_retries += 1
                                if stall_retries > MAX_UPLOAD_STALL_RETRIES:
                                    raise PublishError(
                                        f"Direct-to-Shield upload exceeded stall retry cap (HTTP {err.code}) for {local_path.name}"
                                    ) from err
                                time.sleep(min(10.0, 1.5 * attempt))
                                upload_url, srv_off = self._probe_upload_offset(upload_url, upload_id)
                                if srv_off is not None:
                                    if srv_off > max_next_offset or srv_off < 0:
                                        raise PublishError(
                                            f"Shield probe offset {srv_off} out of range for {local_path.name}"
                                        ) from err
                                    if srv_off != offset:
                                        offset = srv_off
                                        advanced = True
                                        break
                                continue
                            raise PublishError(
                                f"Direct-to-Shield PATCH failed for {local_path.name} "
                                f"at offset {offset} (HTTP {err.code}): {err_body or raw.decode('utf-8', 'replace')}"
                            ) from err
                        except (OSError, urllib.error.URLError) as err:
                            stall_retries += 1
                            if attempt < MAX_CHUNK_ATTEMPTS and stall_retries <= MAX_UPLOAD_STALL_RETRIES:
                                time.sleep(min(10.0, 1.5 * attempt))
                                # Re-sync Shield's actual offset BEFORE retrying so we never push a stale
                                # chunk body into an immediate 409/403 response (TCP write deadlock).
                                upload_url, srv_off = self._probe_upload_offset(upload_url, upload_id)
                                if srv_off is not None:
                                    if srv_off > max_next_offset or srv_off < 0:
                                        raise PublishError(
                                            f"Shield probe offset {srv_off} out of range for {local_path.name}"
                                        ) from err
                                    if srv_off != offset:
                                        offset = srv_off
                                        advanced = True
                                        break
                                continue
                            raise PublishError(
                                f"Direct-to-Shield transport failure for {local_path.name} at offset {offset}: {err}"
                            ) from err
                    if not advanced:
                        raise PublishError(f"Direct-to-Shield upload stalled for {local_path.name} at offset {offset}")
                    if size_bytes > chunk_size and (
                        offset == size_bytes or (offset // chunk_size) % 4 == 0
                    ):
                        pct = (offset * 100.0) / size_bytes
                        print(
                            f"    [{local_path.name}] {offset:,}/{size_bytes:,} bytes ({pct:.1f}%)",
                            flush=True,
                        )

            # Commit upload on Shield (idempotent retry on transient 5xx).
            complete_url = f"{upload_url.rstrip('/')}/complete"
            result_data: Optional[Dict[str, Any]] = None
            for attempt in range(1, MAX_CHUNK_ATTEMPTS + 1):
                req = urllib.request.Request(
                    complete_url,
                    data=b"{}",
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                try:
                    with urllib.request.urlopen(req, timeout=120) as resp:
                        raw = resp.read()
                        body = json.loads(raw.decode("utf-8")) if raw else {}
                        result_data = (
                            body.get("data")
                            if isinstance(body, dict) and isinstance(body.get("data"), dict)
                            else body
                        )
                        break
                except urllib.error.HTTPError as err:
                    raw = err.read()
                    if err.code == 403 and attempt < MAX_CHUNK_ATTEMPTS:
                        renewed = self.renew_upload(upload_id)
                        upload_url = str(renewed.get("upload_url") or "").strip()
                        if not upload_url:
                            raise PublishError("uploads/renew returned empty upload_url") from err
                        complete_url = f"{upload_url.rstrip('/')}/complete"
                        continue
                    if err.code in (429, 500, 502, 503, 504) and attempt < MAX_CHUNK_ATTEMPTS:
                        time.sleep(min(10.0, 2.0 * attempt))
                        continue
                    raise PublishError(
                        f"Direct-to-Shield /complete failed for {local_path.name} "
                        f"(HTTP {err.code}): {raw.decode('utf-8', 'replace')}"
                    ) from err
                except (OSError, urllib.error.URLError) as err:
                    if attempt < MAX_CHUNK_ATTEMPTS:
                        time.sleep(min(10.0, 2.0 * attempt))
                        continue
                    raise PublishError(f"Direct-to-Shield /complete transport failure: {err}") from err

            if not isinstance(result_data, dict):
                raise PublishError(f"unexpected /complete response for {local_path.name}: {result_data!r}")
            got_sha = str(result_data.get("sha256") or "").lower()
            got_size = int(result_data.get("size_bytes") or result_data.get("size") or 0)
            if got_sha != sha256_hex.lower() or got_size != size_bytes:
                raise PublishError(
                    f"Shield commit verification mismatch for {local_path.name}: "
                    f"expected ({sha256_hex}, {size_bytes}), got ({got_sha}, {got_size})"
                )
            completed = True
            return result_data
        finally:
            if not completed:
                self.abort_upload(upload_id, upload_url)


def sign_and_verify_artifacts(
    *,
    tag: str,
    artifacts: Sequence[Path],
    staging_asc_dir: Path,
    gnupghome: str,
    passphrase_file: str,
    pubkey_path: Path,
    subkey_fpr: str,
) -> List[Dict[str, Any]]:
    """Sign all artifacts locally and verify every `.asc` against the committed pubkey."""
    if not pubkey_path.is_file():
        raise PublishError(f"committed GPG public key not found: {pubkey_path}")
    if not gnupghome or not Path(gnupghome).is_dir():
        raise PublishError("MESHHARBOR_RELEASE_GNUPGHOME must point to a valid GNUPGHOME directory")
    if not passphrase_file or not Path(passphrase_file).is_file():
        raise PublishError("MESHHARBOR_RELEASE_PASSPHRASE_FILE must point to a readable passphrase file")
    if not (1 <= len(artifacts) <= MAX_MANIFEST_ASSETS):
        raise PublishError(f"artifact count {len(artifacts)} outside 1..={MAX_MANIFEST_ASSETS}")

    version = tag_version(tag)
    verify_home = Path(tempfile.mkdtemp(prefix="mh-gpg-verify-"))
    try:
        subprocess.run(
            ["gpg", "--homedir", str(verify_home), "--batch", "--quiet", "--import", str(pubkey_path)],
            check=True,
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )

        seen: set[str] = set()
        results: List[Dict[str, Any]] = []
        sign_env = dict(os.environ)
        sign_env["GNUPGHOME"] = gnupghome

        for artifact in artifacts:
            if artifact.is_symlink() or not artifact.is_file():
                raise PublishError(f"artifact is not a regular non-symlink file: {artifact}")
            name = artifact.name
            validate_token(name)
            validate_token(f"{name}.asc")
            if name.endswith(".asc") or name == "release-manifest.json":
                raise PublishError(f"unexpected artifact filename: {name}")
            if name in seen:
                raise PublishError(f"duplicate artifact filename: {name}")
            seen.add(name)
            if not filename_carries_exact_version(name, version):
                raise PublishError(f"artifact {name!r} does not carry exact tag version {version!r}")

            bin_sha, bin_size = sha256_file(artifact)
            if not (1 <= bin_size <= MAX_BINARY_ASSET_BYTES):
                raise PublishError(f"artifact {name!r} size {bin_size} outside 1..={MAX_BINARY_ASSET_BYTES}")

            asc_path = staging_asc_dir / f"{name}.asc"
            subprocess.run(
                [
                    "gpg",
                    "--batch",
                    "--yes",
                    "--quiet",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase-file",
                    passphrase_file,
                    "--local-user",
                    f"{subkey_fpr}!",
                    "--armor",
                    "--detach-sign",
                    "-o",
                    str(asc_path),
                    str(artifact),
                ],
                check=True,
                env=sign_env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
            )

            verify_proc = subprocess.run(
                [
                    "gpg",
                    "--homedir",
                    str(verify_home),
                    "--batch",
                    "--status-fd",
                    "1",
                    "--verify",
                    str(asc_path),
                    str(artifact),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
            )
            if verify_proc.returncode != 0 or f"[GNUPG:] VALIDSIG {subkey_fpr} " not in verify_proc.stdout:
                raise PublishError(f"{name}.asc failed verification against pinned subkey {subkey_fpr}")

            asc_sha, asc_size = sha256_file(asc_path)
            if not (1 <= asc_size <= MAX_ASC_BYTES):
                raise PublishError(f"{name}.asc size {asc_size} outside 1..={MAX_ASC_BYTES}")
            results.append({
                "path": artifact,
                "name": name,
                "size": bin_size,
                "sha256": bin_sha,
                "object_key": f"{tag}/{name}",
                "asc_path": asc_path,
                "asc_size": asc_size,
                "asc_sha256": asc_sha,
            })
        return results
    finally:
        shutil.rmtree(verify_home, ignore_errors=True)


def wait_for_convergence_gate(
    client: PersonalWebAdminClient,
    required_artifacts: Sequence[Tuple[str, str, str]],
    timeout_secs: int,
) -> Dict[str, Any]:
    """Poll edge replica matrix until all healthy edges converge or timeout checks hard floor."""
    deadline = time.monotonic() + max(1, int(timeout_secs))
    last_eval: Dict[str, Any] = {}
    while True:
        try:
            edges, matrix = client.list_edges_and_matrix(deadline_mono=deadline)
        except PublishError:
            if last_eval.get("floor_met"):
                return last_eval
            raise
        last_eval = evaluate_convergence(edges, matrix, required_artifacts)
        if last_eval["all_healthy_ready"]:
            return last_eval
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(CONVERGENCE_POLL_INTERVAL, remaining))

    if last_eval.get("floor_met"):
        return last_eval
    raise PublishError(
        "convergence gate FAILED (refusing to expose release manifest): "
        + json.dumps(last_eval, ensure_ascii=False, indent=2)
    )


def build_ssh_bash_command(remote_script: str) -> str:
    """Wrap a remote bash script as ONE shell-safe string for OpenSSH."""
    return shlex.join(["bash", "-c", remote_script])


def deploy_manifest_locally(release_dir: Path, tag: str, manifest_bytes: bytes, asc_files: Sequence[Path]) -> None:
    validate_tag(tag)
    if not (1 <= len(manifest_bytes) <= MAX_MANIFEST_BYTES):
        raise PublishError(f"release-manifest.json size {len(manifest_bytes)} outside 1..={MAX_MANIFEST_BYTES}")
    if not release_dir.is_dir():
        raise PublishError(f"local release dir does not exist: {release_dir}")
    target = release_dir / tag
    if target.exists() or target.is_symlink():
        raise PublishError(f"{target} already exists — a published tag is immutable")
    total_meta = len(manifest_bytes)
    asc_blobs: List[Tuple[str, bytes]] = []
    for asc in asc_files:
        raw = asc.read_bytes()
        if not (1 <= len(raw) <= MAX_ASC_BYTES):
            raise PublishError(f"{asc.name} size {len(raw)} outside 1..={MAX_ASC_BYTES}")
        total_meta += len(raw)
        asc_blobs.append((asc.name, raw))
    if total_meta > MAX_RELEASE_METADATA_BYTES:
        raise PublishError(
            f"aggregate release metadata size {total_meta} bytes exceeds cap {MAX_RELEASE_METADATA_BYTES} bytes"
        )
    stage = release_dir / f".staging-{tag}-{os.getpid()}"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(mode=0o700)
    try:
        manifest_path = stage / "release-manifest.json"
        manifest_path.write_bytes(manifest_bytes)
        os.chmod(manifest_path, 0o644)
        for asc_name, raw in asc_blobs:
            dst = stage / asc_name
            dst.write_bytes(raw)
            os.chmod(dst, 0o644)
        verify_manifest_dir(stage, expected_tag=tag)
        os.chmod(stage, 0o755)
        os.rename(stage, target)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise


def deploy_manifest_ssh(
    remote_host: str,
    remote_release_dir: str,
    tag: str,
    manifest_bytes: bytes,
    asc_files: Sequence[Path],
) -> None:
    validate_tag(tag)
    if not (1 <= len(manifest_bytes) <= MAX_MANIFEST_BYTES):
        raise PublishError(f"release-manifest.json size {len(manifest_bytes)} outside 1..={MAX_MANIFEST_BYTES}")
    total_meta = len(manifest_bytes)
    asc_blobs: List[Tuple[str, bytes]] = []
    for asc in asc_files:
        raw = asc.read_bytes()
        if not (1 <= len(raw) <= MAX_ASC_BYTES):
            raise PublishError(f"{asc.name} size {len(raw)} outside 1..={MAX_ASC_BYTES}")
        total_meta += len(raw)
        asc_blobs.append((asc.name, raw))
    if total_meta > MAX_RELEASE_METADATA_BYTES:
        raise PublishError(
            f"aggregate release metadata size {total_meta} bytes exceeds cap {MAX_RELEASE_METADATA_BYTES} bytes"
        )
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        m_info = tarfile.TarInfo("release-manifest.json")
        m_info.size = len(manifest_bytes)
        m_info.mode = 0o644
        tf.addfile(m_info, io.BytesIO(manifest_bytes))
        for asc_name, raw in asc_blobs:
            a_info = tarfile.TarInfo(asc_name)
            a_info.size = len(raw)
            a_info.mode = 0o644
            tf.addfile(a_info, io.BytesIO(raw))
    payload = buf.getvalue()
    expected_files = 1 + len(asc_files)

    remote_script = (
        "set -euo pipefail\n"
        f"dir={shlex.quote(remote_release_dir)}\n"
        f"tag={shlex.quote(tag)}\n"
        f"expected_files={expected_files}\n"
        '[ -d "$dir" ] || { echo "release dir missing: $dir" >&2; exit 1; }\n'
        '[ ! -e "$dir/$tag" ] || { echo "tag already exists: $dir/$tag" >&2; exit 1; }\n'
        'stage="$dir/.staging-$tag-$$"\n'
        'mkdir -m 700 "$stage"\n'
        'trap \'rm -rf "$stage"\' EXIT\n'
        'tar -xf - -C "$stage"\n'
        '[ -f "$stage/release-manifest.json" ] && [ ! -L "$stage/release-manifest.json" ] || { echo "missing manifest" >&2; exit 1; }\n'
        'actual_files=$(find "$stage" -mindepth 1 -maxdepth 1 -type f | wc -l)\n'
        '[ "$actual_files" -eq "$expected_files" ] || { echo "staged file count mismatch: $actual_files != $expected_files" >&2; exit 1; }\n'
        'chmod 644 "$stage"/*\n'
        'chmod 755 "$stage"\n'
        'mv -T "$stage" "$dir/$tag"\n'
        "trap - EXIT\n"
        'du -sh "$dir/$tag"\n'
    )
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            remote_host,
            build_ssh_bash_command(remote_script),
        ],
        input=payload,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise PublishError(
            f"atomic SSH deploy to {remote_host}:{remote_release_dir}/{tag} failed: "
            f"{proc.stderr.decode('utf-8', 'replace').strip()}"
        )


def resolve_admin_password(args: argparse.Namespace) -> str:
    if getattr(args, "admin_password", None):
        return str(args.admin_password)
    pw_file = getattr(args, "admin_password_file", None) or os.environ.get("PERSONALWEB_ADMIN_PASSWORD_FILE")
    if pw_file:
        return Path(pw_file).read_text(encoding="utf-8").strip()
    env_pw = os.environ.get("PERSONALWEB_ADMIN_PASSWORD", "")
    if env_pw:
        return env_pw
    raise PublishError(
        "PersonalWeb admin password missing; set PERSONALWEB_ADMIN_PASSWORD or --admin-password-file"
    )


def verify_manifest_dir(tag_dir: Path, *, expected_tag: Optional[str] = None) -> Dict[str, Any]:
    """Verify a manifest-mode tag directory's full schema and companion `.asc` SHA-256 hashes."""
    manifest_path = tag_dir / "release-manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise PublishError(f"missing or symlinked manifest: {manifest_path}")
    raw = manifest_path.read_bytes()
    if not (1 <= len(raw) <= MAX_MANIFEST_BYTES):
        raise PublishError(f"manifest size out of bounds: {len(raw)}")
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except ValueError as err:
        raise PublishError(f"invalid release-manifest.json: {err}") from err
    tag = expected_tag or tag_dir.name
    data = validate_manifest_dict(parsed, tag)
    for item in data["assets"]:
        name = item["name"]
        asc_path = tag_dir / f"{name}.asc"
        if asc_path.is_symlink() or not asc_path.is_file():
            raise PublishError(f"missing or symlinked companion signature: {asc_path}")
        actual_sha, asc_size = sha256_file(asc_path)
        if not (1 <= asc_size <= MAX_ASC_BYTES):
            raise PublishError(f"invalid .asc size for {name}: {asc_size}")
        if actual_sha != item["asc_sha256"]:
            raise PublishError(f"{name}.asc sha256 mismatch: expected {item['asc_sha256']}, got {actual_sha}")
    return data


def cmd_publish(args: argparse.Namespace) -> int:
    tag = validate_tag(args.tag)
    namespace = validate_namespace(args.namespace)
    if namespace == "applications":
        raise PublishError("release feed namespace must not be 'applications' (use --publish-public-installers)")
    artifacts = [Path(p) for p in args.artifacts]
    if not (1 <= len(artifacts) <= MAX_MANIFEST_ASSETS):
        raise PublishError(f"artifact count must be in 1..={MAX_MANIFEST_ASSETS}, got {len(artifacts)}")

    # Pre-validate complete agent inventory & public installer set BEFORE signing or uploading!
    validate_agent_release_inventory(
        tag,
        artifacts,
        expected_count=args.expected_artifacts,
        allow_partial=args.allow_partial_inventory,
    )
    public_picks: List[Tuple[Path, str, str]] = []
    if args.publish_public_installers:
        public_picks = select_public_installers(tag, artifacts)

    gnupghome = os.environ.get("MESHHARBOR_RELEASE_GNUPGHOME", "")
    passphrase_file = os.environ.get("MESHHARBOR_RELEASE_PASSPHRASE_FILE", "")
    pubkey_path = Path(args.pubkey)
    subkey_fpr = args.subkey
    admin_password = resolve_admin_password(args)

    asc_stage = Path(tempfile.mkdtemp(prefix=f"mh-asc-{tag}-"))
    client = PersonalWebAdminClient(
        args.personalweb_url,
        max_chunk_size=getattr(args, "chunk_size", DEFAULT_CLIENT_CHUNK_SIZE),
    )
    try:
        print(f"[1/5] Signing and verifying {len(artifacts)} artifact(s) locally with {subkey_fpr}...")
        signed = sign_and_verify_artifacts(
            tag=tag,
            artifacts=artifacts,
            staging_asc_dir=asc_stage,
            gnupghome=gnupghome,
            passphrase_file=passphrase_file,
            pubkey_path=pubkey_path,
            subkey_fpr=subkey_fpr,
        )

        # Pre-validate manifest schema + aggregate metadata size cap BEFORE uploading anything!
        draft_manifest = build_release_manifest(
            tag=tag,
            namespace=namespace,
            published_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            assets=signed,
        )
        draft_bytes = (json.dumps(draft_manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        asc_paths = [item["asc_path"] for item in signed]
        draft_meta_bytes = len(draft_bytes) + sum(p.stat().st_size for p in asc_paths)
        if len(draft_bytes) > MAX_MANIFEST_BYTES or draft_meta_bytes > MAX_RELEASE_METADATA_BYTES:
            raise PublishError(
                f"aggregate release metadata size {draft_meta_bytes} bytes exceeds cap "
                f"{MAX_RELEASE_METADATA_BYTES} bytes"
            )

        print(f"[2/5] Authenticating to PersonalWeb ({args.personalweb_url}) and uploading via Direct-to-Shield...")
        client.login(admin_password)
        existing_ns_objs = {
            str(o.get("object_key")): o for o in client.list_objects(namespace)
        }
        required_for_gate: List[Tuple[str, str, str]] = []

        for item in signed:
            okey = item["object_key"]
            existing = existing_ns_objs.get(okey)
            if existing is not None:
                ex_sha = str(existing.get("sha256") or "").lower()
                ex_size = int(existing.get("size_bytes") or existing.get("size") or 0)
                if ex_sha == item["sha256"] and ex_size == item["size"]:
                    print(f"  - {okey}: already uploaded on Shield with matching SHA-256 (reusing)")
                    required_for_gate.append((namespace, okey, item["sha256"]))
                    continue
                raise PublishError(
                    f"immutable tag conflict: {namespace}/{okey} already exists with different SHA-256 ({ex_sha})"
                )

            print(f"  - Uploading {okey} ({item['size']:,} bytes) direct to Shield...")
            client.direct_upload_file(
                local_path=item["path"],
                sha256_hex=item["sha256"],
                size_bytes=item["size"],
                init_payload={
                    "namespace": namespace,
                    "object_key": okey,
                    "filename": item["name"],
                    "expected_size": item["size"],
                    "expected_sha256": item["sha256"],
                    "replication_policy": "eager_all",
                },
            )
            required_for_gate.append((namespace, okey, item["sha256"]))

        if public_picks:
            app_objs = [
                o for o in client.list_objects("applications")
                if str(o.get("object_key") or "").startswith("MeshHarbor/")
            ]
            signed_by_path = {item["path"]: item for item in signed}
            print(f"[3/5] Uploading {len(public_picks)} public installer(s) to applications/MeshHarbor (CAS dedup)...")
            for local_path, public_name, series_suffix in public_picks:
                meta = signed_by_path[local_path]
                prev = next(
                    (
                        o for o in app_objs
                        if str(o.get("filename") or "").endswith(series_suffix)
                    ),
                    None,
                )
                init_payload: Dict[str, Any] = {
                    "namespace": "applications",
                    "application": "MeshHarbor",
                    "filename": public_name,
                    "expected_size": meta["size"],
                    "expected_sha256": meta["sha256"],
                    "replication_policy": "eager_all",
                }
                if prev is not None:
                    prev_name = str(prev["filename"])
                    init_payload["replace_target"] = prev_name
                    init_payload["replace_target_object_id"] = str(prev["object_id"])
                    if prev.get("version_id"):
                        init_payload["expected_version_id"] = str(prev["version_id"])
                    init_payload["replace_overwrite"] = prev_name == public_name
                else:
                    init_payload["create_only"] = True
                print(
                    f"  - Public installer MeshHarbor/{public_name} "
                    f"(replace={init_payload.get('replace_target', '<new>')})..."
                )
                client.direct_upload_file(
                    local_path=local_path,
                    sha256_hex=meta["sha256"],
                    size_bytes=meta["size"],
                    init_payload=init_payload,
                )
                required_for_gate.append(("applications", f"MeshHarbor/{public_name}", meta["sha256"]))
        else:
            print("[3/5] Skipping public applications/MeshHarbor installers (--publish-public-installers not set).")

        print(f"[4/5] Waiting up to {args.convergence_timeout}s for mandatory edge convergence gate...")
        gate = wait_for_convergence_gate(client, required_for_gate, args.convergence_timeout)
        print(
            f"  - Gate passed: all_healthy_ready={gate['all_healthy_ready']} "
            f"healthy_edges={gate['healthy_edge_count']} "
            f"cn_443={gate['cn_443_edges']}"
        )

        # Stamp published_at AFTER convergence completes (immediately before atomic deploy)
        # so the post-deployment 15-minute drain window starts at actual rollout time.
        published_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        manifest = build_release_manifest(
            tag=tag,
            namespace=namespace,
            published_at=published_at,
            assets=signed,
        )
        manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        total_meta_bytes = len(manifest_bytes) + sum(p.stat().st_size for p in asc_paths)
        if len(manifest_bytes) > MAX_MANIFEST_BYTES or total_meta_bytes > MAX_RELEASE_METADATA_BYTES:
            raise PublishError(
                f"aggregate release metadata size {total_meta_bytes} bytes exceeds cap "
                f"{MAX_RELEASE_METADATA_BYTES} bytes"
            )

        if args.local_release_dir:
            print(f"[5/5] Deploying {total_meta_bytes} bytes atomically to {args.local_release_dir}/{tag}...")
            deploy_manifest_locally(Path(args.local_release_dir), tag, manifest_bytes, asc_paths)
        else:
            print(
                f"[5/5] Deploying {total_meta_bytes} bytes atomically to "
                f"{args.remote_host}:{args.remote_release_dir}/{tag}..."
            )
            deploy_manifest_ssh(
                args.remote_host,
                args.remote_release_dir,
                tag,
                manifest_bytes,
                asc_paths,
            )
        print(f"Published {tag} ({len(signed)} assets, {total_meta_bytes} B on center). Visible to agents within 30s.")
        return 0
    finally:
        client.logout()
        shutil.rmtree(asc_stage, ignore_errors=True)


def _inspect_local_dirs_and_kept_manifests(
    rel_dir: Path, keep_tags: Sequence[str]
) -> Tuple[Dict[str, bool], Dict[str, Dict[str, Any]], Dict[str, Optional[datetime]]]:
    """Strictly verify every retained manifest dir and inventory all local release dirs."""
    if not rel_dir.is_dir():
        raise PublishError(f"local release dir does not exist: {rel_dir}")
    dir_entries: Dict[str, bool] = {}
    for child in sorted(rel_dir.iterdir(), key=lambda p: p.name):
        if child.name.startswith(".") or child.is_symlink() or not child.is_dir():
            continue
        mp = child / "release-manifest.json"
        dir_entries[child.name] = mp.is_file() and not mp.is_symlink()

    kept_manifests: Dict[str, Dict[str, Any]] = {}
    kept_stamps: Dict[str, Optional[datetime]] = {}
    for tag in keep_tags:
        tdir = rel_dir / tag
        if not tdir.is_dir() or tdir.is_symlink():
            raise PublishError(f"retained tag directory missing: {tdir}")
        data = verify_manifest_dir(tdir, expected_tag=tag)
        kept_manifests[tag] = data
        pub_ts = _parse_iso_utc(str(data.get("published_at") or ""))
        mtime_ts = datetime.fromtimestamp(tdir.stat().st_mtime, tz=timezone.utc)
        kept_stamps[tag] = max(pub_ts, mtime_ts) if pub_ts is not None else None
    return dir_entries, kept_manifests, kept_stamps


def _inspect_remote_dirs_and_kept_manifests(
    remote_host: str, remote_release_dir: str, keep_tags: Sequence[str]
) -> Tuple[Dict[str, bool], Dict[str, Dict[str, Any]], Dict[str, Optional[datetime]]]:
    """Inspect remote release dirs and fetch full retained manifests + verified .asc hashes."""
    keep_json = json.dumps(list(keep_tags))
    remote_script = (
        "set -euo pipefail\n"
        f"dir={shlex.quote(remote_release_dir)}\n"
        '[ -d "$dir" ] || { echo "release dir missing: $dir" >&2; exit 1; }\n'
        "python3 - \"$dir\" "
        + shlex.quote(keep_json)
        + " <<'PY'\n"
        "import hashlib, json, sys\n"
        "from pathlib import Path\n"
        "rel_dir = Path(sys.argv[1])\n"
        "keeps = json.loads(sys.argv[2])\n"
        "dirs = {}\n"
        "for p in sorted(rel_dir.iterdir(), key=lambda x: x.name):\n"
        "    if p.name.startswith('.') or p.is_symlink() or not p.is_dir():\n"
        "        continue\n"
        "    mp = p / 'release-manifest.json'\n"
        "    dirs[p.name] = mp.is_file() and not mp.is_symlink()\n"
        "kept = {}\n"
        "for tag in keeps:\n"
        "    tdir = rel_dir / tag\n"
        "    if not tdir.is_dir() or tdir.is_symlink():\n"
        "        kept[tag] = {'error': f'missing retained dir {tag}'}\n"
        "        continue\n"
        "    mp = tdir / 'release-manifest.json'\n"
        "    if mp.is_symlink() or not mp.is_file():\n"
        "        kept[tag] = {'error': f'missing or symlinked release-manifest.json in {tag}'}\n"
        "        continue\n"
        "    raw = mp.read_bytes()\n"
        "    if not (1 <= len(raw) <= 1048576):\n"
        "        kept[tag] = {'error': f'manifest size out of bounds in {tag}'}\n"
        "        continue\n"
        "    try:\n"
        "        manifest = json.loads(raw.decode('utf-8'))\n"
        "    except Exception as exc:\n"
        "        kept[tag] = {'error': f'invalid manifest json in {tag}: {exc}'}\n"
        "        continue\n"
        "    asc_info = {}\n"
        "    for item in (manifest.get('assets') if isinstance(manifest, dict) and isinstance(manifest.get('assets'), list) else []):\n"
        "        name = item.get('name') if isinstance(item, dict) else None\n"
        "        if not isinstance(name, str) or '/' in name or name in ('.', '..'):\n"
        "            continue\n"
        "        ap = tdir / f'{name}.asc'\n"
        "        if ap.is_symlink() or not ap.is_file():\n"
        "            asc_info[name] = None\n"
        "        else:\n"
        "            ab = ap.read_bytes()\n"
        "            asc_info[name] = {'size': len(ab), 'sha256': hashlib.sha256(ab).hexdigest()}\n"
        "    kept[tag] = {'manifest': manifest, 'asc': asc_info, 'mtime': tdir.stat().st_mtime}\n"
        "print(json.dumps({'dirs': dirs, 'kept': kept}))\n"
        "PY\n"
    )
    proc = subprocess.run(
        [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            remote_host,
            build_ssh_bash_command(remote_script),
        ],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise PublishError(f"failed inspecting remote release dirs: {proc.stderr.strip()}")
    payload = json.loads(proc.stdout)
    raw_dirs = payload.get("dirs")
    if not isinstance(raw_dirs, dict):
        raise PublishError("malformed remote release directory inspection payload")
    dir_entries = {str(k): bool(v) for k, v in raw_dirs.items()}

    kept_manifests: Dict[str, Dict[str, Any]] = {}
    kept_stamps: Dict[str, Optional[datetime]] = {}
    for tag in keep_tags:
        info = (payload.get("kept") or {}).get(tag)
        if not isinstance(info, dict):
            raise PublishError(f"retained tag directory missing on {remote_host}: {remote_release_dir}/{tag}")
        if info.get("error"):
            raise PublishError(f"retained tag {tag!r} failed remote verification: {info['error']}")
        data = validate_manifest_dict(info.get("manifest"), tag)
        asc_map = info.get("asc") if isinstance(info.get("asc"), dict) else {}
        for asset in data["assets"]:
            name = asset["name"]
            ainfo = asc_map.get(name)
            if not isinstance(ainfo, dict):
                raise PublishError(f"retained tag {tag!r} missing companion {name}.asc on {remote_host}")
            asize = int(ainfo.get("size") or 0)
            asha = str(ainfo.get("sha256") or "")
            if not (1 <= asize <= MAX_ASC_BYTES) or asha != asset["asc_sha256"]:
                raise PublishError(
                    f"retained tag {tag!r} companion {name}.asc failed hash/size verification on {remote_host}"
                )
        kept_manifests[tag] = data
        pub_ts = _parse_iso_utc(str(data.get("published_at") or ""))
        mtime_raw = info.get("mtime")
        mtime_ts = datetime.fromtimestamp(float(mtime_raw), tz=timezone.utc) if mtime_raw is not None else None
        if pub_ts is not None and mtime_ts is not None:
            kept_stamps[tag] = max(pub_ts, mtime_ts)
        else:
            kept_stamps[tag] = None
    return dir_entries, kept_manifests, kept_stamps


def cmd_prune(args: argparse.Namespace) -> int:
    namespace = validate_namespace(args.namespace)
    if namespace == "applications":
        raise PublishError("refusing to prune namespace='applications'")
    keep_tags = [validate_tag(t) for t in (args.keep or [])]
    if not keep_tags:
        raise PublishError("--keep <tag> is required when pruning old releases")

    # ALWAYS verify the complete deployed retained release(s) + post-deploy drain window
    # BEFORE touching CAS or directories (even when --skip-remote-dirs is set!).
    if args.local_release_dir:
        rel_dir = Path(args.local_release_dir)
        dir_entries, kept_manifests, kept_stamps = _inspect_local_dirs_and_kept_manifests(rel_dir, keep_tags)
    else:
        dir_entries, kept_manifests, kept_stamps = _inspect_remote_dirs_and_kept_manifests(
            args.remote_host, args.remote_release_dir, keep_tags
        )

    check_drain_window(kept_stamps, args.min_age_minutes)
    for tag in keep_tags:
        manifest = kept_manifests[tag]
        validate_agent_release_inventory(
            tag,
            [Path(a["name"]) for a in manifest["assets"]],
            expected_count=DEFAULT_AGENT_INVENTORY_COUNT,
            allow_partial=False,
        )
    dirs_to_remove = select_prunable_local_dirs(
        dir_entries,
        keep_tags,
        prune_legacy_dirs=args.prune_legacy_dir or (),
        require_kept_present=True,
    )

    admin_password = resolve_admin_password(args)
    client = PersonalWebAdminClient(args.personalweb_url)
    try:
        client.login(admin_password)
        objects = client.list_objects(namespace)
        prunable = select_prunable_objects(
            objects,
            namespace=namespace,
            keep_tags=keep_tags,
            kept_manifests=kept_manifests,
            require_kept_present=True,
        )
        print(
            f"Found {len(prunable)} strictly-older superseded object(s) in namespace={namespace} "
            f"(keeping {sorted(keep_tags)}):"
        )
        for item in prunable:
            if args.dry_run:
                print(f"  [dry-run] DELETE /api/admin/downloads/objects/{item['object_id']} ({item['object_key']})")
            else:
                client.delete_object(item["object_id"])
                print(f"  - Deleted {item['object_key']} ({item['object_id']})")

        if args.local_release_dir:
            rel_dir = Path(args.local_release_dir)
            for d in dirs_to_remove:
                if args.dry_run:
                    print(f"  [dry-run] rm -rf {rel_dir / d}")
                else:
                    shutil.rmtree(rel_dir / d)
                    print(f"  - Removed local release dir {rel_dir / d}")
        elif not args.skip_remote_dirs:
            for d in dirs_to_remove:
                target = args.remote_release_dir.rstrip("/") + "/" + d
                if args.dry_run:
                    print(f"  [dry-run] ssh {args.remote_host} rm -rf {target}")
                else:
                    rm_script = f"set -euo pipefail\nrm -rf -- {shlex.quote(target)}\n"
                    rm_proc = subprocess.run(
                        [
                            "ssh",
                            "-o",
                            "BatchMode=yes",
                            "-o",
                            "ConnectTimeout=15",
                            args.remote_host,
                            build_ssh_bash_command(rm_script),
                        ],
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                    )
                    if rm_proc.returncode != 0:
                        raise PublishError(f"failed removing remote dir {d}: {rm_proc.stderr.strip()}")
                    print(f"  - Removed remote release dir {args.remote_host}:{target}")
        return 0
    finally:
        client.logout()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Publish MeshHarbor releases via PersonalWeb Direct-to-Shield edges."
    )
    parser.add_argument(
        "--prune-old-releases",
        action="store_true",
        help="Prune strictly older same-family meshharbor-releases objects and dirs (requires --keep).",
    )
    parser.add_argument(
        "--verify-manifest",
        metavar="TAG_DIR",
        help="Verify a local release-manifest.json tag directory and its companion .asc hashes.",
    )
    parser.add_argument("--tag", help="Release tag (e.g. agent-v9.6.0).")
    parser.add_argument(
        "--namespace",
        default=DEFAULT_NAMESPACE,
        help=f"PersonalWeb CAS namespace (default: {DEFAULT_NAMESPACE}).",
    )
    parser.add_argument(
        "--personalweb-url",
        default=os.environ.get("PERSONALWEB_URL", DEFAULT_PERSONALWEB_URL),
        help=f"PersonalWeb base URL (default: {DEFAULT_PERSONALWEB_URL}).",
    )
    parser.add_argument("--admin-password", help="PersonalWeb admin password (prefer env/file).")
    parser.add_argument("--admin-password-file", help="Path to file containing PersonalWeb admin password.")
    parser.add_argument(
        "--remote-host",
        default=DEFAULT_REMOTE_HOST,
        help=f"SSH host for atomic manifest deploy/prune (default: {DEFAULT_REMOTE_HOST}).",
    )
    parser.add_argument(
        "--remote-release-dir",
        default=DEFAULT_REMOTE_RELEASE_DIR,
        help=f"Remote releases-local directory (default: {DEFAULT_REMOTE_RELEASE_DIR}).",
    )
    parser.add_argument(
        "--local-release-dir",
        help="Deploy/prune manifests against a local directory instead of SSH.",
    )
    parser.add_argument(
        "--pubkey",
        default=str(repo_root() / "scripts/signing/gpg/meshharbor-release-pubkey.asc"),
        help="Committed GPG release public key path.",
    )
    parser.add_argument(
        "--subkey",
        default=os.environ.get("MESHHARBOR_RELEASE_SUBKEY", DEFAULT_SUBKEY_FPR),
        help=f"Pinned GPG signing subkey fingerprint (default: {DEFAULT_SUBKEY_FPR}).",
    )
    parser.add_argument(
        "--publish-public-installers",
        action="store_true",
        help="Also upload the 3 public installers to applications/MeshHarbor with replace_target.",
    )
    parser.add_argument(
        "--expected-artifacts",
        type=int,
        default=DEFAULT_AGENT_INVENTORY_COUNT,
        help=f"Expected artifact count for immutable agent-v* releases (default: {DEFAULT_AGENT_INVENTORY_COUNT}).",
    )
    parser.add_argument(
        "--allow-partial-inventory",
        action="store_true",
        help="Allow publishing an agent-v* release with fewer than --expected-artifacts (dev/staging only).",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=DEFAULT_CLIENT_CHUNK_SIZE,
        help=(
            f"Max Direct-to-Shield PATCH chunk size in bytes, capped to server chunk_size "
            f"(default: {DEFAULT_CLIENT_CHUNK_SIZE}, min: {MIN_CLIENT_CHUNK_SIZE})."
        ),
    )
    parser.add_argument(
        "--convergence-timeout",
        type=int,
        default=DEFAULT_CONVERGENCE_TIMEOUT,
        help=f"Seconds to wait for edge convergence gate (default: {DEFAULT_CONVERGENCE_TIMEOUT}).",
    )
    parser.add_argument(
        "--keep",
        action="append",
        default=[],
        help="Tag to retain during --prune-old-releases (may be specified multiple times).",
    )
    parser.add_argument(
        "--prune-legacy-dir",
        action="append",
        default=[],
        help="Explicitly allow pruning a named strictly-older plain-file release dir (e.g. one-time 9.5.0 migration).",
    )
    parser.add_argument(
        "--min-age-minutes",
        type=int,
        default=DEFAULT_PRUNE_MIN_AGE_MINUTES,
        help=f"Minimum age (minutes) of retained release before pruning older ones (default: {DEFAULT_PRUNE_MIN_AGE_MINUTES}).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print prune actions without deleting.")
    parser.add_argument(
        "--skip-remote-dirs",
        action="store_true",
        help="Skip remote directory deletion after verifying retained deployment + drain window.",
    )
    parser.add_argument("artifacts", nargs="*", help="Release binary artifact files to sign and upload.")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.verify_manifest:
            data = verify_manifest_dir(Path(args.verify_manifest))
            print(
                f"verified manifest {data['tag_name']}: "
                f"{len(data['assets'])} edge asset(s) + companion .asc hashes"
            )
            return 0
        if args.prune_old_releases:
            return cmd_prune(args)
        if not args.tag:
            parser.error("--tag is required unless --prune-old-releases or --verify-manifest is specified")
        return cmd_publish(args)
    except PublishError as err:
        print(f"ERROR: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
