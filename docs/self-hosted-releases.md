# Self-hosted releases — updates from our own domain

> **Status:** shipped on branch `feat/upgrade-own-domain-20261111` (item 17).
> **Policy it serves:** no CI ([deployment.md](deployment.md)), artifacts unsigned
> by code-signing certificates ([local-build.md](local-build.md#packaging-and-signing)),
> and every update is still anchored by a key compiled into the agent.

The center serves releases from **its own directory**. Agents on Windows, Linux and
macOS fetch the manifest and the bytes from the enrolled center (for the test center,
`https://www.itachi.fans/meshharbor`), and nothing in the path contacts github.com.

## Why this exists

Before this change, no artifact this project can build could pass the update path:

| Platform | Inherited anchor | Why it always refused our builds |
|---|---|---|
| Windows | Authenticode + signer name `G ROX LTD` | our MSIs are unsigned by policy |
| Linux / macOS | `.asc` against an inherited pinned GPG subkey | we do not hold that key's secret |
| Server | GitHub Releases of the configured repo, `.asc` paired | the repo has tags but no releases (the `GitHub returned 404` log) |

So the requirement had two halves. The bytes must come from our server, and an
anchor must exist that we can actually sign with. That anchor has to stay compiled
into the agent, because a digest from the same server is not a tamper anchor.

## Design

```mermaid
flowchart LR
    subgraph pub["Publisher (build host)"]
        B["local build<br/>(.msi / .deb / .pkg / .tar.gz)"] --> S["scripts/release-local.sh publish<br/>sign each artifact with the release subkey<br/>verify vs committed pubkey"]
    end
    S -->|"one rename of .staging-tag"| D[("releases.local_dir<br/>&lt;dir&gt;/&lt;tag&gt;/&lt;file&gt; + .asc")]
    subgraph center["Center (our domain)"]
        D --> SC["local_releases::scan<br/>(30 s cache, sha256 memo)"]
        SC --> RT["/api/{agent,tunnel,setup}/latest-release<br/>installers · /api/agent/artifacts/*"]
    end
    RT -->|manifest + bytes over HTTPS| A["agent updater / wizard / mh self-update"]
    A --> V{"sha256 ✓<br/>.asc vs PINNED key ✓<br/>artifact self-identifies as tag ✓"}
    V -->|all three| I["install"]
    V -->|any fails| R["discard, keep current version"]
```

| Piece | Where | What it does |
|---|---|---|
| Setting | `crates/config/src/settings.rs` `ReleasesSettings::local_dir` | `MESHHARBOR__RELEASES__LOCAL_DIR`. Set ⇒ this directory is the **only** source (no GitHub call, no fallback). Unset ⇒ the GitHub path, unchanged |
| Source switch | `crates/modules/fleet/src/releases.rs` `cached()` | the one branch every release route goes through |
| Scan | `crates/modules/fleet/src/local_releases.rs` | `<dir>/<tag>/<file>` → the same `AgentRelease` list GitHub produced; symlinks skipped, dot-entries skipped, tag/name token rules shared with the GitHub path |
| Delivery | `crates/modules/fleet/src/release_delivery.rs` `Source::Local` + `local_response` | streams from disk under the GitHub path's bounds: the `.asc` must be paired, the scanned size must still hold, and a symlink swapped in after the scan is refused |
| Anchor | `crates/tunnel-core/src/pgp_verify.rs` `PINNED_RELEASE_SIGNING_KEY` | replacement release signing subkey `C1C8755E7D7FAB495FEA70D59E801C82C6280A46`, certified by primary `01E81A1DA8FE2322671B4C9CA2B62EF3F63E8667` (2026-12-18) |
| Updater | `agents/meshharbord/src/updater.rs` `download_asset` | the pinned `.asc` check on **every** platform (Windows previously used Authenticode) |
| Publish | `scripts/release-local.sh` | signs, verifies against `scripts/signing/gpg/meshharbor-release-pubkey.asc`, then makes the tag visible in one atomic rename |

> ⚠️ **The local path cannot be injected.** `AgentReleaseAsset::local_path` is
> `#[serde(skip)]` in both directions. Nothing parsed from JSON can name a file for
> the server to stream, and the path never reaches a client. The asset URL a
> client sees is always the center's own `/api/agent/artifacts/<tag>/<name>`
> (`release_delivery::own_urls`).

> ⚠️ **The directory is a delivery channel, not a trust anchor.** The digest the
> scan computes comes from the same server that serves the bytes. The agent checks
> it, but only as a transport check. The anchor is the `.asc` against the key
> compiled into the agent, so a compromised center can withhold updates but
> cannot install anything.

## Publishing a release

```bash
export MESHHARBOR_RELEASE_GNUPGHOME=/path/to/private/gnupg        # never in the repo
export MESHHARBOR_RELEASE_PASSPHRASE_FILE=/path/to/passphrase.txt
scripts/release-local.sh publish /srv/meshharbor-releases agent-v0.4.152 \
    meshharbord-0.4.152-x86_64-unknown-linux-gnu.deb \
    meshharbor-0.4.152-x86_64-pc-windows-msvc.msi \
    meshharbor-0.4.152-aarch64-apple-darwin.pkg
```

- **Tags** follow the families the routes serve: `agent-v*`, `tunnel-v*`, `setup-v*`.
  A published tag is immutable; the script refuses to overwrite one.
- **Names** must carry the tag's version. The updater refuses an artifact that does
  not self-identify as the release it was offered as (`artifact_version.rs`), so the
  script catches the obvious mismatch before the field does.
- **Visibility:** agents see the release within one scan TTL (30 s) and their next
  check (`CHECK_INTERVAL` 4 h, or a pushed `rc:agent.update`). No refresh call is needed.

On the server, mount the directory read-only into the container and set
`MESHHARBOR__RELEASES__LOCAL_DIR` to the mount point.

## Distributed Edge Offload Mode

To avoid storing ~730 MB of release binaries per version on the origin center (`isvoro-hk`)
and to serve mainland and overseas fleets from the nearest regional edge, a release tag
directory under `releases.local_dir` may contain a `release-manifest.json` alongside its
local detached `.asc` signatures (~6.5 KB total on the center) while bulk binary artifacts
live on PersonalWeb distributed download edges (`namespace = "meshharbor-releases"`).

Plain tag directories *without* `release-manifest.json` remain 100% unchanged for
self-hosted deployments.

### Architecture

```mermaid
flowchart LR
    subgraph pub["Publisher (build host)"]
        B["local build<br/>(.deb / .pkg / .msi / .tar.gz / .exe)"] --> S["scripts/publish-release-edges.py<br/>local GPG sign + verify"]
        S -->|"Direct-to-Shield 16 MiB PATCH"| SH["Primary Shield (hyonix-hk)<br/>CAS namespace: meshharbor-releases"]
        SH -->|"eager_all replication"| ED["Regional Download Edges<br/>(*.dl.itachi.fans)"]
        S -->|"atomic &lt;10 KB deploy after convergence gate"| D[("releases.local_dir/&lt;tag&gt;/<br/>release-manifest.json + *.asc")]
    end
    subgraph center["MeshHarbor Center"]
        D --> SC["local_releases::scan"]
        SC --> RT["/api/agent/latest-release<br/>/api/agent/artifacts/*<br/>/api/agent/installer/*"]
        RT -->|"POST /api/internal/downloads/grant"| PW["PersonalWeb Internal Grant API"]
    end
    RT -->|"302 Found + X-MeshHarbor-Edge-Id"| A["agent updater / installers"]
    RT -->|"200 OK local .asc"| A
    A -->|"HTTPS GET / 206 Range + If-Range"| ED
```

### Manifest Schema (`<dir>/<tag>/release-manifest.json`)

`local_releases::scan()` inspects `release-manifest.json` strictly (regular non-symlink
file `<= 1 MiB`), rejects any mismatch fail-closed (never falling back to plain file scans),
and verifies every companion `<name>.asc` exists on disk as a regular non-symlink file
(`<= 1 MiB`) matching `asc_sha256`:

```json
{
  "schema_version": 1,
  "tag_name": "agent-v9.6.0",
  "published_at": "2026-12-31T08:00:00Z",
  "namespace": "meshharbor-releases",
  "assets": [
    {
      "name": "meshharbor_9.6.0_amd64.deb",
      "size": 108855348,
      "sha256": "<64-lowercase-hex>",
      "object_key": "agent-v9.6.0/meshharbor_9.6.0_amd64.deb",
      "asc_sha256": "<64-lowercase-hex>"
    }
  ]
}
```

Like `local_path`, `AgentReleaseAsset::edge_object` is `#[serde(skip)]` in both directions:
no external JSON can select an edge object, and internal namespace/object keys never leak in
`/api/agent/latest-release`.

### Server Configuration

| Environment Variable | Default | Purpose |
|---|---|---|
| `MESHHARBOR__RELEASES__LOCAL_DIR` | unset | Path to the mounted releases directory containing `<tag>/release-manifest.json` + `.asc` (or plain files) |
| `MESHHARBOR__RELEASES__EDGE_GRANT_URL` | unset | Internal PersonalWeb grant endpoint (e.g. `http://172.20.0.1:18046/api/internal/downloads/grant`) |
| `MESHHARBOR__RELEASES__EDGE_GRANT_TOKEN` | unset | Shared Bearer secret for `EDGE_GRANT_URL` (strictly redacted in `Debug` logs) |
| `MESHHARBOR__RELEASES__EDGE_ALLOWED_HOST_SUFFIXES` | `dl.itachi.fans` | Comma-separated allowed edge host suffixes validated before returning `302` or dialing the legacy bridge |

### Delivery & Backward Compatibility

- **Default (`302 Found` redirect)**: Clients sending `X-MeshHarbor-Edge-Redirect: 1`
  (`meshharbord` 9.6.0+), plus `install.sh`, `install.ps1`, `install-router.sh`, `curl`,
  and browsers receive `302 Found` with `Location`, `Cache-Control: private, no-store`,
  `Referrer-Policy: no-referrer`, `Vary: User-Agent, X-MeshHarbor-Edge-Redirect`, and
  `X-MeshHarbor-Edge-Id`. Both `/api/agent/artifacts/{tag}/{filename}` and
  `/api/agent/installer/{flavour}` support edge redirection; `.asc` signatures are always
  served locally (`200 OK`) without minting an edge grant.
- **Agent resilience (9.6.0+)**: The updater sends `X-MeshHarbor-Edge-Redirect: 1` to the
  center only, validates the `302` target against `https://<label>.dl.itachi.fans[:443|:2087]/d/...`
  (assets only, `*.itachi.fans` centers only), fetches bytes on a clean edge client with zero
  center headers/cookies, tracks cumulative `?exclude_edge=` across `:2087 -> :443` failover
  (up to 5 attempts / 600s budget), handles `429 Retry-After` (`<= 15s`) and expired-grant
  re-grants, and resumes interrupted bodies with HTTP `206 Range` + `If-Range: <etag>` across
  edges before enforcing `MIN_INSTALLER_BYTES`, SHA-256, pinned GPG `.asc`, and
  `artifact_version` binding.
- **Legacy zero-disk streaming bridge**: Pre-9.6.0 `meshharbord/*` and `meshharbor-cli/*`
  clients that omit `X-MeshHarbor-Edge-Redirect: 1` are transparently bridged (`proxy_mode: true`,
  `X-Accel-Buffering: no`, 15s connect / 30s read / 540s hard cap, bounded to 4 concurrent
  streams with `503 Retry-After: 30` backpressure) so existing fleets upgrade cleanly without
  storing bulk bytes on the center disk.

### Publishing & Delayed Retirement

```bash
export MESHHARBOR_RELEASE_GNUPGHOME=/path/to/private/gnupg
export MESHHARBOR_RELEASE_PASSPHRASE_FILE=/path/to/passphrase.txt
export PERSONALWEB_ADMIN_PASSWORD_FILE=/path/to/personalweb-admin-password.txt

# 1. Sign locally, Direct-to-Shield upload (meshharbor-releases + 3 public installers),
#    wait for convergence gate (primary shield + >=1 non_cn + >=1 CN :443), and atomically
#    deploy <10 KB manifest + .asc to isvoro-hk:/opt/meshharbor/releases-local/<tag>:
scripts/release-local.sh publish-edges \
    --tag agent-v9.6.0 \
    --publish-public-installers \
    dist/agent-v9.6.0/*

# 2. After verifying live rollout and waiting >= 15 min for in-flight downloads to drain,
#    prune superseded meshharbor-releases objects and old manifest directories (shared
#    applications/MeshHarbor blobs remain protected by CAS reference counting):
scripts/release-local.sh prune-edges --keep agent-v9.6.0
```

## The authorized key rotation (2026-12-18)

The 2026-11-14 signing subkey `8DA83F223C23F4EE02B86FF30CB5688FB46980E8`
(primary `B7CD4106EC3BE560C4B023E857ADA6182E5684DA`) was lost during a WSL
`AgentWork.vhdx` workspace reset. The user explicitly authorized a replacement
key and a one-time controlled bootstrap. The new certify-only primary is
`01E81A1DA8FE2322671B4C9CA2B62EF3F63E8667`; its signing subkey is
`C1C8755E7D7FAB495FEA70D59E801C82C6280A46`. Only the public certificate and
public proof signatures are committed. There is no overlap, trust-on-first-use,
old-pin fallback, or disabled verification.

Existing old-pin agents necessarily refuse artifacts signed by the replacement.
Their first upgrade must use the authorized, independently verified local
bootstrap, preserving account/device identity, configuration and installation
scope. Bootstrap alone does not prove built-in updates: a subsequent genuine
next-version update must verify the new signature and pass its normal operational
acceptance. Publishing new signatures cannot update old clients by itself.

The secret key and passphrase stay in private, nonsynchronized signing storage
with an independent off-host encrypted recovery backup, never in the repository,
OneDrive or logs. No private-key locator or secret is part of these release
documents.

## Verification record

| Check | Result |
|---|---|
| `pgp_verify` committed vector signed by the pinned key | verifies; a flipped byte and a foreign key are refused |
| `local_releases` scan rules (hidden, family, symlink, re-hash, serde) | unit tests |
| `release_delivery` local mode (own URLs, `.asc` pairing, exact bytes, changed file, symlink swap) | unit tests |
| Historical pre-rotation Linux update | item 17 field record; not evidence for the replacement-key bootstrap |
| Replacement-key bootstrap and subsequent native next-version update | separate operational acceptance required; not established by public proof-vector tests |
