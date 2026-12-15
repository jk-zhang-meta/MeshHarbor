# MeshHarbor — Project Agent Instructions

Read [CLAUDE.md](./CLAUDE.md) for the full product mission, architecture, and field acceptance bar.

## Standing Release & Operations Rules

1. **Final Release Must Deploy to Isvoro (Server + Self-Update Feed + PersonalWeb App Downloads)**:
   - **当最终版本确定后，一定要完整发布到 Isvoro**（三处必须同步到位，缺一不可）：
     1. **MeshHarbor 服务端 + Web UI**：部署容器镜像到 `isvoro-hk` 并验证 `https://www.itachi.fans/meshharbor/health`。
     2. **Agent 自动更新源**：GPG 签名并原子发布到 `isvoro-hk:/opt/meshharbor/releases-local/agent-v<version>`（同时清理旧版本目录）。
     3. **PersonalWeb 应用下载站**：原子替换 `isvoro-hk:/var/www/personalweb-applications/MeshHarbor/` 下的公开安装包（`root:root` `0640`，沿用系列文件名以继承下载计数，删除旧版且不留备份目录），并通过 `https://www.itachi.fans/api/applications` 实测确认版本号、大小与标签全部生效：
        - `MeshHarbor-<version>-Linux-x86_64.deb`（来自 `meshharbor_<version>_amd64.deb`）
        - `MeshHarbor-<version>-macOS-arm64.pkg`（来自 `meshharbord-<version>-aarch64-apple-darwin.pkg`）
        - `MeshHarbor-<version>-Windows-x64.msi`（来自 **perUser** `meshharbor-<version>-x86_64-pc-windows-msvc.msi`）
        - `MeshHarbor-latest-Linux-install.sh`（与 `scripts/install.sh` 保持同步，保留既有标签）
2. **CodeGraph First**:
   - Inspect symbols, callers, and cross-file dependencies with `codegraph_explore` using the canonical symlink-free path `/mnt/c/Users/jesus/OneDrive/05_MyWork/MeshHarbor` before reading or editing source files.
3. **No Backup Clutter**:
   - Never leave `.bak` / `.orig` or old server/local backup copies behind during edits or releases.
4. **Remote Control & Headless Linux Guardrails**:
   - Preserve the built-in headless Linux virtual desktop (`agents/meshharbord/src/virtual_desktop.rs`, XorgDummy/Xvfb + bundled desktop) and its coexistence with external seatless `xrdp` sessions.
   - Do not reintroduce standalone Windows RDP buttons/launchers (`mh rdp`, `rdp_client`, Desktop split-button, `RdpFallbackCard`).
5. **Generation-Style Versioning (Starting at MeshHarbor 7)**:
   - Starting from the release after `0.7.2`, iterate MeshHarbor by integer generations like iPhone (`7` → `8` → `9` → `10`).
   - **User-facing display** (Desktop/Web/Android/iOS UI, CLI, release notes): collapse trailing `.0.0` / `.0` so `7.0.0` displays as `v7` / `MeshHarbor 7` (or `v7.1` if a hotfix minor `7.1.0` is ever cut).
   - **Packaging & semver metadata** (`Cargo.toml`, `package.json`, Android `versionName`, iOS `CFBundleShortVersionString`, Windows MSI `ProductVersion`, macOS `.pkg`, Debian `.deb`, self-updater `agent-v<version>`, and PersonalWeb download filenames): map generation `N` to `N.0.0` (`7.0.0`, `8.0.0`, `9.0.0`, staying within Windows MSI `Major <= 255`) so Cargo/MSI/semver upgrade checks remain natively compatible.
