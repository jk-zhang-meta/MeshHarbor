# MeshHarbor — Project Agent Instructions

Read [CLAUDE.md](./CLAUDE.md) for the full product mission, architecture, and field acceptance bar.

## Standing Release & Operations Rules

1. **Final Release Must Deploy to Isvoro**:
   - **当最终版本确定后，一定要发布 Isvoro**（每次确定最终发布版本并完成构建/验证后，必须同步发布更新到 Isvoro，不可遗漏）。
2. **CodeGraph First**:
   - Inspect symbols, callers, and cross-file dependencies with `codegraph_explore` using the canonical symlink-free path `/mnt/c/Users/jesus/OneDrive/05_MyWork/MeshHarbor` before reading or editing source files.
3. **No Backup Clutter**:
   - Never leave `.bak` / `.orig` or old server/local backup copies behind during edits or releases.
4. **Remote Control & Headless Linux Guardrails**:
   - Preserve the built-in headless Linux virtual desktop (`agents/meshharbord/src/virtual_desktop.rs`, XorgDummy/Xvfb + bundled desktop) and its coexistence with external seatless `xrdp` sessions.
   - Do not reintroduce standalone Windows RDP buttons/launchers (`mh rdp`, `rdp_client`, Desktop split-button, `RdpFallbackCard`).
