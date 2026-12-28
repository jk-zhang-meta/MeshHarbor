# MeshHarbor — Real-Machine & Multi-State Visual Acceptance Runbook

> **Mandatory Release Gate** (per `AGENTS.md` §9): No release may be declared complete on unit tests or `vite preview` alone. Every release MUST execute this full matrix, visually inspect every captured screenshot, and record real hardware command outputs + pass/fail status before final sign-off.

---

## Gate 1 — Static, Type, Unit & Production CSP Build Oracles (Isolated WSL Runtime)

All builds and test runs MUST execute outside OneDrive (under `/root/.agent-work/runtime/<task>/`).

- [ ] `desktop-ui`: `tsc --noEmit` (0 errors) + `vitest run` (100% pass) + `vite build` (0 warnings/errors)
- [ ] `desktop-ui/index.html`: **ZERO inline `<style>` tags** (prevents Tauri 2 from hashing `<style>` into `style-src 'sha256-...'` and disabling `'unsafe-inline'`)
- [ ] `ui/` (Web Console): `vue-tsc --noEmit` (0 errors) + full Vitest suite (100% pass) + `VITE_BUILD_TARGET=workspace-web` build pass
- [ ] `agents/meshharbor-desktop`: `cargo check` / release builds pass on Windows MSVC (static `WebView2Loader`, zero `WebView2Loader.dll` in `dumpbin /dependents`), macOS arm64 (Developer ID signed + Apple Notarized `Accepted` + Stapled + Gatekeeper pass), and Linux/OpenWrt

---

## Gate 2 — Exhaustive Multi-State Visual & Latency Audit Under Exact Production Tauri 2 CSP

Serve `desktop-ui/dist` with the **EXACT `security.csp` HTTP header from `agents/meshharbor-desktop/tauri.conf.json`** in isolated headless Chromium (`nonintrusive-ui-testing`).

### Mandatory Assertions (Automated — Fail Build on Any Violation)
- [ ] **0 CSP violations** in console/securitypolicyviolation across all routes, dialogs, drawers, switches, tooltips, and virtualized grids
- [ ] **0 `console.error` / `pageerror`** across all routes & interactions
- [ ] **0 horizontal overflow** (`scrollWidth <= clientWidth`) at both `1440×900` and `1024×700`
- [ ] **Click-to-feedback latency `p95 ≤ 50ms`** across every sidebar route switch AND every inner tab switch (VPN Overview/Proxies/Routing/Activity/Settings, Devices List/Map, GPU Fleet/Users, Sharing tabs)
- [ ] **Visual contract assertions** in BOTH Light & Dark mode:
  - `.pvg-tile` VPN node cards have visible non-transparent border (`borderWidth >= 1px`, `borderColor !== transparent`) and distinct surface separation against viewport ground
  - All primary/tonal/secondary buttons and semantic badges achieve **WCAG AA ≥ 4.5:1** text contrast (never solid opaque blue with invisible text; never white-on-white dark-mode hover)
  - Online status dots render authentic green (never black fallback); switch tracks visible in both ON and OFF states

### Mandatory Screenshot Matrix (Every PNG Visually Inspected via `read_file`)
Capture & visually inspect ALL of the following states across **Light + Dark** and the full authoritative viewport & zoom matrix (`1024×700`, `1280×720`, `1440×900`, `1920×1080`, `2560×1440`, `3840×2160` 4K; zoom `90%`, `100%`, `115%`, `125%`, `150%` across every view — zero missing cells):

1. **Overview (`1440×900` Light, Dark; `1024×700` Light)**: KPI ribbon, 3D Globe / 2D Ring topology, online device rows with accurate OS icons & semantic latency pills, bottom service/update bar
2. **Devices + Right Slide-Over Inspector Drawer (Light, Dark)**: device list + ping pills + Inspector drawer open showing network facts, tags, live ping result, and power confirmation box
3. **Devices Map View (Light, Dark)**: full-width globe card + carrier filters
4. **VPN — Overview Tab (Light, Dark)**: active proxy selector, traffic handling switches/segmented control, live HiDPI throughput sparkline, 6 KPIs, 5 website reachability tiles + exit IP geo box
5. **VPN — Proxies Tab (Light, Dark; `1024×700`)**: unmistakable bordered `.pvg-tile` cards on recessed canvas, selected node checkmark badge, semantic latency pills, group headers, toolbar search/sort/expand
6. **VPN — Subscriptions & Profiles Sub-tab (Light, Dark)**: profile selector + YAML override editor
7. **VPN — Routing Tab (Light, Dark)**: rules table + live domain tester result + add custom rule form + Rule Sets grid + App Rules sub-tab
8. **VPN — Activity Tab (Light, Dark)**: virtualized live connections table + Logs ring viewer
9. **VPN — Settings Tab (Light, Dark)**: macOS System Settings grouped inset cards
10. **Game Boost (Windows `?mockOs=windows`, Light & Dark)**: hero telemetry cards, dual-line RTT sparkline, Entry/Exit selectors, detected local games strip, 22-game library grid, expanded advanced FEC drawer; **macOS (`?mockOs=macos`)** confirms Game Boost is hidden from sidebar
11. **Safe Browser (Light, Dark)**: running workspace with verified exit IP + stopped workspace + **New Workspace Dialog OPEN**
12. **Services & Tunnels / Forwards (Light, Dark)**: presets, create form, active forwards table
13. **Quick Drop (Light, Dark)**: own-device & cross-account recipient resolution + file dropzone + pending incoming approval banner
14. **Clipboard Sync (Light, Dark)**: toggle, excluded app chips, history rows
15. **GPU Fleet & Users (Light, Dark)**: thick 20px nvitop segmented bars + aligned tree-branch process list + clickable KPI filters + **Users Tab**
16. **Sharing & Invitations (Light, Dark)**: received, sent (+ share form), temporary invitations
17. **Alerts (Light, Dark)**: rules table + events timeline + **Add Rule Dialog OPEN**
18. **Account & Invitations (Light, Dark)**: signed-in state + signed-out state + active temporary invitations
19. **Settings (macOS `?mockOs=macos`, Light & Dark)**: startup, download folder, appearance/language, macOS privacy permissions, service controls, expanded advanced config table
20. **Global `⌘K` Command Palette OPEN (Light, Dark)** + **Dark-mode hover state** check

---

## Gate 3 — Adversarial Review (Codex Read-Only Iterative Audit)

- [ ] Run Windows Codex CLI read-only adversarial review over the complete patch, full source context, desktop UI + Tauri wiring, Master QA Checklist, and real-device evidence focusing on correctness, security, lifecycle invariants, IPC contracts, account-epoch isolation, CSP safety, performance, and accessibility.
- [ ] Iterate until **0 P0 / 0 P1 / 0 P2 findings** remain (`NO_P0_P1_P2_FINDINGS`), aligned strictly with the Master QA Checklist release gate.

---

## Gate 4 — Release Packaging, Triple-Point Parity & Real-Machine End-to-End Verification

### 4A. Packaging & Atomic Deployment (`isvoro-hk` + PersonalWeb)
- [ ] All 10/10 release artifacts built at exact commit (`<version>` with `P == 0`, zero patch versions!) and GPG-signed (`GPG_VERIFIED_PAIRS=10`).
- [ ] `isvoro-hk` MeshHarbor container deployed & verified: `/health`, `/readyz`, `/meshharbor/health` all return `HTTP 200`.
- [ ] `isvoro-hk:/opt/meshharbor/releases-local/agent-v<version>` published atomically; old version retired.
- [ ] PersonalWeb `/var/www/personalweb-applications/MeshHarbor/` atomically updated; `THREE_POINT_SHA256_PARITY=OK`; `/api/applications` confirms exact version, size & tags.

### 4B. Live Fleet Upgrade (Zero Collateral Damage)
- [ ] `Algorithm` (Windows x64): upgraded cleanly, single desktop process running, `mh status` reports exact `<version>`.
- [ ] `surface` (Windows x64): upgraded cleanly, single desktop process running, `mh status` reports exact `<version>`.
- [ ] `macbook` (macOS arm64 — **NEVER REBOOT**): Apple Notarized `.pkg` installed silently, `MeshHarbor.app` relaunched cleanly, `mh status` reports exact `<version>`.
- [ ] `isvoro-hk` (Linux): agent & server aligned at `<version>`.
- [ ] `home-router` (OpenWrt): synced to `<version>` (`gateway=off`), **`CrashCore` PID unchanged and untouched**.

### 4C. Real-Machine End-to-End Functional Verification (Actual Live Paths — ZERO Mock Substitutes)
- [ ] **1. Safe Browser (`macbook` macOS + `Algorithm` Windows)**: create real workspace pinned to an authorized Exit -> launch real Chromium process -> confirm isolated `--user-data-dir` & leak-prevention flags (`--proxy-server`, `--host-resolver-rules`, `--force-webrtc-ip-handling-policy`, `--disable-quic`) -> run real `probe_exit` confirming returned public IP & country match the pinned Exit (NOT local ISP IP) -> stop cleanly & remove test workspace.
- [ ] **2. VPN Subscription & Proxy Core (`macbook` + `Algorithm`)**: verify live subscription sync, real non-timeout latency probes across groups, policy group selection, and live `curl` through local proxy port `127.0.0.1:7890` confirming real exit IP; verify all 6 real user subscriptions resolve cleanly on server.
- [ ] **3. Game Boost (`Algorithm` Windows + `macbook` macOS)**: verify `Algorithm` loads all 22 presets + local game scan + real entry/exit selection + live UDP/NAT probe telemetry; verify `macbook` hides Game Boost cleanly.
- [ ] **4. Public Ingress & Private Forwards (`isvoro-hk` + real devices)**: verify Cloudflare domain routing, access-key gate (401/403 without key, 200 with key), account-authenticated access, and superadmin default access.
- [ ] **5. Quick Drop & Clipboard Sync**: verify real cross-account/device recipient resolution + transfer + superadmin auto-accept (no confirmation prompt); verify clipboard history stays strictly isolated to the same account.
- [ ] **6. Single Primary Account + Multiple Invitations + Device Sharing**: verify zero multi-account remnants, active primary account status, and invitation/share API round-trip.
- [ ] **7. macOS Fullscreen Window Close Protection**: verify `window_mgr.rs` exit-fullscreen-before-hide logic is active in the signed `macbook` binary (no black desktop space left behind).
- [ ] **8. Hygiene & Zero Leftovers**: all WSL `/root/.agent-work/runtime/<task>`, Windows `.agent-work/runtime/<task>`, `siat63` build scratch (`SIAT63_RUNTIME_COUNT=0`), and temporary test fixtures cleaned.
