# MeshHarbor — Project Agent Instructions

Read [CLAUDE.md](./CLAUDE.md) for the full product mission, architecture, and field acceptance bar.

## Standing Release & Operations Rules

1. **Final Release Must Deploy to Isvoro (Server + Distributed Edge Self-Update Feed + PersonalWeb App Downloads)**:
   - **当最终版本确定后，一定要完整发布到 Isvoro**（三处必须同步到位，缺一不可）：
     1. **MeshHarbor 服务端 + Web UI**：部署容器镜像到 `isvoro-hk` 并验证 `https://www.itachi.fans/meshharbor/health`。
     2. **Agent 自动更新源（Distributed Edge Offload）**：在构建机本地使用固定 GPG 子密钥签名并校验全部 `.asc`，通过 `scripts/publish-release-edges.py`（或 `scripts/release-local.sh publish-edges`）以 **Direct-to-Shield** 分片直传至 `hyonix-hk` 的 PersonalWeb `meshharbor-releases` 命名空间（`replication_policy=eager_all`，零大文件流量经过 `isvoro-hk`），**必须通过强制收敛门禁**（`hyonix-hk` 主 Shield + 至少 1 个健康 `non_cn` 边缘节点 + 至少 1 个健康 CN 443 边缘节点全部 `ready`），然后仅将 `<10 KB` 的 `release-manifest.json` + `.asc` 原子部署到 `isvoro-hk:/opt/meshharbor/releases-local/agent-v<version>`。待新版本生效并度过宽限期（`>= 15 min`）后，执行 `scripts/publish-release-edges.py --prune-old-releases --keep agent-v<version>` 清理过期 `meshharbor-releases` 对象与旧目录（不提前删除在途下载、不留备份目录）。
     3. **PersonalWeb 应用下载站（Direct-to-Shield + CAS 去重）**：通过 `scripts/publish-release-edges.py --publish-public-installers`（零落盘 `isvoro-hk`）以 **Direct-to-Shield** + `replace_target` 将以下 3 个公开安装包发布至 `applications/MeshHarbor`（保留既有标签与系列下载计数，全网 10 节点 CAS 同 SHA-256 与 `meshharbor-releases` 自动去重，零额外物理占用），同步保持 `MeshHarbor-latest-Linux-install.sh` 与 `scripts/install.sh` 一致，并通过 `https://www.itachi.fans/api/applications` 实测确认版本号、大小与标签全部生效：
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
5. **Generation + Minor Versioning (Starting at MeshHarbor 7 — Zero Patch Versions)**:
   - Major generations increment on architectural milestones (`7` → `8` → `9`), while incremental releases use minor versions (`7.1` → `7.2` → `7.24`). **Patch versions (`N.M.P` with `P != 0`, e.g., `7.23.1`) are strictly forbidden** — always bump minor (`7.24.0`). **Every published release MUST strictly increment semver** (never overwrite an existing `agent-v<version>` with the same semver, otherwise the self-updater treats clients as already up to date).
   - **User-facing display** (Desktop/Web/Android/iOS UI, CLI, release notes): collapse trailing `.0.0` / `.0` so `7.0.0` displays as `v7` and `7.24.0` displays as `v7.24`.
   - **Packaging & semver metadata** (`Cargo.toml`, `ui/package.json`, Android `versionName`/`versionCode`, iOS `MARKETING_VERSION`/`CURRENT_PROJECT_VERSION`, Windows MSI `ProductVersion`, macOS `.pkg`, Debian `.deb`, self-updater `agent-v<version>`, and PersonalWeb download filenames): map `N.M` to `N.M.0` (`7.0.0`, `7.1.0`, `7.24.0`, staying within Windows MSI `Major <= 255`) so Cargo/MSI/semver upgrade checks remain natively compatible.
6. **Zero User-Facing `v1`/`v2` Feature Generation Labels**:
   - Never expose internal protocol/feature generation tags (`v1`, `v2`, `SSH v2`, `StreamV2`, `QUIC v2`) in CLI `--help`, rendered tables, errors, TUI menus, Web/Desktop/Mobile UI, or user documentation. Present only the product version (`7.24` / `7.24.0`) and clean capability descriptions (`durable SSH`, `quic`, `tcp`). Internal wire routes (`/v1/*`, subsystem identifiers) and persisted storage keys remain untouched for backward compatibility.

## Supreme Product & Delivery Principles (最高宗旨 — Permanent, Never Drop Across Compactions)

7. **Product Craft Bar**:
   - **高性能 · 高易用 · 秒响应 · UI 易懂简洁美丽好看 · 主题设计美观到位 · 人类极其友好**；遵循工程哲学与美学。
   - **严格对齐 Apple Native Experience（`ui-ux-pro-max` + `frontend-design`，macOS Sequoia / iOS 18 HIG）**：清晰三层空间景深、明确卡片与子卡片边界感、零卡通化图标、零 Material 冗余与内部工程术语噪音（不暴露 `Mihomo`、`run independent` 等用户无感词）、零假红延迟配色（高延迟用蓝/琥珀，红色仅表超时/故障）、明暗双主题 WCAG AA ≥ 4.5:1 对比度。
   - **全站零卡顿异步体验**：任何一级侧边栏切换、页内二级/三级 Tab、视图切换（列表↔3D 地球等）与长操作必须在 Frame 0/1 立刻响应并展示清爽加载态（`p95 ≤ 50ms`），杜绝点击冻结主线程；高延迟/大列表走虚拟滚动与并发渲染；账号切换原子清空缓存杜绝串号。
   - **单期全量交付（不做"一期/二期"拆分）**：商定功能必须一次性做完并端到端验通，不留半成品或"后续再补"。

8. **Authority & Permission Boundaries**:
   - **超管最高权限**：超级管理员发起的任何行为（远控、快传、公网/私网服务访问、设备管理等），对方账号与设备默认同意、无需二次确认。
   - **单一主账号 + 多临时邀请 + 设备分享**：单台设备仅绑定单一主账号，同时允许接受多次临时邀请与设备分享；剪贴板同步严格限定同一账号内；游戏加速仅 Windows 桌面端展示，非 Windows 端隐藏；安全浏览器仅 Windows & macOS 桌面端展示。
   - **绝对保护红线**：严禁擅自重启 `macbook`；零触碰在线 `CrashCore`（`home-router`）、`Xboard`、`Berth`、`HarborFabric`/`fabricd`、`GhostDeskControlled`、`ModuleGuardHost`。

9. **Detailed Checklist + Exhaustive Multi-State Visual Audit + Real-Machine Verification (Never Claim Done on Unit Tests Alone)**:
   - **动工前必须落盘精细可勾选 Checklist**（精确到每个模块、页面、子 Tab、边缘态与真机项，绝不写粗略大纲）。
   - **每个 UI 实现必须跑真实 Tauri 2 CSP 响应头下的全场景多状态 Playwright 截图验收**（Light + Dark 双主题 × 标准 `1440×900` + 窄窗 `1024×700` × macOS + Windows 平台态 × 全部 Tab/抽屉/弹窗/hover/空态/错误态，断言 0 条 CSP 报错、0 条 console.error、无水平溢出，并逐张肉眼审视 PNG 截图）。
   - **所有新增与改动功能必须在真机跑完完整端到端验收并落盘实测证据文档**（参见 `docs/REAL_MACHINE_ACCEPTANCE_RUNBOOK.md`；覆盖 `Algorithm` Win、`surface` Win、`macbook` macOS、`isvoro-hk` 生产服务端、`home-router` OpenWrt），严禁用 unit test 或 `vite preview` 替代真机验收。

10. **Multi-Subagent Parallelism & Bounded Codex Adversarial Review**:
    - 独立模块默认多 subagent 并发开发（先锁共享契约，严格互斥文件所有权，及时回收已完工人）。
    - 重要方案讨论与交付验收必须拉上 **Codex（fast tier）** 做对抗审核，但主 Agent 拍板把控全局——收敛至 `NO_P0_P1_FINDINGS` 即停，**严禁陷入病态死循环式反复微调**。
