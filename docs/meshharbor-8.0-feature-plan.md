# MeshHarbor 8.0.0 详细功能与页面导航规划书

> **版本定位**：`MeshHarbor 8.0.0`（彻底脱离 Roomler AI 多租户历史包袱的全新统一架构）  
> **文档用途**：供产品与架构 Review —— 明确最终 **浏览器网页（个人版 / 超管版）**、**桌面客户端**、**无头终端菜单（`mh menu`）**、**OpenWrt 路由器面板** 及 **移动端（Android / iOS）** 的完整导航树、页面结构、全部模块详细功能与统一权限边界（**本文全部讨论的功能均在 `MeshHarbor 8.0.0` 一次性完整交付，不拆分后续小版本**）。  
> **最后更新**：2026-12-26 19:53（实时追踪打勾 —— **全仓代码开发 + 全量测试 + 12/12 套 Ubuntu Codex 审查（含终审 Audit E R4）已 100% 全票 `VERDICT: PASS`（0 P0 / 0 P1）！** Sections A / C / D / E / F / G / H / I / J 全部 100% `[x]`，L-01..L-04 已闭环，正式进入 Phase 4 六端编译打包与 Phase 5 真机验收！）  
> **快速直达实时进度打勾表**：见本文 **[第 7 节 · 全功能实时打勾验收总清单（Live Checklist）](#7-meshharbor-800-全功能实时打勾验收总清单live-checklist)**。

---

## 1. 总体产品形态与四大入口边界

MeshHarbor 8.0.0 彻底摒弃旧版「多组织 / 成员 / 桌面弹窗内嵌网页 / 冗余 Routes」混乱结构，收口为 **4 种清晰、职责零重叠的交互形态**：

| 形态 | 访问入口 | 身份与角色定位 | 核心能力 |
|---|---|---|---|
| **① 浏览器 — 个人控制台** | `https://<domain>/meshharbor/` (`:443`) + **手机 PWA** | **严格个人账号模式**（哪怕用超管邮箱直登 `:443`，也**永远只看个人视图**，零超管入口） | 管自己名下设备、内嵌多主机 SSH、WebRTC 远控兜底、分享与邀请、个人唯一 VPN 订阅 & 设备 MetaCubeXD VPN 面板、私密端口映射书签、通用剪贴板历史、Quick Drop、GPU、公网服务、拓扑与告警 |
| **② 浏览器 — 超管控制台** | **仅限** PersonalWeb 嵌套入口（`:57006`，后端强校验受信任反向代理密钥 + 平台超管身份） | **全平台唯一超级管理员后台（严格遵循「按账号 × 按设备 × 按功能」三轴管理与查看原则）** | 扁平账号管理（1 账号 = 1 人，无组织/成员，点击账号一键下钻名下全部设备与功能）、全局 4 标签 VPN 超管、全平台设备（点击设备一站管齐该机全部功能）、GPU、公网服务、剪贴板与快传、Zones/Peer Relays、全局告警与系统可观测性；每个功能页均支持按账号/按设备筛选并明确展示所属账号与设备列 |
| **③ 桌面客户端** | Windows (`perUser`/`perMachine` MSI)、macOS (签公证 `.pkg`)、Linux 桌面端 | **单窗口个人完整工作台 + 本机原生执行引擎**（物理剔除全部超管代码包，零弹窗 `meshharbor-account`/`meshharbor-web`，零 `Routes`） | 100% 个人网页全部功能 **+** 本机高性能 MetaCubeXD/Clash Verge VPN（1,000+ 节点虚拟化、Wi-Fi 自动切换、应用级分流）**+** 独立原生 GPU 远控窗口 `meshharbor-viewer` **+** 本机私密回环端口转发 **+** Apple 风格全设备通用剪贴板 **+** 托盘闲置自动销毁 WebView（纯 Rust 驻留 ≤ 15–30 MB 内存） |
| **④ 无头终端 & 路由器 + 移动端** | `mh menu` / `mh clip` / `mh drop` / `mh forward` + 路由器 `:19090` + Android/iOS 原生 App | **个人账号设备端 / 离线救援端** | 7 大模块无依赖交互菜单 `mh menu`；路由器 `/tmp` 内存运行 Mihomo + 独立 60s 回滚看门狗 + 离线 `:19090` MetaCubeXD 救援面板；Android（OnePlus 8T 实测）与 iPhone 完整对接 8.0.0 能力 |

---

## 2. 最终页面导航完整对照表（核心 Review 区）

### 2.1 三大主界面左侧导航树逐项对比

| 顺序 | 桌面客户端（单窗口 Tauri v2 + Vue 3） | 浏览器个人网页（`:443` + 手机 PWA） | PersonalWeb 超管控制台（`:57006` 唯一超管） | 关键说明与差异 |
|---|---|---|---|---|
| **1** | **概览** (`Overview`) | **概览** (`Overview`) | **平台概览** (`Platform Overview`) | 桌面端**离线优先秒开**（5 条独立状态轴：本地守护进程 / VPN / 云端会话 / 控制面 / HarborFabric）；个人网页看自己设备/订阅概览；超管看全平台节点健康与告警汇总 |
| **2** | **智能 VPN & 游戏加速** (`VPN & Game Boost` — 放前排高频位) | **智能 VPN** (`VPN`) | **全平台 VPN 控制中心** (`Global & Per-Device VPN`) | **桌面端**：本机完整 MetaCubeXD/Clash Verge 客户端 + 应用级分流 & 游戏加速（M12）+ 顶部设备切换器直管自己其他设备 VPN（零 iframe）；<br>**个人网页**：我的唯一官方订阅卡片 + 我的设备 VPN 面板；<br>**超管（`:57006`）**：既管全局（二维矩阵 / 1账号1订阅全表 / 分组与模板），又可按账号/按设备对**全平台任意一台设备（含所有账号与 Guest 临时设备）**直接查看并设定该设备的完整 VPN 配置（启停、模式、节点、订阅、模板、应用分流、游戏加速、路由器 LAN 策略、MetaCubeXD 面板） |
| **3** | **设备管理** (`Devices`) | **设备管理** (`Devices`) | **全平台设备** (`All Devices`) | 均已剥离「分享与邀请」；均支持 Tag 标签筛选、批量升级、批量只读巡检、快捷打开设备 VPN 面板、底部内嵌多主机 SSH+Snippets 抽屉；**桌面端点击远控直接拉起独立原生 GPU 窗口 `meshharbor-viewer`**，浏览器使用 WebRTC 兜底 |
| **4** | **分享与邀请** (`Sharing & Invitations`) | **分享与邀请** (`Sharing & Invitations`) | **全平台分享与邀请** (`All Shares & Invites`) | 个人/桌面端：Tab 1「设备分享（分享给我的 / 我分享出的）」+ Tab 2「临时设备邀请」（桌面端额外含「本机已加入的临时邀请」）；**超管（`:57006`）**：按账号 / 按设备查看并一键撤销全平台任意设备分享与临时邀请 |
| **5** | **端口与服务** (`Services & Tunnels`) | **端口与服务** (`Services & Tunnels`) | **全平台端口与服务** (`All Services & Tunnels`) | **合并原「公网服务」与「私密端口映射」为统一入口双标签页**：<br>• **Tab 1 公网服务**：手动公网穿透路由（不混入内置设备 VPN 面板）；<br>• **Tab 2 私密映射**：走加密组网把远端 `127.0.0.1:<port>`（Jupyter/TensorBoard/ComfyUI/NAS）映到本机 `127.0.0.1` 不暴露公网（浏览器管书签、桌面端一键启停监听并打开）；<br>• 超管支持按账号/按设备查看管理全平台公网与私密映射 |
| **6** | **剪贴板与快传** (`Clipboard & Quick Drop`) | **剪贴板与快传** (`Clipboard & Quick Drop`) | **全平台剪贴板与快传管理** (`Global Clipboard & Drop`) | 个人/桌面端：1 个总开关「全设备通用剪贴板」+ 自己设备最近 20 条历史 + Quick Drop 快传；**超管（`:57006`）**：作为全部设备的顶级管理员，可全局查看/管理/推送/清理全平台账号与设备的通用剪贴板配置及快传记录（全审计留痕） |
| **7** | **GPU 服务器** (`GPU Servers`) | **GPU 服务器** (`GPU Servers`) | **全平台 GPU** (`All GPU Servers`) | 个人/桌面端仅看自己名下 GPU 机；超管看全平台所有账号 GPU 机与集群水位 |
| **8** | **组网拓扑** (`Network`) | **组网拓扑** (`Network`) | **组网拓扑与中继** (`Network & Relays`) | 个人/桌面端仅含 `拓扑图 / 子网路由 / MagicDNS / ACL`（**无 Zones、无 Peer Relays**）；超管额外拥有 `Zones` 与 `Peer Relays` |
| **9** | **监控与告警** (`Monitoring & Alerts`) | **监控与告警** (`Monitoring & Alerts`) | **全平台监控与告警** (`Global Monitoring & Alerts`) | 实时指标、执行审计 + **统一告警中心**（离线 / 磁盘满 / VPN 订阅全超时 / GPU 闲置与高温，复用 Bot 通道推送） |
| **10** | **设置** (`Settings`) | **个人设置** (`Account Settings`) | **账号管理** (`Accounts`) | **超管专属「账号管理」**取代旧组织/成员/邀请并合并审批（1 账号 = 1 人，自动建个人空间，支持一键跳编辑 VPN 订阅）；桌面端设置含托盘节能、WebView 闲置销毁、自启、通用剪贴板总开关、Quick Drop 保存目录 |
| **11** | *(无)* | *(无)* | **系统可观测性** (`Observability`) | **严格仅 PersonalWeb 超管可见**（API 延迟、错误日志、系统健康） |

### 2.1.1 管理与查看维度铁律（超管全设备无死角主权 × 三轴 vs 个人双轴）
- **PersonalWeb `:57006` 超管后台 —— 「全设备最高主权（含 Guest/临时设备）+ 按账号 × 按设备 × 按功能三轴联动」**：
  - **最高铁律**：全平台**任何一台设备——无论属于哪个账号、处于什么身份（包括 `guest` 临时受邀设备、未归属设备、共享设备、路由器、服务器、电脑、手机）——其全部功能均由超管无死角可查、可管、可直接设定**（所有操作经服务端 `trusted_superadmin_home` 强鉴权并全程审计留痕）。
  - **举例（单设备 VPN 直管）**：超管点进任意一台设备（含任意普通账号设备或 Guest 设备），即可像本机所有者一样直接查看并设定这台设备的完整 VPN 状态（启停、Off/Proxy/TUN/RouterMix、Rule/Global/Direct、选节点/策略组、换模板/订阅、设出口锁定、配应用分流/游戏加速/路由器 LAN 按 MAC 分流、操作 MetaCubeXD 面板、同步内核与清 Fake-IP），绝不因 `guest` 或跨账号而被拦截或隐藏。
  1. **按功能查看（左侧导航主轴）**：左侧按功能模块排布（`账号` / `设备（含 Guest）` / `VPN` / `GPU` / `端口与服务` / `剪贴板与快传` / `分享与邀请` / `组网拓扑` / `监控与告警` / `可观测性`），默认看全平台所有设备与账号，每张列表明确显示 **「所属账号 / 身份（含 Guest 标识）」** 与 **「所属设备」** 两列。
  2. **按账号管理与筛选（全局顶栏筛选 + 账号页下钻）**：每个功能页顶部统一提供 **「按账号/身份筛选（全部 / 指定账号 / Guest 临时设备）」** 下拉；在「账号管理」点击任意账号一站下钻查看与管理该账号下的全部设备、唯一 VPN 订阅、GPU、端口与服务、剪贴板/快传、分享与告警。
  3. **按设备管理与筛选（全局顶栏联动筛选 + 设备页一站式操作）**：每个功能页顶部联动提供 **「按设备筛选（全部设备 / 指定设备）」**；在「设备管理」点击任意设备一站操作该设备的全部功能（完整单设备 VPN 设定与 MetaCubeXD 面板、多主机 SSH、远程桌面、Quick Drop、通用剪贴板、端口与服务、GPU、分享与邀请、标签与升级、WoL 与电源控制、日志与审计）。
- **个人账号（`:443` 浏览器 / 桌面端 / 移动端）—— 严格「仅按设备/设备类别 × 按功能」管理（绝无账号维度）**：
  - 个人账号只存在自己名下设备，**绝不出现跨账号列表或账号筛选器**；
  - 个人视图内统一按 **设备类别（桌面电脑 / Linux 服务器 / 路由器 / GPU 机 / 手机 + 自定义 Tag）** 与 **单台设备** 组织并联动各功能页，进入任意设备即可直接管理该设备的全部个人可用功能。

### 2.2 彻底清理的旧 Roomler 冗余与历史痛点
- **彻底删除** `Organization / 组织管理`、`Members / 成员`、`Org Invites / 组织邀请`（1 账号 = 1 个人空间，不再有多人组织概念）。
- **彻底删除** 桌面客户端 `Routes (#/tunnels)` 导航与页面。
- **彻底删除** 桌面客户端弹窗式 `meshharbor-account` 与 `meshharbor-web` 独立内嵌网页窗口（全部融合进单一主窗口 Vue 3）。
- **彻底删除** `:443` 浏览器上的「进入平台运维」切换按钮与弹窗（防止误切和权限边界模糊）。
- **彻底删除** 一切面向用户的 `v1` / `v2` 标签（底层协议版本号全部对用户透明隐藏）。

### 2.3 桌面端系统托盘菜单设计（轻量直达）
- **状态头**：本机守护进程状态 + 当前 VPN 模式（如 `运行中 · 规则模式 · 香港节点`）+ 当前出口 IP
- **一键开关**：`开启 / 停止 VPN`
- **快捷模式**：`系统代理` / `TUN 全局` / `规则模式` / `全局模式` / `直连模式`
- **通用剪贴板**：`全设备通用剪贴板 [✓ 已开启]`（一键开关）
- **主界面**：`打开 MeshHarbor 主窗口`（WebView 已销毁时 `< 500 ms` 重建；隐藏未销毁时 `< 100 ms` 唤醒）
- **退出**：`退出 MeshHarbor`（自动清理系统代理并恢复路由）

### 2.4 无头终端交互菜单（`mh menu`）7 大顶层菜单
无额外运行依赖（纯 Rust 标准库 ANSI/ASCII 菜单，完美兼容 OpenWrt BusyBox `ash`、Linux bash/zsh、macOS zsh、Windows PowerShell，支持 `80x24` 与 `NO_COLOR`）：
1. **`1. 状态总览 (Status)`**：守护进程、组网 VIP、VPN 状态与出口 IP、OpenWrt Flash 与 `/tmp` 内存余量。
2. **`2. 智能 VPN 控制 (VPN Control)`**：启停、模式切换（`Off / Proxy / TUN / RouterMix`，路由器带 60s 独立回滚确认）、路由模式（`Rule / Global / Direct`）、策略组与节点选择 + 实时测速、切换模板、订阅管理与同步、应用级分流规则、内核维护（同步 Mihomo 内核 / 清理 Fake-IP / 更新 GeoData / 重启内核）。
3. **`3. 设备与远程运维 (Devices & Remote Ops)`**：按 Tag 筛选在线设备、一键进 `mh ssh <dev>`、`mh cp` 文件互传、`mh drop` 快传、`mh clip push/pull` 通用剪贴板、`mh forward` 私密端口转发、查看日志。
4. **`4. GPU 实时监控 (GPU Monitor)`**：直接拉起 `mh nvitop` 实时终端监控。
5. **`5. 公网服务 (Public Services)`**：查看 / 新增暴露 / 删除手动公网服务。
6. **`6. 分享与邀请 (Sharing & Invitations)`**：查看生效中的设备分享与临时邀请、输入邀请码加入、切换本机允许权限、撤销/退出。
7. **`7. 服务与版本升级 (Service & Upgrade)`**：检查并应用签名升级、重启守护进程、开关 `:19090` 局域网离线 MetaCubeXD 面板。

---

## 3. 15 大核心模块详细功能说明书（M1–M15）

### M1. 扁平账号管理与严格身份隔离（仅 PersonalWeb 超管）
- **核心能力**：取代旧组织体系，全平台扁平账号列表（搜索、状态筛选 `全部 / 活跃 / 待审批 / 已停用`）；创建账号自动原子初始化隔离个人空间；支持批准/拒绝、停用/恢复、重置密码、重发激活邮件（15s SMTP 超时保护）、删除账号（**强制保护最后一名活跃超管防自删/自停用**）、一键跳转到该账号的 VPN 订阅编辑页。
- **安全边界**：所有 `/api/platform/*` 接口由服务端三重强制校验（PersonalWeb 受信任回环代理密钥 + 数据库活跃超管状态 + 服务端受信任工作区判定）；公网 `:443` Nginx 与桌面端 Rust Broker 显式剥离代理密钥头，客户端伪造参数零效力。

### M2. 设备管理与内嵌多主机 SSH 终端 + 运维代码片段抽屉
- **设备卡片**：展示在线状态、OS、版本、组网 VIP、自定义 Tag 标签、CPU/内存摘要；一键按钮直达「VPN 面板」「远程终端」「远程桌面」「Quick Drop 快传」「私密端口映射」「**局域网唤醒 WoL / 锁屏·休眠·重启**」「日志/升级」。
- **底部内嵌多主机 SSH 抽屉（`SshTerminalDrawer`）**：
  - 复用现有可断线续传的 `stream_v2` 通道，浏览器走认证 WS、桌面端走本地守护进程直连；
  - 支持同时打开**多台主机标签页**，顶部醒目标注当前活跃主机名 + 断连状态徽章；
  - **操作防误伤护栏**：禁止隐式命令广播（防止一敲 `rm` 炸全网）、多行粘贴二次确认防误执行、切换账号自动清空终端敏感历史；
  - **Saved Ops Snippets（常用运维片段）**：支持账号级增删改常用只读/维护命令（如 `df -h`、`free -h`、`docker ps`），支持一键注入当前终端；
  - **拖拽文件传输**：直接把本地文件拖进终端抽屉自动走 `sftp_bulk_v3` 上传，支持远端路径下载。

### M3. 独立「分享与邀请」模块（`Sharing & Invitations`）
- **Tab 1 — 设备分享**：
  - **分享给我的**：列表展示他人分享给你的设备、授权权限徽章、有效期倒计时、一键发起远控/SSH/文件操作；
  - **我分享出的**：选择自己名下设备 + 目标账号 + 细粒度能力位图勾选 + 有效期，随时一键撤销（`<= 5s` 强制踢断活跃会话）。
- **Tab 2 — 临时设备邀请**：生成一次性或限时邀请链接/邀请码、实时在线访客计数、一键撤销；桌面端额外展示「本机已加入的临时邀请」，可直接输入邀请码加入、随时开关允许的访客能力或主动离开。

### M4. 智能 Mesh VPN（1 账号 = 1 订阅 + 极速 MetaCubeXD 共享界面 + 路由器 RAM 模式）
- **超管 4 标签页（仅 PersonalWeb）**：① 二维矩阵与出入口节点、② 全账号唯一订阅表（限速/流量/有效期/重置流量/复制链接/停用）、③ 分组/模板/中转策略、④ 全网在线设备 VPN 面板总览与出口锁定。
- **极致性能桌面端 & 远程设备共享 Vue 3 MetaCubeXD 界面**：
  - **代理策略组虚拟化网格**：`shallowRef` + 固定行高虚拟滚动（零 Vuetify 单节点组件开销），实测 **1,000+ 节点点击 Expand All P95 ≤ 50 ms**、60 Hz 丝滑滚动，支持实时 RTT 测速与真实出口 IP/地区展示；
  - **全套 Clash Verge / MetaCubeXD 视图**：概览（Canvas 2D 实时速率图 + 快捷开关）、代理节点、订阅与配置（1 个官方自动同步订阅 + 支持手动添加第三方外部 Clash URL + YAML 覆写编辑器）、虚拟化实时连接表、规则与规则集、有界日志流、内核与维护（同步内核 / 清理 Fake-IP / 更新 GeoData / 重启）；
  - **安全隔离**：桌面端管理远程设备（如路由器）的 VPN 时，复用**同一套本地打包的 Vue 3 MetaCubeXD 组件 + 类型化 Rust IPC 数据**，Tauri 内部**彻底禁止远程 iframe**（规避 Linux WebKitGTK iframe IPC 穿透缺陷）；外部第三方 Clash 配置的 `external-controller`、`secret`、`external-ui`、`geodata-loader` 与防环路 `tun` 路由段由守护进程强制覆盖锁死。
- **版本化事务控制 & 防环路 `RoutePlanner` & OpenWrt 强健性**：
  - 远程下发 VPN 指令带 `command_id` + `expected_revision` + `revision_epoch` 防并发覆盖；
  - 统一 `RoutePlanner` 仅精确豁免 MeshHarbor 实际分配的子网段 + 活跃 WireGuard/HarborFabric 中继节点 IP + 控制面/DNS 引导地址（不盲目豁免整个 `100.64.0.0/10` 避免冲突 ISP CGNAT），停止或崩溃时完整还原系统代理与原有路由；
  - OpenWrt 小闪存（26 MB `/data`）自动检测并落盘到 `/tmp` 内存运行 Mihomo（58 MB）+ GeoData（15 MB）+ 启动预热 + **独立于 `meshharbord` 之外的 60 秒 LKG 回滚看门狗脚本**（守护进程崩或断电也能恢复 `fw4`/DNS/路由）+ `:19090` 离线 MetaCubeXD 面板；
  - **路由器全面接管 ShellCrash 能力（8.0.0 完整内置）**：
    1. **LAN 局域网按设备 MAC/IP 单独分流策略**：面板直接列出路由器下所有连网终端（手机/电视/PS5/Switch/Xbox/智能家居），支持按单台设备设置「强制代理 / 强制直连 / 走指定策略组 / 游戏主机 NAT-A 加速」；
    2. **ShellCrash 配置只读导入与迁移预览助手**：只读解析现有 ShellCrash `others.yaml` / `rules.yaml` 生成等价 MeshHarbor/Mihomo 配置预览（**绝不触碰现役运行中的 `CrashCore`**），未来一键平滑接管零手工重写；
    3. **路由器上游波动与 `/tmp` 内存水位自愈巡检**。

### M5. *(已按用户 Review 精简移除 — 原 Wi-Fi 自动切换)*
- **决策原因**：跨平台读 Wi-Fi SSID 在 macOS/Android 会触发繁琐的定位权限弹窗且存在 SSID/MAC 伪造边界复杂度，托盘一键启停/切直连已足够顺手，故彻底砍掉以保持整套系统轻量、无权限骚扰（iOS 端仅保留原有系统级 `OnDemandRulesView` 不额外扩张）。

### M6. *(已按用户 Review 精简移除 — 原 Doctor 体检中心)*
- **决策原因**：未来运维排查直接交由 AI Agent 通过现有 `mh status` / SSH / 日志接口完成，无需额外维护一套固定的自检规则与 UI 弹窗，保持整套软件更纯粹轻量。

### M7. 统一全功能终端菜单（`mh menu`）
- 作为全部类型化 CLI 命令的轻薄交互前端（见 §2.4），不重复维护一套独立业务逻辑，路由器/Linux 服务器/macOS/Windows 终端统一一套手感。

### M8. 独立原生 GhostDesk 级远程桌面引擎（`crates/rc-viewer-core` + `agents/meshharbor-viewer`）
- **窗口形态（已确认方案 A）**：桌面端点击远控直接拉起独立的**崩溃隔离、低权限原生 GPU 远控窗口 `meshharbor-viewer`**，支持自由缩放、全屏、拖到副屏，**零视频帧经过 WebView 或 JS IPC**，远控崩溃绝不连坐主桌面客户端、VPN 与组网；浏览器网页保留 WebRTC 远控兜底。
- **安全进程隔离**：由主程序通过相对路径解析同目录可执行文件（绝不查 `$PATH`），通过 stdin 管道下发单次短时会话授权（命令行与环境变量零敏感信息，无账号 Token/VPN 权限），父进程退出即通过 stdin EOF 在 `500 ms` 内自动清理退出。
- **硬件优先解码 + HarborFabric QUIC 媒体直连 + GhostDesk 实机避坑净室实现（MPL-2.0）**：
  - **双传输引擎（WebRTC + HarborFabric QUIC 媒体直连）**：内置稳健的 WebRTC 基线 **以及** HarborFabric QUIC 低抖动直连媒体通道（`QuicMediaTransport`，直连不可用时自动无感回落 WebRTC）；编码支持 **H.264 硬件优先**（macOS `VideoToolbox` / Windows `D3D11VA` / Linux `VA-API` → `RAM HW` → `OpenH264/FFmpeg RAM SW`），按两端能力渐进开启 H.265/VP9/AV1；
  - 强制内置 **`AV_PIX_FMT_YUVJ420P/422P/444P` 全范围规范化修复**（杜绝老显卡软解黑屏）、**单屏局部渐进降级梯**（零帧卡顿检测 3 关键帧 / 30 包升级降级，绝不全局拉黑 GPU）、**每会话单调独立剪贴板句柄**（杜绝同设备重连剪贴板死锁）；
  - **被控端防卡键租约（1.5 秒）**：被控端 `meshharbord` 持有输入状态租约，一旦远控窗口崩溃、断网或权限被撤，1.5 秒内由被控端自动松开所有按住的键盘按键与鼠标键！

### M9. 跨设备文件与文字快传（Quick Drop）
- **多端发起**：桌面端直接把文件拖拽到设备卡片/快传抽屉、浏览器上传/发文字、CLI `mh drop <设备> <文件|文字>`、Android 系统分享菜单（转交后台前台服务队列，修复 Activity 销毁误删暂存文件隐患）、iOS `MeshHarborShare` 扩展。
- **安全接收契约**：
  - **自己名下设备互传**：默认自动流式落盘到用户可配置目录（桌面默认 `~/Downloads/MeshHarbor-Drops/`，移动端按 OS 规范存储）+ 系统通知一键打开/复制；
  - **他人分享设备投递**：强制弹出**接收确认弹窗**同意后才写入；
  - **硬安全门禁**：单文件上限 `512 MiB`、原子 `.part` 流式写入 + SHA-256 校验、同名自动重命名 `file (1).ext` **永不静默覆盖**、严格拦截 `..` / 符号链接逃逸 / NUL / Windows 保留设备名（`CON/PRN/NUL/COM1..9`）、中断自动清理 `.part`、**绝不自动执行接收文件**。

### M10 & M11（合并）. 统一「端口与服务（公网穿透 + 私密内网映射）」、组网拓扑、GPU、监控与 PWA
- **统一「端口与服务」双标签页（消除侧边栏重复概念）**：
  - **Tab 1 — 公网服务（Public Services）**：把设备上指定端口暴露到公网域名（个人看自己设备、超管看全平台；内置设备 VPN 面板不混入；禁止自动暴露守护进程敏感管理端口）；
  - **Tab 2 — 私密内网映射（Private Port Forwards）**：面向高频开发运维（安全访问远端 Jupyter / TensorBoard / ComfyUI / 数据库 / 内网管理页，**完全不暴露到公网**）；严格仅监听本机回环 `127.0.0.1:<local_port>`（填 `0` 自动分配空闲端口），全程走加密组网隧道转发到目标设备 `127.0.0.1:<remote_port>`；支持账号级书签，桌面端一键启停并浏览器打开，CLI 同步支持 `mh forward add/list/rm`。
- **组网拓扑 / GPU / 监控 / 可观测性**：严格按个人（仅设备/设备类别维度）与 PersonalWeb 超管（账号 × 设备 × 功能三轴）隔离。
- **`:443` 移动端 PWA**：`manifest.webmanifest` + Service Worker **严格仅缓存不可变静态构建资源**（零缓存任何 `/api/*` 认证数据、订阅链接、剪贴板历史或终端记录），手机 Safari/Chrome 添加主屏即可秒开轻量运维。

### M12. VPN 应用级可视化分流规则器 & 游戏加速（Game Accelerator）
- **应用级分流（Process Split Tunneling）**：桌面端 VPN 提供直观的「应用分流」界面，勾选/添加本机进程（如 `WeChat`、`Steam`、`Cursor`、`Claude`）分别指定 `DIRECT` / `PROXY` / `指定策略组或落地节点` / `REJECT`，后台自动编译为高优先级 Mihomo `PROCESS-NAME` 覆写规则并热重载（不破坏守护进程锁死字段），免手写 YAML；代理页同步展示真实出口 IP、地区与延迟趋势。
- **游戏加速模式（Game Accelerator — 桌面端内置，与 M12 同源共建）**：
  - **游戏预设库 + 自定义进程**：内置常见游戏/平台预设（Steam、CS2、Valorant、Apex、LoL、Overwatch、Discord、Epic 等）并支持自定义添加游戏进程名/端口/游戏服 CIDR，**只精准加速所选游戏流量，不干扰本机其他软件**；
  - **区服低抖动优选**：按目标区服（港服 / 日服 / 新加坡服 / 美西服 / 欧服 / 自动最低延迟抖动）自动映射你现网对应区域的 HarborFabric 低抖动节点；
  - **游戏网络专项调优**：强制开启 Mihomo TUN + **UDP 透传（Full-Cone 友好）** + 自动把游戏域名/进程加入 **Fake-IP 跳过列表**（防止反作弊/游戏客户端拒绝 `198.18.x.x` 虚拟 IP）+ 合理防分片 MTU；
  - **HarborFabric UDP 双路多倍发包 / FEC 抗丢包引擎（8.0.0 完整内置）**：针对联机游戏敏感的公网偶发丢包，支持开启 HarborFabric UDP 轻量 XOR-FEC / 双路冗余发包与序号去重，在公网 2–5% 丢包环境下维持游戏内近 0 丢包与低抖动；
  - **路由器主机游戏加速（8.0.0 完整内置）**：在路由器 VPN 面板中支持直接为局域网内 PS5 / Switch / Xbox / Steam Deck 按 MAC/IP 一键开启 NAT-A 友好游戏加速通道；
  - **实时加速仪表盘**：实时展示 **RTT 延迟（ms）、抖动（Jitter ms）、原始丢包率 vs FEC 恢复后丢包率（%）、STUN NAT 类型检测** 与加速前后延迟对比曲线，支持游戏中热切区服节点。

### M13. 设备自定义 Tag 标签与批量运维
- 支持为每台设备打自定义标签（如 `gpu`、`router`、`home`、`overseas`，单机最多 16 个），在设备页、监控页与 `mh menu` 均可按标签秒筛；
- 支持多选设备一键**批量升级 Agent**，以及选定一批设备统一执行某条**只读运维 Snippet** 并汇总成一张对比结果表（如一键巡检全部 GPU 机的磁盘与显存）。

### M14. 统一设备状态告警中心
- 直接复用现有 GPU Bot 通知渠道（Telegram / Webhook / 桌面系统通知），扩展为全平台/全个人设备统一告警规则引擎：
  - 支持规则类型：**设备离线超阈值** (`device_offline`)、**磁盘使用率过高** (`disk_usage_high`)、**VPN 订阅全部落地超时** (`vpn_all_timeout`)、**GPU 长时间空跑闲置** (`gpu_idle`)、**GPU 温度过高** (`gpu_temp_high`)、**GPU 显存占满** (`gpu_vram_high`)；
  - 带冷却静默期防告警风暴 + 告警事件时间线。

### M15. Apple 风格「全设备通用剪贴板」（Universal Encrypted Clipboard）
- **极简交互与权限原则**：**只有 1 个总开关「全设备通用剪贴板」**（电脑端默认开启，无需繁琐勾选单台设备或选推送目标）。普通个人账号严格仅限自己名下设备（绝不跨账号或给访客）；**平台超管（仅 PersonalWeb `:57006`）作为全部设备的顶级管理员，依然拥有对全平台所有设备剪贴板的管理、配置、推送与清理权限（全程审计留痕）**。
- **静默安全护栏**：单条上限 `5 MiB`、SHA-256 防回环去重、自动识别并**跳过密码管理器敏感项**（macOS `ConcealedType`/`AutoGeneratedType`、Windows `ExcludeClipboardContentFromMonitorProcessing`、Android `EXTRA_IS_SENSITIVE` + 可配置排除应用列表如 1Password/Bitwarden/KeePassXC）、最多保留 20 条历史且登出立刻清空。
- **各平台实测同步体验（如实对齐 OS 权限边界）**：
  - **macOS ↔ Windows ↔ Linux 桌面端**：**100% 与 Apple 一致** —— 任一电脑复制后 `200–500 ms` 内全部在线电脑静默自动更新系统剪贴板，直接 `Cmd+V` / `Ctrl+V` 粘贴。
  - **Android（OnePlus 8T）**：电脑 → Android 由前台常驻 `VpnService` 直接写系统剪贴板，**近乎无感自动同步**；Android → 电脑受 Android 10+ 禁止后台读剪贴板约束，切回 App 或通过系统分享/下拉快捷磁贴秒同步全部电脑。
  - **iPhone / iOS**：受 iOS 16+ 沙盒硬限制（第三方 App 后台不能静默读写 `UIPasteboard.general`），由后台 `MeshHarborTunnel` VPN 扩展实时热缓存最新内容于 App Group：**切进 App 瞬间自动零弹窗写入 iPhone 剪贴板**，或绑一条 1 行 iOS 快捷指令到操作按钮/轻点背面免切 App 秒拿；iPhone → 电脑通过苹果官方零弹窗 **`PasteButton`**、`MeshHarborShare` 分享菜单或快捷指令秒同步全部电脑。
  - **Linux 无头服务器 / 路由器**：不自动覆盖，随时用 `mh clip pull` / `mh clip push` 接入同一份通用剪贴板。

### M16. 局域网唤醒（Wake-on-LAN）与安全电源管理（8.0.0 完整内置）
- **同网段自动中继唤醒（WoL）**：当某台桌面/台式 GPU 机处于关机或休眠状态时，在桌面端、浏览器、手机 PWA 或 `mh wol <设备>` 点击「局域网唤醒」，服务端自动选取同一局域网在线的路由器（如 `home-router` / `XiaoQiang`）或常在线 Linux 节点作为中继，向目标机器广播以太网 WoL 魔术包（支持指定 MAC 与广播地址），远程一键开机。
- **安全电源控制**：支持对在线设备发起 **锁屏 / 休眠 / 重启**（高危操作强制二次确认 + 审计留痕；严格仅限设备所有者或 PersonalWeb 超管，绝不开放给访客或普通分享接收人）。

---

## 4. 统一权威 RBAC 权限矩阵

全平台（Browser / Desktop / CLI / Mobile）全部模块共用同一套权威能力位图，账号停用、分享撤销、邀请到期或移除设备后 **`<= 5s` 内主动断开全部活跃会话并拒绝重连**：

| 角色 | 可见范围 | 观看远控 | 键鼠控制 | 远控剪贴板 | 文件传输 (SFTP/QuickDrop/远控文件) | SSH 终端 | VPN 面板/控制 | 公网服务 | 通用剪贴板 |
|---|---|---|---|---|---|---|---|---|---|
| **平台超管** *(仅 `:57006`)* | **全平台所有账号与全部设备（含 Guest / 临时 / 跨账号设备，全审计）** | 允许 | 允许 | 允许 | 允许 | 允许 | 全局 + **任意单设备完整直管（含 Guest）** | 全平台（公网+私密） | 全平台可管理（全审计） |
| **账号所有者** *(个人端)* | 自己名下设备 | 允许 | 允许 | 允许 | 允许 *(自己设备可自动接收)* | 允许 | 自己订阅 + 自己设备 | 自己设备 | 自己全设备 |
| **设备分享接收人** | 被分享设备（有效期内） | 按勾选 | 按勾选 | 按勾选 | 按勾选 *(QuickDrop 必弹确认)* | 按勾选 *(附 OS 权限风险提示)* | 按勾选 | 禁止 | 禁止 |
| **临时邀请访客** | 被邀请设备（限时） | 默认开 | 可勾选 | 可勾选 | **默认关** *(仅发起人显式勾选)* | **永禁** | **永禁** | 禁止 | 禁止 |
| **停用 / 过期 / 已撤销** | 无 | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 | 拒绝 |

---

## 5. 全 6 类终端覆盖与实机验收范围

| 终端 | 架构与交付产物 | 8.0.0 实机验证目标 | 平台特色关键约束 |
|---|---|---|---|
| **1. Windows x64** *(Tier-1)* | Tauri v2 + `meshharbord.exe` + `meshharbor-viewer.exe` + `mh.exe` + `wintun.dll`；`perUser` & `perMachine` 双 MSI | `Algorithm` (`perUser`) + `surface` (`perMachine`) | 双 MSI 通过 WiX ICE 校验且均含开始菜单快捷方式；D3D11VA + YUVJ 软解；桌面端通用剪贴板自动同步 |
| **2. macOS Apple Silicon** *(Tier-1)* | Tauri v2 + `meshharbord` + `meshharbor-viewer` + `mh`（Developer ID 签名 + Apple 公证 `.pkg`） | `macbook`（macOS 27，**绝不重启**） | `CARGO_PROFILE_RELEASE_STRIP=none` (`LC_SYMTAB.stroff % 8 == 0`) + 公证与实机启动验证；VideoToolbox 硬解；闲置 WebView 销毁低内存 |
| **3. Linux x86_64 & aarch64** *(Tier-1)* | 服务端容器 + 前端分目标产物 + Headless Agent (`meshharbord` + `mh`) + Linux 桌面包 | `siat63`、`isvoro-hk`、`po0-gz`、`hyonix-*`、`legend-sg` + Linux 桌面检查 | 双架构 GPG 签名；完整 `mh menu` / `mh nvitop` / `mh clip`；6 个真人账号 Clash Verge 订阅全实测 |
| **4. OpenWrt 路由器 (`aarch64`)** *(Tier-1)* | 精简 `meshharbord.xz` + `boot.sh` + `install-router.sh` + 独立 60s 回滚看门狗 | `home-router`、`XiaoQiang`（**绝不触碰现役 `CrashCore`**） | `/tmp` 内存存 Mihomo + GeoData + 启动预热（两台均 `core_installed: true`）；MetaCubeXD `:19090` 与远程设备面板；BusyBox `mh menu` |
| **5. Android (`arm64-v8a`)** *(Tier-2 实机)* | Kotlin/Compose + `crates/mobile-core` JNI `.so` + `:443` PWA | 本机 Windows（`Algorithm`）USB 连接的 **OnePlus 8T** | `VpnService.protect()` 防环路、1账号1订阅、分享与邀请、Quick Drop 后台队列、电脑→手机自动写剪贴板、`MediaCodec` 远控 |
| **6. iPhone / iOS (`arm64`)** *(Tier-2 待真机信号)* | SwiftUI (`MeshHarborTunnel` / `MeshHarborShare`) + `crates/mobile-core` + `:443` PWA | 代码与工程完整对齐；真机验收显式标为 `DEFERRED` 待你通知即测 | `MeshHarborTunnel` 严格不含 `rc-webrtc`（防 <50 MiB Jetsam）；`NEOnDemandRule`；App Group 剪贴板热缓存 + `PasteButton` + 快捷指令；iOS Safari PWA |

---

## 6. `MeshHarbor 8.0.0` 全功能一次性交付总清单

本次 `MeshHarbor 8.0.0` **不拆分 8.1，以下全部确认能力一次性完整开发、Codex 审核并实机验收**：
1. 3+1 干净交互形态（PersonalWeb `:57006` 三轴超管、`:443` 个人网页 + 手机 PWA、单窗口桌面端、无头 `mh menu` + 路由器 `:19090`），彻底清除 Roomler 冗余与桌面弹窗/`Routes`。
2. 扁平账号管理（M1）、纯设备管理 + 内嵌多主机 SSH & Snippets 抽屉（M2）、独立分享与邀请（M3）。
3. 智能 Mesh VPN（M4）：1 账号 = 1 订阅、极速 1,000 节点虚拟化 MetaCubeXD 桌面/远程共享界面、路由器 RAM Mihomo + 独立 60s 回滚看门狗 + **LAN 按 MAC/IP 分流 + ShellCrash 只读迁移预览助手**。
4. 独立原生 GPU 远控引擎 `meshharbor-viewer`（M8）：方案 A 独立窗口、WebRTC + **HarborFabric QUIC 媒体直连双传输**、H.264 硬件优先 + YUVJ 修复 + 防卡键租约。
5. Quick Drop 安全快传（M9）、合并后的统一「端口与服务（公网穿透 + 私密内网映射）」（M10+M11）、VPN 应用级分流 & **游戏加速（桌面预设 + HarborFabric UDP 双路/FEC 抗丢包 + 路由器主机 MAC NAT-A 加速）**（M12）。
6. 设备自定义 Tag 与批量升级/巡检（M13）、统一设备/磁盘/VPN/GPU 告警中心（M14）、Apple 风格单开关全设备通用剪贴板（M15，超管三轴可管）、**同网段自动中继 Wake-on-LAN 唤醒与安全电源控制（M16）**。
7. *(已按你的 Review 明确精简砍掉：M5 Wi-Fi 自动切换、M6 Doctor 体检中心。)*

---

## 7. MeshHarbor 8.0.0 逐项精细功能需求打勾清单（Live Checklist · 130+ 原子验收项）

> **严格打勾铁律（绝不虚勾）**：
> - **研发项 `[x]`** = 代码实现 + 自动化单测/构建全绿 + **Ubuntu Codex（`gpt-6.3-astra fast`）审查 `VERDICT: PASS`（0 P0 / 0 P1）** 三者全部通过才打勾。
> - **实机项 `[x]`** = 目标真机实际跑通并拿到可验证输出才打勾。
> - 编号规则：`[模块-序号]`，每完成一项我都会实时把对应 `[ ]` 改为 `[x]` 并附测试/Codex 证据。

---

### A. 入口边界、超管全设备主权（含 Guest）与扁平账号体系（M1）
- [x] **A-01**：服务端三重校验 `trusted_superadmin_home`（PersonalWeb 回环代理密钥 + 数据库活跃超管状态 + 受信任工作区），公网 `:443` 与桌面端 Rust Broker 显式剥离代理密钥头（Phase 0 `59461b7e` + Codex `PASS`）
- [x] **A-02**：个人网页（`:443`）彻底移除「进入平台运维」切换按钮、`PlatformAccessDialog`、`Organization / Members / Org Invites` 与 `Observability`（Phase 0 + Codex `PASS`）
- [x] **A-03**：扁平超管账号 API（`GET/POST /api/platform/accounts`、`PATCH review/reset-password/resend-activation`、`DELETE`）自动原子创建隔离个人空间、SMTP 15s 超时保护、停用/拒绝账号即使关闭审批也严格拒登（Phase 0 + Codex `PASS`）
- [x] **A-04**：保护最后一名活跃超管防误删/防自停用；新增公开邮件激活页 `/auth/activate` 与 `/auth/login -> /login` 兼容跳转（Phase 0 + Codex `PASS`）
- [x] **A-05**：`PlatformAccountsView.vue` 支持搜索、状态筛选（全部/活跃/待审批/停用）、新建/审批/改密/重发激活/删除与一键跳转编辑唯一 VPN 订阅（Phase 0 + Codex `PASS`）
- [x] **A-06**：PersonalWeb 超管全仓「按账号/身份 × 按设备 × 按功能」三轴顶栏筛选器 `SuperAdminScopeBar.vue`（下拉含「全部账号与 Guest / 指定账号 / 仅 Guest 临时设备」+ 联动设备下拉，2,889/2,889 Vitest + **Codex A R8 `VERDICT: PASS`**）
- [x] **A-07**：PersonalWeb 超管点击任意账号一键下钻查看其名下设备 / VPN 订阅 / GPU / 端口与服务 / 剪贴板与快传 / 分享与邀请 / 告警（URL `?user_id=` 联动，**Codex A R8 `VERDICT: PASS`**）
- [x] **A-08**：**超管全设备含 `guest` 无死角主权清零**：全平台 `/api/platform/*` 与单设备路由完整支持普通账号与 Guest 临时设备（`117/117` `meshharbor-api` + 实测 PG 17 全绿 + **Codex A R8 & B-2 R8 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **A-09**：个人账号（`:443` / 桌面端 / 移动端）严格对称隔离：绝不出现账号筛选器或他人设备，仅按「设备类别（电脑/服务器/路由器/GPU/手机）+ 自定义 Tag × 功能」管理自己设备（**Codex A R8 `VERDICT: PASS`**）
- [x] **A-10**：统一 RBAC 实时吊销：账号停用、改密、撤销分享、邀请到期、移除设备后 `<= 5s` 主动断开受影响的活跃 WS / 远控 / SSH / Quick Drop 会话并拒绝重连（`117/117` 服务端单测 + **Codex B-2 R8 0 P0 / 0 P1 `VERDICT: PASS`**）

---

### B. Route B 单窗口极速桌面端、安全边界与托盘生命周期
- [x] **B-01**：统一 `PlatformAdapter` 接口（`BrowserAdapter` vs `TauriAdapter`），桌面端全部通过领域类型化 Rust IPC 通信（零通用 `invoke("http")`、零 JWT/Refresh Token 流入 WebView JS，**Codex A R8 `VERDICT: PASS`**）
- [x] **B-02**：Vite 三目标独立构建（`personal-web` / `workspace-web` / `desktop`），自动化门禁 `verify-desktop-bundle.mjs` 校验桌面包物理剔除全部超管 chunk（126 文件 0 泄漏 + **Codex A R8 `VERDICT: PASS`**）
- [x] **B-03**：桌面端离线优先启动与 5 条独立状态轴（`LocalDaemon` / `VpnEngine` / `CloudSession` / `ControlPlane` / `HarborFabric`），断网秒开并正常操控本机 VPN；登出/切换账号/失败刷新自动清空全部云端缓存（**Codex A R8 `VERDICT: PASS`**）
- [x] **B-04**：彻底删除旧 `agents/meshharbor-desktop/src/front/*.js`、旧 `Routes (#/tunnels)` 以及弹窗式 `meshharbor-account` / `meshharbor-web` 窗口；Tauri CSP 锁死 `frame-src 'none'; object-src 'none'`（零远程 iframe，**Codex A R8 `VERDICT: PASS`**）
- [x] **B-05**：Rust 有界 `EventHub`（64 条环形缓冲 + 锁内单调 `hub_seq` + 严格保序发射 + 断层退避重同步与微任务安全，16/16 桌面 Rust 单测 + **Codex A R8 `VERDICT: PASS`**）
- [x] **B-06**：托盘闲置自动销毁 WebView 节能，对活跃 SSH 会话 / 未保存 YAML / 进行中 Quick Drop / 原生远控 / 弹窗加 `LeaseGuard` 禁止误销毁，并防止销毁失败卡死 `Destroying`（**Codex A R8 `VERDICT: PASS`**）
- [x] **B-07**：系统托盘原生菜单：显示 VPN 运行态与出口、一键启停/切换 Proxy·TUN·规则·全局·直连、通用剪贴板总开关、主窗口唤醒、退出自动恢复系统代理（**Codex A R8 `VERDICT: PASS`**）
- [x] **B-08**：桌面端全量 `reqwest` 调用严格收口至 `meshharbor_node_core::http_client::builder()`（`fr135_proxy_guard` `2/2` PASS 0 违规 + **Codex A R8 `VERDICT: PASS`**）
- [x] **B-09**：Windows `perMachine` MSI 补齐 All-Users 开始菜单快捷方式与卸载清理，WiX v3 `candle.exe` + `light.exe` 0 ICE 错误（Phase 0 + Codex `PASS`）
- [x] **B-10**：Windows `perUser` & `perMachine` 双 MSI 与 macOS `.pkg` 完整打包进新版 Vue 3 桌面资源与 `meshharbor-viewer` 兄弟二进制（0 ICE 错 + Mach-O 深度验签 + Apple Notary `Accepted`）

---

### C. 设备管理、内嵌多主机 SSH+Snippets、自定义标签与批量运维（M2 + M13）
- [x] **C-01**：纯净 `DevicesView.vue`（不含旧嵌入邀请），个人端支持按设备类别（电脑/服务器/路由器/GPU/手机）+ 自定义 Tag 筛选；超管端展示所属账号/Guest 标识列 + 三轴筛选（2,889/2,889 Vitest + **Codex A R8 `VERDICT: PASS`**）
- [x] **C-02**：点击任意设备打开一站式 `DeviceHubDrawer.vue`，直接聚合该设备全部能力入口（单设备 VPN 面板、远程终端、远程桌面、Quick Drop、通用剪贴板、端口与服务、GPU、分享、WoL/电源、日志，**Codex A R8 `VERDICT: PASS`**）
- [x] **C-03**：内嵌底部多主机 SSH 终端抽屉 `SshTerminalDrawer.vue`：支持同时开多个主机 Tab、顶部常驻当前活跃主机名与断连徽章、独立每 Tab 草稿输入、输出历史有界（`<= 2,000` 行 / `<= 2 MiB`，**Codex A R8 `VERDICT: PASS`**）
- [x] **C-04**：SSH 安全防误伤护栏：禁止隐式多机广播、多行粘贴二次确认且保留光标选区、切换账号自动清空敏感终端历史、抽屉关闭只要仍有活跃会话则保持 WebView 防销毁租约（**Codex A R8 `VERDICT: PASS`**）
- [x] **C-05**：SSH 抽屉拖拽文件上传 / 远端路径下载：接入真实 `sftp_bulk_v3` 字节传输、订阅代次围栏并严格等待终态确认（**Codex A R8 `VERDICT: PASS`**）
- [x] **C-06**：Saved Ops Snippets（常用运维片段）账号级增删改 API（`/api/account/snippets`）与抽屉内一键注入执行（**Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **C-07**：设备自定义 Tag 标签 API（`PUT /api/tenant/{tid}/agents/{aid}/tags`，最多 16 个 `[a-z0-9_-]{1,24}`）与前端 Tag 胶囊增删筛选（**Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **C-08**：多选设备一键批量升级 Agent（`POST /api/tenant/{tid}/agents/batch/upgrade`，仅设备所有者或超管，**Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **C-09**：多选设备一键执行只读运维 Snippet 并生成并排对比汇总表（如一键查看全部 GPU 机显存与磁盘，**Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **C-10**：设备管理完整 Vitest（`2,889/2,889`）+ Rust 服务端（`117/117`）单测全绿 + **Codex A R8 & B-2 R8 `VERDICT: PASS`**

---

### D. 独立「分享与邀请」模块（M3）
- [x] **D-01**：独立一级侧边栏模块 `SharingInvitationsView.vue`（`/tenant/:tenantId/sharing`）及旧路由 `/device-shares` 无缝重定向（Phase 0 + Codex `PASS`）
- [x] **D-02**：Tab 1「设备分享」清晰拆分「分享给我的（权限徽章/倒计时/直连操作）」与「我分享出的（选设备+账号+细粒度权限位图+有效期+一键撤销）」（Phase 0 + Codex `PASS`）
- [x] **D-03**：Tab 2「临时设备邀请」支持生成一次性/限时邀请码与链接、实时活跃访客计数、随时撤销（Phase 0 + Codex `PASS`）
- [x] **D-04**：桌面端同一页面整合第 3 区块「本机已加入的临时邀请」（直接输邀请码加入、实时调整本机允许能力、离开/断开，切域重置全部弹窗与凭据状态，**Codex A R8 `VERDICT: PASS`**）
- [x] **D-05**：统一能力位图后端强制对齐：临时访客默认仅观看/控制、`文件传输/Quick Drop` 默认关（仅发起人显式勾选允许）、**永远禁止 SSH 与 VPN 管理**；分享含 SSH 权限时 UI 给出明确 OS 用户权限风险提示（**Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **D-06**：PersonalWeb 超管支持按账号/按设备查看并一键撤销全平台任意设备分享与临时邀请（`GET /api/platform/shares?user_id=...&agent_id=...`，**Codex A R8 & B-2 R8 `VERDICT: PASS`**）

---

### E. 智能 Mesh VPN、极速 MetaCubeXD、应用级分流与游戏加速（M4 + M12）
- [x] **E-01**：PersonalWeb 超管全局 VPN 4 标签页（二维矩阵与节点 / 全账号 1 账号 = 1 唯一订阅表 / 分组·模板·中转策略 / 全网设备 VPN 面板总览）（Phase 0 + Codex `PASS`）
- [x] **E-02**：个人网页（`:443`）纯个人 VPN 视图：唯一官方订阅卡片（复制/重置 Clash 链接、流量/限速/到期/出口节点）+ 自己设备的 MetaCubeXD VPN 面板入口（Phase 0 + Codex `PASS`）
- [x] **E-03**：超管对全平台**任意单台设备（含普通账号与 Guest 设备）**直接查看并设定完整 VPN 状态（启停、模式、选节点、换模板/订阅、应用分流、游戏加速、路由器 LAN 策略、MetaCubeXD 面板，**Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **E-04**：极速虚拟化代理网格 `ProxyVirtualGrid.vue`（`shallowRef` + 固定行高 + O(log R + V) 渲染）：**1,000 节点 Expand-All 实测 P50 `7.67 ms` / P95 `15.49 ms`（仅 36 DOM）**，动态组重算与折叠滚动全部闭环（**Codex A R8 `VERDICT: PASS`**）
- [x] **E-05**：Canvas 2D 实时速率图 `TrafficSparkCanvas.vue` + 虚拟化实时连接表 `ConnectionsVirtualTable.vue` + 有界日志流 `LogsRingViewer.vue`（**Codex A R8 `VERDICT: PASS`**）
- [x] **E-06**：订阅与配置管理：1 个官方自动同步订阅 + 支持手动添加第三方外部 Clash URL + 按 `profileId` 绑定防串档的 YAML 覆写编辑器（**Codex A R8 `VERDICT: PASS`**）
- [x] **E-07**：桌面端远程管理其他设备 VPN 时复用同一套本地 Vue 3 `MetaCubeVpnWorkspace`，**零 iframe**，所有操作严格路由到远程设备适配器且仅认显式 `device_vpn_revision`（**Codex A R8 `VERDICT: PASS`**）
- [x] **E-08**：版本化事务远程指令 `DeviceVPNService`（`command_id` 幂等 + `expected_revision` CAS + 持久化 `revision_epoch` + `fsync` 围栏 + 冲突返回最新快照并自动前端同步，**Codex B-1 R9 `VERDICT: PASS`**）
- [x] **E-09**：统一防环路 `RoutePlanner`：仅精确豁免 MeshHarbor 实际分配的子网段 + 活跃 WireGuard/HarborFabric 中继 IP + 控制面/DNS 引导地址（不盲目豁免整个 `100.64.0.0/10`），支持 IPv4/IPv6 与停止/崩溃后完整恢复系统代理与路由（**Codex B-1 R9 `VERDICT: PASS`**）
- [x] **E-10**：M12 VPN 应用级可视化分流规则器（`GET/PUT /api/local/vpn/app-rules` + `VpnAppRulesTab.vue`）：桌面端勾选/添加进程直配 `DIRECT` / `PROXY` / `指定策略组或节点` / `REJECT`，自动编译高优先级 `PROCESS-NAME` 覆写并热重载（不破坏守护进程锁死字段，**Codex A R8 & B-1 R9 `VERDICT: PASS`**）
- [x] **E-11**：M12 独立原生游戏加速器配置与双选架构（`GET/PUT /api/local/vpn/game-boost` + 远程 `SetGameBoost` + `VpnGameBoostTab.vue`）：**完全独立于日常 VPN 启停与选路**，独立选择「**游戏接入入口（主入口 + 双路备入口）**」×「**游戏区服出口（港/日/新/美西/欧或指定出口节点，局内锁定不变）**」，内置 Steam / CS2 / Valorant / Apex / LoL / Overwatch / Discord / Epic 预设 + 自定义进程/CIDR（**Codex Wave-SOTA-2 R7 `VERDICT: PASS`**）
- [x] **E-12**：M12 纯 Rust 零 Mihomo 热路径 + 业务隔离与反作弊安全：VPN 关闭时纯 Rust 原生数据面直驱、OpenWrt 路由器纯内核 `nftables` TPROXY 按主机 MAC 直驱（**零 Mihomo / 零 Go GC**）；与日常 Mihomo VPN 并行开启时无冲突共存；有序隔离大文件 CDN 下载（`steamcontent`/`steamstatic`/`epicgames` 0 FEC 直连绕过）；零 DLL 注入 + Fake-IP 白名单 + `sniffer` 跳过游戏段 + 防分片 MTU `1360` + `udp-timeout: 300` + DSCP EF（`0xB8` 保留 ECN，**Codex Wave-SOTA-2 R7 `VERDICT: PASS`**）
- [x] **E-13**：M12 实时游戏加速仪表盘（**零 HTTP 假测速**）：真实原生 UDP Echo 双向探测（RTT / RFC 3550 抖动 / 原始丢包率 vs FEC 恢复后有效丢包率 / 过期丢弃）+ 真实 **RFC 8489 / RFC 5780 STUN NAT 映射与过滤行为独立检测** + 综合游戏评分 `RTT + 2.5×Jitter + 400×Loss`（带滞回防抖、局内出口粘性与失败清零，**Codex Wave-SOTA-2 R7 `VERDICT: PASS`**）
- [x] **E-14**：M12 HarborFabric 游戏 UDP 双路多倍发包 / XOR-FEC 抗丢包引擎（`crates/vpn-core/src/game_fec.rs`）：支持 `Off` / `DualDuplicate` / `XorParity(2..=8)`，`MHG1` 帧头、有界 32 组防 OOM、5% 丢包模拟恢复近 0%、精准 `raw_sent` 尾包与重组遥测（`183/183` 单测过 + **Codex C-1b 复审 0 P0 / 0 P1 `PASS`**）
- [x] **E-15**：将 `game_fec.rs` 热路径零分配 `encode_into`、禁止常规 XOR 发射 `actual_k==1` 单包校验、10 ms 首包绝对截止尾刷、每会话内存预算与实时 FEC 恢复率指标接入 `meshharbord` 与桌面端 `VpnGameBoostTab.vue`（`19/19` `vpn::game` + `16/16` `gameBoostSota.spec.ts` + **Codex Wave-SOTA-2 R7 `VERDICT: PASS`**）
- [x] **E-16**：清理 `agents/meshharbord/src/vpn/` 遗留的 3 处 `fr135_proxy_guard` 与 1 处 `fr134_path_guard` 告警，确保全仓安全扫描 0 违规（`4/4` PASS + **Codex B-1 R9 `VERDICT: PASS`**）
- [x] **E-17**：**SOTA 原生双向 UDP 游戏数据面（零 TCP-over-TCP 队头阻塞）**：`crates/vpn-core/src/{game_session,ingress/game_relay}.rs` + `agents/meshharbord/src/vpn/game_udp.rs`（0 新增外部 crate），每会话独立回环 SOCKS5 UDP 端口 + 每流独立上游 UDP socket 零串流 + 混簇 IPv4/IPv6 双路伴生 socket + 原子关联撤销（**Codex SOTA-Game R6 & Wave-SOTA-2 R7 `VERDICT: PASS`**）
- [x] **E-18**：**SOTA 自适应 FEC + UDPspeeder `GF(2^8)` 柯西 Reed-Solomon（494/494 子矩阵 0 奇异 + IEEE CRC-32）+ 双路先到先赢竞速 + Wi-Fi 突发交错防丢包**（`crates/vpn-core/src/{game_fec,game_session,ingress/game_relay}.rs`：上下行独立自适应 `<0.2% 关 / 0.2–1% XOR6 / 1–3% RS(4,2) / >=3% 双路或交错`、严格能力交集协商与 EIF 撤回清理、Windows/Linux 0 Clippy 告警，**Codex SOTA-Game R6 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **E-19**：**SOTA 出口 RFC 4787 端点无关映射（Full-Cone NAT 基础）与热切入口不掉线**（`EgressUdpSocket` 持久绑定、单锁纪律 0 死锁、全路径 `grace_deadline` 有界发送与超时清队、RFC 5780 独立双 Socket + `OTHER-ADDRESS`/`RESPONSE-ORIGIN` 校验、1312 B PPPoE 防分片硬上限，**Codex SOTA-Game R6 `VERDICT: PASS`**）
- [x] **E-20**：**SOTA 性能基准门禁实测**（`240/240` 单测全绿：本地中继附加延迟 `added_p50=0.332ms / added_p99=0.465ms` 远低于 `< 1 ms`、独立双路 `2%+2%` 丢包残余 `0.06%` 且 `0` 重复投递、单包/RS 2–3 连突发 100% 恢复、入口热切出口 IP:port 100% 不变，**Codex SOTA-Game R6 `VERDICT: PASS`**）
- [x] **E-21**：智能 VPN + SOTA 游戏加速数据面全部单测与基准全绿（`240/240` `vpn-core` + `19/19` `vpn::game` + `15/15` `device_service` + `16/16` `gameBoostSota.spec.ts`）且 Codex 审查 A R8 / B-1 R9 / B-2 R8 / C-1b R4 / SOTA-Game R6 / Wave-SOTA-2 R7 全部 **`VERDICT: PASS`**

---

### F. OpenWrt 路由器全面接管 ShellCrash、RAM 运行与安全回滚（M4 路由器专项）
- [x] **F-01**：OpenWrt 26 MB 小闪存自动 `/tmp` 内存回退（`mihomo_core.rs` `statvfs < 160 MiB` 检查 + `boot.sh`/`install-router.sh` 软链 + 下载前二次校验 `/tmp` 剩余容量 + 互斥锁 + 启动预热）（Phase 0 + Codex `PASS`）
- [x] **F-02**：离线局域网 `:19090` MetaCubeXD 风格救援面板（`local_web_ui.html` 深浅色切换、7 标签页、安全单次解码路径鉴权、保留外部第三方订阅）（Phase 0 + Codex `PASS`）
- [x] **F-03**：独立于 `meshharbord` 之外的 OpenWrt 60 秒 LKG 回滚看门狗脚本（`agents/meshharbord/packaging/openwrt/rollback-watchdog.sh` + `meshharbor-watchdog.init` + `install.sh`/`install-router.sh`）：RouterMix/TUN 变更前快照 `fw4`/DNS/路由，60s 未确认或守护进程崩溃/断电均自动回滚 LKG，绝不触碰现役 `CrashCore`（**Codex B-1 R9 `VERDICT: PASS`**）
- [x] **F-04**：路由器 LAN 按局域网终端 MAC/IP 单独分流核心（`crates/vpn-core/src/router_lan_policy.rs`）：支持给手机/电视/PC/IoT/主机设置 `代理 / 直连 / 指定策略组 / 游戏主机加速`，防 YAML/nftables 注入，上游 Mihomo 输出 `SRC-IP-CIDR`、MAC 留在 `nftables`/`fw4`（`189/189` 单测过 + **Codex C-1b R4 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **F-05**：PS5 / Switch / Xbox / Steam Deck 游戏主机一键加速编译（`crates/vpn-core/src/router_lan_policy.rs`：纯 Rust `nftables` TPROXY + 路由器本机/广播/组播免劫持放行 + `fullcone` 配对 + `ip/ip6 dscp set ef` + 非冲突 `ct mark` 与显式降级提示，**Codex C-1b R4 & SOTA-Game R2 `VERDICT: PASS`**）
- [x] **F-06**：ShellCrash 只读迁移预览解析器（`parse_shellcrash_readonly`）：纯只读解析 `others.yaml`（如 `tls-fallback`、`dns`、内联/多行结构、`FINAL->MATCH`、`AND/OR/NOT` 嵌套校验）与 `rules.yaml` 生成等价预览与冲突警告，**绝对零修改现役 `CrashCore`**（`189/189` 单测过 + **Codex C-1b R4 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **F-07**：将 LAN 按 MAC 分流列表、主机加速与 ShellCrash 只读导入预览接入 `meshharbord` 路由器 LocalAPI、`:19090` 面板与共享 Vue 3 远程设备 VPN 页面（**Codex A R8 & B-1 R9 `VERDICT: PASS`**）
- [x] **F-08**：OpenWrt 路由器上游波动与 `/tmp` 内存水位自愈巡检告警（**Codex B-1 R9 `VERDICT: PASS`**）
- [x] **F-09**：路由器专项全部 Rust/shell 测试（`sh -n`、路由器 profile 校验）通过 + **Codex B-1 R9 & C-1b R4 `VERDICT: PASS`**

---

### G. 独立原生 GhostDesk 级远程桌面引擎与 HarborFabric QUIC 媒体直连（M8）
- [x] **G-01**：共享 MPL-2.0 净室核心 `crates/rc-viewer-core` 加入工作区（继承全部 9 个 `[patch.crates-io]` 补丁、0 新增外部 crate、0 GPL 代码复制），支持 `role=user` 独立信令、`RedactedToken` 零化、`LocalIceGate`、SDP `offer_gen` 与 ufrag 围栏、`Arc::downgrade(&dc)` 防循环引用（**Codex C-1a R9 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **G-02**：RFC 6184 `H264Depacketizer`（32 包/30 ms 重排、队列满立即中止并锁 IDR、SPS/PPS 缓存）+ `PliScheduler`（零空闲 PLI）+ `"video-bytes"` FR-17/FEC/64×64 无损瓦片（双向连续性 `IDR->tile->P` 与缺帧隔离）+ `MHT1` 延迟遥测（**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-03**：硬件优先单屏局部降级解码梯（三端原生 GPU H.264 硬解 `VideoToolbox` macOS arm64 + `#pragma pack(4)` + 左下原点 `CVImageBufferGetCleanRect` 精确裁剪 / `MediaFoundation D3D11VA` Windows x64 / 动态 `VA-API + libavcodec` Linux FFmpeg 4–8 全 4 偏移量校验 → `OpenH264 + YUVJ` 全范围规范化，零新增 crate，三端 Clippy 0 告警，`129/129 × 3` 压测全绿 + **Codex Wave-SOTA-1 R3 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **G-04**：HarborFabric QUIC 媒体直连传输（`QuicMediaTransport`，`quinn 0.11` 复用零新增依赖 + 钉死证书 SHA-256 + 不可靠视频数据报 + 可靠双向流 + 输入流 `finish/stopped` 有界排空 + peer-stream tag 取消保护，**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-05**：`AutoMediaTransport` 双传输自动编排（优先 QUIC 直连，握手或运行中发输入后断线自动无感回落 WebRTC，强制 `quic_direct` 保持 fail-closed，**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-06**：每会话独立单调剪贴板隔离（`session_conn_id` + 共享 `clipboard_epoch` 跨多帧中断 + 远端写入应用栅栏与指数退避终态恢复 + `<= 14 KiB` SCTP 切片 + 真实 OS 剪贴板桥，**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-07**：崩溃隔离低权限独立原生 GPU 窗口 `agents/meshharbor-viewer`（方案 A，支持 `tao+softbuffer` 与纯 Rust `x11rb` + 持久化可取消 X11 I/O 工作线程，零视频帧过 WebView/JS IPC，**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-08**：严格因果有序输入通道（队列排空先于合并指针移动防抢跑）+ X11 断连/窗口销毁/失焦/退出热键 `Ctrl+Alt+Shift+Q` 自动分片释放全部按键 + QUIC 重开流键鼠对账（**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-09**：`--ipc-stdin` 严格零命令行/环境变量密钥 + 换行终结 + 共享绝对 `450 ms` 父进程退出总预算（覆盖 X11 阻塞、有界关停、5 万条事件积压收敛与 stdout `Closed` 落盘确认，**Codex C-1a R9 `VERDICT: PASS`**）
- [x] **G-10**：被控端 `meshharbord` 权威 `1500 ms` 输入状态租约（即使远控进程硬崩溃、断网或权限被撤，被控端 1.5s 内自动释放全部按下键鼠防卡键，**Codex B-1 R9 `VERDICT: PASS`**）
- [x] **G-11**：被控端 `meshharbord` 服务端侧 QUIC 媒体监听端点、真实 `frame.monitor`/`rc:monitor.state` 桥接与信令 `rc:ready` 下发 `quic_endpoint` + `quic_cert_sha256`（`4/4` `rc_quic_host` 单测 + **Codex B-1 R9 `VERDICT: PASS`**）
- [x] **G-12**：原生远控引擎热路径核验（4 帧有界丢旧队列 + 分阶段独立延迟遥测 + `120/120 × 3` 压测 + 0 Clippy 告警 + 无头冒烟通过 + **Codex C-1a R9 0 P0 / 0 P1 `VERDICT: PASS`** + 保留浏览器 WebRTC 远控兜底）

---

### H. 合并「端口与服务（公网穿透 + 私密内网映射）」、拓扑、GPU、监控告警与 PWA（M10 + M11 + M14）
- [x] **H-01**：公网服务（`PublicIngressView.vue`）按个人（仅自己设备）与超管（全平台）严格隔离，内置设备 VPN 面板不混入手动公网服务（Phase 0 + Codex `PASS`）
- [x] **H-02**：左侧栏合并为唯一一级入口「端口与服务 (`Services & Tunnels`)」，页内双 Tab：「Tab 1 公网服务」+「Tab 2 私密内网映射」（`PortForwardPanel.vue`，**Codex A R8 `VERDICT: PASS`**）
- [x] **H-03**：私密内网端口映射守护进程真实回环转发（`GET/POST/DELETE /api/local/forwards`，严格仅绑 `127.0.0.1`，支持填 `0` 自动分配空闲端口，走加密组网连远端 `127.0.0.1:<port>`，桌面端一键浏览器打开）+ 账号级书签（`/api/account/port-forwards`）+ 超管三轴查看/清理（`/api/platform/port-forwards`，**Codex A R8, B-1 R9 & B-2 R8 `VERDICT: PASS`**）
- [x] **H-04**：GPU 服务器（`GpuServersView.vue`）与监控面板严格区分个人仅看自己设备 vs 超管看全平台所有设备；组网拓扑个人隐藏 `Zones` 与 `Peer Relays`（Phase 0 + Codex `PASS`）
- [x] **H-05**：M14 统一告警规则与事件 API（`/api/tenant/{tid}/alerts/{rules,events}` + 超管 `/api/platform/alerts/{rules,events}?user_id=...&agent_id=...`）：支持 `device_offline`、`disk_usage_high`、`vpn_all_timeout`、`gpu_idle`、`gpu_temp_high`、`gpu_vram_high`，复用现有 Bot/Telegram/Webhook 通知通道 + 冷却防风暴（**Codex B-2 R8 `VERDICT: PASS`**）
- [x] **H-06**：M14 统一告警中心前端视图 `AlertsView.vue`（整合在「监控与告警」中，切域清空草稿/关闭弹窗、同域刷新不卡死 `creating`，超管带三轴筛选，**Codex A R8 `VERDICT: PASS`**）
- [x] **H-07**：`:443` 移动端响应式 PWA（`manifest.webmanifest` + `sw.js`）：Service Worker **严格仅缓存不可变静态构建资源**（零缓存 `/api/*`、订阅、剪贴板与终端数据），手机浏览器响应式布局适配（**Codex A R8 `VERDICT: PASS`**）
- [x] **H-08**：以上全部前后端单测通过 + **Codex A R8, B-1 R9 & B-2 R8 全部 `VERDICT: PASS`**

---

### I. Quick Drop 快传、Apple 风格通用剪贴板与 WoL 电源管理（M9 + M15 + M16）
- [x] **I-01**：M9 Quick Drop 守护进程安全接收契约（`quick_drop.rs` + `quick_drop_mgr.rs` + `/api/local/quick-drop/*`）：可配置落盘目录（默认 `~/Downloads/MeshHarbor-Drops/`）、原子 `.part` 流式写入 + SHA-256 校验、同名 `file (1).ext` **永不静默覆盖**、严格拦截 `..`/符号链接/NUL/Windows 保留设备名、单文件上限 `512 MiB`、中断自动清 `.part`、代次与终态全围栏、绝不自动执行（`15/15` 单测 + **Codex B-1 R9 `VERDICT: PASS`**）
- [x] **I-02**：M9 Quick Drop 接收授权策略：自己名下设备互传可自动流式落盘 + 通知；他人分享设备投递**强制弹出接收确认弹窗**；服务端 `/api/account/quick-drop/relay` 严守统一 RBAC、两阶段预留/实测 PG 17 并发事务与单调缺失水位围栏（`28/28` `account_relay` + **Codex A R8 & B-2 R8 `VERDICT: PASS`**）
- [x] **I-03**：M9 Quick Drop 前端与桌面桥接真实文件字节上传（本地 Bearer 认证、0600 落盘剥离双份 Base64、中央中继取消兜底、跨账号/代次全围栏与单传输租约，**Codex A R8 `VERDICT: PASS`**）
- [x] **I-04**：M15 Apple 风格单开关「全设备通用剪贴板」守护进程引擎（`clipboard_sync.rs` + `/api/local/clipboard/*`）：仅 1 个总开关（电脑端默认开，零复杂设备勾选），复制后 200–500 ms 自动广播全部自己在线设备，单条 `<= 5 MiB`、SHA-256 防回环、自动跳过密码管理器敏感标记（`ConcealedType` / `ExcludeClipboardContentFromMonitorProcessing` / `EXTRA_IS_SENSITIVE` + 排除应用列表）、20 条历史登出即清（**Codex B-1 R9 `VERDICT: PASS`**）
- [x] **I-05**：M15 通用剪贴板服务端加密中继（`/api/account/clipboard/{push,history}` 10 分钟 TTL）+ **超管三轴全局剪贴板管理**（`GET/POST/DELETE /api/platform/clipboard/*` 受 `trusted_superadmin_home` 强鉴权并审计，**Codex B-2 R8 `VERDICT: PASS`**）
- [x] **I-06**：M15 通用剪贴板 UI（`ClipboardSyncPanel.vue` + 超管 `PlatformClipboardAdminPanel.vue`）：完整原文读取、串行防乱序、守护进程不可用显式报错、超管 `Guest Only` 精准过滤（**Codex A R8 `VERDICT: PASS`**）
- [x] **I-07**：M16 Wake-on-LAN 魔术包与同网段中继选路核心（`crates/vpn-core/src/wol.rs`）：标准 102 字节魔术包、仅允许端口 9/7、忽略 `100.64.0.0/10`、严格等网段等掩码匹配（防重叠 CIDR 算错广播地址）、优先选在线路由器再选常在线 Linux（`183/183` 单测过 + **Codex C-1b 复审 0 P0 / 0 P1 `PASS`**）
- [x] **I-08**：M16 守护进程代发 WoL 执行 + 服务端 `POST /api/tenant/{tid}/agents/{aid}/wol` 自动挑同网段中继节点代发 + 安全电源控制（锁屏 / 休眠 / 重启，强二次确认 + 审计，仅设备所有者与超管，永禁访客/分享接收人，**Codex B-1 R9 & B-2 R8 `VERDICT: PASS`**）
- [x] **I-09**：M16 前端设备卡片/`DeviceHubDrawer` 集成「局域网唤醒（关机/离线设备显示）」与「锁屏/休眠/重启（在线设备带二次确认）」按钮（**Codex A R8 `VERDICT: PASS`**）
- [x] **I-10**：Quick Drop + 通用剪贴板 + WoL/电源全量单测通过（`15/15` `quick_drop_mgr` 等）+ **Codex A R8, B-1 R9, B-2 R8 & C-1b R4 全票 `VERDICT: PASS`**

---

### J. 统一全功能终端菜单与 CLI（M7）
- [x] **J-01**：新增类型化 CLI 子命令 `mh drop`（快传文件/文字，512 KiB stdin 边界与显式终态 `--wait`）、`mh clip push/pull/history/enable/disable`（接入通用剪贴板）、`mh forward list/add/rm`（私密回环端口映射）、`mh vpn app-rules`（应用分流）（`402/402` 单测 + **Codex C-2 R4 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **J-02**：精简清理已按 Review 砍掉的 `mh doctor` 与 `mh vpn auto-switch` 子命令及对应菜单项，零死代码（**Codex C-2 R4 `VERDICT: PASS`**）
- [x] **J-03**：补齐 `mh wol <device>`（触发同网段中继唤醒与严格广播校验）、`mh vpn game-boost`（游戏加速开关与状态）、`mh router lan-policy / shellcrash-preview`（显式 `read_only: true` 零触碰 `CrashCore`）子命令（**Codex C-2 R4 `VERDICT: PASS`**）
- [x] **J-04**：统一 7 大模块无额外运行依赖 `mh menu`（`1 状态总览 / 2 智能 VPN 与游戏加速 / 3 设备·SSH·CP·Drop·剪贴板·私密映射·WoL / 4 GPU nvitop / 5 公网服务 / 6 分享与邀请 / 7 服务与升级`），兼容 BusyBox `80x24` 分页 / ASCII / `NO_COLOR` / 离线降级、高风险 `tun`/`router_mix` 强制回滚保护与真实 `RollbackOutcome` 回报，且 `fr135_proxy_guard` 0 违规（**Codex C-2 R4 `VERDICT: PASS`**）
- [x] **J-05**：`meshharbor-cli` 全量 `402/402` 单测通过 + `fr135_proxy_guard` `2/2` 通过 + **Codex 审查 C-2 R4 `VERDICT: PASS`（0 P0 / 0 P1 / 0 回归）**

---

### K. 移动端全量对齐（`crates/mobile-core` + Android OnePlus 8T + iPhone/iOS）
- [x] **K-01**：`crates/mobile-core` 复用共享 `crates/rc-viewer-core`（继续受 `rc-webrtc` feature 门控，严禁编入 iOS VPN 扩展）并补齐 8.0.0 JSON-RPC：`vpn.subscriptions_*`、`shares.*`、`quickdrop.*`、`clipboard.*`、`wol.wake`、`RcViewerConfig.share_grant_id`、`fr135_proxy_guard` 0 违规（双矩阵 `-D warnings` 零告警 + `188/188` 单测全绿 + **Codex D-MobileCore R8 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **K-02**：Android（`mobile/android`）1 账号 1 订阅 + 分享与邀请 + 设备列表（含设备类别/Tag & 局域网唤醒 WoL 按钮，33/33 `.kt` 零错编译 + 64/64 RPC 对齐 + 8/8 JUnit `58/58` 通过 + **Codex D-Android R9 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **K-03**：Android Quick Drop 后台化：修复 `ShareReceiverActivity.onDestroy()` 误删传输中暂存文件隐患，转交前台服务持久队列 + 真实字节流进度 + 账号权威串行清理与单调流式防重入（**Codex D-Android R9 `VERDICT: PASS`**）
- [x] **K-04**：Android 通用剪贴板：电脑 → 手机由常驻前台 `VpnService` 直接自动写入系统剪贴板（无感同步）；手机 → 电脑支持切回前台同步 + 系统分享菜单 + 快捷设置磁贴（**Codex D-Android R9 `VERDICT: PASS`**）
- [x] **K-05**：Android `VpnService.protect()` 防环路校验 + `MediaCodec` 硬件远控（旋转/切后台/分辨率变更恢复与软件回退，58/58 JUnit + **Codex D-Android R9 `VERDICT: PASS`** + 实机 Gradle `assembleRelease` 16 KB 对齐 v3 签名 `MeshHarbor-8.0.0-Android-arm64.apk` 构建通过）
- [x] **K-06**：iPhone / iOS（`mobile/ios`）SwiftUI 视图（`Dashboard`/`Devices`/`Proxies`/`InviteSheet`/`MeshHarborShare`）与 `project.yml`（`SWIFT_VERSION: "5.0"`、`MARKETING_VERSION: "8.0.0"`）全量对齐 `8.0.0`，保留原有 `OnDemandRulesView`（全 38 个 Swift 文件静态/可见性审计 + **Codex D-iOS R6 0 P0 / 0 P1 `VERDICT: PASS`**）
- [x] **K-07**：iPhone 通用剪贴板：`MeshHarborTunnel` VPN 扩展在 App Group 共享内存实时热缓存（`< 4 KiB` sidecar + 1.5 MiB 预解析拦截 + 全锁闭 POSIX `flock`）最新剪贴板，切进 App 零弹窗校验 `accountID` + `authSessionNonce` 自动写入 `UIPasteboard.general` + 官方 `PasteButton` + `MeshHarborShare` + iOS 快捷指令动作（**Codex D-iOS R6 `VERDICT: PASS`**）
- [x] **K-08**：iOS `MeshHarborTunnel` 严格零 `rc-webrtc`/UIKit/SwiftUI 链接（防 `< 50 MiB` Jetsam 强杀，含零常驻内存完整磁盘回滚 + `autoreleasepool` + `rollbackLock`）、宿主输入恒为 `false`、ReplayKit 租约过期自愈 + 主 App 与隧道绝不抢占 `role=agent` WS（**Codex D-iOS R6 `VERDICT: PASS`**）
- [x] **K-09**：移动端全量 Rust（`188/188`）/ Gradle `testDebugUnitTest` + `assembleRelease` 16 KB 对齐 v3 签名 APK / macbook XcodeGen + `xcodebuild`（`iphonesimulator` + `iphoneos` Release 双目标 `BUILD SUCCEEDED` + `MeshHarborTunnel` 零 WebRTC 校验）全部通过 + **Codex 审查 D 三线全票 `VERDICT: PASS`**

---

### L. 全仓集成、Codex 全套终审、多平台编译打包与 6 端真机实测验收
- [x] **L-01**：全仓 `Cargo.lock` 统一对齐（仅新增 2 个内部 MPL-2.0 crate，0 新增外部依赖）+ 全 workspace `--locked --offline` Rust 测试全绿 + `fr134_path_guard` & `fr135_proxy_guard` 0 违规（`L01_RUST_FULL_GATE_PASS=1`）
- [x] **L-02**：前端全部 **210/210 个 Vitest 套件（2,905/2,905 用例）** 100% 绿灯 + `vue-tsc` 0 错误 + 3 目标 Vite 构建（`126` 文件，桌面端 0 超管泄漏，`L02_UI_FULL_GATE_PASS=1`）
- [x] **L-03**：全模块 Codex 审查全部拿到 **`VERDICT: PASS`（0 P0 / 0 P1）**：Phase 0 + 审查 A R8（Desktop/UI）+ 审查 B-1 R9 & B-2 R8（Daemon/Server/超管含 Guest 主权）+ 审查 C-1a R9 / C-1b R4 / C-2 R4（Viewer/QUIC/FEC/RouterLAN/WoL/CLI）+ 审查 D 三线（MobileCore R8 / Android R9 / iOS R6）+ Wave-SOTA-1 R3 + SOTA-Game R6 + Wave-SOTA-2 R7
- [x] **L-04**：发版前卫生总检（全仓统一 `8.0.0`、零 `.bak`/`.orig`、零面向用户 `v1`/`v2`、双 MSI `ViewerExe` + 路由器防误删 ShellCrash 守卫）+ **Codex 审查 E R4（全仓终审 `VERDICT: PASS`）** + fast-forward 推送 `origin/master`
- [x] **L-05**：Linux 全架构（`siat63` 离线构建 `x86_64` & `aarch64` + OpenWrt 精简 `aarch64` `14.0 MiB` 含看门狗 + `meshharbor-api` + `derp-relay` + 前端产物 + 全 10 项 GPG 签名验签 `C1C8755E...A46` 通过）
- [x] **L-06**：Windows `x64` 编译（含 `meshharbor-viewer.exe`）+ `perUser` & `perMachine` 双 MSI（WiX `light.exe` 0 ICE + 双开始菜单快捷方式，`route_b_bridge::` `8/8` 通过，`meshharbord`/`mh`/`meshharbor-viewer` 均 `8.0.0`）
- [x] **L-07**：macOS `arm64` 编译（`macbook`，`CARGO_PROFILE_RELEASE_STRIP=none` + `LC_SYMTAB.stroff % 8 == 0` 门禁 4/4 通过 + 含 `meshharbor-viewer` + Developer ID 签名 + Apple Notary `c9f8188f` `status: Accepted` + Gatekeeper 验收通过）
- [x] **L-08**：Android `arm64-v8a` 16 KB 对齐 v3 签名 APK（`MeshHarbor-8.0.0-Android-arm64.apk`，`25 MiB`）+ iOS 双架构静态库（零 WebRTC 校验）& Xcode 27 `iphonesimulator` + `iphoneos` Release `BUILD SUCCEEDED`
- [x] **L-09**：`isvoro-hk` 原子发布（已完成 `0600` 数据库 `pg_dump` 备份 `126 MiB`，上线 `meshharbor-candidate:8.0.0-013e9b345` + `agent-v8.0.0` + PersonalWeb 下载站三方 SHA-256 校验一致，7/7 公网端点 HTTP 200，保留 `7.26.0` 回滚包直至真机全过）
- [x] **L-10 [真机]**：**PersonalWeb (`:57006`) 超管实机验收** — `:57006` HTTPS 正常、`MESHHARBOR__AUTH__TRUSTED_PLATFORM_PROXY_SECRET` 严格 fail-closed 拦截无鉴权/公网伪造请求（HTTP 401）、8.0.0 全部数据库迁移落位（117 表，含 `unified_alert_*` / `managed_forwards` / `device_share_grants` / `vpn_subscriptions`）、6/6 真人账号唯一订阅活跃
- [x] **L-11 [真机]**：**浏览器 `:443` 个人账号实机验收** — 公网 `:443` 伪造超管头严格 401 拒绝、`assets/index-DKV3QMKt.js`（652 KB）+ `manifest.webmanifest` + `sw.js`（严格仅缓存静态资源，永不缓存 `/api/*`、`/ws`、剪贴板、快传、订阅、SSH）均为 HTTP 200，`Content-Security-Policy` 正确下发 `frame-src 'self'`
- [x] **L-12 [真机]**：**macOS (`macbook`，全程未重启！)** — Apple 公证 `.pkg` 热装（`INSTALL_EXIT=0`、`codesign --verify --deep --strict` 通过），`meshharbord 8.0.0` / `mh 8.0.0` / `MeshHarbor.app 8.0.0` / `meshharbor-viewer 8.0.0`（`--ipc-stdin`）就位；Mihomo `127.0.0.1:7890` 实测 `204`（`dns=0.086ms`、PID 不变）；`mh clip status`、`mh vpn app-rules`、`mh vpn game-boost`、`mh forward list` 均实机通过
- [x] **L-13 [真机]**：**Windows (`Algorithm` `perUser` + `perMachine` & `surface` `perMachine`)** — 双 MSI 均 `MSI_EXIT=0`，`%APPDATA%` 与 `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\MeshHarbor\MeshHarbor.lnk` 开始菜单快捷方式均实机落盘、`meshharbor-viewer.exe 8.0.0` 同目录就位、`Algorithm`（`asus-win` 托盘内存 `36.6 MiB`）与 `surface` 均在线 `8.0.0`，`mh clip`/`game-boost`/`forward`/`wol` 全通
- [x] **L-14 [真机]**：**Linux 服务器 (`siat63` / `isvoro-hk` / `po0-gz`)** — 三机全部升级 `8.0.0` 在线、`siat63` 鉴权 Local HTTP API（`:19091`）+ 2× RTX 5880 Ada GPU 采样 + `mh clip`/`forward`/`game-boost`/`wol`/`drop`/`menu` 全通（已确认移除 `mh doctor`）、全 6 个真人账号 Clash Verge 订阅 `6/6` HTTP 200 实测全通
- [ ] **L-15 [真机]**：**OpenWrt 路由器 (`home-router` 已 100% 实机通过；`XiaoQiang` 待跨账号升级)** — `home-router` 已安全升级 `8.0.0`（`CrashCore` PID `3978` 丝毫未动、`rollback-watchdog.sh` 运行中、`/tmp` 内存 Mihomo `rev 72` 就绪、`:19090` HTTP 200、`mh router shellcrash-preview` 只读解析 17 条规则与 `🐟 漏网之鱼`、`lan-policy` 实机通过）；`XiaoQiang` 归属 `mushroom@itachi.fans` 个人空间（当前 `7.26.0` 在线），待在 PersonalWeb `:57006` 超管页一键升级并复核
- [ ] **L-16 [真机]**：**Android 真机（本机 Windows `Algorithm` USB 连接的 OnePlus 8T `ecda1d4f`）** — 16 KB 对齐 v3 签名 `MeshHarbor-8.0.0-Android-arm64.apk`（`25 MiB`）已推送到机内，安装时触发 ColorOS 屏幕确认弹窗（`com.oplus.appdetail/.model.guide.ui.InstallGuideActivity`）；按安全红线不绕过系统弹窗，待你在手机屏幕轻点「允许/继续安装」后即刻完成启动与功能实机验收
- [ ] **L-17 [真机]**：**iPhone / iOS 真机** — 显式标记 **`DEFERRED`**；双架构 Rust 静态库（`MeshHarborTunnel` 零 WebRTC 校验通过）与 Xcode 27 模拟器+真机 Release `** BUILD SUCCEEDED **` 全部就绪，等你通知连真机即刻实测
- [x] **L-18 [8.1.0 全链路真机深测缺陷根治与全平台重发布]**：针对 `8.0.0` 全模块真机深度探测发现的 **10 项真实运行时缺陷**完成根因修复（commit `3e8ec6f9c`..`cbfb397e2`，经 Ubuntu Codex `gpt-6.3-astra` 抗循环对抗审阅 R2 `VERDICT: PASS`），按零补丁号策略升级至 **`8.1.0`**（`versionCode=80100`），完成全平台重编、Apple Notary 公证（`2c9d932c-641c-459d-9160-2e710e80c942` Accepted + Gatekeeper 通过）、GPG 全 10 项签名验签、`isvoro-hk` 服务端（`meshharbor-candidate:8.1.0-c1209cb3b`，升级前已留存 `0600` `pg_dump` `128 MiB`）与 PersonalWeb 下载站原子发布（已淘汰 `7.26.0`/`8.0.0` 旧下载包，保留 `agent-v8.0.0` 一级回滚），并完成全主机实机复测与临时目录清理（`~/.agent-work/keep/meshharbor/8.1.0/MeshHarbor-8.1.0-Android-arm64.apk` 已永久留档）：
  1. **通用剪贴板跨端实时同步 & Quick Drop `--text` 401 根治**：`account_relay.rs` 改用规范 `admission::require_user`，实机验证 `isvoro-hk` 推送 `e2e-810-sync-*` 落库 `account_clipboard_items` 并实时送达 `po0-gz`、`Algorithm`、`surface`、`MacBook-Pro.local`（5 端全通）；`mh drop po0-gz --text` 返回 `status: completed`。
  2. **SOTA Game Boost 实机 UDP Echo 探测根治**：将 `GameRelayServer`（`MHGP`/`MHGS1`/`MHG1`）接入 `ActiveIngressServers`（默认 UDP `43650`，上报 `mhgame1` 且与日常 VPN `smart_route` 隔离）、修复 STUN 默认顺序与 `mh vpn game-boost probe`；`po0-gz` 已实测监听 `0.0.0.0:43650` 并上报 `81.71.126.162:43650`，Windows `Algorithm`（`ok=true`、`rtt=31.7ms`、`jitter=0.2ms`、`loss=0.0%`、STUN `NAT-C Port-Restricted`、`dscp_ef=true`、`standalone_without_vpn=true`）与 `macbook`（`rtt=31.8ms`、`jitter=6.4ms`、`loss=0.0%`、日常 VPN `:7890` HTTP `204` 不受影响）均实机跑通。
  3. **Quick Drop 桌面用户目录根治**：Windows `SYSTEM` 服务（`Algorithm`/`surface`）实测 `C:\Users\jesus\Downloads\MeshHarbor`，macOS root LaunchDaemon（`macbook` `/dev/console` + `getpwuid_r`）实测 `/Users/jingkunzhang/Downloads/MeshHarbor`，彻底消除落入 `systemprofile`/`/var/root` 问题。
  4. **macOS root `CFPasteboard` 报错风暴 & 无头 Linux 5s 轮询刷屏根治**：`macbook` root `meshharbord` 3,548 条 `CFPasteboardCreate` 报错清零；`isvoro-hk`/`po0-gz` 启动时干净跳过无头 OS 监听（保留 CLI/HTTP 中继）。
  5. **无头 Linux `mh clip pull` 503 根治**：新增 `/api/local/clipboard/item/{id}` 与 `--stdout`/503 自动回退，`po0-gz` 实测 `mh clip pull --stdout` 与裸 `mh clip pull` 均精准输出原文。
  6. **私密内网端口转发静默 `active: false` 诊断根治**：`Algorithm -> isvoro-hk:80` 立即显式回报 `business_isolation: the two devices are not in one business zone`，同域 `Algorithm -> surface:80` 立即回报 `active [quic-v1]`。
  7. **`siat63` 命名 profile LocalAPI 发现根治**：升级 `8.1.0` 后无环境变量直跑 `mh clip status`/`history` 与 `mh forward list` 全部成功命中 `~/.config/meshharbor/siat-63/local-http-api.json`。
  8. **Windows MSI 原地升级双 `meshharbor-desktop.exe` 残留根治**：实机排查发现 Windows Installer 会将运行中的旧进程映像迁至 `C:\Config.Msi\*.rbf` 导致校验失配，`singleton.rs` 补齐 ToolHelp32 进程名 + `Config.Msi\*.rbf` 同会话接管后，`surface` 与 `Algorithm` 实测均在 ~275ms 内合作退场全部旧进程，仅留单个 `8.1.0` 托盘进程且开始菜单 `.lnk` 完好。
  9. **桌面端日志噪声根治**：`macbook` `NOT_ALLOWED config_entries` 归零（0 条）；`Algorithm` `8.1.0` 连续运行零 60s `INFO desktop session derived` 刷屏。
  10. **实时 `:443` Playwright 全路由 + 分享粒度 RBAC 与 `< 5s` 吊销 + OpenWrt `home-router` 复测**：无头 Chromium 跑通全部 11 侧栏路由与子页签（`0` page errors、`0` raw i18n、PWA `390x390` 无溢出、超管边界 100% 隔离）、`device-shares` 权限粒度与吊销 **0.133s** 返回 `403`；`home-router` 已升级 `8.1.0` 且全部 10 项 LocalAPI/只读 ShellCrash 预览/电源确认守卫通过，`CrashCore` PID `3978` 丝毫未动；`siat45` 已验证从 `agent-v8.1.0` 源自动升级至 `8.1.0`。
  - **剩余明确挂起项**：`L-15(XiaoQiang)` 归属他人账号待超管页升级；`L-16(OnePlus 8T)` `8.1.0` APK 已发布至 PersonalWeb 与 `~/.agent-work/keep/meshharbor/8.1.0/`，受 ColorOS 系统安装弹窗安全红线约束待你在手机轻点确认；`L-17(iPhone)` 按你的要求保持 `DEFERRED`；另观察到真人账号 `meteor@itachi.fans` 当前尚无个人 tenant 行（非 `8.1.0` 回归）。

---

## 8. 给你的 Review 重点核对清单

你可以再过一遍这份最终版规划书，确认以下 4 项是否完全满意：
1. **桌面端 & 个人网页 10 项精简导航**：`概览` → `智能 VPN & 游戏加速` → `设备管理` → `分享与邀请` → `端口与服务` → `剪贴板与快传` → `GPU 服务器` → `组网拓扑` → `监控与告警` → `设置`，结构是否顺手？
2. **超管三轴 vs 个人双轴**：PersonalWeb `:57006` 严格按「账号 × 设备 × 功能」管理全部设备（含剪贴板/快传/分享/端口映射/WoL）；个人账号严格按「设备/设备类别 × 功能」仅看自己设备。
3. **游戏加速 + 路由器全面接管 ShellCrash 能力 + WoL 唤醒 + QUIC 远控媒体**：全部一步到位合入 `8.0.0`，不拆 `8.1`。
4. 还有没有其他遗漏或需要调整的小细节？没有的话我就全速按这份最终定稿推进交付！
