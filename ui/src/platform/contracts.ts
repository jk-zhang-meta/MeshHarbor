// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Frozen Route-B PlatformAdapter contracts for MeshHarbor 8.0.0.
 *
 * Shared by Browser (:443 personal-web, :57006 workspace-web) and Tauri v2 Desktop
 * (`desktop` target). Keeps ZERO generic HTTP passthrough and ZERO JWTs in WebView JS.
 */

export type BuildTarget = 'personal-web' | 'workspace-web' | 'desktop'
export type RuntimeKind = 'browser' | 'desktop'

// ── 5 Independent Offline-First Desktop State Axes ─────────────────────────

export type LocalDaemonAxis = 'disconnected' | 'connecting' | 'ready' | 'standby' | 'error'
export type VpnEngineAxis = 'stopped' | 'starting' | 'proxy' | 'tun' | 'router_mix' | 'degraded'
export type CloudSessionAxis =
  | 'signed_out'
  | 'signing_in'
  | 'signed_in'
  | 'reauth_required'
  | 'offline_cached'
export type ControlPlaneAxis = 'offline' | 'connecting' | 'connected'
export type HarborFabricAxis = 'inactive' | 'direct' | 'relay' | 'degraded'

export interface PlatformAxesSnapshot {
  localDaemon: LocalDaemonAxis
  vpnEngine: VpnEngineAxis
  cloudSession: CloudSessionAxis
  controlPlane: ControlPlaneAxis
  harborFabric: HarborFabricAxis
}

// ── Lifecycle Leases (Delayed WebView Eviction Guard) ──────────────────────

export type LifecycleLeaseKind =
  | 'native_dialog'
  | 'editor_dirty'
  | 'editor_saving'
  | 'export_active'
  | 'login_interactive'
  | 'account_transition'
  | 'first_run_interactive'
  | 'consent_fallback'
  | 'vpn_draft_dirty'
  | 'settings_draft_dirty'
  | 'ssh_session_active'
  | 'quick_drop_active'
  | 'native_viewer_active'
  | 'pending_dialog'

export interface WindowIntentDelivery {
  instance_id: number
  state_revision: number
  route: string | null
  actions: Array<{ kind: string; [key: string]: unknown }>
}

// ── 1.2 VPN App-Level Process Split Tunneling (M12) ────────────────────────

export interface VpnAppRule {
  id: string
  process_name: string
  display_name: string
  action: string
  enabled: boolean
}

export interface VpnAppRulesResponse {
  rules: VpnAppRule[]
}

export type VpnGameRegion = 'auto' | 'hk' | 'jp' | 'sg' | 'us_west' | 'eu'
export type VpnGameNatType = 'full_cone' | 'restricted' | 'port_restricted' | 'symmetric' | 'unknown'
export type VpnGameEntryMode = 'auto' | 'manual'
export type VpnGameEngineMode = 'pure_rust_native' | 'coexist_with_mihomo' | 'stopped' | 'unavailable'
export type VpnGameNatBehavior =
  | 'direct_open'
  | 'endpoint_independent'
  | 'address_dependent'
  | 'address_and_port_dependent'
  | 'unknown'

export interface VpnGamePreset {
  id: string
  name: string
  processes: string[]
  bypass_domains: string[]
}

export type VpnGameFecPolicy =
  | 'adaptive'
  | 'rs_parity'
  | 'xor_parity'
  | 'dual_path_race'
  | 'staggered_burst'
  | 'off'

export type VpnGameFecModeKind =
  | 'off'
  | 'adaptive'
  | 'dual_duplicate'
  | 'dual_path_race'
  | 'xor_parity'
  | 'rs_parity'
  | 'staggered_burst'

export interface VpnGameFecMode {
  mode: VpnGameFecModeKind
  group_size?: number
  k?: number
  r?: number
  stagger_ms?: number
}

export interface VpnGameNodeOption {
  id: string
  name: string
  region?: string
  rtt_ms?: number | null
  jitter_ms?: number | null
  loss_pct?: number | null
  score?: number | null
  online?: boolean
  carrier_group?: string | null
  udp_endpoint?: string | null
}

export interface VpnGameTelemetry {
  engine_mode?: VpnGameEngineMode | string | null
  standalone_without_vpn?: boolean
  vpn_running?: boolean
  active_primary_entry?: string | null
  active_backup_entry?: string | null
  active_exit_node?: string | null
  match_exit_pinned?: boolean
  fec_mode_active?: string | null
  rtt_ms: number | null
  jitter_ms: number | null
  loss_pct: number | null
  raw_loss_pct?: number | null
  effective_loss_pct?: number | null
  fec_recovered_packets?: number | null
  fec_recovery_rate_pct?: number | null
  game_score?: number | null
  nat_type: VpnGameNatType
  nat_mapping?: VpnGameNatBehavior | string | null
  nat_filtering?: VpnGameNatBehavior | string | null
  nat_label?: string | null
  bulk_cdn_bypassed_packets?: number | null
  local_udp_endpoint?: string | null
  socks5_endpoint?: string | null
  native_game_tproxy_port?: number | null
  dscp_ef_applied?: boolean
  probed_at_ms?: number | null
  direct_rtt_ms: number | null
}

export interface VpnGameBoostConfig {
  enabled: boolean
  standalone_without_vpn?: boolean
  active_preset_id: string
  region: VpnGameRegion
  target_proxy?: string | null
  entry_mode?: VpnGameEntryMode
  primary_entry_id?: string | null
  backup_entry_id?: string | null
  dual_path_enabled?: boolean
  exit_region?: VpnGameRegion
  exit_node_id?: string | null
  pin_during_match?: boolean
  fec_policy?: VpnGameFecPolicy
  rs_k?: number
  rs_r?: number
  xor_k?: number
  stagger_ms?: number
  udp_passthrough: boolean
  bypass_fake_ip: boolean
  fec_mode?: VpnGameFecMode | null
  custom_processes: string[]
  custom_cidrs: string[]
  presets: VpnGamePreset[]
  native_game_tproxy_port?: number | null
  udp_probe_target?: string | null
  stun_server?: string | null
  engine_mode?: VpnGameEngineMode | string | null
  available_entries?: VpnGameNodeOption[]
  available_exits?: VpnGameNodeOption[]
  telemetry?: VpnGameTelemetry | null
}

export interface VpnGameProbeRequest {
  udp_target?: string | null
  direct_udp_target?: string | null
  stun_server?: string | null
  probe_count?: number
  timeout_ms?: number
  skip_default_stun?: boolean
}

export interface VpnGameProbeResponse {
  ok: boolean
  udp_echo_measured?: boolean
  stun_measured?: boolean
  udp_target_used?: string | null
  stun_server_used?: string | null
  notes?: string[]
  telemetry: VpnGameTelemetry
  config?: VpnGameBoostConfig | null
}

export interface DetectedLocalGame {
  id: string
  preset_id?: string | null
  name: string
  source: 'steam' | 'epic' | 'riot' | 'registry' | 'custom'
  steam_app_id?: string | null
  install_dir?: string | null
  processes: string[]
  /** Local Steam appcache/librarycache data URL (`data:image/...`, <= 256 KiB); never external URL. */
  cover_data_url?: string | null
}

export interface GameLibraryScanResponse {
  supported: boolean
  os: 'windows' | 'macos' | 'linux'
  games: DetectedLocalGame[]
}

export interface PickedGameExecutable {
  cancelled: boolean
  process_name?: string | null
  display_name?: string | null
}

// ── M4 Router LAN Per-MAC/IP Policy & ShellCrash Read-Only Preview ─────────

export type LanDeviceKind =
  | 'phone'
  | 'tv'
  | 'ps5'
  | 'switch'
  | 'xbox'
  | 'steam_deck'
  | 'pc'
  | 'iot'
  | 'other'

export type LanPolicyAction =
  | { type: 'proxy' }
  | { type: 'direct' }
  | { type: 'group'; name: string }
  | { type: 'game_nat_a'; region: string; target_proxy?: string | null }

/** Wire contract matching Rust `meshharbor_vpn_core::router_lan_policy::LanClientRule`. */
export interface LanClientRule {
  mac: string
  ip?: string | null
  label: string
  kind: LanDeviceKind
  action: LanPolicyAction
  enabled: boolean
}

export interface RouterLanPolicyResponse {
  rules: LanClientRule[]
  default_proxy_group?: string
  full_cone_supported: boolean
  nat_cone_mode: 'persistent_snat_fallback' | 'full_cone' | 'fullcone' | 'none' | string
  active_rule_count: number
  mihomo_rules?: string[]
  compiled_rules?: string[]
  nftables_fw4_snippet?: string | null
  fw4_snippet?: string | null
  warnings?: string[]
}

export interface ShellCrashMigrationPreview {
  detected?: boolean
  read_only?: boolean
  source_paths?: string[]
  tls_fallback_enabled?: boolean
  tls_fallback_profiles?: string[]
  rule_count?: number
  group_count?: number
  warnings?: string[]
  suggested_rules?: LanClientRule[]
  summary?: string | null
  [key: string]: unknown
}

// ── M16 Wake-on-LAN & Safe Power Control ───────────────────────────────────

export type DevicePowerAction = 'lock' | 'sleep' | 'reboot'

export interface WolSendResponse {
  ok: boolean
  relay_agent_id?: string | null
  relay_name?: string | null
  mac?: string | null
  broadcast_ip?: string | null
  error?: string | null
}

export interface PowerCommandResponse {
  ok: boolean
  action?: string
  error?: string | null
}

export const DEFAULT_GAME_BOOST_PRESETS: readonly VpnGamePreset[] = [
  { id: 'cs2', name: 'Counter-Strike 2', processes: ['cs2.exe', 'cs2'], bypass_domains: ['steampowered.com', 'steamserver.net'] },
  { id: 'valorant', name: 'Valorant', processes: ['VALORANT-Win64-Shipping.exe', 'VALORANT.exe'], bypass_domains: ['riotgames.com', 'pvp.net'] },
  { id: 'apex', name: 'Apex Legends', processes: ['r5apex.exe', 'r5apex_dx12.exe'], bypass_domains: ['ea.com', 'respawn.com'] },
  { id: 'pubg', name: 'PUBG: Battlegrounds', processes: ['TslGame.exe'], bypass_domains: ['pubg.com', 'krafton.com'] },
  { id: 'delta_force', name: 'Delta Force', processes: ['DeltaForceClient-Win64-Shipping.exe', 'DFM.exe'], bypass_domains: ['playdeltaforce.com'] },
  { id: 'cod', name: 'Call of Duty', processes: ['cod.exe', 'ModernWarfare.exe', 'BlackOps6.exe'], bypass_domains: ['callofduty.com', 'activision.com', 'battle.net'] },
  { id: 'overwatch', name: 'Overwatch 2', processes: ['Overwatch.exe'], bypass_domains: ['battle.net', 'blizzard.com'] },
  { id: 'tarkov', name: 'Escape from Tarkov', processes: ['EscapeFromTarkov.exe', 'BsgLauncher.exe'], bypass_domains: ['escapefromtarkov.com'] },
  { id: 'r6s', name: 'Rainbow Six Siege', processes: ['RainbowSix.exe', 'RainbowSix_BE.exe', 'RainbowSix_Vulkan.exe'], bypass_domains: ['ubisoft.com', 'ubi.com'] },
  { id: 'lol', name: 'League of Legends', processes: ['League of Legends.exe', 'LeagueClientUx.exe'], bypass_domains: ['riotgames.com', 'leagueoflegends.com'] },
  { id: 'dota2', name: 'Dota 2', processes: ['dota2.exe', 'dota2'], bypass_domains: ['steampowered.com', 'dota2.com'] },
  { id: 'naraka', name: 'Naraka: Bladepoint', processes: ['NarakaBladepoint.exe'], bypass_domains: ['narakathegame.com'] },
  { id: 'marvel_rivals', name: 'Marvel Rivals', processes: ['Marvel-Win64-Shipping.exe', 'MarvelRivals_Launcher.exe'], bypass_domains: ['marvelrivals.com'] },
  { id: 'mhwilds', name: 'Monster Hunter Wilds', processes: ['MonsterHunterWilds.exe'], bypass_domains: ['capcom.com'] },
  { id: 'helldivers2', name: 'Helldivers 2', processes: ['helldivers2.exe'], bypass_domains: ['playstation.com', 'steampowered.com'] },
  { id: 'poe2', name: 'Path of Exile 2', processes: ['PathOfExileSteam.exe', 'PathOfExile.exe', 'PathOfExile_x64.exe'], bypass_domains: ['pathofexile.com'] },
  { id: 'gta_online', name: 'GTA Online', processes: ['GTA5.exe', 'GTA5_Enhanced.exe', 'PlayGTAV.exe'], bypass_domains: ['rockstargames.com'] },
  { id: 'minecraft', name: 'Minecraft', processes: ['javaw.exe', 'Minecraft.Windows.exe'], bypass_domains: ['minecraft.net', 'mojang.com'] },
  { id: 'steam', name: 'Steam', processes: ['steam.exe', 'steam_osx', 'steamwebhelper.exe'], bypass_domains: ['steampowered.com', 'steamcommunity.com', 'steamcontent.com'] },
  { id: 'epic', name: 'Epic Games', processes: ['EpicGamesLauncher.exe'], bypass_domains: ['epicgames.com', 'unrealengine.com'] },
  { id: 'battlenet', name: 'Battle.net', processes: ['Battle.net.exe', 'Agent.exe'], bypass_domains: ['battle.net', 'blizzard.com'] },
  { id: 'discord', name: 'Discord Voice', processes: ['Discord.exe', 'Discord'], bypass_domains: ['discord.gg', 'discord.media', 'discord.com'] },
  { id: 'custom', name: 'Custom Game', processes: [], bypass_domains: [] },
] as const

// ── 1.4 Cross-Platform Quick Drop (M9 + 8.6.0 Cross-Account "隔空传书") ────

export type CrossAccountDropPolicy = 'none' | 'shared_contacts' | 'anyone_with_confirm'

export interface QuickDropRecipientDevice {
  device_id: string
  display_name: string
  os_kind: string
  online: boolean
}

export interface QuickDropResolveRecipientResponse {
  recipient_user_id: string
  recipient_label: string
  devices: QuickDropRecipientDevice[]
}

export interface QuickDropAccountSettings {
  accept_cross_account_from: CrossAccountDropPolicy
}

export interface QuickDropPendingRequest {
  transfer_id: string
  sender_device_id: string
  sender_device_name: string
  target_device_id?: string | null
  sender_email?: string | null
  sender_label?: string | null
  cross_account?: boolean
  superadmin_auto_accept?: boolean
  is_shared_device: boolean
  kind: 'text' | 'file'
  file_name?: string | null
  text_preview?: string | null
  bytes_total: number
  status?: QuickDropSendResponse['status']
  created_at_ms: number
}

export interface QuickDropConfig {
  download_dir: string
  auto_accept_own_devices: boolean
  accept_cross_account_from?: CrossAccountDropPolicy
  max_file_bytes: number
  pending_requests: QuickDropPendingRequest[]
}

export interface QuickDropSendRequest {
  target_device_id: string
  kind: 'text' | 'file'
  text?: string
  text_preview?: string
  file?: File
  file_path?: string
  file_name?: string
  bytes_total?: number
  sha256?: string
  inline_content_b64?: string
}

export interface QuickDropSendResponse {
  transfer_id: string
  status: 'queued' | 'sending' | 'awaiting_accept' | 'completed' | 'failed' | 'rejected' | 'cancelled'
  bytes_total: number
  bytes_sent?: number
  ok?: boolean
  requires_receiver_consent?: boolean
  cross_account?: boolean
  superadmin_auto_accept?: boolean
  target_online?: boolean
  error?: string | null
}

// ── 1.5 Universal Encrypted Clipboard Sync (MeshHarbor 9.1.0 Apple-Style) ───

export const DEFAULT_CLIPBOARD_MAX_BYTES = 20 * 1024 * 1024
export const DEFAULT_CLIPBOARD_AUTO_FETCH_MAX_BYTES = 20 * 1024 * 1024
export const DEFAULT_CLIPBOARD_FILES_MAX_BYTES = 512 * 1024 * 1024
export const DEFAULT_CLIPBOARD_EXCLUDED_APPS = [] as const

export type ClipboardItemKind = 'text' | 'image_png' | 'files'
export type ClipboardFetchState = 'ready' | 'available' | 'fetching' | 'failed'
export type ClipboardTransport = 'p2p' | 'relay' | 'inline' | 'local'

export interface ClipboardFileDescriptor {
  name: string
  size_bytes: number
  sha256: string
  mime?: string | null
  relative_path?: string | null
}

export interface ClipboardTransferSource {
  source_overlay_addr?: string | null
  fetch_token?: string | null
  expires_at_ms?: number | null
  relay_blob_id?: string | null
}

export interface ClipboardConfig {
  /** Single Apple-Universal-Clipboard style master toggle (default true on desktop). */
  enabled: boolean
  max_bytes: number
  auto_fetch_max_bytes?: number
  ignore_concealed: boolean
  excluded_apps: string[]
}

export interface ClipboardHistoryItem {
  id: string
  source_device_id: string
  source_device_name: string
  kind: ClipboardItemKind
  preview: string
  content_b64?: string | null
  thumbnail_b64?: string | null
  image_mime?: string | null
  size_bytes: number
  sha256: string
  created_at_ms: number
  files?: ClipboardFileDescriptor[]
  transfer_source?: ClipboardTransferSource | null
  fetch_state?: ClipboardFetchState | null
  transport?: ClipboardTransport | null
  local_paths?: string[]
}

export interface ClipboardHistoryResponse {
  items: ClipboardHistoryItem[]
}

export interface ClipboardPickedFile {
  path: string
  name: string
  size: number
}

export interface ClipboardPushRequest {
  kind: ClipboardItemKind
  content_b64?: string
  image_mime?: string
  file_paths?: string[]
  files?: ClipboardFileDescriptor[]
  inline_files_b64?: string[]
  expected_account_epoch?: number
  expected_auth_epoch?: number
  expected_principal_id?: string | null
}

// ── 1.6 Private Mesh Port Forward & Service Bookmarks (M11) ────────────────

export interface PortForwardItem {
  id: string
  name: string
  target_device_id: string
  target_device_name: string
  remote_host: string
  remote_port: number
  local_port: number
  active: boolean
  open_url: string
}

export interface PortForwardCreateRequest {
  name: string
  target_device_id: string
  remote_host: string
  remote_port: number
  local_port: number
}

// ── 1.7 Typed Revisioned DeviceVPNService Envelope ─────────────────────────

export type DeviceVpnOperation =
  | 'start'
  | 'stop'
  | 'set_mode'
  | 'set_route_mode'
  | 'select_proxy'
  | 'switch_template'
  | 'sync_core'
  | 'update_geodata'
  | 'flush_fake_ip'
  | 'set_app_rules'
  | 'set_game_boost'

export interface DeviceVpnCommandEnvelope {
  command_id: string
  device_id: string
  actor_id?: string
  operation: DeviceVpnOperation
  expected_revision: number
  revision_epoch: number
  expires_at_ms: number
  payload: Record<string, unknown>
}

export interface DeviceVpnCommandResponse {
  ok: boolean
  revision: number
  revision_epoch: number
  conflict: boolean
  error?: string | null
  snapshot: Record<string, unknown>
}

// ── 2. Central Server Contracts (Snippets, Tags, Batch Upgrade, Alerts) ────

export interface OpsSnippet {
  id: string
  name: string
  command: string
  read_only: boolean
  tags: string[]
}

export type AlertRuleKind =
  | 'device_offline'
  | 'disk_usage_high'
  | 'vpn_all_timeout'
  | 'gpu_idle'
  | 'gpu_temp_high'
  | 'gpu_vram_high'

export interface AlertRule {
  id: string
  name: string
  kind: AlertRuleKind
  enabled: boolean
  threshold?: number | null
  cooldown_secs: number
  device_tags?: string[]
  channel_ids?: string[]
  created_at?: string
  updated_at?: string
}

export interface AlertEvent {
  id: string
  rule_id: string
  rule_name?: string
  kind: AlertRuleKind
  device_id?: string | null
  device_name?: string | null
  severity: 'info' | 'warning' | 'critical'
  message: string
  triggered_at_ms: number
  resolved_at_ms?: number | null
}

// ── 3. Native Viewer Process Launch Contract (M8) ──────────────────────────

export interface NativeViewerLaunchRequest {
  tenant_id: string
  agent_id: string
  agent_name: string
  share_grant_id?: string | null
  permissions?: string
  audio_enabled?: boolean
  initial_resolution?: {
    mode: 'fit' | 'original' | 'custom'
    max_w: number
    max_h: number
  }
  escape_hotkey?: string
}

export type NativeViewerEvent =
  | {
      event: 'state'
      session_key?: string
      launch_gen?: number
      state: 'connecting' | 'consent_pending' | 'connected' | 'reconnecting' | 'closed'
      detail?: string
    }
  | {
      event: 'stats'
      session_key?: string
      launch_gen?: number
      codec: string
      decoder: 'videotoolbox' | 'd3d11va' | 'vaapi' | 'ffmpeg_sw' | string
      fps: number
      rtt_ms: number
      width: number
      height: number
      yuvj_normalized: boolean
    }
  | { event: 'error'; session_key?: string; launch_gen?: number; code: string; message: string }

// ── Local VPN Snapshot & Subscriptions ─────────────────────────────────────

export interface LocalVpnProxyNode {
  name: string
  type?: string
  alive?: boolean
  delay_ms?: number | null
  region?: string | null
  exit_ip?: string | null
  multiplier?: string | null
  protocol?: string | null
}

export interface LocalVpnProxyGroup {
  name: string
  type: 'Selector' | 'URLTest' | 'Fallback' | 'LoadBalance' | string
  now: string
  all: string[]
  editable?: boolean
  exit_ip?: string | null
  exit_region?: string | null
}

export interface LocalVpnConnectionRow {
  id: string
  host: string
  dst_ip?: string
  dst_port?: string | number
  network: string
  rule: string
  chains: string[]
  process?: string
  upload: number
  download: number
  start?: string
}

export interface LocalVpnLogRow {
  id: number
  ts_ms: number
  level: 'debug' | 'info' | 'warning' | 'error' | string
  message: string
}

export interface LocalVpnSubscriptionItem {
  id: string
  name: string
  url?: string
  enabled: boolean
  is_official?: boolean
  node_count?: number
  updated_at_ms?: number | null
  userinfo?: {
    upload?: number
    download?: number
    total?: number
    expire?: number
  } | null
}

export interface LocalVpnRuleProvider {
  name: string
  behavior: string
  format: string
  vehicle_type: string
  rule_count: number
  updated_at: string
}

export interface LocalVpnTemplateItem {
  id: string
  name: string
  description?: string
  group_count?: number
  rule_count?: number
  sha256?: string
}

export interface LocalVpnEvalRuleRequest {
  query: string
  route_mode: string
  active_group?: string | null
  adblock_enabled: boolean
  template_preset?: string | null
  template_rules: string[]
  custom_rules: string[]
  control_plane_hosts?: string[]
  transport_bypass_ips?: string[]
}

export interface LocalVpnEvalRuleResponse {
  query: string
  action: string
  target: string
  matched_rule?: string | null
  rule_source: string
  reason: string
}

export interface LocalVpnSiteTestResult {
  ok: boolean
  latency_ms?: number | null
  status?: number | null
  url: string
  error?: string | null
}

export interface LocalVpnIpInfo {
  ip?: string | null
  country?: string | null
  country_code?: string | null
  region?: string | null
  city?: string | null
  isp?: string | null
  org?: string | null
  asn?: string | null
}

export interface LocalVpnApplyPatch {
  enabled?: boolean
  gateway_mode?: 'off' | 'proxy' | 'tun' | 'router_mix'
  route_mode?: 'rule' | 'global' | 'direct'
  listen_port?: number
  allow_lan?: boolean
  system_proxy?: boolean
  system_proxy_guard?: boolean
  system_proxy_guard_interval_secs?: number
  system_proxy_bypass?: string[]
  tun_stack?: string
  tun_strict_route?: boolean
  tun_mtu?: number
  dns_enhanced_mode?: string
  dns_nameservers?: string[]
  dns_fallback?: string[]
  dns_fake_ip_filter?: string[]
  unified_delay?: boolean
  tcp_concurrent?: boolean
  ipv6_policy?: string
  cn_bypass?: boolean
  adblock_enabled?: boolean
  log_level?: string
  keep_core_running?: boolean
  template_preset?: string
  force_template_sync?: boolean
  custom_rules?: string[]
}

export interface LocalVpnSnapshot {
  running: boolean
  gateway_mode: 'off' | 'proxy' | 'tun' | 'router_mix'
  route_mode: 'rule' | 'global' | 'direct'
  system_proxy: boolean
  tun_enabled: boolean
  core_engine: string
  core_version: string
  core_installed: boolean
  mixed_port?: number
  listen_addr?: string | null
  allow_lan?: boolean
  template_preset?: string
  template_sha256?: string | null
  cn_bypass?: boolean
  adblock_enabled?: boolean
  ipv6_policy?: string
  custom_rules?: string[]
  active_rules?: string[]
  rule_providers?: LocalVpnRuleProvider[]
  active_flows_tcp?: number
  active_flows_udp?: number
  client_region?: string | null
  tls_fallback_enabled?: boolean
  active_profile_name?: string | null
  subscription_node_count?: number
  subscription_userinfo?: {
    upload?: number
    download?: number
    total?: number
    expire?: number
  } | null
  system_proxy_guard?: boolean
  system_proxy_guard_interval_secs?: number
  system_proxy_bypass?: string[]
  tun_stack?: string
  tun_strict_route?: boolean
  tun_mtu?: number
  dns_enhanced_mode?: string
  dns_nameservers?: string[]
  dns_fallback?: string[]
  dns_fake_ip_filter?: string[]
  unified_delay?: boolean
  tcp_concurrent?: boolean
  log_level?: string
  keep_core_running?: boolean
  apply_state?: string | null
  apply_error?: string | null
  up_bps: number
  down_bps: number
  upload_total: number
  download_total: number
  exit_ip?: string | null
  exit_region?: string | null
  revision: number
  revision_epoch: number
  /** Authoritative `DeviceVPNService.revision` when advertised separately from gateway `applied_rev`. */
  device_vpn_revision?: number | null
  command_revision?: number | null
  groups: LocalVpnProxyGroup[]
  nodes: Record<string, LocalVpnProxyNode>
  subscriptions: LocalVpnSubscriptionItem[]
  active_subscription_id: string
  app_rules?: VpnAppRule[]
  game_boost?: VpnGameBoostConfig | null
  error?: string | null
}

// ── EventHub Topics & Envelope ─────────────────────────────────────────────

export type EventHubTopic =
  | 'daemon-events'
  | 'window-intent'
  | 'auth-changed'
  | 'rc-state'
  | 'quickdrop-progress'
  | 'clipboard-sync'
  | 'appearance'
  | 'language'

export interface EventHubRevisions {
  status_rev: number
  vpn_rev: number
  sessions_rev: number
  config_rev: number
  update_rev: number
}

export interface EventHubRecentEntry {
  seq?: number
  topic: string
  hub_gen?: number
  instance_id?: number
  timestamp_ms?: number
  payload: unknown
}

export interface EventHubResyncSnapshot {
  generation: number
  latest_seq?: number
  connected: boolean
  instance_id?: number
  revisions?: Partial<EventHubRevisions>
  recent?: EventHubRecentEntry[]
}

export interface EventHubEnvelope<T = unknown> {
  hub_seq?: number
  hub_gen?: number
  instance_id?: number
  payload: T
}

export type UnsubscribeFn = () => void

// ── Frozen PlatformAdapter Interface ───────────────────────────────────────

export interface PlatformAdapter {
  readonly runtime: RuntimeKind
  readonly buildTarget: BuildTarget

  readonly localDaemon: {
    getStatus(): Promise<{
      running: boolean
      enrolled: boolean
      personal_enrolled: boolean
      is_guest: boolean
      agent_id?: string | null
      tenant_id?: string | null
      server_url?: string | null
      device_name?: string | null
      agent_version?: string
      service_running?: boolean
      connected?: boolean
      control_connected?: boolean
      control_plane_state?: ControlPlaneAxis
      harbor_fabric_state?: HarborFabricAxis
      overlay_ip?: string | null
      direct_peers?: number
      relay_peers?: number
    }>
    getAccountState(): Promise<{
      mode: string
      email?: string | null
      server_url?: string | null
      auth_epoch?: number
    }>
    signOut(): Promise<void>
  }

  readonly localVpn: {
    getSnapshot(): Promise<LocalVpnSnapshot>
    apply(patch: LocalVpnApplyPatch): Promise<LocalVpnSnapshot>
    setMode(mode: 'rule' | 'global' | 'direct'): Promise<void>
    selectMember(group: string, member: string): Promise<void>
    probeGroup(group: string): Promise<Record<string, number | null>>
    siteTest?(url: string, proxyPort?: number): Promise<LocalVpnSiteTestResult>
    getIpInfo?(proxyPort?: number): Promise<LocalVpnIpInfo>
    evalRule?(req: LocalVpnEvalRuleRequest): Promise<LocalVpnEvalRuleResponse>
    listTemplates?(): Promise<LocalVpnTemplateItem[]>
    refreshRuleProvider?(name?: string): Promise<LocalVpnSnapshot>
    getConnections(): Promise<LocalVpnConnectionRow[]>
    closeConnections(id?: string): Promise<void>
    getLogs(level?: string): Promise<LocalVpnLogRow[]>
    clearLogs(): Promise<void>
    listSubscriptions(): Promise<{
      active_subscription_id: string
      items: LocalVpnSubscriptionItem[]
    }>
    syncSubscription(profileId?: string): Promise<void>
    selectSubscription(profileId: string): Promise<void>
    upsertSubscription(input: {
      id?: string
      name: string
      url?: string
      override_yaml?: string
    }): Promise<void>
    removeSubscription(profileId: string): Promise<void>
    getProfileDoc(profileId: string): Promise<{ raw_yaml: string; override_yaml: string }>
    saveProfileDoc(profileId: string, overrideYaml: string): Promise<void>
    maintenance(action: 'flush_fake_ip' | 'update_geodata' | 'restart_core' | 'sync_core'): Promise<string>
    getAppRules(): Promise<VpnAppRulesResponse>
    saveAppRules(rules: VpnAppRule[]): Promise<VpnAppRulesResponse>
    getGameBoost(): Promise<VpnGameBoostConfig>
    saveGameBoost(config: VpnGameBoostConfig): Promise<VpnGameBoostConfig>
    probeGameBoost?(req?: VpnGameProbeRequest): Promise<VpnGameProbeResponse>
    scanLocalGames?(): Promise<GameLibraryScanResponse>
    pickGameExecutable?(): Promise<PickedGameExecutable>
    getRouterLanPolicy?(): Promise<RouterLanPolicyResponse>
    saveRouterLanPolicy?(rules: LanClientRule[]): Promise<RouterLanPolicyResponse>
    previewShellCrash?(req?: {
      others_yaml?: string
      rules_yaml?: string
    }): Promise<ShellCrashMigrationPreview>
    getRemoteSnapshot(tenantId: string, agentId: string): Promise<LocalVpnSnapshot>
    sendRemoteCommand(
      tenantId: string,
      agentId: string,
      envelope: DeviceVpnCommandEnvelope,
    ): Promise<DeviceVpnCommandResponse>
  }

  readonly transfers: {
    getQuickDropConfig(): Promise<QuickDropConfig>
    saveQuickDropConfig(
      patch: Partial<
        Pick<QuickDropConfig, 'download_dir' | 'auto_accept_own_devices' | 'accept_cross_account_from'>
      >,
    ): Promise<QuickDropConfig>
    resolveQuickDropRecipient?(recipientAccount: string): Promise<QuickDropResolveRecipientResponse>
    getQuickDropAccountSettings?(): Promise<QuickDropAccountSettings>
    saveQuickDropAccountSettings?(
      settings: QuickDropAccountSettings,
    ): Promise<QuickDropAccountSettings>
    sendQuickDrop(req: QuickDropSendRequest): Promise<QuickDropSendResponse>
    getQuickDropStatus?(
      transferId: string,
    ): Promise<{
      transfer_id: string
      status: QuickDropSendResponse['status']
      bytes_sent?: number
      bytes_total?: number
      error?: string | null
    } | null>
    respondQuickDrop(
      transferId: string,
      accept: boolean,
      targetDeviceId?: string,
      kind?: 'text' | 'file',
    ): Promise<{ ok?: boolean; transfer_id?: string; status?: string; error?: string }>
    cancelQuickDrop(
      transferId: string,
      targetDeviceId?: string,
      kind?: 'text' | 'file',
    ): Promise<{ ok?: boolean; transfer_id?: string; status?: string; error?: string }>
    pickLocalFile(): Promise<{ path: string; name: string; size?: number } | null>
    pickDownloadDir(): Promise<string | null>
  }

  readonly clipboard: {
    getConfig(): Promise<ClipboardConfig>
    saveConfig(config: ClipboardConfig): Promise<ClipboardConfig>
    getHistory(): Promise<ClipboardHistoryResponse>
    pickFiles?(): Promise<ClipboardPickedFile[]>
    push(req: ClipboardPushRequest): Promise<{ ok: boolean; sha256?: string; error?: string }>
    apply(itemId: string, opts?: { saveToDownloads?: boolean }): Promise<{ ok: boolean; error?: string }>
  }

  readonly forwards: {
    list(): Promise<PortForwardItem[]>
    create(req: PortForwardCreateRequest): Promise<PortForwardItem>
    remove(id: string): Promise<{ ok: boolean }>
    openUrl(url: string): Promise<void>
  }

  readonly remoteDesktop: {
    launchNativeViewer(
      req: NativeViewerLaunchRequest,
    ): Promise<{ session_key: string; launch_gen?: number; mode: 'native' | 'browser' }>
    stopNativeViewer(sessionKey: string): Promise<void>
  }

  readonly ops: {
    updateDeviceTags(tenantId: string, agentId: string, tags: string[]): Promise<{ tags: string[] }>
    batchUpgradeAgents(tenantId: string, agentIds: string[]): Promise<{ requested: number; delivered: number; refused: number }>
    sendWol?(
      tenantId: string,
      agentId: string,
      opts?: { mac?: string; port?: 7 | 9 },
    ): Promise<WolSendResponse>
    sendPower?(
      tenantId: string,
      agentId: string,
      action: DevicePowerAction,
      confirm: true,
    ): Promise<PowerCommandResponse>
    listSnippets(): Promise<OpsSnippet[]>
    saveSnippet(snippet: Omit<OpsSnippet, 'id'> & { id?: string }): Promise<OpsSnippet>
    deleteSnippet(id: string): Promise<void>
    listAlertRules(tenantId: string): Promise<AlertRule[]>
    createAlertRule(tenantId: string, rule: Omit<AlertRule, 'id'>): Promise<AlertRule>
    updateAlertRule(tenantId: string, id: string, patch: Partial<AlertRule>): Promise<AlertRule>
    deleteAlertRule(tenantId: string, id: string): Promise<void>
    listAlertEvents(tenantId: string): Promise<AlertEvent[]>
  }

  readonly events: {
    subscribe<T = unknown>(topic: EventHubTopic, handler: (payload: T) => void): Promise<UnsubscribeFn>
    resyncSnapshot(): Promise<EventHubResyncSnapshot>
  }

  readonly notifications: {
    notify(title: string, body: string): void
  }

  readonly lifecycle: {
    allocateDocGen?(): Promise<number>
    reportReady(docGen: number): Promise<WindowIntentDelivery | null>
    reportRoute(route: string): void
    setLease(kind: LifecycleLeaseKind, active: boolean, docGen?: number): void
  }
}
