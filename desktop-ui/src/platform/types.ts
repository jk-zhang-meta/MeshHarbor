// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Complete strictly typed wire contracts for MeshHarbor 9.0.0 Desktop UI.
 *
 * Mirrors the exact Rust Tauri v2 IPC DTOs in `agents/meshharbor-desktop/src/`
 * (`commands.rs`, `route_b_bridge.rs`, `safe_browser.rs`, `first_run.rs`,
 * `tray_i18n.rs`, `pmtiles_proxy.rs`, `window_mgr.rs`, `event_stream.rs`)
 * and `crates/localapi/src/lib.rs`.
 */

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

// ── Lifecycle Leases & Window Intents ──────────────────────────────────────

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

// ── Daemon Core Status, Account, Devices & Mesh ────────────────────────────

export interface DesktopStatusReport {
  enrolled: boolean
  personal_enrolled: boolean
  has_invitations?: boolean
  is_guest: boolean
  agent_id?: string | null
  tenant_id?: string | null
  server_url?: string | null
  config_generation?: string | null
  device_name?: string | null
  agent_version?: string
  config_schema_version?: string | null
  service_running: boolean
  service_kind?: string
  attention?: string | null
  attention_message?: string | null
  attention_reason?: string | null
  log_dir?: string
  config_dir?: string
  config_split?: boolean
  /** Enriched live daemon/fabric status fields derived from `cmd_device_view`. */
  running?: boolean
  connected?: boolean
  control_connected?: boolean
  control_plane_state?: ControlPlaneAxis
  harbor_fabric_state?: HarborFabricAxis
  overlay_ip?: string | null
  direct_peers?: number
  relay_peers?: number
}

export interface DesktopAuthOperationState {
  op_id: number
  id: string
  kind: 'sign_in' | 'switch' | 'sign_out' | string
  stage: 'awaiting_browser' | 'applying' | string
}

export interface DesktopAccountIdentity {
  email?: string | null
  server_url: string
  tenant_id: string
  agent_id: string
}

export interface DesktopSavedProfileSummary {
  profile_id: string
  label: string
  email?: string | null
  tenant_id: string
  org_name?: string | null
  server_url: string
  server_host: string
  node_id?: string | null
  device_name?: string | null
  overlay_ip?: string | null
  credential_state: 'active' | 'signedOut' | 'reauthRequired' | string
  last_used_at_ms: number
  has_saved_credentials: boolean
  active: boolean
}

export interface DesktopAccountState {
  revision?: number
  auth_epoch?: number
  phase?: 'checking' | 'ready' | 'applying' | 'reauthRequired' | 'unavailable' | string
  operation?: DesktopAuthOperationState | null
  signed_in?: boolean
  mode: 'idle' | 'guest' | 'signedIn' | 'reauthRequired' | string
  connection_state?:
    | 'idle'
    | 'starting'
    | 'connected'
    | 'reconnecting'
    | 'offline'
    | 'reauthRequired'
    | string
  email?: string | null
  server_url?: string | null
  account?: {
    email?: string | null
    username?: string | null
    display_name?: string | null
    server_url?: string
    tenant_id?: string
    agent_id?: string
  } | null
  config_generation?: string | null
  status?: DesktopStatusReport | null
  identity_key?: string | null
  pending_user_code?: string | null
  pending_verification_url?: string | null
  pending_browser_open_failed?: boolean
  reload_pending?: boolean
  active_profile_id?: string | null
  profile_generation?: number
  saved_profiles?: DesktopSavedProfileSummary[]
  guest_invite_count?: number
}

export interface DesktopDeviceItem {
  id: string
  name: string
  display_name?: string | null
  os?: string
  version?: string
  agent_version?: string
  status?: string
  presence?: string
  is_online?: boolean
  reachable?: boolean
  is_self?: boolean
  is_relay?: boolean
  is_outdated?: boolean
  vpn_role?: string | null
  last_seen_at?: string | null
  overlay_ip?: string | null
  overlay_node_id?: string | null
  magic_dns_name?: string | null
  public_ip?: string | null
  physical_public_ip?: string | null
  country_code?: string | null
  country?: string | null
  region?: string | null
  city?: string | null
  lat?: number | null
  lon?: number | null
  accuracy_radius_km?: number | null
  geo_level?: 'coords' | 'city' | 'region' | 'country' | 'unknown' | null
  effective_zone_id?: string | null
  effective_zone_name?: string | null
  relay_home?: string | null
  tags?: string[]
  has_gpu?: boolean
  gpu_server?: boolean
  gpu_count?: number
  role?: string
  is_management_device?: boolean
  device_tier?: 'management' | 'standard' | 'invited'
  is_guest?: boolean
  is_cross_tenant?: boolean
  tenant_id?: string | null
  tenant_name?: string | null
  owner_username?: string | null
  owner_display_name?: string | null
}

export type DesktopDevicesScope = 'all' | 'own' | 'tenant'

export interface DesktopDevicesPage {
  org?: string
  items: DesktopDeviceItem[]
  total: number
  page: number
  per_page: number
  total_pages: number
  overlay?: string
  acl_mode?: string
  self_node_id?: string | null
  org_name?: string | null
  superadmin_device?: boolean
}

export interface DesktopDevicePeer {
  node_id?: string
  agent_id?: string | null
  name?: string
  org?: string
  overlay_ip?: string | null
  overlay_ip6?: string | null
  online?: boolean
  connection?: string | null
  stalled?: boolean
  upgrading?: boolean
  relay_kind?: string | null
  relay_transport?: string | null
  relay_server?: string | null
  rtt_ms?: number | null
  last_seen_ms?: number | null
}

export interface DesktopDeviceView {
  available: boolean
  reason?: string | null
  status?: {
    connected?: boolean
    overlay_ip?: string | null
    overlay_ip6?: string | null
    node_id?: string | null
    name?: string
    version?: string
    tenant_id?: string | null
    personal_enrolled?: boolean | null
    is_guest?: boolean
    join_refusal?: unknown
    direct_socks?: Array<{ rx_pkts?: number }>
    warm_relay?: { state?: string | null } | null
    derp_inbound_drops?: [number, number] | null
  } | null
  peers: DesktopDevicePeer[]
}

export interface DesktopMeshEdgeEnd {
  node: string
  carrier: string
  relay?: string | null
  rtt_ms?: number | null
  stalled?: boolean
}

export interface DesktopMeshView {
  org?: string
  enabled?: boolean
  center?: { id: string; name: string } | null
  nodes: Array<{
    id: string
    label?: string
    name?: string
    overlay_ip?: string
    agent_id_hex?: string | null
    relay_home?: string | null
    status?: string
  }>
  agents: Array<{
    id: string
    name?: string
    display_name?: string | null
    last_presence?: string
    agent_version?: string
    relay_home?: string | null
    os?: string
  }>
  edges: Array<{
    kind?: string
    from: string
    to: string
    carrier: string
    rtt_ms?: number | null
    stalled?: boolean
    reports?: number
    ends?: DesktopMeshEdgeEnd[]
  }>
  self_node_id?: string | null
  overlay?: string
  acl_mode?: string
}

export interface DesktopUpdateInfo {
  current: string
  latest?: string | null
  stage:
    | 'idle'
    | 'checking'
    | 'up_to_date'
    | 'available'
    | 'downloading'
    | 'verifying'
    | 'ready'
    | 'installing'
    | 'queued'
    | 'restarting'
    | 'succeeded'
    | 'failed'
    | 'disabled'
    | string
  update_available: boolean
  staged_ready: boolean
  downloaded_bytes?: number | null
  total_bytes?: number | null
  owner?: 'daemon' | 'helper' | 'user' | 'cli' | 'disabled' | string | null
  message?: string | null
  defer_reason?: string | null
  updated_at_unix?: number | null
}

export interface DesktopPendingConsent {
  session_id: string
  controller_name: string
  permissions: string
  timeout_secs: number
  kind?: 'rc' | 'exec' | 'ssh' | string
  detail?: string
  expires_at_ms?: number
  surface?: 'native' | 'companion' | string
  org?: string
}

export interface DesktopPermissionState {
  applicable: boolean
  screen_recording: boolean
  accessibility: boolean
}

export interface DesktopConfigEntry {
  key: string
  value?: string | null
  kind: string
  restart_required: boolean
  description: string
  group?: string
  group_label?: string
  tier?: 'essential' | 'standard' | 'advanced' | string
  default?: string | null
}

export interface DesktopAutostartState {
  supported: boolean
  enabled: boolean
  scope: 'machine' | 'user' | 'xdg' | 'macos' | 'none' | string
  note: string
}

export interface DesktopFilesDirView {
  available: boolean
  reason?: string | null
  supported: boolean
  effective?: string | null
  configured?: string | null
  configured_resolved?: string | null
}

export interface DesktopFilesDirChange {
  cancelled: boolean
  value?: string | null
  entry?: DesktopConfigEntry | null
}

export interface DesktopLoginStarted {
  op_id: number
  user_code: string
  url: string
  opened: boolean
}

export interface DesktopPingResult {
  overlay_ip: string
  rtt_ms: number
}

export interface DesktopRestartReport {
  started: boolean
  supervisor: string
  restart_by: string
  exit_code: number
  pid: number
  started_at_ms: number
  restart_within_s?: number | null
  refusal?: string | null
  predates: boolean
}

export interface DesktopSignOutOutcome {
  signed_out: boolean
  stale: boolean
  reload_pending: boolean
  reload_error?: string | null
  snapshot: DesktopAccountState
}

export interface DesktopJoinOutcome extends DesktopStatusReport {
  saved: boolean
  service_started: boolean
  service_error?: string | null
  restart_triggered: boolean
  attached: boolean
  invite_id?: string | null
  joined_agent_id?: string | null
  inviter?: string | null
  org?: string | null
  access_until_ms?: number | null
}

export interface DesktopLeaveInviteResponse {
  left: number
  signed_out: boolean
  reload_pending: boolean
  reload_error?: string | null
  snapshot: DesktopAccountState
}

export interface DesktopUiLanguageView {
  language: 'zh-CN' | 'en' | string
  saved?: 'zh-CN' | 'en' | string | null
}

export interface DesktopPmTilesRangeReply {
  data_b64: string
  etag?: string | null
  cache_control?: string | null
  expires?: string | null
}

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

// ── Local VPN, Subscriptions, Rules & Router LAN Policy ────────────────────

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

export interface LocalVpnUpsertSubscriptionInput {
  id?: string
  name: string
  url?: string
  override_yaml?: string
}

export interface LocalVpnProfileDoc {
  raw_yaml: string
  override_yaml: string
}

export type LocalVpnMaintenanceAction =
  | 'flush_fake_ip'
  | 'update_geodata'
  | 'restart_core'
  | 'sync_core'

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

// ── Game Boost (Windows-Only Local Accelerator) ────────────────────────────

export type VpnGameRegion = 'auto' | 'hk' | 'jp' | 'sg' | 'us_west' | 'eu'
export type VpnGameNatType =
  | 'full_cone'
  | 'restricted'
  | 'port_restricted'
  | 'symmetric'
  | 'unknown'
export type VpnGameEntryMode = 'auto' | 'manual'
export type VpnGameEngineMode =
  | 'pure_rust_native'
  | 'coexist_with_mihomo'
  | 'stopped'
  | 'unavailable'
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
  cover_data_url?: string | null
}

export interface GameLibraryScanResponse {
  supported: boolean
  os: 'windows' | 'macos' | 'linux'
  games: DetectedLocalGame[]
  preset_covers?: Record<string, string>
}

export interface PickedGameExecutable {
  cancelled: boolean
  process_name?: string | null
  display_name?: string | null
}

// ── Desktop-Only Safe Isolated Browser ─────────────────────────────────────

export type SafeBrowserEngine = 'auto' | 'chrome' | 'brave' | 'edge' | 'chromium' | 'custom'

export type SafeBrowserColorTag =
  | 'slate'
  | 'blue'
  | 'teal'
  | 'indigo'
  | 'amber'
  | 'rose'
  | 'violet'

export interface SafeBrowserDetectedBrowser {
  engine: string
  label: string
  path: string
  is_default: boolean
}

export interface SafeBrowserCapabilities {
  supported: boolean
  os: string
  reason?: string | null
  browsers: SafeBrowserDetectedBrowser[]
  default_browser?: string | null
  profiles_dir?: string | null
}

export interface SafeBrowserExitInfo {
  id: string
  name: string
  region_code: string
  region_label: string
  online: boolean
  rtt_ms?: number | null
  suggested_timezone: string
  suggested_locale: string
  supports_ipv6: boolean
  protocols: string[]
}

export interface SafeBrowserProfile {
  id: string
  name: string
  exit_node_id: string
  entry_node_id?: string | null
  browser_engine: SafeBrowserEngine
  custom_browser_path?: string | null
  timezone: string
  locale: string
  startup_url: string
  color_tag: SafeBrowserColorTag | string
  created_at_ms: number
  last_used_at_ms?: number | null
}

export interface SaveSafeBrowserProfileInput {
  id?: string | null
  name: string
  exit_node_id: string
  entry_node_id?: string | null
  browser_engine: SafeBrowserEngine
  custom_browser_path?: string | null
  timezone: string
  locale: string
  startup_url: string
  color_tag: SafeBrowserColorTag | string
}

export interface SafeBrowserRuntimeStatus {
  profile_id: string
  state: 'running' | 'stopped' | 'blocked' | string
  session_id?: string | null
  proxy_addr?: string | null
  exit_node_id?: string | null
  exit_name?: string | null
  exit_region?: string | null
  transport_protocol?: string | null
  browser_engine?: string | null
  pid?: number | null
  started_at_ms?: number | null
  lease_expires_at_ms?: number | null
  underlay_bound: boolean
  active_streams: number
  total_requests: number
  bytes_tx: number
  bytes_rx: number
  verified_exit_ip?: string | null
  verified_exit_country?: string | null
  verified_exit_city?: string | null
  last_error?: string | null
}

export interface SafeBrowserProbeExitResult {
  ok: boolean
  session_id: string
  exit_node_id: string
  exit_ip: string
  country?: string | null
  city?: string | null
  org?: string | null
  latency_ms: number
  matches_expected_ip?: boolean | null
  probed_at_ms: number
}

// ── Private Mesh Port Forward & Service Bookmarks ──────────────────────────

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

// ── Cross-Platform Quick Drop ──────────────────────────────────────────────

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
  status:
    | 'queued'
    | 'sending'
    | 'awaiting_accept'
    | 'completed'
    | 'failed'
    | 'rejected'
    | 'cancelled'
  bytes_total: number
  bytes_sent?: number
  ok?: boolean
  requires_receiver_consent?: boolean
  cross_account?: boolean
  superadmin_auto_accept?: boolean
  target_online?: boolean
  error?: string | null
}

export interface QuickDropStatusResponse {
  transfer_id: string
  status: QuickDropSendResponse['status']
  bytes_sent?: number
  bytes_total?: number
  error?: string | null
}

export interface QuickDropControlResponse {
  ok?: boolean
  transfer_id?: string
  status?: string
  error?: string
}

// ── Universal Encrypted Clipboard Sync (MeshHarbor 9.1.0 Apple-Style) ──────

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
  expected_auth_epoch?: number
  expected_account_epoch?: number
  expected_principal_id?: string | null
}

export interface ClipboardApplyOptions {
  saveToDownloads?: boolean
}

export interface ClipboardApplyResponse {
  ok: boolean
  item?: ClipboardHistoryItem
  local_paths?: string[]
  saved_paths?: string[]
  error?: string
}

// ── GPU Servers Fleet & Users ──────────────────────────────────────────────

export type GpuState = 'free' | 'busy' | 'held_idle' | 'unattributed' | 'unknown'
export type GpuFreshness = 'fresh' | 'stale' | 'offline'
export type GpuHostStatus =
  | 'ok'
  | 'no_gpu'
  | 'driver_missing'
  | 'driver_reboot_pending'
  | 'limited'
  | 'off_local'
  | 'sampler_stalled'
  | 'driver_hung'
  | 'unavailable'
  | 'unknown'
export type GpuProcsState = 'ok' | 'partial' | 'off' | 'unsupported' | 'unknown'
export type GpuHostSource = 'org' | 'invited' | 'shared'
export type GpuRange = '1h' | '24h' | '7d' | '30d'
export type GpuRuntimeKind = 'nvidia' | 'ascend' | 'amd' | 'tpu' | 'intel' | 'apple' | 'pci'

export interface GpuFaultReason {
  scope: string
  severity: 'critical' | 'warning' | string
  code: string
  device_uuid?: string | null
  device_idx?: number | null
  summary: string
}

export interface GpuInventoryCard {
  uuid: string
  idx: number
  name?: string | null
  vendor?: string | null
  mem_total_mb?: number | null
  pci_bus?: string | null
  unified?: boolean
}

export interface GpuInventory {
  backend?: string | null
  driver_version?: string | null
  gpus: GpuInventoryCard[]
  status?: GpuHostStatus
  status_detail?: string | null
}

export interface GpuProc {
  pid: number
  user?: string | null
  name?: string | null
  mem_mb?: number | null
  sm_pct?: number | null
  cpu_pct?: number | null
  started_at?: number | null
  container?: string | null
  kind?: string | null
}

export interface GpuHostResources {
  cpu_pct?: number | null
  load1?: number | null
  load5?: number | null
  load15?: number | null
  cpu_count?: number | null
  mem_used_mb?: number | null
  mem_total_mb?: number | null
  swap_used_mb?: number | null
  swap_total_mb?: number | null
  disk_root_used_gb?: number | null
  disk_root_total_gb?: number | null
  net_rx_bps?: number | null
  net_tx_bps?: number | null
}

export type GpuHostLoad = GpuHostResources

export interface GpuCardView {
  uuid: string
  idx: number
  name?: string | null
  state: GpuState
  mem_used_mb?: number | null
  mem_total_mb?: number | null
  util_pct?: number | null
  temp_c?: number | null
  power_w?: number | null
  power_limit_w?: number | null
  fan_pct?: number | null
  sm_clock_mhz?: number | null
  throttle?: string[] | null
  ecc_uncorrected?: number | null
  remapped_rows?: number | null
  xid_errors?: number[] | null
  mig?: boolean
  lost?: boolean
  vendor_health?: string | null
  backend?: string | null
  vendor_index?: number | null
  remap_pending?: boolean
  remap_failure?: boolean
  presence_only?: boolean
  stale?: boolean
  fault_severity?: 'critical' | 'warning' | string | null
  fault_reasons?: GpuFaultReason[]
  unified?: boolean
  pci_bus?: string | null
  idle_since?: number | null
  procs_state: GpuProcsState
  procs?: GpuProc[] | null
}

export interface GpuHostView {
  agent_id: string
  tenant_id?: string
  name: string
  display_name?: string | null
  os: string
  source: GpuHostSource
  read_only?: boolean
  is_online: boolean
  freshness: GpuFreshness
  status: GpuHostStatus
  status_detail?: string | null
  host_fault_severity?: 'critical' | 'warning' | string | null
  fault_reasons?: GpuFaultReason[]
  fault_count?: number
  backend?: string | null
  driver_version?: string | null
  seq?: number
  received_at_ms?: number | null
  age_ms?: number | null
  lagging?: boolean
  interval_ms: number
  free_count: number
  busy_count: number
  held_idle_count: number
  total_count: number
  host?: GpuHostResources | null
  gpus: GpuCardView[]
  inventory?: GpuInventory | null
}

export interface GpuFleetSummary {
  hosts_total: number
  hosts_online: number
  gpus_total: number
  gpus_free: number
  gpus_busy: number
  gpus_held_idle: number
  gpus_fault: number
  gpus_warning?: number
  gpus_unknown?: number
  gpus_offline?: number
  fault_hosts?: number
  fault_cards?: number
}

export interface GpuFleetResponse {
  hosts: GpuHostView[]
  summary: GpuFleetSummary
  server_time_ms: number
  live_interval_ms?: number
}

export interface GpuUserRow {
  user: string
  held_gpu_hours: number
  busy_gpu_hours: number
  live_gpus: number
  live_mem_mb: number
  hosts: string[]
}

export interface GpuUsersResponse {
  range: GpuRange
  users: GpuUserRow[]
}

// ── Sharing & Invitations ──────────────────────────────────────────────────

export interface DesktopShareRow {
  id: string
  device_id: string
  device_name?: string
  device_display_name?: string
  owner_user_id?: string
  owner_username?: string
  recipient_user_id?: string
  recipient_username?: string
  permissions?: {
    desktop_view?: boolean
    desktop_control?: boolean
    files_read?: boolean
    files_write?: boolean
    ssh?: boolean
  }
  permanent?: boolean
  expires_at_ms?: number | null
  created_at_ms?: number | null
  revoked_at_ms?: number | null
  revision?: number
}

export interface DesktopOwnedDeviceRow {
  id: string
  name: string
  display_name?: string | null
  os?: string
  is_online?: boolean
}

export interface DesktopCreateShareInput {
  device_id: string
  recipient: string
  desktop_view: boolean
  desktop_control: boolean
  files?: boolean
  expires_in_secs?: number | null
  permanent?: boolean
}

export interface RawDesktopGrantFeatures {
  desktop_view?: boolean
  desktop_control?: boolean
  clipboard?: boolean
  files?: boolean
  ssh?: boolean
  exec?: boolean
  network?: boolean
}

export interface RawDesktopGrantInfo {
  invite_id?: string
  inviter?: string
  org?: string
  access_until_ms?: number
  features?: RawDesktopGrantFeatures | string | null
  features_revision?: number
  revocation_pending?: boolean
  id?: string
  org_name?: string
}

export type RawDesktopGrantEntry = [string, RawDesktopGrantInfo] | RawDesktopGrantInfo

export interface RawDesktopInvitationsPayload {
  own_account?: boolean
  grants?: RawDesktopGrantEntry[] | null
}

export interface NormalizedDesktopInvitation {
  id: string
  agent_id?: string
  org_name: string
  inviter?: string
  features: string
  access_until_ms?: number
}

// ── Alerts & Events ────────────────────────────────────────────────────────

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

// ── Next-Gen SSH Sessions, Replay, Two-Tier Search & Fleet Exec ────────────

export type SessionProcessState = 'starting' | 'running' | 'exited' | 'lost' | 'unknown'
export type SessionConnectivityState = 'online' | 'offline'
export type SessionAttachmentState = 'detached' | 'attached' | 'handoff_pending' | 'quiescing'
export type SessionRecordingState =
  | 'active'
  | 'compacted'
  | 'complete'
  | 'interrupted'
  | 'disabled'
  | 'unavailable'

export type PersistenceAxisVerdict = 'yes' | 'degraded' | 'no' | 'unknown'

export interface PersistenceCapabilities {
  survives_daemon_restart: PersistenceAxisVerdict
  survives_package_upgrade: PersistenceAxisVerdict
  survives_user_logout: PersistenceAxisVerdict
  survives_host_crash: PersistenceAxisVerdict
  survives_reboot: PersistenceAxisVerdict
  detail?: string
}

export type CommandBlockProvenance =
  | 'ShellReported'
  | 'TerminalMarkerDerived'
  | 'ProcessTransitionEstimate'

export type CommandBlockConfidence = 'high' | 'medium' | 'low'

export interface SessionCommandBlock {
  block_id: string
  provenance: CommandBlockProvenance
  confidence: CommandBlockConfidence
  command_text: string | null
  cwd?: string | null
  exit_code: number | null
  started_at_ms: number
  ended_at_ms?: number | null
  duration_ms?: number | null
  replay_offset_ms?: number
}

export interface SessionProcessNode {
  pid: number
  ppid: number
  name: string
  cmdline: string
  cpu_pct: number
  rss_mb: number
}

export interface SessionLatencyTelemetry {
  local_sched_ms: number | null
  transport_rtt_ms: number | null
  pty_commit_ms: number | null
}

export interface RecordingRetainedRange {
  start_offset: number
  end_offset: number
  start_ms: number
  end_ms: number
  frame_count: number
}

export interface RecordingCompactionGap {
  raw_offset_start: number
  raw_offset_end: number
  reason: string
  dropped_bytes: number
}

export interface RecordingManifest {
  session_id: string
  recording_state: SessionRecordingState
  completeness: 'complete' | 'compacted' | 'interrupted' | 'unavailable'
  unavailable_reason?: string | null
  pinned: boolean
  total_bytes: number
  duration_ms: number
  cols: number
  rows: number
  retained_ranges: RecordingRetainedRange[]
  compaction_gaps: RecordingCompactionGap[]
  tail_excerpt?: string
  non_utf8_replacements?: number
}

export interface SshSessionSummary {
  session_id: string
  short_id: string
  agent_id: string
  host_incarnation: string
  device_name: string
  device_os?: string
  name: string | null
  tags: string[]
  remote_user: string
  principal_id: string
  cwd: string | null
  fg_process: string | null
  process_state: SessionProcessState
  connectivity_state: SessionConnectivityState
  attachment_state: SessionAttachmentState
  recording_state: SessionRecordingState
  recording_unavailable_reason?: string | null
  pinned: boolean
  writer_gen: number
  writer_device: string | null
  writer_principal: string | null
  watcher_count: number
  carrier_kind: 'direct' | 'relay' | 'derp' | 'offline'
  carrier_rtt_ms: number | null
  created_at_ms: number
  last_activity_ms: number
  duration_secs: number
  exit_code: number | null
  cols: number
  rows: number
  metadata_revision: number
  persistence_caps: PersistenceCapabilities
  latency: SessionLatencyTelemetry
  process_tree: SessionProcessNode[]
  command_blocks: SessionCommandBlock[]
  recording_manifest: RecordingManifest
  tail_lines: string[]
}

export interface SessionPeekPreview {
  session_id: string
  cwd: string | null
  fg_process: string | null
  cols: number
  rows: number
  captured_at_ms: number
  lines: string[]
}

export interface OpenSessionInput {
  agent_id: string
  remote_user?: string
  command?: string
  name?: string
  tags?: string[]
  initial_cols?: number
  initial_rows?: number
  record_opt_out?: boolean
  notify_min_secs?: number
  notify_on_nonzero?: boolean
}

export interface WriterConflictDetail {
  session_id: string
  holder_device: string
  holder_principal: string
  writer_gen: number
  active_binding_connected: boolean
  idle_secs: number
}

export type SessionControlAction =
  | 'attach'
  | 'watch'
  | 'handoff'
  | 'steal'
  | 'detach'
  | 'signal'
  | 'kill'
  | 'query_status'

export interface SessionControlRequestInput {
  session_id: string
  agent_id: string
  host_incarnation: string
  action: SessionControlAction
  expected_writer_gen?: number
  deadline_ms?: number
  quiesce_wait_ms?: number
  signal?: 'INT' | 'TERM' | 'HUP' | 'KILL' | 'QUIT' | 'WINCH'
  force?: boolean
}

export interface SessionControlOutcome {
  ok: boolean
  status: 'active' | 'watching' | 'detached' | 'killed' | 'writer_occupied' | 'quiescence_pending' | 'request_expired'
  writer_gen?: number
  binding_gen?: number
  binding_id?: string
  conflict?: WriterConflictDetail
  blocked_since_ms?: number
  message?: string
}

export type NativeTerminalApp =
  | 'auto'
  | 'iterm2'
  | 'ghostty'
  | 'terminal_app'
  | 'windows_terminal'
  | 'conhost'
  | 'powershell'
  | 'linux_default'

export interface NativeTerminalAppOption {
  id: NativeTerminalApp
  label: string
  available: boolean
  recommended: boolean
}

export type HandoffTxState = 'pending' | 'prepared' | 'committed' | 'expired' | 'aborted'

export interface HandoffTransactionView {
  handoff_id: string
  account_epoch: number
  principal_id: string
  session_id: string
  expected_writer_gen: number
  state: HandoffTxState
  new_writer_gen?: number
  recipient_binding_id?: string
  prepare_expires_at_ms: number
  status_retention_until_ms: number
}

export interface LaunchNativeHandoffResult {
  ok: boolean
  handoff_id: string
  launched_app: NativeTerminalApp
  kept_embedded_writer: boolean
  error?: string
}

export interface ReplayChunkEvent {
  offset_ms: number
  raw_offset: number
  kind?: 'output' | 'keyframe' | 'resize' | 'compaction_gap' | 'keyframe_omitted' | 'command_marker'
  data: string
  cols?: number
  rows?: number
  block_id?: string
  gap_dropped_bytes?: number
}

export interface ReplaySessionBundle {
  session: SshSessionSummary
  manifest: RecordingManifest
  events: ReplayChunkEvent[]
  replaced_non_utf8_bytes?: number
  truncated?: boolean
  source?: string
  unavailable_reason?: string | null
}

export interface TerminalWireAuthContext {
  desktop_auth_epoch: number
  daemon_account_epoch: number
  daemon_principal_id: string | null
}

export interface ExecJobSseOutputEvent {
  event: string
  job_id?: string
  run_id?: string
  attempt_id?: string
  agent_id?: string
  stream?: 'stdout' | 'stderr'
  stream_offset?: number
  data_b64?: string
  text?: string
  ts_ms?: number
  status?: string
  exit_code?: number | null
  containment_status?: string
  output_drain_status?: string
  job?: Record<string, unknown>
  runs?: unknown[]
  attempts?: unknown[]
  counts?: Record<string, number>
}

export interface RecordingExportResult {
  format: 'cast' | 'mhrec'
  filename: string
  mime_type: string
  content_text: string
  byte_length: number
  non_utf8_replacements: number
  compaction_gaps: number
}

export interface TwoTierSearchHit {
  hit_id: string
  session_id: string
  device_name: string
  session_name: string | null
  tier: 'metadata' | 'recording'
  matched_at_ms: number
  replay_offset_ms: number
  line_excerpt: string
  highlight_term: string
  command_text?: string | null
  exit_code?: number | null
}

export interface TwoTierSearchCoverage {
  searched_nodes: number
  offline_nodes: number
  timed_out_nodes: number
  truncated: boolean
  elapsed_ms: number
}

export interface TwoTierSearchResponse {
  query: string
  hits: TwoTierSearchHit[]
  coverage: TwoTierSearchCoverage
}

export interface SessionDirectoryUsage {
  accounted_bytes: number
  max_bytes: number
  live_sessions: number
  total_sessions: number
  max_sessions: number
  pinned_sessions: number
  max_pinned_sessions: number
  metadata_quota_degraded: boolean
}

// ── Fleet Exec Jobs & Typed Snippets ───────────────────────────────────────

export type SnippetExecutionMode = 'Argv' | 'ShellTyped' | 'RawShellTemplate'
export type SnippetParamType = 'string' | 'integer' | 'enum' | 'secret'

export interface SnippetParamSpec {
  name: string
  label: string
  param_type: SnippetParamType
  required: boolean
  default_value?: string
  description?: string
  enum_options?: string[]
  env_name?: string
}

export interface ExecSnippet {
  id: string
  name: string
  description: string
  execution_mode: SnippetExecutionMode
  command_template: string
  argv?: string[]
  tags: string[]
  params: SnippetParamSpec[]
  timeout_secs: number
  updated_at_ms: number
}

export type ExecRunStatus =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'timed_out'
  | 'unreachable'
  | 'unknown'
  | 'cancel_requested'
  | 'cancelled_before_start'
  | 'secret_expired'

export type ExecContainmentStatus = 'confirmed_clean' | 'best_effort_pgid' | 'unconfirmed'
export type ExecDrainStatus = 'complete' | 'incomplete_inherited_fd' | 'truncated'

export interface ExecOutputChunk {
  stream: 'stdout' | 'stderr'
  stream_offset: number
  ts_ms: number
  text: string
}

export interface ExecJobTargetRun {
  attempt_id: string
  agent_id: string
  device_name: string
  device_os?: string
  status: ExecRunStatus
  exit_code: number | null
  containment_status: ExecContainmentStatus
  output_drain_status: ExecDrainStatus
  started_at_ms: number | null
  ended_at_ms: number | null
  duration_ms: number
  error_detail?: string | null
  chunks: ExecOutputChunk[]
}

export interface ExecJobView {
  job_id: string
  title: string
  command_preview: string
  execution_mode: SnippetExecutionMode
  snippet_id?: string | null
  snippet_name?: string | null
  has_secret_params: boolean
  public_params: Record<string, string>
  redacted_param_names: string[]
  created_at_ms: number
  finished_at_ms?: number | null
  created_by: string
  timeout_secs: number
  runs: ExecJobTargetRun[]
}

export interface CreateExecJobInput {
  title?: string
  target_agent_ids: string[]
  command: string
  execution_mode: SnippetExecutionMode
  snippet_id?: string | null
  public_params?: Record<string, string>
  secret_params?: Record<string, string>
  timeout_secs?: number
  concurrency?: number
}

export interface RerunExecJobInput {
  job_id: string
  include_unknown: boolean
  secret_params?: Record<string, string>
}

// ── Dedicated Terminal Binary Stream Events & Error Banners ────────────────

export type TerminalStreamRole = 'writer' | 'observer' | 'replay'

export interface TerminalStreamOpenInput {
  account_epoch: number
  desktop_auth_epoch?: number
  daemon_account_epoch?: number
  agent_id: string
  session_id: string
  host_incarnation: string
  role: TerminalStreamRole
  initial_credit_bytes?: number
}

export interface TerminalStreamOpenResult {
  stream_id: string
  account_epoch: number
  output_generation: number
  initial_credit_bytes: number
}

export interface SnapshotBarrierData {
  barrier_seq: number
  at_offset: number
  resize_seq: number
  cols: number
  rows: number
  degraded: boolean
  state_b64: string
  parser_carry_b64: string
}

export interface TerminalStreamFrameEvent {
  account_epoch: number
  stream_id: string
  output_generation: number
  kind: 'ready' | 'output' | 'snapshot_barrier' | 'input_ack' | 'control' | 'error' | 'close'
  start_offset?: number
  data_b64?: string
  written_offset?: number
  pty_commit_ms?: number
  local_sched_ms?: number
  barrier?: SnapshotBarrierData
  control?: {
    op: string
    writer_gen?: number
    binding_gen?: number
    binding_id?: string
    confirmed_input_offset?: number
  }
  error?: string
  close_reason?: string
}

export type TerminalBannerCode =
  | 'WriterOccupied'
  | 'QuiescencePending'
  | 'RequestExpired'
  | 'secret_expired'
  | 'offline_host'
  | 'remote_target_unreachable'
  | 'remote_target_unsupported'
  | 'zero_local_blob_budget'
  | 'PinQuotaExceeded'
  | 'webgl_fallback'

export interface TerminalNotifyCompletionInput {
  dedup_key: string
  title: string
  body: string
  duration_ms: number
  exit_code: number | null
  force?: boolean
  session_id?: string
  job_id?: string
}

export interface TerminalNotifyCompletionResult {
  dispatched: boolean
  deduplicated: boolean
  skipped_below_threshold: boolean
}

// ── Native Remote Control Viewer IPC ───────────────────────────────────────

export interface NativeViewerLaunchInput {
  agentId: string
  agentName: string
  org?: string | null
  tenantId?: string | null
  audioEnabled?: boolean
  shareGrantId?: string | null
  permissions?: string
  escapeHotkey?: string
}

export interface NativeViewerLaunchResponse {
  session_key: string
  launch_gen: number
  viewer_path: string
}

export interface NativeViewerRcStateEvent {
  event: 'state' | 'stats' | 'error' | string
  session_key?: string
  launch_gen?: number
  state?: 'connecting' | 'consent_pending' | 'connected' | 'reconnecting' | 'closed' | string
  detail?: string
  code?: string
  message?: string
  codec?: string
  decoder?: string
  fps?: number
  rtt_ms?: number
  width?: number
  height?: number
}
