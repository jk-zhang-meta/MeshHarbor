// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'
import { appPath } from '@/utils/deployment'

export type VpnNodeRole = 'none' | 'exit' | 'entry' | 'both'
export type VpnTransitMode = 'auto' | 'pin_chain' | 'direct_only'
export type VpnGatewayMode = 'off' | 'proxy' | 'tun' | 'router_mix'
export type VpnRouteMode = 'rule' | 'global' | 'direct'
export type VpnLanFailPolicy = 'availability_first' | 'strict_vpn'
export type VpnGatewayApplyState = 'pending' | 'applied' | 'failed'
export type VpnTemplatePreset = 'xboard' | 'none' | string
export const DEFAULT_TEMPLATE_PRESET = 'xboard'
export const NONE_TEMPLATE_PRESET = 'none'

export function normalizeTemplatePreset(raw?: string | null): string {
  const s = (raw ?? '').trim().toLowerCase()
  if (!s || s === 'xboard' || s === 'full' || s === 'essential') return DEFAULT_TEMPLATE_PRESET
  if (s === 'none' || s === 'minimal') return NONE_TEMPLATE_PRESET
  return s
}
export type VpnIpv6Policy = 'prefer_ipv4' | 'dual_stack' | 'disable'
export type VpnProtocol = 'wireguard' | 'vless_reality' | 'hysteria2' | 'ss2022'

export const VPN_PROTOCOLS: readonly { id: VpnProtocol; label: string; defaultPort: number }[] = [
  { id: 'wireguard', label: 'WireGuard', defaultPort: 51820 },
  { id: 'vless_reality', label: 'VLESS-REALITY', defaultPort: 443 },
  { id: 'hysteria2', label: 'Hysteria2', defaultPort: 8443 },
  { id: 'ss2022', label: 'Shadowsocks 2022', defaultPort: 8388 },
]

export const VPN_REGION_PRESETS: readonly { code: string; label: string }[] = [
  { code: 'HK', label: '🇭🇰 香港' },
  { code: 'TW', label: '🇹🇼 台湾' },
  { code: 'JP', label: '🇯🇵 日本' },
  { code: 'SG', label: '🇸🇬 新加坡' },
  { code: 'US', label: '🇺🇸 美国' },
  { code: 'KR', label: '🇰🇷 韩国' },
  { code: 'GB', label: '🇬🇧 英国' },
  { code: 'DE', label: '🇩🇪 德国' },
  { code: 'FR', label: '🇫🇷 法国' },
  { code: 'NL', label: '🇳🇱 荷兰' },
  { code: 'AU', label: '🇦🇺 澳大利亚' },
  { code: 'CA', label: '🇨🇦 加拿大' },
  { code: 'IN', label: '🇮🇳 印度' },
  { code: 'MY', label: '🇲🇾 马来西亚' },
  { code: 'TH', label: '🇹🇭 泰国' },
  { code: 'VN', label: '🇻🇳 越南' },
  { code: 'PH', label: '🇵🇭 菲律宾' },
  { code: 'ID', label: '🇮🇩 印尼' },
  { code: 'TR', label: '🇹🇷 土耳其' },
  { code: 'RU', label: '🇷🇺 俄罗斯' },
  { code: 'IT', label: '🇮🇹 意大利' },
  { code: 'ES', label: '🇪🇸 西班牙' },
  { code: 'CH', label: '🇨🇭 瑞士' },
  { code: 'SE', label: '🇸🇪 瑞典' },
  { code: 'NO', label: '🇳🇴 挪威' },
  { code: 'FI', label: '🇫🇮 芬兰' },
  { code: 'PL', label: '🇵🇱 波兰' },
  { code: 'BR', label: '🇧🇷 巴西' },
  { code: 'AR', label: '🇦🇷 阿根廷' },
  { code: 'AE', label: '🇦🇪 阿联酋' },
  { code: 'ZA', label: '🇿🇦 南非' },
]

export interface VpnIngressEndpointSpec {
  protocol: string
  port: number
  public_key?: string | null
  short_id?: string | null
  sni?: string | null
  obfs?: string | null
  obfs_password?: string | null
  cipher?: string | null
}

export interface VpnCaps {
  protocol_version?: number
  client?: boolean
  entry?: boolean
  exit?: boolean
  gateway?: boolean
  transports?: string[]
  udp?: boolean
  ipv6?: boolean
  firewall_backend?: string | null
  gateway_modes?: string[]
  chain_mhvf?: boolean
}

export type CarrierBillingMode =
  | 'bidirectional_2x'
  | 'egress_only'
  | 'ingress_only'
  | 'max_direction'
  | 'single_leg_egress'
  | 'single_leg_bidirectional'

export type VpnTrafficPolicy = 'all' | 'interactive_only' | 'bulk_preferred'

export const DEFAULT_VPN_NODE_PRIORITY = 50
export const DEFAULT_VPN_NODE_SOFT_LIMIT_PCT = 80
export const DEFAULT_VPN_NODE_HARD_LIMIT_PCT = 95
export const MIN_VPN_NODE_MONTHLY_QUOTA_BYTES = 1_048_576

export interface VpnNodeCapacity {
  priority: number
  cpu_cores: number | null
  memory_mb: number | null
  max_bandwidth_mbps: number | null
  billing_mode: CarrierBillingMode
  monthly_quota_bytes: number | null
  quota_reset_day: number
  soft_limit_pct: number
  hard_limit_pct: number
  traffic_policy: VpnTrafficPolicy
}

export interface VpnCarrierUsageSummary {
  period_start_ms: number
  used_tx_bytes: number
  used_rx_bytes: number
  used_bytes_billed: number
  calibrated_offset_bytes: number
  monthly_quota_bytes: number | null
  used_pct: number | null
  soft_throttled: boolean
  hard_exhausted: boolean
  days_remaining?: number
}

export interface VpnNodeScheduleHint {
  priority?: number
  cpu_cores?: number | null
  memory_mb?: number | null
  max_bandwidth_mbps?: number | null
  traffic_policy?: VpnTrafficPolicy
  bw_util_pct?: number
  cpu_util_pct?: number
  mem_util_pct?: number
  quota_used_pct?: number | null
  quota_elapsed_pct?: number
  soft_limit_pct?: number
  hard_limit_pct?: number
  soft_throttled?: boolean
  hard_exhausted?: boolean
}

export interface CalibrateVpnNodeQuotaRequest {
  used_bytes_billed?: number
  reset?: boolean
}

export interface VpnTopologyNode {
  node_id: string
  agent_id?: string | null
  name: string
  display_name?: string | null
  overlay_ip: string
  role: VpnNodeRole
  region?: string | null
  region_label?: string | null
  public_host?: string | null
  flow_port?: number | null
  endpoints?: VpnIngressEndpointSpec[]
  online: boolean
  supports_udp?: boolean
  supports_ipv6?: boolean
  traffic_multiplier?: number
  schedule_hint?: VpnNodeScheduleHint | null
}

export interface VpnAccountUsageSummary {
  speed_limit_mbps?: number | null
  traffic_quota_bytes?: number | null
  traffic_used_bytes: number
  traffic_reset_day: number
  next_reset_at_ms: number
  device_limit?: number | null
  active_devices: number
  max_concurrent_flows?: number | null
  expires_at_ms?: number | null
  suspended: boolean
  quota_exceeded: boolean
}

export interface VpnRegionGroup {
  region: string
  label: string
  exit_node_ids: string[]
  online_count: number
}

export const VPN_CLIENT_REGION_PRESETS: readonly string[] = [
  'CN',
  'HK',
  'TW',
  'JP',
  'SG',
  'US',
  'GB',
  'DE',
  'KR',
  'AU',
  'CA',
  'FR',
  'NL',
]

export const VPN_MAX_TRANSIT_CHAIN_HOPS = 4

export interface VpnTransitChainWire {
  name: string
  hop_node_ids: string[]
  client_regions?: string[]
  priority?: number
}

export interface VpnTransitPolicyWire {
  id: string
  target_exit_node_id?: string | null
  target_user_id?: string | null
  mode: VpnTransitMode
  pinned_entry_node_ids: string[]
  transit_chains?: VpnTransitChainWire[]
  fallback_to_auto?: boolean
  protocol_order: string[]
  forbid_direct_udp: boolean
  revision: number
}

export interface VpnManageableGatewaySummary {
  agent_id: string
  name: string
  online: boolean
  enabled: boolean
  gateway_mode: VpnGatewayMode
  desired_rev: number
  applied_rev: number
  apply_state: VpnGatewayApplyState
  firewall_backend?: string | null
  gateway_modes?: string[]
  allowed_exit_node_ids?: string[]
  grant_exit_node_ids?: string[]
}

export interface VpnDeviceSummaryItem {
  agent_id: string
  tenant_id: string
  tenant_name?: string | null
  owner_user_id: string
  owner_email?: string | null
  owner_display_name?: string | null
  name: string
  display_name?: string | null
  os: string
  version: string
  online: boolean
  is_guest?: boolean
  ephemeral?: boolean
  is_temporary?: boolean
  external_contained?: boolean
  supports_local_panel: boolean
  panel_block_reason?: string | null
  enabled: boolean
  gateway_mode: VpnGatewayMode
  route_mode: VpnRouteMode
  gateway_modes?: string[]
  allowed_exit_node_ids?: string[]
  grant_exit_node_ids?: string[]
  applied_rev: number
  apply_state: VpnGatewayApplyState
  /** Authoritative `DeviceVPNService.revision` (distinct from Mihomo `applied_rev`). */
  device_vpn_revision?: number | null
  command_revision?: number | null
  revision_epoch?: number | null
}

export interface VpnDeviceListResponse {
  is_super_admin: boolean
  devices: VpnDeviceSummaryItem[]
}

export interface VpnSelectableExitSummary {
  node_id: string
  display_name: string
  region: string
  region_label: string
  online: boolean
}

export interface VpnDevicePanelMetaResponse {
  agent_id: string
  tenant_id: string
  agent_name: string
  os: string
  version: string
  online: boolean
  supports_local_panel: boolean
  panel_block_reason?: string | null
  is_super_admin: boolean
  can_update: boolean
  allowed_exit_node_ids: string[]
  grant_exit_node_ids: string[]
  selectable_exits?: VpnSelectableExitSummary[]
}

export interface VpnUserProfileWire {
  route_mode: VpnRouteMode
  template_preset: VpnTemplatePreset | string
  group_selections: Record<string, string>
  custom_rules: string[]
  adblock_enabled: boolean
  cn_bypass: boolean
  ipv6_policy: VpnIpv6Policy | string
  revision: number
}

export interface VpnTemplateSummary {
  id: string
  name: string
  description: string
  group_count: number
  rule_count: number
  sha256: string
  is_default: boolean
  is_builtin?: boolean
  updated_at?: string | null
}

export interface VpnTemplateGroupDef {
  name: string
  category?: string
  default_target: string
  preferred_candidates?: string[]
  offer_direct?: boolean
  offer_reject?: boolean
  manual_only?: boolean
}

export interface VpnRuleProviderEntry {
  name?: string
  type?: string | null
  vehicleType?: string | null
  vehicle_type?: string | null
  behavior?: string | null
  format?: string | null
  ruleCount?: number | null
  rule_count?: number | null
  updatedAt?: string | null
  updated_at?: string | null
  url?: string | null
  path?: string | null
  interval?: number | null
}

export interface VpnRuleProviderDisplay {
  name: string
  behavior: string
  vehicle_type: string
  format: string | null
  rule_count: number | null
  updated_at: string | null
  url: string | null
  source: 'live' | 'template'
}

export interface VpnRuleProvidersResponse {
  providers?: Record<string, VpnRuleProviderEntry> | VpnRuleProviderEntry[]
  rule_providers?: Record<string, VpnRuleProviderEntry> | VpnRuleProviderEntry[]
}

export interface VpnTemplatePayload {
  id: string
  name: string
  description: string
  sha256: string
  updated_at?: string | null
  groups: VpnTemplateGroupDef[]
  rules: string[]
  rule_providers?: Record<string, VpnRuleProviderEntry> | null
}

export interface VpnTemplateListResponse {
  templates: VpnTemplateSummary[]
}

export interface PutAdminVpnTemplateRequest {
  name?: string | null
  description?: string | null
  raw_yaml: string
}

export interface VpnTopologyPayload {
  tenant_id: string
  user_id: string
  is_admin: boolean
  can_manage_admin?: boolean | null
  allow_direct_exit: boolean
  exits: VpnTopologyNode[]
  entries: VpnTopologyNode[]
  regions: VpnRegionGroup[]
  transit_policies: VpnTransitPolicyWire[]
  user_vpn_token: string
  credential_rev: number
  expires_at_ms: number
  profile?: VpnUserProfileWire | null
  manageable_gateways: VpnManageableGatewaySummary[]
  usage?: VpnAccountUsageSummary | null
  client_region_code?: string | null
  client_region?: string | null
  active_path?: SelectedPathSummary | null
  active_paths?: VpnActivePathInfo[]
  entry_loads?: VpnEntryLoadInfo[]
  tx_bps?: number | null
  rx_bps?: number | null
  tx_bytes?: number | null
  rx_bytes?: number | null
  bytes_tx?: number | null
  bytes_rx?: number | null
  template_id?: string | null
  template_sha256?: string | null
  available_templates?: VpnTemplateSummary[]
  core_engine?: string | null
  core_version?: string | null
  core_installed?: boolean | null
  tls_fallback_enabled?: boolean | null
  live_connections?: VpnLiveConnection[]
  rule_providers?: Record<string, VpnRuleProviderEntry> | null
  allowed_exit_node_ids?: string[]
  grant_exit_node_ids?: string[]
}

export interface PutVpnProfileRequest {
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  adblock_enabled: boolean
  cn_bypass: boolean
  ipv6_policy: string
  expected_revision?: number | null
}

export interface VpnAdminNodeView {
  node_id: string
  agent_id?: string | null
  name: string
  display_name?: string | null
  overlay_ip: string
  online: boolean
  is_exit_node: boolean
  vpn_role: VpnNodeRole
  vpn_region?: string | null
  vpn_region_label?: string | null
  vpn_public_host?: string | null
  vpn_flow_port?: number | null
  vpn_endpoints: VpnIngressEndpointSpec[]
  enabled_protocols: string[]
  has_reality_key: boolean
  has_ss2022_psk: boolean
  has_hysteria2_obfs: boolean
  vpn_traffic_multiplier?: number
  vpn_caps?: VpnCaps | null
  carrier_config?: VpnNodeCapacity | null
  carrier_usage?: VpnCarrierUsageSummary | null
}

export interface VpnAdminNodeListResponse {
  nodes: VpnAdminNodeView[]
}

export interface UpdateAdminVpnNodeRequest {
  vpn_role: VpnNodeRole
  vpn_region?: string | null
  vpn_region_label?: string | null
  vpn_public_host?: string | null
  vpn_flow_port?: number | null
  enabled_protocols?: string[]
  vpn_endpoints?: VpnIngressEndpointSpec[]
  reality_private_key?: string | null
  ss2022_server_psk?: string | null
  hysteria2_obfs_password?: string | null
  vpn_traffic_multiplier?: number | null
  carrier_config?: VpnNodeCapacity
}

export type UpdateVpnNodePayload = UpdateAdminVpnNodeRequest

export interface VpnAdminMemberGrantView {
  user_id: string
  username: string
  display_name?: string | null
  email: string
  is_admin: boolean
  allowed_exit_node_ids: string[]
  allowed_entry_node_ids: string[]
  allow_direct_exit: boolean
  credential_rev: number
  speed_limit_mbps?: number | null
  traffic_quota_bytes?: number | null
  traffic_used_bytes?: number
  traffic_reset_day?: number
  traffic_period_start_ms?: number
  next_reset_at_ms?: number
  device_limit?: number | null
  active_devices?: number
  max_concurrent_flows?: number | null
  expires_at_ms?: number | null
  suspended?: boolean
  quota_exceeded?: boolean
  updated_at?: string | null
}

export interface VpnAdminGrantListResponse {
  members: VpnAdminMemberGrantView[]
}

export interface UpdateAdminVpnGrantRequest {
  allowed_exit_node_ids: string[]
  allowed_entry_node_ids: string[]
  allow_direct_exit: boolean
  speed_limit_mbps?: number | null
  traffic_quota_bytes?: number | null
  traffic_reset_day?: number | null
  device_limit?: number | null
  max_concurrent_flows?: number | null
  expires_at_ms?: number | null
  suspended?: boolean
}

export interface VpnAdminTransitPolicyView {
  id: string
  target_exit_node_id?: string | null
  target_user_id?: string | null
  mode: VpnTransitMode
  pinned_entry_node_ids: string[]
  transit_chains?: VpnTransitChainWire[]
  fallback_to_auto?: boolean
  protocol_order: string[]
  forbid_direct_udp: boolean
  revision: number
  updated_at: string
}

export interface VpnAdminTransitPolicyListResponse {
  policies: VpnAdminTransitPolicyView[]
}

export interface UpsertTransitPolicyRequest {
  id?: string | null
  target_exit_node_id?: string | null
  target_user_id?: string | null
  mode: VpnTransitMode
  pinned_entry_node_ids: string[]
  transit_chains?: VpnTransitChainWire[]
  fallback_to_auto?: boolean
  protocol_order: string[]
  forbid_direct_udp: boolean
  delete?: boolean
}

export type VpnTrafficClass = 'interactive' | 'bulk' | 'realtime_udp' | 'udp' | string

export interface VpnEntryLoadInfo {
  // Canonical Rust `LocalVpnEntryLoad` / `EntryLoadSummary` fields
  entry_id?: string | null
  entry_name?: string | null
  zone?: string | null
  protocol?: string | null
  active_interactive?: number | null
  active_bulk?: number | null
  active_udp?: number | null
  total_flows?: number | null
  rtt_ms?: number | null
  healthy?: boolean
  bytes_tx?: number | null
  bytes_rx?: number | null
  // Legacy / server-augmented aliases
  entry_node_id?: string | null
  node_id?: string | null
  name?: string | null
  region?: string | null
  online?: boolean
  active_flows?: number | null
  interactive_flows?: number | null
  bulk_flows?: number | null
  udp_flows?: number | null
  load_ratio?: number | null
  tx_bps?: number | null
  rx_bps?: number | null
  tx_bytes?: number | null
  rx_bytes?: number | null
}

export interface VpnLiveConnectionMetadata {
  host?: string | null
  destinationIP?: string | null
  destinationPort?: string | number | null
  sourceIP?: string | null
  sourcePort?: string | number | null
  network?: string | null
  type?: string | null
  process?: string | null
  processPath?: string | null
}

export interface VpnLiveConnection {
  id?: string | null
  host?: string | null
  dst_ip?: string | null
  dst_port?: string | number | null
  destination_ip?: string | null
  destination_port?: string | number | null
  port?: string | number | null
  source_ip?: string | null
  source_port?: string | number | null
  network?: string | null
  type?: string | null
  rule?: string | null
  rule_payload?: string | null
  rulePayload?: string | null
  chains?: string[] | null
  chain?: string | null
  process?: string | null
  process_path?: string | null
  upload?: number | null
  download?: number | null
  bytes_tx?: number | null
  bytes_rx?: number | null
  tx_bytes?: number | null
  rx_bytes?: number | null
  start?: string | null
  started_at?: string | null
  metadata?: VpnLiveConnectionMetadata | null
}

export interface SelectedPathSummary {
  exit_id: string
  entry_id?: string | null
  entry_name?: string | null
  hop_names?: string[]
  chain_name?: string | null
  protocol: string
  rtt_ms?: number | null
  mode?: string
  traffic_class?: VpnTrafficClass | null
}

export interface VpnActivePathInfo {
  group: string
  target: string
  exit_node_id?: string | null
  entry_node_id?: string | null
  entry_name?: string | null
  hop_names?: string[]
  chain_name?: string | null
  transport: string
  rtt_ms?: number | null
  healthy: boolean
  traffic_class?: VpnTrafficClass | null
  tx_bps?: number | null
  rx_bps?: number | null
  tx_bytes?: number | null
  rx_bytes?: number | null
  bytes_tx?: number | null
  bytes_rx?: number | null
  active_flows?: number | null
}

export interface VpnGatewayStatusResponse {
  tenant_id: string
  agent_id: string
  agent_name: string
  online: boolean
  desired_rev: number
  enabled: boolean
  gateway_mode: VpnGatewayMode
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  lan_fail_policy: VpnLanFailPolicy
  cn_bypass: boolean
  ipv6_redir: boolean
  adblock_enabled: boolean
  dns_port: number
  allow_lan_proxy: boolean
  entitlement_user_id: string
  applied_rev: number
  apply_state: VpnGatewayApplyState
  apply_error?: string | null
  applied_at?: string | null
  active_paths: VpnActivePathInfo[]
  entry_loads?: VpnEntryLoadInfo[]
  tx_bps?: number | null
  rx_bps?: number | null
  bytes_tx?: number | null
  bytes_rx?: number | null
  live_caps?: VpnCaps | null
  core_engine?: string | null
  core_version?: string | null
  core_installed?: boolean | null
  tls_fallback_enabled?: boolean | null
  live_connections?: VpnLiveConnection[]
  rule_providers?: Record<string, VpnRuleProviderEntry> | null
  allowed_exit_node_ids?: string[]
  grant_exit_node_ids?: string[]
  lkg_rev?: number | null
  can_rollback_lkg?: boolean
  /** Authoritative `DeviceVPNService.revision` (distinct from Mihomo `applied_rev`). */
  device_vpn_revision?: number | null
  command_revision?: number | null
  revision_epoch?: number | null
}

// ── 2D Ingress Line × Exit Node Matrix, Permission Groups & Multi-Format Subscriptions ──

export type VpnMatrixTrafficClass = 'interactive' | 'bulk'
export type VpnMatrixProtocol =
  | 'ss2022'
  | 'vless-reality'
  | 'vless-reality-vision'
  | 'vless_reality_vision'
  | string
export type VpnSubscriptionFormat = 'clash' | 'shadowrocket' | 'v2ray' | 'singbox' | 'native'

export const VPN_MATRIX_PROTOCOLS: readonly { id: VpnMatrixProtocol; label: string }[] = [
  { id: 'ss2022', label: 'SS2022' },
  { id: 'vless-reality', label: 'VLESS-Reality' },
]

export const VPN_MULTIPLIER_PRESETS: readonly { ppm: number; label: string }[] = [
  { ppm: 500_000, label: '0.5x' },
  { ppm: 1_000_000, label: '1x' },
  { ppm: 2_000_000, label: '2x' },
]

export const DEFAULT_VERIFIED_IP_STALE_MS = 15 * 60 * 1000

export interface VpnLine {
  id: string
  name: string
  node_id: string
  public_host: string
  region?: string | null
  default_multiplier_ppm: number
  enabled: boolean
  online?: boolean
  notes?: string | null
}

export interface VpnExit {
  id: string
  name: string
  node_id: string
  region?: string | null
  city?: string | null
  region_label?: string | null
  verified_outbound_ip?: string | null
  verified_ip_at_ms?: number | null
  online?: boolean
  enabled: boolean
}

export interface VpnCell {
  id: string
  line_id: string
  exit_id: string
  traffic_class: VpnMatrixTrafficClass
  multiplier_ppm: number
  protocols: string[]
  public_port?: number | null
  enabled: boolean
}

export interface VpnPermissionGroup {
  id: string
  name: string
  description?: string | null
  ordered_cell_ids: string[]
  default_traffic_quota_bytes?: number | null
  default_speed_limit_mbps?: number | null
  default_device_limit?: number | null
  default_traffic_reset_day?: number | null
  updated_at_ms?: number | null
}

export interface VpnSubscriptionUrls {
  auto?: string | null
  clash?: string | null
  shadowrocket?: string | null
  v2ray?: string | null
  singbox?: string | null
  native?: string | null
  xboard_compat?: string | null
}

export interface VpnAccountLimitsView {
  status: string
  allowed: boolean
  denial_reason?: 'revoked' | 'suspended' | 'expired' | 'quota_exceeded' | string | null
  suspended: boolean
  expires_at_ms?: number | null
  traffic_quota_bytes?: number | null
  traffic_used_bytes: number
  traffic_remaining_bytes?: number | null
  traffic_reset_day: number
  next_reset_at_ms?: number | null
  speed_limit_mbps?: number | null
  device_limit?: number | null
  active_devices: number
  max_concurrent_flows?: number | null
}

export interface UserSubscriptionSummaryDto {
  id: string
  label?: string | null
  revision?: number | null
  group_ids: string[]
  extra_cell_ids?: string[]
  has_legacy_xboard_token?: boolean
  urls?: VpnSubscriptionUrls | null
}

export interface UserSubscriptionProfilesDto {
  active_subscription_id: string
  auto_subscription_url?: string | null
  custom_subscriptions: VpnCustomSubscriptionProfile[]
  revision?: number
}

export interface FabricReconcileStatus {
  business_id: string
  configured: boolean
  applied_revision: number
  edges_count: number
  converged_paths: number
  last_error?: string | null
  updated_at_ms: number
}

export interface VpnSubscriptionRecord {
  user_id: string
  id?: string
  label?: string | null
  username?: string | null
  display_name?: string | null
  email?: string | null
  group_ids: string[]
  suspended: boolean
  allow_direct_exit?: boolean
  expires_at_ms?: number | null
  traffic_quota_bytes?: number | null
  traffic_used_bytes: number
  traffic_reset_day: number
  next_reset_at_ms?: number | null
  speed_limit_mbps?: number | null
  device_limit?: number | null
  max_concurrent_flows?: number | null
  configured_max_concurrent_flows?: number | null
  active_devices?: number | null
  sub_token_rev?: number | null
  revision?: number | null
  urls?: VpnSubscriptionUrls | null
  sub_urls: VpnSubscriptionUrls
  limits?: VpnAccountLimitsView | null
  updated_at_ms?: number | null
}

export interface VpnCustomSubscriptionProfile {
  id: string
  name: string
  url: string
  updated_at_ms?: number | null
  enabled: boolean
  last_error?: string | null
}

export interface VpnUsageSummaryRow {
  user_id: string
  username?: string | null
  display_name?: string | null
  line_id: string
  line_name?: string | null
  raw_bytes: number
  billed_bytes: number
  multiplier_ppm?: number | null
  period_start_ms?: number | null
  updated_at_ms?: number | null
}

export interface VpnUserMatrixResponse {
  tenant_id?: string
  user_id?: string
  lines: VpnLine[]
  exits: VpnExit[]
  cells: VpnCell[]
  subscription?: (Partial<VpnSubscriptionRecord> & Partial<UserSubscriptionSummaryDto>) | null
  limits?: VpnAccountLimitsView | null
  profiles?: UserSubscriptionProfilesDto | null
  revision?: number
  synced_at_ms?: number | null
}

export interface VpnAdminMatrixPayload {
  lines: VpnLine[]
  exits: VpnExit[]
  cells: VpnCell[]
  revision?: number
  expected_revision?: number
  fabric_status?: FabricReconcileStatus | null
}

export interface VpnAdminGroupsResponse {
  groups: VpnPermissionGroup[]
}

export interface VpnAdminSubscriptionsResponse {
  subscriptions: VpnSubscriptionRecord[]
}

export interface SaveAdminSubscriptionRequest {
  group_ids: string[]
  suspended?: boolean
  allow_direct_exit?: boolean
  expires_at_ms?: number | null
  traffic_quota_bytes?: number | null
  traffic_reset_day?: number | null
  speed_limit_mbps?: number | null
  device_limit?: number | null
  max_concurrent_flows?: number | null
}

export interface VpnAdminUsageSummaryResponse {
  rows: VpnUsageSummaryRow[]
  period_start_ms?: number | null
}

export interface SaveCustomSubscriptionsRequest {
  active_subscription_id: string
  custom_subscriptions: VpnCustomSubscriptionProfile[]
  expected_revision?: number | null
}

export type SaveCustomSubscriptionsResponse = UserSubscriptionProfilesDto

export function formatMultiplierPpm(ppm: number | null | undefined): string {
  if (typeof ppm !== 'number' || !Number.isFinite(ppm) || ppm <= 0) return '1x'
  const factor = ppm / 1_000_000
  if (Number.isInteger(factor)) return `${factor}x`
  const rounded = Math.round(factor * 100) / 100
  return `${rounded}x`
}

export function validateCustomSubscriptionUrl(raw: string | null | undefined): string | null {
  const s = String(raw ?? '').trim()
  if (!s || s.length > 2048) return null
  if (/[\s\u0000-\u001f\u007f]/.test(s)) return null
  if (!s.startsWith('https://') && !s.startsWith('http://')) return null
  try {
    const parsed = new URL(s)
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || !parsed.hostname) {
      return null
    }
    return s
  } catch {
    return null
  }
}

export type VerifiedIpFreshness = 'fresh' | 'stale' | 'unverified'

export function classifyVerifiedIpFreshness(
  verifiedIp: string | null | undefined,
  verifiedAtMs: number | null | undefined,
  nowMs = Date.now(),
  staleAfterMs = DEFAULT_VERIFIED_IP_STALE_MS,
): VerifiedIpFreshness {
  const ip = String(verifiedIp ?? '').trim()
  if (!ip) return 'unverified'
  if (typeof verifiedAtMs !== 'number' || !Number.isFinite(verifiedAtMs) || verifiedAtMs <= 0) {
    return 'stale'
  }
  const age = nowMs - verifiedAtMs
  return age >= 0 && age <= staleAfterMs ? 'fresh' : 'stale'
}

export function normalizeSubscriptionUrls(urls?: VpnSubscriptionUrls | null): VpnSubscriptionUrls {
  const clean = (val?: string | null) => {
    const s = String(val ?? '').trim()
    return s || null
  }
  return {
    auto: clean(urls?.auto),
    clash: clean(urls?.clash),
    shadowrocket: clean(urls?.shadowrocket),
    v2ray: clean(urls?.v2ray),
    singbox: clean(urls?.singbox),
    native: clean(urls?.native),
    xboard_compat: clean(urls?.xboard_compat),
  }
}

export interface PutVpnGatewayConfigRequest {
  expected_desired_rev?: number | null
  enabled: boolean
  gateway_mode: VpnGatewayMode
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  lan_fail_policy: VpnLanFailPolicy
  cn_bypass: boolean
  ipv6_redir: boolean
  adblock_enabled: boolean
  dns_port: number
  allow_lan_proxy: boolean
  entitlement_user_id?: string | null
  allowed_exit_node_ids?: string[]
}

export interface PutVpnDeviceExitScopeRequest {
  allowed_exit_node_ids: string[]
}

export interface ProbeVpnGatewayRequest {
  group_or_exits?: string[]
  timeout_ms?: number
}

export interface VpnGatewayProbeItem {
  target_id: string
  entry_node_id?: string | null
  transport?: string | null
  rtt_ms?: number | null
  ok: boolean
  error?: string | null
}

export interface VpnGatewayProbeAnswer {
  request_id: string
  results: VpnGatewayProbeItem[]
  error?: string | null
}

// ── Dynamic Server-Hosted Template Policy Groups & Rule Matching ─────────────

export const GROUP_NODE_SELECT = '🚀 节点选择'
export const GROUP_AUTO_SELECT = '♻️ 自动选择'
export const GROUP_FAILOVER = '🔄 故障转移'
export const GROUP_LOAD_BALANCE = '⚖️ 负载均衡'
export const GROUP_DOMESTIC = '🧭 国内优先'
export const GROUP_ADBLOCK = '🛡 广告拦截'
export const GROUP_FINAL = '🐟 漏网之鱼'
export const GROUP_SHARED_AUTH = '🔐 共享认证'

export type TemplateCategory =
  | 'meta'
  | 'region'
  | 'ai'
  | 'dev_prod'
  | 'media_social'
  | 'tech_commerce_gaming'
  | 'base'

export const BUILTIN_NONE_TEMPLATE: VpnTemplatePayload = {
  id: NONE_TEMPLATE_PRESET,
  name: '极简模式',
  description: '零服务分组：仅保留核心选择、动态地区、国内优先与漏网之鱼。',
  sha256: 'builtin-none',
  updated_at: null,
  groups: [
    {
      name: GROUP_DOMESTIC,
      category: 'base',
      default_target: 'DIRECT',
      preferred_candidates: ['DIRECT', GROUP_NODE_SELECT],
      offer_direct: true,
      offer_reject: false,
      manual_only: false,
    },
    {
      name: GROUP_FINAL,
      category: 'base',
      default_target: GROUP_NODE_SELECT,
      preferred_candidates: [GROUP_NODE_SELECT, 'DIRECT'],
      offer_direct: true,
      offer_reject: false,
      manual_only: false,
    },
  ],
  rules: [
    'GEOSITE,private,DIRECT',
    'GEOIP,PRIVATE,DIRECT,no-resolve',
    'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve',
    'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'IP-CIDR,172.16.0.0/12,DIRECT,no-resolve',
    'IP-CIDR,100.64.0.0/10,DIRECT,no-resolve',
    `GEOSITE,cn,${GROUP_DOMESTIC}`,
    `GEOIP,CN,${GROUP_DOMESTIC},no-resolve`,
    `MATCH,${GROUP_FINAL}`,
  ],
}

export interface ResolvedTemplateGroup {
  name: string
  category: TemplateCategory
  kind: 'select' | 'url_test' | 'fallback' | 'load_balance'
  editable: boolean
  manualOnly?: boolean
  options: string[]
  selected: string
}

function normalizeTemplateCategory(raw?: string | null): TemplateCategory {
  const s = (raw ?? '').trim().toLowerCase()
  if (s === 'meta' || s === 'region' || s === 'ai' || s === 'base') return s
  if (s === 'dev' || s === 'dev_prod' || s === 'academic' || s === 'productivity') return 'dev_prod'
  if (s === 'streaming' || s === 'media' || s === 'social' || s === 'media_social') return 'media_social'
  if (s === 'platform' || s === 'commerce' || s === 'gaming' || s === 'finance' || s === 'tech_commerce_gaming') {
    return 'tech_commerce_gaming'
  }
  return 'base'
}

export function regionLabelForCode(code?: string | null, explicitLabel?: string | null): string {
  const lbl = (explicitLabel ?? '').trim()
  if (lbl) return lbl
  const upper = (code ?? '').trim().toUpperCase()
  const found = VPN_REGION_PRESETS.find((r) => r.code === upper)
  if (found) return found.label
  if (upper === 'UK') return '🇬🇧 英国'
  return upper ? `🌍 ${upper}` : '🌍 其它地区'
}

function pushUnique(arr: string[], val: string) {
  if (val && !arr.includes(val)) arr.push(val)
}

const META_GROUP_ORDER = new Map<string, number>([
  [GROUP_NODE_SELECT, 0],
  [GROUP_AUTO_SELECT, 1],
  [GROUP_FAILOVER, 2],
  [GROUP_LOAD_BALANCE, 3],
])

const CATCHALL_GROUP_ORDER = new Map<string, number>([
  [GROUP_DOMESTIC, 0],
  [GROUP_FINAL, 1],
  [GROUP_ADBLOCK, 2],
])

const CANONICAL_REGION_ORDER = new Map<string, number>(
  VPN_REGION_PRESETS.map((r, i) => [r.label, i]),
)

const TRAD_TO_SIMP_MAP: Record<string, string> = {
  臺: '台',
  灣: '湾',
  韓: '韩',
  國: '国',
  門: '门',
}

function normalizeXboardZh(str: string): string {
  let out = ''
  for (const ch of str) {
    out += TRAD_TO_SIMP_MAP[ch] ?? ch
  }
  return out
}

function xboardNodeSortKey(str: string): [number, string] {
  const clean = str.replace(/^[^\p{L}\p{N}]+/u, '').trim() || str
  if (/^[a-zA-Z]/.test(clean)) {
    return [0, clean.toLowerCase()]
  }
  if (/^[\u4e00-\u9fa5]/.test(clean)) {
    return [1, normalizeXboardZh(clean)]
  }
  return [2, clean.toLowerCase()]
}

/**
 * Exact JS port of XBoard `ClashMeta::compareNodeNames`:
 * English A-Z first, Chinese Pinyin A-Z second, numbers/symbols third, `DIRECT` always last.
 */
export function compareXboardNodeNames(a: string, b: string): number {
  if (a === 'DIRECT' || b === 'DIRECT') {
    return Number(a === 'DIRECT') - Number(b === 'DIRECT')
  }
  const ka = xboardNodeSortKey(a)
  const kb = xboardNodeSortKey(b)
  if (ka[0] !== kb[0]) {
    return ka[0] - kb[0]
  }
  if (ka[0] === 1) {
    const cmp = ka[1].localeCompare(kb[1], 'zh-Hans-CN-u-co-pinyin', { sensitivity: 'base' })
    if (cmp !== 0) return cmp
  }
  if (ka[1] < kb[1]) return -1
  if (ka[1] > kb[1]) return 1
  return 0
}

export function isCountryGroupName(
  name: string,
  countryGroupNames?: ReadonlySet<string>,
): boolean {
  if (!name) return false
  if (countryGroupNames?.has(name)) return true
  if (CANONICAL_REGION_ORDER.has(name)) return true
  return /^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(name) || name.startsWith('🌍 ')
}

/**
 * Exact XBoard `$choiceRank` member ranking inside `select` groups:
 * 0: Individual proxy nodes
 * 1: `📍` City/Exit groups/nodes
 * 2: Country / Region groups
 * 3: Other / Meta policy groups
 * 4: REJECT / REJECT-DROP
 * 5: DIRECT (always last)
 */
export function xboardSelectChoiceRank(
  name: string,
  ctx: {
    countryGroupNames?: ReadonlySet<string>
    allGroupNames?: ReadonlySet<string>
  } = {},
): number {
  const upper = name.trim().toUpperCase()
  if (upper === 'DIRECT') return 5
  if (upper === 'REJECT' || upper === 'REJECT-DROP') return 4
  if (name.startsWith('📍')) return 1
  if (isCountryGroupName(name, ctx.countryGroupNames)) return 2
  if (
    META_GROUP_ORDER.has(name) ||
    CATCHALL_GROUP_ORDER.has(name) ||
    ctx.allGroupNames?.has(name)
  ) {
    return 3
  }
  return 0
}

export function sortXboardSelectMembers(
  options: readonly string[],
  ctx: {
    countryGroupNames?: ReadonlySet<string>
    allGroupNames?: ReadonlySet<string>
  } = {},
): string[] {
  return [...options].sort((a, b) => {
    const ra = xboardSelectChoiceRank(a, ctx)
    const rb = xboardSelectChoiceRank(b, ctx)
    if (ra !== rb) return ra - rb
    if (ra === 3) {
      const ma = META_GROUP_ORDER.get(a)
      const mb = META_GROUP_ORDER.get(b)
      if (ma !== undefined && mb !== undefined) return ma - mb
      if (ma !== undefined) return -1
      if (mb !== undefined) return 1
    }
    return compareXboardNodeNames(a, b)
  })
}

/**
 * Exact XBoard/router group ordering tier:
 * 0: Meta (`🚀 节点选择`, `♻️ 自动选择`, `🔄 故障转移`, `⚖️ 负载均衡`)
 * 1: Country / Region groups
 * 2: `📍` City/Exit groups
 * 3: Business / Service groups (declared template order preserved)
 * 4: Catch-all / Fixed (`🧭 国内优先`, `🐟 漏网之鱼`, `🛡 广告拦截`)
 */
export function xboardGroupOrderTier(
  group: Pick<ResolvedTemplateGroup, 'name' | 'category'>,
  countryGroupNames?: ReadonlySet<string>,
): number {
  if (META_GROUP_ORDER.has(group.name)) return 0
  if (CATCHALL_GROUP_ORDER.has(group.name)) return 4
  if (group.name.startsWith('📍')) return 2
  if (group.category === 'region' || isCountryGroupName(group.name, countryGroupNames)) return 1
  return 3
}

export function sortXboardGroups<T extends Pick<ResolvedTemplateGroup, 'name' | 'category'>>(
  groups: readonly T[],
  countryGroupNames?: ReadonlySet<string>,
): T[] {
  return groups
    .map((group, idx) => ({ group, idx }))
    .sort((a, b) => {
      const ta = xboardGroupOrderTier(a.group, countryGroupNames)
      const tb = xboardGroupOrderTier(b.group, countryGroupNames)
      if (ta !== tb) return ta - tb
      if (ta === 0) {
        return (META_GROUP_ORDER.get(a.group.name) ?? 99) - (META_GROUP_ORDER.get(b.group.name) ?? 99)
      }
      if (ta === 1) {
        const ia = CANONICAL_REGION_ORDER.get(a.group.name) ?? 999
        const ib = CANONICAL_REGION_ORDER.get(b.group.name) ?? 999
        if (ia !== ib) return ia - ib
        return compareXboardNodeNames(a.group.name, b.group.name)
      }
      if (ta === 2) {
        return compareXboardNodeNames(a.group.name, b.group.name)
      }
      if (ta === 4) {
        return (
          (CATCHALL_GROUP_ORDER.get(a.group.name) ?? 99) -
          (CATCHALL_GROUP_ORDER.get(b.group.name) ?? 99)
        )
      }
      return a.idx - b.idx
    })
    .map(({ group }) => group)
}

function normalizeProviderVehicle(raw?: string | null): string {
  const s = (raw ?? '').trim()
  if (!s) return 'HTTP'
  const lower = s.toLowerCase()
  if (lower === 'http' || lower === 'https') return 'HTTP'
  if (lower === 'file') return 'File'
  if (lower === 'inline') return 'Inline'
  return s.toUpperCase()
}

function normalizeProviderBehavior(raw?: string | null): string {
  const s = (raw ?? '').trim().toLowerCase()
  if (s === 'domain' || s === 'ipcidr' || s === 'classical') return s
  return s || 'domain'
}

export function extractVpnRuleProviders(sources: {
  live?: Record<string, VpnRuleProviderEntry> | VpnRuleProviderEntry[] | null
  template?: Record<string, VpnRuleProviderEntry> | null
  templateUpdatedAt?: string | null
}): VpnRuleProviderDisplay[] {
  const byName = new Map<string, VpnRuleProviderDisplay>()

  const ingestMap = (
    raw: Record<string, VpnRuleProviderEntry> | VpnRuleProviderEntry[] | null | undefined,
    source: 'live' | 'template',
    fallbackUpdatedAt: string | null,
  ) => {
    if (!raw) return
    const entries: [string, VpnRuleProviderEntry][] = Array.isArray(raw)
      ? raw.map((item, idx) => [String(item?.name || `provider-${idx}`), item])
      : Object.entries(raw)

    for (const [key, entry] of entries) {
      if (!entry || typeof entry !== 'object') continue
      const name = String(entry.name || key).trim()
      if (!name) continue
      const existing = byName.get(name)
      const rawCount = entry.rule_count ?? entry.ruleCount
      const ruleCount =
        typeof rawCount === 'number' && Number.isFinite(rawCount) && rawCount >= 0
          ? Math.round(rawCount)
          : existing?.rule_count ?? null
      const updatedAt =
        String(entry.updated_at ?? entry.updatedAt ?? '').trim() ||
        existing?.updated_at ||
        fallbackUpdatedAt ||
        null
      const vehicleRaw = entry.vehicle_type ?? entry.vehicleType ?? entry.type
      const formatRaw = String(entry.format ?? '').trim()
      byName.set(name, {
        name,
        behavior: normalizeProviderBehavior(entry.behavior ?? existing?.behavior),
        vehicle_type: vehicleRaw ? normalizeProviderVehicle(vehicleRaw) : existing?.vehicle_type ?? 'HTTP',
        format: formatRaw ? formatRaw.toUpperCase() : existing?.format ?? null,
        rule_count: ruleCount,
        updated_at: updatedAt,
        url: String(entry.url ?? '').trim() || existing?.url || null,
        source: source === 'live' ? 'live' : existing?.source ?? 'template',
      })
    }
  }

  ingestMap(sources.template, 'template', sources.templateUpdatedAt ?? null)
  ingestMap(sources.live, 'live', null)

  return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name))
}

/**
 * Resolve visible policy groups strictly constrained to the user's RBAC-filtered
 * exits & regions from `VpnTopologyPayload`, driven dynamically by a server-hosted
 * `VpnTemplatePayload` (or falling back to `BUILTIN_NONE_TEMPLATE` for `"none"`).
 */
export function buildVisibleTemplateGroups(
  topology: Pick<VpnTopologyPayload, 'exits' | 'regions'> | null | undefined,
  templateOrPreset: VpnTemplatePayload | string | null | undefined,
  selections: Record<string, string> = {},
): ResolvedTemplateGroup[] {
  const isPayload = typeof templateOrPreset === 'object' && templateOrPreset !== null
  const activeTemplate: VpnTemplatePayload = isPayload
    ? templateOrPreset
    : BUILTIN_NONE_TEMPLATE

  const exits = topology?.exits ?? []
  const exitDisplayNames = exits.map((e) => `📍 ${e.name}`)
  const exitById = new Map(exits.map((e) => [e.node_id, `📍 ${e.name}`]))

  const regionBuckets = new Map<string, string[]>()
  for (const r of topology?.regions ?? []) {
    const label = regionLabelForCode(r.region, r.label)
    const members = (r.exit_node_ids ?? [])
      .map((id) => exitById.get(id))
      .filter((x): x is string => Boolean(x))
    if (members.length > 0) {
      regionBuckets.set(label, members)
    }
  }
  for (const e of exits) {
    const label = regionLabelForCode(e.region, e.region_label)
    const list = regionBuckets.get(label) ?? []
    pushUnique(list, `📍 ${e.name}`)
    regionBuckets.set(label, list)
  }

  // Order regions canonically matching VPN_REGION_PRESETS first, then custom labels.
  const canonicalOrder = new Map(VPN_REGION_PRESETS.map((r, i) => [r.label, i]))
  const regionNames = [...regionBuckets.keys()].sort((a, b) => {
    const ia = canonicalOrder.get(a) ?? 999
    const ib = canonicalOrder.get(b) ?? 999
    return ia !== ib ? ia - ib : a.localeCompare(b)
  })
  const visibleRegionSet = new Set(regionNames)
  const visibleExitSet = new Set(exitDisplayNames)
  const knownDynamicNames = new Set(activeTemplate.groups.map((g) => g.name))
  const allSelectGroupNames = new Set<string>([
    GROUP_NODE_SELECT,
    GROUP_AUTO_SELECT,
    GROUP_FAILOVER,
    GROUP_LOAD_BALANCE,
    GROUP_DOMESTIC,
    GROUP_ADBLOCK,
    GROUP_FINAL,
    ...regionNames,
    ...knownDynamicNames,
  ])
  const choiceRankCtx = {
    countryGroupNames: visibleRegionSet,
    allGroupNames: allSelectGroupNames,
  }

  const groups: ResolvedTemplateGroup[] = []

  // 1. Meta groups
  const mainOptsRaw: string[] = []
  for (const m of [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE]) pushUnique(mainOptsRaw, m)
  for (const r of regionNames) pushUnique(mainOptsRaw, r)
  for (const e of exitDisplayNames) pushUnique(mainOptsRaw, e)
  pushUnique(mainOptsRaw, 'DIRECT')

  const mainSel = selections[GROUP_NODE_SELECT]
  const resolvedMainSel =
    mainSel && mainOptsRaw.includes(mainSel) ? mainSel : mainOptsRaw[0] || 'DIRECT'
  const mainOpts = sortXboardSelectMembers(mainOptsRaw, choiceRankCtx)
  groups.push({
    name: GROUP_NODE_SELECT,
    category: 'meta',
    kind: 'select',
    editable: true,
    options: mainOpts,
    selected: resolvedMainSel,
  })
  groups.push({
    name: GROUP_AUTO_SELECT,
    category: 'meta',
    kind: 'url_test',
    editable: false,
    options: exitDisplayNames,
    selected: exitDisplayNames[0] || 'DIRECT',
  })
  groups.push({
    name: GROUP_FAILOVER,
    category: 'meta',
    kind: 'fallback',
    editable: false,
    options: exitDisplayNames,
    selected: exitDisplayNames[0] || 'DIRECT',
  })
  groups.push({
    name: GROUP_LOAD_BALANCE,
    category: 'meta',
    kind: 'load_balance',
    editable: false,
    options: exitDisplayNames,
    selected: exitDisplayNames[0] || 'DIRECT',
  })

  // 2. Dynamic visible region groups (Rust `compile_dynamic_template` emits `PolicyGroupKind::UrlTest`)
  for (const regionName of regionNames) {
    const members = regionBuckets.get(regionName) ?? []
    const chosen = selections[regionName]
    groups.push({
      name: regionName,
      category: 'region',
      kind: 'url_test',
      editable: false,
      options: members,
      selected: chosen && members.includes(chosen) ? chosen : members[0] || 'DIRECT',
    })
  }

  // 3. Dynamic groups from downloaded server template (or BUILTIN_NONE_TEMPLATE)
  const emittedNames = new Set(groups.map((g) => g.name))

  const isCandidateAvailable = (cand: string, manualOnly: boolean): boolean => {
    if (!cand) return false
    if (cand === 'DIRECT' || cand === 'REJECT') return true
    if (
      cand === GROUP_NODE_SELECT ||
      cand === GROUP_AUTO_SELECT ||
      cand === GROUP_FAILOVER ||
      cand === GROUP_LOAD_BALANCE
    ) {
      return !manualOnly
    }
    if (manualOnly && visibleRegionSet.has(cand)) return false
    if (visibleRegionSet.has(cand) || visibleExitSet.has(cand)) return true
    if (knownDynamicNames.has(cand)) return true
    return false
  }

  for (const def of activeTemplate.groups) {
    if (!def.name || emittedNames.has(def.name)) continue
    emittedNames.add(def.name)
    const manualOnly = def.manual_only === true || (def.manual_only !== false && def.name === GROUP_SHARED_AUTH)
    const opts: string[] = []

    if (manualOnly) {
      // Strictly match Rust `compile_dynamic_template` & `mihomo_config`:
      // concrete fixed exits + valid non-auto preferred candidates + optional DIRECT/REJECT;
      // never inject auto-switching groups (`🚀 节点选择`, `♻️ 自动选择`, regions, failover, LB).
      for (const cand of def.preferred_candidates ?? []) {
        if (cand !== def.name && isCandidateAvailable(cand, true)) {
          pushUnique(opts, cand)
        }
      }
      for (const e of exitDisplayNames) pushUnique(opts, e)
      if (def.offer_direct !== false || opts.length === 0) pushUnique(opts, 'DIRECT')
      if (def.offer_reject) pushUnique(opts, 'REJECT')
    } else if (def.name === GROUP_ADBLOCK) {
      pushUnique(opts, 'REJECT')
      pushUnique(opts, 'DIRECT')
    } else if (def.name === GROUP_DOMESTIC) {
      for (const cand of def.preferred_candidates ?? []) {
        if (cand !== def.name && isCandidateAvailable(cand, false)) {
          pushUnique(opts, cand)
        }
      }
      pushUnique(opts, 'DIRECT')
      pushUnique(opts, GROUP_NODE_SELECT)
    } else {
      for (const cand of def.preferred_candidates ?? []) {
        if (cand !== def.name && isCandidateAvailable(cand, false)) {
          pushUnique(opts, cand)
        }
      }
      if (opts.length === 0) {
        if (def.default_target && def.default_target !== def.name && isCandidateAvailable(def.default_target, false)) {
          pushUnique(opts, def.default_target)
        } else {
          pushUnique(opts, GROUP_NODE_SELECT)
        }
      }
      pushUnique(opts, GROUP_NODE_SELECT)
      pushUnique(opts, GROUP_AUTO_SELECT)
      for (const r of regionNames) pushUnique(opts, r)
      for (const e of exitDisplayNames) pushUnique(opts, e)
      if (def.offer_direct !== false) pushUnique(opts, 'DIRECT')
      if (def.offer_reject) pushUnique(opts, 'REJECT')
    }

    // Match Rust `templates.rs:430-437`: compute default selection BEFORE XBoard `$choiceRank` sorting
    // so the first visible preferred candidate (e.g. `🇯🇵 日本` or `DIRECT`) stays the default.
    const chosen = selections[def.name]
    const resolved = chosen && opts.includes(chosen) ? chosen : opts[0] || GROUP_NODE_SELECT
    const sortedOpts = sortXboardSelectMembers(opts, choiceRankCtx)

    groups.push({
      name: def.name,
      category: normalizeTemplateCategory(def.category),
      kind: 'select',
      editable: true,
      manualOnly,
      options: sortedOpts,
      selected: resolved,
    })
  }

  return sortXboardGroups(groups, visibleRegionSet)
}

export const MAX_CUSTOM_RULES = 512
export const MAX_CUSTOM_RULE_LEN = 256
const MAX_RULE_TEST_RAW_LEN = 2048
const MAX_RULE_TEST_HOST_LEN = 255

const SUPPORTED_VPN_RULE_TYPES = new Set([
  'DOMAIN',
  'DOMAIN-SUFFIX',
  'DOMAIN-KEYWORD',
  'DOMAIN-GLOB',
  'DOMAIN-REGEX',
  'IP-CIDR',
  'IP-CIDR6',
  'GEOIP',
  'GEOSITE',
  'MATCH',
  'FINAL',
])

const GEOSITE_PRIVATE_DOMAINS: readonly string[] = [
  'home.arpa',
  'internal',
  'intranet',
  'lan',
  'local',
  'localdomain',
  'localhost',
]

// Exact parity with `crates/vpn-core/src/geosite.rs` (`GEOSITE_ADS`).
const GEOSITE_ADS_DOMAINS: readonly string[] = [
  'ad.qq.com',
  'adjust.com',
  'adnxs.com',
  'ads.facebook.com',
  'ads.tiktok.com',
  'ads.twitter.com',
  'adservice.google.com',
  'adsrvr.org',
  'applovin.com',
  'appsflyer.com',
  'branch.io',
  'chartboost.com',
  'cpro.baidu.com',
  'criteo.com',
  'doubleclick.net',
  'e.qq.com',
  'flurry.com',
  'gdt.qq.com',
  'google-analytics.com',
  'googleadservices.com',
  'googlesyndication.com',
  'hm.baidu.com',
  'inmobi.com',
  'ironsrc.com',
  'mmstat.com',
  'mopub.com',
  'openx.net',
  'outbrain.com',
  'pangolin-sdk-toutiao.com',
  'pglstatp-toutiao.com',
  'pos.baidu.com',
  'pubmatic.com',
  'rubiconproject.com',
  'scorecardresearch.com',
  'taboola.com',
  'tanx.com',
  'umeng.com',
  'unityads.unity3d.com',
  'vungle.com',
]

const GEOSITE_PRIVATE_SET = new Set(GEOSITE_PRIVATE_DOMAINS)
const GEOSITE_ADS_SET = new Set(GEOSITE_ADS_DOMAINS)

function domainMatchesSuffixSet(domain: string, set: ReadonlySet<string>): boolean {
  let slice = domain.trim().replace(/\.+$/, '').toLowerCase()
  if (!slice) return false
  while (slice) {
    if (set.has(slice)) return true
    const dot = slice.indexOf('.')
    if (dot < 0 || dot + 1 >= slice.length) return false
    slice = slice.slice(dot + 1)
  }
  return false
}

export interface ParsedVpnRuleRow {
  type: string
  payload: string
  target: string
  noResolve?: boolean
  raw: string
  source: 'custom' | 'template'
}

export function parseVpnRuleLine(
  rawLine: string,
  source: 'custom' | 'template' = 'template',
): ParsedVpnRuleRow | null {
  const raw = (rawLine ?? '').trim()
  if (!raw || raw.startsWith('#')) return null
  const parts = raw.split(',').map((p) => p.trim())
  if (parts.length < 2) return null
  const type = parts[0].toUpperCase()
  if (type === 'MATCH' || type === 'FINAL') {
    if (!parts[1]) return null
    return { type: 'MATCH', payload: '*', target: parts[1], raw, source }
  }
  if (parts.length < 3 || !parts[1] || !parts[2]) return null
  const noResolve = parts.slice(3).some((p) => p.toLowerCase() === 'no-resolve')
  return {
    type,
    payload: parts[1],
    target: parts[2],
    noResolve,
    raw,
    source,
  }
}

/**
 * Linear two-pointer glob matcher matching Rust `crates/vpn-core/src/rules.rs`:
 * `*` matches 0+ chars, `?` matches 1 non-`.` char.
 */
function globMatchLinear(text: string, pat: string): boolean {
  let ti = 0
  let pi = 0
  let starPi = -1
  let starTi = 0

  while (ti < text.length) {
    if (pi < pat.length && (pat[pi] === text[ti] || (pat[pi] === '?' && text[ti] !== '.'))) {
      ti += 1
      pi += 1
    } else if (pi < pat.length && pat[pi] === '*') {
      starPi = pi
      starTi = ti
      pi += 1
    } else if (starPi >= 0) {
      pi = starPi + 1
      starTi += 1
      ti = starTi
    } else {
      return false
    }
  }
  while (pi < pat.length && pat[pi] === '*') {
    pi += 1
  }
  return pi === pat.length
}

/**
 * Match a normalized lowercase domain against a ClashMeta glob pattern:
 * - Leading `+.` matches either the full domain or any dot-aligned subdomain suffix.
 * - `*` matches zero or more chars; `?` matches any single non-`.` char.
 */
export function domainMatchesGlob(domain: string, pattern: string): boolean {
  const d = domain.replace(/\.+$/, '').toLowerCase()
  const p = pattern.replace(/\.+$/, '').toLowerCase()
  if (!d || !p) return false
  if (p.startsWith('+.')) {
    const rest = p.slice(2)
    if (!rest) return false
    if (globMatchLinear(d, rest)) return true
    for (let idx = 0; idx < d.length; idx++) {
      if (d[idx] === '.' && idx + 1 < d.length) {
        if (globMatchLinear(d.slice(idx + 1), rest)) return true
      }
    }
    return false
  }
  return globMatchLinear(d, p)
}

/**
 * Exact linear port of Rust `clashmeta_regex_to_glob` (`crates/vpn-core/src/rules.rs:382-462`).
 * Fails closed (`null`) on any unhandled regex metacharacter (zero ReDoS risk).
 */
export function clashmetaRegexToGlob(raw: string): string | null {
  let s = (raw ?? '').trim()
  if (!s || s.length > MAX_CUSTOM_RULE_LEN) return null
  let out = ''
  if (s.startsWith('(^|\\.)')) {
    out += '+.'
    s = s.slice(6)
  } else if (s.startsWith('^')) {
    s = s.slice(1)
  }
  if (s.endsWith('$')) {
    s = s.slice(0, -1)
  }

  let i = 0
  while (i < s.length) {
    const ch = s[i]
    if (ch === '\\') {
      if (i + 1 >= s.length) return null
      const next = s[i + 1]
      if (next === '.' || next === '-' || next === '_') {
        out += next
      } else {
        return null
      }
      i += 2
    } else if (ch === '.' && i + 1 < s.length && s[i + 1] === '+') {
      out += '?*'
      i += 2
    } else if (ch === '.' && i + 1 < s.length && s[i + 1] === '*') {
      out += '*'
      i += 2
    } else if (ch === '[') {
      const closeBracket = s.indexOf(']', i + 1)
      if (closeBracket < 0) return null
      const cls = s.slice(i + 1, closeBracket)
      if (
        cls !== '0-9A-Za-z' &&
        cls !== '0-9a-zA-Z' &&
        cls !== 'A-Za-z0-9' &&
        cls !== 'a-zA-Z0-9' &&
        cls !== 'a-z0-9' &&
        cls !== '0-9a-z'
      ) {
        return null
      }
      const afterIdx = closeBracket + 1
      if (afterIdx < s.length && s[afterIdx] === '{') {
        const closeBrace = s.indexOf('}', afterIdx + 1)
        if (closeBrace < 0) return null
        const countStr = s.slice(afterIdx + 1, closeBrace)
        if (!/^\d{1,2}$/.test(countStr)) return null
        const count = Number(countStr)
        if (count <= 0 || count > 64) return null
        out += '?'.repeat(count)
        i = closeBrace + 1
      } else if (afterIdx < s.length && s[afterIdx] === '+') {
        out += '?*'
        i = afterIdx + 1
      } else if (afterIdx < s.length && s[afterIdx] === '*') {
        out += '*'
        i = afterIdx + 1
      } else {
        out += '?'
        i = afterIdx
      }
    } else if (/^[A-Za-z0-9_-]$/.test(ch)) {
      out += ch.toLowerCase()
      i += 1
    } else {
      return null
    }
  }
  if (!out || out === '+.') return null
  return out
}

function parseIpv4ToUint(ip: string): number | null {
  const parts = ip.split('.')
  if (parts.length !== 4) return null
  let out = 0
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null
    const n = Number(part)
    if (n < 0 || n > 255) return null
    out = (out << 8) | n
  }
  return out >>> 0
}

function parseIpv4Cidr(cidr: string): { net: number; prefix: number } | null {
  const parts = cidr.split('/')
  if (parts.length !== 2) return null
  const [netStr, prefixStr] = parts
  if (!/^(?:0|[1-9]\d?)$/.test(prefixStr)) return null
  const prefix = Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null
  const net = parseIpv4ToUint(netStr)
  if (net === null) return null
  return { net, prefix }
}

function matchIpv4CidrNum(ipNum: number, cidr: string): boolean {
  const parsed = parseIpv4Cidr(cidr)
  if (!parsed) return false
  if (parsed.prefix === 0) return true
  const mask = (~0 << (32 - parsed.prefix)) >>> 0
  return (ipNum & mask) === (parsed.net & mask)
}

function parseIpv6GroupList(raw: string, allowEmbeddedIpv4: boolean): number[] | null {
  if (!raw) return []
  const parts = raw.split(':')
  const vals: number[] = []
  for (let i = 0; i < parts.length; i++) {
    const seg = parts[i]
    if (!seg) return null
    if (allowEmbeddedIpv4 && i === parts.length - 1 && seg.includes('.')) {
      const v4 = parseIpv4ToUint(seg)
      if (v4 === null) return null
      vals.push((v4 >>> 16) & 0xffff, v4 & 0xffff)
    } else {
      if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null
      vals.push(parseInt(seg, 16))
    }
  }
  return vals
}

export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  const ip = (rawIp ?? '').trim()
  if (!ip || ip.length > 45 || !ip.includes(':')) return null
  const halves = ip.split('::')
  if (halves.length > 2) return null
  let groups: number[]
  if (halves.length === 2) {
    const left = parseIpv6GroupList(halves[0], false)
    const right = parseIpv6GroupList(halves[1], true)
    if (!left || !right) return null
    const missing = 8 - left.length - right.length
    if (missing < 1) return null
    groups = [...left, ...new Array<number>(missing).fill(0), ...right]
  } else {
    const parsed = parseIpv6GroupList(halves[0], true)
    if (!parsed || parsed.length !== 8) return null
    groups = parsed
  }
  let out = 0n
  for (const g of groups) {
    out = (out << 16n) | BigInt(g)
  }
  return out
}

function parseIpv6Cidr(cidr: string): { net: bigint; prefix: number } | null {
  const parts = cidr.split('/')
  if (parts.length !== 2) return null
  const [netStr, prefixStr] = parts
  if (!/^(?:0|[1-9]\d{0,2})$/.test(prefixStr)) return null
  const prefix = Number(prefixStr)
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > 128) return null
  const net = parseIpv6ToBigInt(netStr)
  if (net === null) return null
  return { net, prefix }
}

function matchIpv6CidrVal(ipVal: bigint, cidr: string): boolean {
  const parsed = parseIpv6Cidr(cidr)
  if (!parsed) return false
  if (parsed.prefix === 0) return true
  const shift = BigInt(128 - parsed.prefix)
  return (ipVal >> shift) === (parsed.net >> shift)
}

/**
 * Exact parity with Rust `geoip_cn::is_safety_bypass_ip` + `geoip_cn::is_private_ip`
 * (`crates/vpn-core/src/geoip_cn.rs:288-338`). Explicitly excludes Fake-IP `198.18.0.0/15`.
 */
function isPrivateOrLoopbackIpv4(ipNum: number): boolean {
  const a = (ipNum >>> 24) & 0xff
  const b = (ipNum >>> 16) & 0xff
  const c = (ipNum >>> 8) & 0xff
  if (a === 198 && (b === 18 || b === 19)) return false
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && (b & 0xc0) === 64) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 168) ||
    a >= 224
  )
}

function isPrivateOrLoopbackIpv6(ipVal: bigint): boolean {
  if (ipVal === 0n || ipVal === 1n) return true
  const s0 = Number((ipVal >> 112n) & 0xffffn)
  return (
    (s0 & 0xff00) === 0xff00 || // multicast ff00::/8
    (s0 & 0xfe00) === 0xfc00 || // ULA fc00::/7
    (s0 & 0xffc0) === 0xfe80    // link-local fe80::/10
  )
}

export type CustomRuleValidationErrorCode =
  | 'empty'
  | 'tooLong'
  | 'controlChars'
  | 'tooMany'
  | 'format'
  | 'unsupportedType'
  | 'invalidCidr'
  | 'invalidCidr6'
  | 'invalidRegex'

export type CustomRuleValidationResult =
  | { ok: true; normalized: string; parsed: ParsedVpnRuleRow }
  | { ok: false; code: CustomRuleValidationErrorCode; detail?: string }

function utf8ByteLength(str: string): number {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(str).length
  }
  return str.length
}

/**
 * Validate a single custom routing rule before adding it so malformed rules cannot
 * silently disappear from the rules table or fail server validation.
 */
export function validateVpnCustomRuleLine(
  rawLine: string,
  existingCount = 0,
): CustomRuleValidationResult {
  const trimmed = (rawLine ?? '').trim()
  if (!trimmed || trimmed.startsWith('#')) {
    return { ok: false, code: 'empty' }
  }
  if (existingCount >= MAX_CUSTOM_RULES) {
    return { ok: false, code: 'tooMany', detail: String(MAX_CUSTOM_RULES) }
  }
  if (utf8ByteLength(trimmed) > MAX_CUSTOM_RULE_LEN) {
    return { ok: false, code: 'tooLong', detail: String(MAX_CUSTOM_RULE_LEN) }
  }
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i)
    if (code < 0x20 || code === 0x7f) {
      return { ok: false, code: 'controlChars' }
    }
  }
  const parsed = parseVpnRuleLine(trimmed, 'custom')
  if (!parsed) {
    return { ok: false, code: 'format' }
  }
  if (!SUPPORTED_VPN_RULE_TYPES.has(parsed.type)) {
    return { ok: false, code: 'unsupportedType', detail: parsed.type }
  }
  switch (parsed.type) {
    case 'DOMAIN': {
      const norm = parsed.payload.replace(/\.+$/, '')
      if (!norm) return { ok: false, code: 'format' }
      break
    }
    case 'DOMAIN-SUFFIX': {
      const norm = parsed.payload.replace(/^\.+/, '').replace(/\.+$/, '')
      if (!norm) return { ok: false, code: 'format' }
      break
    }
    case 'DOMAIN-GLOB': {
      const norm = parsed.payload.replace(/\.+$/, '')
      if (!norm || norm === '+.') return { ok: false, code: 'format' }
      break
    }
    case 'DOMAIN-REGEX': {
      if (clashmetaRegexToGlob(parsed.payload) === null) {
        return { ok: false, code: 'invalidRegex', detail: parsed.payload }
      }
      break
    }
    case 'IP-CIDR': {
      if (parseIpv4Cidr(parsed.payload) === null) {
        return { ok: false, code: 'invalidCidr', detail: parsed.payload }
      }
      break
    }
    case 'IP-CIDR6': {
      if (parseIpv6Cidr(parsed.payload) === null) {
        return { ok: false, code: 'invalidCidr6', detail: parsed.payload }
      }
      break
    }
  }
  return { ok: true, normalized: trimmed, parsed }
}

export type RuleMatchStatus = 'matched' | 'unsupported' | 'unmatched'

export type RuleMatchReason =
  | 'private_ip'
  | 'adblock'
  | 'route_mode_direct'
  | 'route_mode_global'
  | 'rule'
  | 'server_side_geosite'
  | 'server_side_geoip'
  | 'fallback'

export interface EvaluateVpnRuleOptions {
  routeMode?: VpnRouteMode
  adblockEnabled?: boolean
  activeGroup?: string
}

export interface RuleMatchEvaluation {
  query: string
  matched: boolean
  status: RuleMatchStatus
  unsupported: boolean
  reason: RuleMatchReason
  rule: ParsedVpnRuleRow | null
  unsupportedRules: ParsedVpnRuleRow[]
  target: string
  fallbackTarget?: string | null
}

function normalizeRuleTestQuery(rawQuery: string): {
  query: string
  ipv4Num: number | null
  ipv6Val: bigint | null
} | null {
  const bounded = (rawQuery ?? '').trim().slice(0, MAX_RULE_TEST_RAW_LEN)
  if (!bounded) return null

  let q = bounded
  // Linear scheme strip (no backtracking regex).
  const schemeSep = q.indexOf('://')
  if (schemeSep > 0 && schemeSep <= 16) {
    const scheme = q.slice(0, schemeSep)
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*$/.test(scheme)) {
      q = q.slice(schemeSep + 3)
    }
  }
  // Strip path, query, fragment linearly.
  let end = q.length
  for (let i = 0; i < q.length; i++) {
    const ch = q[i]
    if (ch === '/' || ch === '?' || ch === '#') {
      end = i
      break
    }
  }
  q = q.slice(0, end)
  // Strip userinfo if present.
  const atIdx = q.lastIndexOf('@')
  if (atIdx >= 0) {
    q = q.slice(atIdx + 1)
  }
  q = q.trim()
  if (!q) return null

  // Handle bracketed IPv6 host `[2001:db8::1]:443`
  if (q.startsWith('[')) {
    const close = q.indexOf(']')
    if (close <= 1) return null
    q = q.slice(1, close)
    const pct = q.indexOf('%')
    if (pct >= 0) q = q.slice(0, pct)
  } else {
    const pct = q.indexOf('%')
    const candidateWithoutZone = pct >= 0 ? q.slice(0, pct) : q
    if (parseIpv6ToBigInt(candidateWithoutZone) !== null) {
      q = candidateWithoutZone
    } else {
      const firstColon = q.indexOf(':')
      const lastColon = q.lastIndexOf(':')
      if (firstColon > 0 && firstColon === lastColon) {
        q = q.slice(0, firstColon)
      }
    }
  }

  q = q.trim().toLowerCase()
  if (!q || q.length > MAX_RULE_TEST_HOST_LEN) return null

  const ipv6Val = parseIpv6ToBigInt(q)
  if (ipv6Val !== null) {
    return { query: q, ipv4Num: null, ipv6Val }
  }
  const ipv4Num = parseIpv4ToUint(q)
  if (ipv4Num !== null) {
    return { query: q, ipv4Num, ipv6Val: null }
  }
  // Domain: strip trailing dot(s) linearly.
  let endDot = q.length
  while (endDot > 0 && q[endDot - 1] === '.') endDot -= 1
  q = q.slice(0, endDot)
  if (!q) return null
  return { query: q, ipv4Num: null, ipv6Val: null }
}

/**
 * Pure client-side Surge-grade rule tester aligned with Rust `crates/vpn-core/src/rules.rs`:
 * enforces mandatory private/loopback IP DIRECT bypass, global AdBlock, route mode
 * (`direct`/`global`/`rule`), custom-before-template precedence, IPv4/IPv6 CIDR,
 * trailing-dot normalization, `DOMAIN-GLOB` (`+.`, `?`, `*`), `DOMAIN-REGEX`, and
 * explicit `status: 'unsupported'` indicators when encountering server/agent-side
 * `GEOSITE`/`GEOIP` rules.
 */
export function evaluateVpnRuleMatch(
  rawQuery: string,
  customRules: readonly string[],
  templateRules: readonly string[],
  options: EvaluateVpnRuleOptions = {},
): RuleMatchEvaluation | null {
  const parsedQuery = normalizeRuleTestQuery(rawQuery)
  if (!parsedQuery) return null
  const { query: q, ipv4Num, ipv6Val } = parsedQuery
  const isIpv4 = ipv4Num !== null
  const isIpv6 = ipv6Val !== null
  const isIp = isIpv4 || isIpv6

  // 0. Non-overridable safety & private/loopback IP bypass (matches Rust `rules.rs:330-342`).
  if ((isIpv4 && isPrivateOrLoopbackIpv4(ipv4Num)) || (isIpv6 && isPrivateOrLoopbackIpv6(ipv6Val))) {
    return {
      query: q,
      matched: true,
      status: 'matched',
      unsupported: false,
      reason: 'private_ip',
      rule: null,
      unsupportedRules: [],
      target: 'DIRECT',
      fallbackTarget: null,
    }
  }

  // 1. Global AdBlock (matches Rust `rules.rs:344-350`).
  if (options.adblockEnabled === true && !isIp && domainMatchesSuffixSet(q, GEOSITE_ADS_SET)) {
    return {
      query: q,
      matched: true,
      status: 'matched',
      unsupported: false,
      reason: 'adblock',
      rule: null,
      unsupportedRules: [],
      target: 'REJECT',
      fallbackTarget: null,
    }
  }

  // 2. Route mode short-circuits (`direct` / `global`).
  const routeMode = options.routeMode ?? 'rule'
  if (routeMode === 'direct') {
    return {
      query: q,
      matched: true,
      status: 'matched',
      unsupported: false,
      reason: 'route_mode_direct',
      rule: null,
      unsupportedRules: [],
      target: 'DIRECT',
      fallbackTarget: null,
    }
  }
  if (routeMode === 'global') {
    return {
      query: q,
      matched: true,
      status: 'matched',
      unsupported: false,
      reason: 'route_mode_global',
      rule: null,
      unsupportedRules: [],
      target: options.activeGroup || GROUP_NODE_SELECT,
      fallbackTarget: null,
    }
  }

  // 3. Rule mode: custom rules first, then template rules in exact precedence order.
  const rows: ParsedVpnRuleRow[] = []
  for (const r of customRules) {
    const parsed = parseVpnRuleLine(r, 'custom')
    if (parsed) rows.push(parsed)
  }
  for (const r of templateRules) {
    const parsed = parseVpnRuleLine(r, 'template')
    if (parsed) rows.push(parsed)
  }

  const unsupportedRules: ParsedVpnRuleRow[] = []
  const buildUnsupportedResult = (fallbackTarget: string): RuleMatchEvaluation => {
    const first = unsupportedRules[0]
    return {
      query: q,
      matched: false,
      status: 'unsupported',
      unsupported: true,
      reason: first.type === 'GEOIP' ? 'server_side_geoip' : 'server_side_geosite',
      rule: first,
      unsupportedRules,
      target: '',
      fallbackTarget,
    }
  }
  const resolveMatch = (row: ParsedVpnRuleRow): RuleMatchEvaluation => {
    if (unsupportedRules.length > 0) {
      return buildUnsupportedResult(row.target)
    }
    return {
      query: q,
      matched: true,
      status: 'matched',
      unsupported: false,
      reason: 'rule',
      rule: row,
      unsupportedRules: [],
      target: row.target,
      fallbackTarget: null,
    }
  }

  for (const row of rows) {
    switch (row.type) {
      case 'DOMAIN': {
        if (isIp) break
        const pat = row.payload.replace(/\.+$/, '').toLowerCase()
        if (pat && q === pat) return resolveMatch(row)
        break
      }
      case 'DOMAIN-SUFFIX': {
        if (isIp) break
        const pat = row.payload.replace(/^\.+/, '').replace(/\.+$/, '').toLowerCase()
        if (pat && (q === pat || q.endsWith(`.${pat}`))) {
          return resolveMatch(row)
        }
        break
      }
      case 'DOMAIN-KEYWORD': {
        if (isIp) break
        const pat = row.payload.toLowerCase()
        if (pat && q.includes(pat)) return resolveMatch(row)
        break
      }
      case 'DOMAIN-GLOB': {
        if (isIp) break
        if (domainMatchesGlob(q, row.payload)) return resolveMatch(row)
        break
      }
      case 'DOMAIN-REGEX': {
        if (isIp) break
        const glob = clashmetaRegexToGlob(row.payload)
        if (glob !== null && domainMatchesGlob(q, glob)) {
          return resolveMatch(row)
        }
        break
      }
      case 'IP-CIDR': {
        if (isIpv4 && matchIpv4CidrNum(ipv4Num, row.payload)) {
          return resolveMatch(row)
        }
        break
      }
      case 'IP-CIDR6': {
        if (isIpv6 && matchIpv6CidrVal(ipv6Val, row.payload)) {
          return resolveMatch(row)
        }
        break
      }
      case 'GEOIP': {
        const code = row.payload.trim().toUpperCase()
        if (code === 'PRIVATE' || code === 'LAN' || code === 'LOCAL') {
          if ((isIpv4 && isPrivateOrLoopbackIpv4(ipv4Num)) || (isIpv6 && isPrivateOrLoopbackIpv6(ipv6Val))) {
            return resolveMatch(row)
          }
          if (!isIp && !row.noResolve) {
            unsupportedRules.push(row)
          }
        } else if (isIp || !row.noResolve) {
          // Server/agent GeoIP database is required to evaluate country codes accurately.
          unsupportedRules.push(row)
        }
        break
      }
      case 'GEOSITE': {
        if (isIp) break
        const cat = row.payload.trim().toLowerCase()
        if (cat === 'private') {
          if (domainMatchesSuffixSet(q, GEOSITE_PRIVATE_SET)) {
            return resolveMatch(row)
          }
        } else if (
          cat === 'ads' ||
          cat === 'category-ads' ||
          cat === 'category-ads-all' ||
          cat === 'adblock' ||
          cat === 'reject'
        ) {
          if (domainMatchesSuffixSet(q, GEOSITE_ADS_SET)) {
            return resolveMatch(row)
          }
        } else {
          // Server/agent GeoSite database is required (e.g. cn, openai, google, netflix).
          unsupportedRules.push(row)
        }
        break
      }
      case 'MATCH':
        return resolveMatch(row)
    }
  }
  if (unsupportedRules.length > 0) {
    return buildUnsupportedResult(GROUP_FINAL)
  }
  return {
    query: q,
    matched: false,
    status: 'unmatched',
    unsupported: false,
    reason: 'fallback',
    rule: null,
    unsupportedRules: [],
    target: GROUP_FINAL,
    fallbackTarget: null,
  }
}

export const BYTES_PER_GB = 1024 * 1024 * 1024

export function formatTrafficBytes(bytes: number | null | undefined): string {
  const v = Number(bytes ?? 0)
  if (!Number.isFinite(v) || v <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = v
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx += 1
  }
  return `${idx === 0 ? Math.round(val) : val.toFixed(1)} ${units[idx]}`
}

export function formatThroughputBps(bps: number | null | undefined): string {
  const v = Number(bps ?? 0)
  if (!Number.isFinite(v) || v <= 0) return '0 B/s'
  return `${formatTrafficBytes(v)}/s`
}

export function formatMultiplierBadge(multiplier: number | null | undefined): string | null {
  if (multiplier == null || !Number.isFinite(multiplier)) return null
  if (Math.abs(multiplier - 1.0) < 0.005) return null
  return `${multiplier.toFixed(1)}x`
}

export function normalizeClientRegions(raw: readonly string[] | null | undefined): string[] {
  if (!Array.isArray(raw)) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const item of raw) {
    const code = String(item ?? '').trim().toUpperCase()
    if (!code || code === 'ALL' || code === '*') continue
    if (!/^[A-Z0-9_-]{2,8}$/.test(code)) continue
    if (seen.has(code)) continue
    seen.add(code)
    out.push(code)
  }
  return out
}

export function sortTransitChains(
  chains: readonly VpnTransitChainWire[] | null | undefined,
): VpnTransitChainWire[] {
  if (!Array.isArray(chains) || !chains.length) return []
  return chains
    .map((chain, idx) => ({ chain, idx }))
    .sort((a, b) => {
      const pa = typeof a.chain.priority === 'number' && Number.isFinite(a.chain.priority)
        ? a.chain.priority
        : Number.MAX_SAFE_INTEGER
      const pb = typeof b.chain.priority === 'number' && Number.isFinite(b.chain.priority)
        ? b.chain.priority
        : Number.MAX_SAFE_INTEGER
      return pa !== pb ? pa - pb : a.idx - b.idx
    })
    .map(({ chain }) => chain)
}

export function formatProtocolLabel(protocol?: string | null): string {
  const raw = (protocol ?? '').trim()
  if (!raw) return ''
  const key = raw.toLowerCase().replace(/-/g, '_')
  if (key === 'hysteria2' || key === 'hy2') return 'Hy2'
  if (key === 'vless_reality' || key === 'vless') return 'VLESS-REALITY'
  if (key === 'ss2022' || key === 'shadowsocks2022') return 'SS2022'
  if (key === 'wireguard' || key === 'wg') return 'WG'
  if (key === 'mhvf1' || key === 'mhvf') return 'MHVF'
  return raw
}

export function formatRttMs(rttMs: number | null | undefined): string {
  if (rttMs == null || typeof rttMs !== 'number' || !Number.isFinite(rttMs) || rttMs < 0) {
    return '—'
  }
  return `${Math.round(rttMs)} ms`
}

export interface ActivePathDisplayInput {
  hop_names?: readonly string[] | null
  chain_name?: string | null
  entry_name?: string | null
  entry_id?: string | null
  entry_node_id?: string | null
  protocol?: string | null
  transport?: string | null
  rtt_ms?: number | null
}

export function formatActivePathSummary(
  path: ActivePathDisplayInput | null | undefined,
  opts: {
    viaLabel: (hops: string) => string
    directLabel: string
    resolveNodeName?: (id: string) => string
  },
): string {
  if (!path) return '—'
  const parts: string[] = []
  const chainName = (path.chain_name ?? '').trim()
  if (chainName) parts.push(chainName)

  const hopNames = Array.isArray(path.hop_names)
    ? path.hop_names.map((h) => String(h ?? '').trim()).filter(Boolean)
    : []
  const legacyEntryId = path.entry_id ?? path.entry_node_id ?? null
  const legacyEntryName = (path.entry_name ?? '').trim()

  if (hopNames.length > 0) {
    parts.push(opts.viaLabel(hopNames.join(' → ')))
  } else if (legacyEntryName) {
    parts.push(opts.viaLabel(legacyEntryName))
  } else if (legacyEntryId) {
    const resolved = opts.resolveNodeName ? opts.resolveNodeName(legacyEntryId) : legacyEntryId
    parts.push(opts.viaLabel(resolved))
  } else {
    parts.push(opts.directLabel)
  }

  const proto = formatProtocolLabel(path.protocol ?? path.transport)
  if (proto) parts.push(proto)

  parts.push(formatRttMs(path.rtt_ms))
  return parts.join(' · ')
}

// ── Clash Verge Rev Parity: Proxy Delay Classification & Presets ─────────────

export const DELAY_TESTING_SENTINEL = -2
export const DELAY_UNTESTED_SENTINEL = -1
export const DEFAULT_PROXY_PROBE_TIMEOUT_MS = 5000
export const IMPLAUSIBLE_DELAY_MS = 1e5

export const PRESET_PROXY_NAMES: readonly string[] = [
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'COMPATIBLE',
]

const PRESET_PROXY_NAME_SET = new Set(PRESET_PROXY_NAMES)

export function isPresetProxyName(name: string | null | undefined): boolean {
  const normalized = (name ?? '').trim().toUpperCase()
  return normalized.length > 0 && PRESET_PROXY_NAME_SET.has(normalized)
}

export type ProxyDelayState = 'testing' | 'untested' | 'error' | 'timeout' | 'measured'
export type ProxyDelayTier = 'good' | 'mid' | 'warn' | 'bad' | 'none'

/**
 * Classifies a proxy delay sample following Clash Verge Rev semantics:
 * - `-2` -> testing
 * - `undefined` or `< 0` (except `-2`) -> untested
 * - `null` or `0` -> timeout
 * - `> 1e5` -> error
 * - any finite positive measurement `0 < ms <= 1e5` -> measured
 */
export function classifyProxyDelay(delay: number | null | undefined): ProxyDelayState {
  if (delay === undefined) return 'untested'
  if (delay === null) return 'timeout'
  if (!Number.isFinite(delay)) return 'untested'
  if (delay === DELAY_TESTING_SENTINEL) return 'testing'
  if (delay < 0) return 'untested'
  if (delay > IMPLAUSIBLE_DELAY_MS) return 'error'
  if (delay === 0) return 'timeout'
  return 'measured'
}

/**
 * Exact Clash Verge Rev color tier mapping:
 * - measured `< 250ms` -> `'good'` (green)
 * - measured `250..399ms` -> `'mid'` (blue)
 * - measured `>= 400ms` -> `'warn'` (amber/orange, NEVER red for a reachable node)
 * - timeout / error -> `'bad'` (red)
 * - untested / testing -> `'none'`
 */
export function proxyDelayTier(delay: number | null | undefined): ProxyDelayTier {
  const state = classifyProxyDelay(delay)
  switch (state) {
    case 'untested':
    case 'testing':
      return 'none'
    case 'timeout':
    case 'error':
      return 'bad'
    case 'measured': {
      const ms = delay as number
      if (ms >= 400) return 'warn'
      if (ms >= 250) return 'mid'
      return 'good'
    }
  }
}

function delayStateSortRank(state: ProxyDelayState): number {
  switch (state) {
    case 'measured':
      return 0
    case 'timeout':
      return 1
    case 'error':
      return 2
    case 'testing':
      return 3
    case 'untested':
      return 4
  }
}

export function compareProxyDelayValues(
  a: number | null | undefined,
  b: number | null | undefined,
): number {
  const stateA = classifyProxyDelay(a)
  const stateB = classifyProxyDelay(b)
  const rankDiff = delayStateSortRank(stateA) - delayStateSortRank(stateB)
  if (rankDiff !== 0) return rankDiff
  if (stateA !== 'measured') return 0
  return (a as number) - (b as number)
}

// ── REST API client ──────────────────────────────────────────────────────────

export const vpnApi = {
  getTopology(tenantId: string): Promise<VpnTopologyPayload> {
    return api.get<VpnTopologyPayload>(`/tenant/${encodeURIComponent(tenantId)}/vpn/topology`)
  },

  listTemplates(tenantId: string): Promise<VpnTemplateListResponse> {
    return api.get<VpnTemplateListResponse>(`/tenant/${encodeURIComponent(tenantId)}/vpn/templates`)
  },

  getTemplate(tenantId: string, templateId: string): Promise<VpnTemplatePayload> {
    return api.get<VpnTemplatePayload>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/templates/${encodeURIComponent(templateId)}`,
    )
  },

  putAdminTemplate(
    tenantId: string,
    templateId: string,
    body: PutAdminVpnTemplateRequest,
  ): Promise<VpnTemplatePayload> {
    const wireBody: PutAdminVpnTemplateRequest = {
      name: body.name ?? null,
      description: body.description ?? null,
      raw_yaml: body.raw_yaml,
    }
    return api.put<VpnTemplatePayload>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/templates/${encodeURIComponent(templateId)}`,
      wireBody,
    )
  },

  getProfile(tenantId: string): Promise<VpnUserProfileWire> {
    return api.get<VpnUserProfileWire>(`/tenant/${encodeURIComponent(tenantId)}/vpn/profile`)
  },

  putProfile(tenantId: string, body: PutVpnProfileRequest): Promise<VpnUserProfileWire> {
    return api.put<VpnUserProfileWire>(`/tenant/${encodeURIComponent(tenantId)}/vpn/profile`, body)
  },

  listAdminNodes(tenantId: string): Promise<VpnAdminNodeListResponse> {
    return api.get<VpnAdminNodeListResponse>(`/tenant/${encodeURIComponent(tenantId)}/vpn/admin/nodes`)
  },

  updateAdminNode(
    tenantId: string,
    nodeId: string,
    body: UpdateAdminVpnNodeRequest,
  ): Promise<VpnAdminNodeView> {
    return api.put<VpnAdminNodeView>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/nodes/${encodeURIComponent(nodeId)}`,
      body,
    )
  },

  calibrateNodeQuota(
    tenantId: string,
    nodeId: string,
    body: CalibrateVpnNodeQuotaRequest,
  ): Promise<VpnAdminNodeView> {
    return api.post<VpnAdminNodeView>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/nodes/${encodeURIComponent(nodeId)}/calibrate-quota`,
      body,
    )
  },

  listAdminGrants(tenantId: string): Promise<VpnAdminGrantListResponse> {
    return api.get<VpnAdminGrantListResponse>(`/tenant/${encodeURIComponent(tenantId)}/vpn/admin/grants`)
  },

  updateAdminGrant(
    tenantId: string,
    userId: string,
    body: UpdateAdminVpnGrantRequest,
  ): Promise<VpnAdminMemberGrantView> {
    return api.put<VpnAdminMemberGrantView>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/grants/${encodeURIComponent(userId)}`,
      body,
    )
  },

  resetAdminGrantTraffic(
    tenantId: string,
    userId: string,
  ): Promise<VpnAdminMemberGrantView> {
    return api.post<VpnAdminMemberGrantView>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/grants/${encodeURIComponent(userId)}/reset-traffic`,
      {},
    )
  },

  listTransitPolicies(tenantId: string): Promise<VpnAdminTransitPolicyListResponse> {
    return api.get<VpnAdminTransitPolicyListResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/transit-policies`,
    )
  },

  upsertTransitPolicy(
    tenantId: string,
    body: UpsertTransitPolicyRequest,
  ): Promise<VpnAdminTransitPolicyListResponse> {
    return api.put<VpnAdminTransitPolicyListResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/transit-policies`,
      body,
    )
  },

  getGateway(tenantId: string, agentId: string): Promise<VpnGatewayStatusResponse> {
    return api.get<VpnGatewayStatusResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}`,
    )
  },

  putGatewayConfig(
    tenantId: string,
    agentId: string,
    body: PutVpnGatewayConfigRequest,
  ): Promise<VpnGatewayStatusResponse> {
    return api.put<VpnGatewayStatusResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/config`,
      body,
    )
  },

  putDeviceExitScope(
    tenantId: string,
    agentId: string,
    allowedExitNodeIds: string[],
  ): Promise<VpnGatewayStatusResponse> {
    const body: PutVpnDeviceExitScopeRequest = {
      allowed_exit_node_ids: allowedExitNodeIds,
    }
    return api.put<VpnGatewayStatusResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/exit-scope`,
      body,
    )
  },

  probeGateway(
    tenantId: string,
    agentId: string,
    body: ProbeVpnGatewayRequest = {},
  ): Promise<VpnGatewayProbeAnswer> {
    return api.post<VpnGatewayProbeAnswer>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/probe`,
      body,
    )
  },

  getGatewayRuleProviders(
    tenantId: string,
    agentId: string,
  ): Promise<VpnRuleProvidersResponse> {
    return api.get<VpnRuleProvidersResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/rule-providers`,
    )
  },

  updateGatewayRuleProvider(
    tenantId: string,
    agentId: string,
    providerName: string,
  ): Promise<VpnRuleProviderEntry | VpnRuleProvidersResponse | void> {
    return api.put<VpnRuleProviderEntry | VpnRuleProvidersResponse | void>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/rule-providers/${encodeURIComponent(providerName)}`,
      {},
    )
  },

  rollbackGatewayLkg(
    tenantId: string,
    agentId: string,
  ): Promise<VpnGatewayStatusResponse> {
    return api.post<VpnGatewayStatusResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/gateway/${encodeURIComponent(agentId)}/rollback-lkg`,
      {},
    )
  },

  getUserMatrix(tenantId: string): Promise<VpnUserMatrixResponse> {
    return api.get<VpnUserMatrixResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/matrix`,
    )
  },

  getAdminMatrix(tenantId: string): Promise<VpnAdminMatrixPayload> {
    return api.get<VpnAdminMatrixPayload>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/matrix`,
    )
  },

  saveAdminMatrix(
    tenantId: string,
    body: VpnAdminMatrixPayload,
  ): Promise<VpnAdminMatrixPayload> {
    return api.put<VpnAdminMatrixPayload>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/matrix`,
      body,
    )
  },

  listAdminGroups(tenantId: string): Promise<VpnAdminGroupsResponse> {
    return api.get<VpnAdminGroupsResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/groups`,
    )
  },

  saveAdminGroup(
    tenantId: string,
    group: VpnPermissionGroup,
  ): Promise<VpnPermissionGroup | VpnAdminGroupsResponse> {
    return api.put<VpnPermissionGroup | VpnAdminGroupsResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/groups/${encodeURIComponent(group.id)}`,
      group,
    )
  },

  deleteAdminGroup(
    tenantId: string,
    groupId: string,
  ): Promise<VpnAdminGroupsResponse | { ok?: boolean } | void> {
    return api.delete<VpnAdminGroupsResponse | { ok?: boolean } | void>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/groups/${encodeURIComponent(groupId)}`,
    )
  },

  listAdminSubscriptions(tenantId: string): Promise<VpnAdminSubscriptionsResponse> {
    return api.get<VpnAdminSubscriptionsResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/subscriptions`,
    )
  },

  saveAdminSubscription(
    tenantId: string,
    userId: string,
    body: SaveAdminSubscriptionRequest,
  ): Promise<VpnSubscriptionRecord> {
    return api.put<VpnSubscriptionRecord>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/subscriptions/${encodeURIComponent(userId)}`,
      body,
    )
  },

  rotateSubscriptionToken(
    tenantId: string,
    userId: string,
  ): Promise<VpnSubscriptionRecord> {
    return api.post<VpnSubscriptionRecord>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/subscriptions/${encodeURIComponent(userId)}/rotate`,
      {},
    )
  },

  getAdminUsageSummary(tenantId: string): Promise<VpnAdminUsageSummaryResponse> {
    return api.get<VpnAdminUsageSummaryResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/admin/usage-summary`,
    )
  },

  saveCustomSubscriptions(
    tenantId: string,
    body: SaveCustomSubscriptionsRequest,
  ): Promise<SaveCustomSubscriptionsResponse> {
    return api.put<SaveCustomSubscriptionsResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/profiles/subscriptions`,
      body,
    )
  },

  listDevices(tenantId: string): Promise<VpnDeviceListResponse> {
    return api.get<VpnDeviceListResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/devices`,
    )
  },

  getDevicePanelMeta(tenantId: string, agentId: string): Promise<VpnDevicePanelMetaResponse> {
    return api.get<VpnDevicePanelMetaResponse>(
      `/tenant/${encodeURIComponent(tenantId)}/vpn/device/${encodeURIComponent(agentId)}/panel-meta`,
    )
  },

  devicePanelUrl(tenantId: string, agentId: string): string {
    return appPath(
      `/api/tenant/${encodeURIComponent(tenantId)}/vpn/device/${encodeURIComponent(agentId)}/panel`,
    )
  },
}

export function calibrateVpnNodeQuota(
  tenantId: string,
  nodeId: string,
  payload: CalibrateVpnNodeQuotaRequest,
): Promise<VpnAdminNodeView> {
  return vpnApi.calibrateNodeQuota(tenantId, nodeId, payload)
}

export function putVpnDeviceExitScope(
  tenantId: string,
  agentId: string,
  allowedExitNodeIds: string[],
): Promise<VpnGatewayStatusResponse> {
  return vpnApi.putDeviceExitScope(tenantId, agentId, allowedExitNodeIds)
}

export function fetchUserMatrix(tenantId: string): Promise<VpnUserMatrixResponse> {
  return vpnApi.getUserMatrix(tenantId)
}

export function fetchAdminMatrix(tenantId: string): Promise<VpnAdminMatrixPayload> {
  return vpnApi.getAdminMatrix(tenantId)
}

export function saveAdminMatrix(
  tenantId: string,
  body: VpnAdminMatrixPayload,
): Promise<VpnAdminMatrixPayload> {
  return vpnApi.saveAdminMatrix(tenantId, body)
}

export function fetchAdminGroups(tenantId: string): Promise<VpnAdminGroupsResponse> {
  return vpnApi.listAdminGroups(tenantId)
}

export function saveAdminGroup(
  tenantId: string,
  group: VpnPermissionGroup,
): Promise<VpnPermissionGroup | VpnAdminGroupsResponse> {
  return vpnApi.saveAdminGroup(tenantId, group)
}

export function deleteAdminGroup(
  tenantId: string,
  groupId: string,
): Promise<VpnAdminGroupsResponse | { ok?: boolean } | void> {
  return vpnApi.deleteAdminGroup(tenantId, groupId)
}

export function fetchAdminSubscriptions(tenantId: string): Promise<VpnAdminSubscriptionsResponse> {
  return vpnApi.listAdminSubscriptions(tenantId)
}

export function saveAdminSubscription(
  tenantId: string,
  userId: string,
  body: SaveAdminSubscriptionRequest,
): Promise<VpnSubscriptionRecord> {
  return vpnApi.saveAdminSubscription(tenantId, userId, body)
}

export function rotateSubscriptionToken(
  tenantId: string,
  userId: string,
): Promise<VpnSubscriptionRecord> {
  return vpnApi.rotateSubscriptionToken(tenantId, userId)
}

export function fetchAdminUsageSummary(tenantId: string): Promise<VpnAdminUsageSummaryResponse> {
  return vpnApi.getAdminUsageSummary(tenantId)
}

export function saveCustomSubscriptions(
  tenantId: string,
  body: SaveCustomSubscriptionsRequest,
): Promise<SaveCustomSubscriptionsResponse> {
  return vpnApi.saveCustomSubscriptions(tenantId, body)
}
