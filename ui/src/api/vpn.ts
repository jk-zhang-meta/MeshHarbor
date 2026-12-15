// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { api } from '@/api/client'

export type VpnNodeRole = 'none' | 'exit' | 'entry' | 'both'
export type VpnTransitMode = 'auto' | 'pin_chain' | 'direct_only'
export type VpnGatewayMode = 'off' | 'proxy' | 'tun' | 'router_mix'
export type VpnRouteMode = 'rule' | 'global' | 'direct'
export type VpnLanFailPolicy = 'availability_first' | 'strict_vpn'
export type VpnGatewayApplyState = 'pending' | 'applied' | 'failed'
export type VpnTemplatePreset = 'full' | 'essential' | 'minimal'
export type VpnIpv6Policy = 'prefer_ipv4' | 'dual_stack' | 'disable'
export type VpnProtocol = 'wireguard' | 'vless_reality' | 'hysteria2' | 'ss2022'

export const VPN_PROTOCOLS: readonly { id: VpnProtocol; label: string; defaultPort: number }[] = [
  { id: 'wireguard', label: 'WireGuard', defaultPort: 51820 },
  { id: 'vless_reality', label: 'VLESS-REALITY', defaultPort: 443 },
  { id: 'hysteria2', label: 'Hysteria2', defaultPort: 8443 },
  { id: 'ss2022', label: 'Shadowsocks 2022', defaultPort: 8388 },
]

export const VPN_REGION_PRESETS: readonly { code: string; label: string }[] = [
  { code: 'JP', label: '🇯🇵 日本' },
  { code: 'US', label: '🇺🇸 美国' },
  { code: 'SG', label: '🇸🇬 新加坡' },
  { code: 'HK', label: '🇭🇰 香港' },
  { code: 'DE', label: '🇩🇪 德国' },
  { code: 'AU', label: '🇦🇺 澳大利亚' },
  { code: 'GB', label: '🇬🇧 英国' },
  { code: 'TW', label: '🇹🇼 台湾' },
  { code: 'KR', label: '🇰🇷 韩国' },
  { code: 'CA', label: '🇨🇦 加拿大' },
  { code: 'NL', label: '🇳🇱 荷兰' },
  { code: 'FR', label: '🇫🇷 法国' },
  { code: 'CH', label: '🇨🇭 瑞士' },
  { code: 'SE', label: '🇸🇪 瑞典' },
  { code: 'IN', label: '🇮🇳 印度' },
  { code: 'MY', label: '🇲🇾 马来西亚' },
  { code: 'TR', label: '🇹🇷 土耳其' },
]

export interface VpnIngressEndpointSpec {
  protocol: string
  port: number
  public_key?: string | null
  short_id?: string | null
  sni?: string | null
  obfs?: string | null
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
}

export interface VpnTopologyNode {
  node_id: string
  agent_id?: string | null
  name: string
  overlay_ip: string
  role: VpnNodeRole
  region?: string | null
  region_label?: string | null
  public_host?: string | null
  flow_port?: number | null
  endpoints: VpnIngressEndpointSpec[]
  online: boolean
  supports_udp?: boolean
  supports_ipv6?: boolean
  traffic_multiplier?: number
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

export interface VpnTopologyPayload {
  tenant_id: string
  user_id: string
  is_admin: boolean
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
  active_path?: SelectedPathSummary | null
  active_paths?: VpnActivePathInfo[]
}

export interface PutVpnProfileRequest {
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  adblock_enabled: boolean
  cn_bypass: boolean
  ipv6_policy: string
  expected_revision?: number
}

export interface VpnAdminNodeView {
  node_id: string
  agent_id?: string | null
  name: string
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
}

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

export interface SelectedPathSummary {
  exit_id: string
  entry_id?: string | null
  entry_name?: string | null
  hop_names?: string[]
  chain_name?: string | null
  protocol: string
  rtt_ms?: number | null
  mode?: string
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
  live_caps?: VpnCaps | null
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

// ── Zero-Subscription Template Policy Group Catalog (mirrors crates/vpn-core/src/templates.rs) ──

export const GROUP_NODE_SELECT = '🚀 节点选择'
export const GROUP_AUTO_SELECT = '♻️ 自动选择'
export const GROUP_FAILOVER = '🔄 故障转移'
export const GROUP_LOAD_BALANCE = '⚖️ 负载均衡'
export const GROUP_DOMESTIC = '🧭 国内优先'
export const GROUP_ADBLOCK = '🛡 广告拦截'
export const GROUP_FINAL = '🐟 漏网之鱼'

export type TemplateCategory =
  | 'meta'
  | 'region'
  | 'ai'
  | 'dev_prod'
  | 'media_social'
  | 'tech_commerce_gaming'
  | 'base'

export interface ServiceTemplateSpec {
  name: string
  category: Exclude<TemplateCategory, 'meta' | 'region'>
  essential: boolean
  minimal?: boolean
  defaultTarget: string
  offerDirect: boolean
  offerReject: boolean
}

export const SERVICE_TEMPLATE_CATALOG: readonly ServiceTemplateSpec[] = [
  // Base (AdBlock)
  { name: GROUP_ADBLOCK, category: 'base', essential: true, minimal: true, defaultTarget: 'REJECT', offerDirect: true, offerReject: true },
  // AI (9)
  { name: 'OpenAI · ChatGPT', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'Anthropic · Claude', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'Google · Gemini', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'xAI · Grok', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'Cursor', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'Perplexity', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'Microsoft · Copilot', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: 'Meta · AI', category: 'ai', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🤖 其它 AI', category: 'ai', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  // Dev / Productivity (5)
  { name: '🐱 GitHub', category: 'dev_prod', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🎓 学术检索', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📝 Notion', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📹 Zoom', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🔐 共享认证', category: 'dev_prod', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  // Media & Social (16)
  { name: '📺 YouTube', category: 'media_social', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🎬 Netflix', category: 'media_social', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🐭 Disney+', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🍿 HBO', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🎬 Prime Video', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🎵 Spotify', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📱 TikTok', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📲 Telegram', category: 'media_social', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🐦 Twitter', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📸 Instagram', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '💬 Facebook', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '💬 Discord', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '💬 WhatsApp', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '👽 Reddit', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🎮 Twitch', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📺 Bilibili', category: 'media_social', essential: false, defaultTarget: GROUP_DOMESTIC, offerDirect: true, offerReject: false },
  { name: '🎮 Bahamut', category: 'media_social', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  // Tech / Commerce / Gaming (8)
  { name: '🍎 Apple', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_DOMESTIC, offerDirect: true, offerReject: false },
  { name: 'Ⓜ️ Microsoft', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_DOMESTIC, offerDirect: true, offerReject: false },
  { name: '🌐 Google 服务', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🛒 Amazon', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '💰 PayPal', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🪙 加密货币', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '📰 国际媒体', category: 'tech_commerce_gaming', essential: false, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  { name: '🎮 Steam', category: 'tech_commerce_gaming', essential: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
  // Base (Domestic & Final)
  { name: GROUP_DOMESTIC, category: 'base', essential: true, minimal: true, defaultTarget: 'DIRECT', offerDirect: true, offerReject: false },
  { name: GROUP_FINAL, category: 'base', essential: true, minimal: true, defaultTarget: GROUP_NODE_SELECT, offerDirect: true, offerReject: false },
]

export interface ResolvedTemplateGroup {
  name: string
  category: TemplateCategory
  kind: 'select' | 'url_test' | 'fallback' | 'load_balance'
  editable: boolean
  options: string[]
  selected: string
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

/**
 * Resolve visible template policy groups strictly constrained to the user's
 * RBAC-filtered visible exits and region buckets from `VpnTopologyPayload`.
 */
export function buildVisibleTemplateGroups(
  topology: Pick<VpnTopologyPayload, 'exits' | 'regions'> | null | undefined,
  preset: string,
  selections: Record<string, string> = {},
): ResolvedTemplateGroup[] {
  const normPreset = (preset || 'full').toLowerCase()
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
  const regionNames = [...regionBuckets.keys()]

  const groups: ResolvedTemplateGroup[] = []

  // 1. Meta groups
  const mainOpts: string[] = []
  for (const m of [GROUP_AUTO_SELECT, GROUP_FAILOVER, GROUP_LOAD_BALANCE]) pushUnique(mainOpts, m)
  for (const r of regionNames) pushUnique(mainOpts, r)
  for (const e of exitDisplayNames) pushUnique(mainOpts, e)
  pushUnique(mainOpts, 'DIRECT')

  const mainSel = selections[GROUP_NODE_SELECT]
  const resolvedMainSel = mainSel && mainOpts.includes(mainSel) ? mainSel : mainOpts[0] || 'DIRECT'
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

  // 2. Dynamic visible region groups
  for (const [regionName, members] of regionBuckets.entries()) {
    const chosen = selections[regionName]
    groups.push({
      name: regionName,
      category: 'region',
      kind: 'select',
      editable: members.length > 1,
      options: members,
      selected: chosen && members.includes(chosen) ? chosen : members[0] || 'DIRECT',
    })
  }

  // 3. Service / Base template groups filtered by preset
  for (const def of SERVICE_TEMPLATE_CATALOG) {
    if (normPreset === 'minimal' && !def.minimal) continue
    if (normPreset === 'essential' && !def.essential) continue

    const opts: string[] = []
    if (def.name === GROUP_ADBLOCK) {
      pushUnique(opts, 'REJECT')
      pushUnique(opts, 'DIRECT')
    } else if (def.name === GROUP_DOMESTIC) {
      pushUnique(opts, 'DIRECT')
      pushUnique(opts, GROUP_NODE_SELECT)
      for (const r of regionNames) pushUnique(opts, r)
    } else {
      pushUnique(opts, def.defaultTarget)
      pushUnique(opts, GROUP_NODE_SELECT)
      pushUnique(opts, GROUP_AUTO_SELECT)
      pushUnique(opts, GROUP_FAILOVER)
      pushUnique(opts, GROUP_LOAD_BALANCE)
      for (const r of regionNames) pushUnique(opts, r)
      for (const e of exitDisplayNames) pushUnique(opts, e)
      if (def.offerDirect) pushUnique(opts, 'DIRECT')
      if (def.offerReject) pushUnique(opts, 'REJECT')
    }

    const chosen = selections[def.name]
    const resolved = chosen && opts.includes(chosen) ? chosen : def.defaultTarget
    groups.push({
      name: def.name,
      category: def.category,
      kind: 'select',
      editable: true,
      options: opts,
      selected: resolved,
    })
  }

  return groups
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

// ── REST API client ──────────────────────────────────────────────────────────

export const vpnApi = {
  getTopology(tenantId: string): Promise<VpnTopologyPayload> {
    return api.get<VpnTopologyPayload>(`/tenant/${encodeURIComponent(tenantId)}/vpn/topology`)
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
}
