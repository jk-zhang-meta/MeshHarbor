// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Realistic, stateful in-memory mock adapter for MeshHarbor 9.0.0 Desktop UI.
 *
 * Activated transparently when `!isTauriRuntime()` (browser preview, Vitest,
 * Playwright E2E/visual/CSP/performance suites). Supports `?mockOs=windows`,
 * `?mockOs=macos`, and `?mockOs=linux` so tests can verify platform-specific
 * gating (e.g. Windows-only Game Boost vs macOS TCC permissions).
 */
import { computeGpuFleetSummary, normalizeDesktopInvitations } from '@/lib/format'
import { CURATED_GAME_PRESETS, DEFAULT_GAME_BOOST_PRESETS } from '@/lib/gamePresets'
import {
  createMockTerminalDomain,
  createMockTerminalState,
  type MockTerminalState,
} from './mockTerminalData'
import type { DesktopApi } from './ipc'
import {
  DEFAULT_CLIPBOARD_EXCLUDED_APPS,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  type AlertEvent,
  type AlertRule,
  type ClipboardConfig,
  type ClipboardHistoryItem,
  type DesktopAccountState,
  type DesktopAutostartState,
  type DesktopConfigEntry,
  type DesktopDeviceItem,
  type DesktopDevicesPage,
  type DesktopDevicesScope,
  type DesktopDeviceView,
  type DesktopFilesDirView,
  type DesktopMeshView,
  type DesktopPendingConsent,
  type DesktopPermissionState,
  type DesktopShareRow,
  type DesktopStatusReport,
  type DesktopUpdateInfo,
  type DetectedLocalGame,
  type EventHubTopic,
  type GpuFleetResponse,
  type GpuHostView,
  type GpuRange,
  type GpuUserRow,
  type LocalVpnConnectionRow,
  type LocalVpnLogRow,
  type LocalVpnProxyGroup,
  type LocalVpnProxyNode,
  type LocalVpnSnapshot,
  type LocalVpnSubscriptionItem,
  type LocalVpnTemplateItem,
  type PortForwardItem,
  type QuickDropAccountSettings,
  type QuickDropConfig,
  type QuickDropSendResponse,
  type RawDesktopInvitationsPayload,
  type SafeBrowserCapabilities,
  type SafeBrowserExitInfo,
  type SafeBrowserProfile,
  type SafeBrowserRuntimeStatus,
  type VpnAppRule,
  type VpnGameBoostConfig,
} from './types'

const TENANT_ID = '6760000000000000000000aa'
const SERVER_URL = 'https://www.itachi.fans/meshharbor'

export type MockOsKind = 'windows' | 'macos' | 'linux'

export function readMockOsOverride(): MockOsKind | null {
  if (typeof window === 'undefined') return null
  try {
    const raw = new URLSearchParams(window.location.search).get('mockOs')?.trim().toLowerCase()
    if (raw === 'windows' || raw === 'win') return 'windows'
    if (raw === 'macos' || raw === 'mac' || raw === 'darwin') return 'macos'
    if (raw === 'linux') return 'linux'
  } catch {
    /* ignore */
  }
  return null
}

function resolveEffectiveMockOs(): MockOsKind {
  const override = readMockOsOverride()
  if (override) return override
  if (typeof navigator !== 'undefined') {
    const raw = `${navigator.platform ?? ''} ${navigator.userAgent ?? ''}`.toLowerCase()
    if (/macintosh|mac os x|macos|macintel|macarm|darwin/.test(raw)) return 'macos'
    if (/\bwin(?:32|64|dows)?\b|windows nt/.test(raw)) return 'windows'
  }
  return 'windows'
}

// ── Deterministic 240+ Proxy Node Catalog across 6 Groups ──────────────────

interface RegionSpec {
  code: string
  flag: string
  label: string
  count: number
  baseRtt: number
  ipPrefix: string
}

const REGION_SPECS: readonly RegionSpec[] = [
  { code: 'HK', flag: '🇭🇰', label: '香港', count: 48, baseRtt: 19, ipPrefix: '103.214.168' },
  { code: 'JP', flag: '🇯🇵', label: '日本东京', count: 44, baseRtt: 46, ipPrefix: '154.17.24' },
  { code: 'SG', flag: '🇸🇬', label: '新加坡', count: 42, baseRtt: 58, ipPrefix: '45.149.206' },
  { code: 'US', flag: '🇺🇸', label: '美国硅谷', count: 44, baseRtt: 148, ipPrefix: '198.51.100' },
  { code: 'EU', flag: '🇩🇪', label: '德国法兰克福', count: 36, baseRtt: 204, ipPrefix: '185.199.110' },
  { code: 'TW', flag: '🇹🇼', label: '台湾台北', count: 32, baseRtt: 34, ipPrefix: '103.136.42' },
]

const PROTOCOLS = ['HY2', 'VLESS', 'AnyTLS', 'Trojan', 'SS2022'] as const
const TIERS = ['IEPL', 'BGP', 'IPLC', 'CN2 GIA', '原生家宽'] as const

function buildInitialProxyCatalog(): {
  nodes: Record<string, LocalVpnProxyNode>
  groups: LocalVpnProxyGroup[]
} {
  const nodes: Record<string, LocalVpnProxyNode> = {
    DIRECT: { name: 'DIRECT', type: 'Direct', protocol: 'Direct', alive: true, delay_ms: 1 },
    REJECT: { name: 'REJECT', type: 'Reject', protocol: 'Reject', alive: true, delay_ms: 1 },
  }

  const byRegion: Record<string, string[]> = {
    HK: [],
    JP: [],
    SG: [],
    US: [],
    EU: [],
    TW: [],
  }
  const allNames: string[] = []

  for (const reg of REGION_SPECS) {
    for (let i = 1; i <= reg.count; i++) {
      const idx = String(i).padStart(2, '0')
      const tier = TIERS[(i - 1) % TIERS.length]
      const proto = PROTOCOLS[(i - 1) % PROTOCOLS.length]
      const mult = i % 7 === 0 ? '2x' : i % 5 === 0 ? '0.5x' : '1x'
      const name = `${reg.flag} ${reg.label} ${tier} ${idx}`
      // Include a tiny deterministic fraction of timed-out nodes (null delay) for real UI states.
      const timedOut = i === reg.count && (reg.code === 'US' || reg.code === 'EU')
      const rtt = timedOut ? null : reg.baseRtt + ((i * 7) % 38)
      nodes[name] = {
        name,
        type: proto,
        protocol: proto,
        alive: !timedOut,
        delay_ms: rtt,
        region: reg.code,
        exit_ip: `${reg.ipPrefix}.${10 + (i % 220)}`,
        multiplier: mult,
      }
      byRegion[reg.code].push(name)
      allNames.push(name)
    }
  }

  const aiPool = [...byRegion.JP, ...byRegion.SG, ...byRegion.US, ...byRegion.EU]
  const gamePool = [...byRegion.HK, ...byRegion.JP, ...byRegion.SG, ...byRegion.TW]
  const mediaPool = [...byRegion.HK, ...byRegion.TW, ...byRegion.JP, ...byRegion.US]
  const fallbackPool = ['DIRECT', ...byRegion.HK.slice(0, 24), ...byRegion.JP.slice(0, 20)]

  const groups: LocalVpnProxyGroup[] = [
    {
      name: '🚀 节点选择',
      type: 'Selector',
      now: byRegion.HK[0],
      all: ['♻️ 自动选择', ...allNames],
      editable: true,
      exit_ip: nodes[byRegion.HK[0]].exit_ip,
      exit_region: 'HK',
    },
    {
      name: '♻️ 自动选择',
      type: 'URLTest',
      now: byRegion.HK[1],
      all: [...allNames],
      editable: false,
      exit_ip: nodes[byRegion.HK[1]].exit_ip,
      exit_region: 'HK',
    },
    {
      name: '🤖 AI 服务',
      type: 'Selector',
      now: byRegion.JP[0],
      all: aiPool,
      editable: true,
      exit_ip: nodes[byRegion.JP[0]].exit_ip,
      exit_region: 'JP',
    },
    {
      name: '🎮 游戏加速',
      type: 'Selector',
      now: byRegion.HK[2],
      all: gamePool,
      editable: true,
      exit_ip: nodes[byRegion.HK[2]].exit_ip,
      exit_region: 'HK',
    },
    {
      name: '📺 国际媒体',
      type: 'Selector',
      now: byRegion.TW[0],
      all: mediaPool,
      editable: true,
      exit_ip: nodes[byRegion.TW[0]].exit_ip,
      exit_region: 'TW',
    },
    {
      name: '🐟 漏网之鱼',
      type: 'Selector',
      now: 'DIRECT',
      all: fallbackPool,
      editable: true,
      exit_ip: null,
      exit_region: 'CN',
    },
  ]

  return { nodes, groups }
}

function buildMockDevices(mockOs: MockOsKind): DesktopDeviceItem[] {
  const nowIso = new Date().toISOString()
  const tenMinsAgo = new Date(Date.now() - 10 * 60_000).toISOString()
  const twoHoursAgo = new Date(Date.now() - 2 * 3600_000).toISOString()
  const selfName = mockOs === 'macos' ? 'macbook' : mockOs === 'linux' ? 'siat63' : 'Algorithm'

  const list: DesktopDeviceItem[] = [
    {
      id: '676000000000000000000001',
      name: 'macbook',
      display_name: 'MacBook Pro M4 Max',
      os: 'macOS 15.4 (darwin arm64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: selfName === 'macbook',
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.10',
      overlay_node_id: 'node-macbook',
      magic_dns_name: 'macbook.mesh.internal',
      public_ip: '113.87.12.44',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5431,
      lon: 114.0579,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['personal', 'apple-silicon'],
      has_gpu: false,
      is_management_device: true,
      device_tier: 'management',
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000002',
      name: 'Algorithm',
      display_name: 'Algorithm Workstation',
      os: 'Windows 11 Pro 24H2 (x86_64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: selfName === 'Algorithm',
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.11',
      overlay_node_id: 'node-algorithm',
      magic_dns_name: 'algorithm.mesh.internal',
      public_ip: '113.87.12.45',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5329,
      lon: 114.054,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['workstation', 'gaming', 'rtx-5090'],
      has_gpu: true,
      gpu_server: false,
      gpu_count: 1,
      is_management_device: true,
      device_tier: 'management',
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000003',
      name: 'surface',
      display_name: 'Surface Laptop Studio',
      os: 'Windows 11 24H2 (x86_64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: tenMinsAgo,
      overlay_ip: '100.64.0.12',
      overlay_node_id: 'node-surface',
      magic_dns_name: 'surface.mesh.internal',
      public_ip: '113.87.12.48',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5512,
      lon: 114.0631,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['portable', 'windows'],
      has_gpu: false,
      device_tier: 'invited',
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000004',
      name: 'siat63',
      display_name: 'siat63 · 8×H100',
      os: 'Ubuntu 24.04.2 LTS (Linux x86_64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: selfName === 'siat63',
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.63',
      overlay_node_id: 'node-siat63',
      magic_dns_name: 'siat63.mesh.internal',
      public_ip: '210.75.252.63',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5914,
      lon: 113.9729,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['gpu-cluster', 'h100', 'prod'],
      has_gpu: true,
      gpu_server: true,
      gpu_count: 8,
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000005',
      name: 'siat64',
      display_name: 'siat64 · 4×A100',
      os: 'Ubuntu 24.04.2 LTS (Linux x86_64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.64',
      overlay_node_id: 'node-siat64',
      magic_dns_name: 'siat64.mesh.internal',
      public_ip: '210.75.252.64',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5918,
      lon: 113.9735,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['gpu-cluster', 'a100'],
      has_gpu: true,
      gpu_server: true,
      gpu_count: 4,
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000006',
      name: 'isvoro-hk',
      display_name: 'isvoro-hk · Core Relay',
      os: 'Debian 12 (Linux x86_64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: false,
      is_relay: true,
      is_outdated: false,
      vpn_role: 'exit',
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.1',
      overlay_node_id: 'node-isvoro-hk',
      magic_dns_name: 'isvoro-hk.mesh.internal',
      public_ip: '103.214.168.18',
      country_code: 'HK',
      country: 'Hong Kong',
      region: 'Hong Kong',
      city: 'Hong Kong',
      lat: 22.3193,
      lon: 114.1694,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['relay', 'hk', 'exit'],
      has_gpu: false,
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000007',
      name: 'tokyo-home',
      display_name: 'tokyo-home · Residential Exit',
      os: 'Ubuntu 24.04 (Linux aarch64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      vpn_role: 'exit',
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.21',
      overlay_node_id: 'node-tokyo-home',
      magic_dns_name: 'tokyo-home.mesh.internal',
      public_ip: '154.17.24.88',
      country_code: 'JP',
      country: 'Japan',
      region: 'Tokyo',
      city: 'Tokyo',
      lat: 35.6762,
      lon: 139.6503,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['exit', 'jp', 'residential'],
      has_gpu: false,
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000008',
      name: 'home-router',
      display_name: 'home-router · OpenWrt Gateway',
      os: 'OpenWrt 24.10 (Linux aarch64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      vpn_role: 'router',
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.2',
      overlay_node_id: 'node-home-router',
      magic_dns_name: 'home-router.mesh.internal',
      public_ip: '113.87.12.1',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5405,
      lon: 114.0592,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['router', 'lan-gateway'],
      has_gpu: false,
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000009',
      name: 'sg-edge-01',
      display_name: 'sg-edge-01 · Singapore Exit',
      os: 'Debian 12 (Linux x86_64)',
      version: '9.0.0',
      agent_version: '9.0.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: true,
      is_self: false,
      is_relay: true,
      is_outdated: false,
      vpn_role: 'exit',
      last_seen_at: nowIso,
      overlay_ip: '100.64.0.31',
      overlay_node_id: 'node-sg-edge-01',
      magic_dns_name: 'sg-edge-01.mesh.internal',
      public_ip: '45.149.206.31',
      country_code: 'SG',
      country: 'Singapore',
      region: 'Singapore',
      city: 'Singapore',
      lat: 1.3521,
      lon: 103.8198,
      geo_level: 'city',
      relay_home: 'sg-edge-01',
      tags: ['relay', 'sg', 'exit'],
      has_gpu: false,
      tenant_id: TENANT_ID,
    },
    {
      id: '676000000000000000000010',
      name: 'us-west-01',
      display_name: 'us-west-01 · San Jose Standby',
      os: 'Ubuntu 24.04 (Linux x86_64)',
      version: '8.8.0',
      agent_version: '8.8.0',
      status: 'offline',
      presence: 'offline',
      is_online: false,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: true,
      vpn_role: 'exit',
      last_seen_at: twoHoursAgo,
      overlay_ip: '100.64.0.41',
      overlay_node_id: 'node-us-west-01',
      magic_dns_name: 'us-west-01.mesh.internal',
      public_ip: '198.51.100.41',
      country_code: 'US',
      country: 'United States',
      region: 'California',
      city: 'San Jose',
      lat: 37.3382,
      lon: -121.8863,
      geo_level: 'city',
      relay_home: 'isvoro-hk',
      tags: ['exit', 'us'],
      has_gpu: false,
      tenant_id: TENANT_ID,
    },
    // Cross-account devices (visible ONLY via scope='all' on Superadmin page)
    {
      id: '676000000000000000000101',
      name: 'Chentaos-Mac-mini.local',
      display_name: 'Chentao Mac mini',
      os: 'macOS 15.4 (darwin arm64)',
      version: '9.6.0',
      agent_version: '9.6.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '120.236.44.19',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Guangzhou',
      lat: 23.1291,
      lon: 113.2644,
      geo_level: 'city',
      tags: ['macos', 'studio'],
      has_gpu: false,
      is_management_device: true,
      device_tier: 'management',
      is_guest: false,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000bb',
      tenant_name: 'Chentao Lab',
      owner_username: 'chentaocao',
      owner_display_name: 'Chentao Cao',
    },
    {
      id: '676000000000000000000102',
      name: 'lab-rtx4090',
      display_name: 'Lab RTX 4090 · 2×GPU',
      os: 'Ubuntu 24.04.2 LTS (Linux x86_64)',
      version: '9.6.0',
      agent_version: '9.6.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '120.236.44.22',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Guangzhou',
      lat: 23.1298,
      lon: 113.2651,
      geo_level: 'city',
      tags: ['gpu', 'training'],
      has_gpu: true,
      gpu_server: true,
      gpu_count: 2,
      device_tier: 'standard',
      is_guest: false,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000bb',
      tenant_name: 'Chentao Lab',
      owner_username: 'chentaocao',
      owner_display_name: 'Chentao Cao',
    },
    {
      id: '676000000000000000000103',
      name: 'elena-studio-pc',
      display_name: 'Elena Studio PC',
      os: 'Windows 11 Pro 24H2 (x86_64)',
      version: '9.6.0',
      agent_version: '9.6.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '101.88.19.74',
      country_code: 'CN',
      country: 'China',
      region: 'Shanghai',
      city: 'Shanghai',
      lat: 31.2304,
      lon: 121.4737,
      geo_level: 'city',
      tags: ['design', 'windows'],
      has_gpu: true,
      gpu_count: 1,
      device_tier: 'standard',
      is_guest: false,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000cc',
      tenant_name: 'Design Studio',
      owner_username: 'elena',
      owner_display_name: 'Elena Lin',
    },
    {
      id: '676000000000000000000104',
      name: 'elena-macbook-air',
      display_name: 'Elena MacBook Air',
      os: 'macOS 15.3 (darwin arm64)',
      version: '9.5.0',
      agent_version: '9.5.0',
      status: 'offline',
      presence: 'offline',
      is_online: false,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: true,
      last_seen_at: twoHoursAgo,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '154.17.24.91',
      country_code: 'JP',
      country: 'Japan',
      region: 'Tokyo',
      city: 'Tokyo',
      lat: 35.6762,
      lon: 139.6503,
      geo_level: 'city',
      tags: ['portable'],
      has_gpu: false,
      device_tier: 'standard',
      is_guest: false,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000cc',
      tenant_name: 'Design Studio',
      owner_username: 'elena',
      owner_display_name: 'Elena Lin',
    },
    // Unauthenticated live Guest devices (visible ONLY via scope='all' on Superadmin page)
    {
      id: '676000000000000000000201',
      name: 'kiosk-lobby-win11',
      display_name: 'Kiosk Lobby Win11',
      os: 'Windows 11 Enterprise 24H2 (x86_64)',
      version: '9.6.0',
      agent_version: '9.6.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: nowIso,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '113.87.15.201',
      country_code: 'CN',
      country: 'China',
      region: 'Guangdong',
      city: 'Shenzhen',
      lat: 22.5431,
      lon: 114.0579,
      geo_level: 'city',
      tags: ['kiosk'],
      has_gpu: false,
      is_guest: true,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000f1',
      tenant_name: null,
      owner_username: null,
      owner_display_name: null,
    },
    {
      id: '676000000000000000000202',
      name: 'field-support-mac',
      display_name: 'Field Support MacBook',
      os: 'macOS 15.4 (darwin arm64)',
      version: '9.6.0',
      agent_version: '9.6.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: tenMinsAgo,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '103.214.168.77',
      country_code: 'HK',
      country: 'Hong Kong',
      region: 'Hong Kong',
      city: 'Hong Kong',
      lat: 22.3193,
      lon: 114.1694,
      geo_level: 'city',
      tags: ['support'],
      has_gpu: false,
      is_guest: true,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000f2',
      tenant_name: null,
      owner_username: null,
      owner_display_name: null,
    },
    {
      id: '676000000000000000000203',
      name: 'staging-box-guest',
      display_name: 'Staging Box (Guest)',
      os: 'Ubuntu 24.04 LTS (Linux x86_64)',
      version: '9.5.0',
      agent_version: '9.5.0',
      status: 'offline',
      presence: 'offline',
      is_online: false,
      reachable: false,
      is_self: false,
      is_relay: false,
      is_outdated: false,
      last_seen_at: twoHoursAgo,
      overlay_ip: null,
      overlay_node_id: null,
      magic_dns_name: null,
      public_ip: '45.149.206.99',
      country_code: 'SG',
      country: 'Singapore',
      region: 'Singapore',
      city: 'Singapore',
      lat: 1.3521,
      lon: 103.8198,
      geo_level: 'city',
      tags: [],
      has_gpu: false,
      is_guest: true,
      is_cross_tenant: true,
      tenant_id: '6760000000000000000000f3',
      tenant_name: null,
      owner_username: null,
      owner_display_name: null,
    },
  ]

  return list
}

function buildMockGpuHosts(): GpuHostView[] {
  const now = Date.now()
  return [
    {
      agent_id: '676000000000000000000004',
      tenant_id: TENANT_ID,
      name: 'siat63',
      display_name: 'siat63 · 8×H100',
      os: 'Ubuntu 24.04.2 LTS (Linux x86_64)',
      source: 'org',
      is_online: true,
      freshness: 'fresh',
      status: 'ok',
      backend: 'nvidia',
      driver_version: '570.124.06',
      received_at_ms: now - 1200,
      age_ms: 1200,
      interval_ms: 3000,
      free_count: 4,
      busy_count: 3,
      held_idle_count: 1,
      total_count: 8,
      host: {
        cpu_pct: 42,
        load1: 18.4,
        load5: 16.9,
        load15: 15.2,
        cpu_count: 128,
        mem_used_mb: 325_632,
        mem_total_mb: 1_048_576,
        disk_root_used_gb: 1420,
        disk_root_total_gb: 7200,
        net_rx_bps: 48_200_000,
        net_tx_bps: 22_900_000,
      },
      gpus: [
        {
          uuid: 'GPU-h100-0000-0000-0000-000000000000',
          idx: 0,
          name: 'NVIDIA H100 80GB HBM3',
          state: 'busy',
          mem_used_mb: 72_400,
          mem_total_mb: 81_559,
          util_pct: 96,
          temp_c: 71,
          power_w: 615,
          power_limit_w: 700,
          fan_pct: 64,
          sm_clock_mhz: 1980,
          procs_state: 'ok',
          procs: [
            { pid: 41820, user: 'zhang', name: 'torchrun --nproc=2 train_vlm.py', mem_mb: 72_180, sm_pct: 96, kind: 'compute' },
          ],
        },
        {
          uuid: 'GPU-h100-0000-0000-0000-000000000001',
          idx: 1,
          name: 'NVIDIA H100 80GB HBM3',
          state: 'busy',
          mem_used_mb: 72_120,
          mem_total_mb: 81_559,
          util_pct: 94,
          temp_c: 69,
          power_w: 598,
          power_limit_w: 700,
          fan_pct: 62,
          sm_clock_mhz: 1980,
          procs_state: 'ok',
          procs: [
            { pid: 41821, user: 'zhang', name: 'torchrun --nproc=2 train_vlm.py', mem_mb: 71_900, sm_pct: 94, kind: 'compute' },
          ],
        },
        {
          uuid: 'GPU-h100-0000-0000-0000-000000000002',
          idx: 2,
          name: 'NVIDIA H100 80GB HBM3',
          state: 'busy',
          mem_used_mb: 54_800,
          mem_total_mb: 81_559,
          util_pct: 68,
          temp_c: 63,
          power_w: 440,
          power_limit_w: 700,
          fan_pct: 52,
          sm_clock_mhz: 1830,
          procs_state: 'ok',
          procs: [
            { pid: 52014, user: 'li', name: 'vllm.entrypoints.openai.api_server', mem_mb: 54_600, sm_pct: 68, container: 'vllm-prod', kind: 'compute' },
          ],
        },
        {
          uuid: 'GPU-h100-0000-0000-0000-000000000003',
          idx: 3,
          name: 'NVIDIA H100 80GB HBM3',
          state: 'held_idle',
          mem_used_mb: 18_640,
          mem_total_mb: 81_559,
          util_pct: 0,
          temp_c: 39,
          power_w: 112,
          power_limit_w: 700,
          fan_pct: 32,
          sm_clock_mhz: 345,
          idle_since: now - 48 * 60_000,
          procs_state: 'ok',
          procs: [
            { pid: 39102, user: 'chen', name: 'ipykernel_launcher --notebook=ablation.ipynb', mem_mb: 18_590, sm_pct: 0, kind: 'compute' },
          ],
        },
        ...([4, 5, 6, 7] as const).map((idx) => ({
          uuid: `GPU-h100-0000-0000-0000-00000000000${idx}`,
          idx,
          name: 'NVIDIA H100 80GB HBM3',
          state: 'free' as const,
          mem_used_mb: 4,
          mem_total_mb: 81_559,
          util_pct: 0,
          temp_c: 32 + idx,
          power_w: 72,
          power_limit_w: 700,
          fan_pct: 30,
          sm_clock_mhz: 345,
          procs_state: 'ok' as const,
          procs: [],
        })),
      ],
    },
    {
      agent_id: '676000000000000000000005',
      tenant_id: TENANT_ID,
      name: 'siat64',
      display_name: 'siat64 · 4×A100',
      os: 'Ubuntu 24.04.2 LTS (Linux x86_64)',
      source: 'org',
      is_online: true,
      freshness: 'fresh',
      status: 'ok',
      backend: 'nvidia',
      driver_version: '560.35.03',
      received_at_ms: now - 1600,
      age_ms: 1600,
      interval_ms: 3000,
      free_count: 1,
      busy_count: 3,
      held_idle_count: 0,
      total_count: 4,
      host: {
        cpu_pct: 64,
        load1: 24.1,
        load5: 22.8,
        load15: 20.5,
        cpu_count: 64,
        mem_used_mb: 392_100,
        mem_total_mb: 524_288,
        disk_root_used_gb: 2180,
        disk_root_total_gb: 3840,
        net_rx_bps: 18_400_000,
        net_tx_bps: 9_100_000,
      },
      gpus: [
        {
          uuid: 'GPU-a100-0000-0000-0000-000000000000',
          idx: 0,
          name: 'NVIDIA A100-SXM4-80GB',
          state: 'busy',
          mem_used_mb: 66_200,
          mem_total_mb: 81_920,
          util_pct: 88,
          temp_c: 74,
          power_w: 365,
          power_limit_w: 400,
          procs_state: 'ok',
          procs: [
            { pid: 18204, user: 'ops', name: 'python eval_bench.py --shards 2', mem_mb: 66_010, sm_pct: 88, kind: 'compute' },
          ],
        },
        {
          uuid: 'GPU-a100-0000-0000-0000-000000000001',
          idx: 1,
          name: 'NVIDIA A100-SXM4-80GB',
          state: 'busy',
          mem_used_mb: 68_900,
          mem_total_mb: 81_920,
          util_pct: 92,
          temp_c: 81,
          power_w: 392,
          power_limit_w: 400,
          throttle: ['sw_thermal'],
          fault_severity: 'warning',
          procs_state: 'ok',
          procs: [
            { pid: 18205, user: 'ops', name: 'python eval_bench.py --shards 2', mem_mb: 68_700, sm_pct: 92, kind: 'compute' },
          ],
        },
        {
          uuid: 'GPU-a100-0000-0000-000000000002',
          idx: 2,
          name: 'NVIDIA A100-SXM4-80GB',
          state: 'busy',
          mem_used_mb: 42_100,
          mem_total_mb: 81_920,
          util_pct: 55,
          temp_c: 62,
          power_w: 280,
          power_limit_w: 400,
          procs_state: 'ok',
          procs: [
            { pid: 22910, user: 'li', name: 'python embed_worker.py', mem_mb: 41_920, sm_pct: 55, kind: 'compute' },
          ],
        },
        {
          uuid: 'GPU-a100-0000-0000-000000000003',
          idx: 3,
          name: 'NVIDIA A100-SXM4-80GB',
          state: 'free',
          mem_used_mb: 2,
          mem_total_mb: 81_920,
          util_pct: 0,
          temp_c: 34,
          power_w: 56,
          power_limit_w: 400,
          procs_state: 'ok',
          procs: [],
        },
      ],
    },
  ]
}

interface MockInternalState {
  signedIn: boolean
  authEpoch: number
  locale: 'zh-CN' | 'en'
  appearance: 'light' | 'dark'
  autostart: DesktopAutostartState
  filesDir: DesktopFilesDirView
  devices: DesktopDeviceItem[]
  pendingConsents: DesktopPendingConsent[]
  configEntries: DesktopConfigEntry[]
  updateInfo: DesktopUpdateInfo
  vpn: LocalVpnSnapshot
  vpnConnections: LocalVpnConnectionRow[]
  vpnLogs: LocalVpnLogRow[]
  vpnProfileDocs: Record<string, { raw_yaml: string; override_yaml: string }>
  vpnAppRules: VpnAppRule[]
  gameBoost: VpnGameBoostConfig
  localGames: DetectedLocalGame[]
  safeBrowserExits: SafeBrowserExitInfo[]
  safeBrowserProfiles: SafeBrowserProfile[]
  safeBrowserStatus: Record<string, SafeBrowserRuntimeStatus>
  forwards: PortForwardItem[]
  quickDropConfig: QuickDropConfig
  quickDropSettings: QuickDropAccountSettings
  quickDropTransfers: Record<string, QuickDropSendResponse>
  clipboardConfig: ClipboardConfig
  clipboardHistory: ClipboardHistoryItem[]
  gpuHosts: GpuHostView[]
  receivedShares: DesktopShareRow[]
  sentShares: DesktopShareRow[]
  invitationsRaw: RawDesktopInvitationsPayload
  alertRules: AlertRule[]
  alertEvents: AlertEvent[]
  terminal: MockTerminalState
  eventListeners: Map<EventHubTopic, Set<(payload: unknown) => void>>
  nextId: number
  activeDocGen: number
}

function createInitialMockState(): MockInternalState {
  const mockOs = resolveEffectiveMockOs()
  const now = Date.now()
  const { nodes, groups } = buildInitialProxyCatalog()
  const devices = buildMockDevices(mockOs)
  const selfDevice = devices.find((d) => d.is_self) ?? devices[0]

  const subscriptions: LocalVpnSubscriptionItem[] = [
    {
      id: 'auto',
      name: 'MeshHarbor 官方账号订阅',
      enabled: true,
      is_official: true,
      node_count: Object.keys(nodes).length - 2,
      updated_at_ms: now - 14 * 60_000,
      userinfo: {
        upload: 18_420_000_000,
        download: 164_800_000_000,
        total: 1_099_511_627_776,
        expire: Math.floor((now + 120 * 86400_000) / 1000),
      },
    },
    {
      id: 'sub-lab-backup',
      name: 'SIAT 科研专线备份',
      url: 'https://sub.example.invalid/meshharbor.yaml',
      enabled: true,
      is_official: false,
      node_count: 28,
      updated_at_ms: now - 3 * 3600_000,
      userinfo: {
        upload: 2_100_000_000,
        download: 24_500_000_000,
        total: 536_870_912_000,
        expire: Math.floor((now + 45 * 86400_000) / 1000),
      },
    },
  ]

  const vpn: LocalVpnSnapshot = {
    running: true,
    gateway_mode: 'tun',
    route_mode: 'rule',
    system_proxy: true,
    tun_enabled: true,
    core_engine: 'mihomo',
    core_version: '1.19.6-itachi',
    core_installed: true,
    mixed_port: 7897,
    listen_addr: '127.0.0.1:7897',
    allow_lan: false,
    template_preset: 'xboard',
    template_sha256: 'e3b0c44298fc1c149afbf4c8996fb924',
    cn_bypass: true,
    adblock_enabled: true,
    ipv6_policy: 'prefer_ipv4',
    custom_rules: [
      'DOMAIN-SUFFIX,openai.com,🤖 AI 服务',
      'DOMAIN-SUFFIX,anthropic.com,🤖 AI 服务',
      'DOMAIN-SUFFIX,github.com,🚀 节点选择',
      'DOMAIN-SUFFIX,itachi.fans,DIRECT',
    ],
    active_rules: [
      'DOMAIN-SUFFIX,openai.com,🤖 AI 服务',
      'DOMAIN-SUFFIX,anthropic.com,🤖 AI 服务',
      'DOMAIN-SUFFIX,claude.ai,🤖 AI 服务',
      'DOMAIN-SUFFIX,github.com,🚀 节点选择',
      'GEOIP,CN,DIRECT',
      'MATCH,🐟 漏网之鱼',
    ],
    rule_providers: [
      {
        name: 'geosite-cn',
        behavior: 'domain',
        format: 'mrs',
        vehicle_type: 'HTTP',
        rule_count: 34_820,
        updated_at: new Date(now - 3 * 3600_000).toISOString(),
      },
      {
        name: 'geosite-ai',
        behavior: 'domain',
        format: 'mrs',
        vehicle_type: 'HTTP',
        rule_count: 142,
        updated_at: new Date(now - 3 * 3600_000).toISOString(),
      },
      {
        name: 'reject-ads',
        behavior: 'domain',
        format: 'mrs',
        vehicle_type: 'HTTP',
        rule_count: 58_410,
        updated_at: new Date(now - 6 * 3600_000).toISOString(),
      },
    ],
    active_flows_tcp: 27,
    active_flows_udp: 9,
    client_region: 'CN',
    tls_fallback_enabled: true,
    active_profile_name: subscriptions[0].name,
    subscription_node_count: Object.keys(nodes).length - 2,
    subscription_userinfo: subscriptions[0].userinfo,
    system_proxy_guard: true,
    system_proxy_guard_interval_secs: 30,
    system_proxy_bypass: ['localhost', '127.0.0.1', '10.0.0.0/8', '192.168.0.0/16', '100.64.0.0/10'],
    tun_stack: 'mixed',
    tun_strict_route: true,
    tun_mtu: 1500,
    dns_enhanced_mode: 'fake-ip',
    dns_nameservers: ['223.5.5.5', '119.29.29.29'],
    dns_fallback: ['https://dns.cloudflare.com/dns-query', 'https://dns.google/dns-query'],
    dns_fake_ip_filter: ['*.lan', '*.local', '*.mesh.internal', 'time.*.com'],
    unified_delay: true,
    tcp_concurrent: true,
    log_level: 'info',
    keep_core_running: true,
    apply_state: 'applied',
    apply_error: null,
    up_bps: 1_840_000,
    down_bps: 14_620_000,
    upload_total: 4_820_114_920,
    download_total: 39_140_882_410,
    exit_ip: '103.214.168.11',
    exit_region: 'HK',
    revision: 12,
    revision_epoch: 1,
    device_vpn_revision: 12,
    groups,
    nodes,
    subscriptions,
    active_subscription_id: 'auto',
    error: null,
  }

  const vpnConnections: LocalVpnConnectionRow[] = [
    {
      id: 'conn-01',
      host: 'api.anthropic.com',
      dst_ip: '160.79.104.10',
      dst_port: 443,
      network: 'tcp',
      rule: 'DOMAIN-SUFFIX(anthropic.com)',
      chains: ['🤖 AI 服务', '🇯🇵 日本东京 IEPL 01'],
      process: 'Cursor.exe',
      upload: 420_120,
      download: 4_812_900,
      start: new Date(now - 95_000).toISOString(),
    },
    {
      id: 'conn-02',
      host: 'github.com',
      dst_ip: '20.205.243.166',
      dst_port: 443,
      network: 'tcp',
      rule: 'DOMAIN-SUFFIX(github.com)',
      chains: ['🚀 节点选择', '🇭🇰 香港 IEPL 01'],
      process: 'git-remote-https',
      upload: 1_240_000,
      download: 18_920_000,
      start: new Date(now - 42_000).toISOString(),
    },
    {
      id: 'conn-03',
      host: 'chatgpt.com',
      dst_ip: '104.18.32.47',
      dst_port: 443,
      network: 'tcp',
      rule: 'GEOSITE(openai)',
      chains: ['🤖 AI 服务', '🇯🇵 日本东京 IEPL 01'],
      process: 'chrome.exe',
      upload: 188_400,
      download: 2_310_400,
      start: new Date(now - 180_000).toISOString(),
    },
    {
      id: 'conn-04',
      host: 'www.youtube.com',
      dst_ip: '142.250.199.78',
      dst_port: 443,
      network: 'udp',
      rule: 'GEOSITE(youtube)',
      chains: ['📺 国际媒体', '🇹🇼 台湾台北 IEPL 01'],
      process: 'chrome.exe',
      upload: 92_300,
      download: 62_450_000,
      start: new Date(now - 310_000).toISOString(),
    },
    {
      id: 'conn-05',
      host: 'registry.npmjs.org',
      dst_ip: '104.16.25.34',
      dst_port: 443,
      network: 'tcp',
      rule: 'MATCH(🐟 漏网之鱼)',
      chains: ['🐟 漏网之鱼', 'DIRECT'],
      process: 'node',
      upload: 64_100,
      download: 8_420_000,
      start: new Date(now - 24_000).toISOString(),
    },
    {
      id: 'conn-06',
      host: 'www.itachi.fans',
      dst_ip: '103.214.168.18',
      dst_port: 443,
      network: 'tcp',
      rule: 'DOMAIN-SUFFIX(itachi.fans)',
      chains: ['DIRECT'],
      process: 'meshharbord',
      upload: 128_000,
      download: 512_000,
      start: new Date(now - 640_000).toISOString(),
    },
  ]

  const vpnLogs: LocalVpnLogRow[] = [
    { id: 101, ts_ms: now - 45_000, level: 'info', message: '[TCP] 127.0.0.1:54312 --> api.anthropic.com:443 match DomainSuffix(anthropic.com) using 🤖 AI 服务[🇯🇵 日本东京 IEPL 01]' },
    { id: 102, ts_ms: now - 31_000, level: 'info', message: '[TCP] 127.0.0.1:54328 --> github.com:443 match DomainSuffix(github.com) using 🚀 节点选择[🇭🇰 香港 IEPL 01]' },
    { id: 103, ts_ms: now - 19_000, level: 'info', message: '[TLSFallback] 🐟 漏网之鱼 ServerHello race won by 🇭🇰 香港 IEPL 01 (22 ms)' },
    { id: 104, ts_ms: now - 12_000, level: 'warning', message: '[URLTest] 🇺🇸 美国硅谷 44 timed out after 3000 ms; marked degraded' },
    { id: 105, ts_ms: now - 4_000, level: 'info', message: '[DNS] fake-ip allocated 198.18.0.42 for api.openai.com (TTL 60s)' },
  ]

  const vpnAppRules: VpnAppRule[] = [
    { id: 'app-1', process_name: 'Cursor.exe', display_name: 'Cursor IDE', action: '🤖 AI 服务', enabled: true },
    { id: 'app-2', process_name: 'WeChat.exe', display_name: '微信', action: 'DIRECT', enabled: true },
    { id: 'app-3', process_name: 'steam.exe', display_name: 'Steam 下载', action: 'DIRECT', enabled: true },
    { id: 'app-4', process_name: 'Discord.exe', display_name: 'Discord', action: '🚀 节点选择', enabled: true },
  ]

  const gameBoost: VpnGameBoostConfig = {
    enabled: true,
    standalone_without_vpn: true,
    active_preset_id: 'cs2',
    region: 'hk',
    target_proxy: null,
    entry_mode: 'auto',
    primary_entry_id: 'entry-sz-bgp-01',
    backup_entry_id: 'entry-gz-cn2-01',
    dual_path_enabled: true,
    exit_region: 'hk',
    exit_node_id: 'exit-hk-game-01',
    pin_during_match: true,
    fec_policy: 'adaptive',
    rs_k: 4,
    rs_r: 2,
    xor_k: 4,
    stagger_ms: 4,
    udp_passthrough: true,
    bypass_fake_ip: true,
    fec_mode: { mode: 'adaptive', k: 4, r: 2 },
    custom_processes: [],
    custom_cidrs: [],
    presets: [...DEFAULT_GAME_BOOST_PRESETS],
    native_game_tproxy_port: 17895,
    engine_mode: 'coexist_with_mihomo',
    available_entries: [
      { id: 'entry-sz-bgp-01', name: '深圳 BGP 入口 01', region: 'CN-SZ', rtt_ms: 6, jitter_ms: 0.6, loss_pct: 0, score: 99, online: true, carrier_group: 'BGP' },
      { id: 'entry-gz-cn2-01', name: '广州电信 CN2 入口', region: 'CN-GZ', rtt_ms: 9, jitter_ms: 0.9, loss_pct: 0, score: 97, online: true, carrier_group: 'CT-CN2' },
      { id: 'entry-sh-iepl-01', name: '上海 IEPL 入口', region: 'CN-SH', rtt_ms: 21, jitter_ms: 1.4, loss_pct: 0.1, score: 94, online: true, carrier_group: 'IEPL' },
    ],
    available_exits: [
      { id: 'exit-hk-game-01', name: '香港竞技节点 01 (Full-Cone)', region: 'hk', rtt_ms: 22, jitter_ms: 1.4, loss_pct: 0, score: 98, online: true },
      { id: 'exit-jp-tyo-01', name: '东京竞技节点 01 (Full-Cone)', region: 'jp', rtt_ms: 48, jitter_ms: 2.1, loss_pct: 0.1, score: 95, online: true },
      { id: 'exit-sg-game-01', name: '新加坡竞技节点 01', region: 'sg', rtt_ms: 56, jitter_ms: 2.4, loss_pct: 0.2, score: 93, online: true },
      { id: 'exit-us-lax-01', name: '洛杉矶竞技节点 01', region: 'us_west', rtt_ms: 142, jitter_ms: 3.5, loss_pct: 0.3, score: 87, online: true },
    ],
    telemetry: {
      engine_mode: 'coexist_with_mihomo',
      standalone_without_vpn: true,
      vpn_running: true,
      active_primary_entry: '深圳 BGP 入口 01',
      active_backup_entry: '广州电信 CN2 入口',
      active_exit_node: '香港竞技节点 01 (Full-Cone)',
      match_exit_pinned: true,
      fec_mode_active: 'adaptive (RS 4+2)',
      rtt_ms: 24,
      direct_rtt_ms: 78,
      jitter_ms: 1.6,
      loss_pct: 0,
      raw_loss_pct: 1.2,
      effective_loss_pct: 0,
      fec_recovered_packets: 184,
      fec_recovery_rate_pct: 100,
      game_score: 97,
      nat_type: 'full_cone',
      nat_mapping: 'endpoint_independent',
      nat_filtering: 'endpoint_independent',
      nat_label: 'NAT Type A (Full Cone)',
      bulk_cdn_bypassed_packets: 12_480,
      local_udp_endpoint: '127.0.0.1:17895',
      native_game_tproxy_port: 17895,
      dscp_ef_applied: true,
      probed_at_ms: now - 12_000,
    },
  }

  const localGames: DetectedLocalGame[] = [
    {
      id: 'local-cs2',
      preset_id: 'cs2',
      name: 'Counter-Strike 2',
      source: 'steam',
      steam_app_id: '730',
      install_dir: 'D:\\SteamLibrary\\steamapps\\common\\Counter-Strike Global Offensive',
      processes: ['cs2.exe'],
    },
    {
      id: 'local-valorant',
      preset_id: 'valorant',
      name: 'Valorant',
      source: 'riot',
      install_dir: 'D:\\Riot Games\\VALORANT',
      processes: ['VALORANT-Win64-Shipping.exe', 'VALORANT.exe'],
    },
    {
      id: 'local-mhwilds',
      preset_id: 'mhwilds',
      name: 'Monster Hunter Wilds',
      source: 'steam',
      steam_app_id: '2246340',
      install_dir: 'D:\\SteamLibrary\\steamapps\\common\\MonsterHunterWilds',
      processes: ['MonsterHunterWilds.exe'],
    },
    {
      id: 'local-apex',
      preset_id: 'apex',
      name: 'Apex Legends',
      source: 'steam',
      steam_app_id: '1172470',
      install_dir: 'D:\\SteamLibrary\\steamapps\\common\\Apex Legends',
      processes: ['r5apex.exe', 'r5apex_dx12.exe'],
    },
  ]

  const safeBrowserExits: SafeBrowserExitInfo[] = [
    {
      id: 'exit-jp-tokyo-home',
      name: 'tokyo-home · 日本住宅出口',
      region_code: 'JP',
      region_label: 'Tokyo, Japan',
      online: true,
      rtt_ms: 48,
      suggested_timezone: 'Asia/Tokyo',
      suggested_locale: 'ja-JP',
      supports_ipv6: true,
      protocols: ['QUIC', 'SOCKS5'],
    },
    {
      id: 'exit-hk-isvoro',
      name: 'isvoro-hk · 香港原生出口',
      region_code: 'HK',
      region_label: 'Hong Kong',
      online: true,
      rtt_ms: 19,
      suggested_timezone: 'Asia/Hong_Kong',
      suggested_locale: 'zh-HK',
      supports_ipv6: true,
      protocols: ['QUIC', 'SOCKS5'],
    },
    {
      id: 'exit-sg-edge',
      name: 'sg-edge-01 · 新加坡出口',
      region_code: 'SG',
      region_label: 'Singapore',
      online: true,
      rtt_ms: 59,
      suggested_timezone: 'Asia/Singapore',
      suggested_locale: 'en-SG',
      supports_ipv6: true,
      protocols: ['QUIC', 'SOCKS5'],
    },
    {
      id: 'exit-us-sjc',
      name: 'us-west-01 · 美国圣何塞',
      region_code: 'US',
      region_label: 'San Jose, US',
      online: true,
      rtt_ms: 152,
      suggested_timezone: 'America/Los_Angeles',
      suggested_locale: 'en-US',
      supports_ipv6: false,
      protocols: ['SOCKS5'],
    },
  ]

  const safeBrowserProfiles: SafeBrowserProfile[] = [
    {
      id: 'sb-tokyo-research',
      name: '东京独立工作区',
      exit_node_id: 'exit-jp-tokyo-home',
      browser_engine: 'chrome',
      timezone: 'Asia/Tokyo',
      locale: 'ja-JP',
      startup_url: 'https://chat.openai.com',
      color_tag: 'blue',
      created_at_ms: now - 14 * 86400_000,
      last_used_at_ms: now - 180_000,
    },
    {
      id: 'sb-hk-finance',
      name: '香港账户隔离窗口',
      exit_node_id: 'exit-hk-isvoro',
      browser_engine: 'edge',
      timezone: 'Asia/Hong_Kong',
      locale: 'zh-HK',
      startup_url: 'https://www.itachi.fans',
      color_tag: 'teal',
      created_at_ms: now - 7 * 86400_000,
      last_used_at_ms: now - 2 * 86400_000,
    },
  ]

  const safeBrowserStatus: Record<string, SafeBrowserRuntimeStatus> = {
    'sb-tokyo-research': {
      profile_id: 'sb-tokyo-research',
      state: 'running',
      session_id: 'sbs-90210',
      proxy_addr: '127.0.0.1:41902',
      exit_node_id: 'exit-jp-tokyo-home',
      exit_name: 'tokyo-home · 日本住宅出口',
      exit_region: 'JP',
      transport_protocol: 'QUIC',
      browser_engine: 'chrome',
      pid: 28412,
      started_at_ms: now - 18 * 60_000,
      lease_expires_at_ms: now + 42 * 60_000,
      underlay_bound: true,
      active_streams: 6,
      total_requests: 318,
      bytes_tx: 2_480_000,
      bytes_rx: 28_920_000,
      verified_exit_ip: '154.17.24.88',
      verified_exit_country: 'Japan',
      verified_exit_city: 'Tokyo',
      last_error: null,
    },
    'sb-hk-finance': {
      profile_id: 'sb-hk-finance',
      state: 'stopped',
      exit_node_id: 'exit-hk-isvoro',
      exit_name: 'isvoro-hk · 香港原生出口',
      exit_region: 'HK',
      underlay_bound: false,
      active_streams: 0,
      total_requests: 0,
      bytes_tx: 0,
      bytes_rx: 0,
      last_error: null,
    },
  }

  const forwards: PortForwardItem[] = [
    {
      id: 'pf-1',
      name: 'JupyterLab · siat63',
      target_device_id: '676000000000000000000004',
      target_device_name: 'siat63 · 8×H100',
      remote_host: '127.0.0.1',
      remote_port: 8888,
      local_port: 18888,
      active: true,
      open_url: 'http://127.0.0.1:18888',
    },
    {
      id: 'pf-2',
      name: 'TensorBoard · siat63',
      target_device_id: '676000000000000000000004',
      target_device_name: 'siat63 · 8×H100',
      remote_host: '127.0.0.1',
      remote_port: 6006,
      local_port: 16006,
      active: true,
      open_url: 'http://127.0.0.1:16006',
    },
    {
      id: 'pf-3',
      name: 'OpenWrt LuCI · home-router',
      target_device_id: '676000000000000000000008',
      target_device_name: 'home-router · OpenWrt Gateway',
      remote_host: '127.0.0.1',
      remote_port: 80,
      local_port: 18080,
      active: true,
      open_url: 'http://127.0.0.1:18080',
    },
  ]

  const quickDropConfig: QuickDropConfig = {
    download_dir: mockOs === 'macos' ? '/Users/itachi/Downloads/MeshHarbor' : 'C:\\Users\\jesus\\Downloads\\MeshHarbor',
    auto_accept_own_devices: true,
    accept_cross_account_from: 'anyone_with_confirm',
    max_file_bytes: 512 * 1024 * 1024,
    pending_requests: [
      {
        transfer_id: 'qd-incoming-01',
        sender_device_id: '676000000000000000000001',
        sender_device_name: 'MacBook Pro M4 Max',
        target_device_id: selfDevice.id,
        sender_email: 'colleague@siat.ac.cn',
        sender_label: 'Dr. Lin (SIAT)',
        cross_account: true,
        is_shared_device: false,
        kind: 'file',
        file_name: 'h100-kvcache-benchmark-v9.pdf',
        bytes_total: 4_412_880,
        status: 'awaiting_accept',
        created_at_ms: now - 95_000,
      },
    ],
  }

  const MOCK_PNG_THUMB_B64 =
    'iVBORw0KGgoAAAANSUhEUgAAAEAAAAAoCAYAAABOzvzpAAAAa0lEQVR42u3asQ2AIBBAUZZxCsZxE9d0A+gtlYYBKIDE3CP5ydWvuGtIx1m/yCUAfcjXEyoAAAAAAAAAAAAAowB/ewAAAADgCgAAAADALIC7vNsDAACAJQgAAAAAAAAAAAAAAIC1AH6JBa0Bfm4ofRzHgYMAAAAASUVORK5CYII='

  const clipboardHistory: ClipboardHistoryItem[] = [
    {
      id: 'cb-files-ready',
      source_device_id: '676000000000000000000001',
      source_device_name: 'MacBook Pro M4 Max',
      kind: 'files',
      preview: 'Q4-Architecture-Notes.pdf +1 files (3.4 MiB)',
      size_bytes: 3_565_158,
      sha256: 'f1a2b3c4d5e60718293a4b5c6d7e8f90f1a2b3c4d5e60718293a4b5c6d7e8f90',
      created_at_ms: now - 18_000,
      files: [
        {
          name: 'Q4-Architecture-Notes.pdf',
          size_bytes: 2_621_440,
          sha256: '11'.repeat(32),
          mime: 'application/pdf',
        },
        {
          name: 'network-topology.png',
          size_bytes: 943_718,
          sha256: '22'.repeat(32),
          mime: 'image/png',
        },
      ],
      transfer_source: {
        source_overlay_addr: '100.64.0.12:19092',
        fetch_token: 'mock-p2p-token-1',
        expires_at_ms: now + 600_000,
      },
      fetch_state: 'ready',
      transport: 'p2p',
      local_paths: [
        '/tmp/clipboard-cache/cb-files-ready/Q4-Architecture-Notes.pdf',
        '/tmp/clipboard-cache/cb-files-ready/network-topology.png',
      ],
    },
    {
      id: 'cb-img-1',
      source_device_id: '676000000000000000000003',
      source_device_name: 'Surface Laptop Studio',
      kind: 'image_png',
      preview: 'PNG image (148.2 KiB)',
      image_mime: 'image/png',
      content_b64: MOCK_PNG_THUMB_B64,
      size_bytes: 151_756,
      sha256: 'e1b2c3d4e5f60718293a4b5c6d7e8f90e1b2c3d4e5f60718293a4b5c6d7e8f90',
      created_at_ms: now - 35_000,
      fetch_state: 'ready',
      transport: 'p2p',
    },
    {
      id: 'cb-1',
      source_device_id: '676000000000000000000001',
      source_device_name: 'MacBook Pro M4 Max',
      kind: 'text',
      preview: 'export CUDA_DEVICE_ORDER=PCI_BUS_ID CUDA_VISIBLE_DEVICES=4,5,6,7',
      size_bytes: 64,
      sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90',
      created_at_ms: now - 92_000,
      fetch_state: 'ready',
      transport: 'inline',
    },
    {
      id: 'cb-files-ondemand',
      source_device_id: '676000000000000000000004',
      source_device_name: 'siat63 · 8×H100',
      kind: 'files',
      preview: 'checkpoint-epoch-12.safetensors (148.0 MiB)',
      size_bytes: 155_189_248,
      sha256: 'd4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3',
      created_at_ms: now - 6 * 60_000,
      files: [
        {
          name: 'checkpoint-epoch-12.safetensors',
          size_bytes: 155_189_248,
          sha256: '33'.repeat(32),
          mime: 'application/octet-stream',
        },
      ],
      transfer_source: {
        source_overlay_addr: '100.64.0.63:19092',
        fetch_token: 'mock-p2p-token-large',
        expires_at_ms: now + 600_000,
      },
      fetch_state: 'available',
      transport: 'p2p',
    },
    {
      id: 'cb-3',
      source_device_id: '676000000000000000000003',
      source_device_name: 'Surface Laptop Studio',
      kind: 'text',
      preview: 'ssh -J isvoro-hk ubuntu@100.64.0.63',
      size_bytes: 36,
      sha256: 'c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2',
      created_at_ms: now - 24 * 60_000,
      fetch_state: 'ready',
      transport: 'relay',
    },
  ]

  const receivedShares: DesktopShareRow[] = [
    {
      id: '676010000000000000000001',
      device_id: '676020000000000000000001',
      device_name: 'lab-a800-02',
      device_display_name: 'SIAT Lab · 8×A800 Node',
      owner_username: 'lin@siat.ac.cn',
      recipient_username: 'itachi@itachi.fans',
      permissions: { desktop_view: true, desktop_control: true, files_read: true, files_write: false, ssh: true },
      expires_at_ms: now + 5 * 86400_000,
      created_at_ms: now - 2 * 86400_000,
      revision: 1,
    },
    {
      id: '676010000000000000000002',
      device_id: '676020000000000000000002',
      device_name: 'build-mac-mini',
      device_display_name: 'CI Signing Mac mini M4',
      owner_username: 'release@itachi.fans',
      recipient_username: 'itachi@itachi.fans',
      permissions: { desktop_view: true, desktop_control: false, files_read: true, files_write: false },
      permanent: true,
      created_at_ms: now - 30 * 86400_000,
      revision: 2,
    },
  ]

  const sentShares: DesktopShareRow[] = [
    {
      id: '676010000000000000000003',
      device_id: '676000000000000000000004',
      device_name: 'siat63',
      device_display_name: 'siat63 · 8×H100',
      owner_username: 'itachi@itachi.fans',
      recipient_username: 'chen@siat.ac.cn',
      permissions: { desktop_view: true, desktop_control: false, files_read: true, files_write: false },
      expires_at_ms: now + 3 * 86400_000,
      created_at_ms: now - 86400_000,
      revision: 1,
    },
    {
      id: '676010000000000000000004',
      device_id: '676000000000000000000003',
      device_name: 'surface',
      device_display_name: 'Surface Laptop Studio',
      owner_username: 'itachi@itachi.fans',
      recipient_username: 'qa@itachi.fans',
      permissions: { desktop_view: true, desktop_control: true, files_read: false, files_write: false },
      expires_at_ms: now + 18 * 3600_000,
      created_at_ms: now - 6 * 3600_000,
      revision: 1,
    },
  ]

  const invitationsRaw: RawDesktopInvitationsPayload = {
    own_account: true,
    grants: [
      [
        selfDevice.id,
        {
          invite_id: '676030000000000000000001',
          inviter: 'ops@siat-cluster.org',
          org: 'SIAT Research Cluster',
          access_until_ms: now + 14 * 3600_000,
          features: { desktop_view: true, files: true, network: true },
          features_revision: 1,
        },
      ],
    ],
  }

  const alertRules: AlertRule[] = [
    {
      id: 'rule-gpu-idle',
      name: 'GPU 占卡空转告警 (>30 分钟)',
      kind: 'gpu_idle',
      enabled: true,
      threshold: 30,
      cooldown_secs: 1800,
      device_tags: ['gpu-cluster'],
      created_at: new Date(now - 20 * 86400_000).toISOString(),
    },
    {
      id: 'rule-node-offline',
      name: '核心中继与 GPU 主机离线告警',
      kind: 'device_offline',
      enabled: true,
      threshold: 120,
      cooldown_secs: 600,
      device_tags: ['relay', 'prod'],
      created_at: new Date(now - 18 * 86400_000).toISOString(),
    },
    {
      id: 'rule-gpu-temp',
      name: 'GPU 高温过热告警 (>80°C)',
      kind: 'gpu_temp_high',
      enabled: true,
      threshold: 80,
      cooldown_secs: 900,
      device_tags: ['gpu-cluster'],
      created_at: new Date(now - 12 * 86400_000).toISOString(),
    },
    {
      id: 'rule-disk-high',
      name: '根分区磁盘使用率告警 (>90%)',
      kind: 'disk_usage_high',
      enabled: false,
      threshold: 90,
      cooldown_secs: 3600,
      device_tags: ['prod'],
      created_at: new Date(now - 5 * 86400_000).toISOString(),
    },
  ]

  const alertEvents: AlertEvent[] = [
    {
      id: 'evt-1',
      rule_id: 'rule-gpu-idle',
      rule_name: 'GPU 占卡空转告警 (>30 分钟)',
      kind: 'gpu_idle',
      device_id: '676000000000000000000004',
      device_name: 'siat63 · 8×H100',
      severity: 'warning',
      message: 'GPU #3 (H100) held by chen with 18.2 GiB VRAM allocated and 0% SM utilization for 48m',
      triggered_at_ms: now - 18 * 60_000,
      resolved_at_ms: null,
    },
    {
      id: 'evt-2',
      rule_id: 'rule-gpu-temp',
      rule_name: 'GPU 高温过热告警 (>80°C)',
      kind: 'gpu_temp_high',
      device_id: '676000000000000000000005',
      device_name: 'siat64 · 4×A100',
      severity: 'warning',
      message: 'GPU #1 (A100) reached 81°C (sw_thermal throttle active)',
      triggered_at_ms: now - 7 * 60_000,
      resolved_at_ms: null,
    },
    {
      id: 'evt-3',
      rule_id: 'rule-node-offline',
      rule_name: '核心中继与 GPU 主机离线告警',
      kind: 'device_offline',
      device_id: '676000000000000000000010',
      device_name: 'us-west-01 · San Jose Standby',
      severity: 'info',
      message: 'Device us-west-01 offline for 2h',
      triggered_at_ms: now - 120 * 60_000,
      resolved_at_ms: null,
    },
    {
      id: 'evt-4',
      rule_id: 'rule-node-offline',
      rule_name: '核心中继与 GPU 主机离线告警',
      kind: 'device_offline',
      device_id: '676000000000000000000006',
      device_name: 'isvoro-hk · Core Relay',
      severity: 'critical',
      message: 'Brief heartbeat jitter on isvoro-hk resolved automatically',
      triggered_at_ms: now - 18 * 3600_000,
      resolved_at_ms: now - 17.9 * 3600_000,
    },
  ]

  const configEntries: DesktopConfigEntry[] = [
    { key: 'companion_autostart', value: 'true', kind: 'bool', restart_required: false, description: 'Launch tray companion automatically at login', group: 'device', group_label: 'Device', tier: 'essential', default: 'true' },
    { key: 'overlay_warm_relay', value: 'true', kind: 'bool', restart_required: false, description: 'Maintain standing warm TURN/UDP relay allocation', group: 'network_carriers', group_label: 'Network Carriers', tier: 'standard', default: 'true' },
    { key: 'overlay_lan_capture_probe', value: 'true', kind: 'bool', restart_required: false, description: 'Detect split-prefix corporate VPN LAN capture', group: 'network_routing', group_label: 'Routing', tier: 'standard', default: 'true' },
    { key: 'local_restart_enabled', value: 'true', kind: 'bool', restart_required: false, description: 'Allow desktop UI to request supervised daemon restart', group: 'device', group_label: 'Device', tier: 'essential', default: 'true' },
    { key: 'files_dir', value: quickDropConfig.download_dir, kind: 'string', restart_required: false, description: 'Destination folder for incoming Quick Drop files', group: 'files', group_label: 'Files', tier: 'essential', default: null },
    { key: 'video_max_fps', value: '60', kind: 'string', restart_required: false, description: 'Maximum capture frame rate for remote desktop', group: 'video_encoding', group_label: 'Video Encoding', tier: 'standard', default: '60' },
    { key: 'clipboard_sync_enabled', value: 'true', kind: 'bool', restart_required: false, description: 'Enable end-to-end encrypted Universal Clipboard sync', group: 'remote_desktop', group_label: 'Remote Desktop', tier: 'essential', default: 'true' },
    { key: 'log_level', value: 'info', kind: 'enum:debug|info|warn|error', restart_required: true, description: 'Background daemon log verbosity', group: 'device', group_label: 'Device', tier: 'advanced', default: 'info' },
  ]

  return {
    signedIn: true,
    authEpoch: 1,
    locale: 'zh-CN',
    appearance: 'light',
    autostart: {
      supported: mockOs !== 'macos',
      enabled: true,
      scope: mockOs === 'macos' ? 'macos' : mockOs === 'windows' ? 'user' : 'xdg',
      note:
        mockOs === 'macos'
          ? 'macOS manages this: System Settings → General → Login Items.'
          : 'Installed for your account only.',
    },
    filesDir: {
      available: true,
      reason: null,
      supported: true,
      effective: quickDropConfig.download_dir,
      configured: quickDropConfig.download_dir,
      configured_resolved: quickDropConfig.download_dir,
    },
    devices,
    pendingConsents: [],
    configEntries,
    updateInfo: {
      current: '9.0.0',
      latest: '9.0.0',
      stage: 'up_to_date',
      update_available: false,
      staged_ready: false,
      owner: 'daemon',
      message: null,
      updated_at_unix: Math.floor(now / 1000),
    },
    vpn,
    vpnConnections,
    vpnLogs,
    vpnProfileDocs: {
      auto: {
        raw_yaml: '# MeshHarbor Official Managed Subscription\nmode: rule\nmixed-port: 7897\n',
        override_yaml: '# User override rules\nrules:\n  - DOMAIN-SUFFIX,itachi.fans,DIRECT\n',
      },
      'sub-lab-backup': {
        raw_yaml: '# SIAT Lab Backup Profile\nmode: rule\n',
        override_yaml: '',
      },
    },
    vpnAppRules,
    gameBoost,
    localGames,
    safeBrowserExits,
    safeBrowserProfiles,
    safeBrowserStatus,
    forwards,
    quickDropConfig,
    quickDropSettings: { accept_cross_account_from: 'anyone_with_confirm' },
    quickDropTransfers: {},
    clipboardConfig: {
      enabled: true,
      max_bytes: DEFAULT_CLIPBOARD_MAX_BYTES,
      auto_fetch_max_bytes: 20 * 1024 * 1024,
      ignore_concealed: false,
      excluded_apps: [...DEFAULT_CLIPBOARD_EXCLUDED_APPS],
    },
    clipboardHistory,
    gpuHosts: buildMockGpuHosts(),
    receivedShares,
    sentShares,
    invitationsRaw,
    alertRules,
    alertEvents,
    terminal: createMockTerminalState(),
    eventListeners: new Map(),
    nextId: 1000,
    activeDocGen: 1,
  }
}

let sharedMockState: MockInternalState | null = null

function getState(): MockInternalState {
  if (!sharedMockState) {
    sharedMockState = createInitialMockState()
  }
  return sharedMockState
}

export function resetMockState(): void {
  sharedMockState = createInitialMockState()
}

function emitMockTopic(state: MockInternalState, topic: EventHubTopic, payload: unknown): void {
  const bucket = state.eventListeners.get(topic)
  if (!bucket) return
  for (const fn of bucket) {
    try {
      fn(payload)
    } catch {
      /* isolate listener errors */
    }
  }
}

function buildMockStatus(state: MockInternalState): DesktopStatusReport {
  const ownDevices = state.devices.filter((d) => !d.is_cross_tenant && !d.is_guest)
  const selfDevice = ownDevices.find((d) => d.is_self) ?? ownDevices[0] ?? state.devices[0]
  return {
    enrolled: state.signedIn,
    personal_enrolled: state.signedIn,
    has_invitations: Boolean(state.invitationsRaw.grants?.length),
    is_guest: false,
    agent_id: state.signedIn ? selfDevice.id : null,
    tenant_id: state.signedIn ? TENANT_ID : null,
    server_url: state.signedIn ? SERVER_URL : null,
    device_name: selfDevice.name,
    agent_version: '9.0.0',
    service_running: true,
    service_kind: resolveEffectiveMockOs() === 'windows' ? 'scheduledTask' : 'launchd',
    attention: null,
    log_dir: resolveEffectiveMockOs() === 'macos' ? '/Library/Logs/MeshHarbor' : 'C:\\Users\\jesus\\AppData\\Local\\MeshHarbor\\logs',
    config_dir: resolveEffectiveMockOs() === 'macos' ? '/Users/itachi/Library/Application Support/MeshHarbor' : 'C:\\Users\\jesus\\AppData\\Roaming\\MeshHarbor',
    config_split: false,
    running: true,
    connected: state.signedIn,
    control_connected: state.signedIn,
    control_plane_state: state.signedIn ? 'connected' : 'offline',
    harbor_fabric_state: state.signedIn ? 'direct' : 'inactive',
    overlay_ip: state.signedIn ? (selfDevice.overlay_ip ?? '100.64.0.11') : null,
    direct_peers: state.signedIn ? 7 : 0,
    relay_peers: state.signedIn ? 1 : 0,
  }
}

function buildMockAccountState(state: MockInternalState): DesktopAccountState {
  const status = buildMockStatus(state)
  return {
    revision: state.authEpoch,
    auth_epoch: state.authEpoch,
    phase: 'ready',
    signed_in: state.signedIn,
    mode: state.signedIn ? 'signedIn' : 'idle',
    connection_state: state.signedIn ? 'connected' : 'idle',
    email: state.signedIn ? 'itachi@itachi.fans' : null,
    server_url: state.signedIn ? SERVER_URL : null,
    account: state.signedIn
      ? {
          email: 'itachi@itachi.fans',
          username: 'itachi',
          display_name: 'Itachi',
          server_url: SERVER_URL,
          tenant_id: TENANT_ID,
          agent_id: status.agent_id ?? '',
        }
      : null,
    status,
    identity_key: state.signedIn ? `${SERVER_URL}|${TENANT_ID}|${status.agent_id}` : null,
    reload_pending: false,
    guest_invite_count: state.invitationsRaw.grants?.length ?? 0,
  }
}

function buildMockDeviceView(state: MockInternalState): DesktopDeviceView {
  const ownDevices = state.devices.filter((d) => !d.is_cross_tenant && !d.is_guest)
  const selfDevice = ownDevices.find((d) => d.is_self) ?? ownDevices[0] ?? state.devices[0]
  const rttByName: Record<string, { rtt: number | null; conn: string; relay?: string }> = {
    macbook: { rtt: 3, conn: 'direct' },
    Algorithm: { rtt: 2, conn: 'direct' },
    surface: { rtt: 4, conn: 'direct' },
    siat63: { rtt: 8, conn: 'direct' },
    siat64: { rtt: 9, conn: 'direct' },
    'isvoro-hk': { rtt: 19, conn: 'direct' },
    'tokyo-home': { rtt: 48, conn: 'relay', relay: 'turn' },
    'home-router': { rtt: 1, conn: 'direct' },
    'sg-edge-01': { rtt: 59, conn: 'direct' },
    'us-west-01': { rtt: null, conn: 'offline' },
  }
  return {
    available: true,
    reason: null,
    status: {
      connected: state.signedIn,
      overlay_ip: selfDevice.overlay_ip ?? '100.64.0.11',
      node_id: selfDevice.overlay_node_id ?? 'node-self',
      name: selfDevice.name,
      version: '9.0.0',
      tenant_id: TENANT_ID,
      personal_enrolled: state.signedIn,
      is_guest: false,
      direct_socks: [{ rx_pkts: 48_920 }],
      warm_relay: { state: 'live' },
    },
    peers: ownDevices
      .filter((d) => !d.is_self)
      .map((d) => {
        const meta = rttByName[d.name] ?? { rtt: 28, conn: 'direct' }
        return {
          node_id: d.overlay_node_id ?? `node-${d.name}`,
          agent_id: d.id,
          name: d.name,
          overlay_ip: d.overlay_ip ?? null,
          online: Boolean(d.is_online),
          connection: d.is_online ? meta.conn : 'offline',
          stalled: false,
          upgrading: false,
          relay_kind: meta.relay ?? null,
          rtt_ms: d.is_online ? meta.rtt : null,
        }
      }),
  }
}

function buildMockMesh(state: MockInternalState): DesktopMeshView {
  const ownDevices = state.devices.filter((d) => !d.is_cross_tenant && !d.is_guest)
  const selfDevice = ownDevices.find((d) => d.is_self) ?? ownDevices[0] ?? state.devices[0]
  const selfId = selfDevice.overlay_node_id ?? 'node-self'
  const view = buildMockDeviceView(state)
  return {
    org: 'Itachi Personal Harbor',
    enabled: true,
    center: { id: 'node-isvoro-hk', name: 'isvoro-hk' },
    self_node_id: selfId,
    overlay: '100.64.0.0/10',
    acl_mode: 'allow_all',
    nodes: ownDevices.map((d) => ({
      id: d.overlay_node_id ?? `node-${d.name}`,
      label: d.display_name || d.name,
      name: d.name,
      overlay_ip: d.overlay_ip ?? undefined,
      agent_id_hex: d.id,
      relay_home: d.relay_home ?? null,
      status: d.is_online ? 'online' : 'offline',
    })),
    agents: ownDevices.map((d) => ({
      id: d.id,
      name: d.name,
      display_name: d.display_name ?? null,
      last_presence: d.is_online ? 'online' : 'offline',
      agent_version: d.agent_version ?? '9.0.0',
      relay_home: d.relay_home ?? null,
      os: d.os,
    })),
    edges: view.peers
      .filter((p) => p.online && p.node_id)
      .map((p) => ({
        kind: p.connection === 'relay' ? 'relay' : 'direct',
        from: selfId,
        to: p.node_id!,
        carrier: p.connection || 'direct',
        rtt_ms: p.rtt_ms ?? null,
        stalled: Boolean(p.stalled),
        reports: 2,
      })),
  }
}

export function createMockDesktopApi(): DesktopApi {
  return {
    daemon: {
      async getStatus() {
        return buildMockStatus(getState())
      },
      async getAccountState() {
        return buildMockAccountState(getState())
      },
      async getDeviceView() {
        return buildMockDeviceView(getState())
      },
      async getDevicesPage(
        page = 1,
        perPage = 100,
        scope?: DesktopDevicesScope,
      ): Promise<DesktopDevicesPage> {
        const all = getState().devices
        const filtered =
          scope === 'all'
            ? all
            : all.filter((d) => !d.is_cross_tenant && !d.is_guest)
        const start = Math.max(0, (page - 1) * perPage)
        const items = filtered
          .slice(start, start + perPage)
          .map((d) => ({ ...d, tags: [...(d.tags ?? [])] }))
        return {
          org: 'primary',
          items,
          total: filtered.length,
          page,
          per_page: perPage,
          total_pages: Math.max(1, Math.ceil(filtered.length / Math.max(1, perPage))),
          overlay: 'ok',
          acl_mode: 'off',
          superadmin_device: all.some((d) => Boolean(d.is_cross_tenant || d.is_guest)),
        }
      },
      async getDevices(page = 1, perPage = 100, scope?: DesktopDevicesScope) {
        const res = await this.getDevicesPage(page, perPage, scope)
        return res.items
      },
      async getMesh() {
        return buildMockMesh(getState())
      },
      async ping(target) {
        const st = getState()
        const found = st.devices.find(
          (d) =>
            d.name.toLowerCase() === target.toLowerCase() ||
            d.overlay_ip === target ||
            d.id === target,
        )
        const baseRtt =
          found?.name === 'tokyo-home'
            ? 47.4
            : found?.name === 'sg-edge-01'
              ? 58.6
              : found?.name === 'isvoro-hk'
                ? 18.8
                : found?.name === 'siat63'
                  ? 7.9
                  : 4.2
        return {
          overlay_ip: found?.overlay_ip ?? '100.64.0.1',
          rtt_ms: Number((baseRtt + (Math.random() * 2.4 - 1.2)).toFixed(1)),
        }
      },
      async launchNativeViewer(input) {
        const st = getState()
        const tenantId = input.tenantId?.trim() || TENANT_ID
        const launchGen = ++st.nextId
        return {
          session_key: `${tenantId}:${input.agentId}`,
          launch_gen: launchGen,
          viewer_path: 'mock://meshharbor-viewer',
        }
      },
      async stopNativeViewer(_sessionKey: string, _launchGen?: number) {},
      async openRemote(_agentId: string, _org?: string, _tenantId?: string) {
        return { surface: 'browser' }
      },
      async openSharedRemote() {
        return { surface: 'browser' }
      },
      async openWebConsole() {},
      async openGpuWeb() {},
      async openVpnWeb() {},
      async getUpdateStatus() {
        return { ...getState().updateInfo }
      },
      async checkUpdate() {
        const st = getState()
        st.updateInfo = {
          ...st.updateInfo,
          stage: 'up_to_date',
          update_available: false,
          updated_at_unix: Math.floor(Date.now() / 1000),
        }
        return { ...st.updateInfo }
      },
      async applyUpdate() {
        const st = getState()
        st.updateInfo = { ...st.updateInfo, stage: 'up_to_date' }
        return { ...st.updateInfo }
      },
      async restartDaemon() {
        return {
          started: true,
          supervisor: 'mock',
          restart_by: 'supervisor',
          exit_code: 0,
          pid: 4242,
          started_at_ms: Date.now(),
          restart_within_s: 5,
          refusal: null,
          predates: false,
        }
      },
      async getPendingConsents() {
        return [...getState().pendingConsents]
      },
      async decideConsent(session, approve) {
        const st = getState()
        st.pendingConsents = st.pendingConsents.filter((c) => c.session_id !== session)
        return approve ? 'approved' : 'denied'
      },
      async getDefaultServer() {
        return SERVER_URL
      },
      async getDefaultDeviceName() {
        const selfDevice = getState().devices.find((d) => d.is_self)
        return selfDevice?.name ?? 'MeshHarbor-PC'
      },
      async loginStart(server) {
        const clean = server.trim() || SERVER_URL
        return {
          op_id: ++getState().nextId,
          user_code: 'MH90-4821',
          url: `${clean}/device?code=MH90-4821`,
          opened: true,
        }
      },
      async loginWait() {
        const st = getState()
        st.signedIn = true
        st.authEpoch += 1
        emitMockTopic(st, 'auth-changed', buildMockAccountState(st))
        return buildMockStatus(st)
      },
      async loginCancel() {},
      async signOut() {
        const st = getState()
        st.signedIn = false
        st.authEpoch += 1
        const snapshot = buildMockAccountState(st)
        emitMockTopic(st, 'auth-changed', snapshot)
        return {
          signed_out: true,
          stale: false,
          reload_pending: false,
          snapshot,
        }
      },
      async joinInvite(code, deviceName) {
        const st = getState()
        const inviteId = `6760300000000000000${String(++st.nextId).slice(-5)}`
        const selfDevice = st.devices.find((d) => d.is_self) ?? st.devices[0]
        const grants = st.invitationsRaw.grants ?? []
        grants.push([
          selfDevice.id,
          {
            invite_id: inviteId,
            inviter: `invite-${code}@meshharbor.io`,
            org: deviceName ? `${deviceName} Workspace` : 'Invited Organization',
            access_until_ms: Date.now() + 24 * 3600_000,
            features: { desktop_view: true, files: true },
            features_revision: 1,
          },
        ])
        st.invitationsRaw.grants = grants
        return {
          ...buildMockStatus(st),
          saved: true,
          service_started: true,
          service_error: null,
          restart_triggered: false,
          attached: true,
          invite_id: inviteId,
          joined_agent_id: selfDevice.id,
          inviter: `invite-${code}@meshharbor.io`,
          org: 'Invited Organization',
          access_until_ms: Date.now() + 24 * 3600_000,
        }
      },
      async leaveInvite(inviteId) {
        const st = getState()
        st.invitationsRaw.grants = (st.invitationsRaw.grants ?? []).filter((entry) => {
          const info = Array.isArray(entry) ? entry[1] : entry
          return info.invite_id !== inviteId
        })
        return {
          left: 1,
          signed_out: false,
          reload_pending: false,
          snapshot: buildMockAccountState(st),
        }
      },
      async getInvitations() {
        return normalizeDesktopInvitations(getState().invitationsRaw)
      },
      async firstRunDone() {},
      async getAutostart() {
        return { ...getState().autostart }
      },
      async setAutostart(enabled) {
        const st = getState()
        st.autostart = { ...st.autostart, enabled }
        return { ...st.autostart }
      },
      async getFilesDir() {
        return { ...getState().filesDir }
      },
      async pickFilesDir() {
        const st = getState()
        const nextDir =
          resolveEffectiveMockOs() === 'macos'
            ? '/Users/itachi/Downloads/MeshHarbor-Drops'
            : 'D:\\MeshHarbor-Drops'
        st.filesDir = {
          ...st.filesDir,
          effective: nextDir,
          configured: nextDir,
          configured_resolved: nextDir,
        }
        st.quickDropConfig.download_dir = nextDir
        return { cancelled: false, value: nextDir, entry: null }
      },
      async openFilesDir() {},
      async openConfigDir() {},
      async openLogDir() {},
      async getPermissions(): Promise<DesktopPermissionState> {
        const isMac = resolveEffectiveMockOs() === 'macos'
        return {
          applicable: isMac,
          screen_recording: true,
          accessibility: true,
        }
      },
      async requestPermission() {},
      async getConfigEntries() {
        return getState().configEntries.map((e) => ({ ...e }))
      },
      async setAppearance(mode) {
        const st = getState()
        const normalized = mode === 'dark' ? 'dark' : 'light'
        st.appearance = normalized
        emitMockTopic(st, 'appearance', normalized)
        return normalized
      },
      async getUiLanguage() {
        const st = getState()
        return { language: st.locale, saved: st.locale }
      },
      async setUiLanguage(lang) {
        const st = getState()
        st.locale = lang
        emitMockTopic(st, 'language', lang)
        return { language: lang, saved: lang }
      },
      async updateDeviceTags(_tenantId, agentId, tags) {
        const st = getState()
        const clean = [...new Set(tags.map((t) => t.trim()).filter(Boolean))]
        const dev = st.devices.find((d) => d.id === agentId)
        if (dev) dev.tags = clean
        return { tags: clean }
      },
      async sendWol(_tenantId, _agentId, opts) {
        return {
          ok: true,
          relay_agent_id: '676000000000000000000008',
          relay_name: 'home-router',
          mac: opts?.mac ?? 'D8:5E:D3:8A:1F:42',
          broadcast_ip: '192.168.31.255',
          error: null,
        }
      },
      async sendPower(_tenantId, _agentId, action) {
        return { ok: true, action, error: null }
      },
      async pmtilesRange() {
        throw new Error('PMTiles IPC proxy is only available in Tauri desktop runtime')
      },
    },

    vpn: {
      async getSnapshot() {
        const v = getState().vpn
        return {
          ...v,
          groups: v.groups.map((g) => ({ ...g, all: [...g.all] })),
          nodes: { ...v.nodes },
          subscriptions: v.subscriptions.map((s) => ({ ...s })),
          app_rules: [...getState().vpnAppRules],
        }
      },
      async apply(patch) {
        const st = getState()
        const v = st.vpn
        if (typeof patch.enabled === 'boolean') {
          v.running = patch.enabled
          if (!patch.enabled) {
            v.gateway_mode = 'off'
            v.system_proxy = false
            v.tun_enabled = false
          } else if (v.gateway_mode === 'off') {
            v.gateway_mode = patch.gateway_mode ?? 'tun'
          }
        }
        if (patch.gateway_mode !== undefined) {
          v.gateway_mode = patch.gateway_mode
          v.running = patch.gateway_mode !== 'off'
          v.tun_enabled = v.running && patch.gateway_mode === 'tun'
          if (patch.gateway_mode === 'off') v.system_proxy = false
        }
        if (patch.route_mode !== undefined) v.route_mode = patch.route_mode
        if (typeof patch.system_proxy === 'boolean') v.system_proxy = v.running && patch.system_proxy
        if (typeof patch.allow_lan === 'boolean') v.allow_lan = patch.allow_lan
        if (typeof patch.cn_bypass === 'boolean') v.cn_bypass = patch.cn_bypass
        if (typeof patch.adblock_enabled === 'boolean') v.adblock_enabled = patch.adblock_enabled
        if (typeof patch.ipv6_policy === 'string') v.ipv6_policy = patch.ipv6_policy
        if (typeof patch.tun_stack === 'string') v.tun_stack = patch.tun_stack
        if (typeof patch.tun_strict_route === 'boolean') v.tun_strict_route = patch.tun_strict_route
        if (typeof patch.tun_mtu === 'number') v.tun_mtu = patch.tun_mtu
        if (typeof patch.dns_enhanced_mode === 'string') v.dns_enhanced_mode = patch.dns_enhanced_mode
        if (typeof patch.unified_delay === 'boolean') v.unified_delay = patch.unified_delay
        if (typeof patch.tcp_concurrent === 'boolean') v.tcp_concurrent = patch.tcp_concurrent
        if (typeof patch.log_level === 'string') v.log_level = patch.log_level
        if (typeof patch.keep_core_running === 'boolean') v.keep_core_running = patch.keep_core_running
        if (typeof patch.template_preset === 'string') v.template_preset = patch.template_preset
        if (Array.isArray(patch.custom_rules)) v.custom_rules = [...patch.custom_rules]
        v.revision += 1
        v.device_vpn_revision = v.revision
        return this.getSnapshot()
      },
      async setMode(mode) {
        const v = getState().vpn
        v.route_mode = mode
        v.revision += 1
      },
      async selectMember(group, member) {
        const v = getState().vpn
        const target = v.groups.find((g) => g.name === group)
        if (target && target.all.includes(member)) {
          target.now = member
          const node = v.nodes[member]
          if (node) {
            target.exit_ip = node.exit_ip ?? null
            target.exit_region = node.region ?? null
            if (group === '🚀 节点选择') {
              v.exit_ip = node.exit_ip ?? v.exit_ip
              v.exit_region = node.region ?? v.exit_region
            }
          }
          v.revision += 1
        }
      },
      async probeGroup(group) {
        const v = getState().vpn
        const target = v.groups.find((g) => g.name === group)
        const delays: Record<string, number | null> = {}
        const members = target ? target.all : Object.keys(v.nodes)
        for (const name of members) {
          const node = v.nodes[name]
          if (!node) continue
          if (node.delay_ms === null) {
            delays[name] = null
          } else {
            const jitter = Math.round((Math.random() - 0.5) * 8)
            const next = Math.max(8, (node.delay_ms ?? 45) + jitter)
            node.delay_ms = next
            delays[name] = next
          }
        }
        return delays
      },
      async siteTest(url) {
        const clean = url.trim() || 'https://www.google.com/generate_204'
        const isGoogle = clean.includes('google') || clean.includes('youtube')
        const latency = isGoogle ? 42 + Math.round(Math.random() * 14) : 68 + Math.round(Math.random() * 22)
        return { ok: true, latency_ms: latency, status: 204, url: clean, error: null }
      },
      async getIpInfo() {
        const v = getState().vpn
        return {
          ip: v.exit_ip ?? '103.214.168.11',
          country: v.exit_region === 'JP' ? 'Japan' : v.exit_region === 'SG' ? 'Singapore' : 'Hong Kong',
          country_code: v.exit_region ?? 'HK',
          region: v.exit_region === 'JP' ? 'Tokyo' : 'Hong Kong',
          city: v.exit_region === 'JP' ? 'Tokyo' : 'Hong Kong',
          isp: 'MeshHarbor Edge Network',
          org: 'AS139341 Edge',
          asn: 'AS139341',
        }
      },
      async evalRule(req) {
        const q = req.query.trim().toLowerCase()
        if (q.includes('openai') || q.includes('claude') || q.includes('anthropic')) {
          return {
            query: req.query,
            action: 'PROXY',
            target: '🤖 AI 服务',
            matched_rule: 'DOMAIN-SUFFIX,anthropic.com,🤖 AI 服务',
            rule_source: 'custom',
            reason: 'Matched AI service custom rule',
          }
        }
        if (q.endsWith('.cn') || q.includes('baidu') || q.includes('itachi.fans')) {
          return {
            query: req.query,
            action: 'DIRECT',
            target: 'DIRECT',
            matched_rule: 'GEOIP,CN,DIRECT',
            rule_source: 'template',
            reason: 'Matched China direct bypass rule',
          }
        }
        return {
          query: req.query,
          action: req.route_mode === 'direct' ? 'DIRECT' : 'PROXY',
          target: req.route_mode === 'direct' ? 'DIRECT' : '🚀 节点选择',
          matched_rule: 'MATCH,🐟 漏网之鱼',
          rule_source: 'fallback',
          reason: 'Fallback matched default policy group',
        }
      },
      async listTemplates(): Promise<LocalVpnTemplateItem[]> {
        return [
          { id: 'xboard', name: 'MeshHarbor 智能分流（推荐）', description: '国内外自动分流 + AI 专线 + 广告过滤', group_count: 6, rule_count: 93_372 },
          { id: 'minimal', name: '极简轻量化模板', description: '仅保留直连与全局智能选择，最低内存占用', group_count: 2, rule_count: 12_400 },
          { id: 'global_ai', name: 'AI 科研增强模板', description: 'OpenAI / Claude / Gemini / GitHub 独立策略组', group_count: 7, rule_count: 96_810 },
        ]
      },
      async refreshRuleProvider() {
        const v = getState().vpn
        const iso = new Date().toISOString()
        v.rule_providers = (v.rule_providers ?? []).map((p) => ({ ...p, updated_at: iso }))
        return this.getSnapshot()
      },
      async getConnections() {
        return getState().vpnConnections.map((c) => ({ ...c, chains: [...c.chains] }))
      },
      async closeConnections(id) {
        const st = getState()
        st.vpnConnections = id ? st.vpnConnections.filter((c) => c.id !== id) : []
      },
      async getLogs(level) {
        const logs = getState().vpnLogs
        if (!level || level === 'all') return [...logs]
        return logs.filter((l) => l.level === level)
      },
      async clearLogs() {
        getState().vpnLogs = []
      },
      async listSubscriptions() {
        const v = getState().vpn
        return {
          active_subscription_id: v.active_subscription_id,
          items: v.subscriptions.map((s) => ({ ...s })),
        }
      },
      async syncSubscription(profileId) {
        const v = getState().vpn
        const targetId = profileId || v.active_subscription_id
        for (const sub of v.subscriptions) {
          if (sub.id === targetId) sub.updated_at_ms = Date.now()
        }
      },
      async selectSubscription(profileId) {
        const v = getState().vpn
        const found = v.subscriptions.find((s) => s.id === profileId)
        if (found) {
          v.active_subscription_id = found.id
          v.active_profile_name = found.name
        }
      },
      async upsertSubscription(input) {
        const st = getState()
        const id = input.id || `sub-${++st.nextId}`
        const existing = st.vpn.subscriptions.find((s) => s.id === id)
        if (existing) {
          existing.name = input.name
          if (input.url !== undefined) existing.url = input.url
          existing.updated_at_ms = Date.now()
        } else {
          st.vpn.subscriptions.push({
            id,
            name: input.name,
            url: input.url,
            enabled: true,
            is_official: false,
            node_count: 16,
            updated_at_ms: Date.now(),
          })
        }
        if (input.override_yaml !== undefined) {
          st.vpnProfileDocs[id] = {
            raw_yaml: st.vpnProfileDocs[id]?.raw_yaml ?? '# Custom profile\n',
            override_yaml: input.override_yaml,
          }
        }
      },
      async removeSubscription(profileId) {
        const st = getState()
        if (profileId === 'auto') return
        st.vpn.subscriptions = st.vpn.subscriptions.filter((s) => s.id !== profileId)
        if (st.vpn.active_subscription_id === profileId) {
          st.vpn.active_subscription_id = 'auto'
        }
      },
      async getProfileDoc(profileId) {
        const doc = getState().vpnProfileDocs[profileId]
        return doc ? { ...doc } : { raw_yaml: '# Managed profile\n', override_yaml: '' }
      },
      async saveProfileDoc(profileId, overrideYaml) {
        const st = getState()
        st.vpnProfileDocs[profileId] = {
          raw_yaml: st.vpnProfileDocs[profileId]?.raw_yaml ?? '# Managed profile\n',
          override_yaml: overrideYaml,
        }
      },
      async maintenance(action) {
        return `${action} completed`
      },
      async getAppRules() {
        return { rules: getState().vpnAppRules.map((r) => ({ ...r })) }
      },
      async saveAppRules(rules) {
        const st = getState()
        st.vpnAppRules = rules.map((r) => ({ ...r }))
        return { rules: st.vpnAppRules.map((r) => ({ ...r })) }
      },
    },

    gameBoost: {
      async getConfig() {
        const g = getState().gameBoost
        return {
          ...g,
          custom_processes: [...g.custom_processes],
          custom_cidrs: [...g.custom_cidrs],
          presets: g.presets.map((p) => ({ ...p, processes: [...p.processes], bypass_domains: [...p.bypass_domains] })),
          available_entries: g.available_entries?.map((e) => ({ ...e })),
          available_exits: g.available_exits?.map((e) => ({ ...e })),
          telemetry: g.telemetry ? { ...g.telemetry } : null,
        }
      },
      async saveConfig(config) {
        const st = getState()
        const preset = CURATED_GAME_PRESETS.find((p) => p.id === config.active_preset_id)
        const nextTelemetry = st.gameBoost.telemetry
          ? {
              ...st.gameBoost.telemetry,
              engine_mode: config.enabled ? 'coexist_with_mihomo' : 'stopped',
              fec_mode_active:
                config.fec_policy === 'off'
                  ? 'off'
                  : `${config.fec_policy ?? 'adaptive'} (RS ${config.rs_k ?? 4}+${config.rs_r ?? 2})`,
              match_exit_pinned: Boolean(config.pin_during_match),
            }
          : null
        st.gameBoost = {
          ...st.gameBoost,
          ...config,
          active_preset_id: preset?.id ?? config.active_preset_id,
          engine_mode: config.enabled ? 'coexist_with_mihomo' : 'stopped',
          telemetry: nextTelemetry,
        }
        return this.getConfig()
      },
      async probe() {
        const st = getState()
        const rtt = 21 + Math.round(Math.random() * 6)
        const telemetry = {
          ...(st.gameBoost.telemetry ?? {
            rtt_ms: rtt,
            direct_rtt_ms: 78,
            jitter_ms: 1.5,
            loss_pct: 0,
            nat_type: 'full_cone' as const,
          }),
          rtt_ms: rtt,
          jitter_ms: Number((1.2 + Math.random() * 0.9).toFixed(1)),
          probed_at_ms: Date.now(),
        }
        st.gameBoost.telemetry = telemetry
        return {
          ok: true,
          udp_echo_measured: true,
          stun_measured: true,
          udp_target_used: '103.214.168.18:3478',
          stun_server_used: 'stun.itachi.fans:3478',
          notes: ['Full-Cone NAT verified', 'DSCP EF QoS active'],
          telemetry,
          config: await this.getConfig(),
        }
      },
      async scanLocalGames() {
        const os = resolveEffectiveMockOs()
        return {
          supported: os === 'windows',
          os,
          games: os === 'windows' ? getState().localGames.map((g) => ({ ...g, processes: [...g.processes] })) : [],
          preset_covers: {},
        }
      },
      async pickGameExecutable() {
        return {
          cancelled: false,
          process_name: 'CustomGame-Win64-Shipping.exe',
          display_name: 'Custom Game',
        }
      },
    },

    safeBrowser: {
      async getCapabilities(): Promise<SafeBrowserCapabilities> {
        const os = resolveEffectiveMockOs()
        const isWin = os === 'windows'
        return {
          supported: os === 'windows' || os === 'macos',
          os,
          reason: os === 'linux' ? 'Safe Browser is supported on Windows and macOS Desktop only' : null,
          browsers: isWin
            ? [
                { engine: 'chrome', label: 'Google Chrome', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', is_default: true },
                { engine: 'edge', label: 'Microsoft Edge', path: 'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', is_default: false },
                { engine: 'brave', label: 'Brave Browser', path: 'C:\\Program Files\\BraveSoftware\\Brave-Browser\\Application\\brave.exe', is_default: false },
              ]
            : [
                { engine: 'chrome', label: 'Google Chrome', path: '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', is_default: true },
                { engine: 'brave', label: 'Brave Browser', path: '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser', is_default: false },
              ],
          default_browser: 'chrome',
          profiles_dir: isWin ? 'C:\\Users\\jesus\\AppData\\Local\\MeshHarbor\\safe-browser' : '/Users/itachi/Library/Application Support/MeshHarbor/safe-browser',
        }
      },
      async listExits() {
        return getState().safeBrowserExits.map((e) => ({ ...e, protocols: [...e.protocols] }))
      },
      async listProfiles() {
        return getState().safeBrowserProfiles.map((p) => ({ ...p }))
      },
      async saveProfile(input) {
        const st = getState()
        const id = input.id || `sb-${++st.nextId}`
        const existingIdx = st.safeBrowserProfiles.findIndex((p) => p.id === id)
        const saved: SafeBrowserProfile = {
          id,
          name: input.name,
          exit_node_id: input.exit_node_id,
          entry_node_id: input.entry_node_id ?? null,
          browser_engine: input.browser_engine,
          custom_browser_path: input.custom_browser_path ?? null,
          timezone: input.timezone,
          locale: input.locale,
          startup_url: input.startup_url,
          color_tag: input.color_tag,
          created_at_ms: existingIdx >= 0 ? st.safeBrowserProfiles[existingIdx].created_at_ms : Date.now(),
          last_used_at_ms: existingIdx >= 0 ? st.safeBrowserProfiles[existingIdx].last_used_at_ms : null,
        }
        if (existingIdx >= 0) st.safeBrowserProfiles[existingIdx] = saved
        else st.safeBrowserProfiles.push(saved)
        if (!st.safeBrowserStatus[id]) {
          const exit = st.safeBrowserExits.find((e) => e.id === saved.exit_node_id)
          st.safeBrowserStatus[id] = {
            profile_id: id,
            state: 'stopped',
            exit_node_id: saved.exit_node_id,
            exit_name: exit?.name ?? saved.exit_node_id,
            exit_region: exit?.region_code ?? null,
            underlay_bound: false,
            active_streams: 0,
            total_requests: 0,
            bytes_tx: 0,
            bytes_rx: 0,
          }
        }
        return { ...saved }
      },
      async deleteProfile(id) {
        const st = getState()
        const before = st.safeBrowserProfiles.length
        st.safeBrowserProfiles = st.safeBrowserProfiles.filter((p) => p.id !== id)
        delete st.safeBrowserStatus[id]
        return { ok: true, removed: st.safeBrowserProfiles.length < before }
      },
      async start(id) {
        const st = getState()
        const prof = st.safeBrowserProfiles.find((p) => p.id === id)
        const exit = st.safeBrowserExits.find((e) => e.id === prof?.exit_node_id)
        const now = Date.now()
        if (prof) prof.last_used_at_ms = now
        const next: SafeBrowserRuntimeStatus = {
          profile_id: id,
          state: 'running',
          session_id: `sbs-${++st.nextId}`,
          proxy_addr: `127.0.0.1:${41900 + (st.nextId % 90)}`,
          exit_node_id: prof?.exit_node_id ?? null,
          exit_name: exit?.name ?? null,
          exit_region: exit?.region_code ?? null,
          transport_protocol: 'QUIC',
          browser_engine: prof?.browser_engine ?? 'chrome',
          pid: 31000 + (st.nextId % 800),
          started_at_ms: now,
          lease_expires_at_ms: now + 3600_000,
          underlay_bound: true,
          active_streams: 3,
          total_requests: 12,
          bytes_tx: 84_200,
          bytes_rx: 642_100,
          verified_exit_ip: exit?.region_code === 'JP' ? '154.17.24.88' : '103.214.168.18',
          verified_exit_country: exit?.region_label ?? 'Hong Kong',
          verified_exit_city: exit?.region_code === 'JP' ? 'Tokyo' : 'Hong Kong',
          last_error: null,
        }
        st.safeBrowserStatus[id] = next
        return { ...next }
      },
      async stop(id) {
        const st = getState()
        const prev = st.safeBrowserStatus[id]
        const stopped: SafeBrowserRuntimeStatus = {
          profile_id: id,
          state: 'stopped',
          exit_node_id: prev?.exit_node_id ?? null,
          exit_name: prev?.exit_name ?? null,
          exit_region: prev?.exit_region ?? null,
          underlay_bound: false,
          active_streams: 0,
          total_requests: prev?.total_requests ?? 0,
          bytes_tx: prev?.bytes_tx ?? 0,
          bytes_rx: prev?.bytes_rx ?? 0,
          last_error: null,
        }
        st.safeBrowserStatus[id] = stopped
        return { ...stopped }
      },
      async getStatus(id) {
        const st = getState()
        if (id) {
          return st.safeBrowserStatus[id] ? [{ ...st.safeBrowserStatus[id] }] : []
        }
        return Object.values(st.safeBrowserStatus).map((s) => ({ ...s }))
      },
      async probeExit(id) {
        const st = getState()
        const prof = st.safeBrowserProfiles.find((p) => p.id === id)
        const exit = st.safeBrowserExits.find((e) => e.id === prof?.exit_node_id)
        const cur = st.safeBrowserStatus[id]
        return {
          ok: true,
          session_id: cur?.session_id ?? `sbs-probe-${id}`,
          exit_node_id: prof?.exit_node_id ?? 'exit-hk-isvoro',
          exit_ip: exit?.region_code === 'JP' ? '154.17.24.88' : '103.214.168.18',
          country: exit?.region_code === 'JP' ? 'Japan' : 'Hong Kong',
          city: exit?.region_code === 'JP' ? 'Tokyo' : 'Hong Kong',
          org: 'MeshHarbor Isolated Exit',
          latency_ms: exit?.rtt_ms ?? 28,
          matches_expected_ip: true,
          probed_at_ms: Date.now(),
        }
      },
    },

    forwards: {
      async list() {
        return getState().forwards.map((f) => ({ ...f }))
      },
      async create(req) {
        const st = getState()
        const dev = st.devices.find((d) => d.id === req.target_device_id)
        const item: PortForwardItem = {
          id: `pf-${++st.nextId}`,
          name: req.name,
          target_device_id: req.target_device_id,
          target_device_name: dev?.display_name || dev?.name || req.target_device_id,
          remote_host: req.remote_host || '127.0.0.1',
          remote_port: req.remote_port,
          local_port: req.local_port,
          active: true,
          open_url: `http://127.0.0.1:${req.local_port}`,
        }
        st.forwards.push(item)
        return { ...item }
      },
      async remove(id) {
        const st = getState()
        st.forwards = st.forwards.filter((f) => f.id !== id)
        return { ok: true }
      },
      async openUrl() {},
    },

    quickDrop: {
      async getConfig() {
        const cfg = getState().quickDropConfig
        return {
          ...cfg,
          pending_requests: cfg.pending_requests.map((p) => ({ ...p })),
        }
      },
      async saveConfig(patch) {
        const st = getState()
        st.quickDropConfig = {
          ...st.quickDropConfig,
          ...patch,
        }
        if (patch.accept_cross_account_from) {
          st.quickDropSettings.accept_cross_account_from = patch.accept_cross_account_from
        }
        return this.getConfig()
      },
      async resolveRecipient(account) {
        const clean = account.trim()
        const handle = clean.split('@')[0] || clean
        return {
          recipient_user_id: '676099000000000000000001',
          recipient_label: clean,
          devices: [
            { device_id: '676099000000000000000101', display_name: `${handle}-MacBook`, os_kind: 'macos', online: true },
            { device_id: '676099000000000000000102', display_name: `${handle}-Workstation`, os_kind: 'windows', online: true },
          ],
        }
      },
      async getAccountSettings() {
        return { ...getState().quickDropSettings }
      },
      async saveAccountSettings(settings) {
        const st = getState()
        st.quickDropSettings = { ...settings }
        st.quickDropConfig.accept_cross_account_from = settings.accept_cross_account_from
        return { ...st.quickDropSettings }
      },
      async send(req) {
        const st = getState()
        const tid = `qd-${++st.nextId}`
        const target = st.devices.find((d) => d.id === req.target_device_id)
        const isExternal = Boolean(target?.is_cross_tenant || target?.is_guest)
        const bytesTotal =
          req.kind === 'text'
            ? new TextEncoder().encode(req.text ?? '').byteLength
            : (req.bytes_total ?? req.file?.size ?? 1024)
        const resp: QuickDropSendResponse = {
          transfer_id: tid,
          status: 'completed',
          bytes_total: bytesTotal,
          bytes_sent: bytesTotal,
          ok: true,
          target_online: target ? Boolean(target.is_online) : true,
          cross_account: isExternal,
          superadmin_auto_accept: isExternal,
          requires_receiver_consent: false,
          error: null,
        }
        st.quickDropTransfers[tid] = resp
        emitMockTopic(st, 'quickdrop-progress', resp)
        return { ...resp }
      },
      async getStatus(id) {
        const item = getState().quickDropTransfers[id]
        if (!item) return null
        return {
          transfer_id: item.transfer_id,
          status: item.status,
          bytes_sent: item.bytes_sent,
          bytes_total: item.bytes_total,
          error: item.error ?? null,
        }
      },
      async respond(id, accept) {
        const st = getState()
        st.quickDropConfig.pending_requests = st.quickDropConfig.pending_requests.filter(
          (r) => r.transfer_id !== id,
        )
        return { ok: true, transfer_id: id, status: accept ? 'completed' : 'rejected' }
      },
      async cancel(id) {
        const st = getState()
        st.quickDropConfig.pending_requests = st.quickDropConfig.pending_requests.filter(
          (r) => r.transfer_id !== id,
        )
        if (st.quickDropTransfers[id]) {
          st.quickDropTransfers[id].status = 'cancelled'
        }
        return { ok: true, transfer_id: id, status: 'cancelled' }
      },
      async pickLocalFile() {
        return {
          path:
            resolveEffectiveMockOs() === 'macos'
              ? '/Users/itachi/Desktop/release-notes-v9.pdf'
              : 'C:\\Users\\jesus\\Desktop\\release-notes-v9.pdf',
          name: 'release-notes-v9.pdf',
          size: 1_842_000,
        }
      },
      async pickDownloadDir() {
        const res = await this.saveConfig({
          download_dir:
            resolveEffectiveMockOs() === 'macos'
              ? '/Users/itachi/Downloads/MeshHarbor-Drops'
              : 'D:\\MeshHarbor-Drops',
        })
        return res.download_dir
      },
    },

    clipboard: {
      async getConfig() {
        const c = getState().clipboardConfig
        return { ...c, excluded_apps: [...c.excluded_apps] }
      },
      async saveConfig(config) {
        const st = getState()
        st.clipboardConfig = { ...config, excluded_apps: [...config.excluded_apps] }
        return this.getConfig()
      },
      async getHistory() {
        return {
          items: getState().clipboardHistory.map((i) => ({
            ...i,
            files: i.files ? i.files.map((f) => ({ ...f })) : undefined,
            local_paths: i.local_paths ? [...i.local_paths] : undefined,
          })),
        }
      },
      async pickFiles() {
        return [
          { path: '/Users/demo/Desktop/release-notes.md', name: 'release-notes.md', size: 18_432 },
          { path: '/Users/demo/Desktop/benchmark.csv', name: 'benchmark.csv', size: 245_760 },
        ]
      },
      async push(req) {
        const st = getState()
        const selfDevice = st.devices.find((d) => d.is_self) ?? st.devices[0]
        const sha = `mock${++st.nextId}sha256`.padEnd(64, '0')
        if (req.kind === 'files') {
          const descriptors =
            req.files && req.files.length > 0
              ? req.files
              : (req.file_paths ?? []).map((p, idx) => ({
                  name: p.split(/[\\/]/).pop() || `file-${idx + 1}`,
                  size_bytes: 64 * 1024,
                  sha256: `${idx + 1}`.repeat(64).slice(0, 64),
                  mime: 'application/octet-stream',
                }))
          const totalSize = descriptors.reduce((acc, f) => acc + (f.size_bytes || 0), 0)
          const preview =
            descriptors.length === 1
              ? `${descriptors[0]!.name} (${(totalSize / 1024).toFixed(1)} KiB)`
              : `${descriptors[0]?.name ?? 'Files'} +${descriptors.length - 1} files`
          const item: ClipboardHistoryItem = {
            id: `cb-${st.nextId}`,
            source_device_id: selfDevice.id,
            source_device_name: selfDevice.display_name || selfDevice.name,
            kind: 'files',
            preview,
            size_bytes: totalSize,
            sha256: sha,
            created_at_ms: Date.now(),
            files: descriptors,
            fetch_state: 'ready',
            transport: 'p2p',
            local_paths: req.file_paths ?? [],
          }
          st.clipboardHistory = [item, ...st.clipboardHistory].slice(0, 20)
          emitMockTopic(st, 'clipboard-sync', item)
          return { ok: true, sha256: sha }
        }
        const b64 = req.content_b64 ?? ''
        let preview = 'PNG image'
        let size = Math.floor((b64.length * 3) / 4)
        if (req.kind === 'text') {
          try {
            const decoded = atob(b64)
            preview = decoded.slice(0, 160)
            size = decoded.length
          } catch {
            preview = b64.slice(0, 160)
          }
        }
        const item: ClipboardHistoryItem = {
          id: `cb-${st.nextId}`,
          source_device_id: selfDevice.id,
          source_device_name: selfDevice.display_name || selfDevice.name,
          kind: req.kind,
          preview,
          content_b64: b64,
          image_mime: req.image_mime ?? (req.kind === 'image_png' ? 'image/png' : undefined),
          size_bytes: size,
          sha256: sha,
          created_at_ms: Date.now(),
          fetch_state: 'ready',
          transport: 'local',
        }
        st.clipboardHistory = [item, ...st.clipboardHistory].slice(0, 20)
        emitMockTopic(st, 'clipboard-sync', item)
        return { ok: true, sha256: sha }
      },
      async apply(itemId, opts) {
        const st = getState()
        const found = st.clipboardHistory.find((i) => i.id === itemId)
        if (!found) return { ok: false, error: 'Clipboard item not found' }
        if (found.kind === 'files' && found.fetch_state !== 'ready') {
          found.fetch_state = 'ready'
          found.transport = found.transport ?? 'p2p'
          found.local_paths = (found.files ?? []).map((f) => `/tmp/clipboard-cache/${found.id}/${f.name}`)
        }
        const saved_paths = opts?.saveToDownloads
          ? (found.files ?? []).map((f) => `/Users/demo/Downloads/${f.name}`)
          : []
        return {
          ok: true,
          item: { ...found },
          local_paths: found.local_paths,
          saved_paths,
        }
      },
    },

    gpu: {
      async getFleet(): Promise<GpuFleetResponse> {
        const hosts = getState().gpuHosts.map((h) => ({
          ...h,
          host: h.host ? { ...h.host } : null,
          gpus: h.gpus.map((g) => ({
            ...g,
            procs: g.procs ? g.procs.map((p) => ({ ...p })) : [],
          })),
        }))
        return {
          hosts,
          summary: computeGpuFleetSummary(hosts),
          server_time_ms: Date.now(),
          live_interval_ms: 3000,
        }
      },
      async getUsers(range: GpuRange) {
        const mult = range === '1h' ? 1 : range === '24h' ? 18 : range === '7d' ? 115 : 420
        const users: GpuUserRow[] = [
          { user: 'zhang', busy_gpu_hours: Number((1.9 * mult).toFixed(1)), held_gpu_hours: Number((0.1 * mult).toFixed(1)), live_gpus: 2, live_mem_mb: 144_080, hosts: ['siat63'] },
          { user: 'ops', busy_gpu_hours: Number((1.6 * mult).toFixed(1)), held_gpu_hours: Number((0.2 * mult).toFixed(1)), live_gpus: 2, live_mem_mb: 134_710, hosts: ['siat64'] },
          { user: 'li', busy_gpu_hours: Number((1.4 * mult).toFixed(1)), held_gpu_hours: Number((0.3 * mult).toFixed(1)), live_gpus: 2, live_mem_mb: 96_520, hosts: ['siat63', 'siat64'] },
          { user: 'chen', busy_gpu_hours: Number((0.4 * mult).toFixed(1)), held_gpu_hours: Number((0.9 * mult).toFixed(1)), live_gpus: 1, live_mem_mb: 18_590, hosts: ['siat63'] },
        ]
        return { range, users }
      },
    },

    sharing: {
      async listReceived() {
        return getState().receivedShares.map((s) => ({ ...s }))
      },
      async listSent() {
        return getState().sentShares.map((s) => ({ ...s }))
      },
      async listOwnedDevices() {
        return getState().devices.map((d) => ({
          id: d.id,
          name: d.name,
          display_name: d.display_name ?? null,
          os: d.os,
          is_online: d.is_online,
        }))
      },
      async createShare(input) {
        const st = getState()
        const dev = st.devices.find((d) => d.id === input.device_id)
        const now = Date.now()
        const row: DesktopShareRow = {
          id: `6760100000000000000${String(++st.nextId).slice(-5)}`,
          device_id: input.device_id,
          device_name: dev?.name ?? input.device_id,
          device_display_name: dev?.display_name || dev?.name || input.device_id,
          owner_username: 'itachi@itachi.fans',
          recipient_username: input.recipient.trim(),
          permissions: {
            desktop_view: input.desktop_view || input.desktop_control,
            desktop_control: input.desktop_control,
            files_read: Boolean(input.files),
            files_write: Boolean(input.files),
          },
          permanent: Boolean(input.permanent),
          expires_at_ms: input.permanent ? null : now + (input.expires_in_secs ?? 86400) * 1000,
          created_at_ms: now,
          revision: 1,
        }
        st.sentShares.unshift(row)
        return { ...row }
      },
      async revokeShare(shareId) {
        const st = getState()
        st.sentShares = st.sentShares.filter((s) => s.id !== shareId)
        st.receivedShares = st.receivedShares.filter((s) => s.id !== shareId)
        return { ok: true }
      },
    },

    alerts: {
      async listRules() {
        return getState().alertRules.map((r) => ({ ...r }))
      },
      async createRule(_tenantId, rule) {
        const st = getState()
        const created: AlertRule = {
          ...rule,
          id: `rule-${++st.nextId}`,
          created_at: new Date().toISOString(),
        }
        st.alertRules.unshift(created)
        return { ...created }
      },
      async updateRule(_tenantId, id, patch) {
        const st = getState()
        const idx = st.alertRules.findIndex((r) => r.id === id)
        if (idx < 0) throw new Error(`Alert rule ${id} not found`)
        st.alertRules[idx] = {
          ...st.alertRules[idx],
          ...patch,
          id,
          updated_at: new Date().toISOString(),
        }
        return { ...st.alertRules[idx] }
      },
      async deleteRule(_tenantId, id) {
        const st = getState()
        st.alertRules = st.alertRules.filter((r) => r.id !== id)
      },
      async listEvents() {
        return getState().alertEvents.map((e) => ({ ...e }))
      },
    },

    terminal: createMockTerminalDomain(
      () => getState().terminal,
      () => getState().authEpoch,
    ),

    lifecycle: {
      async allocateDocGen() {
        const st = getState()
        st.activeDocGen += 1
        return st.activeDocGen
      },
      async reportReady() {
        return {
          instance_id: 1,
          state_revision: getState().authEpoch,
          route: null,
          actions: [],
        }
      },
      reportRoute() {},
      setLease() {},
      async subscribeEvent<T = unknown>(topic: EventHubTopic, handler: (payload: T) => void) {
        const st = getState()
        let bucket = st.eventListeners.get(topic)
        if (!bucket) {
          bucket = new Set()
          st.eventListeners.set(topic, bucket)
        }
        const wrapped = handler as (payload: unknown) => void
        bucket.add(wrapped)
        return () => {
          bucket?.delete(wrapped)
        }
      },
      async resyncEventHub() {
        return {
          generation: 1,
          latest_seq: 1,
          connected: true,
          instance_id: 1,
          revisions: { status_rev: 1, vpn_rev: getState().vpn.revision, sessions_rev: 1, config_rev: 1, update_rev: 1 },
          recent: [],
        }
      },
    },
  }
}

export const mockDesktopApi: DesktopApi = createMockDesktopApi()
