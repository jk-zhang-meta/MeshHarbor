// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Canonical desktop route definitions, sidebar grouping, keyboard shortcuts,
 * and Rust tray `window-intent` path normalization for MeshHarbor 9.0.0.
 */
import type { LucideIcon } from 'lucide-react'
import {
  ArrowLeftRight,
  Bell,
  ClipboardList,
  Cpu,
  Gamepad2,
  GlobeLock,
  Laptop,
  Layers,
  LayoutGrid,
  Send,
  Settings,
  Share2,
  Shield,
  TerminalSquare,
  UserCircle2,
} from 'lucide-react'
import { isDesktopGameBoostSupported, isDesktopSafeBrowserSupported } from '@/platform'

export type DesktopRouteId =
  | 'overview'
  | 'devices'
  | 'terminal'
  | 'vpn'
  | 'game-boost'
  | 'safe-browser'
  | 'forwards'
  | 'quickdrop'
  | 'clipboard'
  | 'sharing'
  | 'gpu'
  | 'alerts'
  | 'superadmin'
  | 'account'
  | 'settings'

export type NavSectionId = 'network' | 'workspace' | 'operations' | 'footer'

export interface DesktopRouteMeta {
  readonly id: DesktopRouteId
  readonly path: string
  readonly section: NavSectionId
  readonly icon: LucideIcon
  readonly titleZh: string
  readonly titleEn: string
  readonly keywords: readonly string[]
  readonly shortcutDigit?: string
  readonly windowsOnly?: boolean
  readonly desktopSafeBrowserOnly?: boolean
  readonly superadminOnly?: boolean
}

export const DESKTOP_ROUTES: readonly DesktopRouteMeta[] = [
  {
    id: 'overview',
    path: '/overview',
    section: 'network',
    icon: LayoutGrid,
    titleZh: '概览',
    titleEn: 'Overview',
    keywords: ['home', 'dashboard', 'status', 'globe', '概览', '首页', '地球'],
    shortcutDigit: '1',
  },
  {
    id: 'devices',
    path: '/devices',
    section: 'network',
    icon: Laptop,
    titleZh: '设备',
    titleEn: 'Devices',
    keywords: ['devices', 'peers', 'nodes', 'mesh', 'remote', 'wol', '设备', '远控', '节点'],
    shortcutDigit: '2',
  },
  {
    id: 'vpn',
    path: '/vpn',
    section: 'network',
    icon: Shield,
    titleZh: 'VPN 代理',
    titleEn: 'VPN Proxy',
    keywords: ['vpn', 'proxy', 'proxies', 'rules', 'tun', 'subscription', '代理', '节点', '订阅', '分流'],
    shortcutDigit: '3',
  },
  {
    id: 'game-boost',
    path: '/game-boost',
    section: 'network',
    icon: Gamepad2,
    titleZh: '游戏加速',
    titleEn: 'Game Boost',
    keywords: ['game', 'boost', 'accelerator', 'udp', 'fec', 'steam', '游戏', '加速', '联机'],
    shortcutDigit: '4',
    windowsOnly: true,
  },
  {
    id: 'safe-browser',
    path: '/safe-browser',
    section: 'network',
    icon: GlobeLock,
    titleZh: '安全浏览器',
    titleEn: 'Safe Browser',
    keywords: ['browser', 'chrome', 'claude', 'isolated', 'fingerprint', 'exit', '安全浏览器', '隔离', '浏览器'],
    shortcutDigit: '5',
    desktopSafeBrowserOnly: true,
  },
  {
    id: 'terminal',
    path: '/terminal',
    section: 'workspace',
    icon: TerminalSquare,
    titleZh: '终端与任务',
    titleEn: 'Terminal',
    keywords: ['terminal', 'ssh', 'shell', 'exec', 'snippets', 'replay', 'recordings', '终端', '会话', '批量执行', '指令库', '回放'],
    shortcutDigit: '6',
  },
  {
    id: 'forwards',
    path: '/forwards',
    section: 'workspace',
    icon: ArrowLeftRight,
    titleZh: '端口转发',
    titleEn: 'Port Forwards',
    keywords: ['forwards', 'tunnel', 'port', 'ingress', 'public', '端口', '转发', '隧道', '公网'],
    shortcutDigit: '7',
  },
  {
    id: 'quickdrop',
    path: '/quickdrop',
    section: 'workspace',
    icon: Send,
    titleZh: '快传',
    titleEn: 'Quick Drop',
    keywords: ['quickdrop', 'drop', 'transfer', 'file', 'send', '快传', '传书', '文件'],
    shortcutDigit: '8',
  },
  {
    id: 'clipboard',
    path: '/clipboard',
    section: 'workspace',
    icon: ClipboardList,
    titleZh: '剪贴板',
    titleEn: 'Clipboard',
    keywords: ['clipboard', 'paste', 'sync', 'history', '剪贴板', '复制', '同步'],
    shortcutDigit: '9',
  },
  {
    id: 'sharing',
    path: '/sharing',
    section: 'workspace',
    icon: Share2,
    titleZh: '设备分享',
    titleEn: 'Sharing',
    keywords: ['sharing', 'share', 'invite', 'guest', '分享', '邀请', '协作'],
  },
  {
    id: 'gpu',
    path: '/gpu',
    section: 'operations',
    icon: Cpu,
    titleZh: 'GPU 算力',
    titleEn: 'GPU Cluster',
    keywords: ['gpu', 'cuda', 'nvidia', 'nvitop', 'h100', 'a100', '算力', '显卡', '集群'],
  },
  {
    id: 'alerts',
    path: '/alerts',
    section: 'operations',
    icon: Bell,
    titleZh: '告警通知',
    titleEn: 'Alerts',
    keywords: ['alerts', 'rules', 'events', 'monitor', '告警', '通知', '监控'],
  },
  {
    id: 'superadmin',
    path: '/superadmin',
    section: 'operations',
    icon: Layers,
    titleZh: '超管',
    titleEn: 'Superadmin',
    keywords: [
      'superadmin',
      'global',
      'fleet',
      'accounts',
      'guest',
      'tenants',
      '超管',
      '全局',
      '其他账号',
      '访客',
      '跨账号',
    ],
    superadminOnly: true,
  },
  {
    id: 'account',
    path: '/account',
    section: 'footer',
    icon: UserCircle2,
    titleZh: '账号与邀请',
    titleEn: 'Account',
    keywords: ['account', 'login', 'signin', 'signout', 'onboarding', 'invite', '账号', '登录', '邀请'],
  },
  {
    id: 'settings',
    path: '/settings',
    section: 'footer',
    icon: Settings,
    titleZh: '系统设置',
    titleEn: 'Settings',
    keywords: ['settings', 'preferences', 'autostart', 'theme', 'language', 'permissions', '设置', '偏好', '权限'],
  },
] as const

export function getVisibleDesktopRoutes(
  gameBoostSupported: boolean = isDesktopGameBoostSupported(),
  safeBrowserSupported: boolean = isDesktopSafeBrowserSupported(),
  superadminSupported: boolean = false,
): readonly DesktopRouteMeta[] {
  return DESKTOP_ROUTES.filter(
    (r) =>
      (!r.windowsOnly || gameBoostSupported) &&
      (!r.desktopSafeBrowserOnly || safeBrowserSupported) &&
      (!r.superadminOnly || superadminSupported),
  )
}

export function getRouteMeta(id: DesktopRouteId): DesktopRouteMeta {
  return DESKTOP_ROUTES.find((r) => r.id === id) ?? DESKTOP_ROUTES[0]!
}

export interface ParsedRouteLocation {
  route: DesktopRouteId
  params: Record<string, string>
}

const ROUTE_ALIASES: Record<string, { route: DesktopRouteId; defaultParams?: Record<string, string> }> = {
  '': { route: 'overview' },
  overview: { route: 'overview' },
  home: { route: 'overview' },
  devices: { route: 'devices' },
  network: { route: 'devices', defaultParams: { view: 'map' } },
  terminal: { route: 'terminal' },
  ssh: { route: 'terminal' },
  sessions: { route: 'terminal', defaultParams: { tab: 'sessions' } },
  exec: { route: 'terminal', defaultParams: { tab: 'exec' } },
  recordings: { route: 'terminal', defaultParams: { tab: 'recordings' } },
  vpn: { route: 'vpn' },
  'game-boost': { route: 'game-boost' },
  gameboost: { route: 'game-boost' },
  'safe-browser': { route: 'safe-browser' },
  safebrowser: { route: 'safe-browser' },
  forwards: { route: 'forwards' },
  'public-ingress': { route: 'forwards' },
  ingress: { route: 'forwards' },
  quickdrop: { route: 'quickdrop' },
  'quick-drop': { route: 'quickdrop' },
  clipboard: { route: 'clipboard' },
  sharing: { route: 'sharing' },
  gpu: { route: 'gpu' },
  alerts: { route: 'alerts' },
  superadmin: { route: 'superadmin' },
  'super-admin': { route: 'superadmin' },
  account: { route: 'account' },
  onboarding: { route: 'account' },
  welcome: { route: 'account' },
  settings: { route: 'settings' },
}

export function parseRouteInput(
  rawInput: string | null | undefined,
  gameBoostSupported: boolean = isDesktopGameBoostSupported(),
  safeBrowserSupported: boolean = isDesktopSafeBrowserSupported(),
  superadminSupported: boolean = false,
): ParsedRouteLocation {
  const cleaned = (rawInput ?? '').trim().replace(/^#/, '')
  const [rawPath = '', rawQuery = ''] = cleaned.split('?')
  const slug = rawPath.replace(/^\/+/, '').split('/')[0]?.toLowerCase() ?? ''
  const matched = ROUTE_ALIASES[slug] ?? { route: 'overview' as DesktopRouteId }

  let route: DesktopRouteId = matched.route
  if (route === 'game-boost' && !gameBoostSupported) {
    route = 'overview'
  }
  if (route === 'safe-browser' && !safeBrowserSupported) {
    route = 'overview'
  }
  if (route === 'superadmin' && !superadminSupported) {
    route = 'devices'
  }

  const params: Record<string, string> = { ...(matched.defaultParams ?? {}) }
  if (rawQuery) {
    const sp = new URLSearchParams(rawQuery)
    sp.forEach((value, key) => {
      if (key) params[key] = value
    })
  }
  return { route, params }
}

export function formatHashUrl(
  route: DesktopRouteId,
  params?: Record<string, string | undefined>,
): string {
  const sp = new URLSearchParams()
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== '') sp.set(k, v)
    }
  }
  const qs = sp.toString()
  return qs ? `#/${route}?${qs}` : `#/${route}`
}
