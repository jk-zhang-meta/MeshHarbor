// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { usePlatformStore } from '@/stores/platform'
import type {
  AlertEvent,
  AlertRule,
  ClipboardConfig,
  ClipboardHistoryResponse,
  ClipboardPickedFile,
  ClipboardPushRequest,
  ControlPlaneAxis,
  DetectedLocalGame,
  DevicePowerAction,
  DeviceVpnCommandEnvelope,
  DeviceVpnCommandResponse,
  EventHubResyncSnapshot,
  EventHubTopic,
  GameLibraryScanResponse,
  HarborFabricAxis,
  LanClientRule,
  LifecycleLeaseKind,
  LocalVpnApplyPatch,
  LocalVpnConnectionRow,
  LocalVpnEvalRuleRequest,
  LocalVpnEvalRuleResponse,
  LocalVpnIpInfo,
  LocalVpnLogRow,
  LocalVpnProxyGroup,
  LocalVpnProxyNode,
  LocalVpnRuleProvider,
  LocalVpnSiteTestResult,
  LocalVpnSnapshot,
  LocalVpnTemplateItem,
  NativeViewerLaunchRequest,
  OpsSnippet,
  PickedGameExecutable,
  PlatformAdapter,
  PortForwardCreateRequest,
  PortForwardItem,
  PowerCommandResponse,
  QuickDropAccountSettings,
  QuickDropConfig,
  QuickDropResolveRecipientResponse,
  QuickDropSendRequest,
  QuickDropSendResponse,
  RouterLanPolicyResponse,
  ShellCrashMigrationPreview,
  UnsubscribeFn,
  VpnAppRule,
  VpnAppRulesResponse,
  VpnGameBoostConfig,
  VpnGameProbeRequest,
  VpnGameProbeResponse,
  WindowIntentDelivery,
  WolSendResponse,
} from './contracts'

interface TauriGlobal {
  core: {
    invoke: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>
  }
  event?: {
    listen: <T = unknown>(
      event: string,
      handler: (event: { payload: T }) => void,
    ) => Promise<() => void>
  }
}

function getTauri(): TauriGlobal {
  const g = (globalThis as unknown as { __TAURI__?: TauriGlobal }).__TAURI__
  if (!g?.core?.invoke) {
    throw new Error('Tauri runtime IPC bridge is unavailable')
  }
  return g
}

function getInstanceId(): number | undefined {
  const raw = (globalThis as unknown as { __MH_MAIN_INSTANCE_ID__?: unknown })
    .__MH_MAIN_INSTANCE_ID__
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : undefined
}

const TOPIC_TO_TAURI_EVENT: Record<EventHubTopic, string> = {
  'daemon-events': 'meshharbor:daemon-events',
  'window-intent': 'meshharbor:window-intent',
  'auth-changed': 'meshharbor:auth-changed',
  'rc-state': 'meshharbor:rc-state',
  'quickdrop-progress': 'meshharbor:quickdrop-progress',
  'clipboard-sync': 'meshharbor:clipboard-sync',
  appearance: 'meshharbor:appearance',
  language: 'meshharbor:language',
}

const MAX_INLINE_QUICKDROP_BYTES = 4 * 1024 * 1024
const MAX_QUICKDROP_BYTES = 512 * 1024 * 1024
const TERMINAL_QUICKDROP_STATUSES = new Set(['completed', 'failed', 'rejected', 'cancelled'])
const CONTROL_SUCCESS_STATUSES = new Set(['accepted', 'sending', 'completed', 'rejected', 'cancelled'])

function isQuickDropControlSuccess(raw: Record<string, unknown> | null | undefined): boolean {
  if (!raw || typeof raw !== 'object') return false
  if (raw.ok === false) return false
  if (raw.ok === true) return true
  const tid = typeof raw.transfer_id === 'string' ? raw.transfer_id.trim() : ''
  const st = typeof raw.status === 'string' ? raw.status.trim().toLowerCase() : ''
  return Boolean(tid && CONTROL_SUCCESS_STATUSES.has(st))
}

function normalizeQuickDropSendResponse(
  raw: Record<string, unknown> | null | undefined,
  fallbackBytesTotal: number,
): QuickDropSendResponse {
  const bytesTotal = Number(raw?.bytes_total ?? fallbackBytesTotal ?? 0)
  const transferId = typeof raw?.transfer_id === 'string' ? raw.transfer_id.trim() : ''

  // N-P1-06: explicit negative acknowledgement ALWAYS fails before status inference!
  if (raw?.ok === false) {
    return {
      transfer_id: transferId,
      status: 'failed',
      bytes_total: bytesTotal,
      ok: false,
      error:
        typeof raw.error === 'string' && raw.error.trim()
          ? raw.error.trim()
          : 'Quick Drop request was rejected',
    }
  }

  const rawStatus = typeof raw?.status === 'string' ? raw.status.trim().toLowerCase() : ''
  const normalizedRawStatus = rawStatus === 'canceled' ? 'cancelled' : rawStatus
  const status: QuickDropSendResponse['status'] =
    normalizedRawStatus === 'queued' ||
    normalizedRawStatus === 'sending' ||
    normalizedRawStatus === 'awaiting_accept' ||
    normalizedRawStatus === 'completed' ||
    normalizedRawStatus === 'failed' ||
    normalizedRawStatus === 'rejected' ||
    normalizedRawStatus === 'cancelled'
      ? normalizedRawStatus
      : raw?.requires_receiver_consent === true
        ? 'awaiting_accept'
        : raw?.target_online === true
          ? 'sending'
          : 'queued'

  // Require a valid non-empty transfer_id for every non-terminal response.
  if (!TERMINAL_QUICKDROP_STATUSES.has(status) && !transferId) {
    return {
      transfer_id: '',
      status: 'failed',
      bytes_total: bytesTotal,
      ok: false,
      error:
        typeof raw?.error === 'string' && raw.error.trim()
          ? raw.error.trim()
          : 'Malformed Quick Drop response: missing transfer_id',
    }
  }

  return {
    transfer_id: transferId,
    status,
    bytes_total: bytesTotal,
    bytes_sent: typeof raw?.bytes_sent === 'number' ? raw.bytes_sent : undefined,
    ok: typeof raw?.ok === 'boolean' ? raw.ok : status !== 'failed' && status !== 'rejected',
    requires_receiver_consent:
      typeof raw?.requires_receiver_consent === 'boolean' ? raw.requires_receiver_consent : undefined,
    cross_account:
      typeof raw?.cross_account === 'boolean' ? raw.cross_account : undefined,
    superadmin_auto_accept:
      typeof raw?.superadmin_auto_accept === 'boolean' ? raw.superadmin_auto_accept : undefined,
    target_online: typeof raw?.target_online === 'boolean' ? raw.target_online : undefined,
    error: typeof raw?.error === 'string' ? raw.error : null,
  }
}

function encodeBytesBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    binary += String.fromCharCode(...chunk)
  }
  return btoa(binary)
}

async function computeSha256Hex(bytes: Uint8Array): Promise<string | undefined> {
  if (typeof crypto === 'undefined' || !crypto.subtle?.digest) return undefined
  const digest = await crypto.subtle.digest('SHA-256', bytes.slice().buffer)
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
}

interface DeviceViewTelemetry {
  available?: boolean
  status?: {
    connected?: boolean
    overlay_ip?: string | null
    join_refusal?: unknown
    direct_socks?: Array<{ rx_pkts?: number }>
    warm_relay?: { state?: string | null } | null
    derp_inbound_drops?: [number, number] | null
  } | null
  peers?: Array<{
    online?: boolean
    connection?: string | null
    stalled?: boolean
  }>
}

function classifyHarborFabric(view: DeviceViewTelemetry | null): {
  state: HarborFabricAxis
  directPeers: number
  relayPeers: number
  overlayIp: string | null
} {
  const status = view?.available ? view.status : null
  const overlayIp = typeof status?.overlay_ip === 'string' && status.overlay_ip.trim() ? status.overlay_ip.trim() : null
  const peers = Array.isArray(view?.peers) ? view.peers : []
  let directPeers = 0
  let relayPeers = 0
  let stalledPeers = 0

  for (const p of peers) {
    if (!p?.online) continue
    if (p.stalled) {
      stalledPeers += 1
      continue
    }
    const conn = String(p.connection ?? '').toLowerCase()
    if (conn === 'direct' || conn === 'lan') directPeers += 1
    else if (conn === 'relay') relayPeers += 1
  }

  if (!status || !status.connected || !overlayIp) {
    return { state: 'inactive', directPeers, relayPeers, overlayIp }
  }
  const hasDerpBackpressure =
    Array.isArray(status.derp_inbound_drops) && Number(status.derp_inbound_drops[1] ?? 0) > 0
  const warmRelayState = String(status.warm_relay?.state ?? '').toLowerCase()
  if (status.join_refusal || warmRelayState === 'lost' || hasDerpBackpressure || (stalledPeers > 0 && directPeers === 0 && relayPeers === 0)) {
    return { state: 'degraded', directPeers, relayPeers, overlayIp }
  }
  const hasDirectRx = Array.isArray(status.direct_socks) && status.direct_socks.some((s) => Number(s?.rx_pkts ?? 0) > 0)
  if (directPeers > 0 || hasDirectRx) {
    return { state: 'direct', directPeers, relayPeers, overlayIp }
  }
  if (relayPeers > 0 || warmRelayState === 'live') {
    return { state: 'relay', directPeers, relayPeers, overlayIp }
  }
  return { state: 'inactive', directPeers, relayPeers, overlayIp }
}

function normalizeGroupType(rawType: unknown): LocalVpnProxyGroup['type'] {
  const s = String(rawType ?? '').trim().toLowerCase()
  if (s === 'select' || s === 'selector') return 'Selector'
  if (s === 'url-test' || s === 'urltest') return 'URLTest'
  if (s === 'fallback') return 'Fallback'
  if (s === 'load-balance' || s === 'loadbalance') return 'LoadBalance'
  return String(rawType ?? 'Selector')
}

function parseMixedPort(raw: Record<string, unknown>): number | undefined {
  if (typeof raw.mixed_port === 'number' && Number.isFinite(raw.mixed_port) && raw.mixed_port > 0) {
    return Math.trunc(raw.mixed_port)
  }
  if (typeof raw.listen_addr === 'string' && raw.listen_addr.includes(':')) {
    const portStr = raw.listen_addr.slice(raw.listen_addr.lastIndexOf(':') + 1).trim()
    const parsed = Number.parseInt(portStr, 10)
    if (Number.isFinite(parsed) && parsed > 0 && parsed <= 65535) return parsed
  }
  return undefined
}

function parseGroupsAndNodes(raw: Record<string, unknown>): {
  groups: LocalVpnProxyGroup[]
  nodes: Record<string, LocalVpnProxyNode>
} {
  const nodes: Record<string, LocalVpnProxyNode> = {}
  if (raw.nodes && typeof raw.nodes === 'object' && !Array.isArray(raw.nodes)) {
    for (const [k, v] of Object.entries(raw.nodes as Record<string, unknown>)) {
      if (v && typeof v === 'object') {
        const rec = v as Record<string, unknown>
        nodes[k] = {
          name: String(rec.name ?? k),
          type: typeof rec.type === 'string' ? rec.type : undefined,
          protocol: typeof rec.protocol === 'string' ? rec.protocol : typeof rec.type === 'string' ? rec.type : undefined,
          alive: typeof rec.alive === 'boolean' ? rec.alive : true,
          delay_ms: typeof rec.delay_ms === 'number' ? rec.delay_ms : typeof rec.rtt_ms === 'number' ? rec.rtt_ms : null,
          region: typeof rec.region === 'string' ? rec.region : null,
          exit_ip: typeof rec.exit_ip === 'string' ? rec.exit_ip : null,
          multiplier: typeof rec.multiplier === 'string' ? rec.multiplier : null,
        }
      }
    }
  }

  const rawGroups = raw.groups
  const groupList: unknown[] = Array.isArray(rawGroups)
    ? rawGroups
    : rawGroups && typeof rawGroups === 'object' && Array.isArray((rawGroups as Record<string, unknown>).groups)
      ? ((rawGroups as Record<string, unknown>).groups as unknown[])
      : []

  if (
    rawGroups &&
    typeof rawGroups === 'object' &&
    !Array.isArray(rawGroups) &&
    Array.isArray((rawGroups as Record<string, unknown>).outbounds)
  ) {
    for (const item of (rawGroups as Record<string, unknown>).outbounds as unknown[]) {
      if (!item || typeof item !== 'object') continue
      const o = item as Record<string, unknown>
      const name = String(o.name ?? '').trim()
      if (!name) continue
      const delay = typeof o.delay_ms === 'number' ? o.delay_ms : typeof o.rtt_ms === 'number' ? o.rtt_ms : null
      const hasErr = typeof o.error === 'string' && o.error.trim().length > 0
      nodes[name] = {
        ...nodes[name],
        name,
        type: typeof o.type === 'string' ? o.type : nodes[name]?.type,
        protocol: typeof o.protocol === 'string' ? o.protocol : typeof o.type === 'string' ? o.type : nodes[name]?.protocol,
        delay_ms: delay !== null ? delay : (nodes[name]?.delay_ms ?? null),
        alive: typeof o.alive === 'boolean' ? o.alive : !hasErr,
        region: typeof o.region === 'string' ? o.region : (nodes[name]?.region ?? null),
        multiplier: typeof o.multiplier === 'string' ? o.multiplier : (nodes[name]?.multiplier ?? null),
      }
    }
  }

  const groups: LocalVpnProxyGroup[] = []
  for (const item of groupList) {
    if (!item || typeof item !== 'object') continue
    const g = item as Record<string, unknown>
    const name = String(g.name ?? '').trim()
    if (!name) continue
    const type = normalizeGroupType(g.type)
    const now = String(g.now ?? g.selected ?? '').trim()
    const all: string[] = []
    if (Array.isArray(g.all)) {
      for (const m of g.all) {
        const mn = typeof m === 'string' ? m : String((m as Record<string, unknown>)?.name ?? '')
        if (mn) all.push(mn)
      }
    } else if (Array.isArray(g.members)) {
      for (const m of g.members) {
        if (typeof m === 'string') {
          if (m) all.push(m)
          continue
        }
        if (!m || typeof m !== 'object') continue
        const mr = m as Record<string, unknown>
        const mn = String(mr.name ?? '').trim()
        if (!mn) continue
        all.push(mn)
        const delay = typeof mr.delay_ms === 'number' ? mr.delay_ms : typeof mr.rtt_ms === 'number' ? mr.rtt_ms : null
        const hasErr = typeof mr.error === 'string' && mr.error.trim().length > 0
        const prev = nodes[mn]
        nodes[mn] = {
          name: mn,
          type: prev?.type ?? (typeof mr.type === 'string' ? mr.type : undefined),
          protocol: prev?.protocol ?? (typeof mr.protocol === 'string' ? mr.protocol : undefined),
          delay_ms: delay !== null ? delay : (prev?.delay_ms ?? null),
          alive: typeof mr.alive === 'boolean' ? mr.alive : hasErr ? false : (prev?.alive ?? true),
          region: prev?.region ?? null,
          exit_ip: prev?.exit_ip ?? null,
          multiplier: prev?.multiplier ?? null,
        }
      }
    }
    groups.push({
      name,
      type,
      now,
      all,
      editable: typeof g.editable === 'boolean' ? g.editable : type === 'Selector',
      exit_ip: typeof g.exit_ip === 'string' ? g.exit_ip : null,
      exit_region: typeof g.exit_region === 'string' ? g.exit_region : null,
    })
  }

  return { groups, nodes }
}

function normalizeVpnSnapshot(raw: Record<string, unknown>): LocalVpnSnapshot {
  const gatewayMode =
    raw.gateway_mode === 'off' ||
    raw.gateway_mode === 'proxy' ||
    raw.gateway_mode === 'tun' ||
    raw.gateway_mode === 'router_mix'
      ? raw.gateway_mode
      : raw.running || raw.enabled
        ? 'proxy'
        : 'off'
  const running =
    typeof raw.running === 'boolean'
      ? raw.running
      : typeof raw.enabled === 'boolean'
        ? raw.enabled && gatewayMode !== 'off'
        : false
  const routeMode =
    raw.route_mode === 'global' || raw.route_mode === 'direct' || raw.route_mode === 'rule'
      ? raw.route_mode
      : 'rule'
  // N-P1-08: NEVER infer OS system proxy activation solely from `gateway_mode === 'proxy'`;
  // honor explicit `system_proxy_enabled` / `system_proxy` from the local daemon!
  const systemProxy =
    typeof raw.system_proxy_enabled === 'boolean'
      ? running && raw.system_proxy_enabled
      : typeof raw.system_proxy === 'boolean'
        ? running && raw.system_proxy
        : false
  const tunEnabled =
    typeof raw.tun_enabled === 'boolean' ? running && raw.tun_enabled : running && gatewayMode === 'tun'
  // R4-P1-09: Strictly explicit-only `DeviceVPNService` command revision —
  // NEVER fall back to generic `raw.revision` or Mihomo gateway `applied_rev`,
  // and NEVER hardcode `revision_epoch = 1` when unadvertised!
  const explicitDeviceRevRaw = raw.device_vpn_revision ?? raw.command_revision
  const explicitDeviceRev =
    typeof explicitDeviceRevRaw === 'number' &&
    Number.isFinite(explicitDeviceRevRaw) &&
    explicitDeviceRevRaw >= 0
      ? explicitDeviceRevRaw
      : null
  const explicitEpoch =
    explicitDeviceRev !== null &&
    typeof raw.revision_epoch === 'number' &&
    Number.isFinite(raw.revision_epoch) &&
    raw.revision_epoch >= 0
      ? raw.revision_epoch
      : 0

  const { groups, nodes } = parseGroupsAndNodes(raw)
  const mixedPort = parseMixedPort(raw)

  return {
    running,
    gateway_mode: gatewayMode,
    route_mode: routeMode,
    system_proxy: systemProxy,
    tun_enabled: tunEnabled,
    core_engine: String(raw.core_engine ?? 'mihomo'),
    core_version: String(raw.core_version ?? ''),
    core_installed: Boolean(raw.core_installed ?? true),
    mixed_port: mixedPort,
    listen_addr: typeof raw.listen_addr === 'string' ? raw.listen_addr : null,
    allow_lan: typeof raw.allow_lan === 'boolean' ? raw.allow_lan : false,
    template_preset: typeof raw.template_preset === 'string' ? raw.template_preset : 'xboard',
    template_sha256: typeof raw.template_sha256 === 'string' ? raw.template_sha256 : null,
    cn_bypass: typeof raw.cn_bypass === 'boolean' ? raw.cn_bypass : true,
    adblock_enabled: typeof raw.adblock_enabled === 'boolean' ? raw.adblock_enabled : false,
    ipv6_policy: typeof raw.ipv6_policy === 'string' ? raw.ipv6_policy : 'prefer_ipv4',
    custom_rules: Array.isArray(raw.custom_rules) ? raw.custom_rules.map(String) : [],
    active_rules: Array.isArray(raw.active_rules) ? raw.active_rules.map(String) : [],
    rule_providers: Array.isArray(raw.rule_providers)
      ? (raw.rule_providers as LocalVpnRuleProvider[])
      : [],
    active_flows_tcp: Number(raw.active_flows_tcp ?? 0),
    active_flows_udp: Number(raw.active_flows_udp ?? 0),
    client_region: typeof raw.client_region === 'string' ? raw.client_region : null,
    tls_fallback_enabled: Boolean(raw.tls_fallback_enabled),
    active_profile_name: typeof raw.active_profile_name === 'string' ? raw.active_profile_name : null,
    subscription_node_count: Number(raw.subscription_node_count ?? 0),
    subscription_userinfo:
      raw.subscription_userinfo && typeof raw.subscription_userinfo === 'object'
        ? (raw.subscription_userinfo as LocalVpnSnapshot['subscription_userinfo'])
        : null,
    system_proxy_guard: Boolean(raw.system_proxy_guard),
    system_proxy_guard_interval_secs: Number(raw.system_proxy_guard_interval_secs ?? 30),
    system_proxy_bypass: Array.isArray(raw.system_proxy_bypass)
      ? raw.system_proxy_bypass.map(String)
      : [],
    tun_stack: typeof raw.tun_stack === 'string' && raw.tun_stack ? raw.tun_stack : 'mixed',
    tun_strict_route: typeof raw.tun_strict_route === 'boolean' ? raw.tun_strict_route : true,
    tun_mtu: Number(raw.tun_mtu ?? 1500) || 1500,
    dns_enhanced_mode:
      typeof raw.dns_enhanced_mode === 'string' && raw.dns_enhanced_mode
        ? raw.dns_enhanced_mode
        : 'fake-ip',
    dns_nameservers: Array.isArray(raw.dns_nameservers) ? raw.dns_nameservers.map(String) : [],
    dns_fallback: Array.isArray(raw.dns_fallback) ? raw.dns_fallback.map(String) : [],
    dns_fake_ip_filter: Array.isArray(raw.dns_fake_ip_filter)
      ? raw.dns_fake_ip_filter.map(String)
      : [],
    unified_delay: typeof raw.unified_delay === 'boolean' ? raw.unified_delay : true,
    tcp_concurrent: typeof raw.tcp_concurrent === 'boolean' ? raw.tcp_concurrent : true,
    log_level: typeof raw.log_level === 'string' && raw.log_level ? raw.log_level : 'warning',
    keep_core_running: Boolean(raw.keep_core_running),
    apply_state: typeof raw.apply_state === 'string' ? raw.apply_state : null,
    apply_error: typeof raw.apply_error === 'string' ? raw.apply_error : null,
    up_bps: Number(raw.up_bps ?? raw.tx_bps ?? 0),
    down_bps: Number(raw.down_bps ?? raw.rx_bps ?? 0),
    upload_total: Number(raw.upload_total ?? raw.bytes_tx ?? 0),
    download_total: Number(raw.download_total ?? raw.bytes_rx ?? 0),
    exit_ip: (raw.exit_ip as string | null) ?? null,
    exit_region: (raw.exit_region as string | null) ?? null,
    revision: explicitDeviceRev ?? 0,
    revision_epoch: explicitEpoch,
    device_vpn_revision: explicitDeviceRev,
    groups,
    nodes,
    subscriptions: Array.isArray(raw.subscriptions)
      ? (raw.subscriptions as LocalVpnSnapshot['subscriptions'])
      : [],
    active_subscription_id: String(raw.active_subscription_id ?? 'auto'),
    app_rules: Array.isArray(raw.app_rules) ? (raw.app_rules as VpnAppRule[]) : undefined,
    game_boost: (raw.game_boost as VpnGameBoostConfig | null | undefined) ?? undefined,
    error: (raw.error as string | null) ?? (raw.last_error as string | null) ?? null,
  }
}

type TauriAccountResetHandler = (epoch: number | null) => void
const tauriAccountResetHandlers = new Set<WeakRef<TauriAccountResetHandler>>()
let tauriResetListenersInstalled = false

function registerTauriAccountReset(handler: TauriAccountResetHandler): void {
  if (typeof window === 'undefined') return
  if (!tauriResetListenersInstalled) {
    tauriResetListenersInstalled = true
    const dispatchReset = (ev: Event) => {
      const detail = (ev as CustomEvent<{ epoch?: unknown }> | null)?.detail
      const nextEpoch =
        typeof detail?.epoch === 'number' && Number.isFinite(detail.epoch) && detail.epoch > 0
          ? Math.trunc(detail.epoch)
          : null
      for (const ref of tauriAccountResetHandlers) {
        const fn = ref.deref()
        if (!fn) {
          tauriAccountResetHandlers.delete(ref)
          continue
        }
        try {
          fn(nextEpoch)
        } catch {
          /* isolate reset handler errors */
        }
      }
    }
    window.addEventListener('mh:account-cleared', dispatchReset)
    window.addEventListener('mh:session-ended', dispatchReset)
  }
  if (typeof WeakRef === 'function') {
    tauriAccountResetHandlers.add(new WeakRef(handler))
  }
}

function readPlatformStoreAccountEpoch(): number | null {
  try {
    const epoch = usePlatformStore().accountEpoch
    return typeof epoch === 'number' && Number.isFinite(epoch) ? Math.trunc(epoch) : null
  } catch {
    return null
  }
}

/**
 * Tauri v2 Desktop PlatformAdapter.
 *
 * Security invariants (Codex P0 #3):
 * - Strictly domain-typed IPC commands (ZERO generic HTTP proxy).
 * - ZERO JWTs or refresh tokens ever returned to WebView JS.
 * - Generation-fenced EventHub subscription rejecting stale events after WebView recreation.
 */
export function createTauriAdapter(): PlatformAdapter {
  let activeHubGen = 0
  let accountGeneration = 0
  let lastObservedAuthEpoch: number | null = null
  const topicListeners = new Map<EventHubTopic, Set<(payload: unknown) => void>>()

  const onAccountReset: TauriAccountResetHandler = (nextEpoch) => {
    accountGeneration += 1
    if (nextEpoch !== null && nextEpoch > 0) {
      lastObservedAuthEpoch =
        lastObservedAuthEpoch === null ? nextEpoch : Math.max(lastObservedAuthEpoch, nextEpoch)
    }
  }
  registerTauriAccountReset(onAccountReset)

  const recordObservedAuthEpoch = (epochRaw: unknown) => {
    if (typeof epochRaw !== 'number' || !Number.isFinite(epochRaw) || epochRaw <= 0) return
    const next = Math.trunc(epochRaw)
    if (lastObservedAuthEpoch !== null && next > lastObservedAuthEpoch) {
      accountGeneration += 1
    }
    lastObservedAuthEpoch =
      lastObservedAuthEpoch === null ? next : Math.max(lastObservedAuthEpoch, next)
  }

  const invoke = <T = unknown>(cmd: string, args: Record<string, unknown> = {}): Promise<T> =>
    getTauri().core.invoke<T>(cmd, args)

  return {
    runtime: 'desktop',
    buildTarget: 'desktop',

    localDaemon: {
      async getStatus() {
        const [statusRes, deviceViewRes] = await Promise.allSettled([
          invoke<Record<string, unknown>>('cmd_status'),
          invoke<DeviceViewTelemetry>('cmd_device_view'),
        ])
        if (statusRes.status === 'rejected') {
          throw statusRes.reason
        }
        const res = statusRes.value ?? {}
        const view = deviceViewRes.status === 'fulfilled' ? deviceViewRes.value : null

        // Authoritative ControlPlane & HarborFabric telemetry from live daemon status/peers
        // (NEVER conflate enrollment or service_running with live server or direct mesh connectivity).
        const hasLiveViewStatus = Boolean(view?.available && view?.status)
        const controlConnected = hasLiveViewStatus
          ? Boolean(view!.status!.connected)
          : typeof res.control_connected === 'boolean'
            ? res.control_connected
            : typeof res.connected === 'boolean'
              ? res.connected
              : false
        const controlPlaneState: ControlPlaneAxis = controlConnected ? 'connected' : 'offline'
        const explicitFabric = res.harbor_fabric_state
        const fabricInfo = classifyHarborFabric(view)
        const harborFabricState: HarborFabricAxis =
          explicitFabric === 'direct' ||
          explicitFabric === 'relay' ||
          explicitFabric === 'degraded' ||
          explicitFabric === 'inactive'
            ? explicitFabric
            : fabricInfo.state

        return {
          running: Boolean(res.service_running || view?.available),
          enrolled: Boolean(res.enrolled),
          personal_enrolled: Boolean(res.personal_enrolled),
          is_guest: Boolean(res.is_guest),
          agent_id: (res.agent_id as string | null) ?? null,
          tenant_id: (res.tenant_id as string | null) ?? null,
          server_url: (res.server_url as string | null) ?? null,
          device_name: (res.device_name as string | null) ?? null,
          agent_version: typeof res.agent_version === 'string' ? res.agent_version : undefined,
          service_running: Boolean(res.service_running),
          connected: controlConnected,
          control_connected: controlConnected,
          control_plane_state: controlPlaneState,
          harbor_fabric_state: harborFabricState,
          overlay_ip: fabricInfo.overlayIp,
          direct_peers: fabricInfo.directPeers,
          relay_peers: fabricInfo.relayPeers,
        }
      },
      async getAccountState() {
        const res = await invoke<Record<string, unknown>>('cmd_account_state')
        const authEpoch = typeof res.auth_epoch === 'number' ? res.auth_epoch : undefined
        recordObservedAuthEpoch(authEpoch)
        return {
          mode: String(res.mode ?? 'idle'),
          email: (res.email as string | null) ?? null,
          server_url: (res.server_url as string | null) ?? null,
          auth_epoch: authEpoch,
        }
      },
      async signOut() {
        await invoke('cmd_sign_out')
      },
    },

    localVpn: {
      async getSnapshot() {
        const raw = await invoke<Record<string, unknown>>('cmd_vpn_status')
        return normalizeVpnSnapshot(raw)
      },
      async apply(patch: LocalVpnApplyPatch) {
        const raw = await invoke<Record<string, unknown>>('cmd_vpn_apply', { req: patch })
        return normalizeVpnSnapshot(raw)
      },
      async siteTest(url: string, proxyPort?: number): Promise<LocalVpnSiteTestResult> {
        const res = await invoke<LocalVpnSiteTestResult>('cmd_vpn_site_test', {
          url,
          proxyPort: proxyPort ?? null,
        })
        return res ?? { ok: false, url, error: 'Empty response' }
      },
      async getIpInfo(proxyPort?: number): Promise<LocalVpnIpInfo> {
        return invoke<LocalVpnIpInfo>('cmd_vpn_ip_info', {
          proxyPort: proxyPort ?? null,
        })
      },
      async evalRule(req: LocalVpnEvalRuleRequest): Promise<LocalVpnEvalRuleResponse> {
        return invoke<LocalVpnEvalRuleResponse>('cmd_vpn_eval_rule', { req })
      },
      async listTemplates(): Promise<LocalVpnTemplateItem[]> {
        const raw = await invoke<unknown>('cmd_vpn_templates')
        const list = Array.isArray(raw)
          ? raw
          : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).templates)
            ? ((raw as Record<string, unknown>).templates as unknown[])
            : []
        return list
          .filter((x): x is Record<string, unknown> => Boolean(x && typeof x === 'object'))
          .map((x) => ({
            id: String(x.id ?? ''),
            name: String(x.name ?? x.id ?? ''),
            description: typeof x.description === 'string' ? x.description : undefined,
            group_count: typeof x.group_count === 'number' ? x.group_count : undefined,
            rule_count: typeof x.rule_count === 'number' ? x.rule_count : undefined,
            sha256: typeof x.sha256 === 'string' ? x.sha256 : undefined,
          }))
          .filter((x) => x.id.length > 0)
      },
      async refreshRuleProvider(name?: string): Promise<LocalVpnSnapshot> {
        const raw = await invoke<Record<string, unknown>>('cmd_vpn_refresh_rule_provider', {
          name: name ?? null,
        })
        return normalizeVpnSnapshot(raw)
      },
      async setMode(mode) {
        const res = await invoke<{ ok?: boolean; error?: string; mode?: string } | null>(
          'cmd_vpn_set_mode',
          { mode },
        )
        if (res && res.ok === false) {
          throw new Error(res.error || 'Failed to switch routing mode')
        }
      },
      async selectMember(group, member) {
        const res = await invoke<{ ok?: boolean; error?: string } | null>('cmd_vpn_select_member', {
          group,
          member,
        })
        if (res && res.ok === false) {
          throw new Error(res.error || 'Failed to select proxy member')
        }
      },
      async probeGroup(group) {
        const res = await invoke<
          | { delays?: Record<string, number | null>; ok?: boolean; error?: string }
          | Record<string, number | null>
          | Array<{ name: string; delay_ms: number | null }>
        >('cmd_vpn_probe_group', { group })
        if (Array.isArray(res)) {
          const map: Record<string, number | null> = {}
          for (const item of res) map[item.name] = item.delay_ms
          return map
        }
        if (res && typeof res === 'object') {
          if ('ok' in res && res.ok === false) {
            throw new Error(
              typeof res.error === 'string' && res.error ? res.error : 'Failed to probe proxy group',
            )
          }
          if ('delays' in res && res.delays && typeof res.delays === 'object' && !Array.isArray(res.delays)) {
            return res.delays as Record<string, number | null>
          }
          return res as Record<string, number | null>
        }
        return {}
      },
      async getConnections(): Promise<LocalVpnConnectionRow[]> {
        const res = await invoke<{ connections?: LocalVpnConnectionRow[] }>('cmd_vpn_connections_fast')
        return res?.connections ?? []
      },
      async closeConnections(id?: string) {
        await invoke('cmd_vpn_close_connections', id ? { connectionId: id } : {})
      },
      async getLogs(level?: string): Promise<LocalVpnLogRow[]> {
        const res = await invoke<{
          entries?: Array<Record<string, unknown>>
          items?: Array<Record<string, unknown>>
          logs?: Array<Record<string, unknown>>
        }>('cmd_vpn_logs', level && level !== 'all' ? { level } : {})
        const rawList = res?.entries ?? res?.items ?? res?.logs ?? []
        return rawList.map((e, idx) => ({
          id: Number(e.id ?? e.seq ?? idx),
          ts_ms: Number(e.ts_ms ?? 0),
          level: String(e.level ?? 'info').toLowerCase(),
          message: String(e.message ?? e.payload ?? ''),
        }))
      },
      async clearLogs() {
        await invoke('cmd_vpn_logs_clear')
      },
      async listSubscriptions() {
        const res = await invoke<{
          active_subscription_id?: string
          auto_profile?: Record<string, unknown> | null
          custom_subscriptions?: Array<Record<string, unknown>>
        }>('cmd_vpn_subscriptions_list')
        const items = []
        if (res.auto_profile) {
          items.push({
            id: 'auto',
            name: String(res.auto_profile.label || res.auto_profile.name || 'Account Subscription'),
            enabled: true,
            is_official: true,
            node_count: Number(res.auto_profile.node_count ?? 0),
            updated_at_ms: (res.auto_profile.synced_at_ms as number | null) ?? null,
            userinfo: (res.auto_profile.userinfo as LocalVpnSnapshot['subscriptions'][number]['userinfo']) ?? null,
          })
        }
        for (const sub of res.custom_subscriptions ?? []) {
          items.push({
            id: String(sub.id ?? ''),
            name: String(sub.name ?? ''),
            url: typeof sub.url === 'string' ? sub.url : undefined,
            enabled: sub.enabled !== false,
            is_official: false,
            node_count: Number(sub.node_count ?? 0),
            updated_at_ms: (sub.updated_at_ms as number | null) ?? null,
          })
        }
        return {
          active_subscription_id: res.active_subscription_id ?? 'auto',
          items,
        }
      },
      async syncSubscription(profileId?: string) {
        await invoke('cmd_vpn_subscription_sync', profileId ? { profileId } : {})
      },
      async selectSubscription(profileId: string) {
        await invoke('cmd_vpn_subscription_select', { profileId })
      },
      async upsertSubscription(input) {
        await invoke('cmd_vpn_subscription_upsert', {
          id: input.id ?? null,
          name: input.name,
          url: input.url ?? null,
          overrideYaml: input.override_yaml ?? null,
        })
      },
      async removeSubscription(profileId: string) {
        await invoke('cmd_vpn_subscription_remove', { profileId })
      },
      async getProfileDoc(profileId: string) {
        const res = await invoke<{ raw_yaml?: string; override_yaml?: string }>('cmd_vpn_profile_doc_get', {
          profileId,
        })
        return {
          raw_yaml: res?.raw_yaml ?? '',
          override_yaml: res?.override_yaml ?? '',
        }
      },
      async saveProfileDoc(profileId: string, overrideYaml: string) {
        await invoke('cmd_vpn_profile_doc_save', { profileId, overrideYaml })
      },
      async maintenance(action) {
        const cmdMap = {
          flush_fake_ip: 'cmd_vpn_flush_fakeip',
          update_geodata: 'cmd_vpn_update_geodata',
          restart_core: 'cmd_vpn_restart_core',
          sync_core: 'cmd_vpn_sync_core',
        } as const
        const res = await invoke<{ message?: string } | string>(cmdMap[action])
        return typeof res === 'string' ? res : res?.message ?? 'ok'
      },
      async getAppRules(): Promise<VpnAppRulesResponse> {
        return invoke<VpnAppRulesResponse>('cmd_vpn_app_rules_get')
      },
      async saveAppRules(rules: VpnAppRule[]): Promise<VpnAppRulesResponse> {
        return invoke<VpnAppRulesResponse>('cmd_vpn_app_rules_set', { rules })
      },
      async getGameBoost(): Promise<VpnGameBoostConfig> {
        const entryGen = accountGeneration
        const res = await invoke<VpnGameBoostConfig>('cmd_vpn_game_boost_get')
        if (accountGeneration !== entryGen) {
          throw new Error('Account session changed')
        }
        return res
      },
      async saveGameBoost(config: VpnGameBoostConfig): Promise<VpnGameBoostConfig> {
        const entryGen = accountGeneration
        const res = await invoke<VpnGameBoostConfig>('cmd_vpn_game_boost_set', { config })
        if (accountGeneration !== entryGen) {
          throw new Error('Account session changed')
        }
        return res
      },
      async probeGameBoost(req?: VpnGameProbeRequest): Promise<VpnGameProbeResponse> {
        const entryGen = accountGeneration
        const res = await invoke<VpnGameProbeResponse>('cmd_vpn_game_boost_probe', {
          req: req ?? {},
        })
        if (accountGeneration !== entryGen) {
          throw new Error('Account session changed')
        }
        return res
      },
      async scanLocalGames(): Promise<GameLibraryScanResponse> {
        const entryGen = accountGeneration
        const res = await invoke<GameLibraryScanResponse>('cmd_game_library_scan')
        if (accountGeneration !== entryGen) {
          throw new Error('Account session changed')
        }
        const games: DetectedLocalGame[] = Array.isArray(res?.games) ? res.games : []
        return {
          supported: Boolean(res?.supported),
          os: res?.os === 'macos' || res?.os === 'linux' ? res.os : 'windows',
          games,
        }
      },
      async pickGameExecutable(): Promise<PickedGameExecutable> {
        const entryGen = accountGeneration
        const res = await invoke<PickedGameExecutable>('cmd_game_pick_executable')
        if (accountGeneration !== entryGen) {
          throw new Error('Account session changed')
        }
        return {
          cancelled: res?.cancelled !== false && !res?.process_name,
          process_name: res?.process_name ?? null,
          display_name: res?.display_name ?? null,
        }
      },
      async getRouterLanPolicy(): Promise<RouterLanPolicyResponse> {
        return invoke<RouterLanPolicyResponse>('cmd_router_lan_policy_get')
      },
      async saveRouterLanPolicy(rules: LanClientRule[]): Promise<RouterLanPolicyResponse> {
        return invoke<RouterLanPolicyResponse>('cmd_router_lan_policy_set', { rules })
      },
      async previewShellCrash(req?: {
        others_yaml?: string
        rules_yaml?: string
      }): Promise<ShellCrashMigrationPreview> {
        return invoke<ShellCrashMigrationPreview>('cmd_router_shellcrash_preview', {
          req: req ?? {},
        })
      },
      async getRemoteSnapshot(tenantId: string, agentId: string): Promise<LocalVpnSnapshot> {
        const raw = await invoke<Record<string, unknown>>('cmd_remote_device_vpn_snapshot', {
          tenantId,
          agentId,
        })
        return normalizeVpnSnapshot(raw)
      },
      async sendRemoteCommand(
        tenantId: string,
        agentId: string,
        envelope: DeviceVpnCommandEnvelope,
      ): Promise<DeviceVpnCommandResponse> {
        return invoke<DeviceVpnCommandResponse>('cmd_remote_device_vpn_command', {
          tenantId,
          agentId,
          envelope,
        })
      },
    },

    transfers: {
      async getQuickDropConfig(): Promise<QuickDropConfig> {
        return invoke<QuickDropConfig>('cmd_quick_drop_config_get')
      },
      async saveQuickDropConfig(patch): Promise<QuickDropConfig> {
        return invoke<QuickDropConfig>('cmd_quick_drop_config_set', { patch })
      },
      async resolveQuickDropRecipient(
        recipientAccount: string,
      ): Promise<QuickDropResolveRecipientResponse> {
        const clean = recipientAccount.trim()
        if (!clean) {
          throw new Error('Recipient account cannot be empty')
        }
        const res = await invoke<QuickDropResolveRecipientResponse>(
          'cmd_quick_drop_resolve_recipient',
          { recipientAccount: clean },
        )
        return {
          recipient_user_id: String(res?.recipient_user_id ?? ''),
          recipient_label: String(res?.recipient_label ?? clean),
          devices: Array.isArray(res?.devices) ? res.devices : [],
        }
      },
      async getQuickDropAccountSettings(): Promise<QuickDropAccountSettings> {
        const res = await invoke<QuickDropAccountSettings>('cmd_quick_drop_settings_get')
        const raw = res?.accept_cross_account_from
        const normalized =
          raw === 'none' || raw === 'shared_contacts' || raw === 'anyone_with_confirm'
            ? raw
            : 'anyone_with_confirm'
        return { accept_cross_account_from: normalized }
      },
      async saveQuickDropAccountSettings(
        settings: QuickDropAccountSettings,
      ): Promise<QuickDropAccountSettings> {
        const res = await invoke<QuickDropAccountSettings>('cmd_quick_drop_settings_set', {
          acceptCrossAccountFrom: settings.accept_cross_account_from,
        })
        return {
          accept_cross_account_from:
            res?.accept_cross_account_from ?? settings.accept_cross_account_from,
        }
      },
      async sendQuickDrop(req: QuickDropSendRequest): Promise<QuickDropSendResponse> {
        // R5-P1-01: Capture originating account epoch/generation at entry, re-validate
        // right after async file reading/hashing BEFORE IPC, and pass `expected_auth_epoch`
        // into `cmd_quick_drop_send` so Rust can abort across local/relay account switches!
        const reqWithEpoch = req as QuickDropSendRequest & { expected_auth_epoch?: unknown }
        const explicitEpoch =
          typeof reqWithEpoch.expected_auth_epoch === 'number' &&
          Number.isFinite(reqWithEpoch.expected_auth_epoch) &&
          reqWithEpoch.expected_auth_epoch > 0
            ? Math.trunc(reqWithEpoch.expected_auth_epoch)
            : null
        const entryStoreEpoch = readPlatformStoreAccountEpoch()
        const entryGen = accountGeneration
        const originAuthEpoch =
          explicitEpoch ??
          (entryStoreEpoch !== null && entryStoreEpoch > 0
            ? entryStoreEpoch
            : lastObservedAuthEpoch)

        const assertOriginEpochActive = () => {
          void onAccountReset
          if (accountGeneration !== entryGen) {
            throw new Error('Account session changed')
          }
          const curStoreEpoch = readPlatformStoreAccountEpoch()
          if (
            entryStoreEpoch !== null &&
            curStoreEpoch !== null &&
            curStoreEpoch !== entryStoreEpoch
          ) {
            throw new Error('Account session changed')
          }
          if (
            originAuthEpoch !== null &&
            curStoreEpoch !== null &&
            curStoreEpoch > 0 &&
            curStoreEpoch !== originAuthEpoch
          ) {
            throw new Error('Account session changed')
          }
          if (
            originAuthEpoch !== null &&
            lastObservedAuthEpoch !== null &&
            lastObservedAuthEpoch !== originAuthEpoch
          ) {
            throw new Error('Account session changed')
          }
        }

        assertOriginEpochActive()

        const payload: Record<string, unknown> = {
          target_device_id: req.target_device_id,
          kind: req.kind,
        }
        if (originAuthEpoch !== null) {
          payload.expected_auth_epoch = originAuthEpoch
        }
        if (req.kind === 'text') {
          const text = req.text ?? ''
          if (!text.length) {
            throw new Error('Quick Drop text payload cannot be empty')
          }
          // R3-P1-05: Supply BOTH `text` (local daemon) AND `inline_content_b64` + `sha256`
          // + `size_bytes` (central fallback relay) so both transport paths succeed seamlessly!
          const bytes = new TextEncoder().encode(text)
          payload.text = text
          payload.text_preview = text.slice(0, 160)
          payload.bytes_total = bytes.byteLength
          payload.size_bytes = bytes.byteLength
          payload.sha256 = await computeSha256Hex(bytes)
          assertOriginEpochActive()
          payload.inline_content_b64 = encodeBytesBase64(bytes)
        } else {
          if (req.file_path && req.file_path.trim()) {
            payload.file_path = req.file_path
            payload.file_name = req.file_name
            payload.bytes_total = req.bytes_total
          } else if (req.file) {
            if (req.file.size > MAX_QUICKDROP_BYTES) {
              throw new Error('Quick Drop file exceeds 512 MiB limit')
            }
            if (req.file.size > MAX_INLINE_QUICKDROP_BYTES) {
              throw new Error(
                'Use the native file picker for files larger than 4 MiB on desktop so the daemon can stream from disk',
              )
            }
            const bytes = new Uint8Array(await req.file.arrayBuffer())
            assertOriginEpochActive()
            const b64 = encodeBytesBase64(bytes)
            payload.file_name = req.file_name || req.file.name
            payload.bytes_total = bytes.byteLength
            payload.size_bytes = bytes.byteLength
            payload.sha256 = await computeSha256Hex(bytes)
            assertOriginEpochActive()
            // R4-P1-04: Send ONLY `file_bytes_b64` across IPC (never duplicate Base64);
            // Rust stages a 0600 temp `file_path` for local daemon (stripping Base64) and
            // maps `file_bytes_b64` -> `inline_content_b64` solely if central relay fallback runs.
            payload.file_bytes_b64 = b64
          } else if (req.inline_content_b64) {
            payload.file_name = req.file_name
            payload.bytes_total = req.bytes_total
            payload.size_bytes = req.bytes_total
            payload.sha256 = req.sha256
            payload.file_bytes_b64 = req.inline_content_b64
          } else {
            throw new Error('Select a local file via the native file picker before sending')
          }
        }
        assertOriginEpochActive()
        const raw = await invoke<Record<string, unknown>>('cmd_quick_drop_send', { req: payload })
        return normalizeQuickDropSendResponse(raw, Number(payload.bytes_total ?? 0))
      },
      async getQuickDropStatus(transferId: string) {
        const id = transferId.trim()
        if (!id) return null
        try {
          const raw = await invoke<Record<string, unknown>>('cmd_quick_drop_status', {
            transferId: id,
          })
          const rawStatus = typeof raw?.status === 'string' ? raw.status.trim().toLowerCase() : ''
          const status = rawStatus === 'canceled' ? 'cancelled' : rawStatus
          if (!status) return null
          return {
            transfer_id: id,
            status: status as QuickDropSendResponse['status'],
            bytes_sent: typeof raw?.bytes_sent === 'number' ? raw.bytes_sent : undefined,
            bytes_total: typeof raw?.bytes_total === 'number' ? raw.bytes_total : undefined,
            error: typeof raw?.error === 'string' ? raw.error : null,
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err)
          if (/not found|unavailable|404|405|403|401|forbidden/i.test(msg)) {
            return {
              transfer_id: id,
              status: 'failed',
              error: msg,
            }
          }
          return null
        }
      },
      async respondQuickDrop(
        transferId: string,
        accept: boolean,
        targetDeviceId?: string,
        kind?: 'text' | 'file',
      ) {
        const raw = await invoke<Record<string, unknown>>('cmd_quick_drop_respond', {
          transferId,
          accept,
          ...(targetDeviceId ? { targetDeviceId } : {}),
          ...(kind ? { kind } : {}),
        })
        return {
          ok: isQuickDropControlSuccess(raw),
          transfer_id: typeof raw?.transfer_id === 'string' ? raw.transfer_id : transferId,
          status: typeof raw?.status === 'string' ? raw.status : undefined,
          error: typeof raw?.error === 'string' ? raw.error : undefined,
        }
      },
      async cancelQuickDrop(
        transferId: string,
        targetDeviceId?: string,
        kind?: 'text' | 'file',
      ) {
        // R4-P1-03: Forward `targetDeviceId` and `kind` into `cmd_quick_drop_cancel` so Rust
        // can cleanly fall back to central relay cancellation when the local daemon is absent.
        const raw = await invoke<Record<string, unknown>>('cmd_quick_drop_cancel', {
          transferId,
          ...(targetDeviceId ? { targetDeviceId } : {}),
          ...(kind ? { kind } : {}),
        })
        return {
          ok: isQuickDropControlSuccess(raw),
          transfer_id: typeof raw?.transfer_id === 'string' ? raw.transfer_id : transferId,
          status: typeof raw?.status === 'string' ? raw.status : undefined,
          error: typeof raw?.error === 'string' ? raw.error : undefined,
        }
      },
      async pickLocalFile() {
        return invoke<{ path: string; name: string; size?: number } | null>('cmd_quick_drop_pick_file')
      },
      async pickDownloadDir() {
        return invoke<string | null>('cmd_pick_files_dir')
      },
    },

    clipboard: {
      async getConfig(): Promise<ClipboardConfig> {
        return invoke<ClipboardConfig>('cmd_clipboard_config_get')
      },
      async saveConfig(config: ClipboardConfig): Promise<ClipboardConfig> {
        return invoke<ClipboardConfig>('cmd_clipboard_config_set', { config })
      },
      async getHistory(): Promise<ClipboardHistoryResponse> {
        return invoke<ClipboardHistoryResponse>('cmd_clipboard_history')
      },
      async pickFiles(): Promise<ClipboardPickedFile[]> {
        const res = await invoke<ClipboardPickedFile[]>('cmd_clipboard_pick_files')
        return Array.isArray(res) ? res : []
      },
      async push(req: ClipboardPushRequest) {
        const res = await invoke<{ ok?: boolean; sha256?: string; item?: { sha256?: string }; error?: string }>(
          'cmd_clipboard_push',
          { req },
        )
        // P2-11c: explicit `ok === false` always takes precedence over truthy `item`.
        const ok = res?.ok === false ? false : res?.ok === true || Boolean(res?.item) || Boolean(res?.sha256)
        return {
          ok,
          sha256: res?.sha256 ?? res?.item?.sha256,
          error: res?.error,
        }
      },
      async apply(itemId: string, opts?: { saveToDownloads?: boolean }) {
        const res = await invoke<{ ok?: boolean; error?: string }>('cmd_clipboard_apply', {
          itemId,
          saveToDownloads: opts?.saveToDownloads ?? false,
        })
        return {
          ok: res?.ok === true,
          error: res?.error,
        }
      },
    },

    forwards: {
      async list(): Promise<PortForwardItem[]> {
        const res = await invoke<{ forwards?: PortForwardItem[] }>('cmd_forwards_list')
        return res?.forwards ?? []
      },
      async create(req: PortForwardCreateRequest): Promise<PortForwardItem> {
        return invoke<PortForwardItem>('cmd_forwards_create', { req })
      },
      async remove(id: string): Promise<{ ok: boolean }> {
        return invoke<{ ok: boolean }>('cmd_forwards_delete', { id })
      },
      async openUrl(url: string): Promise<void> {
        await invoke('cmd_forwards_open_url', { url })
      },
    },

    remoteDesktop: {
      async launchNativeViewer(req: NativeViewerLaunchRequest) {
        const res = await invoke<{ session_key: string; launch_gen?: number }>(
          'cmd_launch_native_viewer',
          { req },
        )
        return {
          session_key: res.session_key,
          launch_gen: typeof res.launch_gen === 'number' ? res.launch_gen : undefined,
          mode: 'native' as const,
        }
      },
      async stopNativeViewer(sessionKey: string) {
        await invoke('cmd_stop_native_viewer', { sessionKey })
      },
    },

    ops: {
      async updateDeviceTags(tenantId: string, agentId: string, tags: string[]) {
        return invoke<{ tags: string[] }>('cmd_device_tags_set', { tenantId, agentId, tags })
      },
      async batchUpgradeAgents(tenantId: string, agentIds: string[]) {
        return invoke<{ requested: number; delivered: number; refused: number }>(
          'cmd_agents_batch_upgrade',
          { tenantId, agentIds },
        )
      },
      async sendWol(
        tenantId: string,
        agentId: string,
        opts?: { mac?: string; port?: 7 | 9 },
      ): Promise<WolSendResponse> {
        return invoke<WolSendResponse>('cmd_agent_wol', {
          tenantId,
          agentId,
          mac: opts?.mac ?? null,
          port: opts?.port ?? null,
        })
      },
      async sendPower(
        tenantId: string,
        agentId: string,
        action: DevicePowerAction,
        confirm: true,
      ): Promise<PowerCommandResponse> {
        return invoke<PowerCommandResponse>('cmd_agent_power', {
          tenantId,
          agentId,
          action,
          confirm,
        })
      },
      async listSnippets(): Promise<OpsSnippet[]> {
        const res = await invoke<{ items?: OpsSnippet[]; snippets?: OpsSnippet[] }>('cmd_snippets_list')
        return res?.items ?? res?.snippets ?? []
      },
      async saveSnippet(snippet) {
        return invoke<OpsSnippet>('cmd_snippets_save', { snippet })
      },
      async deleteSnippet(id: string) {
        await invoke('cmd_snippets_delete', { id })
      },
      async listAlertRules(tenantId: string): Promise<AlertRule[]> {
        const res = await invoke<{ rules?: AlertRule[]; items?: AlertRule[] }>('cmd_alerts_rules_list', {
          tenantId,
        })
        return res?.rules ?? res?.items ?? []
      },
      async createAlertRule(tenantId: string, rule: Omit<AlertRule, 'id'>): Promise<AlertRule> {
        return invoke<AlertRule>('cmd_alerts_rules_create', { tenantId, rule })
      },
      async updateAlertRule(tenantId: string, id: string, patch: Partial<AlertRule>): Promise<AlertRule> {
        return invoke<AlertRule>('cmd_alerts_rules_patch', { tenantId, id, patch })
      },
      async deleteAlertRule(tenantId: string, id: string): Promise<void> {
        await invoke('cmd_alerts_rules_delete', { tenantId, id })
      },
      async listAlertEvents(tenantId: string): Promise<AlertEvent[]> {
        const res = await invoke<{ events?: AlertEvent[]; items?: AlertEvent[] }>('cmd_alerts_events_list', {
          tenantId,
        })
        return res?.events ?? res?.items ?? []
      },
    },

    events: {
      async subscribe<T = unknown>(topic: EventHubTopic, handler: (payload: T) => void): Promise<UnsubscribeFn> {
        const tauri = getTauri()
        const eventName = TOPIC_TO_TAURI_EVENT[topic]
        let bucket = topicListeners.get(topic)
        if (!bucket) {
          bucket = new Set()
          topicListeners.set(topic, bucket)
        }
        const wrapped = handler as (payload: unknown) => void
        bucket.add(wrapped)
        if (!tauri.event?.listen) {
          return () => {
            bucket?.delete(wrapped)
          }
        }
        const myInstanceId = getInstanceId()
        const unlisten = await tauri.event.listen<T & { hub_gen?: number; instance_id?: number }>(
          eventName,
          (ev) => {
            const payload = ev.payload
            // Reject stale-generation / wrong-instance events after WebView recreation
            if (payload && typeof payload === 'object') {
              const p = payload as Record<string, unknown>
              if (
                typeof p.instance_id === 'number' &&
                myInstanceId !== undefined &&
                p.instance_id !== myInstanceId
              ) {
                return
              }
              if (typeof p.hub_gen === 'number' && p.hub_gen < activeHubGen) {
                return
              }
              if (topic === 'auth-changed') {
                recordObservedAuthEpoch(p.auth_epoch)
              }
            }
            handler(payload)
          },
        )
        return () => {
          bucket?.delete(wrapped)
          unlisten()
        }
      },
      async resyncSnapshot(): Promise<EventHubResyncSnapshot> {
        const myInstanceId = getInstanceId()
        const snap = await invoke<EventHubResyncSnapshot>('cmd_event_hub_subscribe', {
          instanceId: myInstanceId ?? null,
        })
        if (typeof snap.generation === 'number' && snap.generation > activeHubGen) {
          activeHubGen = snap.generation
        }
        // P1-03a: Return snapshot cleanly without re-firing listeners here;
        // `usePlatformStore` is the single authoritative EventHub replay owner with a monotonic cursor.
        return snap
      },
    },

    notifications: {
      notify(title: string, body: string) {
        if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
          try {
            new Notification(title, { body })
          } catch {
            /* ignore */
          }
        }
      },
    },

    lifecycle: {
      async allocateDocGen(): Promise<number> {
        try {
          const gen = await invoke<number>('cmd_allocate_doc_gen', {
            instanceId: getInstanceId() ?? null,
          })
          if (typeof gen === 'number' && Number.isFinite(gen) && gen > 0) {
            return gen
          }
        } catch {
          /* fallback for older desktop hosts without cmd_allocate_doc_gen */
        }
        try {
          const key = `mh.docGen.${getInstanceId() ?? 0}`
          const next = (Number(sessionStorage.getItem(key) || '0') || 0) + 1
          sessionStorage.setItem(key, String(next))
          return next
        } catch {
          return 1
        }
      },
      async reportReady(docGen: number): Promise<WindowIntentDelivery | null> {
        return invoke<WindowIntentDelivery>('cmd_window_ready', {
          instanceId: getInstanceId() ?? null,
          docGen,
        })
      },
      reportRoute(route: string) {
        void invoke('cmd_report_main_route', { route }).catch(() => {})
      },
      setLease(kind: LifecycleLeaseKind, active: boolean, docGen = 1) {
        void invoke('cmd_set_lifecycle_lease', {
          kind,
          active,
          instanceId: getInstanceId() ?? null,
          docGen,
        }).catch(() => {})
      },
    },
  }
}
