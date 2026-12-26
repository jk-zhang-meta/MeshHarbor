// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { computed, markRaw, ref, shallowRef } from 'vue'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_TEMPLATE_PRESET,
  NONE_TEMPLATE_PRESET,
  normalizeSubscriptionUrls,
  normalizeTemplatePreset,
  vpnApi,
  type CalibrateVpnNodeQuotaRequest,
  type ProbeVpnGatewayRequest,
  type PutAdminVpnTemplateRequest,
  type PutVpnGatewayConfigRequest,
  type PutVpnProfileRequest,
  type SaveAdminSubscriptionRequest,
  type SaveCustomSubscriptionsRequest,
  type SaveCustomSubscriptionsResponse,
  type UpdateAdminVpnGrantRequest,
  type UpdateAdminVpnNodeRequest,
  type UpsertTransitPolicyRequest,
  type VpnAccountLimitsView,
  type VpnAdminMatrixPayload,
  type VpnAdminMemberGrantView,
  type VpnAdminNodeView,
  type VpnAdminTransitPolicyView,
  type VpnCell,
  type VpnCustomSubscriptionProfile,
  type VpnEntryLoadInfo,
  type VpnExit,
  type VpnGatewayProbeAnswer,
  type VpnGatewayProbeItem,
  type VpnGatewayStatusResponse,
  type VpnLine,
  type VpnLiveConnection,
  type VpnPermissionGroup,
  type VpnSubscriptionRecord,
  type VpnSubscriptionUrls,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnTopologyPayload,
  type VpnTrafficClass,
  type VpnTransitPolicyWire,
  type VpnUsageSummaryRow,
  type VpnUserMatrixResponse,
  type VpnUserProfileWire,
} from '@/api/vpn'

export interface VpnDisplayedActivePath {
  key: string
  sourceLabel?: string | null
  group?: string | null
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
  active_flows?: number | null
}

export interface VpnDisplayedEntryLoad {
  node_id: string
  name: string
  region: string | null
  protocol: string | null
  online: boolean
  healthy: boolean
  sameZone: boolean
  hasLiveTelemetry: boolean
  activeFlows: number | null
  interactiveFlows: number | null
  bulkFlows: number | null
  udpFlows: number | null
  totalFlows: number | null
  rttMs: number | null
  loadPercent: number | null
  txBps: number | null
  rxBps: number | null
  bytesTx: number | null
  bytesRx: number | null
  protocolCount: number
}

export interface VpnCoreInfo {
  engine: string
  version: string | null
  installed: boolean
  tlsFallbackEnabled: boolean | null
  isCustomTlsFallback: boolean
  reported: boolean
}

export interface VpnDisplayedLiveConnection {
  key: string
  id: string
  sourceLabel: string | null
  hostPort: string
  host: string
  port: string
  network: string
  connType: string
  rule: string
  chain: string
  chains: string[]
  process: string
  uploadBytes: number
  downloadBytes: number
  start: string | null
}

function finiteNonNeg(val: unknown): number | null {
  if (typeof val !== 'number' || !Number.isFinite(val)) return null
  return Math.max(0, val)
}

function extractProcessBasename(rawPath?: string | null): string {
  const s = (rawPath ?? '').trim()
  if (!s) return ''
  const parts = s.split(/[\\/]/)
  return parts[parts.length - 1] || s
}

function formatHostPort(host: string, port: string): string {
  if (!host) return port || '—'
  if (!port) return host
  // Already has `:port` (non-IPv6 or bracketed IPv6)
  if (host.startsWith('[')) {
    return host.includes(']:') ? host : `${host}:${port}`
  }
  const firstColon = host.indexOf(':')
  const lastColon = host.lastIndexOf(':')
  if (firstColon > 0 && firstColon === lastColon) {
    return host
  }
  if (firstColon >= 0 && firstColon !== lastColon) {
    return `[${host}]:${port}`
  }
  return `${host}:${port}`
}

function normalizeLiveConnection(
  raw: VpnLiveConnection,
  idx: number,
  prefix: string,
  sourceLabel: string | null,
): VpnDisplayedLiveConnection {
  const meta = raw.metadata ?? null
  const host = String(raw.host || meta?.host || raw.dst_ip || raw.destination_ip || meta?.destinationIP || '').trim()
  const rawPort = raw.dst_port ?? raw.destination_port ?? raw.port ?? meta?.destinationPort ?? ''
  const port = rawPort === null || rawPort === undefined ? '' : String(rawPort).trim()
  const hostPort = formatHostPort(host, port)
  const network = String(raw.network || meta?.network || '').trim().toUpperCase()
  const connType = String(raw.type || meta?.type || '').trim()
  const ruleName = String(raw.rule || '').trim()
  const rulePayload = String(raw.rule_payload ?? raw.rulePayload ?? '').trim()
  const rule = ruleName
    ? rulePayload
      ? `${ruleName}(${rulePayload})`
      : ruleName
    : rulePayload || '—'
  const chains = Array.isArray(raw.chains)
    ? raw.chains.map((c) => String(c ?? '').trim()).filter(Boolean)
    : raw.chain && String(raw.chain).trim()
      ? [String(raw.chain).trim()]
      : []
  const chain = chains.length ? chains.join(' → ') : '—'
  const process =
    String(raw.process || meta?.process || '').trim() ||
    extractProcessBasename(raw.process_path || meta?.processPath)
  const uploadBytes =
    finiteNonNeg(raw.upload) ?? finiteNonNeg(raw.bytes_tx) ?? finiteNonNeg(raw.tx_bytes) ?? 0
  const downloadBytes =
    finiteNonNeg(raw.download) ?? finiteNonNeg(raw.bytes_rx) ?? finiteNonNeg(raw.rx_bytes) ?? 0
  const start = String(raw.start || raw.started_at || '').trim() || null
  const id = String(raw.id || `${prefix}:${idx}:${hostPort}`).trim()
  return {
    key: `${prefix}:${id}:${idx}`,
    id,
    sourceLabel,
    hostPort,
    host,
    port,
    network,
    connType,
    rule,
    chain,
    chains,
    process,
    uploadBytes,
    downloadBytes,
    start,
  }
}

function isStructurallyEqual(a: unknown, b: unknown): boolean {
  if (Object.is(a, b)) return true
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  const aIsArr = Array.isArray(a)
  const bIsArr = Array.isArray(b)
  if (aIsArr !== bIsArr) return false
  if (aIsArr) {
    const arrA = a as unknown[]
    const arrB = b as unknown[]
    if (arrA.length !== arrB.length) return false
    for (let i = 0; i < arrA.length; i++) {
      if (!isStructurallyEqual(arrA[i], arrB[i])) return false
    }
    return true
  }
  const objA = a as Record<string, unknown>
  const objB = b as Record<string, unknown>
  const keysA = Object.keys(objA)
  const keysB = Object.keys(objB)
  let definedA = 0
  for (let i = 0; i < keysA.length; i++) {
    const k = keysA[i]
    const va = objA[k]
    if (va === undefined) continue
    definedA += 1
    if (!isStructurallyEqual(va, objB[k])) return false
  }
  let definedB = 0
  for (let i = 0; i < keysB.length; i++) {
    if (objB[keysB[i]] !== undefined) definedB += 1
  }
  return definedA === definedB
}

const EMPTY_NODES: VpnTopologyPayload['exits'] = []
const EMPTY_REGIONS: VpnTopologyPayload['regions'] = []
const EMPTY_GATEWAYS: VpnTopologyPayload['manageable_gateways'] = []
const EMPTY_TRANSIT: VpnTransitPolicyWire[] = []

export const useVpnStore = defineStore('vpn', () => {
  const activeTenantId = ref<string | null>(null)
  const topology = shallowRef<VpnTopologyPayload | null>(null)
  const profile = shallowRef<VpnUserProfileWire | null>(null)

  const adminNodes = shallowRef<VpnAdminNodeView[]>([])
  const adminGrants = shallowRef<VpnAdminMemberGrantView[]>([])
  const transitPolicies = shallowRef<VpnAdminTransitPolicyView[]>([])

  // 2D Matrix, Permission Groups, Subscriptions & Clash Verge External Profiles
  const userMatrix = shallowRef<VpnUserMatrixResponse | null>(null)
  const userMatrixLoaded = ref(false)
  const activeSubscriptionProfileId = ref<string>('auto')
  const customSubscriptions = shallowRef<VpnCustomSubscriptionProfile[]>([])
  const subscriptionProfilesRevision = ref<number>(0)
  const matrixApiSupported = ref(true)
  const adminMatrix = shallowRef<VpnAdminMatrixPayload>({
    lines: [],
    exits: [],
    cells: [],
    revision: 0,
    fabric_status: null,
  })
  const adminGroups = shallowRef<VpnPermissionGroup[]>([])
  const adminSubscriptions = shallowRef<VpnSubscriptionRecord[]>([])
  const adminUsageSummary = shallowRef<VpnUsageSummaryRow[]>([])

  const gatewaysById = shallowRef<Record<string, VpnGatewayStatusResponse>>({})
  const gatewayMutationGen = shallowRef<Record<string, number>>({})
  const gatewayProbesById = ref<Record<string, VpnGatewayProbeAnswer>>({})

  const templates = shallowRef<VpnTemplateSummary[]>([])
  const templatesById = shallowRef<Record<string, VpnTemplatePayload>>({
    [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE,
  })
  const loadingTemplate = ref(false)
  const savingTemplate = ref(false)

  const loadingTopology = ref(false)
  const savingProfile = ref(false)
  const loadingAdmin = ref(false)
  const loadingUserMatrix = ref(false)
  const savingCustomSubscriptions = ref(false)
  const loadingAdminMatrix = ref(false)
  const savingAdminMatrix = ref(false)
  const loadingAdminGroups = ref(false)
  const savingAdminGroupId = ref<string | null>(null)
  const deletingAdminGroupId = ref<string | null>(null)
  const loadingAdminSubscriptions = ref(false)
  const savingAdminSubscriptionUserId = ref<string | null>(null)
  const rotatingSubscriptionUserId = ref<string | null>(null)
  const loadingAdminUsageSummary = ref(false)
  const savingAdminNodeId = ref<string | null>(null)
  const calibratingAdminNodeId = ref<string | null>(null)
  const savingAdminGrantUserId = ref<string | null>(null)
  const resettingGrantUserId = ref<string | null>(null)
  const savingTransit = ref(false)
  const loadingGatewayId = ref<string | null>(null)
  const savingGatewayId = ref<string | null>(null)
  const rollingBackGatewayId = ref<string | null>(null)
  const savingDeviceExitScopeId = ref<string | null>(null)
  const probingGatewayId = ref<string | null>(null)
  const error = ref<string | null>(null)
  const adminGrantDenied = ref(false)

  let tenantEpoch = 0
  let topologySeq = 0
  let adminSeq = 0
  let userMatrixSeq = 0
  let adminMatrixSeq = 0
  let adminGroupsSeq = 0
  let adminSubscriptionsSeq = 0
  let adminUsageSeq = 0
  let templateListSeq = 0
  let templateFetchSeq = 0
  let activeTemplateFetchCount = 0
  const inFlightTemplateFetches = new Map<
    string,
    { seq: number; epoch: number; promise: Promise<VpnTemplatePayload> }
  >()
  const appliedTemplateSeqByKey = new Map<string, number>()
  const inFlightProbesByGateway = new Map<string, number>()
  const gatewayFetchSeqById = new Map<string, number>()

  const isAdmin = computed(() => topology.value?.is_admin === true)
  const canManageAdmin = computed(
    () =>
      isAdmin.value &&
      topology.value?.can_manage_admin !== false &&
      !adminGrantDenied.value,
  )
  const exits = computed<VpnTopologyPayload['exits']>((prev) => {
    const next = topology.value?.exits ?? EMPTY_NODES
    return prev && isStructurallyEqual(prev, next) ? prev : next
  })
  const entries = computed<VpnTopologyPayload['entries']>((prev) => {
    const next = topology.value?.entries ?? EMPTY_NODES
    return prev && isStructurallyEqual(prev, next) ? prev : next
  })
  const regions = computed<VpnTopologyPayload['regions']>((prev) => {
    const next = topology.value?.regions ?? EMPTY_REGIONS
    return prev && isStructurallyEqual(prev, next) ? prev : next
  })
  const clientRegionCode = computed(() => {
    const raw = (topology.value?.client_region_code ?? topology.value?.client_region ?? '').trim().toUpperCase()
    return raw || null
  })
  const manageableGateways = computed<VpnTopologyPayload['manageable_gateways']>((prev) => {
    const next = topology.value?.manageable_gateways ?? EMPTY_GATEWAYS
    return prev && isStructurallyEqual(prev, next) ? prev : next
  })
  const topologyTransitPolicies = computed<VpnTransitPolicyWire[]>((prev) => {
    const next = topology.value?.transit_policies ?? EMPTY_TRANSIT
    return prev && isStructurallyEqual(prev, next) ? prev : next
  })

  const activePaths = computed<VpnDisplayedActivePath[]>((prev) => {
    const out: VpnDisplayedActivePath[] = []
    const topo = topology.value
    const exitNameById = new Map((topo?.exits ?? []).map((e) => [e.node_id, e.name]))

    if (topo?.active_path) {
      const p = topo.active_path
      out.push({
        key: `topo:${p.exit_id}:${p.chain_name ?? ''}:${p.protocol}`,
        sourceLabel: null,
        group: null,
        target: exitNameById.get(p.exit_id) || p.exit_id,
        exit_node_id: p.exit_id,
        entry_node_id: p.entry_id ?? null,
        entry_name: p.entry_name ?? null,
        hop_names: p.hop_names ? [...p.hop_names] : undefined,
        chain_name: p.chain_name ?? null,
        transport: p.protocol,
        rtt_ms: p.rtt_ms ?? null,
        healthy: true,
        traffic_class: p.traffic_class ?? null,
        tx_bps: null,
        rx_bps: null,
        tx_bytes: null,
        rx_bytes: null,
        active_flows: null,
      })
    }

    for (const [idx, p] of (topo?.active_paths ?? []).entries()) {
      out.push({
        key: `topo-list:${idx}:${p.group}:${p.target}`,
        sourceLabel: null,
        group: p.group,
        target: p.target,
        exit_node_id: p.exit_node_id ?? null,
        entry_node_id: p.entry_node_id ?? null,
        entry_name: p.entry_name ?? null,
        hop_names: p.hop_names ? [...p.hop_names] : undefined,
        chain_name: p.chain_name ?? null,
        transport: p.transport,
        rtt_ms: p.rtt_ms ?? null,
        healthy: p.healthy,
        traffic_class: p.traffic_class ?? null,
        tx_bps: p.tx_bps ?? null,
        rx_bps: p.rx_bps ?? null,
        tx_bytes: p.bytes_tx ?? p.tx_bytes ?? null,
        rx_bytes: p.bytes_rx ?? p.rx_bytes ?? null,
        active_flows: p.active_flows ?? null,
      })
    }

    for (const gw of Object.values(gatewaysById.value)) {
      for (const [idx, p] of (gw.active_paths ?? []).entries()) {
        out.push({
          key: `gw:${gw.agent_id}:${idx}:${p.group}:${p.target}`,
          sourceLabel: gw.agent_name,
          group: p.group,
          target: p.target,
          exit_node_id: p.exit_node_id ?? null,
          entry_node_id: p.entry_node_id ?? null,
          entry_name: p.entry_name ?? null,
          hop_names: p.hop_names ? [...p.hop_names] : undefined,
          chain_name: p.chain_name ?? null,
          transport: p.transport,
          rtt_ms: p.rtt_ms ?? null,
          healthy: p.healthy,
          traffic_class: p.traffic_class ?? null,
          tx_bps: p.tx_bps ?? null,
          rx_bps: p.rx_bps ?? null,
          tx_bytes: p.bytes_tx ?? p.tx_bytes ?? null,
          rx_bytes: p.bytes_rx ?? p.rx_bytes ?? null,
          active_flows: p.active_flows ?? null,
        })
      }
    }

    return prev && isStructurallyEqual(prev, out) ? prev : out
  })

  const entryLoads = computed<VpnDisplayedEntryLoad[]>(() => {
    const topo = topology.value
    const zone = clientRegionCode.value
    const byId = new Map<string, VpnDisplayedEntryLoad>()
    const rawNameById = new Map<string, string>()
    const hasExplicitLoadRatio = new Set<string>()

    // Seed from authorized topology entries so UI always renders gracefully even without `entry_loads`.
    for (const entry of topo?.entries ?? []) {
      const region = (entry.region ?? '').trim().toUpperCase() || null
      const displayLabel = (entry.display_name || '').trim() || entry.name
      rawNameById.set(entry.node_id, entry.name)
      byId.set(entry.node_id, {
        node_id: entry.node_id,
        name: displayLabel,
        region,
        protocol: entry.endpoints?.[0]?.protocol ?? null,
        online: entry.online,
        healthy: entry.online,
        sameZone: Boolean(zone && region && region === zone),
        hasLiveTelemetry: false,
        activeFlows: null,
        interactiveFlows: null,
        bulkFlows: null,
        udpFlows: null,
        totalFlows: null,
        rttMs: null,
        loadPercent: null,
        txBps: null,
        rxBps: null,
        bytesTx: null,
        bytesRx: null,
        protocolCount: entry.endpoints?.length ?? 0,
      })
    }

    // Backfill measured RTT from activePaths when live entry_loads don't specify one.
    // Resolve strictly in 3 steps: (1) entry_node_id, (2) canonical name,
    // (3) unambiguous display name so colliding display names never misattribute RTT.
    const entriesList = [...byId.values()]
    for (const p of activePaths.value) {
      if (p.rtt_ms == null || !Number.isFinite(p.rtt_ms)) continue
      let target = p.entry_node_id ? byId.get(p.entry_node_id) : undefined
      if (!target && p.entry_name) {
        target = entriesList.find((e) => rawNameById.get(e.node_id) === p.entry_name)
        if (!target) {
          const displayMatches = entriesList.filter((e) => e.name === p.entry_name)
          if (displayMatches.length === 1) {
            target = displayMatches[0]
          }
        }
      }
      if (target && (target.rttMs === null || p.rtt_ms < target.rttMs)) {
        target.rttMs = p.rtt_ms
      }
    }

    const mergeLoad = (raw: VpnEntryLoadInfo) => {
      // Canonical Rust `LocalVpnEntryLoad` fields first, with defensive legacy aliases.
      const id = (raw.entry_id || raw.entry_node_id || raw.node_id || raw.entry_name || raw.name || '').trim()
      if (!id) return
      const existing = byId.get(id)
      const preferredName = (existing?.name || raw.entry_name || raw.name || id).trim()
      const region = ((raw.zone ?? raw.region ?? existing?.region ?? '').trim().toUpperCase()) || null
      const online = raw.online ?? existing?.online ?? (raw.healthy ?? true)
      const healthy = raw.healthy ?? existing?.healthy ?? online
      const rawRatio = raw.load_ratio
      let loadPercent = existing?.loadPercent ?? null
      if (rawRatio != null && Number.isFinite(rawRatio)) {
        loadPercent = Math.max(0, Math.min(100, Math.round(rawRatio <= 1 ? rawRatio * 100 : rawRatio)))
        hasExplicitLoadRatio.add(id)
      }

      const activeInteractive = finiteNonNeg(raw.active_interactive) ?? finiteNonNeg(raw.interactive_flows)
      const activeBulk = finiteNonNeg(raw.active_bulk) ?? finiteNonNeg(raw.bulk_flows)
      const activeUdp = finiteNonNeg(raw.active_udp) ?? finiteNonNeg(raw.udp_flows)
      const hasPerClassActive =
        activeInteractive !== null || activeBulk !== null || activeUdp !== null

      // CRITICAL: Compute active total strictly from live active per-class counts when present
      // (even when 0!), falling back ONLY to `active_flows` when per-class counts are absent.
      // NEVER treat cumulative `total_flows` as active flows!
      const activeFlows = hasPerClassActive
        ? (activeInteractive ?? 0) + (activeBulk ?? 0) + (activeUdp ?? 0)
        : finiteNonNeg(raw.active_flows) ?? existing?.activeFlows ?? null

      byId.set(id, {
        node_id: id,
        name: preferredName,
        region,
        protocol: (raw.protocol ?? existing?.protocol ?? '').trim() || null,
        online,
        healthy,
        sameZone: Boolean(zone && region && region === zone),
        hasLiveTelemetry: true,
        activeFlows,
        interactiveFlows: activeInteractive ?? existing?.interactiveFlows ?? null,
        bulkFlows: activeBulk ?? existing?.bulkFlows ?? null,
        udpFlows: activeUdp ?? existing?.udpFlows ?? null,
        totalFlows: finiteNonNeg(raw.total_flows) ?? existing?.totalFlows ?? null,
        rttMs: finiteNonNeg(raw.rtt_ms) ?? existing?.rttMs ?? null,
        loadPercent,
        txBps: finiteNonNeg(raw.tx_bps) ?? existing?.txBps ?? null,
        rxBps: finiteNonNeg(raw.rx_bps) ?? existing?.rxBps ?? null,
        bytesTx: finiteNonNeg(raw.bytes_tx) ?? finiteNonNeg(raw.tx_bytes) ?? existing?.bytesTx ?? null,
        bytesRx: finiteNonNeg(raw.bytes_rx) ?? finiteNonNeg(raw.rx_bytes) ?? existing?.bytesRx ?? null,
        protocolCount: existing?.protocolCount ?? (raw.protocol ? 1 : 0),
      })
    }

    for (const item of topo?.entry_loads ?? []) mergeLoad(item)
    for (const gw of Object.values(gatewaysById.value)) {
      for (const item of gw.entry_loads ?? []) mergeLoad(item)
    }

    const list = [...byId.values()]
    const totalActiveFlows = list.reduce(
      (sum, entry) => sum + (entry.activeFlows !== null ? entry.activeFlows : 0),
      0,
    )
    for (const entry of list) {
      if (entry.hasLiveTelemetry && !hasExplicitLoadRatio.has(entry.node_id) && entry.activeFlows !== null) {
        entry.loadPercent =
          totalActiveFlows > 0 ? Math.max(0, Math.min(100, Math.round((entry.activeFlows / totalActiveFlows) * 100))) : 0
      }
    }

    return list.sort((a, b) => {
      if (a.sameZone !== b.sameZone) return a.sameZone ? -1 : 1
      if (a.online !== b.online) return a.online ? -1 : 1
      if (a.rttMs !== null && b.rttMs !== null && a.rttMs !== b.rttMs) return a.rttMs - b.rttMs
      if (a.rttMs !== null) return -1
      if (b.rttMs !== null) return 1
      return a.name.localeCompare(b.name)
    })
  })

  const coreInfo = computed<VpnCoreInfo>(() => {
    const topo = topology.value
    const gateways = Object.values(gatewaysById.value).sort((a, b) => Number(b.online) - Number(a.online))
    const gwWithCore = gateways.find(
      (gw) =>
        Boolean(gw.core_engine) ||
        Boolean(gw.core_version) ||
        typeof gw.core_installed === 'boolean' ||
        typeof gw.tls_fallback_enabled === 'boolean',
    )

    const rawEngine = (topo?.core_engine ?? gwWithCore?.core_engine ?? '').trim()
    const rawVersion = (topo?.core_version ?? gwWithCore?.core_version ?? '').trim()
    const rawInstalled =
      typeof topo?.core_installed === 'boolean'
        ? topo.core_installed
        : typeof gwWithCore?.core_installed === 'boolean'
          ? gwWithCore.core_installed
          : null
    const rawTlsFallback =
      typeof topo?.tls_fallback_enabled === 'boolean'
        ? topo.tls_fallback_enabled
        : typeof gwWithCore?.tls_fallback_enabled === 'boolean'
          ? gwWithCore.tls_fallback_enabled
          : null

    const reported = Boolean(rawEngine || rawVersion || rawInstalled !== null || rawTlsFallback !== null)
    const engine = rawEngine || 'mihomo'
    const version = rawVersion || null
    const installed = rawInstalled !== null ? rawInstalled : Boolean(version || rawEngine || !reported)
    const engineLower = engine.toLowerCase()
    const versionLower = (version ?? '').toLowerCase()
    const isCustomTlsFallback =
      rawTlsFallback === false
        ? false
        : rawTlsFallback === true ||
          engineLower.includes('mihomo') ||
          engineLower.includes('tls-fallback') ||
          engineLower.includes('tls_fallback') ||
          versionLower.includes('tls-fallback') ||
          versionLower.includes('itachi')

    return {
      engine,
      version,
      installed,
      tlsFallbackEnabled: rawTlsFallback,
      isCustomTlsFallback,
      reported,
    }
  })

  const liveConnectionsCount = computed<number>(() => {
    let total = topology.value?.live_connections?.length ?? 0
    for (const gw of Object.values(gatewaysById.value)) {
      total += gw.live_connections?.length ?? 0
    }
    return total
  })

  const liveConnections = computed<VpnDisplayedLiveConnection[]>((prev) => {
    const out: VpnDisplayedLiveConnection[] = []
    const topo = topology.value
    for (const [idx, conn] of (topo?.live_connections ?? []).entries()) {
      out.push(normalizeLiveConnection(conn, idx, 'topo', null))
    }
    for (const gw of Object.values(gatewaysById.value)) {
      for (const [idx, conn] of (gw.live_connections ?? []).entries()) {
        out.push(normalizeLiveConnection(conn, idx, `gw:${gw.agent_id}`, gw.agent_name))
      }
    }
    return prev && isStructurallyEqual(prev, out) ? prev : out
  })

  const userAssignedCells = computed<VpnCell[]>(() =>
    (userMatrix.value?.cells ?? []).filter((c) => c && c.enabled !== false),
  )

  const userLimits = computed<VpnAccountLimitsView | null>(
    () => userMatrix.value?.limits ?? null,
  )

  function normalizeAdminSubscriptionRecord(
    raw: Partial<VpnSubscriptionRecord> & {
      urls?: VpnSubscriptionUrls | null
      limits?: VpnAccountLimitsView | null
    },
  ): VpnSubscriptionRecord {
    const normalizedUrls = normalizeSubscriptionUrls(raw.urls ?? raw.sub_urls)
    const lim = raw.limits ?? null
    return {
      user_id: String(raw.user_id ?? ''),
      id: raw.id,
      label: raw.label ?? null,
      username: raw.username ?? null,
      display_name: raw.display_name ?? raw.label ?? null,
      email: raw.email ?? null,
      group_ids: Array.isArray(raw.group_ids) ? [...raw.group_ids] : [],
      suspended: Boolean(lim?.suspended ?? raw.suspended),
      allow_direct_exit: Boolean(raw.allow_direct_exit),
      expires_at_ms: lim?.expires_at_ms ?? raw.expires_at_ms ?? null,
      traffic_quota_bytes: lim?.traffic_quota_bytes ?? raw.traffic_quota_bytes ?? null,
      traffic_used_bytes: lim?.traffic_used_bytes ?? raw.traffic_used_bytes ?? 0,
      traffic_reset_day: lim?.traffic_reset_day ?? raw.traffic_reset_day ?? 1,
      next_reset_at_ms: lim?.next_reset_at_ms ?? raw.next_reset_at_ms ?? null,
      speed_limit_mbps: lim?.speed_limit_mbps ?? raw.speed_limit_mbps ?? null,
      device_limit: lim?.device_limit ?? raw.device_limit ?? null,
      max_concurrent_flows:
        raw.configured_max_concurrent_flows !== undefined
          ? raw.configured_max_concurrent_flows
          : raw.max_concurrent_flows !== undefined
            ? raw.max_concurrent_flows
            : (lim?.max_concurrent_flows ?? null),
      configured_max_concurrent_flows:
        raw.configured_max_concurrent_flows !== undefined
          ? raw.configured_max_concurrent_flows
          : undefined,
      active_devices: lim?.active_devices ?? raw.active_devices ?? 0,
      sub_token_rev: raw.sub_token_rev ?? raw.revision ?? null,
      revision: raw.revision ?? raw.sub_token_rev ?? null,
      urls: normalizedUrls,
      sub_urls: normalizedUrls,
      limits: lim,
      updated_at_ms: raw.updated_at_ms ?? null,
    }
  }

  const userSubscription = computed<VpnSubscriptionRecord | null>(() => {
    const matrix = userMatrix.value
    const direct = matrix?.subscription
    const limits = matrix?.limits ?? null
    const topo = topology.value
    if (direct && typeof direct === 'object') {
      const normalizedUrls = normalizeSubscriptionUrls(
        (direct as { urls?: VpnSubscriptionUrls | null }).urls ??
          (direct as { sub_urls?: VpnSubscriptionUrls | null }).sub_urls,
      )
      return {
        user_id: direct.user_id || matrix?.user_id || topo?.user_id || '',
        id: direct.id,
        label: direct.label ?? null,
        username: direct.username ?? null,
        display_name: direct.display_name ?? direct.label ?? null,
        email: direct.email ?? null,
        group_ids: Array.isArray(direct.group_ids) ? [...direct.group_ids] : [],
        suspended: Boolean(limits?.suspended ?? direct.suspended ?? topo?.usage?.suspended),
        expires_at_ms:
          limits?.expires_at_ms ?? direct.expires_at_ms ?? topo?.usage?.expires_at_ms ?? null,
        traffic_quota_bytes:
          limits?.traffic_quota_bytes ??
          direct.traffic_quota_bytes ??
          topo?.usage?.traffic_quota_bytes ??
          null,
        traffic_used_bytes:
          limits?.traffic_used_bytes ??
          direct.traffic_used_bytes ??
          topo?.usage?.traffic_used_bytes ??
          0,
        traffic_reset_day:
          limits?.traffic_reset_day ??
          direct.traffic_reset_day ??
          topo?.usage?.traffic_reset_day ??
          1,
        next_reset_at_ms:
          limits?.next_reset_at_ms ??
          direct.next_reset_at_ms ??
          topo?.usage?.next_reset_at_ms ??
          null,
        speed_limit_mbps:
          limits?.speed_limit_mbps ??
          direct.speed_limit_mbps ??
          topo?.usage?.speed_limit_mbps ??
          null,
        device_limit:
          limits?.device_limit ?? direct.device_limit ?? topo?.usage?.device_limit ?? null,
        active_devices:
          limits?.active_devices ?? direct.active_devices ?? topo?.usage?.active_devices ?? 0,
        sub_token_rev: direct.sub_token_rev ?? direct.revision ?? topo?.credential_rev ?? null,
        revision: direct.revision ?? direct.sub_token_rev ?? null,
        urls: normalizedUrls,
        sub_urls: normalizedUrls,
        limits,
        updated_at_ms: direct.updated_at_ms ?? null,
      }
    }
    if (limits) {
      const emptyUrls = normalizeSubscriptionUrls(null)
      return {
        user_id: matrix?.user_id || topo?.user_id || '',
        group_ids: [],
        suspended: Boolean(limits.suspended),
        expires_at_ms: limits.expires_at_ms ?? null,
        traffic_quota_bytes: limits.traffic_quota_bytes ?? null,
        traffic_used_bytes: limits.traffic_used_bytes ?? 0,
        traffic_reset_day: limits.traffic_reset_day ?? 1,
        next_reset_at_ms: limits.next_reset_at_ms ?? null,
        speed_limit_mbps: limits.speed_limit_mbps ?? null,
        device_limit: limits.device_limit ?? null,
        active_devices: limits.active_devices ?? 0,
        sub_token_rev: topo?.credential_rev ?? null,
        urls: emptyUrls,
        sub_urls: emptyUrls,
        limits,
        updated_at_ms: null,
      }
    }
    if (!topo) return null
    const usage = topo.usage
    const emptyUrls = normalizeSubscriptionUrls(null)
    return {
      user_id: topo.user_id,
      group_ids: [],
      suspended: Boolean(usage?.suspended),
      expires_at_ms: usage?.expires_at_ms ?? (topo.expires_at_ms || null),
      traffic_quota_bytes: usage?.traffic_quota_bytes ?? null,
      traffic_used_bytes: usage?.traffic_used_bytes ?? 0,
      traffic_reset_day: usage?.traffic_reset_day ?? 1,
      next_reset_at_ms: usage?.next_reset_at_ms ?? null,
      speed_limit_mbps: usage?.speed_limit_mbps ?? null,
      device_limit: usage?.device_limit ?? null,
      active_devices: usage?.active_devices ?? 0,
      sub_token_rev: topo.credential_rev ?? null,
      urls: emptyUrls,
      sub_urls: emptyUrls,
      limits: null,
      updated_at_ms: null,
    }
  })

  function isUnsupportedEndpointError(err: unknown): boolean {
    const status = (err as { status?: number } | null)?.status
    return status === 404 || status === 405 || status === 501
  }

  function isManagementGrantError(err: unknown): boolean {
    const status = (err as { status?: number } | null)?.status
    if (status !== 403) return false
    const msg = (err instanceof Error ? err.message : String(err ?? '')).toLowerCase()
    return (
      msg.includes('management grant') ||
      msg.includes('paired browser') ||
      msg.includes('approved device')
    )
  }

  function clearAdminState() {
    adminSeq += 1
    adminMatrixSeq += 1
    adminGroupsSeq += 1
    adminSubscriptionsSeq += 1
    adminUsageSeq += 1
    adminNodes.value = []
    adminGrants.value = []
    transitPolicies.value = []
    adminMatrix.value = { lines: [], exits: [], cells: [], revision: 0, fabric_status: null }
    adminGroups.value = []
    adminSubscriptions.value = []
    adminUsageSummary.value = []
    loadingAdmin.value = false
    loadingAdminMatrix.value = false
    savingAdminMatrix.value = false
    loadingAdminGroups.value = false
    savingAdminGroupId.value = null
    deletingAdminGroupId.value = null
    loadingAdminSubscriptions.value = false
    savingAdminSubscriptionUserId.value = null
    rotatingSubscriptionUserId.value = null
    loadingAdminUsageSummary.value = false
    savingAdminNodeId.value = null
    calibratingAdminNodeId.value = null
    savingAdminGrantUserId.value = null
    resettingGrantUserId.value = null
    savingTransit.value = false
  }

  function reset() {
    tenantEpoch += 1
    topologySeq += 1
    adminSeq += 1
    userMatrixSeq += 1
    adminMatrixSeq += 1
    adminGroupsSeq += 1
    adminSubscriptionsSeq += 1
    adminUsageSeq += 1
    templateListSeq += 1
    activeTemplateFetchCount = 0
    inFlightTemplateFetches.clear()
    appliedTemplateSeqByKey.clear()
    inFlightProbesByGateway.clear()
    gatewayFetchSeqById.clear()
    activeTenantId.value = null
    topology.value = null
    profile.value = null
    userMatrix.value = null
    userMatrixLoaded.value = false
    activeSubscriptionProfileId.value = 'auto'
    customSubscriptions.value = []
    subscriptionProfilesRevision.value = 0
    matrixApiSupported.value = true
    adminNodes.value = []
    adminGrants.value = []
    transitPolicies.value = []
    adminMatrix.value = { lines: [], exits: [], cells: [], revision: 0, fabric_status: null }
    adminGroups.value = []
    adminSubscriptions.value = []
    adminUsageSummary.value = []
    gatewaysById.value = {}
    gatewayMutationGen.value = {}
    gatewayProbesById.value = {}
    templates.value = []
    templatesById.value = {
      [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE,
    }
    loadingTemplate.value = false
    savingTemplate.value = false
    savingProfile.value = false
    loadingUserMatrix.value = false
    savingCustomSubscriptions.value = false
    loadingAdminMatrix.value = false
    savingAdminMatrix.value = false
    loadingAdminGroups.value = false
    savingAdminGroupId.value = null
    deletingAdminGroupId.value = null
    loadingAdminSubscriptions.value = false
    savingAdminSubscriptionUserId.value = null
    rotatingSubscriptionUserId.value = null
    loadingAdminUsageSummary.value = false
    savingAdminNodeId.value = null
    calibratingAdminNodeId.value = null
    savingAdminGrantUserId.value = null
    resettingGrantUserId.value = null
    savingTransit.value = false
    loadingGatewayId.value = null
    savingGatewayId.value = null
    rollingBackGatewayId.value = null
    savingDeviceExitScopeId.value = null
    probingGatewayId.value = null
    error.value = null
    adminGrantDenied.value = false
    loadingTopology.value = false
    loadingAdmin.value = false
  }

  function ensureTenantScope(tenantId: string) {
    if (activeTenantId.value !== tenantId) {
      reset()
      activeTenantId.value = tenantId
    }
  }

  /**
   * Bind an uninitialized store to `tenantId`, but NEVER reactivate or overwrite
   * a different tenant that is already active.
   */
  function adoptTenantIfUnset(tenantId: string) {
    if (activeTenantId.value === null) {
      activeTenantId.value = tenantId
    }
  }

  function isActiveTenantEpoch(tenantId: string, epoch: number): boolean {
    return tenantEpoch === epoch && activeTenantId.value === tenantId
  }

  async function fetchTopology(tenantId: string): Promise<VpnTopologyPayload | null> {
    ensureTenantScope(tenantId)
    const epoch = tenantEpoch
    const seq = ++topologySeq
    loadingTopology.value = true
    error.value = null
    try {
      const payload = await vpnApi.getTopology(tenantId)
      if (seq !== topologySeq || !isActiveTenantEpoch(tenantId, epoch)) return null
      if (!isStructurallyEqual(topology.value, payload)) {
        topology.value = payload
      }
      const nextProfile = payload.profile ?? null
      if (!isStructurallyEqual(profile.value, nextProfile)) {
        profile.value = nextProfile
      }
      if (!payload.is_admin) {
        adminGrantDenied.value = false
        clearAdminState()
      } else if (payload.can_manage_admin === true) {
        adminGrantDenied.value = false
      } else if (payload.can_manage_admin === false) {
        adminGrantDenied.value = true
        clearAdminState()
      }
      if (Array.isArray(payload.available_templates) && payload.available_templates.length > 0) {
        if (!isStructurallyEqual(templates.value, payload.available_templates)) {
          templates.value = payload.available_templates
        }
      }
      const wantedId = normalizeTemplatePreset(
        payload.template_id || payload.profile?.template_preset || DEFAULT_TEMPLATE_PRESET,
      )
      const wantedSha = (payload.template_sha256 ?? '').trim()
      if (wantedId !== NONE_TEMPLATE_PRESET && wantedSha) {
        const cached = templatesById.value[wantedId]
        if (!cached || cached.sha256 !== wantedSha) {
          void fetchTemplate(tenantId, wantedId, { force: true }).catch(() => {})
        }
      }
      return payload
    } catch (err) {
      if (seq !== topologySeq || !isActiveTenantEpoch(tenantId, epoch)) return null
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (seq === topologySeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingTopology.value = false
      }
    }
  }

  async function fetchTemplates(tenantId: string): Promise<VpnTemplateSummary[]> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    const seq = ++templateListSeq
    try {
      const res = await vpnApi.listTemplates(tenantId)
      const list = res.templates ?? []
      if (isActive && seq === templateListSeq && isActiveTenantEpoch(tenantId, epoch)) {
        templates.value = list
      }
      return list
    } catch (err) {
      if (isActive && seq === templateListSeq && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    }
  }

  async function fetchTemplate(
    tenantId: string,
    templateId: string,
    opts: { force?: boolean } = {},
  ): Promise<VpnTemplatePayload> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    const normId = normalizeTemplatePreset(templateId)
    if (normId === NONE_TEMPLATE_PRESET && !opts.force) {
      return BUILTIN_NONE_TEMPLATE
    }
    const key = `${tenantId}:${normId}`
    if (!opts.force) {
      if (isActive && templatesById.value[normId]) {
        return templatesById.value[normId]
      }
      const existing = inFlightTemplateFetches.get(key)
      if (existing) {
        return existing.promise
      }
    }

    const seq = ++templateFetchSeq
    if (isActive) {
      activeTemplateFetchCount += 1
      loadingTemplate.value = true
      error.value = null
    }

    const promise = (async () => {
      try {
        const tpl = await vpnApi.getTemplate(tenantId, normId)
        if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
          const prevNormSeq = appliedTemplateSeqByKey.get(key) ?? 0
          const idKey = `${tenantId}:${tpl.id}`
          const prevIdSeq = appliedTemplateSeqByKey.get(idKey) ?? 0
          if (seq >= prevNormSeq && seq >= prevIdSeq) {
            appliedTemplateSeqByKey.set(key, seq)
            appliedTemplateSeqByKey.set(idKey, seq)
            templatesById.value = { ...templatesById.value, [normId]: tpl, [tpl.id]: tpl }
          }
        }
        return tpl
      } catch (err) {
        if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
          error.value = err instanceof Error ? err.message : String(err)
        }
        throw err
      } finally {
        const cur = inFlightTemplateFetches.get(key)
        if (cur && cur.seq === seq) {
          inFlightTemplateFetches.delete(key)
        }
        if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
          activeTemplateFetchCount = Math.max(0, activeTemplateFetchCount - 1)
          loadingTemplate.value = activeTemplateFetchCount > 0
        }
      }
    })()

    inFlightTemplateFetches.set(key, { seq, epoch, promise })
    return promise
  }

  async function saveAdminTemplate(
    tenantId: string,
    templateId: string,
    req: PutAdminVpnTemplateRequest,
  ): Promise<VpnTemplatePayload> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    const normId = normalizeTemplatePreset(templateId)
    if (isActive) {
      savingTemplate.value = true
      error.value = null
    }
    try {
      const saved = await vpnApi.putAdminTemplate(tenantId, normId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const appliedSeq = ++templateFetchSeq
        const normKey = `${tenantId}:${normId}`
        const savedKey = `${tenantId}:${saved.id}`
        appliedTemplateSeqByKey.set(normKey, appliedSeq)
        appliedTemplateSeqByKey.set(savedKey, appliedSeq)
        inFlightTemplateFetches.delete(normKey)
        inFlightTemplateFetches.delete(savedKey)
        templatesById.value = { ...templatesById.value, [normId]: saved, [saved.id]: saved }
        await fetchTemplates(tenantId).catch(() => {})
      }
      return saved
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        if (isManagementGrantError(err)) {
          adminGrantDenied.value = true
          clearAdminState()
          throw err
        }
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        savingTemplate.value = false
      }
    }
  }

  async function saveProfile(
    tenantId: string,
    req: PutVpnProfileRequest,
  ): Promise<VpnUserProfileWire> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingProfile.value = true
      error.value = null
    }
    try {
      const saved = await vpnApi.putProfile(tenantId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        profile.value = saved
        if (topology.value) {
          topology.value = { ...topology.value, profile: saved }
        }
      }
      return saved
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        savingProfile.value = false
      }
    }
  }

  async function fetchAdminData(
    tenantId: string,
    opts: { allowLegacyRecheck?: boolean } = {},
  ): Promise<void> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    if (!isActiveTenantEpoch(tenantId, epoch)) return
    const legacyRecheck =
      Boolean(opts.allowLegacyRecheck) &&
      isAdmin.value &&
      topology.value?.can_manage_admin === undefined
    if (!isAdmin.value || (!canManageAdmin.value && !legacyRecheck)) {
      clearAdminState()
      return
    }
    const seq = ++adminSeq
    loadingAdmin.value = true
    error.value = null
    try {
      const [nodesRes, grantsRes, transitRes] = await Promise.all([
        vpnApi.listAdminNodes(tenantId),
        vpnApi.listAdminGrants(tenantId),
        vpnApi.listTransitPolicies(tenantId),
      ])
      if (
        seq !== adminSeq ||
        !isActiveTenantEpoch(tenantId, epoch) ||
        !isAdmin.value ||
        topology.value?.can_manage_admin === false
      ) {
        if ((!isAdmin.value || topology.value?.can_manage_admin === false) && isActiveTenantEpoch(tenantId, epoch)) {
          clearAdminState()
        }
        return
      }
      // Unlock the gate ONLY after admin calls succeed (a network error or 500 keeps it closed).
      adminGrantDenied.value = false
      adminNodes.value = nodesRes.nodes ?? []
      adminGrants.value = grantsRes.members ?? []
      transitPolicies.value = transitRes.policies ?? []
    } catch (err) {
      if (seq !== adminSeq || !isActiveTenantEpoch(tenantId, epoch) || !isAdmin.value) return
      if (isManagementGrantError(err)) {
        adminGrantDenied.value = true
        clearAdminState()
        return
      }
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (seq === adminSeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingAdmin.value = false
      }
    }
  }

  async function saveAdminNode(
    tenantId: string,
    nodeId: string,
    req: UpdateAdminVpnNodeRequest,
  ): Promise<VpnAdminNodeView> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingAdminNodeId.value = nodeId
      error.value = null
    }
    try {
      const updated = await vpnApi.updateAdminNode(tenantId, nodeId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const idx = adminNodes.value.findIndex((n) => n.node_id === nodeId)
        const next = [...adminNodes.value]
        if (idx >= 0) {
          next[idx] = updated
        } else {
          next.push(updated)
        }
        adminNodes.value = next
        await fetchTopology(tenantId).catch(() => {})
      }
      return updated
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && savingAdminNodeId.value === nodeId) {
        savingAdminNodeId.value = null
      }
    }
  }

  async function calibrateNodeQuota(
    tenantId: string,
    nodeId: string,
    payload: CalibrateVpnNodeQuotaRequest,
  ): Promise<VpnAdminNodeView> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      calibratingAdminNodeId.value = nodeId
      error.value = null
    }
    try {
      const updated = await vpnApi.calibrateNodeQuota(tenantId, nodeId, payload)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        if (updated?.node_id) {
          const idx = adminNodes.value.findIndex((n) => n.node_id === nodeId)
          const next = [...adminNodes.value]
          if (idx >= 0) {
            next[idx] = updated
          } else {
            next.push(updated)
          }
          adminNodes.value = next
        }
        const seq = ++adminSeq
        await Promise.all([
          vpnApi
            .listAdminNodes(tenantId)
            .then((res) => {
              if (
                seq === adminSeq &&
                isActiveTenantEpoch(tenantId, epoch) &&
                (topology.value === null || isAdmin.value) &&
                Array.isArray(res?.nodes)
              ) {
                adminNodes.value = res.nodes
              }
            })
            .catch(() => {}),
          fetchTopology(tenantId).catch(() => {}),
        ])
      }
      return updated
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && calibratingAdminNodeId.value === nodeId) {
        calibratingAdminNodeId.value = null
      }
    }
  }

  async function saveAdminGrant(
    tenantId: string,
    userId: string,
    req: UpdateAdminVpnGrantRequest,
  ): Promise<VpnAdminMemberGrantView> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingAdminGrantUserId.value = userId
      error.value = null
    }
    try {
      const updated = await vpnApi.updateAdminGrant(tenantId, userId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const idx = adminGrants.value.findIndex((m) => m.user_id === userId)
        const next = [...adminGrants.value]
        if (idx >= 0) {
          next[idx] = updated
        } else {
          next.push(updated)
        }
        adminGrants.value = next
        await fetchTopology(tenantId).catch(() => {})
      }
      return updated
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && savingAdminGrantUserId.value === userId) {
        savingAdminGrantUserId.value = null
      }
    }
  }

  async function resetAdminGrantTraffic(
    tenantId: string,
    userId: string,
  ): Promise<VpnAdminMemberGrantView> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      resettingGrantUserId.value = userId
      error.value = null
    }
    try {
      const updated = await vpnApi.resetAdminGrantTraffic(tenantId, userId)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const idx = adminGrants.value.findIndex((m) => m.user_id === userId)
        const next = [...adminGrants.value]
        if (idx >= 0) {
          next[idx] = updated
        } else {
          next.push(updated)
        }
        adminGrants.value = next
        await fetchTopology(tenantId).catch(() => {})
      }
      return updated
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && resettingGrantUserId.value === userId) {
        resettingGrantUserId.value = null
      }
    }
  }

  async function upsertTransitPolicy(
    tenantId: string,
    req: UpsertTransitPolicyRequest,
  ): Promise<VpnAdminTransitPolicyView[]> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingTransit.value = true
      error.value = null
    }
    try {
      const res = await vpnApi.upsertTransitPolicy(tenantId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        transitPolicies.value = res.policies ?? []
        await fetchTopology(tenantId).catch(() => {})
      }
      return res.policies ?? []
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        savingTransit.value = false
      }
    }
  }

  function bumpGatewayMutationGen(agentId: string): number {
    const next = (gatewayMutationGen.value[agentId] ?? 0) + 1
    gatewayMutationGen.value = { ...gatewayMutationGen.value, [agentId]: next }
    return next
  }

  function syncGatewaySummary(gw: VpnGatewayStatusResponse) {
    if (!topology.value) return
    const list = topology.value.manageable_gateways
    const idx = list.findIndex((item) => item.agent_id === gw.agent_id)
    if (idx < 0) return
    const item = list[idx]
    const nextItem = {
      ...item,
      online: gw.online,
      enabled: gw.enabled,
      gateway_mode: gw.gateway_mode,
      desired_rev: gw.desired_rev,
      applied_rev: gw.applied_rev,
      apply_state: gw.apply_state,
      firewall_backend: gw.live_caps?.firewall_backend ?? item.firewall_backend,
      gateway_modes: gw.live_caps?.gateway_modes ?? item.gateway_modes,
      allowed_exit_node_ids: Array.isArray(gw.allowed_exit_node_ids)
        ? [...gw.allowed_exit_node_ids]
        : item.allowed_exit_node_ids,
      grant_exit_node_ids: Array.isArray(gw.grant_exit_node_ids)
        ? [...gw.grant_exit_node_ids]
        : item.grant_exit_node_ids,
    }
    if (isStructurallyEqual(item, nextItem)) return
    const nextList = [...list]
    nextList[idx] = nextItem
    topology.value = { ...topology.value, manageable_gateways: nextList }
  }

  async function fetchGateway(
    tenantId: string,
    agentId: string,
  ): Promise<VpnGatewayStatusResponse> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    const startGen = gatewayMutationGen.value[agentId] ?? 0
    const fetchSeq = (gatewayFetchSeqById.get(agentId) ?? 0) + 1
    gatewayFetchSeqById.set(agentId, fetchSeq)
    if (isActive) {
      loadingGatewayId.value = agentId
      error.value = null
    }
    try {
      const gw = await vpnApi.getGateway(tenantId, agentId)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        // P2 #12 + Web #11: Discard stale GET responses if a newer GET or any
        // mutation occurred for this device after this GET started!
        if (
          (gatewayMutationGen.value[agentId] ?? 0) !== startGen ||
          gatewayFetchSeqById.get(agentId) !== fetchSeq
        ) {
          return gatewaysById.value[agentId] ?? gw
        }
        if (!isStructurallyEqual(gatewaysById.value[agentId], gw)) {
          gatewaysById.value = { ...gatewaysById.value, [agentId]: gw }
        }
        syncGatewaySummary(gw)
      }
      return gw
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && loadingGatewayId.value === agentId) {
        loadingGatewayId.value = null
      }
    }
  }

  async function saveGatewayConfig(
    tenantId: string,
    agentId: string,
    req: PutVpnGatewayConfigRequest,
  ): Promise<VpnGatewayStatusResponse> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      bumpGatewayMutationGen(agentId)
      savingGatewayId.value = agentId
      error.value = null
    }
    try {
      const gw = await vpnApi.putGatewayConfig(tenantId, agentId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        bumpGatewayMutationGen(agentId)
        gatewaysById.value = { ...gatewaysById.value, [agentId]: gw }
        syncGatewaySummary(gw)
      }
      return gw
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && savingGatewayId.value === agentId) {
        savingGatewayId.value = null
      }
    }
  }

  async function saveDeviceExitScope(
    tenantId: string,
    agentId: string,
    allowedExitNodeIds: string[],
  ): Promise<VpnGatewayStatusResponse> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      bumpGatewayMutationGen(agentId)
      savingDeviceExitScopeId.value = agentId
      error.value = null
    }
    try {
      const cleaned: string[] = []
      for (const raw of allowedExitNodeIds) {
        const trimmed = String(raw ?? '').trim()
        if (trimmed && !cleaned.includes(trimmed)) {
          cleaned.push(trimmed)
        }
      }
      const gw = await vpnApi.putDeviceExitScope(tenantId, agentId, cleaned)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        bumpGatewayMutationGen(agentId)
        const normalizedGw: VpnGatewayStatusResponse = {
          ...gw,
          allowed_exit_node_ids: Array.isArray(gw.allowed_exit_node_ids)
            ? [...gw.allowed_exit_node_ids]
            : cleaned,
        }
        gatewaysById.value = { ...gatewaysById.value, [agentId]: normalizedGw }
        syncGatewaySummary(normalizedGw)
      }
      return gw
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (
        isActive &&
        isActiveTenantEpoch(tenantId, epoch) &&
        savingDeviceExitScopeId.value === agentId
      ) {
        savingDeviceExitScopeId.value = null
      }
    }
  }

  async function probeGateway(
    tenantId: string,
    agentId: string,
    req: ProbeVpnGatewayRequest = {},
  ): Promise<VpnGatewayProbeAnswer> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      inFlightProbesByGateway.set(agentId, (inFlightProbesByGateway.get(agentId) ?? 0) + 1)
      probingGatewayId.value = agentId
      error.value = null
    }
    try {
      const answer = await vpnApi.probeGateway(tenantId, agentId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && answer) {
        const existing = gatewayProbesById.value[agentId]
        const incoming = Array.isArray(answer.results) ? answer.results : []
        const mergedByTarget = new Map<string, VpnGatewayProbeItem>()
        for (const prev of existing?.results ?? []) {
          if (prev?.target_id) {
            mergedByTarget.set(prev.target_id, prev)
          }
        }
        for (const item of incoming) {
          if (item?.target_id) {
            mergedByTarget.set(item.target_id, item)
          }
        }
        const mergedAnswer: VpnGatewayProbeAnswer = markRaw({
          request_id: answer.request_id ?? existing?.request_id ?? '',
          results: [...mergedByTarget.values()],
          error: answer.error ?? null,
        })
        if (!isStructurallyEqual(existing, mergedAnswer)) {
          gatewayProbesById.value = { ...gatewayProbesById.value, [agentId]: mergedAnswer }
        }
      }
      return answer
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const nextCount = Math.max(0, (inFlightProbesByGateway.get(agentId) ?? 1) - 1)
        if (nextCount > 0) {
          inFlightProbesByGateway.set(agentId, nextCount)
        } else {
          inFlightProbesByGateway.delete(agentId)
          if (probingGatewayId.value === agentId) {
            const otherActive = inFlightProbesByGateway.keys().next().value
            probingGatewayId.value = otherActive ?? null
          }
        }
      }
    }
  }

  async function rollbackGatewayLkg(
    tenantId: string,
    agentId: string,
  ): Promise<VpnGatewayStatusResponse> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      bumpGatewayMutationGen(agentId)
      rollingBackGatewayId.value = agentId
      error.value = null
    }
    try {
      const gw = await vpnApi.rollbackGatewayLkg(tenantId, agentId)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        bumpGatewayMutationGen(agentId)
        gatewaysById.value = { ...gatewaysById.value, [agentId]: gw }
        syncGatewaySummary(gw)
      }
      return gw
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && rollingBackGatewayId.value === agentId) {
        rollingBackGatewayId.value = null
      }
    }
  }

  async function fetchUserMatrix(
    tenantId: string,
    opts: { silentUnsupported?: boolean } = {},
  ): Promise<VpnUserMatrixResponse | null> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    const seq = ++userMatrixSeq
    if (isActive) {
      loadingUserMatrix.value = true
      if (!opts.silentUnsupported) {
        error.value = null
      }
    }
    try {
      const res = await vpnApi.getUserMatrix(tenantId)
      if (!isActive || seq !== userMatrixSeq || !isActiveTenantEpoch(tenantId, epoch)) return null
      if (
        !res ||
        typeof res !== 'object' ||
        (!Array.isArray(res.cells) && !res.subscription && !res.profiles)
      ) {
        return null
      }
      matrixApiSupported.value = true
      userMatrixLoaded.value = true
      const profiles = res.profiles
      const activeSubId =
        (profiles?.active_subscription_id ?? 'auto').trim() || 'auto'
      const customList = Array.isArray(profiles?.custom_subscriptions)
        ? profiles.custom_subscriptions.map((p) => ({ ...p }))
        : []
      const profilesRev =
        typeof profiles?.revision === 'number' && Number.isFinite(profiles.revision)
          ? profiles.revision
          : 0
      const subRaw = res.subscription
      const normalizedSub = subRaw
        ? {
            ...subRaw,
            urls: normalizeSubscriptionUrls(
              (subRaw as { urls?: VpnSubscriptionUrls | null }).urls ??
                (subRaw as { sub_urls?: VpnSubscriptionUrls | null }).sub_urls,
            ),
            sub_urls: normalizeSubscriptionUrls(
              (subRaw as { urls?: VpnSubscriptionUrls | null }).urls ??
                (subRaw as { sub_urls?: VpnSubscriptionUrls | null }).sub_urls,
            ),
          }
        : null
      const normalized: VpnUserMatrixResponse = {
        tenant_id: res.tenant_id,
        user_id: res.user_id,
        lines: Array.isArray(res.lines) ? res.lines : [],
        exits: Array.isArray(res.exits) ? res.exits : [],
        cells: Array.isArray(res.cells) ? res.cells : [],
        subscription: normalizedSub,
        limits: res.limits ?? null,
        profiles: {
          active_subscription_id: activeSubId,
          auto_subscription_url: profiles?.auto_subscription_url ?? null,
          custom_subscriptions: customList,
          revision: profilesRev,
        },
        revision: res.revision ?? 0,
        synced_at_ms: res.synced_at_ms ?? Date.now(),
      }
      userMatrix.value = normalized
      activeSubscriptionProfileId.value = activeSubId
      customSubscriptions.value = [...customList]
      subscriptionProfilesRevision.value = profilesRev
      return normalized
    } catch (err) {
      if (!isActive || seq !== userMatrixSeq || !isActiveTenantEpoch(tenantId, epoch)) return null
      if (isUnsupportedEndpointError(err)) {
        matrixApiSupported.value = false
        if (opts.silentUnsupported) return null
      }
      if (!opts.silentUnsupported) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && seq === userMatrixSeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingUserMatrix.value = false
      }
    }
  }

  async function saveCustomSubscriptions(
    tenantId: string,
    req: SaveCustomSubscriptionsRequest,
  ): Promise<SaveCustomSubscriptionsResponse> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingCustomSubscriptions.value = true
      error.value = null
    }
    try {
      const wireBody: SaveCustomSubscriptionsRequest = {
        active_subscription_id: req.active_subscription_id,
        custom_subscriptions: req.custom_subscriptions,
        ...(req.expected_revision != null ? { expected_revision: req.expected_revision } : {}),
      }
      const saved = await vpnApi.saveCustomSubscriptions(tenantId, wireBody)
      const nextActive =
        (saved?.active_subscription_id || req.active_subscription_id || 'auto').trim() || 'auto'
      const nextProfiles = Array.isArray(saved?.custom_subscriptions)
        ? saved.custom_subscriptions.map((p) => ({ ...p }))
        : [...req.custom_subscriptions]
      const nextRev =
        typeof saved?.revision === 'number' && Number.isFinite(saved.revision)
          ? saved.revision
          : subscriptionProfilesRevision.value + 1
      const nextAutoUrl =
        saved?.auto_subscription_url ?? userMatrix.value?.profiles?.auto_subscription_url ?? null
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        activeSubscriptionProfileId.value = nextActive
        customSubscriptions.value = [...nextProfiles]
        subscriptionProfilesRevision.value = nextRev
        if (userMatrix.value) {
          userMatrix.value = {
            ...userMatrix.value,
            profiles: {
              active_subscription_id: nextActive,
              auto_subscription_url: nextAutoUrl,
              custom_subscriptions: [...nextProfiles],
              revision: nextRev,
            },
          }
        }
      }
      return {
        active_subscription_id: nextActive,
        auto_subscription_url: nextAutoUrl,
        custom_subscriptions: nextProfiles,
        revision: nextRev,
      }
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        savingCustomSubscriptions.value = false
      }
    }
  }

  function normalizeAdminMatrixPayload(
    res: Omit<Partial<VpnAdminMatrixPayload>, 'lines' | 'exits' | 'cells'> & {
      lines?: (VpnLine & { _id?: string; ingress_node_id?: string })[]
      exits?: (VpnExit & { _id?: string; display_name?: string })[]
      cells?: (VpnCell & { _id?: string })[]
      observations?: {
        exit_id: string
        observed_ip: string
        observed_at?: string | null
      }[]
    },
    fallback?: VpnAdminMatrixPayload,
  ): VpnAdminMatrixPayload {
    const obsByExit = new Map<string, { ip: string; observedAtMs: number | null }>()
    for (const obs of res.observations ?? []) {
      if (obs?.exit_id && obs?.observed_ip) {
        const parsedMs = obs.observed_at ? Date.parse(obs.observed_at) : NaN
        obsByExit.set(obs.exit_id, {
          ip: obs.observed_ip,
          observedAtMs: Number.isFinite(parsedMs) ? parsedMs : null,
        })
      }
    }
    const lines: VpnLine[] = Array.isArray(res.lines)
      ? res.lines.map((l) => ({
          ...l,
          id: l.id || l._id || '',
          node_id: l.node_id || l.ingress_node_id || '',
        }))
      : [...(fallback?.lines ?? [])]
    const exits: VpnExit[] = Array.isArray(res.exits)
      ? res.exits.map((e) => {
          const id = e.id || e._id || ''
          const obs = obsByExit.get(id)
          return {
            ...e,
            id,
            name: e.name || e.display_name || '',
            verified_outbound_ip: e.verified_outbound_ip ?? obs?.ip ?? null,
            verified_ip_at_ms: e.verified_ip_at_ms ?? obs?.observedAtMs ?? null,
          }
        })
      : [...(fallback?.exits ?? [])]
    const cells: VpnCell[] = Array.isArray(res.cells)
      ? res.cells.map((c) => ({
          ...c,
          id: c.id || c._id || '',
          protocols: Array.isArray(c.protocols) ? [...c.protocols] : [],
        }))
      : [...(fallback?.cells ?? [])]
    return {
      lines,
      exits,
      cells,
      revision: res.revision ?? fallback?.revision ?? 0,
      fabric_status: res.fabric_status ?? fallback?.fabric_status ?? null,
    }
  }

  async function fetchAdminMatrix(
    tenantId: string,
    opts: { silentUnsupported?: boolean } = {},
  ): Promise<VpnAdminMatrixPayload | null> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (!isActive || (topology.value !== null && (!isAdmin.value || !canManageAdmin.value))) return null
    const seq = ++adminMatrixSeq
    loadingAdminMatrix.value = true
    if (!opts.silentUnsupported) error.value = null
    try {
      const res = await vpnApi.getAdminMatrix(tenantId)
      if (seq !== adminMatrixSeq || !isActiveTenantEpoch(tenantId, epoch)) return null
      if (!res || typeof res !== 'object' || (!Array.isArray(res.lines) && !Array.isArray(res.cells))) {
        return null
      }
      matrixApiSupported.value = true
      const normalized = normalizeAdminMatrixPayload(res)
      adminMatrix.value = normalized
      return normalized
    } catch (err) {
      if (seq !== adminMatrixSeq || !isActiveTenantEpoch(tenantId, epoch)) return null
      if (isManagementGrantError(err)) {
        adminGrantDenied.value = true
        clearAdminState()
        return null
      }
      if (isUnsupportedEndpointError(err)) {
        matrixApiSupported.value = false
        if (opts.silentUnsupported) return null
      }
      if (!opts.silentUnsupported) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (seq === adminMatrixSeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingAdminMatrix.value = false
      }
    }
  }

  async function saveAdminMatrix(
    tenantId: string,
    payload: VpnAdminMatrixPayload,
  ): Promise<VpnAdminMatrixPayload> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingAdminMatrix.value = true
      error.value = null
    }
    try {
      const saved = await vpnApi.saveAdminMatrix(tenantId, payload)
      const normalized = normalizeAdminMatrixPayload(saved ?? {}, {
        ...payload,
        revision: (payload.expected_revision ?? payload.revision ?? 0) + 1,
      })
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        adminMatrix.value = normalized
      }
      return normalized
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        savingAdminMatrix.value = false
      }
    }
  }

  async function fetchAdminGroups(
    tenantId: string,
    opts: { silentUnsupported?: boolean } = {},
  ): Promise<VpnPermissionGroup[]> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (!isActive || (topology.value !== null && (!isAdmin.value || !canManageAdmin.value))) return []
    const seq = ++adminGroupsSeq
    loadingAdminGroups.value = true
    if (!opts.silentUnsupported) error.value = null
    try {
      const res = await vpnApi.listAdminGroups(tenantId)
      if (seq !== adminGroupsSeq || !isActiveTenantEpoch(tenantId, epoch)) return []
      const list: VpnPermissionGroup[] = Array.isArray(res?.groups)
        ? res.groups.map((raw) => {
            const g = raw as VpnPermissionGroup & { _id?: string; default_reset_day?: number }
            return {
              ...g,
              id: g.id || g._id || '',
              description: g.description ?? '',
              default_traffic_reset_day: g.default_traffic_reset_day ?? g.default_reset_day ?? 1,
            }
          })
        : []
      adminGroups.value = list
      return list
    } catch (err) {
      if (seq !== adminGroupsSeq || !isActiveTenantEpoch(tenantId, epoch)) return []
      if (isManagementGrantError(err)) {
        adminGrantDenied.value = true
        clearAdminState()
        return []
      }
      if (isUnsupportedEndpointError(err) && opts.silentUnsupported) return []
      if (!opts.silentUnsupported) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (seq === adminGroupsSeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingAdminGroups.value = false
      }
    }
  }

  async function saveAdminGroup(
    tenantId: string,
    group: VpnPermissionGroup,
  ): Promise<VpnPermissionGroup> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    const opKey = group.id || '__new__'
    if (isActive) {
      savingAdminGroupId.value = opKey
      error.value = null
    }
    try {
      const res = await vpnApi.saveAdminGroup(tenantId, group)
      let savedGroup: VpnPermissionGroup = group
      if (res && typeof res === 'object' && 'groups' in res && Array.isArray(res.groups)) {
        if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
          adminGroups.value = res.groups
        }
        savedGroup =
          res.groups.find((g) => g.id === group.id || g.name === group.name) ?? group
      } else if (res && typeof res === 'object' && 'id' in res) {
        savedGroup = res as VpnPermissionGroup
        if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
          const idx = adminGroups.value.findIndex((g) => g.id === savedGroup.id)
          const next = [...adminGroups.value]
          if (idx >= 0) {
            next[idx] = savedGroup
          } else {
            next.push(savedGroup)
          }
          adminGroups.value = next
        }
      }
      return savedGroup
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && savingAdminGroupId.value === opKey) {
        savingAdminGroupId.value = null
      }
    }
  }

  async function deleteAdminGroup(tenantId: string, groupId: string): Promise<void> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      deletingAdminGroupId.value = groupId
      error.value = null
    }
    try {
      const res = await vpnApi.deleteAdminGroup(tenantId, groupId)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        if (res && typeof res === 'object' && 'groups' in res && Array.isArray(res.groups)) {
          adminGroups.value = res.groups
        } else {
          adminGroups.value = adminGroups.value.filter((g) => g.id !== groupId)
        }
      }
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && deletingAdminGroupId.value === groupId) {
        deletingAdminGroupId.value = null
      }
    }
  }

  async function fetchAdminSubscriptions(
    tenantId: string,
    opts: { silentUnsupported?: boolean } = {},
  ): Promise<VpnSubscriptionRecord[]> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (!isActive || (topology.value !== null && (!isAdmin.value || !canManageAdmin.value))) return []
    const seq = ++adminSubscriptionsSeq
    loadingAdminSubscriptions.value = true
    if (!opts.silentUnsupported) error.value = null
    try {
      const res = await vpnApi.listAdminSubscriptions(tenantId)
      if (seq !== adminSubscriptionsSeq || !isActiveTenantEpoch(tenantId, epoch)) return []
      const list = Array.isArray(res?.subscriptions)
        ? res.subscriptions.map((s) => normalizeAdminSubscriptionRecord(s))
        : []
      adminSubscriptions.value = list
      return list
    } catch (err) {
      if (seq !== adminSubscriptionsSeq || !isActiveTenantEpoch(tenantId, epoch)) return []
      if (isManagementGrantError(err)) {
        adminGrantDenied.value = true
        clearAdminState()
        return []
      }
      if (isUnsupportedEndpointError(err) && opts.silentUnsupported) return []
      if (!opts.silentUnsupported) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (seq === adminSubscriptionsSeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingAdminSubscriptions.value = false
      }
    }
  }

  async function saveAdminSubscription(
    tenantId: string,
    userId: string,
    req: SaveAdminSubscriptionRequest,
  ): Promise<VpnSubscriptionRecord> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      savingAdminSubscriptionUserId.value = userId
      error.value = null
    }
    try {
      const raw = await vpnApi.saveAdminSubscription(tenantId, userId, req)
      const saved = normalizeAdminSubscriptionRecord(raw)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const idx = adminSubscriptions.value.findIndex((s) => s.user_id === userId)
        const next = [...adminSubscriptions.value]
        if (idx >= 0) {
          next[idx] = saved
        } else {
          next.push(saved)
        }
        adminSubscriptions.value = next
      }
      return saved
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (
        isActive &&
        isActiveTenantEpoch(tenantId, epoch) &&
        savingAdminSubscriptionUserId.value === userId
      ) {
        savingAdminSubscriptionUserId.value = null
      }
    }
  }

  async function rotateSubscriptionToken(
    tenantId: string,
    userId: string,
  ): Promise<VpnSubscriptionRecord> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      rotatingSubscriptionUserId.value = userId
      error.value = null
    }
    try {
      const raw = await vpnApi.rotateSubscriptionToken(tenantId, userId)
      const rotated = normalizeAdminSubscriptionRecord(raw)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        const idx = adminSubscriptions.value.findIndex((s) => s.user_id === userId)
        const next = [...adminSubscriptions.value]
        if (idx >= 0) {
          next[idx] = rotated
        } else {
          next.push(rotated)
        }
        adminSubscriptions.value = next
        if (userMatrix.value?.subscription?.user_id === userId) {
          userMatrix.value = {
            ...userMatrix.value,
            subscription: rotated,
          }
        }
      }
      return rotated
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (
        isActive &&
        isActiveTenantEpoch(tenantId, epoch) &&
        rotatingSubscriptionUserId.value === userId
      ) {
        rotatingSubscriptionUserId.value = null
      }
    }
  }

  async function fetchAdminUsageSummary(
    tenantId: string,
    opts: { silentUnsupported?: boolean } = {},
  ): Promise<VpnUsageSummaryRow[]> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (!isActive || (topology.value !== null && (!isAdmin.value || !canManageAdmin.value))) return []
    const seq = ++adminUsageSeq
    loadingAdminUsageSummary.value = true
    if (!opts.silentUnsupported) error.value = null
    try {
      const res = await vpnApi.getAdminUsageSummary(tenantId)
      if (seq !== adminUsageSeq || !isActiveTenantEpoch(tenantId, epoch)) return []
      const rows = Array.isArray(res?.rows) ? res.rows : []
      adminUsageSummary.value = rows
      return rows
    } catch (err) {
      if (seq !== adminUsageSeq || !isActiveTenantEpoch(tenantId, epoch)) return []
      if (isManagementGrantError(err)) {
        adminGrantDenied.value = true
        clearAdminState()
        return []
      }
      if (isUnsupportedEndpointError(err) && opts.silentUnsupported) return []
      if (!opts.silentUnsupported) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (seq === adminUsageSeq && isActiveTenantEpoch(tenantId, epoch)) {
        loadingAdminUsageSummary.value = false
      }
    }
  }

  return {
    activeTenantId,
    topology,
    profile,
    userMatrix,
    userMatrixLoaded,
    activeSubscriptionProfileId,
    customSubscriptions,
    subscriptionProfilesRevision,
    matrixApiSupported,
    adminMatrix,
    adminGroups,
    adminSubscriptions,
    adminUsageSummary,
    adminNodes,
    adminGrants,
    transitPolicies,
    gatewaysById,
    gatewayMutationGen,
    gatewayProbesById,
    templates,
    templatesById,
    loadingTemplate,
    savingTemplate,
    loadingTopology,
    savingProfile,
    loadingAdmin,
    loadingUserMatrix,
    savingCustomSubscriptions,
    loadingAdminMatrix,
    savingAdminMatrix,
    loadingAdminGroups,
    savingAdminGroupId,
    deletingAdminGroupId,
    loadingAdminSubscriptions,
    savingAdminSubscriptionUserId,
    rotatingSubscriptionUserId,
    loadingAdminUsageSummary,
    savingAdminNodeId,
    calibratingAdminNodeId,
    savingAdminGrantUserId,
    resettingGrantUserId,
    savingTransit,
    loadingGatewayId,
    savingGatewayId,
    rollingBackGatewayId,
    savingDeviceExitScopeId,
    probingGatewayId,
    error,
    adminGrantDenied,
    isAdmin,
    canManageAdmin,
    exits,
    entries,
    regions,
    clientRegionCode,
    manageableGateways,
    topologyTransitPolicies,
    activePaths,
    entryLoads,
    coreInfo,
    liveConnectionsCount,
    liveConnections,
    userAssignedCells,
    userLimits,
    userSubscription,
    clearAdminState,
    reset,
    fetchTopology,
    fetchTemplates,
    fetchTemplate,
    saveAdminTemplate,
    saveProfile,
    fetchUserMatrix,
    saveCustomSubscriptions,
    fetchAdminData,
    fetchAdminMatrix,
    saveAdminMatrix,
    fetchAdminGroups,
    saveAdminGroup,
    deleteAdminGroup,
    fetchAdminSubscriptions,
    saveAdminSubscription,
    rotateSubscriptionToken,
    fetchAdminUsageSummary,
    saveAdminNode,
    calibrateNodeQuota,
    saveAdminGrant,
    resetAdminGrantTraffic,
    upsertTransitPolicy,
    fetchGateway,
    saveGatewayConfig,
    rollbackGatewayLkg,
    saveDeviceExitScope,
    probeGateway,
  }
})
