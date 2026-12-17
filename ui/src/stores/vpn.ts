// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_TEMPLATE_PRESET,
  NONE_TEMPLATE_PRESET,
  normalizeTemplatePreset,
  vpnApi,
  type CalibrateVpnNodeQuotaRequest,
  type ProbeVpnGatewayRequest,
  type PutAdminVpnTemplateRequest,
  type PutVpnGatewayConfigRequest,
  type PutVpnProfileRequest,
  type UpdateAdminVpnGrantRequest,
  type UpdateAdminVpnNodeRequest,
  type UpsertTransitPolicyRequest,
  type VpnAdminMemberGrantView,
  type VpnAdminNodeView,
  type VpnAdminTransitPolicyView,
  type VpnEntryLoadInfo,
  type VpnGatewayProbeAnswer,
  type VpnGatewayProbeItem,
  type VpnGatewayStatusResponse,
  type VpnLiveConnection,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnTopologyPayload,
  type VpnTrafficClass,
  type VpnTransitPolicyWire,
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

export const useVpnStore = defineStore('vpn', () => {
  const activeTenantId = ref<string | null>(null)
  const topology = ref<VpnTopologyPayload | null>(null)
  const profile = ref<VpnUserProfileWire | null>(null)

  const adminNodes = ref<VpnAdminNodeView[]>([])
  const adminGrants = ref<VpnAdminMemberGrantView[]>([])
  const transitPolicies = ref<VpnAdminTransitPolicyView[]>([])

  const gatewaysById = ref<Record<string, VpnGatewayStatusResponse>>({})
  const gatewayMutationGen = ref<Record<string, number>>({})
  const gatewayProbesById = ref<Record<string, VpnGatewayProbeAnswer>>({})

  const templates = ref<VpnTemplateSummary[]>([])
  const templatesById = ref<Record<string, VpnTemplatePayload>>({
    [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE,
  })
  const loadingTemplate = ref(false)
  const savingTemplate = ref(false)

  const loadingTopology = ref(false)
  const savingProfile = ref(false)
  const loadingAdmin = ref(false)
  const savingAdminNodeId = ref<string | null>(null)
  const calibratingAdminNodeId = ref<string | null>(null)
  const savingAdminGrantUserId = ref<string | null>(null)
  const resettingGrantUserId = ref<string | null>(null)
  const savingTransit = ref(false)
  const loadingGatewayId = ref<string | null>(null)
  const savingGatewayId = ref<string | null>(null)
  const savingDeviceExitScopeId = ref<string | null>(null)
  const probingGatewayId = ref<string | null>(null)
  const error = ref<string | null>(null)

  let tenantEpoch = 0
  let topologySeq = 0
  let adminSeq = 0
  let templateListSeq = 0
  let templateFetchSeq = 0
  let activeTemplateFetchCount = 0
  const inFlightTemplateFetches = new Map<
    string,
    { seq: number; epoch: number; promise: Promise<VpnTemplatePayload> }
  >()
  const appliedTemplateSeqByKey = new Map<string, number>()
  const inFlightProbesByGateway = new Map<string, number>()

  const isAdmin = computed(() => topology.value?.is_admin === true)
  const exits = computed(() => topology.value?.exits ?? [])
  const entries = computed(() => topology.value?.entries ?? [])
  const regions = computed(() => topology.value?.regions ?? [])
  const clientRegionCode = computed(() => {
    const raw = (topology.value?.client_region_code ?? topology.value?.client_region ?? '').trim().toUpperCase()
    return raw || null
  })
  const manageableGateways = computed(() => topology.value?.manageable_gateways ?? [])
  const topologyTransitPolicies = computed<VpnTransitPolicyWire[]>(
    () => topology.value?.transit_policies ?? [],
  )

  const activePaths = computed<VpnDisplayedActivePath[]>(() => {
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

    return out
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

  const liveConnections = computed<VpnDisplayedLiveConnection[]>(() => {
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
    return out
  })

  function clearAdminState() {
    adminSeq += 1
    adminNodes.value = []
    adminGrants.value = []
    transitPolicies.value = []
    loadingAdmin.value = false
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
    templateListSeq += 1
    activeTemplateFetchCount = 0
    inFlightTemplateFetches.clear()
    appliedTemplateSeqByKey.clear()
    inFlightProbesByGateway.clear()
    activeTenantId.value = null
    topology.value = null
    profile.value = null
    adminNodes.value = []
    adminGrants.value = []
    transitPolicies.value = []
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
    savingAdminNodeId.value = null
    calibratingAdminNodeId.value = null
    savingAdminGrantUserId.value = null
    resettingGrantUserId.value = null
    savingTransit.value = false
    loadingGatewayId.value = null
    savingGatewayId.value = null
    savingDeviceExitScopeId.value = null
    probingGatewayId.value = null
    error.value = null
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
      topology.value = payload
      profile.value = payload.profile ?? null
      if (!payload.is_admin) {
        clearAdminState()
      }
      if (Array.isArray(payload.available_templates) && payload.available_templates.length > 0) {
        templates.value = payload.available_templates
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

  async function fetchAdminData(tenantId: string): Promise<void> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    if (!isActiveTenantEpoch(tenantId, epoch)) return
    if (!isAdmin.value) {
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
      if (seq !== adminSeq || !isActiveTenantEpoch(tenantId, epoch) || !isAdmin.value) {
        if (!isAdmin.value && isActiveTenantEpoch(tenantId, epoch)) {
          clearAdminState()
        }
        return
      }
      adminNodes.value = nodesRes.nodes ?? []
      adminGrants.value = grantsRes.members ?? []
      transitPolicies.value = transitRes.policies ?? []
    } catch (err) {
      if (seq !== adminSeq || !isActiveTenantEpoch(tenantId, epoch) || !isAdmin.value) return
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
        if (idx >= 0) {
          adminNodes.value.splice(idx, 1, updated)
        } else {
          adminNodes.value.push(updated)
        }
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
          if (idx >= 0) {
            adminNodes.value.splice(idx, 1, updated)
          } else {
            adminNodes.value.push(updated)
          }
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
        if (idx >= 0) {
          adminGrants.value.splice(idx, 1, updated)
        } else {
          adminGrants.value.push(updated)
        }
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
        if (idx >= 0) {
          adminGrants.value.splice(idx, 1, updated)
        } else {
          adminGrants.value.push(updated)
        }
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
    const nextList = topology.value.manageable_gateways.map((item) =>
      item.agent_id === gw.agent_id
        ? {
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
        : item,
    )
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
    if (isActive) {
      loadingGatewayId.value = agentId
      error.value = null
    }
    try {
      const gw = await vpnApi.getGateway(tenantId, agentId)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        // P2 #12: Discard stale GET responses if any mutation occurred for this
        // device after the GET started (never overwrite newer state).
        if ((gatewayMutationGen.value[agentId] ?? 0) !== startGen) {
          return gatewaysById.value[agentId] ?? gw
        }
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
        const mergedAnswer: VpnGatewayProbeAnswer = {
          request_id: answer.request_id ?? existing?.request_id ?? '',
          results: [...mergedByTarget.values()],
          error: answer.error ?? null,
        }
        gatewayProbesById.value = { ...gatewayProbesById.value, [agentId]: mergedAnswer }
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

  return {
    activeTenantId,
    topology,
    profile,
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
    savingAdminNodeId,
    calibratingAdminNodeId,
    savingAdminGrantUserId,
    resettingGrantUserId,
    savingTransit,
    loadingGatewayId,
    savingGatewayId,
    savingDeviceExitScopeId,
    probingGatewayId,
    error,
    isAdmin,
    exits,
    entries,
    regions,
    clientRegionCode,
    manageableGateways,
    topologyTransitPolicies,
    activePaths,
    entryLoads,
    coreInfo,
    liveConnections,
    clearAdminState,
    reset,
    fetchTopology,
    fetchTemplates,
    fetchTemplate,
    saveAdminTemplate,
    saveProfile,
    fetchAdminData,
    saveAdminNode,
    calibrateNodeQuota,
    saveAdminGrant,
    resetAdminGrantTraffic,
    upsertTransitPolicy,
    fetchGateway,
    saveGatewayConfig,
    saveDeviceExitScope,
    probeGateway,
  }
})
