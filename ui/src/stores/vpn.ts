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
  type VpnGatewayProbeAnswer,
  type VpnGatewayStatusResponse,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnTopologyPayload,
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
}

export const useVpnStore = defineStore('vpn', () => {
  const activeTenantId = ref<string | null>(null)
  const topology = ref<VpnTopologyPayload | null>(null)
  const profile = ref<VpnUserProfileWire | null>(null)

  const adminNodes = ref<VpnAdminNodeView[]>([])
  const adminGrants = ref<VpnAdminMemberGrantView[]>([])
  const transitPolicies = ref<VpnAdminTransitPolicyView[]>([])

  const gatewaysById = ref<Record<string, VpnGatewayStatusResponse>>({})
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
  const savingAdminGrantUserId = ref<string | null>(null)
  const resettingGrantUserId = ref<string | null>(null)
  const savingTransit = ref(false)
  const loadingGatewayId = ref<string | null>(null)
  const savingGatewayId = ref<string | null>(null)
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

  const isAdmin = computed(() => topology.value?.is_admin === true)
  const exits = computed(() => topology.value?.exits ?? [])
  const entries = computed(() => topology.value?.entries ?? [])
  const regions = computed(() => topology.value?.regions ?? [])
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
        })
      }
    }

    return out
  })

  function reset() {
    tenantEpoch += 1
    topologySeq += 1
    adminSeq += 1
    templateListSeq += 1
    activeTemplateFetchCount = 0
    inFlightTemplateFetches.clear()
    appliedTemplateSeqByKey.clear()
    activeTenantId.value = null
    topology.value = null
    profile.value = null
    adminNodes.value = []
    adminGrants.value = []
    transitPolicies.value = []
    gatewaysById.value = {}
    gatewayProbesById.value = {}
    templates.value = []
    templatesById.value = {
      [NONE_TEMPLATE_PRESET]: BUILTIN_NONE_TEMPLATE,
    }
    loadingTemplate.value = false
    savingTemplate.value = false
    savingProfile.value = false
    savingAdminNodeId.value = null
    savingAdminGrantUserId.value = null
    resettingGrantUserId.value = null
    savingTransit.value = false
    loadingGatewayId.value = null
    savingGatewayId.value = null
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
    const seq = ++adminSeq
    loadingAdmin.value = true
    error.value = null
    try {
      const [nodesRes, grantsRes, transitRes] = await Promise.all([
        vpnApi.listAdminNodes(tenantId),
        vpnApi.listAdminGrants(tenantId),
        vpnApi.listTransitPolicies(tenantId),
      ])
      if (seq !== adminSeq || !isActiveTenantEpoch(tenantId, epoch)) return
      adminNodes.value = nodesRes.nodes ?? []
      adminGrants.value = grantsRes.members ?? []
      transitPolicies.value = transitRes.policies ?? []
    } catch (err) {
      if (seq !== adminSeq || !isActiveTenantEpoch(tenantId, epoch)) return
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
    if (isActive) {
      loadingGatewayId.value = agentId
      error.value = null
    }
    try {
      const gw = await vpnApi.getGateway(tenantId, agentId)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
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
      savingGatewayId.value = agentId
      error.value = null
    }
    try {
      const gw = await vpnApi.putGatewayConfig(tenantId, agentId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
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

  async function probeGateway(
    tenantId: string,
    agentId: string,
    req: ProbeVpnGatewayRequest = {},
  ): Promise<VpnGatewayProbeAnswer> {
    adoptTenantIfUnset(tenantId)
    const epoch = tenantEpoch
    const isActive = isActiveTenantEpoch(tenantId, epoch)
    if (isActive) {
      probingGatewayId.value = agentId
      error.value = null
    }
    try {
      const answer = await vpnApi.probeGateway(tenantId, agentId, req)
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        gatewayProbesById.value = { ...gatewayProbesById.value, [agentId]: answer }
      }
      return answer
    } catch (err) {
      if (isActive && isActiveTenantEpoch(tenantId, epoch)) {
        error.value = err instanceof Error ? err.message : String(err)
      }
      throw err
    } finally {
      if (isActive && isActiveTenantEpoch(tenantId, epoch) && probingGatewayId.value === agentId) {
        probingGatewayId.value = null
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
    gatewayProbesById,
    templates,
    templatesById,
    loadingTemplate,
    savingTemplate,
    loadingTopology,
    savingProfile,
    loadingAdmin,
    savingAdminNodeId,
    savingAdminGrantUserId,
    resettingGrantUserId,
    savingTransit,
    loadingGatewayId,
    savingGatewayId,
    probingGatewayId,
    error,
    isAdmin,
    exits,
    entries,
    regions,
    manageableGateways,
    topologyTransitPolicies,
    activePaths,
    reset,
    fetchTopology,
    fetchTemplates,
    fetchTemplate,
    saveAdminTemplate,
    saveProfile,
    fetchAdminData,
    saveAdminNode,
    saveAdminGrant,
    resetAdminGrantTraffic,
    upsertTransitPolicy,
    fetchGateway,
    saveGatewayConfig,
    probeGateway,
  }
})
