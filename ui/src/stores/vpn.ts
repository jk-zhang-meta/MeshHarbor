// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { computed, ref } from 'vue'
import {
  vpnApi,
  type ProbeVpnGatewayRequest,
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

  let topologySeq = 0
  let adminSeq = 0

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
    topologySeq += 1
    adminSeq += 1
    activeTenantId.value = null
    topology.value = null
    profile.value = null
    adminNodes.value = []
    adminGrants.value = []
    transitPolicies.value = []
    gatewaysById.value = {}
    gatewayProbesById.value = {}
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

  async function fetchTopology(tenantId: string): Promise<VpnTopologyPayload | null> {
    ensureTenantScope(tenantId)
    const seq = ++topologySeq
    loadingTopology.value = true
    error.value = null
    try {
      const payload = await vpnApi.getTopology(tenantId)
      if (seq !== topologySeq || activeTenantId.value !== tenantId) return null
      topology.value = payload
      if (payload.profile) {
        profile.value = payload.profile
      }
      return payload
    } catch (err) {
      if (seq !== topologySeq) return null
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (seq === topologySeq) loadingTopology.value = false
    }
  }

  async function saveProfile(
    tenantId: string,
    req: PutVpnProfileRequest,
  ): Promise<VpnUserProfileWire> {
    ensureTenantScope(tenantId)
    savingProfile.value = true
    error.value = null
    try {
      const saved = await vpnApi.putProfile(tenantId, req)
      if (activeTenantId.value === tenantId) {
        profile.value = saved
        if (topology.value) {
          topology.value = { ...topology.value, profile: saved }
        }
      }
      return saved
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      savingProfile.value = false
    }
  }

  async function fetchAdminData(tenantId: string): Promise<void> {
    ensureTenantScope(tenantId)
    const seq = ++adminSeq
    loadingAdmin.value = true
    error.value = null
    try {
      const [nodesRes, grantsRes, transitRes] = await Promise.all([
        vpnApi.listAdminNodes(tenantId),
        vpnApi.listAdminGrants(tenantId),
        vpnApi.listTransitPolicies(tenantId),
      ])
      if (seq !== adminSeq || activeTenantId.value !== tenantId) return
      adminNodes.value = nodesRes.nodes ?? []
      adminGrants.value = grantsRes.members ?? []
      transitPolicies.value = transitRes.policies ?? []
    } catch (err) {
      if (seq !== adminSeq) return
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (seq === adminSeq) loadingAdmin.value = false
    }
  }

  async function saveAdminNode(
    tenantId: string,
    nodeId: string,
    req: UpdateAdminVpnNodeRequest,
  ): Promise<VpnAdminNodeView> {
    ensureTenantScope(tenantId)
    savingAdminNodeId.value = nodeId
    error.value = null
    try {
      const updated = await vpnApi.updateAdminNode(tenantId, nodeId, req)
      if (activeTenantId.value === tenantId) {
        const idx = adminNodes.value.findIndex((n) => n.node_id === nodeId)
        if (idx >= 0) {
          adminNodes.value.splice(idx, 1, updated)
        } else {
          adminNodes.value.push(updated)
        }
      }
      await fetchTopology(tenantId).catch(() => {})
      return updated
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (savingAdminNodeId.value === nodeId) savingAdminNodeId.value = null
    }
  }

  async function saveAdminGrant(
    tenantId: string,
    userId: string,
    req: UpdateAdminVpnGrantRequest,
  ): Promise<VpnAdminMemberGrantView> {
    ensureTenantScope(tenantId)
    savingAdminGrantUserId.value = userId
    error.value = null
    try {
      const updated = await vpnApi.updateAdminGrant(tenantId, userId, req)
      if (activeTenantId.value === tenantId) {
        const idx = adminGrants.value.findIndex((m) => m.user_id === userId)
        if (idx >= 0) {
          adminGrants.value.splice(idx, 1, updated)
        } else {
          adminGrants.value.push(updated)
        }
      }
      await fetchTopology(tenantId).catch(() => {})
      return updated
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (savingAdminGrantUserId.value === userId) savingAdminGrantUserId.value = null
    }
  }

  async function resetAdminGrantTraffic(
    tenantId: string,
    userId: string,
  ): Promise<VpnAdminMemberGrantView> {
    ensureTenantScope(tenantId)
    resettingGrantUserId.value = userId
    error.value = null
    try {
      const updated = await vpnApi.resetAdminGrantTraffic(tenantId, userId)
      if (activeTenantId.value === tenantId) {
        const idx = adminGrants.value.findIndex((m) => m.user_id === userId)
        if (idx >= 0) {
          adminGrants.value.splice(idx, 1, updated)
        } else {
          adminGrants.value.push(updated)
        }
      }
      await fetchTopology(tenantId).catch(() => {})
      return updated
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (resettingGrantUserId.value === userId) resettingGrantUserId.value = null
    }
  }

  async function upsertTransitPolicy(
    tenantId: string,
    req: UpsertTransitPolicyRequest,
  ): Promise<VpnAdminTransitPolicyView[]> {
    ensureTenantScope(tenantId)
    savingTransit.value = true
    error.value = null
    try {
      const res = await vpnApi.upsertTransitPolicy(tenantId, req)
      if (activeTenantId.value === tenantId) {
        transitPolicies.value = res.policies ?? []
      }
      await fetchTopology(tenantId).catch(() => {})
      return res.policies ?? []
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      savingTransit.value = false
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
    ensureTenantScope(tenantId)
    loadingGatewayId.value = agentId
    error.value = null
    try {
      const gw = await vpnApi.getGateway(tenantId, agentId)
      if (activeTenantId.value === tenantId) {
        gatewaysById.value = { ...gatewaysById.value, [agentId]: gw }
        syncGatewaySummary(gw)
      }
      return gw
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (loadingGatewayId.value === agentId) loadingGatewayId.value = null
    }
  }

  async function saveGatewayConfig(
    tenantId: string,
    agentId: string,
    req: PutVpnGatewayConfigRequest,
  ): Promise<VpnGatewayStatusResponse> {
    ensureTenantScope(tenantId)
    savingGatewayId.value = agentId
    error.value = null
    try {
      const gw = await vpnApi.putGatewayConfig(tenantId, agentId, req)
      if (activeTenantId.value === tenantId) {
        gatewaysById.value = { ...gatewaysById.value, [agentId]: gw }
        syncGatewaySummary(gw)
      }
      return gw
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (savingGatewayId.value === agentId) savingGatewayId.value = null
    }
  }

  async function probeGateway(
    tenantId: string,
    agentId: string,
    req: ProbeVpnGatewayRequest = {},
  ): Promise<VpnGatewayProbeAnswer> {
    ensureTenantScope(tenantId)
    probingGatewayId.value = agentId
    error.value = null
    try {
      const answer = await vpnApi.probeGateway(tenantId, agentId, req)
      if (activeTenantId.value === tenantId) {
        gatewayProbesById.value = { ...gatewayProbesById.value, [agentId]: answer }
      }
      return answer
    } catch (err) {
      error.value = err instanceof Error ? err.message : String(err)
      throw err
    } finally {
      if (probingGatewayId.value === agentId) probingGatewayId.value = null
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
