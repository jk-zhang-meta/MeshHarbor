// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { ref } from 'vue'
import { defineStore } from 'pinia'
import { api } from '@/api/client'
import i18n from '@/plugins/i18n'
import { useTenantStore } from '@/stores/tenant'
import { canManageRelays } from '@/utils/permissions'
import type { AgentStatusValue } from '@/stores/agents'

export type PeerRelayMode = 'off' | 'warn' | 'on' | 'auto'

export interface PeerRelayBackboneEdge {
  relay_agent_id: string
  endpoint: string
  cross_border?: boolean
}

export interface PeerRelayPolicy {
  serve: boolean
  static_endpoints: string[]
  approved_backbone_edges: PeerRelayBackboneEdge[]
  allowed_same_zone_relay_ids?: string[] | null
}

export interface IngressBucketQualityView {
  /** Anonymized client network bucket key, e.g. "198.51.100.0/24" or "2001:db8:1::/48". */
  bucket: string
  /** Optional ISO country code when GeoIP resolved one. */
  country_code?: string | null
  /** Time-decayed EWMA observed loss rate in permille (0..=1000). */
  ewma_loss_permille: number
  /** Confidence score in permille (0..=1000, i.e. 0%..100%). */
  confidence_permille: number
  /** Count of distinct authenticated reporters contributing to this bucket. */
  distinct_reporters: number
  /** Total escape / loss-demotion events recorded for this bucket. */
  escape_count: number
  /** Active dynamic routing penalty added to effective_cost_ms for this bucket (ms). */
  penalty_ms: number
  /** Seconds since the last observation in this bucket. */
  age_secs: number
}

export interface RelayIngressQualityView {
  /** Worst active dynamic routing penalty across observed client network buckets (ms). */
  max_penalty_ms: number
  /** Worst confidence-weighted EWMA loss across observed buckets (permille, 0..=1000). */
  worst_loss_permille: number
  /** Total escape / demotion events across observed buckets. */
  total_escapes: number
  /** Number of client network buckets currently carrying a non-zero dynamic penalty. */
  penalized_buckets: number
  /** Top observed client network buckets for this relay (sorted by penalty_ms desc). */
  buckets: IngressBucketQualityView[]
}

export interface RelayDeviceView {
  id: string
  name: string
  status: AgentStatusValue
  serving: boolean
  static_endpoints: string[]
  approved_backbone_edges?: PeerRelayBackboneEdge[]
  allowed_same_zone_relay_ids?: string[] | null
  country_code?: string | null
  pinned_zone_id?: string | null
  effective_zone_id?: string | null
  effective_zone_name?: string | null
  auto_zone_hint?: { zone_id: string | null; default_zone_id: string | null }
  ingress_quality?: RelayIngressQualityView | null
}

export interface PeerRelaySettings {
  mode: PeerRelayMode
  relays: RelayDeviceView[]
}

export const MAX_PEER_RELAY_BACKBONE_EDGES = 32

/**
 * Admin-only store for organization Peer Relay settings and per-device Relay
 * Node approvals (`GET/PUT /tenant/{tid}/peer-relay` and
 * `PUT /tenant/{tid}/agent/{aid}/peer-relay-policy`).
 *
 * Non-admin callers never issue requests here: `fetchSettings` awaits the
 * caller's membership and checks `canManageRelays` (`ADMINISTRATOR` / owner).
 */
export const usePeerRelaysStore = defineStore('peerRelays', () => {
  const mode = ref<PeerRelayMode | null>(null)
  const relays = ref<RelayDeviceView[]>([])
  const loading = ref(false)
  const error = ref<string | null>(null)

  async function mayManage(tenantId: string): Promise<boolean> {
    const tenants = useTenantStore()
    await tenants.ensureMyMembership(tenantId)
    return canManageRelays(tenants.myPermissions, tenants.isOwner)
  }

  async function fetchSettings(tenantId: string): Promise<PeerRelaySettings | null> {
    if (!(await mayManage(tenantId))) {
      mode.value = null
      relays.value = []
      return null
    }
    loading.value = true
    error.value = null
    try {
      const resp = await api.get<PeerRelaySettings>(`/tenant/${tenantId}/peer-relay`)
      mode.value = resp.mode
      relays.value = resp.relays ?? []
      return resp
    } catch (e) {
      error.value = e instanceof Error ? e.message : i18n.global.t('mh.peerRelay.errLoadFailed')
      return null
    } finally {
      loading.value = false
    }
  }

  async function setMode(tenantId: string, nextMode: PeerRelayMode): Promise<PeerRelayMode> {
    if (!(await mayManage(tenantId))) {
      throw new Error(i18n.global.t('mh.peerRelay.errAdminMode'))
    }
    const resp = await api.put<{ mode: PeerRelayMode }>(`/tenant/${tenantId}/peer-relay`, {
      mode: nextMode,
    })
    mode.value = resp.mode
    return resp.mode
  }

  async function setDevicePolicy(
    tenantId: string,
    agentId: string,
    policy: PeerRelayPolicy,
  ): Promise<PeerRelayPolicy> {
    if (!(await mayManage(tenantId))) {
      throw new Error(i18n.global.t('mh.peerRelay.errAdminPolicy'))
    }
    const payload: {
      serve: boolean
      static_endpoints?: string[]
      approved_backbone_edges?: PeerRelayBackboneEdge[]
      allowed_same_zone_relay_ids?: string[] | null
    } = {
      serve: policy.serve,
      ...(policy.static_endpoints.length ? { static_endpoints: policy.static_endpoints } : {}),
      ...(policy.approved_backbone_edges.length
        ? {
            approved_backbone_edges: policy.approved_backbone_edges.map((e) => ({
              relay_agent_id: e.relay_agent_id,
              endpoint: e.endpoint,
              ...(e.cross_border ? { cross_border: true } : {}),
            })),
          }
        : {}),
      ...(policy.allowed_same_zone_relay_ids !== undefined
        ? { allowed_same_zone_relay_ids: policy.allowed_same_zone_relay_ids }
        : {}),
    }
    const saved = await api.put<PeerRelayPolicy>(
      `/tenant/${tenantId}/agent/${agentId}/peer-relay-policy`,
      payload,
    )
    await fetchSettings(tenantId)
    return saved
  }

  function relayForAgent(agentId: string): RelayDeviceView | undefined {
    return relays.value.find((r) => r.id === agentId)
  }

  function syncAgentZone(
    agentId: string,
    zone: {
      pinned_zone_id: string | null
      country_code?: string | null
      effective_zone_id: string | null
      effective_zone_name: string | null
    },
    contradictedAutoCountry = false,
    autoZoneHint?: { zone_id: string | null; default_zone_id: string | null },
  ) {
    const r = relays.value.find((item) => item.id === agentId)
    if (r) {
      r.pinned_zone_id = zone.pinned_zone_id
      if (zone.country_code !== undefined) {
        r.country_code = zone.country_code
      } else if (contradictedAutoCountry) {
        r.country_code = null
      }
      r.auto_zone_hint = autoZoneHint
      r.effective_zone_id = zone.effective_zone_id
      r.effective_zone_name = zone.effective_zone_name
    }
  }

  return {
    mode,
    relays,
    loading,
    error,
    fetchSettings,
    setMode,
    setDevicePolicy,
    relayForAgent,
    syncAgentZone,
  }
})
