<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6 tenant-dashboard">
    <h1 class="text-h5 text-md-h4 mb-1 mb-md-2">{{ tenantStore.current?.name }}</h1>
    <p class="text-subtitle-2 text-md-subtitle-1 text-medium-emphasis mb-2 mb-md-4">{{ t('mh.dash.overview') }}</p>

    <!-- Fleet tiles: Devices online | Tunnels -->
    <v-row>
      <v-col v-if="caps.has('fleet')" cols="6" sm="6" md="6">
        <v-card class="dash-kpi-card" :to="showFleet ? `/tenant/${tenantId}/devices` : undefined" :hover="showFleet">
          <v-card-text class="mh-stat">
            <span class="mh-stat__icon dash-kpi-icon--primary"><SfIcon name="devices" :size="17" /></span>
            <div class="mh-stat__value">{{ devicesOnlineLabel }}</div>
            <div class="mh-stat__label">{{ t('mh.dash.devicesOnline') }}</div>
          </v-card-text>
        </v-card>
      </v-col>
      <v-col v-if="caps.has('network')" cols="6" sm="6" md="6">
        <v-card
          class="dash-kpi-card"
          :to="showFleet ? `/tenant/${tenantId}/devices?type=tunnel` : undefined"
          :hover="showFleet"
        >
          <v-card-text class="mh-stat">
            <span class="mh-stat__icon dash-kpi-icon--success"><SfIcon name="forwards" :size="17" /></span>
            <div class="mh-stat__value">{{ tunnelsLabel }}</div>
            <div class="mh-stat__label">{{ t('mh.dash.tunnels') }}</div>
          </v-card-text>
        </v-card>
      </v-col>
    </v-row>

    <!-- Insights (stats PR-4): the basic org graph, visible to every member. -->
    <template v-if="currentOverview?.enabled">
      <h2 class="text-h6 dash-section-title mt-5 mb-2">{{ t('mh.dash.insights') }}</h2>
      <v-row>
        <v-col cols="12" md="6">
          <v-card class="dash-surface-card">
            <v-card-title class="text-subtitle-1 d-flex align-center">
              {{ t('mh.dash.machinesOnline') }}
              <v-spacer />
              <span class="dash-metric-pill mh-tabular">
                {{ currentOverview?.machines?.online ?? 0 }}/{{
                  currentOverview?.machines?.total ?? 0
                }}
              </span>
            </v-card-title>
            <v-card-text>
              <time-series-chart
                :points="currentOverview?.spark_machines ?? []"
                :series="[{ key: 'online', label: t('mh.dash.online') }]"
                :height="140"
                area
                :empty-text="t('mh.dash.noSamples')"
              />
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>
    </template>

    <!-- Overlay mesh: how this org's devices actually reach the control plane and each other. -->
    <template v-if="meshNodes.length">
      <h2 class="text-h6 dash-section-title mt-5 mb-2">{{ t('mh.dash.network') }}</h2>
      <v-card class="dash-surface-card">
        <v-card-text>
          <mesh-graph
            v-if="meshReady"
            :nodes="meshNodes"
            :edges="meshEdges"
            :center-name="centerName"
            :center-country-code="centerCountryCode"
            @select="onMeshSelect"
          />
        </v-card-text>
      </v-card>
    </template>

    <!-- Manage: every subsystem reachable from the org hub. -->
    <h2 class="text-h6 dash-section-title mt-5 mb-2">{{ t('mh.dash.manage') }}</h2>
    <v-row>
      <v-col v-if="showFleet" cols="12" sm="6" md="3">
        <v-card class="dash-nav-tile" :to="`/tenant/${tenantId}/devices`" hover>
          <v-card-text>
            <div class="dash-nav-tile__head">
              <span class="mh-tile-icon"><SfIcon name="devices" :size="16" /></span>
              <span class="text-subtitle-1 font-weight-medium">{{ t('mh.dash.devices') }}</span>
            </div>
            <div class="text-body-2 text-medium-emphasis mt-2">
              {{ t('mh.dash.devicesHint') }}
            </div>
          </v-card-text>
        </v-card>
      </v-col>
      <v-col v-if="showNetwork" cols="12" sm="6" md="3">
        <v-card class="dash-nav-tile" :to="`/tenant/${tenantId}/network`" hover>
          <v-card-text>
            <div class="dash-nav-tile__head">
              <span class="mh-tile-icon"><SfIcon name="network" :size="16" /></span>
              <span class="text-subtitle-1 font-weight-medium">{{ t('mh.dash.network') }}</span>
            </div>
            <div class="text-body-2 text-medium-emphasis mt-2">
              {{ t('mh.dash.networkHint') }}
            </div>
          </v-card-text>
        </v-card>
      </v-col>
      <v-col v-if="caps.has('network')" cols="12" sm="6" md="3">
        <v-card class="dash-nav-tile" :to="`/tenant/${tenantId}/public-ingress`" hover data-testid="dash-public-ingress-tile">
          <v-card-text>
            <div class="dash-nav-tile__head">
              <span class="mh-tile-icon"><SfIcon name="forwards" :size="16" /></span>
              <span class="text-subtitle-1 font-weight-medium">{{ t('mh.dash.publicIngress') }}</span>
            </div>
            <div class="text-body-2 text-medium-emphasis mt-2">
              {{ t('mh.dash.publicIngressHint') }}
            </div>
          </v-card-text>
        </v-card>
      </v-col>
      <v-col v-if="caps.has('network')" cols="12" sm="6" md="3">
        <v-card class="dash-nav-tile" :to="`/tenant/${tenantId}/vpn`" hover data-testid="dash-vpn-tile">
          <v-card-text>
            <div class="dash-nav-tile__head">
              <span class="mh-tile-icon"><SfIcon name="vpn" :size="16" /></span>
              <span class="text-subtitle-1 font-weight-medium">{{ t('nav.vpn') }}</span>
            </div>
            <div class="text-body-2 text-medium-emphasis mt-2">
              {{ t('mh.vpn.subtitle') }}
            </div>
          </v-card-text>
        </v-card>
      </v-col>
      <v-col v-if="caps.has('fleet')" cols="12" sm="6" md="3">
        <v-card class="dash-nav-tile" :to="`/tenant/${tenantId}/sharing`" hover data-testid="dash-sharing-tile">
          <v-card-text>
            <div class="dash-nav-tile__head">
              <span class="mh-tile-icon"><SfIcon name="sharing" :size="16" /></span>
              <span class="text-subtitle-1 font-weight-medium">{{ t('mh.nav.sharing') }}</span>
            </div>
            <div class="text-body-2 text-medium-emphasis mt-2">
              {{ t('mh.sharing.subtitle') }}
            </div>
          </v-card-text>
        </v-card>
      </v-col>
      <v-col v-if="auth.isSuperAdminWorkspace" cols="12" sm="6" md="3">
        <v-card class="dash-nav-tile" to="/accounts" hover>
          <v-card-text>
            <div class="dash-nav-tile__head">
              <span class="mh-tile-icon"><SfIcon name="accounts" :size="16" /></span>
              <span class="text-subtitle-1 font-weight-medium">{{ t('mh.nav.accounts') }}</span>
            </div>
            <div class="text-body-2 text-medium-emphasis mt-2">
              {{ t('mh.accounts.subtitle') }}
            </div>
          </v-card-text>
        </v-card>
      </v-col>
    </v-row>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useAgentStore } from '@/stores/agents'
import { useTunnelClientStore } from '@/stores/tunnelClients'
import { useStatsStore } from '@/stores/stats'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { usePolling } from '@/composables/usePolling'
import { useDeferredMount, useViewActive } from '@/composables/useKeepAliveState'
import { canManageInvites, canSeeFleetNav } from '@/utils/permissions'
import SfIcon from '@/components/common/SfIcon.vue'
import TimeSeriesChart from '@/components/stats/TimeSeriesChart.vue'
import MeshGraph, { type MeshNode } from '@/components/stats/MeshGraph.vue'
import { useI18n } from 'vue-i18n'

defineOptions({ name: 'TenantDashboard' })

const { t } = useI18n()
const { isActive, onActivate } = useViewActive()
const meshReady = useDeferredMount({ frames: 1 })

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const agentStore = useAgentStore()
const tunnelClientStore = useTunnelClientStore()
const statsStore = useStatsStore()
const caps = useCapabilitiesStore()

const tenantId = computed(() => route.params.tenantId as string)
const currentOverview = computed(() =>
  statsStore.overviewTenantId && statsStore.overviewTenantId !== tenantId.value
    ? null
    : statsStore.overview,
)
const currentMesh = computed(() =>
  statsStore.meshTenantId && statsStore.meshTenantId !== tenantId.value
    ? null
    : statsStore.mesh,
)
const onlineDevices = computed(() => agentStore.agents.filter((a) => a.is_online).length)
const devicesOnlineLabel = computed(() => {
  const m = currentOverview.value?.machines
  if (m) return `${m.online}/${m.total}`
  return String(onlineDevices.value)
})
const tunnelsLabel = computed(() => {
  const online = tunnelClientStore.clients.filter((c) => c.status === 'online').length
  return `${online}/${tunnelClientStore.total}`
})
const showFleet = computed(
  () => caps.has('fleet') && canSeeFleetNav(tenantStore.myPermissions, tenantStore.isOwner),
)
const showNetwork = computed(() => showFleet.value && caps.has('network'))
const canInvite = computed(() =>
  canManageInvites(tenantStore.myPermissions, tenantStore.isOwner),
)

const statsPolling = usePolling(async (signal) => {
  const tid = tenantId.value
  if (!tid) return
  await Promise.all([
    statsStore.fetchOverview(tid, { signal }),
    statsStore.fetchMesh(tid, { signal }),
  ])
}, 60_000, { immediate: false })

const meshNodes = computed<MeshNode[]>(() => {
  const m = currentMesh.value
  if (!m?.nodes) return []
  const meshAgentById = new Map((m.agents ?? []).map((a) => [a.id, a]))
  const fleetAgentById = new Map(agentStore.agents.map((a) => [a.id, a]))
  return m.nodes.map((n) => {
    const meshAgent = n.agent_id_hex ? meshAgentById.get(n.agent_id_hex) : undefined
    const fleetAgent = n.agent_id_hex ? fleetAgentById.get(n.agent_id_hex) : undefined
    const presence =
      fleetAgent?.presence ??
      (meshAgent?.last_presence === 'online'
        ? 'online'
        : meshAgent?.last_presence === 'stale'
          ? 'stale'
          : 'offline')
    const mp = meshAgent?.management_path
    return {
      id: n.id,
      agent_id: n.agent_id_hex ?? null,
      name:
        fleetAgent?.display_name ||
        meshAgent?.display_name ||
        fleetAgent?.name ||
        meshAgent?.name ||
        n.name ||
        n.overlay_ip ||
        n.id.slice(-6),
      online: fleetAgent ? fleetAgent.is_online : meshAgent?.last_presence === 'online',
      presence,
      relay_home: fleetAgent?.relay_home ?? meshAgent?.relay_home ?? n.relay_home ?? null,
      version: fleetAgent?.agent_version ?? meshAgent?.agent_version ?? null,
      os: fleetAgent?.os ?? meshAgent?.os ?? null,
      last_seen_at: fleetAgent?.last_seen_at ?? n.last_seen_at ?? null,
      overlay_ip: n.overlay_ip ?? null,
      public_ip: showFleet.value ? (fleetAgent?.public_ip ?? null) : null,
      physical_public_ip: showFleet.value ? (fleetAgent?.physical_public_ip ?? null) : null,
      country_code: fleetAgent?.country_code ?? null,
      country: fleetAgent?.country ?? null,
      region: fleetAgent?.region ?? null,
      city: fleetAgent?.city ?? null,
      lat: fleetAgent?.lat ?? null,
      lon: fleetAgent?.lon ?? null,
      accuracy_radius_km: fleetAgent?.accuracy_radius_km ?? null,
      geo_level: fleetAgent?.geo_level ?? null,
      zone_id: fleetAgent?.effective_zone_id ?? fleetAgent?.pinned_zone_id ?? null,
      zone_name: fleetAgent?.effective_zone_name ?? null,
      zone_pinned: Boolean(fleetAgent?.pinned_zone_id),
      is_gateway: Boolean(fleetAgent?.peer_relay_policy?.serve),
      management_path: mp
        ? { mode: mp.mode, gatewayName: mp.gateway_name ?? null, entries: mp.entries }
        : null,
    }
  })
})
const meshEdges = computed(() => currentMesh.value?.edges ?? [])
const centerName = computed(() => currentMesh.value?.center?.name ?? 'meshharbor.itachi.fans')
const centerCountryCode = computed(() => currentMesh.value?.center?.country_code ?? null)

function onMeshSelect(nodeId: string) {
  const agentHex = currentMesh.value?.nodes?.find((n) => n.id === nodeId)?.agent_id_hex
  if (agentHex && showFleet.value) {
    router.push(`/tenant/${tenantId.value}/devices`)
  }
}
let dirtyTenant = false
let lastLoadedTenantId = ''

watch(
  tenantId,
  (tid, prevTid) => {
    if (!tid) return
    if (!isActive.value) {
      if (tid !== lastLoadedTenantId) dirtyTenant = true
      return
    }
    lastLoadedTenantId = tid
    dirtyTenant = false
    if (prevTid && prevTid !== tid) {
      // Cancel any in-flight poll tick for the previous tenant and reset cadence.
      statsPolling.start()
      if (showFleet.value) {
        agentStore.fetchAgents(tid).catch(() => {})
        if (caps.has('network')) tunnelClientStore.fetchTunnelClients(tid)
      }
    }
    void statsStore.fetchOverview(tid)
    void statsStore.fetchMesh(tid)
  },
  { immediate: true },
)

onActivate(() => {
  const tid = tenantId.value
  if (!tid) return
  if (dirtyTenant || tid !== lastLoadedTenantId) {
    const switched = Boolean(lastLoadedTenantId && lastLoadedTenantId !== tid)
    dirtyTenant = false
    lastLoadedTenantId = tid
    if (switched) {
      statsPolling.start()
    }
    void statsStore.fetchOverview(tid)
    void statsStore.fetchMesh(tid)
    if (showFleet.value) {
      agentStore.fetchAgents(tid).catch(() => {})
      if (caps.has('network')) tunnelClientStore.fetchTunnelClients(tid)
    }
  }
})

onMounted(() => {
  if (tenantId.value) {
    if (showFleet.value) {
      agentStore.fetchAgents(tenantId.value).catch(() => {})
      if (caps.has('network')) tunnelClientStore.fetchTunnelClients(tenantId.value)
    }
  }
})
</script>

<style scoped>
.tenant-dashboard {
  max-width: 1280px;
  margin-inline: auto;
}

.dash-section-title {
  font-size: 0.9rem !important;
  font-weight: 600 !important;
  letter-spacing: -0.008em;
  color: rgba(var(--v-theme-on-surface), 0.76);
}

.dash-kpi-card,
.dash-surface-card,
.dash-nav-tile {
  background: var(--mh-surface) !important;
  border: 1px solid var(--mh-hairline) !important;
  border-radius: var(--mh-radius-lg) !important;
  box-shadow: var(--mh-card-shadow) !important;
  transition:
    border-color 150ms ease-out,
    box-shadow 150ms ease-out,
    background-color 150ms ease-out;
}

.dash-kpi-card:hover,
.dash-nav-tile:hover {
  border-color: var(--mh-border-hover) !important;
  box-shadow: var(--mh-card-shadow-hover) !important;
}

.dash-surface-card:hover {
  border-color: var(--mh-border-strong) !important;
}

.dash-kpi-icon--primary {
  color: var(--mh-primary-ink) !important;
  background: var(--mh-tonal-primary-bg) !important;
  border-color: rgba(var(--v-theme-primary), 0.22) !important;
}

.dash-kpi-icon--success {
  color: var(--mh-success-ink) !important;
  background: var(--mh-tonal-success-bg) !important;
  border-color: rgba(var(--v-theme-success), 0.22) !important;
}

.dash-metric-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 10px;
  border-radius: 999px;
  font-size: 0.84rem;
  font-weight: 600;
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
}

.dash-nav-tile {
  height: 100%;
}

.dash-nav-tile:hover {
  background: var(--mh-tile-hover) !important;
}

.dash-nav-tile__head {
  display: flex;
  align-items: center;
  gap: 10px;
}

.dash-nav-tile .mh-tile-icon {
  background: var(--mh-tile-bg);
  border: 1px solid var(--mh-border-strong);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.82);
  flex-shrink: 0;
  transition:
    background-color 150ms ease-out,
    border-color 150ms ease-out,
    color 150ms ease-out;
}

.dash-nav-tile:hover .mh-tile-icon {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.26);
  color: var(--mh-primary-ink);
}

@media (prefers-reduced-motion: reduce) {
  .dash-kpi-card,
  .dash-surface-card,
  .dash-nav-tile,
  .dash-nav-tile .mh-tile-icon {
    transition: none;
  }
}
</style>
