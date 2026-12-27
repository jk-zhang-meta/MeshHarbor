<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center flex-wrap mb-2 mb-md-4" style="gap: 12px">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.obs.title') }}</h1>
        <p class="text-subtitle-2 text-medium-emphasis mb-0">
          {{ t('mh.obs.subtitle') }}
        </p>
      </div>
      <v-spacer />
      <range-picker v-if="isPlatformAdmin" v-model="range" />
    </div>

    <v-alert v-if="!isPlatformAdmin" type="info" variant="tonal" class="mt-4">
      {{ t('mh.obs.adminOnly') }}
    </v-alert>

    <template v-else>
      <v-alert v-if="loadError" type="error" variant="tonal" density="compact" class="mb-4">
        {{ t('mh.obs.loadError') }}
      </v-alert>

      <!-- ── Relay fleet ─────────────────────────────────────────────── -->
      <h2 class="text-h6 mb-2">{{ t('mh.obs.relay.title') }}</h2>
      <v-row dense>
        <v-col
          v-for="r in regionCards"
          :key="r.id"
          cols="12"
          sm="6"
          md="4"
          lg="3"
        >
          <v-card
            :variant="r.id === selectedRegion ? 'tonal' : 'elevated'"
            hover
            @click="selectedRegion = r.id"
          >
            <v-card-text>
              <div class="d-flex align-center">
                <span class="text-subtitle-1 font-weight-medium">{{ r.id }}</span>
                <span v-if="r.workers > 1" class="text-caption text-medium-emphasis ml-2">
                  {{ t('mh.obs.relay.workers', { n: r.workers }) }}
                </span>
                <v-spacer />
                <v-chip
                  v-if="!r.monitored"
                  size="x-small"
                  color="grey"
                  variant="tonal"
                >{{ t('mh.obs.relay.st.notMonitored') }}</v-chip>
                <v-chip
                  v-else-if="r.healthy === false"
                  size="x-small"
                  color="error"
                >{{ t('mh.obs.relay.st.down') }}</v-chip>
                <v-chip v-else-if="r.busy" size="x-small" color="warning">{{ t('mh.obs.relay.st.busy') }}</v-chip>
                <v-chip v-else size="x-small" color="success" variant="tonal">{{ t('mh.obs.relay.st.ok') }}</v-chip>
              </div>
              <div class="text-caption text-medium-emphasis mt-1" style="min-height: 40px">
                <template v-if="r.monitored && r.latest">
                  {{
                    t('mh.obs.relay.metricLine1', {
                      load: fmt(r.latest.load1),
                      tx: fmt(r.latest.tx_mbps),
                      rx: fmt(r.latest.rx_mbps),
                    })
                  }}<br />
                  {{
                    t('mh.obs.relay.metricLine2', {
                      mem: fmtPct(r.latest.mem_available_pct),
                      allocs: fmt(r.latest.allocations),
                      derp: fmt(r.latest.derp_registrations),
                    })
                  }}
                  <br />
                  {{ t('mh.obs.relay.pollRtt', { rtt: fmt(r.latest.poll_rtt_ms) }) }}
                  <template v-if="r.agentRtt">
                    · {{ t('mh.obs.relay.fleetRtt', { rtt: fmt(r.agentRtt) }) }}
                  </template>
                </template>
                <template v-else-if="!r.monitored">
                  {{ t('mh.obs.relay.noStatsEndpoint') }}
                </template>
                <template v-else>{{ t('mh.obs.relay.noSamples') }}</template>
              </div>
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>

      <v-row v-if="selectedRegion && chartsReady" class="mt-1">
        <v-col cols="12" md="6">
          <v-card>
            <v-card-title class="text-subtitle-1">
              {{ t('mh.obs.relay.availTitle', { region: selectedRegion }) }}
            </v-card-title>
            <v-card-text>
              <time-series-chart
                :points="history?.series ?? []"
                :series="availSeries"
              />
            </v-card-text>
          </v-card>
        </v-col>
        <v-col cols="12" md="6">
          <v-card>
            <v-card-title class="text-subtitle-1">
              {{ t('mh.obs.relay.loadTitle', { region: selectedRegion }) }}
            </v-card-title>
            <v-card-text>
              <time-series-chart
                :points="history?.series ?? []"
                :series="loadSeries"
              />
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>

      <!-- ── Relay usage ─────────────────────────────────────────────── -->
      <div class="d-flex align-center mt-6 mb-2" style="gap: 12px">
        <h2 class="text-h6">{{ t('mh.obs.usage.title') }}</h2>
        <span class="text-caption text-medium-emphasis">
          {{ t('mh.obs.usage.measuredOver', { range }) }}
        </span>
      </div>

      <v-row dense>
        <v-col cols="12" sm="6" md="4">
          <v-card>
            <v-card-text>
              <div class="text-caption text-medium-emphasis">{{ t('mh.obs.usage.relayedConnections') }}</div>
              <div class="text-h5">
                <template v-if="relayedPct !== null">{{ relayedPct }}%</template>
                <span v-else class="text-medium-emphasis text-h6">{{ t('mh.obs.usage.noReporters') }}</span>
              </div>
              <div class="text-caption text-medium-emphasis mt-1">
                {{ t('mh.obs.usage.relayedHint') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>

        <v-col v-for="m in fleetMeters" :key="m.key" cols="12" sm="6" md="4">
          <v-card>
            <v-card-text>
              <div class="text-caption text-medium-emphasis">{{ m.label }}</div>
              <div v-if="!m.monitored" class="text-h6 text-medium-emphasis">
                {{ t('mh.obs.relay.st.notMonitored') }}
              </div>
              <div v-else class="text-h5">{{ m.total }}</div>
              <div class="text-caption text-medium-emphasis mt-1">
                <template v-if="!m.monitored">{{ m.why }}</template>
                <template v-else>{{ t('mh.obs.usage.volumeOverRange', { range }) }}</template>
              </div>
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>

      <!-- ── Orgs ────────────────────────────────────────────────────── -->
      <div class="d-flex align-center mt-6 mb-2" style="gap: 12px">
        <h2 class="text-h6">{{ t('mh.obs.orgs.title') }}</h2>
        <span class="text-caption text-medium-emphasis">
          {{ t('mh.obs.orgs.countOf', { shown: orgRows.length, total: allOrgRows.length }) }}
        </span>
        <v-spacer />
        <v-switch
          v-model="showInactiveOrgs"
          density="compact"
          hide-details
          color="primary"
          :label="t('mh.obs.orgs.showInactive', { n: inactiveCount })"
        />
      </div>
      <v-card>
        <v-table density="compact" class="table-stack-xs table-stack-xs--compact">
          <thead>
            <tr>
              <th>{{ t('mh.obs.orgs.col.org') }}</th>
              <th class="text-right">{{ t('mh.obs.orgs.col.members') }}</th>
              <th class="text-right">{{ t('mh.obs.orgs.col.machinesOnline') }}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            <tr v-for="o in orgRows" :key="o.id" :class="{ 'text-medium-emphasis': !o.active }">
              <td>
                {{ o.name }}
                <v-chip v-if="!o.active" size="x-small" variant="tonal" class="ml-2">
                  {{ t('mh.obs.orgs.idle') }}
                </v-chip>
              </td>
              <td class="text-right" :data-label="t('mh.obs.orgs.col.members')">{{ o.members }}</td>
              <td class="text-right" :data-label="t('mh.obs.orgs.col.online')">{{ o.online }} / {{ o.total }}</td>
              <td class="text-right">
                <v-btn
                  size="x-small"
                  variant="tonal"
                  @click="selectOrg(o.id)"
                >{{ t('mh.obs.orgs.inspect') }}</v-btn>
              </td>
            </tr>
            <tr v-if="orgRows.length === 0">
              <td colspan="4" class="text-medium-emphasis">
                {{
                  allOrgRows.length
                    ? t('mh.obs.orgs.emptyFiltered')
                    : t('mh.obs.orgs.empty')
                }}
              </td>
            </tr>
          </tbody>
        </v-table>
      </v-card>

      <v-row v-if="selectedOrg && chartsReady" class="mt-1">
        <v-col cols="12" md="6">
          <v-card>
            <v-card-title class="text-subtitle-1">
              {{ t('mh.obs.orgs.machinesChartTitle', { org: orgName(selectedOrg) }) }}
            </v-card-title>
            <v-card-text>
              <time-series-chart
                :points="orgMachines?.series ?? []"
                :series="orgOnlineSeries"
                area
              />
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>

      <!-- ── Users / sessions ────────────────────────────────────────── -->
      <h2 class="text-h6 mt-6 mb-2">{{ t('mh.obs.sessions.title') }}</h2>
      <v-row>
        <v-col cols="12" md="8">
          <v-card>
            <v-card-title class="text-subtitle-1">{{ t('mh.obs.sessions.connections') }}</v-card-title>
            <v-card-text>
              <time-series-chart
                v-if="chartsReady"
                :points="users?.series ?? []"
                :series="sessionSeries"
                area
                :empty-text="t('mh.obs.sessions.emptyRange')"
              />
            </v-card-text>
          </v-card>
        </v-col>
        <v-col cols="12" md="4">
          <v-card>
            <v-card-title class="text-subtitle-1">{{ t('mh.obs.sessions.lengthTitle') }}</v-card-title>
            <v-card-text>
              <v-table density="compact">
                <tbody>
                  <tr v-for="d in durationRows" :key="d.label">
                    <td>{{ d.label }}</td>
                    <td class="text-right">{{ d.sessions }}</td>
                  </tr>
                  <tr v-if="!durationRows.length">
                    <td class="text-medium-emphasis">{{ t('mh.obs.sessions.empty') }}</td>
                  </tr>
                </tbody>
              </v-table>
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>

      <!-- ── Per-user usage (every org) ──────────────────────────────── -->
      <h2 class="text-h6 mt-6 mb-2">{{ t('mh.obs.people.title') }}</h2>
      <v-card>
        <v-card-subtitle class="pt-3">
          {{ t('mh.obs.people.subtitle') }}
        </v-card-subtitle>
        <v-card-text>
          <usage-panel v-if="chartsReady" scope="platform" :range="range" />
        </v-card-text>
      </v-card>
    </template>
  </v-container>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useAuthStore } from '@/stores/auth'
import {
  useStatsStore,
  type CostPayload,
  type OrgsPayload,
  type SeriesPayload,
  type SeriesPoint,
  type UsersPayload,
} from '@/stores/stats'
import { usePolling } from '@/composables/usePolling'
import { useDeferredMount, useViewActive } from '@/composables/useKeepAliveState'
import TimeSeriesChart from '@/components/stats/TimeSeriesChart.vue'
import UsagePanel from '@/components/stats/UsagePanel.vue'
import RangePicker, { type StatsRange } from '@/components/stats/RangePicker.vue'

defineOptions({ name: 'ObservabilityView' })

const { t, te } = useI18n()
const authStore = useAuthStore()
const statsStore = useStatsStore()
const { isActive, onActivate } = useViewActive()
const chartsReady = useDeferredMount({ frames: 1 })

const isPlatformAdmin = computed(() => authStore.user?.is_platform_admin === true)

const range = ref<StatsRange>('24h')
const selectedRegion = ref<string | null>(null)
const selectedOrg = ref<string | null>(null)
const history = ref<SeriesPayload | null>(null)
const orgs = ref<OrgsPayload | null>(null)
const orgMachines = ref<SeriesPayload | null>(null)
const users = ref<UsersPayload | null>(null)
const loadError = ref(false)

const availSeries = computed(() => [
  { key: 'healthy_pct', label: t('mh.obs.relay.series.healthyPct') },
  { key: 'poll_rtt_ms', label: t('mh.obs.relay.series.pollRtt') },
])
const loadSeries = computed(() => [
  { key: 'load1', label: t('mh.obs.relay.series.load1') },
  { key: 'tx_mbps', label: t('mh.obs.relay.series.txMbps') },
  { key: 'rx_mbps', label: t('mh.obs.relay.series.rxMbps') },
  { key: 'allocations', label: t('mh.obs.relay.series.turnAllocs') },
])
const orgOnlineSeries = computed(() => [{ key: 'online', label: t('mh.obs.orgs.seriesOnline') }])
const sessionSeries = computed(() => [
  { key: 'sessions', label: t('mh.obs.sessions.seriesSessions') },
  { key: 'users', label: t('mh.obs.sessions.seriesUsers') },
])

const DURATION_KEYS: Record<string, string> = {
  '0': 'mh.obs.sessions.dur.lt1m',
  '60': 'mh.obs.sessions.dur.1to5m',
  '300': 'mh.obs.sessions.dur.5to15m',
  '900': 'mh.obs.sessions.dur.15to60m',
  '3600': 'mh.obs.sessions.dur.1to4h',
  '14400': 'mh.obs.sessions.dur.4to24h',
  '86400+': 'mh.obs.sessions.dur.gt24h',
}
const durationRows = computed(() =>
  (users.value?.durations ?? []).map((d) => ({
    label: DURATION_KEYS[d.bucket] ? t(DURATION_KEYS[d.bucket]) : d.bucket,
    sessions: d.sessions,
  })),
)

async function loadRelayCurrent() {
  if (!isPlatformAdmin.value) return
  try {
    await statsStore.fetchRelayCurrent()
    loadError.value = false
  } catch {
    loadError.value = true
  }
  if (!selectedRegion.value) {
    const first = regionCards.value.find((r) => r.monitored)
    if (first) selectedRegion.value = first.id
  }
}
usePolling(loadRelayCurrent, 15_000)
watch(isPlatformAdmin, (v) => {
  if (v) void loadRelayCurrent()
})

interface RegionCard {
  id: string
  enabled: boolean
  monitored: boolean
  workers: number
  busy: boolean
  healthy?: boolean
  latest?: SeriesPoint & { healthy?: boolean }
  agentRtt?: number
}
const regionCards = computed<RegionCard[]>(() => {
  const cur = statsStore.relayCurrent
  if (!cur?.regions) return []
  const latestBy = new Map((cur.latest ?? []).map((l) => [String(l.region), l]))
  const rttBy = new Map((cur.agent_rtt ?? []).map((r) => [r.region, r.rtt_avg_ms]))
  return cur.regions.map((r) => {
    const latest = latestBy.get(r.id)
    return {
      id: r.id,
      enabled: r.enabled,
      monitored: r.monitored,
      workers: r.workers ?? 1,
      busy: r.busy,
      healthy: latest?.healthy,
      latest,
      agentRtt: rttBy.get(r.id),
    }
  })
})

let dirtyRelayHistory = false
let dirtySummary = false

async function fetchSelectedRegionHistory() {
  if (!isPlatformAdmin.value || !selectedRegion.value) return
  dirtyRelayHistory = false
  history.value = await statsStore
    .fetchRelayHistory(selectedRegion.value, range.value)
    .catch(() => null)
}

watch(
  [selectedRegion, range, isPlatformAdmin],
  async () => {
    if (!isActive.value) {
      dirtyRelayHistory = true
      return
    }
    await fetchSelectedRegionHistory()
  },
  { immediate: true },
)

const relayUsage = ref<CostPayload | null>(null)

function gb(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined) return '—'
  return `${(bytes / 1e9).toFixed(2)} GB`
}

const relayedPct = computed<number | null>(() => {
  const f = relayUsage.value?.carrier_mix?.relayed_fraction
  return f === null || f === undefined ? null : Math.round(f * 1000) / 10
})

const fleetMeters = computed(() =>
  Object.entries(relayUsage.value?.meters ?? {})
    .filter(([key]) => key !== 'sfu_participant_seconds')
    .map(([key, m]) => {
      const labelKey = `mh.obs.usage.meter.${key}`
      return {
        key,
        label: te(labelKey) ? t(labelKey) : key,
        monitored: m.monitored !== false,
        why: m.why ?? '',
        total: gb(m.total),
      }
    }),
)

async function fetchSummaryBlocks() {
  if (!isPlatformAdmin.value) return
  dirtySummary = false
  let failed = false
  orgs.value = await statsStore.fetchOrgs().catch(() => {
    failed = true
    return null
  })
  relayUsage.value = await statsStore.fetchCost(range.value).catch(() => {
    failed = true
    return null
  })
  users.value = await statsStore.fetchUsers(range.value).catch(() => {
    failed = true
    return null
  })
  loadError.value = failed
  if (selectedOrg.value) await selectOrg(selectedOrg.value)
}

watch(
  [isPlatformAdmin, range],
  async () => {
    if (!isActive.value) {
      dirtySummary = true
      return
    }
    await fetchSummaryBlocks()
  },
  { immediate: true },
)

onActivate(() => {
  if (dirtyRelayHistory) void fetchSelectedRegionHistory()
  if (dirtySummary) void fetchSummaryBlocks()
})

interface OrgRow {
  id: string
  name: string
  online: number
  total: number
  members: number
  active: boolean
}

const showInactiveOrgs = ref(false)

const allOrgRows = computed<OrgRow[]>(() => {
  const o = orgs.value
  if (!o?.tenants) return []
  const m = new Map((o.machines ?? []).map((x) => [x.tenant_id, x]))
  const mem = new Map((o.members ?? []).map((x) => [x.tenant_id, x]))
  return o.tenants
    .map((tenant) => {
      const total = m.get(tenant.id)?.total ?? 0
      const members = mem.get(tenant.id)?.members ?? 0
      return {
        id: tenant.id,
        name: tenant.name,
        online: m.get(tenant.id)?.online ?? 0,
        total,
        members,
        active: total > 0 || members > 2,
      }
    })
    .sort(
      (a, b) =>
        Number(b.active) - Number(a.active) ||
        b.online - a.online ||
        b.total - a.total ||
        a.name.localeCompare(b.name),
    )
})
const inactiveCount = computed(() => allOrgRows.value.filter((o) => !o.active).length)
const orgRows = computed(() =>
  showInactiveOrgs.value ? allOrgRows.value : allOrgRows.value.filter((o) => o.active),
)
function orgName(id: string): string {
  return orgRows.value.find((o) => o.id === id)?.name ?? id
}
async function selectOrg(id: string) {
  selectedOrg.value = id
  orgMachines.value = await statsStore.fetchAdminMachines(id, range.value).catch(() => null)
}

function fmt(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${Math.round(v * 10) / 10}` : '—'
}
function fmtPct(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${Math.round(v * 100)}%` : '—'
}
</script>
