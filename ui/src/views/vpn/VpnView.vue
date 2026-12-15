<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 vpn-view">
    <!-- Top Header -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div>
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="text-h5 font-weight-semibold">{{ t('mh.vpn.title') }}</h1>
          <v-chip
            v-if="vpnStore.topology"
            size="small"
            variant="tonal"
            :color="vpnStore.isAdmin ? 'primary' : 'default'"
          >
            {{ vpnStore.isAdmin ? t('mh.vpn.badge.admin') : t('mh.vpn.badge.member') }}
          </v-chip>
          <v-chip
            v-if="vpnStore.topology"
            size="small"
            variant="outlined"
            class="text-mono"
          >
            rev {{ vpnStore.topology.credential_rev }}
          </v-chip>
        </div>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.vpn.subtitle') }}
        </p>
      </div>

      <div class="d-flex align-center ga-2">
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-refresh"
          :loading="vpnStore.loadingTopology || vpnStore.loadingAdmin"
          @click="refreshAll"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>
    </div>

    <v-alert
      v-if="!tenantId"
      type="info"
      variant="tonal"
      class="mb-4"
    >
      {{ t('mh.vpn.selectOrgFirst') }}
    </v-alert>

    <template v-else>
      <v-alert
        v-if="vpnStore.error"
        type="error"
        variant="tonal"
        density="compact"
        class="mb-4"
      >
        {{ vpnStore.error }}
      </v-alert>

      <!-- Apple-Native KPI Summary Ribbon -->
      <div class="vpn-kpi-strip mb-4">
        <v-card variant="outlined" class="pa-3">
          <div class="text-caption text-medium-emphasis">{{ t('mh.vpn.kpi.visibleExits') }}</div>
          <div class="text-h6 font-weight-semibold text-mono">
            {{ onlineExitCount }}<span class="text-medium-emphasis text-body-2">/{{ vpnStore.exits.length }}</span>
          </div>
        </v-card>
        <v-card variant="outlined" class="pa-3">
          <div class="text-caption text-medium-emphasis">{{ t('mh.vpn.kpi.availableEntries') }}</div>
          <div class="text-h6 font-weight-semibold text-mono">
            {{ onlineEntryCount }}<span class="text-medium-emphasis text-body-2">/{{ vpnStore.entries.length }}</span>
          </div>
        </v-card>
        <v-card variant="outlined" class="pa-3">
          <div class="text-caption text-medium-emphasis">{{ t('mh.vpn.kpi.directExit') }}</div>
          <div class="text-subtitle-1 font-weight-semibold">
            {{ vpnStore.topology?.allow_direct_exit ? t('mh.vpn.kpi.allowed') : t('mh.vpn.kpi.entryOnly') }}
          </div>
        </v-card>
        <v-card variant="outlined" class="pa-3">
          <div class="text-caption text-medium-emphasis">{{ t('mh.vpn.kpi.gateways') }}</div>
          <div class="text-h6 font-weight-semibold text-mono">
            {{ vpnStore.manageableGateways.length }}
          </div>
        </v-card>
      </div>

      <!-- Apple-Native User Quota & Usage Strip (Xboard Quotas) -->
      <v-card
        v-if="vpnStore.topology"
        variant="outlined"
        class="mb-4 vpn-quota-card"
        data-testid="vpn-quota-bar"
      >
        <v-card-text class="pa-3">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2">
            <div class="d-flex align-center flex-wrap ga-2">
              <v-icon size="18" :color="quotaStatusColor">mdi-gauge</v-icon>
              <span class="text-body-2 font-weight-medium">{{ quotaSummaryText }}</span>
              <v-chip
                v-if="usageSummary?.suspended"
                size="x-small"
                color="error"
                variant="tonal"
              >
                {{ t('mh.vpn.quota.suspended') }}
              </v-chip>
              <v-chip
                v-if="usageSummary?.quota_exceeded"
                size="x-small"
                color="error"
                variant="tonal"
              >
                {{ t('mh.vpn.quota.exceeded') }}
              </v-chip>
              <v-chip
                v-if="usageExpiryText"
                size="x-small"
                variant="outlined"
                class="text-mono"
              >
                {{ t('mh.vpn.quota.expires', { date: usageExpiryText }) }}
              </v-chip>
            </div>
            <div v-if="multipliedNodes.length" class="d-flex align-center flex-wrap ga-1">
              <v-chip
                v-for="node in multipliedNodes"
                :key="node.node_id"
                size="x-small"
                variant="tonal"
                color="warning"
                class="text-mono"
              >
                {{ node.name }} · {{ formatMultiplierBadge(node.traffic_multiplier) }}
              </v-chip>
            </div>
          </div>
          <v-progress-linear
            v-if="quotaPercent !== null"
            :model-value="quotaPercent"
            :color="quotaStatusColor"
            height="5"
            rounded
            class="mt-2"
          />
        </v-card-text>
      </v-card>

      <!-- Active Chain Path & Real RTT Summary (Multi-Hop + Legacy 2-Hop) -->
      <v-card
        v-if="vpnStore.topology && (vpnStore.activePaths.length || effectiveTransitChains.length)"
        variant="outlined"
        class="mb-4"
        data-testid="vpn-active-path-card"
      >
        <v-card-text class="pa-3">
          <div v-if="vpnStore.activePaths.length" class="d-flex flex-column ga-2">
            <div class="d-flex align-center justify-space-between">
              <div class="d-flex align-center ga-2">
                <v-icon size="18" color="primary">mdi-transit-connection-variant</v-icon>
                <span class="text-body-2 font-weight-semibold">
                  {{ t('mh.vpn.activePath.title') }}
                </span>
              </div>
              <v-chip size="x-small" variant="tonal">
                {{ vpnStore.activePaths.length }}
              </v-chip>
            </div>
            <div
              v-for="path in vpnStore.activePaths"
              :key="path.key"
              class="d-flex align-center justify-space-between flex-wrap ga-2 pa-2 rounded border"
            >
              <div class="text-truncate">
                <div class="d-flex align-center flex-wrap ga-2">
                  <span class="text-body-2 font-weight-medium">{{ path.target }}</span>
                  <v-chip
                    v-if="path.sourceLabel"
                    size="x-small"
                    variant="outlined"
                  >
                    {{ path.sourceLabel }}
                  </v-chip>
                  <v-chip
                    v-if="path.chain_name"
                    size="x-small"
                    color="primary"
                    variant="tonal"
                  >
                    {{ path.chain_name }}
                  </v-chip>
                </div>
                <div
                  class="text-caption text-medium-emphasis text-mono mt-1"
                  data-testid="vpn-active-path-summary"
                >
                  {{ formatActivePathLine(path) }}
                </div>
              </div>
              <div class="d-flex align-center ga-2">
                <v-chip
                  size="x-small"
                  variant="outlined"
                  class="text-mono"
                  data-testid="vpn-active-path-rtt"
                >
                  {{ formatRttMs(path.rtt_ms) }}
                </v-chip>
                <v-chip
                  size="x-small"
                  :color="path.healthy ? 'success' : 'error'"
                  variant="tonal"
                >
                  {{ path.healthy ? t('mh.vpn.status.healthy') : t('mh.vpn.status.degraded') }}
                </v-chip>
              </div>
            </div>
          </div>

          <div
            v-if="effectiveTransitChains.length"
            :class="vpnStore.activePaths.length ? 'mt-3 pt-3 border-t' : ''"
          >
            <div class="d-flex align-center justify-space-between mb-2">
              <div class="d-flex align-center ga-2">
                <v-icon size="16" color="secondary">mdi-routes</v-icon>
                <span class="text-caption font-weight-semibold text-medium-emphasis">
                  {{ t('mh.vpn.activePath.configuredChains') }}
                </span>
              </div>
              <v-chip size="x-small" variant="tonal">
                {{ effectiveTransitChains.length }}
              </v-chip>
            </div>
            <div class="d-flex flex-column ga-1">
              <div
                v-for="item in effectiveTransitChains"
                :key="item.key"
                class="d-flex align-center flex-wrap ga-2 text-caption"
              >
                <v-chip
                  size="x-small"
                  :color="item.index === 0 ? 'primary' : 'secondary'"
                  variant="tonal"
                >
                  {{
                    item.index === 0
                      ? t('mh.vpn.transit.primaryBadge', { index: 1 })
                      : t('mh.vpn.transit.backupBadge', { index: item.index + 1 })
                  }}
                </v-chip>
                <span class="font-weight-medium">{{ item.name }}</span>
                <template v-if="item.regions.length">
                  <v-chip
                    v-for="reg in item.regions"
                    :key="reg"
                    size="x-small"
                    variant="outlined"
                    class="text-mono"
                  >
                    {{ reg }}
                  </v-chip>
                </template>
                <v-chip v-else size="x-small" variant="tonal" class="text-mono">
                  {{ t('mh.vpn.transit.allRegions') }}
                </v-chip>
                <span class="text-mono text-medium-emphasis">{{ item.pathText }}</span>
                <v-chip
                  size="x-small"
                  :color="item.fallbackToAuto ? 'warning' : 'info'"
                  variant="outlined"
                >
                  {{
                    item.fallbackToAuto
                      ? t('mh.vpn.transit.autoFallbackChip')
                      : t('mh.vpn.transit.strictFailClosedChip')
                  }}
                </v-chip>
              </div>
            </div>
          </div>
        </v-card-text>
      </v-card>

      <!-- Section Tabs -->
      <v-tabs v-model="activeTab" color="primary" density="compact" class="mb-4">
        <v-tab value="profile" prepend-icon="mdi-tune-variant">
          {{ t('mh.vpn.tabs.profile') }}
        </v-tab>
        <v-tab value="gateways" prepend-icon="mdi-router-wireless">
          {{ t('mh.vpn.tabs.gateways') }}
          <v-chip
            v-if="vpnStore.manageableGateways.length"
            size="x-small"
            variant="tonal"
            class="ml-2"
          >
            {{ vpnStore.manageableGateways.length }}
          </v-chip>
        </v-tab>
        <v-tab v-if="vpnStore.isAdmin" value="admin-nodes" prepend-icon="mdi-server-network">
          {{ t('mh.vpn.tabs.adminNodes') }}
        </v-tab>
        <v-tab v-if="vpnStore.isAdmin" value="admin-transit" prepend-icon="mdi-transit-connection-variant">
          {{ t('mh.vpn.tabs.adminTransit') }}
        </v-tab>
        <v-tab v-if="vpnStore.isAdmin" value="admin-grants" prepend-icon="mdi-account-key-outline">
          {{ t('mh.vpn.tabs.adminGrants') }}
        </v-tab>
      </v-tabs>

      <!-- Tab 1: Personal Profile & Zero-Subscription Template Groups -->
      <template v-if="activeTab === 'profile'">
        <v-card variant="outlined" class="mb-4">
          <v-card-text class="pa-4">
            <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-3">
              <div>
                <div class="text-subtitle-1 font-weight-semibold">
                  {{ t('mh.vpn.profile.title') }}
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{ t('mh.vpn.profile.subtitle') }}
                </div>
              </div>
              <v-btn
                color="primary"
                size="small"
                prepend-icon="mdi-content-save"
                :loading="vpnStore.savingProfile"
                @click="saveProfile"
              >
                {{ t('mh.vpn.profile.saveBtn') }}
              </v-btn>
            </div>

            <v-alert
              v-if="profileSavedNotice"
              type="success"
              variant="tonal"
              density="compact"
              closable
              class="mb-3"
              @click:close="profileSavedNotice = null"
            >
              {{ profileSavedNotice }}
            </v-alert>

            <v-row dense>
              <v-col cols="12" sm="6" md="4">
                <div class="text-caption text-medium-emphasis mb-1">
                  {{ t('mh.vpn.controls.routeMode') }}
                </div>
                <v-btn-toggle
                  v-model="profileDraft.route_mode"
                  mandatory
                  density="compact"
                  color="primary"
                  variant="outlined"
                  divided
                >
                  <v-btn value="rule" size="small">{{ t('mh.vpn.routeMode.rule') }}</v-btn>
                  <v-btn value="global" size="small">{{ t('mh.vpn.routeMode.global') }}</v-btn>
                  <v-btn value="direct" size="small">{{ t('mh.vpn.routeMode.direct') }}</v-btn>
                </v-btn-toggle>
              </v-col>

              <v-col cols="12" sm="6" md="3">
                <v-select
                  v-model="profileDraft.ipv6_policy"
                  :label="t('mh.vpn.controls.ipv6Policy')"
                  :items="ipv6PolicyItems"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>

              <v-col cols="6" sm="6" md="2" class="d-flex align-center">
                <v-switch
                  v-model="profileDraft.cn_bypass"
                  :label="t('mh.vpn.controls.cnBypass')"
                  color="primary"
                  density="compact"
                  hide-details
                />
              </v-col>

              <v-col cols="6" sm="6" md="3" class="d-flex align-center">
                <v-switch
                  v-model="profileDraft.adblock_enabled"
                  :label="t('mh.vpn.controls.adblock')"
                  color="primary"
                  density="compact"
                  hide-details
                />
              </v-col>
            </v-row>
          </v-card-text>
        </v-card>

        <vpn-template-groups-card
          :topology="vpnStore.topology"
          :preset="profileDraft.template_preset"
          :group-selections="profileDraft.group_selections"
          :custom-rules="profileDraft.custom_rules"
          @update:preset="(val) => { profileDraft.template_preset = val }"
          @update:group-selections="(val) => { profileDraft.group_selections = val }"
          @update:custom-rules="(val) => { profileDraft.custom_rules = val }"
        />
      </template>

      <!-- Tab 2: Remote Router Gateways -->
      <vpn-gateway-tab
        v-else-if="activeTab === 'gateways'"
        :tenant-id="tenantId"
      />

      <!-- Admin Tab 3: Node Roles & Multi-Protocol Ingress -->
      <vpn-admin-nodes-tab
        v-else-if="activeTab === 'admin-nodes' && vpnStore.isAdmin"
        :tenant-id="tenantId"
      />

      <!-- Admin Tab 4: Transit Path Policies -->
      <vpn-admin-transit-tab
        v-else-if="activeTab === 'admin-transit' && vpnStore.isAdmin"
        :tenant-id="tenantId"
      />

      <!-- Admin Tab 5: Dual-Dimension Account Grants -->
      <vpn-admin-grants-tab
        v-else-if="activeTab === 'admin-grants' && vpnStore.isAdmin"
        :tenant-id="tenantId"
      />
    </template>
  </v-container>
</template>

<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  formatActivePathSummary,
  formatMultiplierBadge,
  formatRttMs,
  formatTrafficBytes,
  normalizeClientRegions,
  sortTransitChains,
  type PutVpnProfileRequest,
  type VpnRouteMode,
  type VpnUserProfileWire,
} from '@/api/vpn'
import { useTenantStore } from '@/stores/tenant'
import { useVpnStore, type VpnDisplayedActivePath } from '@/stores/vpn'
import VpnTemplateGroupsCard from '@/views/vpn/VpnTemplateGroupsCard.vue'
import VpnGatewayTab from '@/views/vpn/VpnGatewayTab.vue'
import VpnAdminNodesTab from '@/views/vpn/VpnAdminNodesTab.vue'
import VpnAdminTransitTab from '@/views/vpn/VpnAdminTransitTab.vue'
import VpnAdminGrantsTab from '@/views/vpn/VpnAdminGrantsTab.vue'

const { t } = useI18n()
const route = useRoute()
const tenantStore = useTenantStore()
const vpnStore = useVpnStore()

const tenantId = computed(
  () => (route.params.tenantId as string | undefined) || tenantStore.current?.id || '',
)

const activeTab = ref<string>('profile')
const profileSavedNotice = ref<string | null>(null)

const profileDraft = reactive<{
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  adblock_enabled: boolean
  cn_bypass: boolean
  ipv6_policy: string
}>({
  route_mode: 'rule',
  template_preset: 'full',
  group_selections: {},
  custom_rules: [],
  adblock_enabled: false,
  cn_bypass: true,
  ipv6_policy: 'prefer_ipv4',
})

const ipv6PolicyItems = computed(() => [
  { value: 'prefer_ipv4', title: t('mh.vpn.ipv6.preferIpv4') },
  { value: 'dual_stack', title: t('mh.vpn.ipv6.dualStack') },
  { value: 'disable', title: t('mh.vpn.ipv6.disable') },
])

const onlineExitCount = computed(() => vpnStore.exits.filter((e) => e.online).length)
const onlineEntryCount = computed(() => vpnStore.entries.filter((e) => e.online).length)

const usageSummary = computed(() => vpnStore.topology?.usage ?? null)

function resolveNodeName(nodeId: string): string {
  const exit = vpnStore.exits.find((e) => e.node_id === nodeId)
  if (exit) return exit.name
  const entry = vpnStore.entries.find((e) => e.node_id === nodeId)
  if (entry) return entry.name
  const adminNode = vpnStore.adminNodes.find((n) => n.node_id === nodeId)
  if (adminNode) return adminNode.name
  return nodeId
}

function formatActivePathLine(path: VpnDisplayedActivePath): string {
  return formatActivePathSummary(
    {
      ...path,
      chain_name: null,
    },
    {
      viaLabel: (hops) => t('mh.vpn.path.viaEntry', { entry: hops }),
      directLabel: t('mh.vpn.path.direct'),
      resolveNodeName,
    },
  )
}

const effectiveTransitChains = computed(() => {
  const out: {
    key: string
    index: number
    name: string
    regions: string[]
    pathText: string
    fallbackToAuto: boolean
  }[] = []
  for (const pol of vpnStore.topologyTransitPolicies) {
    const sorted = sortTransitChains(pol.transit_chains)
    if (!sorted.length) continue
    const exitLabel = pol.target_exit_node_id
      ? resolveNodeName(pol.target_exit_node_id)
      : t('mh.vpn.transit.exitSuffix')
    const fallbackToAuto = pol.fallback_to_auto === true
    sorted.forEach((chain, idx) => {
      out.push({
        key: `${pol.id}:${idx}:${chain.name}`,
        index: idx,
        name: chain.name || t('mh.vpn.transit.defaultChainName', { index: idx + 1 }),
        regions: normalizeClientRegions(chain.client_regions),
        pathText: [...chain.hop_node_ids.map(resolveNodeName), exitLabel].join(' → '),
        fallbackToAuto,
      })
    })
  }
  return out
})

const multipliedNodes = computed(() => {
  const seen = new Set<string>()
  const out = []
  for (const n of [...vpnStore.exits, ...vpnStore.entries]) {
    if (seen.has(n.node_id)) continue
    seen.add(n.node_id)
    if (formatMultiplierBadge(n.traffic_multiplier)) {
      out.push(n)
    }
  }
  return out
})

const quotaPercent = computed<number | null>(() => {
  const u = usageSummary.value
  if (!u || !u.traffic_quota_bytes || u.traffic_quota_bytes <= 0) return null
  return Math.min(100, Math.round((u.traffic_used_bytes / u.traffic_quota_bytes) * 100))
})

const quotaStatusColor = computed(() => {
  const u = usageSummary.value
  if (u?.suspended || u?.quota_exceeded) return 'error'
  if (quotaPercent.value !== null && quotaPercent.value >= 85) return 'warning'
  return 'primary'
})

const usageExpiryText = computed(() => {
  const ms = usageSummary.value?.expires_at_ms
  if (!ms || ms <= 0) return ''
  try {
    return new Date(ms).toLocaleDateString()
  } catch {
    return ''
  }
})

const quotaSummaryText = computed(() => {
  const topo = vpnStore.topology
  const u = usageSummary.value
  if (!topo) return ''
  if (topo.is_admin && (!u || (!u.traffic_quota_bytes && !u.speed_limit_mbps && !u.device_limit))) {
    return t('mh.vpn.quota.unlimitedAdmin')
  }
  if (!u) return t('mh.vpn.quota.unlimited')
  const parts: string[] = []
  if (u.traffic_quota_bytes && u.traffic_quota_bytes > 0) {
    parts.push(
      t('mh.vpn.quota.usedOf', {
        used: formatTrafficBytes(u.traffic_used_bytes),
        quota: formatTrafficBytes(u.traffic_quota_bytes),
      }),
    )
  } else {
    parts.push(
      t('mh.vpn.quota.usedUnlimited', {
        used: formatTrafficBytes(u.traffic_used_bytes),
      }),
    )
  }
  if (u.speed_limit_mbps && u.speed_limit_mbps > 0) {
    parts.push(t('mh.vpn.quota.speedLimit', { mbps: u.speed_limit_mbps }))
  } else {
    parts.push(t('mh.vpn.quota.speedUnlimited'))
  }
  if (u.device_limit && u.device_limit > 0) {
    parts.push(
      t('mh.vpn.quota.devicesOf', {
        active: u.active_devices,
        limit: u.device_limit,
      }),
    )
  } else {
    parts.push(t('mh.vpn.quota.devicesActive', { active: u.active_devices }))
  }
  if (u.traffic_reset_day >= 1 && u.traffic_reset_day <= 28) {
    parts.push(t('mh.vpn.quota.resetDay', { day: u.traffic_reset_day }))
  }
  return parts.join(' · ')
})

const loadedProfileRevision = ref<number>(0)
const loadedProfileBaseline = ref<PutVpnProfileRequest | null>(null)

function snapshotProfileFields(p: VpnUserProfileWire): PutVpnProfileRequest {
  return {
    route_mode: p.route_mode || 'rule',
    template_preset: p.template_preset || 'full',
    group_selections: { ...(p.group_selections || {}) },
    custom_rules: [...(p.custom_rules || [])],
    adblock_enabled: Boolean(p.adblock_enabled),
    cn_bypass: p.cn_bypass !== false,
    ipv6_policy: p.ipv6_policy || 'prefer_ipv4',
  }
}

function hydrateProfile(p: VpnUserProfileWire | null | undefined) {
  if (!p) return
  const fields = snapshotProfileFields(p)
  profileDraft.route_mode = fields.route_mode
  profileDraft.template_preset = fields.template_preset
  profileDraft.group_selections = { ...fields.group_selections }
  profileDraft.custom_rules = [...fields.custom_rules]
  profileDraft.adblock_enabled = fields.adblock_enabled
  profileDraft.cn_bypass = fields.cn_bypass
  profileDraft.ipv6_policy = fields.ipv6_policy
  loadedProfileRevision.value = typeof p.revision === 'number' ? p.revision : 0
  loadedProfileBaseline.value = fields
}

async function loadAll(tid: string) {
  if (!tid) return
  const topo = await vpnStore.fetchTopology(tid)
  if (topo?.profile) {
    hydrateProfile(topo.profile)
  }
  if (topo?.is_admin) {
    await vpnStore.fetchAdminData(tid).catch(() => {})
  } else if (activeTab.value.startsWith('admin-')) {
    activeTab.value = 'profile'
  }
}

async function refreshAll() {
  if (!tenantId.value) return
  await loadAll(tenantId.value)
}

function mergeProfileDraftOntoLatest(
  latest: VpnUserProfileWire,
  base: PutVpnProfileRequest | null,
  draft: PutVpnProfileRequest,
): PutVpnProfileRequest {
  const merged = snapshotProfileFields(latest)
  if (!base) {
    return {
      ...draft,
      group_selections: { ...draft.group_selections },
      custom_rules: [...draft.custom_rules],
      expected_revision: latest.revision,
    }
  }
  if (draft.route_mode !== base.route_mode) merged.route_mode = draft.route_mode
  if (draft.template_preset !== base.template_preset) merged.template_preset = draft.template_preset
  if (draft.adblock_enabled !== base.adblock_enabled) merged.adblock_enabled = draft.adblock_enabled
  if (draft.cn_bypass !== base.cn_bypass) merged.cn_bypass = draft.cn_bypass
  if (draft.ipv6_policy !== base.ipv6_policy) merged.ipv6_policy = draft.ipv6_policy
  if (JSON.stringify(draft.custom_rules) !== JSON.stringify(base.custom_rules)) {
    merged.custom_rules = [...draft.custom_rules]
  }
  const allGroupKeys = new Set([
    ...Object.keys(base.group_selections),
    ...Object.keys(draft.group_selections),
  ])
  for (const key of allGroupKeys) {
    if (draft.group_selections[key] !== base.group_selections[key]) {
      if (draft.group_selections[key] === undefined) {
        delete merged.group_selections[key]
      } else {
        merged.group_selections[key] = draft.group_selections[key]
      }
    }
  }
  merged.expected_revision = latest.revision
  return merged
}

async function saveProfile() {
  if (!tenantId.value) return
  profileSavedNotice.value = null
  const intendedDraft: PutVpnProfileRequest = {
    route_mode: profileDraft.route_mode,
    template_preset: profileDraft.template_preset,
    group_selections: { ...profileDraft.group_selections },
    custom_rules: [...profileDraft.custom_rules],
    adblock_enabled: profileDraft.adblock_enabled,
    cn_bypass: profileDraft.cn_bypass,
    ipv6_policy: profileDraft.ipv6_policy,
  }
  let req: PutVpnProfileRequest = {
    ...intendedDraft,
    group_selections: { ...intendedDraft.group_selections },
    custom_rules: [...intendedDraft.custom_rules],
    expected_revision: loadedProfileRevision.value,
  }
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      const saved = await vpnStore.saveProfile(tenantId.value, req)
      hydrateProfile(saved)
      profileSavedNotice.value = t('mh.vpn.profile.savedNotice', { rev: saved.revision })
      return
    } catch (err) {
      const status = (err as { status?: number } | null)?.status
      if (status !== 409 || attempt === 2) {
        throw err
      }
      const topo = await vpnStore.fetchTopology(tenantId.value)
      if (!topo?.profile) {
        throw err
      }
      req = mergeProfileDraftOntoLatest(topo.profile, loadedProfileBaseline.value, intendedDraft)
      loadedProfileRevision.value = topo.profile.revision
    }
  }
}

watch(
  tenantId,
  (tid) => {
    profileSavedNotice.value = null
    if (tid) {
      void loadAll(tid)
    } else {
      vpnStore.reset()
    }
  },
  { immediate: true },
)
</script>

<style scoped>
.vpn-kpi-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 12px;
}
</style>
