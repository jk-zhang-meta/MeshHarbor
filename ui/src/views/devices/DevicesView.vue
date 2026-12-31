<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.nav.devices') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.devicesPage.subtitle') }}
        </p>
      </div>
      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn
          size="small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-shield-crown-outline"
          data-testid="devices-management-btn"
          @click="openManagementDrawer()"
        >
          {{ t('mh.mgmtDevices.title') }}
          <span
            v-if="managementDeviceCount > 0"
            class="ml-1 mh-tabular"
            data-testid="devices-management-count"
          >
            ({{ managementDeviceCount }})
          </span>
        </v-btn>
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-console-network-outline"
          data-testid="devices-open-ssh-drawer-btn"
          @click="openSshDrawer()"
        >
          {{ t('mh.sshDrawer.openBtn') }}
        </v-btn>
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-send-circle-outline"
          :to="tenantId ? `/tenant/${tenantId}/quickdrop` : '/quickdrop'"
          data-testid="devices-open-quickdrop-btn"
        >
          {{ t('mh.quickDrop.title') }}
        </v-btn>
      </div>
    </div>

    <!-- Device Class Axis (Own Devices Only) -->
    <div class="d-flex align-center flex-wrap ga-2 mb-3" data-testid="devices-class-pills-bar">
      <span class="text-caption text-medium-emphasis">{{ t('mh.deviceClass.filterLabel') }}:</span>
      <v-chip
        size="x-small"
        :variant="selectedClass === null ? 'flat' : 'tonal'"
        :color="selectedClass === null ? 'primary' : undefined"
        data-testid="devices-class-pill-all"
        @click="selectedClass = null"
      >
        {{ t('mh.deviceTags.all') }} ({{ classCounts.all }})
      </v-chip>
      <v-chip
        v-for="cls in DEVICE_CLASSES"
        :key="cls"
        size="x-small"
        :variant="selectedClass === cls ? 'flat' : 'tonal'"
        :color="selectedClass === cls ? 'primary' : undefined"
        :data-testid="`devices-class-pill-${cls}`"
        @click="selectedClass = selectedClass === cls ? null : cls"
      >
        {{ t(`mh.deviceClass.${cls}`) }} ({{ classCounts[cls] }})
      </v-chip>

      <!-- Quick 1-Stop Per-Device Hub trigger -->
      <v-menu v-if="filteredTargets.length > 0">
        <template #activator="{ props: menuProps }">
          <v-btn
            v-bind="menuProps"
            size="x-small"
            variant="outlined"
            prepend-icon="mdi-view-grid-plus-outline"
            class="ml-auto"
            data-testid="devices-open-hub-menu"
          >
            {{ t('mh.deviceHub.openHub') }}
          </v-btn>
        </template>
        <v-list density="compact" max-height="300">
          <v-list-item
            v-for="dev in filteredTargets"
            :key="dev.id"
            :title="dev.name"
            :subtitle="t(`mh.deviceClass.${dev.deviceClass}`)"
            :data-testid="`devices-hub-pick-${dev.id}`"
            @click="openDeviceHub(dev)"
          />
        </v-list>
      </v-menu>
    </div>

    <!-- Custom Tag Pills Filter & Batch Ops Strip (M13) -->
    <div
      v-if="discoveredTags.length > 0"
      class="d-flex align-center flex-wrap ga-2 mb-3"
      data-testid="devices-tag-pills-bar"
    >
      <span class="text-caption text-medium-emphasis">{{ t('mh.deviceTags.filterLabel') }}:</span>
      <v-chip
        size="x-small"
        :variant="selectedTag === null ? 'flat' : 'tonal'"
        :color="selectedTag === null ? 'primary' : undefined"
        data-testid="devices-tag-pill-all"
        @click="selectedTag = null"
      >
        {{ t('mh.deviceTags.all') }}
      </v-chip>
      <v-chip
        v-for="tag in discoveredTags"
        :key="tag"
        size="x-small"
        :variant="selectedTag === tag ? 'flat' : 'tonal'"
        :color="selectedTag === tag ? 'primary' : undefined"
        :data-testid="`devices-tag-pill-${tag}`"
        @click="selectedTag = selectedTag === tag ? null : tag"
      >
        #{{ tag }}
      </v-chip>
      <template v-if="selectedTag && taggedOnlineIds.length > 0">
        <v-btn
          size="x-small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-update"
          :loading="batchUpgrading"
          data-testid="devices-tag-batch-upgrade-btn"
          @click="runTaggedBatchUpgrade"
        >
          {{ t('mh.deviceTags.batchUpgrade', { n: taggedOnlineIds.length }) }}
        </v-btn>
        <v-btn
          size="x-small"
          variant="outlined"
          prepend-icon="mdi-table-split-cell"
          data-testid="devices-tag-batch-snippet-btn"
          @click="openSshDrawer(taggedOnlineIds)"
        >
          {{ t('mh.deviceTags.batchInspect', { n: taggedOnlineIds.length }) }}
        </v-btn>
      </template>
    </div>

    <v-alert
      v-if="batchNotice"
      type="info"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      @click:close="batchNotice = ''"
    >
      {{ batchNotice }}
    </v-alert>

    <v-tabs
      v-if="managedView"
      :model-value="tabSource"
      color="primary"
      density="comfortable"
      show-arrows
      class="devices-tabs mb-4"
      data-testid="devices-tabs"
      @update:model-value="selectTab"
    >
      <v-tab value="fleet" prepend-icon="mdi-monitor-multiple" data-testid="devices-tab-fleet">
        {{ t('mh.devicesPage.tabs.fleet') }}
      </v-tab>
      <v-tab value="managed" prepend-icon="mdi-monitor-plus" data-testid="devices-tab-managed">
        {{ t('mh.managedDevices.title') }}
      </v-tab>
    </v-tabs>

    <v-card v-if="isTabSwitching" variant="outlined" class="devices-loading-card">
      <DesktopPageLoadingShell
        compact
        :loading-label="tabLoadingLabel"
        test-id="devices-tab-loading"
      />
    </v-card>
    <ManagedDevicesSection
      v-else-if="renderedTab === 'managed' && managedView"
      :key="`${managedView.userId}:${managedView.tenantId}:${managedView.trusted ? 'trusted' : managedView.expiresAt}`"
    />
    <agents-section v-else :tenant-id="tenantId" />

    <SshTerminalDrawer
      v-if="sshDrawerOpen"
      v-model="sshDrawerOpen"
      :tenant-id="tenantId"
      :targets="filteredTargets"
      :batch-target-ids="sshBatchTargetIds"
    />

    <DeviceHubDrawer
      v-if="hubOpen"
      v-model="hubOpen"
      :tenant-id="tenantId"
      :device="hubDevice"
      @open-ssh="(aid) => openSshDrawer([aid])"
      @upgrade="runSingleUpgrade"
    />

    <!-- Apple Native Sequoia Management Devices Sheet (Accessible to EVERY Account Owner) -->
    <v-dialog
      v-if="managementDrawerOpen"
      v-model="managementDrawerOpen"
      max-width="720"
      scrollable
      data-testid="management-devices-drawer"
    >
      <v-card class="mgmt-devices-sheet">
        <v-card-text class="pa-4 pa-md-5">
          <ManagementDevicesPanel
            v-if="tenantId"
            :key="tenantId"
            :tenant-id="tenantId"
            closable
            @close="managementDrawerOpen = false"
            @updated="onManagementDevicesUpdated"
          />
        </v-card-text>
      </v-card>
    </v-dialog>
  </v-container>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import AgentsSection from '@/components/admin/AgentsSection.vue'
import ManagedDevicesSection from '@/components/admin/ManagedDevicesSection.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import DeviceHubDrawer, { type DeviceHubTarget } from '@/components/devices/DeviceHubDrawer.vue'
import ManagementDevicesPanel from '@/components/devices/ManagementDevicesPanel.vue'
import SshTerminalDrawer from '@/components/ssh/SshTerminalDrawer.vue'
import type { ManagementDevicesResponse } from '@/api/managementDevices'
import { currentPlatformView } from '@/api/platformView'
import { useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import { getPlatformAdapter, isSuperAdminBuildEnabled } from '@/platform'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import { useDeviceStore } from '@/stores/devices'
import { hasActiveAccess } from '@/stores/platformAccess'
import { useTenantStore } from '@/stores/tenant'
import {
  classifyDeviceClass,
  DEVICE_CLASSES,
  normalizeDeviceTag,
  type DeviceClass,
} from '@/utils/deviceTags'

defineOptions({ name: 'DevicesView' })

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const agentStore = useAgentStore()
const deviceStore = useDeviceStore()
const { isActive, onActivate } = useViewActive()

const managementDrawerOpen = ref(false)
const managementOverrideCount = ref<number | null>(null)

function openManagementDrawer() {
  managementDrawerOpen.value = true
}

function onManagementDevicesUpdated(res: ManagementDevicesResponse) {
  managementOverrideCount.value = res.management_device_ids.length
}

const sshDrawerOpen = ref(false)
const sshBatchTargetIds = ref<string[]>([])
const selectedClass = ref<DeviceClass | null>(null)
const selectedTag = ref<string | null>(null)
const batchUpgrading = ref(false)
const batchNotice = ref('')
const hubOpen = ref(false)
const hubDevice = ref<DeviceHubTarget | null>(null)

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))

const allTargets = computed<Array<DeviceHubTarget & { ownerId?: string | null; isGuest: boolean }>>(() => {
  const byId = new Map<string, DeviceHubTarget & { ownerId?: string | null; isGuest: boolean }>()
  const uid = auth.user?.id?.trim() || null
  const currentTid = tenantId.value

  const upsert = (raw: {
    id: string
    name: string
    display_name?: string | null
    tenant_id?: string | null
    is_online?: boolean
    presence?: string
    tags?: string[]
    os?: string
    has_gpu?: boolean
    gpu_count?: number
    gpu_server?: boolean
    role?: string
    owner_email?: string | null
    owner_user_id?: string | null
    user_id?: string | null
    guest_enrollment?: boolean | null
    is_guest?: boolean | null
    ephemeral?: boolean | null
    is_temporary?: boolean | null
    invite?: unknown
  }) => {
    const tags = Array.isArray(raw.tags) ? raw.tags.map(normalizeDeviceTag) : []
    const ownerId = (raw.owner_user_id || raw.user_id || '').trim() || null
    const isGuest = Boolean(raw.guest_enrollment || raw.is_guest)
    // Default Devices view is strictly own-only: require a verified signed-in
    // user and matching owner_user_id in the current tenant; strictly exclude
    // Guest, foreign-tenant, foreign-owner, and ownerless rows.
    if (isGuest) return
    if (currentTid && raw.tenant_id && raw.tenant_id !== currentTid) return
    if (!uid || !ownerId || ownerId !== uid) return

    const canPowerControl = Boolean(
      !isGuest && !raw.ephemeral && !raw.is_temporary && uid && ownerId === uid,
    )
    byId.set(raw.id, {
      id: raw.id,
      name: raw.display_name || raw.name,
      tenantId: raw.tenant_id || currentTid || null,
      online: Boolean(raw.is_online || raw.presence === 'online'),
      tags,
      deviceClass: classifyDeviceClass({
        os: raw.os,
        tags,
        has_gpu: raw.has_gpu || raw.gpu_server,
        gpu_count: raw.gpu_count,
        role: raw.role,
        name: raw.display_name || raw.name,
      }),
      ownerId,
      isGuest: false,
      canPowerControl,
      ownerLabel: null,
    })
  }

  // Merge both agentStore.agents and paginated deviceStore.items so fleets > 100
  // devices never lose DeviceHub targets on visible pages.
  for (const a of agentStore.agents) {
    upsert(a as unknown as Parameters<typeof upsert>[0])
  }
  for (const row of deviceStore.items) {
    if (row.kind !== 'agent') continue
    if (!byId.has(row.id)) {
      upsert(row as unknown as Parameters<typeof upsert>[0])
    }
  }
  return Array.from(byId.values())
})

const deviceStoreManagementSignature = computed(() => {
  const facetCount =
    typeof deviceStore.facets?.management_devices === 'number'
      ? deviceStore.facets.management_devices
      : 'none'
  const itemFlags = deviceStore.items
    .map(
      (r) =>
        `${r.id}:${r.tenant_id ?? ''}:${r.owner_user_id ?? ''}:${r.is_guest ? 1 : 0}:${r.is_management_device ? 1 : 0}`,
    )
    .join(',')
  return `${facetCount}|${itemFlags}`
})

const managementDeviceCount = computed(() => {
  const uid = auth.user?.id?.trim() || null
  if (!uid) return 0
  if (managementOverrideCount.value !== null) return managementOverrideCount.value
  const fromFacet = deviceStore.facets?.management_devices
  if (typeof fromFacet === 'number') return fromFacet
  const currentTid = tenantId.value
  return deviceStore.items.filter((r) => {
    if (!r.is_management_device || r.is_guest) return false
    if (currentTid && r.tenant_id && r.tenant_id !== currentTid) return false
    return (r.owner_user_id || '').trim() === uid
  }).length
})

const filteredTargets = computed(() =>
  allTargets.value.filter((d) => {
    if (selectedClass.value && d.deviceClass !== selectedClass.value) return false
    if (selectedTag.value && !d.tags.includes(selectedTag.value)) return false
    return true
  }),
)

const classCounts = computed<Record<'all' | DeviceClass, number>>(() => {
  const counts: Record<'all' | DeviceClass, number> = {
    all: allTargets.value.length,
    desktop: 0,
    server: 0,
    router: 0,
    gpu: 0,
    mobile: 0,
  }
  for (const dev of allTargets.value) counts[dev.deviceClass] += 1
  return counts
})

const discoveredTags = computed(() => {
  const set = new Set<string>()
  for (const target of allTargets.value) {
    for (const tag of target.tags) {
      if (tag) set.add(tag)
    }
  }
  return Array.from(set).sort()
})

const taggedOnlineIds = computed(() => {
  if (!selectedTag.value) return []
  return allTargets.value
    .filter((d) => d.online && d.tags.includes(selectedTag.value!))
    .map((d) => d.id)
})

function openSshDrawer(batchIds: string[] = []) {
  sshBatchTargetIds.value = batchIds
  sshDrawerOpen.value = true
}

function openDeviceHub(dev: DeviceHubTarget) {
  hubDevice.value = dev
  hubOpen.value = true
}

watch(
  [
    tenantId,
    () => auth.user?.id?.trim() ?? '',
    () => deviceStore.items,
    deviceStoreManagementSignature,
  ],
  () => {
    managementOverrideCount.value = null
  },
  { flush: 'sync' },
)

async function runTaggedBatchUpgrade() {
  if (!tenantId.value || taggedOnlineIds.value.length === 0) return
  batchUpgrading.value = true
  batchNotice.value = ''
  try {
    const res = await getPlatformAdapter().ops.batchUpgradeAgents(
      tenantId.value,
      taggedOnlineIds.value,
    )
    batchNotice.value = t('mh.deviceTags.batchUpgradeResult', {
      delivered: res.delivered,
      requested: res.requested,
    })
  } finally {
    batchUpgrading.value = false
  }
}

async function runSingleUpgrade(agentId: string) {
  if (!tenantId.value) return
  const res = await getPlatformAdapter().ops.batchUpgradeAgents(tenantId.value, [agentId])
  batchNotice.value = t('mh.deviceTags.batchUpgradeResult', {
    delivered: res.delivered,
    requested: res.requested,
  })
}

const managedView = computed(() => {
  if (!isSuperAdminBuildEnabled()) return null
  if (!auth.isSuperAdminWorkspace || !auth.isAuthenticated || auth.leavingPlatform ||
    !hasActiveAccess(auth.platformAccess)) return null
  const view = currentPlatformView()
  if (!view || view.userId !== auth.user?.id || view.tenantId !== tenantId.value ||
    view.tenantId !== auth.platformAccess?.tenant_id) return null
  return view.trusted ? view : null
})

type DevicesTab = 'fleet' | 'managed'

const activeTab = computed<DevicesTab>(() => {
  if (route.query.tab === 'managed' && managedView.value) return 'managed'
  return 'fleet'
})

const tabSource = ref<DevicesTab>(activeTab.value)
watch(
  activeTab,
  (next) => {
    tabSource.value = next
  },
  { flush: 'sync' },
)
const { renderedTab, isSwitching: isTabSwitching } = useDeferredTab(tabSource, {
  trackWarm: false,
})
const tabLoadingLabel = computed(() => {
  const label =
    tabSource.value === 'managed'
      ? t('mh.managedDevices.title')
      : t('mh.devicesPage.tabs.fleet')
  return String(locale.value).startsWith('zh') ? `正在加载${label}…` : `Loading ${label}…`
})

function redirectLegacySharingTab(tab: unknown, tid: string) {
  if (!tid) return
  if (tab === 'shares' || tab === 'temporary') {
    const nextQuery = { ...route.query }
    nextQuery.tab = tab === 'temporary' ? 'invitations' : 'shares'
    void router.replace({ name: 'sharing', params: { tenantId: tid }, query: nextQuery })
  }
}

// Legacy deep links to `/tenant/:tid/devices?tab=shares|temporary` redirect
// cleanly into the dedicated unified Sharing & Invitations module.
watch(
  [() => route.query.tab, tenantId] as const,
  ([tab, tid]) => {
    if (!isActive.value) return
    redirectLegacySharingTab(tab, tid)
  },
  { immediate: true },
)

onActivate(() => {
  redirectLegacySharingTab(route.query.tab, tenantId.value)
})

function selectTab(next: unknown) {
  const resolved: DevicesTab = next === 'managed' && managedView.value ? 'managed' : 'fleet'
  tabSource.value = resolved
  const query = { ...route.query }
  if (resolved === 'managed') query.tab = 'managed'
  else delete query.tab
  void router.replace({ query })
}
</script>

<style scoped>
.devices-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.devices-loading-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
</style>
