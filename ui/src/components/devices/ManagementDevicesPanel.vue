<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  Apple Native Sequoia Management Devices Panel.
  Accessible to EVERY logged-in account owner to designate which of their own
  devices act as Management Devices and to understand the 3-tier one-way model
  (`管理` / `普通` / `邀请·分享`).
-->
<template>
  <section
    class="mgmt-panel d-flex flex-column ga-4"
    data-testid="management-devices-panel"
    :aria-busy="loading || saving"
  >
    <!-- Header -->
    <div class="d-flex align-start justify-space-between flex-wrap ga-3">
      <div class="min-w-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <h2 class="text-h6 font-weight-semibold mb-0">
            {{ t('mh.mgmtDevices.title') }}
          </h2>
          <v-chip
            v-if="loaded"
            size="x-small"
            color="primary"
            variant="tonal"
            class="mh-tabular"
            data-testid="mgmt-devices-count-badge"
          >
            {{ t('mh.mgmtDevices.configuredCount', { n: managementCount }) }}
          </v-chip>
        </div>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.mgmtDevices.subtitle') }}
        </p>
      </div>
      <div class="d-flex align-center ga-2">
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          :disabled="saving"
          data-testid="mgmt-devices-refresh"
          @click="load()"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          v-if="closable"
          icon="mdi-close"
          size="small"
          variant="text"
          :aria-label="t('common.close')"
          data-testid="mgmt-devices-close"
          @click="emit('close')"
        />
      </div>
    </div>

    <!-- 3-Tier One-Way Rule Explanation Card (Apple Grouped Inset Tiles) -->
    <v-card variant="outlined" class="mgmt-tiers-card" data-testid="mgmt-tiers-explainer">
      <v-card-text class="pa-4">
        <div class="d-flex align-center ga-2 mb-3">
          <v-icon size="18" color="primary">mdi-shield-lock-outline</v-icon>
          <span class="text-subtitle-2 font-weight-semibold">
            {{ t('mh.mgmtDevices.ruleTitle') }}
          </span>
        </div>
        <div class="mgmt-tiers-grid">
          <div class="mgmt-tier-tile" data-testid="mgmt-tier-card-management">
            <div class="d-flex align-center ga-2 mb-1">
              <v-chip
                size="x-small"
                color="primary"
                variant="tonal"
                prepend-icon="mdi-shield-crown-outline"
              >
                {{ t('mh.mgmtDevices.tier.management') }}
              </v-chip>
              <span class="text-caption text-medium-emphasis mh-tabular ml-auto">
                {{ tierCounts.management }}
              </span>
            </div>
            <p class="text-caption text-medium-emphasis mb-0 mgmt-tier-desc">
              {{ t('mh.mgmtDevices.tierDesc.management') }}
            </p>
          </div>

          <div class="mgmt-tier-tile" data-testid="mgmt-tier-card-standard">
            <div class="d-flex align-center ga-2 mb-1">
              <v-chip
                size="x-small"
                variant="tonal"
                prepend-icon="mdi-laptop"
              >
                {{ t('mh.mgmtDevices.tier.standard') }}
              </v-chip>
              <span class="text-caption text-medium-emphasis mh-tabular ml-auto">
                {{ tierCounts.standard }}
              </span>
            </div>
            <p class="text-caption text-medium-emphasis mb-0 mgmt-tier-desc">
              {{ t('mh.mgmtDevices.tierDesc.standard') }}
            </p>
          </div>

          <div class="mgmt-tier-tile" data-testid="mgmt-tier-card-invited">
            <div class="d-flex align-center ga-2 mb-1">
              <v-chip
                size="x-small"
                color="info"
                variant="tonal"
                prepend-icon="mdi-account-arrow-right-outline"
              >
                {{ t('mh.mgmtDevices.tier.invited') }}
              </v-chip>
              <span class="text-caption text-medium-emphasis mh-tabular ml-auto">
                {{ tierCounts.invited }}
              </span>
            </div>
            <p class="text-caption text-medium-emphasis mb-0 mgmt-tier-desc">
              {{ t('mh.mgmtDevices.tierDesc.invited') }}
            </p>
          </div>
        </div>
      </v-card-text>
    </v-card>

    <!-- Status Notices -->
    <v-alert
      v-if="loaded && managementCount === 0 && devices.length > 0"
      type="info"
      variant="tonal"
      density="compact"
      data-testid="mgmt-devices-unconfigured-hint"
    >
      {{ t('mh.mgmtDevices.unconfiguredHint') }}
    </v-alert>

    <v-alert
      v-if="notice"
      type="success"
      variant="tonal"
      density="compact"
      closable
      data-testid="mgmt-devices-notice"
      @click:close="notice = ''"
    >
      {{ notice }}
    </v-alert>

    <v-alert
      v-if="error"
      type="error"
      variant="tonal"
      density="compact"
      closable
      data-testid="mgmt-devices-error"
      @click:close="error = ''"
    >
      {{ error }}
    </v-alert>

    <!-- Filter Toolbar -->
    <div class="d-flex align-center flex-wrap ga-2">
      <v-text-field
        v-model="search"
        density="compact"
        variant="outlined"
        hide-details
        clearable
        prepend-inner-icon="mdi-magnify"
        :placeholder="t('mh.mgmtDevices.searchPlaceholder')"
        class="mgmt-search-field"
        data-testid="mgmt-devices-search"
      />
      <v-btn-toggle
        v-model="tierFilter"
        mandatory
        density="compact"
        variant="outlined"
        divided
        class="mh-segmented"
        data-testid="mgmt-tier-filter"
      >
        <v-btn value="all" size="small" data-testid="mgmt-filter-all">
          {{ t('mh.mgmtDevices.filter.all') }} ({{ devices.length }})
        </v-btn>
        <v-btn value="management" size="small" data-testid="mgmt-filter-management">
          {{ t('mh.mgmtDevices.tier.management') }} ({{ tierCounts.management }})
        </v-btn>
        <v-btn value="standard" size="small" data-testid="mgmt-filter-standard">
          {{ t('mh.mgmtDevices.tier.standard') }} ({{ tierCounts.standard }})
        </v-btn>
        <v-btn value="invited" size="small" data-testid="mgmt-filter-invited">
          {{ t('mh.mgmtDevices.tier.invited') }} ({{ tierCounts.invited }})
        </v-btn>
      </v-btn-toggle>
    </div>

    <!-- Grouped Device Toggle List -->
    <v-card variant="outlined" class="mgmt-list-card">
      <v-progress-linear v-if="loading || saving" color="primary" indeterminate height="2" />

      <div
        v-if="!loading && filteredDevices.length === 0"
        class="pa-6 text-center text-body-2 text-medium-emphasis"
        data-testid="mgmt-devices-empty"
      >
        {{ devices.length === 0 ? t('mh.mgmtDevices.empty') : t('mh.mgmtDevices.emptyFiltered') }}
      </div>

      <div v-else class="mgmt-device-list" role="list" data-testid="mgmt-devices-list">
        <div
          v-for="dev in filteredDevices"
          :key="dev.id"
          class="mgmt-device-row"
          role="listitem"
          :data-testid="`mgmt-device-row-${dev.id}`"
        >
          <div class="d-flex align-center ga-3 min-w-0 flex-grow-1">
            <span
              class="mh-presence__dot flex-shrink-0"
              :class="dev.is_online ? 'mh-presence--online' : 'mh-presence--offline'"
              :title="dev.is_online ? t('mh.dev.presence.online') : t('mh.dev.presence.offline')"
              aria-hidden="true"
            />
            <v-icon size="20" class="text-medium-emphasis flex-shrink-0">
              {{ osIcon(dev.os) }}
            </v-icon>
            <div class="min-w-0 flex-grow-1">
              <div class="d-flex align-center flex-wrap ga-2">
                <span class="text-body-2 font-weight-medium text-truncate">
                  {{ dev.display_name || dev.name }}
                </span>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="tierChipColor(dev.tier)"
                  :prepend-icon="tierChipIcon(dev.tier)"
                  :data-testid="`mgmt-device-tier-${dev.id}`"
                >
                  {{ t(`mh.mgmtDevices.tier.${dev.tier}`) }}
                </v-chip>
                <v-chip
                  v-if="dev.is_pinned"
                  size="x-small"
                  variant="outlined"
                  color="secondary"
                  prepend-icon="mdi-pin-outline"
                  :data-testid="`mgmt-device-pinned-${dev.id}`"
                >
                  {{ t('mh.mgmtDevices.pinnedBadge') }}
                </v-chip>
              </div>
              <div class="text-caption text-medium-emphasis d-flex align-center flex-wrap ga-2 mt-1">
                <span v-if="dev.display_name && dev.display_name !== dev.name" class="mh-mono text-truncate">
                  {{ dev.name }}
                </span>
                <span v-if="dev.os">{{ osLabel(dev.os) }}</span>
                <span v-if="dev.tier === 'invited'" class="mgmt-row-hint">
                  · {{ t('mh.mgmtDevices.invitedReadOnlyHint') }}
                </span>
                <span v-else-if="dev.is_pinned" class="mgmt-row-hint">
                  · {{ t('mh.mgmtDevices.pinnedReadOnlyHint') }}
                </span>
              </div>
            </div>
          </div>

          <div class="d-flex align-center ga-2 flex-shrink-0">
            <v-switch
              :model-value="dev.is_management_device"
              color="primary"
              density="compact"
              hide-details
              inset
              :disabled="saving || dev.tier === 'invited' || isPinnedDevice(dev)"
              :loading="savingDeviceId === dev.id"
              :aria-label="t('mh.mgmtDevices.toggleAria', { name: dev.display_name || dev.name })"
              :data-testid="`mgmt-device-toggle-${dev.id}`"
              @update:model-value="(val) => onToggleDevice(dev, Boolean(val))"
            />
          </div>
        </div>
      </div>
    </v-card>
  </section>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  bumpManagementReadEpoch,
  getManagementDevices,
  getManagementReadEpoch,
  putManagementDevices,
  resolveDeviceTier,
  runSerializedManagementMutation,
  type DeviceTier,
  type ManagementDeviceItem,
  type ManagementDevicesResponse,
} from '@/api/managementDevices'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import { useDeviceStore } from '@/stores/devices'
import { localizeApiError } from '@/utils/localizedApiError'

const props = withDefaults(
  defineProps<{
    tenantId: string
    closable?: boolean
  }>(),
  {
    closable: false,
  },
)

const emit = defineEmits<{
  updated: [snapshot: ManagementDevicesResponse]
  close: []
}>()

const { t } = useI18n()
const auth = useAuthStore()
const deviceStore = useDeviceStore()
const agentStore = useAgentStore()

const loading = ref(false)
const loaded = ref(false)
const saving = ref(false)
const savingDeviceId = ref<string | null>(null)
const error = ref('')
const notice = ref('')
const search = ref<string | null>('')
const tierFilter = ref<'all' | DeviceTier>('all')
const snapshot = ref<ManagementDevicesResponse | null>(null)
// Unified monotonic request epoch shared by GET and PUT (combined with the
// shared module-level epoch & per-tenant mutation queue) so saves from ANY
// surface immediately invalidate stale reads and serialize cleanly.
let requestEpoch = 0
let activeSaveToken = 0
let panelDisposed = false

function currentAccountKey(): string {
  return auth.user?.id?.trim() ?? ''
}

function isPinnedDevice(dev: ManagementDeviceItem): boolean {
  return Boolean(dev.is_pinned || snapshot.value?.pinned_device_ids?.includes(dev.id))
}

const devices = computed<ManagementDeviceItem[]>(() =>
  (snapshot.value?.devices ?? []).map((d) => ({
    ...d,
    tier: resolveDeviceTier(d),
  })),
)

const tierCounts = computed<Record<DeviceTier, number>>(() => {
  const counts: Record<DeviceTier, number> = { management: 0, standard: 0, invited: 0 }
  for (const d of devices.value) {
    counts[d.tier] += 1
  }
  return counts
})

const managementCount = computed(() => tierCounts.value.management)

const filteredDevices = computed(() => {
  const q = (search.value ?? '').trim().toLowerCase()
  return devices.value.filter((d) => {
    if (tierFilter.value !== 'all' && d.tier !== tierFilter.value) return false
    if (!q) return true
    return (
      d.name.toLowerCase().includes(q) ||
      (d.display_name ?? '').toLowerCase().includes(q) ||
      (d.os ?? '').toLowerCase().includes(q)
    )
  })
})

function osIcon(os?: string): string {
  switch ((os ?? '').toLowerCase()) {
    case 'macos':
    case 'darwin':
      return 'mdi-apple'
    case 'windows':
      return 'mdi-microsoft-windows'
    case 'linux':
      return 'mdi-linux'
    case 'android':
      return 'mdi-android'
    case 'ios':
      return 'mdi-cellphone'
    default:
      return 'mdi-laptop'
  }
}

function osLabel(os?: string): string {
  const map: Record<string, string> = {
    macos: 'macOS',
    darwin: 'macOS',
    windows: 'Windows',
    linux: 'Linux',
    android: 'Android',
    ios: 'iOS',
  }
  const key = (os ?? '').toLowerCase()
  return map[key] ?? os ?? ''
}

function tierChipColor(tier: DeviceTier): string | undefined {
  if (tier === 'management') return 'primary'
  if (tier === 'invited') return 'info'
  return undefined
}

function tierChipIcon(tier: DeviceTier): string {
  if (tier === 'management') return 'mdi-shield-crown-outline'
  if (tier === 'invited') return 'mdi-account-arrow-right-outline'
  return 'mdi-laptop'
}

function syncStoresFromSnapshot(res: ManagementDevicesResponse) {
  const mgmtSet = new Set(res.management_device_ids)
  const pinnedSet = new Set(res.pinned_device_ids ?? [])
  const tierMap = new Map<string, DeviceTier>()
  for (const d of res.devices) {
    tierMap.set(d.id, resolveDeviceTier(d))
    if (d.is_pinned) pinnedSet.add(d.id)
  }
  for (const row of deviceStore.items) {
    if (row.kind !== 'agent') continue
    if (tierMap.has(row.id) || mgmtSet.has(row.id)) {
      const isMgmt = mgmtSet.has(row.id)
      const tier = tierMap.get(row.id) ?? (isMgmt ? 'management' : row.invite ? 'invited' : 'standard')
      deviceStore.patchRow({
        id: row.id,
        is_management_device: isMgmt,
        is_pinned: pinnedSet.has(row.id),
        device_tier: tier,
      })
    }
  }
  for (const a of agentStore.agents) {
    if (tierMap.has(a.id) || mgmtSet.has(a.id)) {
      a.is_management_device = mgmtSet.has(a.id)
      a.device_tier = tierMap.get(a.id) ?? (a.is_management_device ? 'management' : 'standard')
    }
  }
  if (deviceStore.facets && typeof deviceStore.facets.management_devices === 'number') {
    deviceStore.facets.management_devices = res.management_device_ids.length
  }
}

async function load() {
  const targetTenantId = props.tenantId
  if (!targetTenantId || panelDisposed) return
  const startAccount = currentAccountKey()
  const seq = ++requestEpoch
  const startGlobalEpoch = getManagementReadEpoch()
  loading.value = true
  error.value = ''
  const isCurrent = () =>
    !panelDisposed &&
    seq === requestEpoch &&
    getManagementReadEpoch() === startGlobalEpoch &&
    props.tenantId === targetTenantId &&
    currentAccountKey() === startAccount
  try {
    const res = await getManagementDevices(targetTenantId)
    if (!isCurrent()) return
    // Never overwrite a newer confirmed revision with a stale snapshot.
    if (
      snapshot.value &&
      typeof res.revision === 'number' &&
      typeof snapshot.value.revision === 'number' &&
      res.revision < snapshot.value.revision
    ) {
      return
    }
    snapshot.value = res
    loaded.value = true
    syncStoresFromSnapshot(res)
  } catch (e) {
    if (!isCurrent()) return
    error.value = localizeApiError(e, t, 'mh.mgmtDevices.loadFailed')
  } finally {
    if (seq === requestEpoch) loading.value = false
  }
}

async function onToggleDevice(dev: ManagementDeviceItem, nextEnabled: boolean) {
  const targetTenantId = props.tenantId
  const startAccount = currentAccountKey()
  if (
    !targetTenantId ||
    startAccount.length === 0 ||
    panelDisposed ||
    dev.tier === 'invited' ||
    isPinnedDevice(dev)
  ) {
    return
  }
  const isSameContext = () =>
    !panelDisposed &&
    props.tenantId === targetTenantId &&
    currentAccountKey().length > 0 &&
    currentAccountKey() === startAccount

  // Share one per-tenant FIFO mutation queue across ALL UI entry points
  // (ManagementDevicesPanel + AgentsSection) so concurrent saves never clobber
  // each other, and bump the global read epoch both before and after PUT so
  // reads started before or during PUT are discarded.
  return runSerializedManagementMutation(targetTenantId, async () => {
    if (!isSameContext()) return

    requestEpoch += 1
    const saveToken = ++activeSaveToken
    loading.value = false
    saving.value = true
    savingDeviceId.value = dev.id
    error.value = ''
    notice.value = ''

    try {
      // Always fetch fresh server state inside the serialized lock before
      // computing updated device_ids (never rely on a pre-lock snapshot.value
      // that may have been read while another PUT was in flight).
      const baseSnapshot = await getManagementDevices(targetTenantId)
      if (!isSameContext()) return
      snapshot.value = baseSnapshot
      loaded.value = true

      const latestDev =
        baseSnapshot.devices.find((d) => d.id === dev.id) ?? dev
      const latestTier = resolveDeviceTier(latestDev)
      const pinnedIds = new Set(baseSnapshot.pinned_device_ids ?? [])
      for (const item of baseSnapshot.devices ?? []) {
        if (item.is_pinned) pinnedIds.add(item.id)
      }
      if (latestTier === 'invited') return
      if (!nextEnabled && (latestDev.is_pinned || pinnedIds.has(dev.id))) {
        error.value = t('mh.mgmtDevices.pinnedReadOnlyHint')
        return
      }

      const currentIds = new Set(baseSnapshot.management_device_ids ?? [])
      for (const pinnedId of pinnedIds) {
        currentIds.add(pinnedId)
      }
      if (nextEnabled) currentIds.add(dev.id)
      else currentIds.delete(dev.id)

      if (!isSameContext()) return
      bumpManagementReadEpoch()
      deviceStore.invalidateInFlightFetches()

      const updated = await putManagementDevices(targetTenantId, Array.from(currentIds))
      bumpManagementReadEpoch()
      deviceStore.invalidateInFlightFetches()
      if (!isSameContext()) return
      snapshot.value = updated
      loaded.value = true
      syncStoresFromSnapshot(updated)
      const confirmedMgmt = updated.management_device_ids.includes(dev.id)
      notice.value = confirmedMgmt
        ? t('mh.mgmtDevices.enabledNotice', { name: dev.display_name || dev.name })
        : t('mh.mgmtDevices.disabledNotice', { name: dev.display_name || dev.name })
      emit('updated', updated)
    } catch (e) {
      if (!isSameContext()) return
      error.value = localizeApiError(e, t, 'mh.mgmtDevices.saveFailed')
    } finally {
      if (saveToken === activeSaveToken) {
        saving.value = false
        savingDeviceId.value = null
      }
    }
  })
}

watch(
  [() => props.tenantId, () => auth.user?.id ?? ''],
  ([tid]) => {
    requestEpoch += 1
    activeSaveToken += 1
    snapshot.value = null
    loaded.value = false
    loading.value = false
    saving.value = false
    savingDeviceId.value = null
    error.value = ''
    notice.value = ''
    if (tid) void load()
  },
)

onMounted(() => {
  if (props.tenantId) void load()
})

onBeforeUnmount(() => {
  panelDisposed = true
  requestEpoch += 1
  activeSaveToken += 1
})

defineExpose({ load })
</script>

<style scoped>
.mgmt-panel {
  min-width: 0;
}

.mgmt-tiers-card,
.mgmt-list-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border-color: var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}

.mgmt-tiers-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 10px;
}

.mgmt-tier-tile {
  padding: 10px 12px;
  border-radius: var(--mh-radius-sm, 8px);
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline-subtle);
}

.mgmt-tier-desc {
  line-height: 1.45;
}

.mgmt-search-field {
  min-width: 200px;
  flex: 1 1 220px;
  max-width: 340px;
}

.mgmt-device-list {
  display: flex;
  flex-direction: column;
}

.mgmt-device-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
  transition: background-color 140ms ease-out;
}

.mgmt-device-row:last-child {
  border-bottom: 0;
}

.mgmt-device-row:hover {
  background: var(--mh-surface-hover);
}

.mgmt-row-hint {
  color: rgba(var(--v-theme-on-surface), 0.58);
}

@media (prefers-reduced-motion: reduce) {
  .mgmt-device-row {
    transition: none;
  }
}
</style>
