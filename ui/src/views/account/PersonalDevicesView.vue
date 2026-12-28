<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <v-container fluid class="pa-2 pa-md-4 pa-xl-6">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div>
        <h1 class="text-h5 text-md-h4">{{ $t('mh.mine.title') }}</h1>
        <p v-if="activeTab === 'devices'" class="text-body-2 text-medium-emphasis mt-1 mb-0">{{ $t('mh.mine.intro') }}</p>
      </div>
    </div>

    <v-tabs
      :model-value="activeTab"
      color="primary"
      density="comfortable"
      class="personal-tabs mb-4"
      data-testid="personal-tabs"
      @update:model-value="selectTab"
    >
      <v-tab value="devices" prepend-icon="mdi-laptop" data-testid="personal-tab-devices">
        {{ $t('mh.mine.myDevices') }}
      </v-tab>
      <v-tab value="shares" prepend-icon="mdi-share-variant-outline" data-testid="personal-tab-shares">
        {{ $t('mh.deviceInvitations.title') }}
      </v-tab>
    </v-tabs>

    <v-card v-if="isTabSwitching" variant="outlined" class="personal-surface-card">
      <DesktopPageLoadingShell
        compact
        :loading-label="tabLoadingLabel"
        test-id="personal-tab-loading"
      />
    </v-card>

    <template v-else-if="renderedTab === 'devices'">
      <v-alert v-if="error" type="warning" class="mb-3" data-testid="personal-devices-error">{{ error }}</v-alert>
      <v-btn :loading="loading" class="mb-3" data-testid="personal-refresh" @click="load">{{ $t('mh.mine.refresh') }}</v-btn>
      <v-row>
        <v-col cols="12" md="4">
          <v-card variant="tonal" class="personal-kpi-card pa-4">
            <h2 class="text-subtitle-1">{{ $t('mh.mine.myDevices') }}</h2>
            <strong class="text-h4" data-testid="owned-device-count">{{ owned?.total ?? '—' }}</strong>
            <p>{{ $t('mh.mine.ownedHint') }}</p>
          </v-card>
        </v-col>
        <v-col v-for="bucket in buckets" :key="bucket.key" cols="12" md="4">
          <v-card variant="tonal" class="personal-kpi-card pa-4">
            <h2 class="text-subtitle-1">{{ $t(bucket.label) }}</h2>
            <strong class="text-h4" :data-testid="bucket.key + '-device-count'">{{ summary?.[bucket.key].active_devices ?? '—' }}</strong>
            <p>{{ $t('mh.mine.distinctHint') }}</p>
            <p :data-testid="bucket.key + '-record-count'">{{ $t('mh.mine.grants', { current: summary?.[bucket.key].active_grants ?? '—', retained: summary?.[bucket.key].total_records ?? '—' }) }}</p>
            <p>{{ $t('mh.mine.expiredRevoked', { expired: summary?.[bucket.key].expired_records ?? '—', revoked: summary?.[bucket.key].revoked_records ?? '—' }) }}</p>
          </v-card>
        </v-col>
      </v-row>
      <p class="text-body-2 my-3">{{ $t('mh.mine.countNote') }}</p>
      <h2 class="text-h6 mt-4">{{ $t('mh.mine.ownedTable') }}</h2>
      <div class="personal-surface-card mt-2">
        <v-progress-linear v-if="showLoadingBar" indeterminate />
        <v-table data-testid="owned-devices-table">
        <thead>
          <tr>
            <th>{{ $t('mh.mine.col.device') }}</th>
            <th>{{ $t('mh.mine.col.registered') }}</th>
            <th>{{ $t('mh.mine.col.os') }}</th>
            <th>{{ $t('mh.mine.col.status') }}</th>
            <th>{{ $t('mh.dev.col.location') }}</th>
            <th>{{ $t('mh.mine.col.org') }}</th>
            <th>{{ $t('mh.mine.col.access') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="device in owned?.items ?? []" :key="device.id">
            <td>
              <div class="d-flex align-center flex-wrap ga-1">
                <span>{{ device.name }}</span>
                <v-btn
                  v-if="deviceCopyName(device)"
                  :icon="copiedKey === `name:${device.id}` ? 'mdi-check' : 'mdi-content-copy'"
                  size="x-small"
                  variant="text"
                  density="compact"
                  :color="copiedKey === `name:${device.id}` ? 'success' : undefined"
                  class="device-loc-copy"
                  data-testid="owned-device-copy-name-btn"
                  :aria-label="$t('mh.dev.copyNameFor', { name: deviceCopyName(device) })"
                  :title="copiedKey === `name:${device.id}` ? $t('mh.dev.copied') : $t('mh.dev.copyNameTip', { name: deviceCopyName(device) })"
                  @click="copyValue(deviceCopyName(device), `name:${device.id}`)"
                />
                <v-chip
                  v-if="rowZone(device).hasZone"
                  size="x-small"
                  :color="zoneChipColor(rowZone(device))"
                  variant="tonal"
                  :prepend-icon="zoneChipIcon(rowZone(device))"
                  :title="formatZoneTooltip(rowZone(device), $t)"
                  :data-zone-source="rowZone(device).zoneSource || undefined"
                  data-testid="owned-device-zone-badge"
                >
                  {{ formatZoneChipLabel(rowZone(device), $t) }}
                </v-chip>
              </div>
              <code>{{ device.id }}</code>
            </td>
            <td>{{ device.machine_name }}</td>
            <td>{{ device.os }}</td>
            <td>
              <v-chip
                size="x-small"
                variant="tonal"
                :color="deviceStatusColor(device.status)"
                data-testid="owned-device-status"
              >
                {{ deviceStatusLabel(device.status) }}
              </v-chip>
            </td>
            <td>
              <div v-if="rowLocation(device).hasAny" class="device-loc-cell" data-testid="owned-device-location-cell">
                <div class="device-loc-primary">
                  <span v-if="rowLocation(device).countryCode" class="geo-code-pill">{{ rowLocation(device).countryCode }}</span>
                  <span class="text-caption font-weight-medium">{{ rowLocation(device).locationText || '—' }}</span>
                </div>
                <div
                  v-if="rowLocation(device).physicalIp"
                  class="device-loc-ip text-caption text-medium-emphasis text-mono"
                  data-testid="owned-device-physical-ip"
                >
                  <span class="mr-1">{{ $t('mh.dev.physicalEgress') }}:</span>
                  <span>{{ rowLocation(device).physicalIp }}</span>
                </div>
                <div class="device-loc-ip text-caption text-medium-emphasis text-mono">
                  <span v-if="rowLocation(device).physicalIp" class="mr-1">{{ $t('mh.dev.currentEgress') }}:</span>
                  <span>{{ rowLocation(device).publicIp || '—' }}</span>
                  <v-btn
                    v-if="rowLocation(device).publicIp"
                    :icon="copiedKey === `ip:${device.id}` ? 'mdi-check' : 'mdi-content-copy'"
                    size="x-small"
                    variant="text"
                    density="compact"
                    :color="copiedKey === `ip:${device.id}` ? 'success' : undefined"
                    class="ml-1 device-loc-copy"
                    :aria-label="$t('mh.dev.copyIpFor', { name: device.name })"
                    :title="copiedKey === `ip:${device.id}` ? $t('mh.dev.copied') : $t('mh.dev.copyIp')"
                    @click="copyValue(rowLocation(device).publicIp, `ip:${device.id}`)"
                  />
                </div>
              </div>
              <span v-else class="text-caption text-medium-emphasis" data-testid="owned-device-location-empty">—</span>
            </td>
            <td><code>{{ device.tenant_id }}</code></td>
            <td>
              <v-btn
                size="small"
                :disabled="device.status !== 'online'"
                :to="nativeDesktop ? undefined : { name: 'agent-remote', params: { tenantId: device.tenant_id, agentId: device.id } }"
                :href="nativeDesktop ? remoteUrl(device) : undefined"
                :target="nativeDesktop ? '_blank' : undefined"
                :rel="nativeDesktop ? 'noopener noreferrer' : undefined"
              >
                {{ $t('mh.mine.openDesktop') }}
              </v-btn>
              <v-btn
                size="small"
                variant="tonal"
                color="primary"
                class="ml-1"
                prepend-icon="mdi-shield-lock-outline"
                :data-testid="'vpn-device-' + device.id"
                :to="nativeDesktop ? undefined : { name: 'device-vpn', params: { tenantId: device.tenant_id, agentId: device.id } }"
                :href="nativeDesktop ? vpnPanelUrl(device) : undefined"
                :target="nativeDesktop ? '_blank' : undefined"
                :rel="nativeDesktop ? 'noopener noreferrer' : undefined"
              >
                {{ $t('mh.devMenu.vpnPanel') }}
              </v-btn>
              <v-btn
                size="small"
                variant="tonal"
                class="ml-1"
                :data-testid="'share-device-' + device.id"
                :to="{ path: '/device-shares', query: { ...(nativeDesktop ? { desktop: '1' } : {}), direction: 'sent', share_device: device.id } }"
              >
                {{ $t('mh.mine.share') }}
              </v-btn>
            </td>
          </tr>
          <tr v-if="owned && owned.items.length === 0">
            <td colspan="7">{{ owned.total === 0 ? $t('mh.mine.noneOwned') : $t('mh.mine.nonePage') }}</td>
          </tr>
        </tbody>
      </v-table>
      </div>
      <v-pagination v-if="owned && owned.total > 25" v-model="page" :length="Math.ceil(owned.total / 25)" :disabled="loading" />
      <p class="text-body-2 mt-2">{{ $t('mh.mine.footer') }}</p>
    </template>

    <div v-else class="personal-shares-tab" data-testid="personal-shares-pane">
      <DeviceInvitations />
    </div>
  </v-container>
</template>
<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { usePolling } from '@/composables/usePolling'
import { useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import { useDelayedBusy } from '@/composables/useAsyncResource'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import { useAuthStore } from '@/stores/auth'
import { appOrigin } from '@/utils/deployment'
import {
  formatDeviceLocation,
  formatDeviceZone,
  formatZoneChipLabel,
  formatZoneTooltip,
  zoneChipColor,
  zoneChipIcon,
  type DeviceZoneFields,
  type GeoLocationFields,
} from '@/utils/deviceLocation'
import DeviceInvitations from '@/views/devices/DeviceInvitations.vue'

interface OwnedDevice extends GeoLocationFields, DeviceZoneFields {
  id: string
  name: string
  machine_name: string
  os: string
  status: string
  tenant_id: string
}
interface OwnedPage {
  items: OwnedDevice[]
  page: number
  total: number
}
interface ShareCounts {
  active_devices: number
  active_grants: number
  total_records: number
  expired_records: number
  revoked_records: number
}
interface Summary {
  own_devices: number
  received: ShareCounts
  sent: ShareCounts
}
type PersonalTab = 'devices' | 'shares'

defineOptions({ name: 'PersonalDevicesView' })

const auth = useAuthStore()
const route = useRoute()
const router = useRouter()
const { t, locale } = useI18n()
const { isActive, onActivate } = useViewActive()

function resolveTab(): PersonalTab {
  return route.name === 'device-shares' || route.query.tab === 'shares' ? 'shares' : 'devices'
}

const activeTab = ref<PersonalTab>(resolveTab())
const { renderedTab, isSwitching: isTabSwitching } = useDeferredTab(activeTab, {
  trackWarm: false,
})
const tabLoadingLabel = computed(() => {
  const label =
    activeTab.value === 'shares' ? t('mh.deviceInvitations.title') : t('mh.mine.myDevices')
  return String(locale.value).startsWith('zh') ? `正在加载${label}…` : `Loading ${label}…`
})
watch(
  () => [route.name, route.query.tab] as const,
  () => {
    if (!isActive.value) return
    activeTab.value = resolveTab()
  },
)

function selectTab(next: unknown) {
  const tab: PersonalTab = next === 'shares' ? 'shares' : 'devices'
  activeTab.value = tab
  const targetRouteName = tab === 'shares' ? 'device-shares' : 'my-devices'
  if (router.hasRoute(targetRouteName)) {
    const query = nativeDesktop.value ? { desktop: '1' } : {}
    void router.replace({ name: targetRouteName, query })
  }
}

function deviceStatusLabel(status: string): string {
  if (status === 'online') return t('mh.mesh.status.online')
  if (status === 'stale') return t('mh.mesh.status.stale')
  if (status === 'offline') return t('mh.mesh.status.offline')
  return status
}

function deviceStatusColor(status: string): string {
  if (status === 'online') return 'success'
  if (status === 'stale') return 'warning'
  return 'default'
}

const page = ref(1)
const owned = ref<OwnedPage | null>(null)
const summary = ref<Summary | null>(null)
const loading = ref(false)
const showLoadingBar = useDelayedBusy(loading)
const error = ref('')
const copiedKey = ref('')
let copiedTimer: ReturnType<typeof setTimeout> | null = null
const rowLocation = (d: OwnedDevice) => formatDeviceLocation(d)
const rowZone = (d: OwnedDevice) => formatDeviceZone(d)
function deviceCopyName(d: OwnedDevice): string {
  return (d.machine_name || '').trim() || (d.name || '').trim()
}
async function copyValue(value: string, key: string) {
  if (!value) return
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value)
    } else if (typeof document !== 'undefined' && document.body && typeof document.execCommand === 'function') {
      const ta = document.createElement('textarea')
      ta.value = value
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      ta.remove()
      if (!ok) return
    } else {
      return
    }
    copiedKey.value = key
    if (copiedTimer !== null) clearTimeout(copiedTimer)
    copiedTimer = setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
      copiedTimer = null
    }, 1500)
  } catch {
    /* ignore */
  }
}
const nativeDesktop = computed(() => route.query.desktop === '1')
const buckets = [
  { key: 'received', label: 'mh.shares.tabReceived' },
  { key: 'sent', label: 'mh.shares.tabSent' },
] as const
const base = appOrigin(window.location.origin).replace(/\/$/, '')
function remoteUrl(device: OwnedDevice) {
  return `${base}/tenant/${encodeURIComponent(device.tenant_id)}/agent/${encodeURIComponent(device.id)}/remote`
}
function vpnPanelUrl(device: OwnedDevice) {
  return `${base}/tenant/${encodeURIComponent(device.tenant_id)}/devices/${encodeURIComponent(device.id)}/vpn?embed=1`
}
let generation = 0
let alive = true
async function load() {
  const user = auth.user?.id
  const attempt = ++generation
  const requestedPage = page.value
  if (!user) {
    owned.value = null
    summary.value = null
    loading.value = false
    error.value = ''
    return
  }
  loading.value = true
  error.value = ''
  try {
    const [devices, counts] = await Promise.all([
      api.get<OwnedPage>(`/account/devices?page=${requestedPage}&per_page=25`),
      api.get<Summary>('/account/devices/summary'),
    ])
    if (!alive || attempt !== generation || auth.user?.id !== user) return
    const count = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0
    const bucket = (v: ShareCounts) =>
      v &&
      [v.active_devices, v.active_grants, v.total_records, v.expired_records, v.revoked_records].every(count) &&
      v.active_devices <= v.active_grants &&
      v.active_grants + v.expired_records + v.revoked_records === v.total_records
    if (
      !count(devices.total) ||
      devices.page !== requestedPage ||
      !Array.isArray(devices.items) ||
      devices.items.length > 25 ||
      devices.items.length > devices.total ||
      !count(counts.own_devices) ||
      !bucket(counts.received) ||
      !bucket(counts.sent)
    ) {
      throw new Error('Invalid personal directory response')
    }
    owned.value = devices
    summary.value = counts
  } catch {
    if (alive && attempt === generation && auth.user?.id === user) error.value = t('mh.mine.refreshFailed')
  } finally {
    if (alive && attempt === generation && auth.user?.id === user) loading.value = false
  }
}
let dirtyWhileInactive = false

watch(
  () => auth.user?.id,
  () => {
    ++generation
    owned.value = null
    summary.value = null
    error.value = ''
    if (page.value !== 1) page.value = 1
    if (!isActive.value) {
      dirtyWhileInactive = true
      loading.value = false
      return
    }
    dirtyWhileInactive = false
    void load()
  },
  { immediate: true },
)
watch(page, () => {
  if (!isActive.value) {
    dirtyWhileInactive = true
    return
  }
  void load()
})
onActivate(() => {
  activeTab.value = resolveTab()
  if (dirtyWhileInactive) {
    dirtyWhileInactive = false
    void load()
  }
})
usePolling(() => load(), 30_000, { immediate: false })
onBeforeUnmount(() => {
  alive = false
  ++generation
  if (copiedTimer !== null) clearTimeout(copiedTimer)
})
</script>
<style scoped>
.personal-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.personal-surface-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}

.personal-kpi-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-tile-bg) !important;
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow) !important;
}

.device-loc-cell { display: flex; flex-direction: column; gap: 2px; line-height: 1.25; }
.device-loc-primary { display: inline-flex; align-items: center; gap: 6px; }
.device-loc-ip { display: inline-flex; align-items: center; line-height: 1.2; }
.device-loc-copy { height: 18px !important; width: 18px !important; }
.geo-code-pill {
  display: inline-block;
  padding: 0 5px;
  border-radius: 4px;
  font-family: var(--mh-font-mono, ui-monospace, SFMono-Regular, Menlo, Consolas, monospace);
  font-size: 10px;
  font-weight: 600;
  line-height: 16px;
  letter-spacing: 0.4px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline);
}
</style>
