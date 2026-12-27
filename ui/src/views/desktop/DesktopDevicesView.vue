<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 ddv-root" data-testid="desktop-devices-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div>
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="text-h5 font-weight-semibold mb-0">{{ t('mh.nav.devices') }}</h1>
          <v-chip size="x-small" variant="tonal" color="primary" class="mh-tabular">
            {{ tr(`${onlineCount} / ${devices.length} 在线`, `${onlineCount} / ${devices.length} online`) }}
          </v-chip>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('点击任意设备可打开详情抽屉，快速发起远程桌面、发送文件、端口转发、延迟测速与唤醒。', 'Select any device to inspect details, launch remote desktop, send files, forward ports, or wake.') }}
        </p>
      </div>

      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn-toggle
          v-model="viewMode"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="desktop-devices-view-toggle"
        >
          <v-btn value="list" size="x-small" prepend-icon="mdi-format-list-bulleted">
            {{ tr('列表', 'List') }}
          </v-btn>
          <v-btn value="map" size="x-small" prepend-icon="mdi-earth">
            {{ tr('地球视图', 'Map') }}
          </v-btn>
        </v-btn-toggle>
        <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loadingDevices" @click="reload">
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn size="small" color="primary" variant="tonal" prepend-icon="mdi-account-plus-outline" to="/onboarding">
          {{ tr('账号与加入', 'Account / Join') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <!-- Optional Globe Map View -->
    <DesktopMeshGlobeCard
      v-if="viewMode === 'map'"
      :height="0"
      :title="tr('设备全球分布', 'Device Map')"
      :subtitle="tr('点击任意设备节点打开详情抽屉', 'Click any device marker to open the inspector')"
      class="mb-4 ddv-map-card"
      @select-device="openInspector"
    />

    <!-- Search & Filters -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div class="d-flex align-center flex-wrap ga-2 flex-grow-1">
        <v-text-field
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="tr('搜索设备名称、地址、地区或系统…', 'Search name, IP, location, or OS…')"
          style="min-width: 220px; max-width: 320px"
          data-testid="desktop-devices-search"
        />
        <v-chip-group v-model="presenceFilter" mandatory selected-class="text-primary">
          <v-chip value="all" size="small" variant="outlined">{{ tr('全部', 'All') }} ({{ devices.length }})</v-chip>
          <v-chip value="online" size="small" variant="outlined">{{ tr('在线', 'Online') }} ({{ onlineCount }})</v-chip>
          <v-chip value="offline" size="small" variant="outlined">{{ tr('离线', 'Offline') }} ({{ devices.length - onlineCount }})</v-chip>
        </v-chip-group>
      </div>
    </div>

    <!-- Clean Responsive Device List (Zero Horizontal Overflow — secondary info lives in Inspector Drawer) -->
    <v-card variant="outlined" rounded="lg" class="ddv-list-card">
      <v-progress-linear v-if="loadingDevices" indeterminate color="primary" />
      <div v-if="filteredDevices.length > 0" class="ddv-list" data-testid="desktop-devices-table">
        <div
          v-for="dev in filteredDevices"
          :key="dev.id"
          class="ddv-row"
          role="button"
          tabindex="0"
          :data-testid="`desktop-device-row-${dev.id}`"
          @click="openInspector(dev)"
          @keyup.enter="openInspector(dev)"
        >
          <div class="ddv-identity min-width-0">
            <span class="ddv-os-tile" :class="{ 'is-online': dev.is_online }">
              <v-icon size="18" :color="dev.is_online ? 'primary' : 'medium-emphasis'">
                {{ osIcon(dev.os) }}
              </v-icon>
            </span>
            <div class="min-width-0">
              <div class="d-flex align-center flex-wrap ga-2">
                <span class="font-weight-semibold text-body-2 text-truncate">
                  {{ dev.display_name || dev.name }}
                </span>
                <v-chip v-if="dev.is_self" size="x-small" color="primary" variant="tonal">
                  {{ tr('本机', 'This device') }}
                </v-chip>
                <v-chip
                  v-for="tag in (dev.tags ?? []).slice(0, 2)"
                  :key="tag"
                  size="x-small"
                  variant="outlined"
                >
                  #{{ tag }}
                </v-chip>
              </div>
              <div class="text-caption text-medium-emphasis text-truncate mt-1">
                <span class="mh-mono">{{ dev.overlay_ip || '—' }}</span>
                <template v-if="locationText(dev)"> · {{ locationText(dev) }}</template>
                <template v-if="dev.os"> · <span class="text-uppercase">{{ dev.os }}</span></template>
                <template v-if="dev.version"> · <span class="mh-mono">{{ formatDisplayVersion(dev.version) }}</span></template>
              </div>
            </div>
          </div>

          <div class="ddv-right flex-shrink-0" @click.stop>
            <span
              class="mh-presence ddv-status"
              :class="dev.is_online ? 'mh-presence--online' : 'mh-presence--offline'"
            >
              <span class="mh-presence__dot" />
              {{ dev.is_online ? tr('在线', 'Online') : tr('离线', 'Offline') }}
            </span>

            <v-btn
              v-if="dev.is_online && !dev.is_self"
              size="x-small"
              color="primary"
              variant="tonal"
              prepend-icon="mdi-monitor-eye"
              @click="openRemote(dev)"
            >
              {{ tr('远控', 'Connect') }}
            </v-btn>
            <v-btn
              v-else-if="!dev.is_online && (dev.tenant_id || desktopTenantId)"
              size="x-small"
              color="primary"
              variant="outlined"
              prepend-icon="mdi-power-plug-outline"
              @click="wakeDevice(dev)"
            >
              {{ tr('唤醒', 'Wake') }}
            </v-btn>

            <v-btn
              size="x-small"
              variant="text"
              prepend-icon="mdi-information-outline"
              :data-testid="`desktop-device-inspect-${dev.id}`"
              @click="openInspector(dev)"
            >
              {{ tr('详情', 'Details') }}
            </v-btn>
          </div>
        </div>
      </div>

      <div v-else class="text-center py-8 px-4">
        <v-icon size="40" color="medium-emphasis" class="mb-2">mdi-laptop-off</v-icon>
        <div class="text-body-2 font-weight-medium mb-1">
          {{ isSignedIn ? tr('暂无匹配的设备', 'No matching devices') : tr('尚未登录个人账号', 'Sign in to view your devices') }}
        </div>
        <div class="text-caption text-medium-emphasis mb-3">
          {{ isSignedIn ? tr('点击刷新同步最新设备列表。', 'Click Refresh to pull the latest devices.') : tr('登录后可一键远程桌面、发送文件与端口转发。', 'Sign in to unlock remote desktop, file drop, and port forwards.') }}
        </div>
        <v-btn v-if="!isSignedIn" size="small" color="primary" variant="flat" to="/onboarding">
          {{ tr('前往登录', 'Go to Sign In') }}
        </v-btn>
      </div>
    </v-card>

    <!-- Shared Slide-Over Device Inspector -->
    <DesktopDeviceInspectorDrawer
      v-model="inspectorOpen"
      :device="inspectedDevice"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  invokeDesktop,
  refreshDesktopDevices,
  refreshDesktopMesh,
  useDesktopContext,
  type DesktopDeviceItem,
} from '@/composables/useDesktopContext'
import { formatDisplayVersion } from '@/utils/format'
import DesktopMeshGlobeCard from '@/components/desktop/DesktopMeshGlobeCard.vue'
import DesktopDeviceInspectorDrawer from '@/components/desktop/DesktopDeviceInspectorDrawer.vue'

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { devices, loadingDevices, isSignedIn, desktopTenantId } = useDesktopContext()

const viewMode = ref<'list' | 'map'>('list')
const search = ref('')
const presenceFilter = ref<'all' | 'online' | 'offline'>('all')
const notice = ref('')
const error = ref('')
const inspectorOpen = ref(false)
const inspectedDeviceId = ref<string | null>(null)

const inspectedDevice = computed(
  () => devices.value.find((d) => d.id === inspectedDeviceId.value) ?? null,
)

const onlineCount = computed(() => devices.value.filter((d) => d.is_online).length)

const filteredDevices = computed(() => {
  const q = search.value.trim().toLowerCase()
  return [...devices.value]
    .filter((d) => {
      if (presenceFilter.value === 'online' && !d.is_online) return false
      if (presenceFilter.value === 'offline' && d.is_online) return false
      if (!q) return true
      return [d.display_name, d.name, d.overlay_ip, d.os, d.magic_dns_name, d.city, d.country, ...(d.tags ?? [])]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q))
    })
    .sort((a, b) => {
      if (a.is_online !== b.is_online) return a.is_online ? -1 : 1
      return (a.display_name || a.name).localeCompare(b.display_name || b.name)
    })
})

function osIcon(os?: string): string {
  const low = (os || '').toLowerCase()
  if (low.includes('win')) return 'mdi-microsoft-windows'
  if (low.includes('mac') || low.includes('darwin')) return 'mdi-apple'
  if (low.includes('android')) return 'mdi-android'
  if (low.includes('ios')) return 'mdi-cellphone'
  return 'mdi-linux'
}

function locationText(dev: DesktopDeviceItem): string {
  return [dev.city, dev.country_code || dev.country].filter(Boolean).join(', ')
}

function openInspector(dev: DesktopDeviceItem) {
  inspectedDeviceId.value = dev.id
  inspectorOpen.value = true
}

async function reload() {
  error.value = ''
  await Promise.allSettled([refreshDesktopDevices(), refreshDesktopMesh()])
}

async function openRemote(dev: DesktopDeviceItem) {
  error.value = ''
  try {
    await invokeDesktop('cmd_open_remote', { agentId: dev.id, org: null })
    notice.value = tr(`正在打开「${dev.display_name || dev.name}」的远程桌面`, `Opening remote desktop for ${dev.display_name || dev.name}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function wakeDevice(dev: DesktopDeviceItem) {
  const tid = dev.tenant_id || desktopTenantId.value
  if (!tid) return
  error.value = ''
  try {
    await invokeDesktop('cmd_agent_wol', { tenantId: tid, agentId: dev.id, mac: null, port: null })
    notice.value = tr(`已向「${dev.display_name || dev.name}」发送远程唤醒指令`, `Sent Wake-on-LAN to ${dev.display_name || dev.name}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

onMounted(() => {
  void reload()
})
</script>

<style scoped>
.ddv-root {
  min-width: 0;
}
.ddv-map-card {
  height: clamp(480px, calc(100vh - 270px), 860px);
}
.ddv-list-card {
  overflow: hidden;
}
.ddv-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline, rgba(148, 163, 184, 0.15));
  cursor: pointer;
  transition: background 140ms ease;
}
.ddv-row:last-child {
  border-bottom: none;
}
.ddv-row:hover {
  background: rgba(var(--v-theme-primary), 0.04);
}
.ddv-identity {
  display: flex;
  align-items: center;
  gap: 12px;
  flex: 1 1 280px;
}
.ddv-os-tile {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(var(--v-theme-on-surface), 0.06);
  flex-shrink: 0;
}
.ddv-os-tile.is-online {
  background: rgba(var(--v-theme-primary), 0.12);
}
.ddv-right {
  display: flex;
  align-items: center;
  gap: 10px;
}
.ddv-status {
  font-size: 0.74rem;
  font-weight: 600;
}
</style>
