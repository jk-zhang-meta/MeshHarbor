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
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-radar"
          :loading="pingingAll"
          :disabled="onlineCount === 0"
          data-testid="desktop-devices-ping-all"
          @click="pingAllOnline(true)"
        >
          {{ tr('测速', 'Ping All') }}
        </v-btn>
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

    <!-- Optional Globe Map View (Frame-1 loading shell; WebGL globe mounts post-paint) -->
    <DesktopMeshGlobeCard
      v-if="viewMode === 'map' && renderedViewMode === 'map'"
      :height="0"
      :title="tr('设备全球分布', 'Device Map')"
      :subtitle="tr('点击任意设备节点打开详情抽屉', 'Click any device marker to open the inspector')"
      class="mb-4 ddv-map-card"
      @select-device="openInspector"
    />
    <div
      v-else-if="viewMode === 'map'"
      class="mb-4 ddv-map-card ddv-map-loading-shell"
    >
      <DesktopPageLoadingShell
        compact
        :loading-label="tr('正在加载全球设备地图…', 'Loading device map…')"
        test-id="desktop-devices-map-loading"
      />
    </div>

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
      <v-progress-linear
        v-if="showInitialLoading || showRefreshBar"
        indeterminate
        color="primary"
        :height="showInitialLoading ? 3 : 2"
        :class="{ 'ddv-refresh-bar': showRefreshBar && !showInitialLoading }"
      />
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
              <v-icon size="18" :color="dev.is_online ? undefined : 'medium-emphasis'">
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
            <button
              v-if="dev.is_online && !dev.is_self && dev.overlay_ip"
              type="button"
              class="ddv-ping-pill mh-mono mh-tabular"
              :class="[
                pingToneClass(dev),
                { 'is-probing': Boolean(probingIds[dev.id]) },
              ]"
              :title="pingTooltip(dev)"
              :data-testid="`desktop-device-ping-${dev.id}`"
              @click="pingOne(dev)"
            >
              <v-icon
                size="12"
                :class="{ 'ddv-spin': Boolean(probingIds[dev.id]) && peerLatency(dev).rttMs == null }"
              >
                {{ probingIds[dev.id] && peerLatency(dev).rttMs == null ? 'mdi-loading' : 'mdi-radar' }}
              </v-icon>
              <span v-if="peerLatency(dev).pathLabel" class="ddv-ping-path">{{ peerLatency(dev).pathLabel }}</span>
              <span class="ddv-ping-ms">{{ formatPingLabel(dev) }}</span>
            </button>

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

      <DesktopPageLoadingShell
        v-else-if="loadingDevices && devices.length === 0"
        compact
        :loading-label="tr('正在同步设备列表…', 'Loading devices…')"
      />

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

    <!-- Shared Slide-Over Device Inspector (lazy-mounted only when opened) -->
    <DesktopDeviceInspectorDrawer
      v-if="inspectorOpen || Boolean(inspectedDevice)"
      v-model="inspectorOpen"
      :device="inspectedDevice"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useDelayedBusy } from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import {
  invokeDesktop,
  refreshDesktopDevices,
  refreshDesktopDeviceView,
  refreshDesktopMesh,
  useDesktopContext,
  type DesktopDeviceItem,
} from '@/composables/useDesktopContext'
import { formatDisplayVersion } from '@/utils/format'
import { meshLatencyTier } from '@/utils/latencyTone'
import DesktopMeshGlobeCard from '@/components/desktop/DesktopMeshGlobeCard.vue'
import DesktopDeviceInspectorDrawer from '@/components/desktop/DesktopDeviceInspectorDrawer.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'

defineOptions({ name: 'DesktopDevicesView' })

interface LivePingSample {
  rttMs: number | null
  failed: boolean
  at: number
}

interface ResolvedPeerLatency {
  rttMs: number | null
  pathLabel: string
  stalled: boolean
  failed: boolean
}

const LIVE_PING_FRESH_MS = 45_000
const PEER_POLL_MS = 4_000
const AUTO_PING_SWEEP_MS = 12_000
const STALE_REFRESH_MS = 10_000

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { isActive, onActivate, onDeactivate } = useViewActive()
const { devices, deviceView, mesh, contextEpoch, loadingDevices, isSignedIn, desktopTenantId } = useDesktopContext()

const showInitialLoading = useDelayedBusy(() => loadingDevices.value && devices.value.length === 0, 150)
const showRefreshBar = useDelayedBusy(() => loadingDevices.value && devices.value.length > 0, 250)

const viewMode = ref<'list' | 'map'>('list')
const { renderedTab: renderedViewMode, resetWarm: resetViewModeWarm } = useDeferredTab(viewMode, {
  trackWarm: false,
})
const search = ref('')
const presenceFilter = ref<'all' | 'online' | 'offline'>('all')
const notice = ref('')
const error = ref('')
const inspectorOpen = ref(false)
const inspectedDeviceId = ref<string | null>(null)
const pingingAll = ref(false)
const livePings = reactive<Record<string, LivePingSample>>({})
const probingIds = reactive<Record<string, boolean>>({})

let unmounted = false
let deactivated = false
let dirty = false
let lastRefreshAt = 0
let sweepInFlight = false
let peerPollTimer: ReturnType<typeof setInterval> | null = null
let pingSweepTimer: ReturnType<typeof setInterval> | null = null
let cancelActivateRefresh: (() => void) | null = null
let cancelMapResume: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

function cancelPendingMapResume() {
  if (cancelMapResume) {
    cancelMapResume()
    cancelMapResume = null
  }
}

const inspectedDevice = computed(
  () => devices.value.find((d) => d.id === inspectedDeviceId.value) ?? null,
)

const onlineCount = computed(() => devices.value.filter((d) => d.is_online).length)

const peerByAgentId = computed(() => {
  const map = new Map<string, NonNullable<NonNullable<typeof deviceView.value>['peers']>[number]>()
  for (const p of deviceView.value?.peers ?? []) {
    if (p.agent_id) map.set(p.agent_id, p)
  }
  return map
})

const peerByNodeId = computed(() => {
  const map = new Map<string, NonNullable<NonNullable<typeof deviceView.value>['peers']>[number]>()
  for (const p of deviceView.value?.peers ?? []) {
    if (p.node_id) map.set(p.node_id, p)
  }
  return map
})

const peerByOverlayIp = computed(() => {
  const map = new Map<string, NonNullable<NonNullable<typeof deviceView.value>['peers']>[number]>()
  for (const p of deviceView.value?.peers ?? []) {
    if (p.overlay_ip) map.set(p.overlay_ip, p)
  }
  return map
})

const meshSelfEdgeByNodeId = computed(() => {
  const map = new Map<string, { carrier: string; rttMs: number | null; stalled: boolean }>()
  const m = mesh.value
  const selfId = m?.self_node_id
  if (!m?.edges?.length || !selfId) return map
  for (const e of m.edges) {
    let other: string | null = null
    if (e.from === selfId) other = e.to
    else if (e.to === selfId) other = e.from
    if (!other) continue
    const ownEnd = e.ends?.find((end) => end.node === selfId)
    const rtt =
      typeof ownEnd?.rtt_ms === 'number' && Number.isFinite(ownEnd.rtt_ms)
        ? ownEnd.rtt_ms
        : typeof e.rtt_ms === 'number' && Number.isFinite(e.rtt_ms)
          ? e.rtt_ms
          : null
    map.set(other, {
      carrier: ownEnd?.carrier || e.carrier || '',
      rttMs: rtt,
      stalled: Boolean(ownEnd?.stalled || e.stalled),
    })
  }
  return map
})

function humanCarrierLabel(raw?: string | null): string {
  const low = (raw || '').toLowerCase()
  if (low === 'direct') return tr('直连', 'Direct')
  if (low === 'tunnel') return tr('隧道', 'Tunnel')
  if (low === 'relay' || low === 'derp' || low.startsWith('relay')) return tr('中继', 'Relay')
  return ''
}

function peerLatency(dev: DesktopDeviceItem): ResolvedPeerLatency {
  const peer =
    peerByAgentId.value.get(dev.id) ??
    (dev.overlay_node_id ? peerByNodeId.value.get(dev.overlay_node_id) : undefined) ??
    (dev.overlay_ip ? peerByOverlayIp.value.get(dev.overlay_ip) : undefined)
  const edge = dev.overlay_node_id ? meshSelfEdgeByNodeId.value.get(dev.overlay_node_id) : undefined
  const pathLabel = humanCarrierLabel(peer?.connection || edge?.carrier)
  const stalled = Boolean(peer?.stalled || edge?.stalled)

  const sample = livePings[dev.id]
  const now = Date.now()
  if (sample && now - sample.at <= LIVE_PING_FRESH_MS) {
    if (sample.rttMs != null && Number.isFinite(sample.rttMs)) {
      return { rttMs: sample.rttMs, pathLabel, stalled, failed: false }
    }
    if (sample.failed && peer?.rtt_ms == null && edge?.rttMs == null) {
      return { rttMs: null, pathLabel, stalled, failed: true }
    }
  }

  if (typeof peer?.rtt_ms === 'number' && Number.isFinite(peer.rtt_ms)) {
    return { rttMs: peer.rtt_ms, pathLabel, stalled, failed: false }
  }
  if (typeof edge?.rttMs === 'number' && Number.isFinite(edge.rttMs)) {
    return { rttMs: edge.rttMs, pathLabel, stalled, failed: false }
  }
  return { rttMs: null, pathLabel, stalled, failed: Boolean(sample?.failed) }
}

function formatPingMs(ms: number): string {
  if (ms < 1) return `${ms.toFixed(1)} ms`
  return `${Math.round(ms)} ms`
}

function formatPingLabel(dev: DesktopDeviceItem): string {
  const info = peerLatency(dev)
  if (info.rttMs != null) return formatPingMs(info.rttMs)
  if (probingIds[dev.id]) return tr('测速中…', 'Pinging…')
  if (info.stalled) return tr('异常', 'Stalled')
  if (info.failed) return tr('超时', 'Timeout')
  return '— ms'
}

function pingToneClass(dev: DesktopDeviceItem): string {
  const info = peerLatency(dev)
  const tier = meshLatencyTier(info.rttMs, { failed: info.failed, stalled: info.stalled })
  if (tier === 'good') return 'is-good'
  if (tier === 'mid') return 'is-mid'
  if (tier === 'warn') return 'is-warn'
  if (tier === 'error') return 'is-error'
  return 'is-muted'
}

function pingTooltip(dev: DesktopDeviceItem): string {
  const info = peerLatency(dev)
  const parts: string[] = []
  if (info.pathLabel) parts.push(info.pathLabel)
  if (info.rttMs != null) parts.push(`${info.rttMs.toFixed(1)} ms`)
  parts.push(tr('点击立即重测延迟', 'Click to ping now'))
  return parts.join(' · ')
}

async function pingOne(dev: DesktopDeviceItem): Promise<void> {
  if (!dev.is_online || dev.is_self || !dev.overlay_ip || probingIds[dev.id] || deactivated || !isActive.value) return
  const startEpoch = contextEpoch.value
  probingIds[dev.id] = true
  try {
    const res = await invokeDesktop<{ overlay_ip?: string; rtt_ms?: number }>('cmd_ping', {
      target: dev.overlay_ip,
      timeoutMs: 2500,
    })
    if (unmounted || deactivated || !isActive.value || contextEpoch.value !== startEpoch) return
    const rtt = typeof res?.rtt_ms === 'number' && Number.isFinite(res.rtt_ms) ? res.rtt_ms : null
    livePings[dev.id] = { rttMs: rtt, failed: rtt == null, at: Date.now() }
  } catch {
    if (unmounted || deactivated || !isActive.value || contextEpoch.value !== startEpoch) return
    const prev = livePings[dev.id]
    livePings[dev.id] = {
      rttMs: prev && Date.now() - prev.at <= LIVE_PING_FRESH_MS ? prev.rttMs : null,
      failed: true,
      at: Date.now(),
    }
  } finally {
    delete probingIds[dev.id]
  }
}

async function pingAllOnline(userTriggered = false): Promise<void> {
  if (unmounted || deactivated || !isActive.value || sweepInFlight) return
  if (!userTriggered && typeof document !== 'undefined' && document.hidden) return
  const targets = devices.value.filter((d) => d.is_online && !d.is_self && Boolean(d.overlay_ip))
  if (targets.length === 0) return

  const startEpoch = contextEpoch.value
  sweepInFlight = true
  if (userTriggered) pingingAll.value = true
  const concurrency = userTriggered ? 6 : 4
  let cursor = 0
  try {
    const workers = Array.from({ length: Math.min(concurrency, targets.length) }, async () => {
      while (!unmounted && !deactivated && isActive.value && contextEpoch.value === startEpoch) {
        const idx = cursor++
        if (idx >= targets.length) break
        await pingOne(targets[idx])
      }
    })
    await Promise.all(workers)
  } finally {
    sweepInFlight = false
    if (userTriggered) pingingAll.value = false
  }
}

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
  const low = (os || '').trim().toLowerCase()
  if (!low) return 'mdi-laptop'
  if (low.includes('mac') || low.includes('darwin')) return 'mdi-apple'
  if (low.includes('win')) return 'mdi-microsoft-windows'
  if (low.includes('android')) return 'mdi-android'
  if (/(?:^|[^a-z])ios(?:[^a-z]|$)/.test(low)) return 'mdi-cellphone'
  if (
    low.includes('linux') ||
    low.includes('ubuntu') ||
    low.includes('debian') ||
    low.includes('centos') ||
    low.includes('fedora') ||
    low.includes('kali') ||
    low.includes('alpine') ||
    low.includes('openwrt') ||
    low.includes('freebsd') ||
    low.includes('unix') ||
    /(?:^|[^a-z])arch(?:linux|[^a-z]|$)/.test(low)
  ) {
    return 'mdi-linux'
  }
  return 'mdi-laptop'
}

function locationText(dev: DesktopDeviceItem): string {
  return [dev.city, dev.country_code || dev.country].filter(Boolean).join(', ')
}

function openInspector(dev: DesktopDeviceItem) {
  inspectedDeviceId.value = dev.id
  inspectorOpen.value = true
}

async function reload(opts?: { skipAutoPing?: boolean }) {
  dirty = false
  lastRefreshAt = Date.now()
  error.value = ''
  await Promise.allSettled([refreshDesktopDevices(), refreshDesktopMesh(), refreshDesktopDeviceView()])
  if (!opts?.skipAutoPing && !unmounted && !deactivated && isActive.value) {
    void pingAllOnline(false)
  }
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

watch(contextEpoch, () => {
  for (const k of Object.keys(livePings)) delete livePings[k]
  for (const k of Object.keys(probingIds)) delete probingIds[k]
  inspectorOpen.value = false
  inspectedDeviceId.value = null
  if (isActive.value) {
    dirty = false
    void reload()
  } else {
    dirty = true
  }
})

function startTimers() {
  if (peerPollTimer === null) {
    peerPollTimer = setInterval(() => {
      if (deactivated || !isActive.value) return
      if (typeof document !== 'undefined' && document.hidden) return
      void refreshDesktopDeviceView()
    }, PEER_POLL_MS)
  }
  if (pingSweepTimer === null) {
    pingSweepTimer = setInterval(() => {
      if (deactivated || !isActive.value) return
      if (typeof document !== 'undefined' && document.hidden) return
      void pingAllOnline(false)
    }, AUTO_PING_SWEEP_MS)
  }
}

function stopTimers() {
  if (peerPollTimer !== null) {
    clearInterval(peerPollTimer)
    peerPollTimer = null
  }
  if (pingSweepTimer !== null) {
    clearInterval(pingSweepTimer)
    pingSweepTimer = null
  }
}

onActivate(() => {
  deactivated = false
  startTimers()
  if (viewMode.value === 'map' && renderedViewMode.value !== 'map') {
    cancelPendingMapResume()
    cancelMapResume = scheduleAfterPaint(() => {
      cancelMapResume = null
      if (!unmounted && !deactivated && isActive.value && viewMode.value === 'map') {
        resetViewModeWarm()
      }
    })
  }
  if (dirty || Date.now() - lastRefreshAt > STALE_REFRESH_MS) {
    dirty = false
    cancelPendingActivateRefresh()
    cancelActivateRefresh = scheduleAfterPaint(() => {
      cancelActivateRefresh = null
      if (!unmounted && !deactivated && isActive.value) {
        void reload({ skipAutoPing: true })
      }
    })
  }
})

onDeactivate(() => {
  deactivated = true
  cancelPendingActivateRefresh()
  cancelPendingMapResume()
  stopTimers()
})

onMounted(() => {
  deactivated = false
  void reload({ skipAutoPing: true })
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (!unmounted && !deactivated && isActive.value) {
      void pingAllOnline(false)
    }
  })
  startTimers()
})

onBeforeUnmount(() => {
  unmounted = true
  deactivated = true
  cancelPendingActivateRefresh()
  cancelPendingMapResume()
  stopTimers()
})
</script>

<style scoped>
.ddv-root {
  min-width: 0;
}
.ddv-map-card {
  height: clamp(480px, calc(100vh - 270px), 860px);
}
.ddv-map-loading-shell {
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 16px;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
.ddv-list-card {
  overflow: hidden;
  border-radius: 14px !important;
  background: var(--mh-surface) !important;
  border: 1px solid var(--mh-hairline) !important;
  box-shadow: var(--mh-card-shadow) !important;
}
.ddv-refresh-bar {
  opacity: 0.55;
}
.ddv-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  content-visibility: auto;
  contain-intrinsic-size: auto 64px;
  flex-wrap: wrap;
  gap: 12px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
  cursor: pointer;
  transition: background-color 140ms ease;
}
.ddv-row:last-child {
  border-bottom: none;
}
.ddv-row:hover {
  background: var(--mh-surface-hover);
}
.ddv-row:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: -2px;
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
  border: 1px solid var(--mh-hairline);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--mh-surface-subtle);
  color: rgba(var(--v-theme-on-surface), 0.56);
  flex-shrink: 0;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease;
}
.ddv-os-tile.is-online {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.2);
  color: var(--mh-primary-ink);
}
.ddv-right {
  display: flex;
  align-items: center;
  gap: 10px;
}
.ddv-ping-pill {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 3px 10px;
  border-radius: 999px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tonal-neutral-bg);
  font-size: 0.72rem;
  font-weight: 600;
  line-height: 1.25;
  cursor: pointer;
  transition: background-color 140ms ease, border-color 140ms ease, opacity 140ms ease;
}
.ddv-ping-pill:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tonal-primary-hover);
}
.ddv-ping-pill.is-probing {
  opacity: 0.78;
}
.ddv-ping-pill.is-good {
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
  border-color: rgba(var(--v-theme-success), 0.24);
}
.ddv-ping-pill.is-good:hover {
  background: var(--mh-tonal-success-hover);
  border-color: rgba(var(--v-theme-success), 0.42);
}
.ddv-ping-pill.is-mid {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.24);
}
.ddv-ping-pill.is-mid:hover {
  background: var(--mh-tonal-primary-hover);
  border-color: rgba(var(--v-theme-primary), 0.42);
}
.ddv-ping-pill.is-warn {
  color: var(--mh-warning-ink);
  background: var(--mh-tonal-warning-bg);
  border-color: rgba(var(--v-theme-warning), 0.26);
}
.ddv-ping-pill.is-warn:hover {
  background: var(--mh-tonal-warning-hover);
  border-color: rgba(var(--v-theme-warning), 0.44);
}
.ddv-ping-pill.is-error {
  color: var(--mh-error-ink);
  background: var(--mh-tonal-error-bg);
  border-color: rgba(var(--v-theme-error), 0.24);
}
.ddv-ping-pill.is-error:hover {
  background: var(--mh-tonal-error-hover);
  border-color: rgba(var(--v-theme-error), 0.42);
}
.ddv-ping-pill.is-muted {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.ddv-ping-path {
  font-family: var(--mh-font-sans, system-ui, sans-serif);
  font-weight: 500;
  opacity: 0.85;
}
.ddv-ping-path::after {
  content: '·';
  margin-left: 4px;
  opacity: 0.55;
}
.ddv-ping-ms {
  min-width: 42px;
  text-align: right;
}
.ddv-spin {
  animation: ddv-spin 900ms linear infinite;
}
@keyframes ddv-spin {
  from {
    transform: rotate(0deg);
  }
  to {
    transform: rotate(360deg);
  }
}
.ddv-status {
  font-size: 0.74rem;
  font-weight: 600;
}
</style>
