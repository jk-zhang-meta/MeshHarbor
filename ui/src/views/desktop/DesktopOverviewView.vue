<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 dov-root" data-testid="desktop-overview-view">
    <!-- Top Status & Account Header -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="text-h5 font-weight-semibold mb-0">{{ deviceName }}</h1>
          <span
            class="mh-presence dov-status-pill"
            :class="daemonOnline ? 'mh-presence--online dov-status-pill--on' : 'mh-presence--offline'"
            data-testid="desktop-daemon-chip"
          >
            <span class="mh-presence__dot" />
            {{ daemonOnline ? tr('本机服务正常', 'Local service ready') : tr('本机服务未运行', 'Local service stopped') }}
          </span>
          <v-chip v-if="status?.agent_version" size="x-small" variant="outlined" class="mh-mono">
            {{ formatDisplayVersion(status.agent_version) }}
          </v-chip>
        </div>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          <template v-if="isSignedIn && accountEmail">
            {{ tr('已登录账号', 'Signed in as') }}: <strong>{{ accountEmail }}</strong>
          </template>
          <template v-else-if="status?.is_guest">
            {{ tr('临时协助模式（本机 VPN、游戏加速与临时受控均可用）', 'Temporary access mode (local VPN & Game Boost ready)') }}
          </template>
          <template v-else>
            {{ tr('离线本地模式 — 可直接使用 VPN 与游戏加速；登录账号后同步全部设备', 'Offline mode — VPN & Game Boost ready; sign in to sync your devices') }}
          </template>
        </p>
      </div>

      <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loadingStatus"
          data-testid="desktop-overview-refresh"
          @click="refreshAll"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          v-if="!isSignedIn"
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-login"
          to="/onboarding"
          data-testid="desktop-overview-signin"
        >
          {{ tr('登录 / 加入', 'Sign In / Join') }}
        </v-btn>
        <v-btn
          v-else
          size="small"
          color="primary"
          variant="tonal"
          prepend-icon="mdi-open-in-new"
          data-testid="desktop-open-web-btn"
          @click="openWebConsole"
        >
          {{ tr('打开网页控制台', 'Web Console') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="status?.attention" type="warning" variant="tonal" density="compact" class="mb-4">
      {{ status.attention }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-4" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-4" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <!-- Pending Remote-Control Consents (Safety Priority) -->
    <v-card v-if="pendingConsents.length > 0" variant="outlined" color="warning" rounded="lg" class="pa-3 mb-4">
      <div class="text-subtitle-2 font-weight-semibold mb-2">
        {{ tr('待审批远程控制请求', 'Pending Remote Access Requests') }}
      </div>
      <div
        v-for="req in pendingConsents"
        :key="req.session"
        class="d-flex align-center justify-space-between flex-wrap ga-2 py-2"
      >
        <div class="text-body-2">{{ req.requester || req.session }}</div>
        <div class="d-flex ga-2">
          <v-btn size="x-small" color="error" variant="outlined" @click="decideConsent(req.session, false)">
            {{ tr('拒绝', 'Deny') }}
          </v-btn>
          <v-btn size="x-small" color="primary" variant="flat" @click="decideConsent(req.session, true)">
            {{ tr('允许', 'Approve') }}
          </v-btn>
        </div>
      </div>
    </v-card>

    <!-- 4-Card Live Status Ribbon (Human Vocabulary Only) -->
    <div class="dov-kpi-grid mb-4">
      <div class="dov-kpi-card">
        <div class="dov-kpi-head">
          <span class="dov-kpi-label">{{ tr('管理服务器', 'Management Server') }}</span>
          <span
            class="dov-kpi-icon"
            :class="
              controlOnline
                ? 'dov-kpi-icon--success'
                : controlReconnecting
                  ? 'dov-kpi-icon--info'
                  : undefined
            "
          >
            <SfIcon name="cloud" :size="15" />
          </span>
        </div>
        <div class="dov-kpi-val" :class="{ 'dov-kpi-val--reconnecting': controlReconnecting }">
          {{
            controlOnline
              ? tr('已连接', 'Connected')
              : controlReconnecting
                ? tr('正在同步…', 'Connecting…')
                : tr('未连接', 'Offline')
          }}
        </div>
        <div class="dov-kpi-sub text-truncate">
          {{ serverHostLabel }}
        </div>
      </div>

      <div class="dov-kpi-card">
        <div class="dov-kpi-head">
          <span class="dov-kpi-label">{{ tr('我的设备网络', 'My Device Network') }}</span>
          <span class="dov-kpi-icon" :class="{ 'dov-kpi-icon--primary': Boolean(overlayIp) }">
            <SfIcon name="mesh" :size="15" />
          </span>
        </div>
        <div class="dov-kpi-val mh-mono">
          {{ overlayIp || tr('未激活', 'Inactive') }}
        </div>
        <div class="dov-kpi-sub mh-tabular">
          {{ tr(`在线对端 ${onlinePeers} 台`, `${onlinePeers} online peers`) }}
        </div>
      </div>

      <router-link to="/vpn" class="dov-kpi-card dov-kpi-card--link">
        <div class="dov-kpi-head">
          <span class="dov-kpi-label">{{ t('nav.vpn') }}</span>
          <span class="dov-kpi-icon" :class="{ 'dov-kpi-icon--success': Boolean(vpnSnap?.running) }">
            <SfIcon name="vpn" :size="15" />
          </span>
        </div>
        <div class="dov-kpi-val">
          {{ vpnSummaryHeadline }}
        </div>
        <div class="dov-kpi-sub text-truncate">
          {{ vpnSummarySub }}
        </div>
      </router-link>

      <router-link to="/devices" class="dov-kpi-card dov-kpi-card--link">
        <div class="dov-kpi-head">
          <span class="dov-kpi-label">{{ t('mh.nav.devices') }}</span>
          <span class="dov-kpi-icon" :class="{ 'dov-kpi-icon--primary': onlineDeviceCount > 0 }">
            <SfIcon name="devices" :size="15" />
          </span>
        </div>
        <div class="dov-kpi-val mh-tabular">
          {{ onlineDeviceCount }} / {{ devices.length }}
        </div>
        <div class="dov-kpi-sub">
          {{ tr('点击查看全部设备', 'View all devices') }}
        </div>
      </router-link>
    </div>

    <!-- SIGNATURE CENTERPIECE: 3D Interactive Earth Globe + Online Devices Split -->
    <div class="dov-hero-split mb-4" data-testid="desktop-overview-globe-split">
      <DesktopMeshGlobeCard
        v-if="globeReady"
        :height="0"
        :title="tr('全球设备网络', 'Global Device Network')"
        :subtitle="tr('点击地球上的设备节点可查看详情、发起远程桌面或延迟测速', 'Click any device on the globe to inspect, connect, or ping')"
        @select-device="openInspector"
      />
      <div v-else class="dov-globe-placeholder" aria-hidden="true" />

      <!-- Companion Nearby / Online Devices List -->
      <section class="dov-devices-panel" data-testid="desktop-overview-devices-panel">
        <div class="dov-panel-head">
          <div>
            <h2 class="dov-panel-title">{{ tr('在线与常用设备', 'Devices') }}</h2>
            <div class="text-caption text-medium-emphasis mh-tabular">
              {{ tr(`${onlineDeviceCount} 台在线 · 共 ${devices.length} 台`, `${onlineDeviceCount} online · ${devices.length} total`) }}
            </div>
          </div>
          <v-btn size="x-small" variant="text" color="primary" to="/devices" append-icon="mdi-chevron-right">
            {{ tr('全部', 'All') }}
          </v-btn>
        </div>

        <div v-if="prioritizedDevices.length > 0" class="dov-device-list">
          <div
            v-for="dev in prioritizedDevices"
            :key="dev.id"
            class="dov-device-item"
            role="button"
            tabindex="0"
            :data-testid="`desktop-overview-device-${dev.id}`"
            @click="openInspector(dev)"
            @keyup.enter="openInspector(dev)"
          >
            <div class="d-flex align-center ga-2 min-width-0">
              <span class="dov-dev-dot" :class="dev.is_online ? 'is-on' : 'is-off'" />
              <v-icon size="16" class="text-medium-emphasis flex-shrink-0">{{ osIcon(dev.os) }}</v-icon>
              <div class="min-width-0">
                <div class="text-body-2 font-weight-medium text-truncate">
                  {{ dev.display_name || dev.name }}
                  <span v-if="dev.is_self" class="dov-self-tag ml-1">{{ tr('本机', 'This') }}</span>
                </div>
                <div class="text-caption text-medium-emphasis text-truncate mh-mono">
                  {{ deviceSubtitle(dev) }}
                </div>
              </div>
            </div>

            <div class="d-flex align-center ga-1 flex-shrink-0" @click.stop>
              <span
                v-if="dev.is_online && !dev.is_self && deviceRttMs(dev) != null"
                class="dov-ping-tag mh-mono mh-tabular"
                :class="deviceRttTone(deviceRttMs(dev)!)"
              >
                {{ formatOverviewPing(deviceRttMs(dev)!) }}
              </span>
              <v-btn
                v-if="dev.is_online && !dev.is_self"
                size="x-small"
                color="primary"
                variant="tonal"
                @click="openRemote(dev)"
              >
                {{ tr('远控', 'Connect') }}
              </v-btn>
              <v-btn
                size="x-small"
                icon="mdi-chevron-right"
                variant="text"
                :aria-label="tr('查看详情', 'Inspect')"
                @click="openInspector(dev)"
              />
            </div>
          </div>
        </div>

        <div v-else class="dov-empty-panel">
          <v-icon size="34" color="medium-emphasis" class="mb-2">mdi-laptop</v-icon>
          <div class="text-body-2 font-weight-medium mb-1">
            {{ isSignedIn ? tr('暂无其他设备', 'No devices yet') : tr('登录后同步所有设备', 'Sign in to sync devices') }}
          </div>
          <div class="text-caption text-medium-emphasis mb-3">
            {{ tr('在电脑、服务器或路由器上安装 MeshHarbor 后将自动显示在这里。', 'Install MeshHarbor on your computers or servers to reach them here.') }}
          </div>
          <v-btn v-if="!isSignedIn" size="small" color="primary" variant="flat" to="/onboarding">
            {{ tr('登录账号', 'Sign In') }}
          </v-btn>
        </div>
      </section>
    </div>

    <!-- Compact Service & Updates Footer -->
    <v-card variant="outlined" rounded="lg" class="pa-4 dov-footer-card">
      <div class="d-flex align-center justify-space-between flex-wrap ga-3">
        <div class="min-width-0">
          <div class="text-subtitle-2 font-weight-semibold dov-footer-title">
            {{ tr('本机服务与软件更新', 'Local Service & Updates') }}
          </div>
          <div class="text-caption text-medium-emphasis mt-1">
            {{ tr('当前版本', 'Version') }}: <span class="mh-mono">{{ formatDisplayVersion(updateInfo?.current || status?.agent_version) || '—' }}</span>
            <template v-if="updateInfo?.latest && updateInfo.update_available">
              · {{ tr('发现新版本', 'Update available') }}: <strong class="mh-mono">{{ formatDisplayVersion(updateInfo.latest) }}</strong>
            </template>
            <template v-else-if="updateInfo?.stage === 'up_to_date'">
              · {{ tr('已是最新版本', 'Up to date') }}
            </template>
          </div>
        </div>
        <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
          <v-btn size="x-small" variant="outlined" prepend-icon="mdi-update" :loading="checkingUpdate" @click="checkUpdate">
            {{ tr('检查更新', 'Check Updates') }}
          </v-btn>
          <v-btn
            v-if="updateInfo?.update_available"
            size="x-small"
            color="primary"
            variant="flat"
            prepend-icon="mdi-download"
            @click="applyUpdate"
          >
            {{ tr('立即更新', 'Install Update') }}
          </v-btn>
          <v-btn size="x-small" variant="outlined" prepend-icon="mdi-restart" @click="restartDaemon">
            {{ tr('重启服务', 'Restart Service') }}
          </v-btn>
          <v-btn size="x-small" variant="text" prepend-icon="mdi-folder-text-outline" @click="openLogs">
            {{ tr('日志目录', 'Logs') }}
          </v-btn>
        </div>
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
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import SfIcon from '@/components/common/SfIcon.vue'
import { fetchSwr, getCachedResource } from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useDeferredMount, useViewActive } from '@/composables/useKeepAliveState'
import {
  invokeDesktop,
  refreshDesktopDevices,
  refreshDesktopDeviceView,
  refreshDesktopMesh,
  refreshDesktopStatus,
  useDesktopContext,
  type DesktopDeviceItem,
} from '@/composables/useDesktopContext'
import { getPlatformAdapter, isTauriRuntime, type LocalVpnSnapshot } from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import { formatDisplayVersion } from '@/utils/format'
import { meshLatencyTier } from '@/utils/latencyTone'
import DesktopMeshGlobeCard from '@/components/desktop/DesktopMeshGlobeCard.vue'
import DesktopDeviceInspectorDrawer from '@/components/desktop/DesktopDeviceInspectorDrawer.vue'

defineOptions({ name: 'DesktopOverviewView' })

const STALE_REFRESH_MS = 10_000

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { isActive, onActivate, onDeactivate } = useViewActive()
const globeReady = useDeferredMount({ frames: 1 })

const { status, deviceView, devices, mesh, contextEpoch, loadingStatus, deviceName, accountEmail, isSignedIn } =
  useDesktopContext()
const platformStore = usePlatformStore()

const updateInfo = ref<{ current?: string; latest?: string | null; stage?: string; update_available?: boolean } | null>(null)
const pendingConsents = ref<Array<{ session: string; requester?: string }>>([])
const checkingUpdate = ref(false)
const notice = ref('')
const error = ref('')
const inspectorOpen = ref(false)
const inspectedDeviceId = ref<string | null>(null)

const inspectedDevice = computed(
  () => devices.value.find((d) => d.id === inspectedDeviceId.value) ?? null,
)

const daemonOnline = computed(() => Boolean(status.value?.service_running || deviceView.value?.available))
const controlOnline = computed(() => Boolean(deviceView.value?.status?.connected || platformStore.controlPlane === 'connected'))
const overlayIp = computed(() => deviceView.value?.status?.overlay_ip || null)
const onlinePeers = computed(() => (deviceView.value?.peers ?? []).filter((p) => p.online).length)
const controlReconnecting = computed(
  () => !controlOnline.value && (loadingStatus.value || (daemonOnline.value && onlinePeers.value > 0)),
)
const onlineDeviceCount = computed(() => devices.value.filter((d) => d.is_online).length)
const localVpnOverride = ref<LocalVpnSnapshot | null>(
  platformStore.localVpnSnapshot ??
    (isTauriRuntime() ? (getCachedResource<LocalVpnSnapshot>('desktop:vpn:snapshot') ?? null) : null),
)
const vpnSnap = computed(() => localVpnOverride.value ?? platformStore.localVpnSnapshot)

watch(
  () => platformStore.localVpnSnapshot,
  (next) => {
    if (next) localVpnOverride.value = next
  },
)

const serverHostLabel = computed(() => {
  const url = status.value?.server_url
  if (!url) return '—'
  try {
    return new URL(url).host
  } catch {
    return url
  }
})

const vpnSummaryHeadline = computed(() => {
  const s = vpnSnap.value
  if (!s || !s.running) return tr('已停止', 'Stopped')
  if (s.tun_enabled || s.gateway_mode === 'tun') return tr('运行中 · 设备流量', 'Running · TUN')
  if (s.system_proxy) return tr('运行中 · 系统代理', 'Running · System proxy')
  return tr('运行中 · 仅本地端口', 'Running · Local ports')
})

const vpnSummarySub = computed(() => {
  const s = vpnSnap.value
  if (!s) return tr('点击管理分流与节点', 'Manage proxy & routing')
  if (s.exit_region || s.exit_ip) {
    return [s.exit_region, s.exit_ip].filter(Boolean).join(' · ')
  }
  const route =
    s.route_mode === 'global'
      ? tr('全部走代理', 'All via proxy')
      : s.route_mode === 'direct'
        ? tr('全部直连', 'All direct')
        : tr('按规则分流', 'Rules mode')
  return s.running ? route : tr('点击开启代理或切换节点', 'Click to start or pick nodes')
})

const prioritizedDevices = computed(() =>
  [...devices.value]
    .sort((a, b) => {
      if (a.is_online !== b.is_online) return a.is_online ? -1 : 1
      if (Boolean(a.is_self) !== Boolean(b.is_self)) return a.is_self ? 1 : -1
      return (a.display_name || a.name).localeCompare(b.display_name || b.name)
    })
    .slice(0, 30),
)

const peerRttLookup = computed(() => {
  const byAgent = new Map<string, number>()
  const byNode = new Map<string, number>()
  const byIp = new Map<string, number>()
  for (const p of deviceView.value?.peers ?? []) {
    if (typeof p.rtt_ms !== 'number' || !Number.isFinite(p.rtt_ms)) continue
    if (p.agent_id) byAgent.set(p.agent_id, p.rtt_ms)
    if (p.node_id) byNode.set(p.node_id, p.rtt_ms)
    if (p.overlay_ip) byIp.set(p.overlay_ip, p.rtt_ms)
  }
  const selfId = mesh.value?.self_node_id
  if (selfId && mesh.value?.edges?.length) {
    for (const e of mesh.value.edges) {
      const other = e.from === selfId ? e.to : e.to === selfId ? e.from : null
      if (!other || byNode.has(other)) continue
      const ownEnd = e.ends?.find((end) => end.node === selfId)
      const rtt =
        typeof ownEnd?.rtt_ms === 'number' && Number.isFinite(ownEnd.rtt_ms)
          ? ownEnd.rtt_ms
          : typeof e.rtt_ms === 'number' && Number.isFinite(e.rtt_ms)
            ? e.rtt_ms
            : null
      if (rtt != null) byNode.set(other, rtt)
    }
  }
  return { byAgent, byNode, byIp }
})

function deviceRttMs(dev: DesktopDeviceItem): number | null {
  const lut = peerRttLookup.value
  const hit =
    lut.byAgent.get(dev.id) ??
    (dev.overlay_node_id ? lut.byNode.get(dev.overlay_node_id) : undefined) ??
    (dev.overlay_ip ? lut.byIp.get(dev.overlay_ip) : undefined)
  return typeof hit === 'number' && Number.isFinite(hit) ? hit : null
}

function formatOverviewPing(ms: number): string {
  return ms < 1 ? `${ms.toFixed(1)} ms` : `${Math.round(ms)} ms`
}

function deviceRttTone(ms: number): string {
  const tier = meshLatencyTier(ms)
  if (tier === 'good') return 'is-good'
  if (tier === 'mid') return 'is-mid'
  if (tier === 'error') return 'is-error'
  return 'is-warn'
}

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

function deviceSubtitle(dev: DesktopDeviceItem): string {
  const loc = [dev.city, dev.country_code].filter(Boolean).join(', ')
  if (loc && dev.overlay_ip) return `${loc} · ${dev.overlay_ip}`
  return dev.overlay_ip || loc || (dev.os || '—')
}

function openInspector(dev: DesktopDeviceItem) {
  inspectedDeviceId.value = dev.id
  inspectorOpen.value = true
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

let refreshSeq = 0
let dirty = false
let lastRefreshAt = 0

async function refreshAll() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++refreshSeq
  dirty = false
  lastRefreshAt = Date.now()
  error.value = ''
  await Promise.allSettled([
    refreshDesktopStatus(),
    refreshDesktopDevices(),
    refreshDesktopMesh(),
    fetchSwr(
      'desktop:vpn:snapshot',
      () => getPlatformAdapter().localVpn.getSnapshot(),
      { staleTimeMs: 4_000 },
    ).then((s) => {
      if (contextEpoch.value === startEpoch && reqSeq === refreshSeq) {
        localVpnOverride.value = s
      }
    }),
    invokeDesktop<typeof updateInfo.value>('cmd_update_status').then((r) => {
      if (contextEpoch.value === startEpoch && reqSeq === refreshSeq) {
        updateInfo.value = r
      }
    }),
    invokeDesktop<Array<{ session: string; requester?: string }>>('cmd_get_pending_consents').then((r) => {
      if (contextEpoch.value === startEpoch && reqSeq === refreshSeq) {
        pendingConsents.value = Array.isArray(r) ? r : []
      }
    }),
  ])
}

async function openWebConsole() {
  try {
    await invokeDesktop('cmd_open_meshharbor')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function checkUpdate() {
  checkingUpdate.value = true
  error.value = ''
  try {
    updateInfo.value = await invokeDesktop('cmd_check_update')
    notice.value = updateInfo.value?.update_available
      ? tr(`发现新版本 v${updateInfo.value.latest}`, `Update available: v${updateInfo.value.latest}`)
      : tr('当前已是最新版本', 'Already up to date')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    checkingUpdate.value = false
  }
}

async function applyUpdate() {
  try {
    await invokeDesktop('cmd_apply_update')
    notice.value = tr('已开始后台下载并更新', 'Update started in background')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function restartDaemon() {
  try {
    await invokeDesktop('cmd_restart_daemon', { reason: 'desktop-overview' })
    notice.value = tr('已发送重启本机服务指令', 'Local service restart requested')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function openLogs() {
  await invokeDesktop('cmd_open_log_dir').catch(() => {})
}

async function decideConsent(session: string, approve: boolean) {
  try {
    await invokeDesktop(approve ? 'cmd_consent_approve' : 'cmd_consent_deny', { session })
    pendingConsents.value = pendingConsents.value.filter((c) => c.session !== session)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

watch(contextEpoch, () => {
  refreshSeq += 1
  pendingConsents.value = []
  localVpnOverride.value = platformStore.localVpnSnapshot
  inspectorOpen.value = false
  inspectedDeviceId.value = null
  notice.value = ''
  error.value = ''
  if (isActive.value) {
    dirty = false
    void refreshAll()
  } else {
    dirty = true
  }
})

let overviewPeerTimer: ReturnType<typeof setInterval> | null = null
let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

function startPeerTimer() {
  if (overviewPeerTimer !== null) return
  overviewPeerTimer = setInterval(() => {
    if (!isActive.value) return
    if (typeof document !== 'undefined' && document.hidden) return
    void refreshDesktopDeviceView()
  }, 5000)
}

function stopPeerTimer() {
  if (overviewPeerTimer !== null) {
    clearInterval(overviewPeerTimer)
    overviewPeerTimer = null
  }
}

onActivate(() => {
  startPeerTimer()
  if (dirty || Date.now() - lastRefreshAt > STALE_REFRESH_MS) {
    dirty = false
    cancelPendingActivateRefresh()
    cancelActivateRefresh = scheduleAfterPaint(() => {
      cancelActivateRefresh = null
      if (isActive.value) void refreshAll()
    })
  }
})

onDeactivate(() => {
  cancelPendingActivateRefresh()
  stopPeerTimer()
})

onMounted(() => {
  void refreshAll()
  startPeerTimer()
})

onBeforeUnmount(() => {
  cancelPendingActivateRefresh()
  stopPeerTimer()
})
</script>

<style scoped>
.dov-root {
  min-width: 0;
  min-height: calc(100vh - 48px);
  display: flex;
  flex-direction: column;
}
.dov-status-pill {
  font-size: 0.74rem;
  font-weight: 600;
  padding: 3px 10px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline);
}
.dov-status-pill--on {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
  border-color: rgba(var(--v-theme-success), 0.22);
}
.dov-kpi-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 12px;
}
@media (max-width: 1020px) {
  .dov-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 560px) {
  .dov-kpi-grid {
    grid-template-columns: 1fr;
  }
}
.dov-kpi-card {
  min-width: 0;
  padding: 14px 16px;
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  color: rgb(var(--v-theme-on-surface)) !important;
  text-decoration: none !important;
  display: flex;
  flex-direction: column;
  gap: 4px;
  transition: border-color 150ms ease, box-shadow 150ms ease, transform 150ms ease, background-color 150ms ease;
}
.dov-kpi-card--link:hover {
  border-color: var(--mh-border-hover);
  box-shadow: var(--mh-card-shadow-hover);
  transform: translateY(-1px);
  text-decoration: none !important;
}
.dov-kpi-card--link:active {
  transform: translateY(0);
}
.dov-kpi-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 2px;
}
.dov-kpi-label {
  font-size: 0.75rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.dov-kpi-icon {
  width: 28px;
  height: 28px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  color: rgba(var(--v-theme-on-surface), 0.62);
  transition: background-color 150ms ease, color 150ms ease, border-color 150ms ease;
}
.dov-kpi-icon--success {
  background: var(--mh-tonal-success-bg);
  border-color: rgba(var(--v-theme-success), 0.22);
  color: var(--mh-success-ink);
}
.dov-kpi-icon--primary {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.2);
  color: var(--mh-primary-ink);
}
.dov-kpi-icon--info {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.16);
  color: var(--mh-primary-ink);
}
.dov-kpi-val {
  font-size: 0.98rem;
  font-weight: 600;
  letter-spacing: -0.012em;
  line-height: 1.3;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.dov-kpi-val--reconnecting {
  color: rgba(var(--v-theme-on-surface), 0.72);
}
.dov-kpi-sub {
  font-size: 0.74rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.dov-hero-split {
  display: grid;
  grid-template-columns: minmax(0, 2.2fr) minmax(290px, 1fr);
  gap: 14px;
  align-items: stretch;
  flex: 1 1 auto;
  height: clamp(460px, calc(100vh - 376px), 1040px);
  min-height: 460px;
}
@media (max-width: 1120px) {
  .dov-root {
    min-height: auto;
  }
  .dov-hero-split {
    grid-template-columns: 1fr;
    flex: 0 0 auto;
    height: auto;
    min-height: auto;
  }
  .dov-hero-split > :first-child {
    height: clamp(440px, 58vh, 580px);
  }
  .dov-devices-panel {
    max-height: 420px;
  }
}
.dov-globe-placeholder {
  min-width: 0;
  min-height: 0;
  border-radius: 16px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}
.dov-devices-panel {
  min-width: 0;
  min-height: 0;
  border-radius: 16px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  display: flex;
  flex-direction: column;
  overflow: hidden;
}
.dov-panel-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 14px 16px 11px;
  border-bottom: 1px solid var(--mh-hairline);
  flex-shrink: 0;
}
.dov-panel-title {
  font-size: 0.94rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  margin: 0;
}
.dov-device-list {
  flex: 1 1 0;
  min-height: 0;
  overflow-y: auto;
}
.dov-device-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
  cursor: pointer;
  transition: background-color 140ms ease;
}
.dov-device-item:last-child {
  border-bottom: none;
}
.dov-device-item:hover {
  background: var(--mh-surface-hover);
}
.dov-device-item:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: -2px;
}
.dov-dev-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  flex-shrink: 0;
}
.dov-dev-dot.is-on {
  background: rgb(var(--v-theme-success));
  box-shadow: 0 0 0 2.5px rgba(var(--v-theme-success), 0.2);
}
.dov-dev-dot.is-off {
  background: transparent;
  box-shadow: inset 0 0 0 1.5px rgba(var(--v-theme-on-surface), 0.34);
}
.dov-self-tag {
  font-size: 0.68rem;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  border: 1px solid rgba(var(--v-theme-primary), 0.2);
  vertical-align: middle;
}
.dov-ping-tag {
  font-size: 0.7rem;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 999px;
  line-height: 1.25;
  margin-right: 2px;
  border: 1px solid transparent;
}
.dov-ping-tag.is-good {
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
  border-color: rgba(var(--v-theme-success), 0.24);
}
.dov-ping-tag.is-mid {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.24);
}
.dov-ping-tag.is-warn {
  color: var(--mh-warning-ink);
  background: var(--mh-tonal-warning-bg);
  border-color: rgba(var(--v-theme-warning), 0.26);
}
.dov-ping-tag.is-error {
  color: var(--mh-error-ink);
  background: var(--mh-tonal-error-bg);
  border-color: rgba(var(--v-theme-error), 0.24);
}
.dov-footer-card {
  border-radius: 14px !important;
  background: var(--mh-surface) !important;
  border: 1px solid var(--mh-hairline) !important;
  box-shadow: var(--mh-card-shadow) !important;
}
.dov-footer-title {
  letter-spacing: -0.008em;
}
.dov-empty-panel {
  flex: 1;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 28px 18px;
}
</style>
