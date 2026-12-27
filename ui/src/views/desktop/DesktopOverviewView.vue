<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-overview-view">
    <!-- Hero Device & Account Banner -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div>
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="text-h5 font-weight-semibold mb-0">{{ deviceName }}</h1>
          <v-chip
            size="x-small"
            variant="tonal"
            :color="daemonOnline ? 'success' : 'error'"
            data-testid="desktop-daemon-chip"
          >
            {{ daemonOnline ? tr('服务运行中', 'Daemon Ready') : tr('服务离线', 'Daemon Offline') }}
          </v-chip>
          <v-chip v-if="status?.agent_version" size="x-small" variant="outlined" class="mh-mono">
            {{ formatDisplayVersion(status.agent_version) }}
          </v-chip>
        </div>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          <template v-if="isSignedIn && accountEmail">
            {{ tr('已登录账号', 'Signed in as') }}: <strong>{{ accountEmail }}</strong>
          </template>
          <template v-else-if="status?.is_guest">
            {{ tr('访客模式（本地 VPN 与邀请受控可用）', 'Guest mode (local VPN & temporary access active)') }}
          </template>
          <template v-else>
            {{ tr('本地离线模式 — 可直接使用本地 VPN 与游戏加速，或登录账号同步全部设备', 'Offline local mode — local VPN & Game Boost ready; sign in to sync your fleet') }}
          </template>
        </p>
      </div>
      <div class="d-flex align-center flex-wrap ga-2">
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
          {{ tr('打开网页控制台', 'Open Web Console') }}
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
    <v-card v-if="pendingConsents.length > 0" variant="outlined" color="warning" class="pa-3 mb-4">
      <div class="text-subtitle-2 font-weight-semibold mb-2">
        {{ tr('待审批远程控制请求', 'Pending Remote Control Requests') }}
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

    <!-- 4-Card Live Architecture Status Strip -->
    <v-row dense class="mb-4">
      <v-col cols="12" sm="6" lg="3">
        <v-card variant="outlined" class="pa-3 h-100">
          <div class="d-flex align-center justify-space-between mb-1">
            <span class="text-caption text-medium-emphasis">{{ tr('控制平面', 'Control Plane') }}</span>
            <v-icon size="18" :color="controlOnline ? 'success' : 'medium-emphasis'">mdi-cloud-check-outline</v-icon>
          </div>
          <div class="text-subtitle-1 font-weight-semibold">
            {{ controlOnline ? tr('已连接', 'Connected') : tr('离线', 'Offline') }}
          </div>
          <div class="text-caption text-medium-emphasis text-truncate">
            {{ status?.server_url || '—' }}
          </div>
        </v-card>
      </v-col>

      <v-col cols="12" sm="6" lg="3">
        <v-card variant="outlined" class="pa-3 h-100">
          <div class="d-flex align-center justify-space-between mb-1">
            <span class="text-caption text-medium-emphasis">HarborFabric Mesh</span>
            <v-icon size="18" :color="overlayIp ? 'primary' : 'medium-emphasis'">mdi-lan-connect</v-icon>
          </div>
          <div class="text-subtitle-1 font-weight-semibold mh-mono">
            {{ overlayIp || tr('未激活', 'Inactive') }}
          </div>
          <div class="text-caption text-medium-emphasis mh-tabular">
            {{ tr(`在线对端 ${onlinePeers} 台`, `${onlinePeers} online peers`) }}
          </div>
        </v-card>
      </v-col>

      <v-col cols="12" sm="6" lg="3">
        <v-card variant="outlined" class="pa-3 h-100" to="/vpn" hover>
          <div class="d-flex align-center justify-space-between mb-1">
            <span class="text-caption text-medium-emphasis">{{ t('nav.vpn') }}</span>
            <v-icon size="18" :color="vpnSnap?.running ? 'success' : 'medium-emphasis'">mdi-shield-lock-outline</v-icon>
          </div>
          <div class="text-subtitle-1 font-weight-semibold">
            {{ vpnSnap?.running ? `${(vpnSnap.gateway_mode || 'proxy').toUpperCase()} · ${(vpnSnap.route_mode || 'rule').toUpperCase()}` : tr('已停止', 'Stopped') }}
          </div>
          <div class="text-caption text-medium-emphasis mh-mono text-truncate">
            {{ vpnSnap?.exit_region || vpnSnap?.exit_ip ? [vpnSnap.exit_region, vpnSnap.exit_ip].filter(Boolean).join(' · ') : (vpnSnap?.core_version || 'Mihomo') }}
          </div>
        </v-card>
      </v-col>

      <v-col cols="12" sm="6" lg="3">
        <v-card variant="outlined" class="pa-3 h-100" to="/devices" hover>
          <div class="d-flex align-center justify-space-between mb-1">
            <span class="text-caption text-medium-emphasis">{{ t('mh.nav.devices') }}</span>
            <v-icon size="18" color="primary">mdi-monitor-multiple</v-icon>
          </div>
          <div class="text-subtitle-1 font-weight-semibold mh-tabular">
            {{ onlineDeviceCount }} / {{ devices.length }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{ tr('查看与远程连接设备', 'Manage & connect devices') }}
          </div>
        </v-card>
      </v-col>
    </v-row>

    <!-- Quick Module Shortcuts -->
    <div class="text-subtitle-2 font-weight-semibold mb-2">
      {{ tr('核心功能', 'Quick Access') }}
    </div>
    <v-row dense class="mb-4">
      <v-col v-for="tile in quickTiles" :key="tile.to" cols="6" sm="4" md="3">
        <v-card variant="outlined" :to="tile.to" hover class="pa-3 h-100">
          <div class="d-flex align-center ga-2 mb-1">
            <v-icon size="18" color="primary">{{ tile.icon }}</v-icon>
            <span class="text-body-2 font-weight-medium">{{ tile.title }}</span>
          </div>
          <div class="text-caption text-medium-emphasis">{{ tile.desc }}</div>
        </v-card>
      </v-col>
    </v-row>

    <!-- Service & Self-Update Footer Card -->
    <v-card variant="outlined" class="pa-4">
      <div class="d-flex align-center justify-space-between flex-wrap ga-3">
        <div>
          <div class="text-subtitle-2 font-weight-semibold">
            {{ tr('后台服务与自动更新', 'Device Service & Updates') }}
          </div>
          <div class="text-caption text-medium-emphasis mt-1">
            {{ tr('当前版本', 'Current') }}: <span class="mh-mono">{{ formatDisplayVersion(updateInfo?.current || status?.agent_version) || '—' }}</span>
            <template v-if="updateInfo?.latest && updateInfo.update_available">
              · {{ tr('发现新版本', 'Available') }}: <strong class="mh-mono">{{ formatDisplayVersion(updateInfo.latest) }}</strong>
            </template>
            <template v-else-if="updateInfo?.stage === 'up_to_date'">
              · {{ tr('已是最新', 'Up to date') }}
            </template>
          </div>
        </div>
        <div class="d-flex align-center flex-wrap ga-2">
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
            {{ tr('打开日志目录', 'Logs Folder') }}
          </v-btn>
        </div>
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  invokeDesktop,
  refreshDesktopDevices,
  refreshDesktopStatus,
  useDesktopContext,
} from '@/composables/useDesktopContext'
import { getPlatformAdapter, type LocalVpnSnapshot } from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import { formatDisplayVersion } from '@/utils/format'

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)

const { status, deviceView, devices, contextEpoch, loadingStatus, deviceName, accountEmail, isSignedIn } =
  useDesktopContext()
const platformStore = usePlatformStore()

const updateInfo = ref<{ current?: string; latest?: string | null; stage?: string; update_available?: boolean } | null>(null)
const pendingConsents = ref<Array<{ session: string; requester?: string }>>([])
const checkingUpdate = ref(false)
const notice = ref('')
const error = ref('')

const daemonOnline = computed(() => Boolean(status.value?.service_running || deviceView.value?.available))
const controlOnline = computed(() => Boolean(deviceView.value?.status?.connected || platformStore.controlPlane === 'connected'))
const overlayIp = computed(() => deviceView.value?.status?.overlay_ip || null)
const onlinePeers = computed(() => (deviceView.value?.peers ?? []).filter((p) => p.online).length)
const onlineDeviceCount = computed(() => devices.value.filter((d) => d.is_online).length)
const localVpnOverride = ref<LocalVpnSnapshot | null>(null)
const vpnSnap = computed(() => localVpnOverride.value ?? platformStore.localVpnSnapshot)

const quickTiles = computed(() => [
  { to: '/vpn', icon: 'mdi-shield-lock-outline', title: t('nav.vpn'), desc: tr('分流、节点测速与游戏加速', 'Proxy, TUN & Game Boost') },
  { to: '/devices', icon: 'mdi-monitor-multiple', title: t('mh.nav.devices'), desc: tr('原生远控、唤醒与电源管理', 'Remote control, WoL & power') },
  { to: '/sharing', icon: 'mdi-share-variant-outline', title: t('mh.nav.sharing'), desc: tr('设备分享与临时邀请码', 'Device shares & invite codes') },
  { to: '/forwards', icon: 'mdi-transit-connection-variant', title: t('mh.nav.servicesAndTunnels'), desc: tr('本机 127.0.0.1 私有端口转发', 'Loopback port forwards') },
  { to: '/quickdrop', icon: 'mdi-send-circle-outline', title: t('mh.quickDrop.title'), desc: tr('跨设备文件与文本快传', 'Fast peer file & text drop') },
  { to: '/clipboard', icon: 'mdi-clipboard-text-multiple-outline', title: t('mh.clipboard.title'), desc: tr('全设备端到端同步剪贴板', 'End-to-end clipboard sync') },
  { to: '/gpu', icon: 'mdi-expansion-card', title: t('nav.gpuServers'), desc: tr('实时 GPU 显存与任务监控', 'Live GPU fleet telemetry') },
  { to: '/settings', icon: 'mdi-cog-outline', title: tr('设置与权限', 'Settings'), desc: tr('开机自启、目录与服务配置', 'Autostart, folders & service') },
])

let refreshSeq = 0

async function refreshAll() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++refreshSeq
  error.value = ''
  await Promise.allSettled([
    refreshDesktopStatus(),
    refreshDesktopDevices(),
    getPlatformAdapter().localVpn.getSnapshot().then((s) => {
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
    notice.value = tr('已触发后台更新', 'Update started in background')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function restartDaemon() {
  try {
    await invokeDesktop('cmd_restart_daemon', { reason: 'desktop-overview' })
    notice.value = tr('已发送重启服务指令', 'Service restart requested')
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
  localVpnOverride.value = null
  notice.value = ''
  error.value = ''
  void refreshAll()
})

onMounted(() => {
  void refreshAll()
})
</script>
