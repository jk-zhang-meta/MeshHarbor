<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 dgpu-root" data-testid="desktop-gpu-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div>
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="text-h5 font-weight-semibold mb-0">{{ t('nav.gpuServers') }}</h1>
          <v-chip v-if="hosts.length > 0" size="x-small" variant="tonal" color="primary" class="mh-tabular">
            {{ tr(`${summary.gpus_free} / ${summary.gpus_total} 卡空闲`, `${summary.gpus_free} / ${summary.gpus_total} free`) }}
          </v-chip>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('实时查看宿主机负载、每张卡的显存 / 利用率 / 温度 / 功耗 / 占用进程与用户统计。', 'Monitor host resources, per-GPU VRAM, utilization, temperature, power, processes, and user usage.') }}
        </p>
      </div>
      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading || usersLoading" @click="refreshActive">
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn size="small" color="primary" variant="tonal" prepend-icon="mdi-open-in-new" @click="openGpuWeb">
          {{ tr('打开网页监控', 'Web Monitor') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="warning" variant="tonal" density="compact" class="mb-3">
      {{ error }}
    </v-alert>

    <!-- Clickable Fleet KPI Filter Ribbon -->
    <div v-if="hosts.length > 0" class="dgpu-kpi-ribbon mb-4" data-testid="desktop-gpu-kpi-ribbon">
      <button
        type="button"
        class="dgpu-kpi"
        :class="{ 'is-active': stateFilter === 'all' }"
        @click="stateFilter = 'all'"
      >
        <span class="dgpu-kpi-lbl">{{ tr('在线主机', 'Hosts') }}</span>
        <span class="dgpu-kpi-val mh-tabular">{{ summary.hosts_online }}<span class="dgpu-kpi-dim">/{{ summary.hosts_total }}</span></span>
      </button>
      <button
        type="button"
        class="dgpu-kpi dgpu-kpi--free"
        :class="{ 'is-active': stateFilter === 'free' }"
        @click="stateFilter = stateFilter === 'free' ? 'all' : 'free'"
      >
        <span class="dgpu-kpi-lbl">{{ tr('空闲可用', 'Free') }}</span>
        <span class="dgpu-kpi-val mh-tabular">{{ summary.gpus_free }}<span class="dgpu-kpi-dim">/{{ summary.gpus_total }}</span></span>
      </button>
      <button
        type="button"
        class="dgpu-kpi"
        :class="{ 'is-active': stateFilter === 'busy' }"
        @click="stateFilter = stateFilter === 'busy' ? 'all' : 'busy'"
      >
        <span class="dgpu-kpi-lbl">{{ tr('运行中', 'Busy') }}</span>
        <span class="dgpu-kpi-val mh-tabular">{{ summary.gpus_busy }}</span>
      </button>
      <button
        type="button"
        class="dgpu-kpi dgpu-kpi--warn"
        :class="{ 'is-active': stateFilter === 'held_idle' }"
        @click="stateFilter = stateFilter === 'held_idle' ? 'all' : 'held_idle'"
      >
        <span class="dgpu-kpi-lbl">{{ tr('占卡空转', 'Held Idle') }}</span>
        <span class="dgpu-kpi-val mh-tabular">{{ summary.gpus_held_idle }}</span>
      </button>
      <button
        type="button"
        class="dgpu-kpi dgpu-kpi--fault"
        :class="{ 'is-active': stateFilter === 'fault' }"
        @click="stateFilter = stateFilter === 'fault' ? 'all' : 'fault'"
      >
        <span class="dgpu-kpi-lbl">{{ tr('异常', 'Fault') }}</span>
        <span class="dgpu-kpi-val mh-tabular">{{ summary.gpus_fault }}</span>
      </button>
    </div>

    <!-- 2 Clean Tabs: Fleet & Users -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <v-btn-toggle
        v-model="tab"
        mandatory
        density="compact"
        variant="outlined"
        divided
        class="mh-segmented"
        data-testid="desktop-gpu-tabs"
      >
        <v-btn value="fleet" size="small" prepend-icon="mdi-expansion-card" data-testid="desktop-gpu-tab-fleet">
          {{ tr('服务器算力', 'GPU Fleet') }}
        </v-btn>
        <v-btn value="users" size="small" prepend-icon="mdi-account-group-outline" data-testid="desktop-gpu-tab-users">
          {{ tr('用户占用统计', 'GPU Users') }}
        </v-btn>
      </v-btn-toggle>

      <v-btn-toggle
        v-if="tab === 'users'"
        v-model="usersRange"
        mandatory
        density="compact"
        variant="outlined"
        divided
        class="mh-segmented"
      >
        <v-btn v-for="r in RANGES" :key="r" :value="r" size="x-small">{{ r }}</v-btn>
      </v-btn-toggle>
    </div>

    <!-- TAB 1: FLEET -->
    <template v-if="tab === 'fleet'">
      <div v-if="filteredHosts.length > 0" class="dgpu-hosts-grid">
        <section v-for="h in filteredHosts" :key="h.agent_id" class="dgpu-host-card" :data-testid="`desktop-gpu-host-${h.agent_id}`">
          <!-- Host Header -->
          <div class="dgpu-host-head">
            <div class="d-flex align-center flex-wrap ga-2 min-width-0">
              <span class="mh-presence" :class="h.is_online ? 'mh-presence--online' : 'mh-presence--offline'">
                <span class="mh-presence__dot" />
              </span>
              <h2 class="text-subtitle-1 font-weight-semibold text-truncate mb-0">
                {{ h.display_name || h.name }}
              </h2>
              <v-chip size="x-small" variant="tonal" :color="hostStatusColor(h)">
                {{ hostStatusLabel(h) }}
              </v-chip>
              <v-chip v-if="h.driver_version" size="x-small" variant="outlined" class="mh-mono">
                {{ h.driver_version }}
              </v-chip>
            </div>
            <div class="d-flex align-center ga-1 flex-shrink-0">
              <span v-if="h.freshness" class="text-caption text-medium-emphasis mr-1">
                {{ freshnessLabel(h) }}
              </span>
              <v-btn
                v-if="matchingDevice(h.agent_id)"
                size="x-small"
                variant="text"
                prepend-icon="mdi-information-outline"
                @click="openHostInspector(h.agent_id)"
              >
                {{ tr('设备详情', 'Inspect') }}
              </v-btn>
            </div>
          </div>

          <!-- Host CPU / RAM / Disk Strip (Never fakes 0 when unavailable!) -->
          <div class="dgpu-host-load">
            <div class="dgpu-load-item">
              <span class="dgpu-load-k">CPU</span>
              <span class="dgpu-load-v mh-tabular">
                {{ h.host?.cpu_pct != null ? `${Math.round(h.host.cpu_pct)}%` : tr('不可用', 'Unavailable') }}
              </span>
            </div>
            <div class="dgpu-load-item">
              <span class="dgpu-load-k">{{ tr('内存', 'RAM') }}</span>
              <span class="dgpu-load-v mh-tabular">
                {{ formatMemGb(h.host?.mem_used_mb, h.host?.mem_total_mb) }}
              </span>
            </div>
            <div class="dgpu-load-item">
              <span class="dgpu-load-k">{{ tr('根磁盘', 'Disk') }}</span>
              <span class="dgpu-load-v mh-tabular">
                {{ formatDiskGb(h.host?.disk_root_used_gb, h.host?.disk_root_total_gb) }}
              </span>
            </div>
          </div>

          <!-- Per-GPU Cards -->
          <div v-if="(h.gpus || []).length > 0" class="d-flex flex-column ga-2 mt-3">
            <div v-for="g in h.gpus" :key="g.uuid || g.idx" class="dgpu-card-row">
              <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-1">
                <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                  <span class="mh-mono text-caption font-weight-bold">#{{ g.idx }}</span>
                  <span class="text-body-2 font-weight-medium text-truncate">{{ g.name || 'GPU' }}</span>
                  <v-chip size="x-small" variant="tonal" :color="cardStateColor(g)">
                    {{ cardStateLabel(g) }}
                  </v-chip>
                </div>

                <div class="d-flex align-center flex-wrap ga-2 text-caption mh-tabular">
                  <span>{{ tr('算力', 'Util') }} {{ g.util_pct != null ? `${g.util_pct}%` : tr('不可用', 'N/A') }}</span>
                  <span>·</span>
                  <span>{{ tr('显存', 'VRAM') }} {{ formatMemGb(g.mem_used_mb, g.mem_total_mb) }}</span>
                  <template v-if="g.temp_c != null">
                    <span>·</span>
                    <span :class="g.temp_c >= 82 ? 'text-error font-weight-semibold' : ''">{{ g.temp_c }}°C</span>
                  </template>
                  <template v-if="g.power_w != null">
                    <span>·</span>
                    <span>
                      {{ Math.round(g.power_w) }}W<template v-if="g.power_limit_w">/{{ Math.round(g.power_limit_w) }}W</template>
                    </span>
                  </template>
                  <v-btn
                    v-if="g.state === 'free' && exportCmd(h, g)"
                    size="x-small"
                    variant="text"
                    color="primary"
                    icon="mdi-content-copy"
                    :title="tr('复制 CUDA_VISIBLE_DEVICES 命令', 'Copy export command')"
                    @click="copyExportCmd(h, g)"
                  />
                </div>
              </div>

              <v-progress-linear
                :model-value="memPct(g)"
                :color="cardBarColor(g)"
                height="6"
                rounded
              />

              <!-- Active Processes on This GPU -->
              <div v-if="g.procs && g.procs.length > 0" class="dgpu-procs mt-2">
                <div v-for="p in g.procs.slice(0, 4)" :key="`${p.pid}-${p.name}`" class="dgpu-proc-pill mh-mono">
                  <span class="font-weight-semibold">{{ p.user || 'unknown' }}</span>
                  <span>·</span>
                  <span class="text-truncate">{{ p.name || `pid ${p.pid}` }}</span>
                  <span v-if="p.mem_mb != null" class="mh-tabular">{{ formatGbValue(p.mem_mb) }}</span>
                </div>
                <span v-if="g.procs.length > 4" class="text-caption text-medium-emphasis">
                  +{{ g.procs.length - 4 }}
                </span>
              </div>
            </div>
          </div>

          <div v-else class="text-caption text-medium-emphasis mt-3">
            {{ tr('该主机当前未上报 GPU 设备。', 'No GPU cards reported on this host.') }}
          </div>
        </section>
      </div>

      <v-card v-else variant="outlined" rounded="lg" class="pa-8 text-center">
        <v-icon size="40" color="medium-emphasis" class="mb-2">mdi-expansion-card-variant</v-icon>
        <div class="text-body-2 font-weight-medium">
          {{ hosts.length > 0 ? tr('当前筛选条件下没有匹配的 GPU 服务器', 'No GPU hosts match the active filter') : tr('暂无在线 GPU 服务器', 'No GPU servers reported') }}
        </div>
        <div class="text-caption text-medium-emphasis mt-1">
          {{ tr('在 GPU 节点安装 MeshHarbor 后将自动显示宿主机负载、显存与任务状态。', 'Install MeshHarbor on a GPU server to monitor cards and processes here.') }}
        </div>
      </v-card>
    </template>

    <!-- TAB 2: GPU USERS (`cmd_gpu_users`) -->
    <v-card v-else variant="outlined" rounded="lg" data-testid="desktop-gpu-users-panel">
      <v-progress-linear v-if="usersLoading" indeterminate color="primary" />
      <v-table v-if="gpuUsers.length > 0" density="comfortable">
        <thead>
          <tr>
            <th>{{ tr('用户', 'User') }}</th>
            <th class="text-right">{{ tr('当前占卡', 'Live GPUs') }}</th>
            <th class="text-right">{{ tr('当前显存', 'Live VRAM') }}</th>
            <th class="text-right">{{ tr('有效卡时', 'Busy GPU-h') }}</th>
            <th class="text-right">{{ tr('空转卡时', 'Held Idle-h') }}</th>
            <th>{{ tr('所在主机', 'Hosts') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="u in gpuUsers" :key="u.user">
            <td class="font-weight-medium mh-mono">{{ u.user }}</td>
            <td class="text-right mh-tabular">{{ u.live_gpus }}</td>
            <td class="text-right mh-tabular">{{ formatGbValue(u.live_mem_mb) }}</td>
            <td class="text-right mh-tabular">{{ u.busy_gpu_hours.toFixed(1) }} h</td>
            <td class="text-right mh-tabular" :class="u.held_gpu_hours > 2 ? 'text-warning font-weight-semibold' : ''">
              {{ u.held_gpu_hours.toFixed(1) }} h
            </td>
            <td class="text-caption text-medium-emphasis">{{ (u.hosts || []).join(', ') || '—' }}</td>
          </tr>
        </tbody>
      </v-table>
      <div v-else class="text-center py-8 px-4 text-caption text-medium-emphasis">
        {{ usersError || tr('该时间范围内暂无 GPU 使用记录。', 'No GPU user usage recorded in this window.') }}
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
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  cardExportCmd,
  cardHasFault,
  computeFleetSummary,
  hostHasFault,
  type GpuCardView,
  type GpuFleetSummary,
  type GpuHostView,
  type GpuRange,
  type GpuUserRow,
} from '@/api/gpu'
import { invokeDesktop, useDesktopContext } from '@/composables/useDesktopContext'
import DesktopDeviceInspectorDrawer from '@/components/desktop/DesktopDeviceInspectorDrawer.vue'

const RANGES: GpuRange[] = ['1h', '24h', '7d', '30d']

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { contextEpoch, devices } = useDesktopContext()

const tab = ref<'fleet' | 'users'>('fleet')
const stateFilter = ref<'all' | 'free' | 'busy' | 'held_idle' | 'fault'>('all')
const usersRange = ref<GpuRange>('24h')

const hosts = ref<GpuHostView[]>([])
const apiSummary = ref<GpuFleetSummary | null>(null)
const gpuUsers = ref<GpuUserRow[]>([])
const loading = ref(false)
const usersLoading = ref(false)
const error = ref('')
const usersError = ref('')
const notice = ref('')
const inspectorOpen = ref(false)
const inspectedDeviceId = ref<string | null>(null)

let loadSeq = 0
let usersSeq = 0

const inspectedDevice = computed(
  () => devices.value.find((d) => d.id === inspectedDeviceId.value) ?? null,
)

const summary = computed<GpuFleetSummary>(() => apiSummary.value ?? computeFleetSummary(hosts.value))

const filteredHosts = computed(() => {
  if (stateFilter.value === 'all') return hosts.value
  return hosts.value.filter((h) => {
    const cards = h.gpus || []
    if (stateFilter.value === 'free') return cards.some((g) => g.state === 'free')
    if (stateFilter.value === 'busy') return cards.some((g) => g.state === 'busy' || g.state === 'unattributed')
    if (stateFilter.value === 'held_idle') return cards.some((g) => g.state === 'held_idle')
    if (stateFilter.value === 'fault') return hostHasFault(h)
    return true
  })
})

function matchingDevice(agentId: string) {
  return devices.value.find((d) => d.id === agentId) ?? null
}

function openHostInspector(agentId: string) {
  if (!matchingDevice(agentId)) return
  inspectedDeviceId.value = agentId
  inspectorOpen.value = true
}

function formatGbValue(mb?: number | null): string {
  if (mb == null || !Number.isFinite(mb)) return tr('不可用', 'Unavailable')
  return `${(mb / 1024).toFixed(1)} GB`
}

function formatMemGb(used?: number | null, total?: number | null): string {
  if (used == null || total == null || !Number.isFinite(total) || total <= 0) {
    return tr('不可用', 'Unavailable')
  }
  return `${(used / 1024).toFixed(1)} / ${(total / 1024).toFixed(1)} GB`
}

function formatDiskGb(used?: number | null, total?: number | null): string {
  if (used == null || total == null || !Number.isFinite(total) || total <= 0) {
    return tr('不可用', 'Unavailable')
  }
  return `${Math.round(used)} / ${Math.round(total)} GB`
}

function memPct(g: GpuCardView): number {
  if (!g.mem_total_mb || g.mem_total_mb <= 0 || g.mem_used_mb == null) return 0
  return Math.min(100, Math.max(0, Math.round((g.mem_used_mb / g.mem_total_mb) * 100)))
}

function hostStatusColor(h: GpuHostView): string {
  if (!h.is_online) return 'default'
  if (hostHasFault(h)) return 'error'
  return h.status === 'ok' ? 'success' : 'warning'
}

function hostStatusLabel(h: GpuHostView): string {
  if (!h.is_online) return tr('离线', 'Offline')
  if (h.status === 'ok') return tr('正常', 'Healthy')
  if (h.status === 'limited') return tr('部分可用', 'Limited')
  return h.status || tr('未知', 'Unknown')
}

function freshnessLabel(h: GpuHostView): string {
  if (h.freshness === 'fresh') return tr('实时', 'Live')
  if (h.freshness === 'stale') return tr('数据较旧', 'Stale')
  return tr('离线', 'Offline')
}

function cardStateColor(g: GpuCardView): string {
  if (cardHasFault(g)) return 'error'
  if (g.state === 'free') return 'success'
  if (g.state === 'held_idle') return 'warning'
  if (g.state === 'busy' || g.state === 'unattributed') return 'primary'
  return 'default'
}

function cardStateLabel(g: GpuCardView): string {
  if (cardHasFault(g)) return tr('异常', 'Fault')
  if (g.state === 'free') return tr('空闲', 'Free')
  if (g.state === 'held_idle') return tr('占卡空转', 'Held Idle')
  if (g.state === 'busy' || g.state === 'unattributed') return tr('运行中', 'Busy')
  return tr('未知', 'Unknown')
}

function cardBarColor(g: GpuCardView): string {
  if (cardHasFault(g)) return 'error'
  if (g.state === 'held_idle') return 'warning'
  if (memPct(g) > 85) return 'warning'
  return g.state === 'free' ? 'success' : 'primary'
}

function exportCmd(h: GpuHostView, g: GpuCardView): string | null {
  return cardExportCmd(h, g)
}

async function copyExportCmd(h: GpuHostView, g: GpuCardView) {
  const cmd = exportCmd(h, g)
  if (!cmd) return
  try {
    await navigator.clipboard?.writeText(cmd)
    notice.value = tr(`已复制 #${g.idx} 环境变量命令`, `Copied export command for #${g.idx}`)
  } catch {
    notice.value = cmd
  }
}

async function loadFleet() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loadSeq
  loading.value = true
  error.value = ''
  try {
    const res = await invokeDesktop<{ hosts?: GpuHostView[]; summary?: GpuFleetSummary }>('cmd_gpu_fleet', {
      org: null,
      live: false,
    })
    if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
    hosts.value = Array.isArray(res?.hosts) ? res.hosts : []
    apiSummary.value = res?.summary ?? null
  } catch (e) {
    if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
    hosts.value = []
    apiSummary.value = null
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === loadSeq) {
      loading.value = false
    }
  }
}

async function loadUsers() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++usersSeq
  usersLoading.value = true
  usersError.value = ''
  try {
    const res = await invokeDesktop<{ users?: GpuUserRow[] }>('cmd_gpu_users', {
      org: null,
      range: usersRange.value,
    })
    if (contextEpoch.value !== startEpoch || reqSeq !== usersSeq) return
    gpuUsers.value = Array.isArray(res?.users) ? res.users : []
  } catch (e) {
    if (contextEpoch.value !== startEpoch || reqSeq !== usersSeq) return
    gpuUsers.value = []
    usersError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === usersSeq) {
      usersLoading.value = false
    }
  }
}

function refreshActive() {
  if (tab.value === 'users') void loadUsers()
  else void loadFleet()
}

async function openGpuWeb() {
  await invokeDesktop('cmd_open_gpu_web').catch(() => {})
}

watch(tab, (next) => {
  if (next === 'users') void loadUsers()
})

watch(usersRange, () => {
  if (tab.value === 'users') void loadUsers()
})

watch(contextEpoch, () => {
  loadSeq += 1
  usersSeq += 1
  hosts.value = []
  apiSummary.value = null
  gpuUsers.value = []
  error.value = ''
  usersError.value = ''
  inspectorOpen.value = false
  inspectedDeviceId.value = null
  void loadFleet()
})

onMounted(() => {
  void loadFleet()
})
</script>

<style scoped>
.dgpu-root {
  min-width: 0;
}
.dgpu-kpi-ribbon {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 900px) {
  .dgpu-kpi-ribbon {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
@media (max-width: 560px) {
  .dgpu-kpi-ribbon {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
.dgpu-kpi {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 4px;
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline, rgba(148, 163, 184, 0.22));
  background: rgb(var(--v-theme-surface));
  color: inherit;
  cursor: pointer;
  transition: border-color 150ms ease, background 150ms ease;
}
.dgpu-kpi:hover,
.dgpu-kpi.is-active {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.06);
}
.dgpu-kpi-lbl {
  font-size: 0.74rem;
  color: rgba(var(--v-theme-on-surface), 0.62);
}
.dgpu-kpi-val {
  font-size: 1.15rem;
  font-weight: 700;
}
.dgpu-kpi-dim {
  font-size: 0.85rem;
  font-weight: 500;
  opacity: 0.55;
}
.dgpu-kpi--free .dgpu-kpi-val {
  color: #10b981;
}
.dgpu-kpi--warn .dgpu-kpi-val {
  color: #f59e0b;
}
.dgpu-kpi--fault .dgpu-kpi-val {
  color: #ef4444;
}
.dgpu-hosts-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}
@media (max-width: 1080px) {
  .dgpu-hosts-grid {
    grid-template-columns: 1fr;
  }
}
.dgpu-host-card {
  min-width: 0;
  padding: 16px 18px;
  border-radius: 14px;
  border: 1px solid var(--mh-hairline, rgba(148, 163, 184, 0.22));
  background: rgb(var(--v-theme-surface));
}
.dgpu-host-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 10px;
}
.dgpu-host-load {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 8px;
  padding: 9px 12px;
  border-radius: 10px;
  background: rgba(var(--v-theme-on-surface), 0.035);
}
.dgpu-load-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
}
.dgpu-load-k {
  font-size: 0.7rem;
  color: rgba(var(--v-theme-on-surface), 0.6);
}
.dgpu-load-v {
  font-size: 0.8rem;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.dgpu-card-row {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(148, 163, 184, 0.16));
  background: rgba(var(--v-theme-on-surface), 0.024);
}
.dgpu-procs {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
}
.dgpu-proc-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  max-width: 100%;
  font-size: 0.72rem;
  padding: 2px 8px;
  border-radius: 999px;
  background: rgba(var(--v-theme-on-surface), 0.06);
}
</style>
