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
          <span v-if="tab === 'fleet' && hosts.length > 0" class="dgpu-live-badge mh-mono">
            <span class="dgpu-live-dot" />
            {{ tr('实时 · 3s', 'Live · 3s') }}
          </span>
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
        <v-btn value="fleet" size="small" data-testid="desktop-gpu-tab-fleet">
          <template #prepend><SfIcon name="gpu" :size="14" /></template>
          {{ tr('服务器算力', 'GPU Fleet') }}
        </v-btn>
        <v-btn value="users" size="small" data-testid="desktop-gpu-tab-users">
          <template #prepend><SfIcon name="sharing" :size="14" /></template>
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

    <DesktopPageLoadingShell
      v-if="isTabSwitching"
      compact
      :loading-label="tabLoadingLabel"
    />

    <!-- TAB 1: FLEET (Authentic nvitop-aligned full-width rack bays with thick 20px segmented gauges) -->
    <template v-else-if="renderedTab === 'fleet'">
      <div v-if="filteredHosts.length > 0" class="dgpu-fleet">
        <section
          v-for="h in filteredHosts"
          :key="h.agent_id"
          class="dgpu-host"
          :class="{
            'dgpu-host--offline': !h.is_online,
            'dgpu-host--fault': h.is_online && hostHasFault(h),
          }"
          :data-testid="`desktop-gpu-host-${h.agent_id}`"
        >
          <!-- Rack Bay Header -->
          <header class="dgpu-host-head">
            <div class="d-flex align-center flex-wrap ga-2 min-width-0">
              <span class="mh-presence" :class="h.is_online ? 'mh-presence--online' : 'mh-presence--offline'">
                <span class="mh-presence__dot" />
              </span>
              <h2 class="text-subtitle-1 font-weight-semibold text-truncate mb-0">
                {{ h.display_name || h.name }}
              </h2>
              <span class="dgpu-pill mh-mono" :class="hostPillClass(h)">
                {{ hostStatusLabel(h) }}
              </span>
              <span v-if="h.driver_version" class="dgpu-pill dgpu-pill--vendor mh-mono">
                {{ vendorLabel(h) }} · {{ h.driver_version }}
              </span>
            </div>

            <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
              <span
                class="dgpu-free-counter mh-mono mh-tabular"
                :class="{ 'has-free': hostFreeCount(h) > 0 && h.is_online }"
              >
                {{ hostFreeCount(h) }}/{{ (h.gpus || []).length }} {{ tr('空闲', 'free') }}
              </span>
              <v-btn
                v-if="hostFreeExportCmd(h)"
                size="x-small"
                variant="tonal"
                color="success"
                :prepend-icon="copiedHostId === h.agent_id ? 'mdi-check' : 'mdi-content-copy'"
                @click="copyHostFree(h)"
              >
                {{ copiedHostId === h.agent_id ? tr('已复制', 'Copied') : tr('复制空闲卡', 'Copy Free') }}
              </v-btn>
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
          </header>

          <!-- nvitop Host Resource Mini-Bars (CPU / RAM / Disk / Net — honest Unavailable when absent) -->
          <div class="dgpu-host-strip mh-mono">
            <div class="dgpu-mini-gauge">
              <span class="dgpu-mini-k">CPU</span>
              <div class="dgpu-mini-track">
                <div
                  class="dgpu-mini-fill"
                  :class="loadTone(h.host?.cpu_pct)"
                  :style="{ width: `${clampPct(h.host?.cpu_pct)}%` }"
                />
              </div>
              <span class="dgpu-mini-v mh-tabular">
                <template v-if="h.host?.cpu_pct != null">
                  {{ Math.round(h.host.cpu_pct) }}%<template v-if="h.host?.load1 != null"> · {{ h.host.load1.toFixed(1) }}</template>
                </template>
                <template v-else>{{ tr('不可用', 'Unavailable') }}</template>
              </span>
            </div>

            <div class="dgpu-mini-gauge">
              <span class="dgpu-mini-k">{{ tr('内存', 'MEM') }}</span>
              <div class="dgpu-mini-track">
                <div
                  class="dgpu-mini-fill"
                  :class="loadTone(ratioPct(h.host?.mem_used_mb, h.host?.mem_total_mb))"
                  :style="{ width: `${ratioPct(h.host?.mem_used_mb, h.host?.mem_total_mb) ?? 0}%` }"
                />
              </div>
              <span class="dgpu-mini-v mh-tabular">
                {{ formatMemCompact(h.host?.mem_used_mb, h.host?.mem_total_mb) }}
              </span>
            </div>

            <div class="dgpu-mini-gauge">
              <span class="dgpu-mini-k">{{ tr('磁盘', 'DSK') }}</span>
              <div class="dgpu-mini-track">
                <div
                  class="dgpu-mini-fill"
                  :class="loadTone(ratioPct(h.host?.disk_root_used_gb, h.host?.disk_root_total_gb))"
                  :style="{ width: `${ratioPct(h.host?.disk_root_used_gb, h.host?.disk_root_total_gb) ?? 0}%` }"
                />
              </div>
              <span class="dgpu-mini-v mh-tabular">
                {{ formatDiskCompact(h.host?.disk_root_used_gb, h.host?.disk_root_total_gb) }}
              </span>
            </div>

            <div
              v-if="h.host?.net_rx_bps != null || h.host?.net_tx_bps != null"
              class="dgpu-mini-net mh-tabular"
            >
              ↓{{ fmtRate(h.host?.net_rx_bps ?? 0) }} ↑{{ fmtRate(h.host?.net_tx_bps ?? 0) }}
            </div>
          </div>

          <!-- Per-GPU Thick Segmented nvitop Instrument Rows -->
          <div v-if="(h.gpus || []).length > 0" class="dgpu-cards">
            <div
              v-for="g in h.gpus"
              :key="g.uuid || g.idx"
              class="dgpu-card"
              :class="`state-${cardHasFault(g) ? 'fault' : g.state}`"
            >
              <div class="dgpu-card-main">
                <!-- Col 1: Slot + Model + State Badge -->
                <div class="dgpu-card-id">
                  <span class="dgpu-idx mh-mono">#{{ g.idx }}</span>
                  <div class="dgpu-model-wrap">
                    <span class="dgpu-model" :title="g.name || 'GPU'">{{ shortModel(g.name) }}</span>
                    <span v-if="g.mig || g.unified" class="dgpu-submeta mh-mono">
                      <span v-if="g.mig" class="dgpu-tag">MIG</span>
                      <span v-if="g.unified" class="dgpu-tag">{{ tr('统一内存', 'Unified') }}</span>
                    </span>
                  </div>
                  <span class="dgpu-state-badge mh-mono" :class="`badge-${cardHasFault(g) ? 'fault' : g.state}`">
                    {{ cardStateLabel(g) }}
                  </span>
                </div>

                <!-- Col 2: Dual THICK 20px Segmented nvitop Progress Bars (MEM/HBM + UTL/AIC) -->
                <div class="dgpu-bars mh-mono">
                  <div class="dgpu-bar-group">
                    <span class="dgpu-bar-lbl">{{ cardRuntimeKind(h, g) === 'ascend' ? 'HBM' : 'MEM' }}</span>
                    <div class="dgpu-bar-track">
                      <div
                        class="dgpu-bar-fill"
                        :class="cardHasFault(g) ? 'tone-fault' : loadTone(memPct(g))"
                        :style="{ width: `${memPct(g) ?? 0}%` }"
                      />
                      <div class="dgpu-bar-ticks" aria-hidden="true" />
                      <span class="dgpu-bar-overlay">
                        <span class="dgpu-bar-chip mh-tabular">
                          {{ formatVramBarChip(g) }}
                        </span>
                      </span>
                    </div>
                    <span class="dgpu-bar-pct mh-tabular">
                      {{ memPct(g) != null ? `${memPct(g)}%` : '—' }}
                    </span>
                  </div>

                  <div class="dgpu-bar-group">
                    <span class="dgpu-bar-lbl">{{ cardRuntimeKind(h, g) === 'ascend' ? 'AIC' : 'UTL' }}</span>
                    <div class="dgpu-bar-track">
                      <div
                        class="dgpu-bar-fill"
                        :class="cardHasFault(g) ? 'tone-fault' : loadTone(g.util_pct)"
                        :style="{ width: `${clampPct(g.util_pct)}%` }"
                      />
                      <div class="dgpu-bar-ticks" aria-hidden="true" />
                    </div>
                    <span class="dgpu-bar-pct mh-tabular">
                      {{ g.util_pct != null ? `${Math.round(g.util_pct)}%` : '—' }}
                    </span>
                  </div>
                </div>

                <!-- Col 3: Fixed-Width Aligned Thermal / Power / Fan / Copy -->
                <div class="dgpu-card-env mh-mono mh-tabular">
                  <span class="dgpu-temp" :class="tempTone(g.temp_c)">
                    {{ g.temp_c != null ? `${Math.round(g.temp_c)}°C` : '—' }}
                  </span>
                  <span class="dgpu-power">
                    <template v-if="g.power_w != null && g.power_limit_w != null">
                      {{ Math.round(g.power_w) }}/{{ Math.round(g.power_limit_w) }}W
                    </template>
                    <template v-else-if="g.power_w != null">
                      {{ Math.round(g.power_w) }}W
                    </template>
                    <template v-else>—</template>
                  </span>
                  <span v-if="g.fan_pct != null" class="dgpu-fan">
                    {{ Math.round(g.fan_pct) }}%
                  </span>
                  <v-btn
                    v-if="exportCmd(h, g)"
                    size="x-small"
                    variant="text"
                    density="compact"
                    :color="copiedCardKey === cardKey(h, g) ? 'success' : undefined"
                    :icon="copiedCardKey === cardKey(h, g) ? 'mdi-check' : 'mdi-content-copy'"
                    :title="exportCmd(h, g) || tr('复制环境变量命令', 'Copy export command')"
                    @click="copyExportCmd(h, g)"
                  />
                </div>
              </div>

              <!-- Aligned Tree-Branch Process Sub-Rows (like nvitop) -->
              <div v-if="g.procs && g.procs.length > 0" class="dgpu-procs mh-mono">
                <div
                  v-for="p in visibleProcs(h, g)"
                  :key="`${p.pid}-${p.name}`"
                  class="dgpu-proc-row"
                  :class="{ 'is-graphics-idle': isIdleGraphicsProc(p) }"
                >
                  <span class="dgpu-proc-branch">└</span>
                  <span class="dgpu-proc-dot" :style="{ background: userColor(p.user) }" />
                  <span class="dgpu-proc-user">{{ p.user || 'unknown' }}</span>
                  <span class="dgpu-proc-pid mh-tabular">#{{ p.pid }}</span>
                  <span class="dgpu-proc-name" :title="p.name || ''">
                    {{ p.name || `pid ${p.pid}` }}
                    <span v-if="p.container" class="dgpu-proc-ctr">{{ p.container }}</span>
                  </span>
                  <div class="dgpu-proc-bar">
                    <div
                      class="dgpu-proc-bar-fill"
                      :style="{
                        width: `${procMemPct(g, p)}%`,
                        background: userColor(p.user),
                      }"
                    />
                  </div>
                  <span class="dgpu-proc-mem mh-tabular">
                    {{ p.mem_mb != null ? formatGbCompact(p.mem_mb) : '—' }}
                  </span>
                </div>
                <button
                  v-if="g.procs.length > 4"
                  type="button"
                  class="dgpu-more-procs"
                  @click="toggleExpandProcs(h, g)"
                >
                  {{ expandedProcs.has(cardKey(h, g))
                    ? tr('收起进程', 'Show fewer')
                    : tr(`展开其余 ${g.procs.length - 4} 个进程`, `Show ${g.procs.length - 4} more`) }}
                </button>
              </div>
            </div>
          </div>

          <div v-else class="text-caption text-medium-emphasis pa-4">
            {{ tr('该主机当前未上报 GPU 设备。', 'No GPU cards reported on this host.') }}
          </div>
        </section>
      </div>

      <DesktopPageLoadingShell
        v-else-if="!initialResolved && !error"
        compact
        :loading-label="tr('正在加载 GPU 集群状态…', 'Loading GPU fleet…')"
      />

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
      <v-progress-linear v-if="showUsersLoading" indeterminate color="primary" />
      <v-alert v-if="usersError && gpuUsers.length > 0" type="warning" variant="tonal" density="compact" class="ma-3 mb-0">
        {{ usersError }}
      </v-alert>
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
            <td class="text-right mh-tabular">{{ u.live_gpus ?? 0 }}</td>
            <td class="text-right mh-tabular">{{ formatGbValue(u.live_mem_mb) }}</td>
            <td class="text-right mh-tabular">{{ (Number(u.busy_gpu_hours) || 0).toFixed(1) }} h</td>
            <td class="text-right mh-tabular" :class="(Number(u.held_gpu_hours) || 0) > 2 ? 'text-warning font-weight-semibold' : ''">
              {{ (Number(u.held_gpu_hours) || 0).toFixed(1) }} h
            </td>
            <td class="text-caption text-medium-emphasis">{{ (u.hosts || []).join(', ') || '—' }}</td>
          </tr>
        </tbody>
      </v-table>
      <div v-else class="text-center py-8 px-4 text-caption text-medium-emphasis">
        {{ usersError || tr('该时间范围内暂无 GPU 使用记录。', 'No GPU user usage recorded in this window.') }}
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
import {
  fetchSwr,
  getCachedResource,
  invalidateSwrPrefix,
  setCachedResource,
  useDelayedBusy,
} from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import {
  cardExportCmd,
  cardHasFault,
  cardRuntimeKind,
  computeFleetSummary,
  hostHasFault,
  type GpuCardView,
  type GpuFleetSummary,
  type GpuHostView,
  type GpuProc,
  type GpuRange,
  type GpuUserRow,
} from '@/api/gpu'
import { invokeDesktop, useDesktopContext } from '@/composables/useDesktopContext'
import SfIcon from '@/components/common/SfIcon.vue'
import DesktopDeviceInspectorDrawer from '@/components/desktop/DesktopDeviceInspectorDrawer.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'

defineOptions({ name: 'DesktopGpuView' })

const GPU_FLEET_CACHE_KEY = 'desktop:gpu:fleet'
const FLEET_STALE_MS = 5_000
const RANGES: GpuRange[] = ['1h', '24h', '7d', '30d']
const USER_PALETTE = ['#0ea5e9', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899', '#14b8a6', '#f97316', '#6366f1']

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { isActive, onActivate, onDeactivate } = useViewActive()
const { contextEpoch, devices } = useDesktopContext()

const tab = ref<'fleet' | 'users'>('fleet')
const { renderedTab, isSwitching: isTabSwitching, resetWarm: resetTabState } = useDeferredTab(tab, {
  trackWarm: false,
})
const tabLoadingLabel = computed(() =>
  tab.value === 'users'
    ? tr('正在加载用户占用统计…', 'Loading GPU users…')
    : tr('正在加载 GPU 集群状态…', 'Loading GPU fleet…'),
)
const stateFilter = ref<'all' | 'free' | 'busy' | 'held_idle' | 'fault'>('all')
const usersRange = ref<GpuRange>('24h')

const cachedFleet = getCachedResource<{ hosts?: GpuHostView[]; summary?: GpuFleetSummary }>(GPU_FLEET_CACHE_KEY)
const hosts = ref<GpuHostView[]>(Array.isArray(cachedFleet?.hosts) ? cachedFleet.hosts : [])
const apiSummary = ref<GpuFleetSummary | null>(cachedFleet?.summary ?? null)
const initialResolved = ref(hosts.value.length > 0 || cachedFleet !== undefined)
const gpuUsers = ref<GpuUserRow[]>([])
const loading = ref(false)
const usersLoading = ref(false)
const showUsersLoading = useDelayedBusy(usersLoading, 150)
const error = ref('')
const usersError = ref('')
const notice = ref('')
const inspectorOpen = ref(false)
const inspectedDeviceId = ref<string | null>(null)
const copiedCardKey = ref<string | null>(null)
const copiedHostId = ref<string | null>(null)
const expandedProcs = reactive(new Set<string>())

let loadSeq = 0
let usersSeq = 0
let dirty = false
let hasBeenDeactivated = false
let lastFleetRefreshAt = 0
let fleetPollTimer: ReturnType<typeof setInterval> | null = null
let cancelActivateRefresh: (() => void) | null = null
let copiedCardTimer: ReturnType<typeof setTimeout> | null = null
let copiedHostTimer: ReturnType<typeof setTimeout> | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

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

function cardKey(h: GpuHostView, g: GpuCardView): string {
  return `${h.agent_id}:${g.uuid || g.idx}`
}

function matchingDevice(agentId: string) {
  return devices.value.find((d) => d.id === agentId) ?? null
}

function openHostInspector(agentId: string) {
  if (!matchingDevice(agentId)) return
  inspectedDeviceId.value = agentId
  inspectorOpen.value = true
}

function hostFreeCount(h: GpuHostView): number {
  return (h.gpus || []).filter((g) => g.state === 'free' && !cardHasFault(g)).length
}

function vendorLabel(h: GpuHostView): string {
  const b = (h.backend || '').toLowerCase()
  if (b.includes('ascend')) return 'Ascend'
  if (b.includes('amd') || b.includes('rocm')) return 'AMD'
  if (b.includes('apple')) return 'Apple'
  if (b.includes('tpu')) return 'TPU'
  return 'NVIDIA'
}

function shortModel(name?: string | null): string {
  if (!name) return 'GPU'
  return name.replace(/^NVIDIA\s+GeForce\s+/i, '').replace(/^NVIDIA\s+/i, '').trim()
}

function clampPct(v?: number | null): number {
  if (v == null || !Number.isFinite(v)) return 0
  return Math.min(100, Math.max(0, Math.round(v)))
}

function ratioPct(used?: number | null, total?: number | null): number | null {
  if (used == null || total == null || !Number.isFinite(total) || total <= 0) return null
  return Math.min(100, Math.max(0, Math.round((used / total) * 100)))
}

function loadTone(pct?: number | null): string {
  if (pct == null || !Number.isFinite(pct)) return 'tone-idle'
  if (pct >= 85) return 'tone-hot'
  if (pct >= 55) return 'tone-warm'
  return 'tone-cool'
}

function tempTone(temp?: number | null): string {
  if (temp == null || !Number.isFinite(temp)) return ''
  if (temp >= 80) return 'temp-hot'
  if (temp >= 65) return 'temp-warm'
  return 'temp-cool'
}

function formatGbValue(mb?: number | null): string {
  if (mb == null || !Number.isFinite(mb)) return tr('不可用', 'Unavailable')
  return `${(mb / 1024).toFixed(1)} GB`
}

function formatGbCompact(mb?: number | null): string {
  if (mb == null || !Number.isFinite(mb)) return '—'
  return `${(mb / 1024).toFixed(1)}G`
}

function formatMemCompact(used?: number | null, total?: number | null): string {
  if (used == null || total == null || !Number.isFinite(total) || total <= 0) {
    return tr('不可用', 'Unavailable')
  }
  return `${(used / 1024).toFixed(1)}/${(total / 1024).toFixed(0)}G`
}

function formatDiskCompact(used?: number | null, total?: number | null): string {
  if (used == null || total == null || !Number.isFinite(total) || total <= 0) {
    return tr('不可用', 'Unavailable')
  }
  const pct = Math.round((used / total) * 100)
  return `${Math.round(used)}/${Math.round(total)}G (${pct}%)`
}

function fmtRate(bps: number): string {
  if (bps >= 1024 * 1024) return `${(bps / (1024 * 1024)).toFixed(1)}M/s`
  if (bps >= 1024) return `${Math.round(bps / 1024)}K/s`
  return `${Math.round(bps)}B/s`
}

function memPct(g: GpuCardView): number | null {
  return ratioPct(g.mem_used_mb, g.mem_total_mb)
}

function formatVramBarChip(g: GpuCardView): string {
  if (g.mem_used_mb == null || g.mem_total_mb == null || g.mem_total_mb <= 0) {
    return tr('显存不可用', 'N/A')
  }
  return `${(g.mem_used_mb / 1024).toFixed(1)} / ${(g.mem_total_mb / 1024).toFixed(1)}G`
}

function hostPillClass(h: GpuHostView): string {
  if (!h.is_online) return 'dgpu-pill--off'
  if (hostHasFault(h)) return 'dgpu-pill--err'
  return h.status === 'ok' ? 'dgpu-pill--ok' : 'dgpu-pill--warn'
}

function hostStatusLabel(h: GpuHostView): string {
  if (!h.is_online) return tr('离线', 'Offline')
  if (h.status === 'ok') return tr('正常', 'Healthy')
  if (h.status === 'limited') return tr('部分可用', 'Limited')
  return h.status || tr('未知', 'Unknown')
}

function cardStateLabel(g: GpuCardView): string {
  if (cardHasFault(g)) return tr('异常', 'FAULT')
  if (g.state === 'free') return tr('空闲', 'FREE')
  if (g.state === 'held_idle') return tr('占卡空转', 'HELD')
  if (g.state === 'busy' || g.state === 'unattributed') return tr('运行中', 'BUSY')
  return tr('未知', 'N/A')
}

function userColor(user?: string | null): string {
  const s = user || 'unknown'
  let h = 0
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0
  return USER_PALETTE[h % USER_PALETTE.length]
}

function isIdleGraphicsProc(p: GpuProc): boolean {
  const n = (p.name || '').toLowerCase()
  return (p.kind === 'graphics' || n.includes('xorg') || n.includes('gnome')) && (p.mem_mb ?? 0) < 64
}

function procMemPct(g: GpuCardView, p: GpuProc): number {
  if (!g.mem_total_mb || g.mem_total_mb <= 0 || p.mem_mb == null) return 0
  return Math.min(100, Math.max(2, Math.round((p.mem_mb / g.mem_total_mb) * 100)))
}

function visibleProcs(h: GpuHostView, g: GpuCardView): GpuProc[] {
  const list = [...(g.procs || [])].sort((a, b) => (b.mem_mb ?? 0) - (a.mem_mb ?? 0))
  return expandedProcs.has(cardKey(h, g)) ? list : list.slice(0, 4)
}

function toggleExpandProcs(h: GpuHostView, g: GpuCardView) {
  const k = cardKey(h, g)
  if (expandedProcs.has(k)) expandedProcs.delete(k)
  else expandedProcs.add(k)
}

function exportCmd(h: GpuHostView, g: GpuCardView): string | null {
  return cardExportCmd(h, g)
}

function hostFreeExportCmd(h: GpuHostView): string | null {
  const freeCards = (h.gpus || []).filter((g) => g.state === 'free' && !cardHasFault(g))
  if (freeCards.length === 0) return null
  const isAscend = cardRuntimeKind(h, freeCards[0]) === 'ascend'
  const envVar = isAscend ? 'ASCEND_RT_VISIBLE_DEVICES' : 'CUDA_VISIBLE_DEVICES'
  return `export ${envVar}=${freeCards.map((g) => g.idx).join(',')}`
}

function clearClipboardTimers() {
  if (copiedCardTimer !== null) {
    clearTimeout(copiedCardTimer)
    copiedCardTimer = null
  }
  if (copiedHostTimer !== null) {
    clearTimeout(copiedHostTimer)
    copiedHostTimer = null
  }
  copiedCardKey.value = null
  copiedHostId.value = null
}

async function copyExportCmd(h: GpuHostView, g: GpuCardView) {
  const cmd = exportCmd(h, g)
  if (!cmd) return
  try {
    await navigator.clipboard?.writeText(cmd)
    const key = cardKey(h, g)
    copiedCardKey.value = key
    if (copiedCardTimer !== null) clearTimeout(copiedCardTimer)
    copiedCardTimer = setTimeout(() => {
      copiedCardTimer = null
      if (copiedCardKey.value === key) copiedCardKey.value = null
    }, 1800)
    notice.value = tr(`已复制 #${g.idx} 环境变量命令`, `Copied export command for #${g.idx}`)
  } catch {
    notice.value = cmd
  }
}

async function copyHostFree(h: GpuHostView) {
  const cmd = hostFreeExportCmd(h)
  if (!cmd) return
  try {
    await navigator.clipboard?.writeText(cmd)
    copiedHostId.value = h.agent_id
    if (copiedHostTimer !== null) clearTimeout(copiedHostTimer)
    copiedHostTimer = setTimeout(() => {
      copiedHostTimer = null
      if (copiedHostId.value === h.agent_id) copiedHostId.value = null
    }, 1800)
    notice.value = tr(`已复制 ${h.display_name || h.name} 空闲卡命令`, `Copied free GPUs command for ${h.display_name || h.name}`)
  } catch {
    notice.value = cmd
  }
}

async function loadFleet(silent = false, force = false) {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loadSeq
  if (!silent) loading.value = true
  if (!silent) error.value = ''
  try {
    const res = await fetchSwr(
      GPU_FLEET_CACHE_KEY,
      () =>
        invokeDesktop<{ hosts?: GpuHostView[]; summary?: GpuFleetSummary }>('cmd_gpu_fleet', {
          org: null,
          live: true,
        }),
      { staleTimeMs: FLEET_STALE_MS, force },
    )
    if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
    if (!isActive.value) {
      dirty = true
      return
    }
    hosts.value = Array.isArray(res?.hosts) ? res.hosts : []
    apiSummary.value = res?.summary ?? null
    setCachedResource(GPU_FLEET_CACHE_KEY, res)
    lastFleetRefreshAt = Date.now()
    dirty = false
    error.value = ''
  } catch (e) {
    if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
    if (!silent) {
      // Keep already-rendered stale hosts visible under the error banner on transient errors.
      if (hosts.value.length === 0) {
        apiSummary.value = null
      }
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === loadSeq) {
      initialResolved.value = true
      if (!silent) loading.value = false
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
    usersError.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === usersSeq) {
      usersLoading.value = false
    }
  }
}

function refreshActive() {
  if (tab.value === 'users') void loadUsers()
  else void loadFleet(false, true)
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
  resetTabState()
  invalidateSwrPrefix('desktop:gpu:')
  hosts.value = []
  apiSummary.value = null
  initialResolved.value = false
  gpuUsers.value = []
  error.value = ''
  usersError.value = ''
  inspectorOpen.value = false
  inspectedDeviceId.value = null
  if (isActive.value) {
    dirty = false
    void loadFleet(false)
    if (tab.value === 'users') void loadUsers()
  } else {
    dirty = true
  }
})

function startFleetPoll() {
  if (fleetPollTimer !== null) return
  fleetPollTimer = setInterval(() => {
    if (!isActive.value || tab.value !== 'fleet') return
    if (typeof document !== 'undefined' && document.hidden) return
    void loadFleet(true, true)
  }, 3000)
}

function stopFleetPoll() {
  if (fleetPollTimer !== null) {
    clearInterval(fleetPollTimer)
    fleetPollTimer = null
  }
}

onActivate(() => {
  if (isTabSwitching.value) resetTabState()
  startFleetPoll()
  if (!hasBeenDeactivated) return
  const shouldRefresh = dirty || (tab.value === 'fleet' && Date.now() - lastFleetRefreshAt > FLEET_STALE_MS)
  const wasDirty = dirty
  if (shouldRefresh) dirty = false
  cancelPendingActivateRefresh()
  // Retain the already-mounted snapshot for Frame 1; hydrate/refresh after paint.
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (!isActive.value) return
    const cached = getCachedResource<{ hosts?: GpuHostView[]; summary?: GpuFleetSummary }>(GPU_FLEET_CACHE_KEY)
    if (cached && Array.isArray(cached.hosts) && hosts.value !== cached.hosts) {
      hosts.value = cached.hosts
      apiSummary.value = cached.summary ?? null
      initialResolved.value = true
    }
    if (shouldRefresh) {
      void loadFleet(hosts.value.length > 0, wasDirty)
      if (wasDirty && tab.value === 'users') void loadUsers()
    }
  })
})

onDeactivate(() => {
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
  stopFleetPoll()
  clearClipboardTimers()
})

onMounted(() => {
  void loadFleet(hosts.value.length > 0, false)
  startFleetPoll()
})

onBeforeUnmount(() => {
  cancelPendingActivateRefresh()
  stopFleetPoll()
  clearClipboardTimers()
})
</script>

<style scoped>
.dgpu-root {
  min-width: 0;
  --nv-cool: var(--mh-success-ink);
  --nv-cool-soft: var(--mh-tonal-success-bg);
  --nv-warm: var(--mh-warning-ink);
  --nv-warm-soft: var(--mh-tonal-warning-bg);
  --nv-held: var(--mh-warning-ink);
  --nv-hot: var(--mh-error-ink);
  --nv-hot-soft: var(--mh-tonal-error-bg);
  --nv-muted: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  --nv-track: rgba(var(--v-theme-on-surface), 0.09);
  --nv-track-inset: inset 0 1px 2px rgba(0, 0, 0, 0.12);
}

.dgpu-live-badge {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 0.72rem;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--mh-tonal-success-bg);
  border: 1px solid rgba(var(--v-theme-success), 0.24);
  color: var(--mh-success-ink);
}

.dgpu-live-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: rgb(var(--v-theme-success));
  box-shadow: 0 0 0 2px rgba(var(--v-theme-success), 0.22);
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
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}

.dgpu-kpi:hover:not(.is-active) {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}

.dgpu-kpi.is-active {
  border-color: rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.16), var(--mh-tile-shadow);
}

.dgpu-kpi.is-active:hover {
  background: var(--mh-tonal-primary-hover);
}

.dgpu-kpi-lbl {
  font-size: 0.74rem;
  font-weight: 500;
  color: var(--nv-muted);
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
  color: var(--mh-success-ink);
}

.dgpu-kpi--warn .dgpu-kpi-val {
  color: var(--mh-warning-ink);
}

.dgpu-kpi--fault .dgpu-kpi-val {
  color: var(--mh-error-ink);
}

/* Full-width nvitop Rack Bay Stack */
.dgpu-fleet {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.dgpu-host {
  min-width: 0;
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  overflow: hidden;
  box-shadow: var(--mh-card-shadow);
  content-visibility: auto;
  contain-intrinsic-size: auto 240px;
}

.dgpu-host--offline {
  opacity: 0.68;
}

.dgpu-host--fault {
  border-color: rgba(var(--v-theme-error), 0.45);
}

.dgpu-host-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  padding: 13px 16px;
  border-bottom: 1px solid var(--mh-hairline);
}

.dgpu-pill {
  font-size: 0.7rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 6px;
}

.dgpu-pill--ok {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
}

.dgpu-pill--warn {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

.dgpu-pill--err {
  background: var(--mh-tonal-error-bg);
  color: var(--mh-error-ink);
}

.dgpu-pill--off {
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
  color: var(--nv-muted);
}

.dgpu-pill--vendor {
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  color: rgba(var(--v-theme-on-surface), 0.86);
}

.dgpu-free-counter {
  font-size: 0.76rem;
  font-weight: 700;
  padding: 3px 9px;
  border-radius: 6px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline-subtle);
  color: var(--nv-muted);
}

.dgpu-free-counter.has-free {
  background: var(--mh-tonal-success-bg);
  border-color: rgba(var(--v-theme-success), 0.24);
  color: var(--mh-success-ink);
}

/* Host Resource Mini-Bars (nvitop style) */
.dgpu-host-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px 20px;
  padding: 10px 16px;
  background: var(--mh-surface-subtle);
  border-bottom: 1px solid var(--mh-hairline);
  font-size: 0.74rem;
}

.dgpu-mini-gauge {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 185px;
  flex: 1 1 185px;
  max-width: 310px;
}

.dgpu-mini-k {
  font-size: 0.69rem;
  font-weight: 700;
  color: var(--nv-muted);
  letter-spacing: 0.04em;
  width: 30px;
  flex-shrink: 0;
}

.dgpu-mini-track {
  position: relative;
  flex: 1;
  height: 8px;
  border-radius: 4px;
  background: var(--nv-track);
  overflow: hidden;
}

.dgpu-mini-fill {
  height: 100%;
  border-radius: 4px;
  transition: width 260ms ease, background-color 200ms ease;
}

.dgpu-mini-v {
  font-size: 0.73rem;
  font-weight: 600;
  white-space: nowrap;
  flex-shrink: 0;
}

.dgpu-mini-net {
  margin-left: auto;
  font-size: 0.72rem;
  color: var(--nv-muted);
  white-space: nowrap;
}

/* Per-Card nvitop Instrument Rows */
.dgpu-cards {
  display: flex;
  flex-direction: column;
}

.dgpu-card {
  padding: 11px 16px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
  border-left: 3px solid transparent;
  transition: background-color 140ms ease;
}

.dgpu-card:last-child {
  border-bottom: none;
}

.dgpu-card:hover {
  background: var(--mh-tile-hover);
}

.dgpu-card.state-free {
  border-left-color: rgb(var(--v-theme-success));
}

.dgpu-card.state-busy,
.dgpu-card.state-unattributed {
  border-left-color: rgb(var(--v-theme-warning));
}

.dgpu-card.state-held_idle {
  border-left-color: rgb(var(--v-theme-accent));
}

.dgpu-card.state-fault {
  border-left-color: rgb(var(--v-theme-error));
  background: rgba(var(--v-theme-error), 0.045);
}

.dgpu-card-main {
  display: grid;
  grid-template-columns: minmax(215px, 1.05fr) minmax(320px, 2.35fr) minmax(168px, auto);
  align-items: center;
  gap: 10px 16px;
}

.dgpu-card-id {
  display: flex;
  align-items: center;
  gap: 8px;
  min-width: 0;
}

.dgpu-idx {
  font-size: 0.74rem;
  font-weight: 700;
  padding: 2px 6px;
  border-radius: 5px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  flex-shrink: 0;
}

.dgpu-model-wrap {
  display: flex;
  flex-direction: column;
  min-width: 0;
  flex: 1;
}

.dgpu-model {
  font-size: 0.85rem;
  font-weight: 650;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.dgpu-submeta {
  display: flex;
  gap: 4px;
  margin-top: 1px;
}

.dgpu-tag {
  font-size: 0.64rem;
  padding: 0 4px;
  border-radius: 3px;
  background: var(--mh-tonal-neutral-bg);
  color: var(--nv-muted);
}

.dgpu-state-badge {
  font-size: 0.67rem;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 5px;
  letter-spacing: 0.03em;
  text-transform: uppercase;
  flex-shrink: 0;
}

.badge-free {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
}

.badge-busy {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

.badge-held_idle,
.badge-unattributed {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

.badge-fault {
  background: var(--mh-tonal-error-bg);
  color: var(--mh-error-ink);
}

.badge-unknown {
  background: var(--mh-tonal-neutral-bg);
  color: var(--nv-muted);
}

/* Signature THICK 20px Segmented nvitop Progress Bars */
.dgpu-bars {
  display: grid;
  grid-template-columns: minmax(190px, 1.55fr) minmax(120px, 1fr);
  gap: 12px;
  align-items: center;
}

.dgpu-bar-group {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.dgpu-bar-lbl {
  font-size: 0.69rem;
  font-weight: 700;
  color: var(--nv-muted);
  letter-spacing: 0.04em;
  width: 30px;
  flex-shrink: 0;
}

.dgpu-bar-track {
  position: relative;
  flex: 1;
  height: 20px;
  border-radius: 5px;
  background: var(--nv-track);
  box-shadow: var(--nv-track-inset);
  overflow: hidden;
}

.dgpu-bar-fill {
  position: absolute;
  inset: 0 auto 0 0;
  border-radius: 4px;
  transition: width 260ms cubic-bezier(0.22, 1, 0.36, 1), background-color 220ms ease;
}

.dgpu-bar-ticks {
  position: absolute;
  inset: 0;
  pointer-events: none;
  background-image: repeating-linear-gradient(
    to right,
    transparent,
    transparent calc(10% - 1px),
    rgba(var(--v-theme-surface), 0.24) calc(10% - 1px),
    rgba(var(--v-theme-surface), 0.24) 10%
  );
}

.dgpu-bar-overlay {
  position: relative;
  z-index: 1;
  height: 100%;
  padding: 0 5px;
  display: flex;
  align-items: center;
  font-size: 0.72rem;
  font-weight: 650;
}

.dgpu-bar-chip {
  display: inline-flex;
  align-items: center;
  padding: 0 5px;
  border-radius: 3px;
  line-height: 15px;
  background: rgba(var(--v-theme-surface), 0.8);
  color: rgb(var(--v-theme-on-surface));
}

.dgpu-bar-pct {
  font-size: 0.74rem;
  font-weight: 700;
  min-width: 36px;
  text-align: right;
  flex-shrink: 0;
  color: rgb(var(--v-theme-on-surface));
  opacity: 0.88;
}

.tone-cool {
  background: linear-gradient(90deg, #16a34a 0%, #22c55e 100%);
}

.tone-warm {
  background: linear-gradient(90deg, #d97706 0%, #f59e0b 100%);
}

.tone-hot {
  background: linear-gradient(90deg, #dc2626 0%, #ef4444 100%);
}

.tone-fault {
  background: linear-gradient(90deg, #991b1b 0%, #dc2626 100%);
}

.tone-idle {
  background: #64748b;
}

/* Fixed-Width Aligned Thermal / Power / Fan Columns */
.dgpu-card-env {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 10px;
  font-size: 0.76rem;
}

.dgpu-temp {
  min-width: 38px;
  text-align: right;
  font-weight: 650;
}

.temp-cool {
  color: var(--nv-cool);
}

.temp-warm {
  color: var(--nv-warm);
}

.temp-hot {
  color: var(--nv-hot);
  font-weight: 700;
}

.dgpu-power {
  min-width: 72px;
  text-align: right;
  color: var(--nv-muted);
}

.dgpu-fan {
  min-width: 32px;
  text-align: right;
  color: var(--nv-muted);
  font-size: 0.72rem;
}

/* Aligned Tree-Branch Process Sub-Rows */
.dgpu-procs {
  margin-top: 7px;
  padding-left: 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.dgpu-proc-row {
  display: grid;
  grid-template-columns: 12px 7px minmax(78px, 120px) 62px minmax(120px, 1fr) 72px 56px;
  align-items: center;
  gap: 8px;
  font-size: 0.73rem;
  line-height: 1.35;
}

.dgpu-proc-row.is-graphics-idle {
  opacity: 0.52;
}

.dgpu-proc-branch {
  color: var(--nv-muted);
  opacity: 0.55;
}

.dgpu-proc-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
}

.dgpu-proc-user {
  font-weight: 650;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.dgpu-proc-pid {
  color: var(--nv-muted);
}

.dgpu-proc-name {
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.dgpu-proc-ctr {
  margin-left: 5px;
  font-size: 0.66rem;
  padding: 0 5px;
  border-radius: 4px;
  background: var(--mh-tonal-neutral-bg);
  color: var(--nv-muted);
}

.dgpu-proc-bar {
  height: 6px;
  border-radius: 3px;
  background: var(--nv-track);
  overflow: hidden;
}

.dgpu-proc-bar-fill {
  height: 100%;
  border-radius: 3px;
  opacity: 0.85;
}

.dgpu-proc-mem {
  text-align: right;
  font-weight: 600;
}

.dgpu-more-procs {
  align-self: flex-start;
  margin-left: 20px;
  background: none;
  border: none;
  padding: 1px 4px;
  font-size: 0.7rem;
  color: var(--mh-primary-ink);
  cursor: pointer;
}

.dgpu-more-procs:hover {
  text-decoration: underline;
}

@media (max-width: 1020px) {
  .dgpu-card-main {
    grid-template-columns: 1fr;
    gap: 8px;
  }
  .dgpu-card-env {
    justify-content: flex-start;
  }
  .dgpu-proc-row {
    grid-template-columns: 12px 7px 90px 56px 1fr 54px;
  }
  .dgpu-proc-bar {
    display: none;
  }
}

@media (max-width: 640px) {
  .dgpu-bars {
    grid-template-columns: 1fr;
  }
}
</style>
