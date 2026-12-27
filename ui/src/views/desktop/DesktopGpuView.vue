<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-gpu-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <h1 class="text-h5 font-weight-semibold mb-0">{{ t('nav.gpuServers') }}</h1>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('实时查看名下 GPU/NPU 服务器的显存、利用率与温度。', 'Live GPU/NPU memory, utilization, and temperature across your fleet.') }}
        </p>
      </div>
      <div class="d-flex ga-2">
        <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="load">
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn size="small" color="primary" variant="tonal" prepend-icon="mdi-open-in-new" @click="openGpuWeb">
          {{ tr('打开完整监控页', 'Open Web Monitor') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="error" type="warning" variant="tonal" density="compact" class="mb-3">
      {{ error }}
    </v-alert>

    <v-row v-if="hosts.length > 0" dense>
      <v-col v-for="h in hosts" :key="h.agent_id" cols="12" lg="6">
        <v-card variant="outlined" class="pa-4">
          <div class="d-flex align-center justify-space-between mb-3">
            <div class="d-flex align-center ga-2">
              <v-icon size="18" color="primary">mdi-expansion-card</v-icon>
              <span class="font-weight-semibold">{{ h.display_name || h.name }}</span>
            </div>
            <v-chip size="x-small" variant="tonal" :color="h.status === 'ok' ? 'success' : 'default'">
              {{ h.status || 'ok' }}
            </v-chip>
          </div>
          <div v-for="g in h.gpus || []" :key="g.uuid || g.idx" class="mb-2">
            <div class="d-flex align-center justify-space-between text-caption mb-1">
              <span class="font-weight-medium">#{{ g.idx }} {{ g.name || 'GPU' }}</span>
              <span class="mh-tabular text-medium-emphasis">
                {{ g.util_pct ?? 0 }}% · {{ Math.round((g.mem_used_mb ?? 0) / 1024 * 10) / 10 }}/{{ Math.round((g.mem_total_mb ?? 0) / 1024 * 10) / 10 }} GB
                <template v-if="g.temp_c != null"> · {{ g.temp_c }}°C</template>
              </span>
            </div>
            <v-progress-linear
              :model-value="g.mem_total_mb ? Math.min(100, Math.round(((g.mem_used_mb ?? 0) / g.mem_total_mb) * 100)) : 0"
              :color="(g.util_pct ?? 0) > 80 ? 'warning' : 'primary'"
              height="6"
              rounded
            />
          </div>
        </v-card>
      </v-col>
    </v-row>
    <v-card v-else variant="outlined" class="pa-8 text-center">
      <v-icon size="40" color="medium-emphasis" class="mb-2">mdi-expansion-card-variant</v-icon>
      <div class="text-body-2 font-weight-medium">{{ tr('暂无在线 GPU 服务器', 'No GPU servers reported') }}</div>
      <div class="text-caption text-medium-emphasis mt-1">
        {{ tr('在 GPU 节点安装 MeshHarbor 后将自动显示显存与算力状态。', 'Enroll a GPU server with MeshHarbor to monitor cards here.') }}
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { invokeDesktop, useDesktopContext } from '@/composables/useDesktopContext'

interface DesktopGpuHost {
  agent_id: string
  name: string
  display_name?: string
  status?: string
  gpus?: Array<{
    uuid?: string
    idx: number
    name?: string
    util_pct?: number
    mem_used_mb?: number
    mem_total_mb?: number
    temp_c?: number
  }>
}

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { contextEpoch } = useDesktopContext()

const hosts = ref<DesktopGpuHost[]>([])
const loading = ref(false)
const error = ref('')
let loadSeq = 0

async function load() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loadSeq
  loading.value = true
  error.value = ''
  try {
    const res = await invokeDesktop<{ hosts?: DesktopGpuHost[] }>('cmd_gpu_fleet', {
      org: null,
      live: false,
    })
    if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
    hosts.value = res?.hosts ?? []
  } catch (e) {
    if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
    hosts.value = []
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === loadSeq) {
      loading.value = false
    }
  }
}

async function openGpuWeb() {
  await invokeDesktop('cmd_open_gpu_web').catch(() => {})
}

watch(contextEpoch, () => {
  loadSeq += 1
  hosts.value = []
  error.value = ''
  void load()
})

onMounted(() => {
  void load()
})
</script>
