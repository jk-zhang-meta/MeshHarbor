<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 port-forward-panel" data-testid="port-forward-panel">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <div class="d-flex align-center ga-2">
          <v-icon color="primary">mdi-transit-connection-variant</v-icon>
          <h2 class="text-h6 mb-0">{{ t('mh.nav.servicesAndTunnels') }}</h2>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ t('mh.forwards.subtitle') }}
        </p>
      </div>
      <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="loadForwards()">
        {{ t('common.refresh') }}
      </v-btn>
    </div>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <!-- Quick Service Presets + Create Form -->
    <v-card variant="outlined" class="pa-4 mb-4">
      <div class="d-flex align-center flex-wrap ga-2 mb-3">
        <span class="text-caption text-medium-emphasis">{{ t('mh.forwards.presets') }}:</span>
        <v-chip
          v-for="p in PRESETS"
          :key="p.name"
          size="x-small"
          variant="outlined"
          prepend-icon="mdi-bookmark-plus-outline"
          :data-testid="`forward-preset-${p.name}`"
          @click="applyPreset(p)"
        >
          {{ p.name }} (:{{ p.remote_port }})
        </v-chip>
      </div>

      <v-row dense>
        <v-col cols="12" sm="3">
          <v-text-field
            v-model="form.name"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.forwards.name')"
            placeholder="Jupyter"
            data-testid="forward-name-input"
          />
        </v-col>
        <v-col cols="12" sm="3">
          <v-select
            v-model="form.target_device_id"
            :items="deviceItems"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.forwards.device')"
            data-testid="forward-device-select"
          />
        </v-col>
        <v-col cols="6" sm="2">
          <v-text-field
            v-model.number="form.remote_port"
            type="number"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.forwards.remotePort')"
            data-testid="forward-remote-port-input"
          />
        </v-col>
        <v-col cols="6" sm="2">
          <v-text-field
            v-model.number="form.local_port"
            type="number"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.forwards.localPort')"
            placeholder="0 (auto)"
            data-testid="forward-local-port-input"
          />
        </v-col>
        <v-col cols="12" sm="2" class="d-flex align-center">
          <v-btn
            block
            size="small"
            color="primary"
            variant="flat"
            prepend-icon="mdi-plus"
            :loading="creating"
            :disabled="!canCreate"
            data-testid="forward-create-btn"
            @click="createForward"
          >
            {{ t('mh.forwards.createBtn') }}
          </v-btn>
        </v-col>
      </v-row>
      <div class="text-caption text-medium-emphasis mt-2">
        {{ t('mh.forwards.loopbackOnlyNote') }}
      </div>
    </v-card>

    <!-- Active Forwards & Bookmarks Table -->
    <v-card variant="outlined">
      <v-table v-if="forwards.length > 0" density="comfortable" data-testid="forwards-table">
        <thead>
          <tr>
            <th>{{ t('mh.forwards.name') }}</th>
            <th>{{ t('mh.forwards.device') }}</th>
            <th>{{ t('mh.forwards.mapping') }}</th>
            <th>{{ t('mh.forwards.status') }}</th>
            <th class="text-right">{{ t('common.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="item in forwards" :key="item.id" :data-testid="`forward-row-${item.id}`">
            <td class="font-weight-medium">{{ item.name }}</td>
            <td>{{ item.target_device_name || item.target_device_id }}</td>
            <td class="mh-mono text-caption">
              127.0.0.1:{{ item.local_port }} → {{ item.remote_host }}:{{ item.remote_port }}
            </td>
            <td>
              <v-chip size="x-small" variant="tonal" :color="item.active ? 'success' : 'default'">
                {{ item.active ? t('mh.forwards.active') : t('mh.forwards.stopped') }}
              </v-chip>
            </td>
            <td class="text-right">
              <div class="d-inline-flex ga-1">
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  prepend-icon="mdi-open-in-new"
                  :disabled="!item.active || !item.open_url"
                  :data-testid="`forward-open-${item.id}`"
                  @click="openInBrowser(item.open_url)"
                >
                  {{ t('mh.forwards.openBrowser') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  variant="text"
                  color="error"
                  icon="mdi-delete-outline"
                  :data-testid="`forward-delete-${item.id}`"
                  @click="removeForward(item.id)"
                />
              </div>
            </td>
          </tr>
        </tbody>
      </v-table>
      <DesktopPageLoadingShell v-else-if="!initialResolved && loading" compact />
      <div v-else class="text-caption text-medium-emphasis text-center py-6">
        {{ t('mh.forwards.empty') }}
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { fetchSwr, getCachedResource, setCachedResource } from '@/composables/useAsyncResource'
import { scheduleAfterPaint } from '@/composables/useKeepAliveState'
import { getPlatformAdapter, isSuperAdminBuildEnabled, isTauriRuntime, type PortForwardItem } from '@/platform'
import { useAuthStore } from '@/stores/auth'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'

const FORWARDS_CACHE_KEY = 'desktop:forwards:list'
const FORWARDS_STALE_MS = 8_000

const PRESETS = [
  { name: 'Jupyter', remote_port: 8888, local_port: 18888 },
  { name: 'TensorBoard', remote_port: 6006, local_port: 16006 },
  { name: 'ComfyUI', remote_port: 8188, local_port: 18188 },
  { name: 'PostgreSQL', remote_port: 5432, local_port: 15432 },
] as const

const props = withDefaults(
  defineProps<{
    devices?: Array<{ id: string; name: string }>
    userId?: string | null
    agentId?: string | null
  }>(),
  { devices: () => [], userId: null, agentId: null },
)

const { t } = useI18n()
const authStore = useAuthStore()
const isSuperAdmin = computed(() => isSuperAdminBuildEnabled() && authStore.isSuperAdminWorkspace)
const cachedForwards =
  !isSuperAdmin.value && isTauriRuntime()
    ? getCachedResource<PortForwardItem[]>(FORWARDS_CACHE_KEY)
    : undefined
const forwards = ref<PortForwardItem[]>(Array.isArray(cachedForwards) ? cachedForwards : [])
const initialResolved = ref(Array.isArray(cachedForwards))
const loading = ref(false)
const creating = ref(false)
const error = ref('')

let scopeGen = 0
let loadSeq = 0
let hasBeenDeactivated = false
let isPanelActive = true
let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

const form = reactive({
  name: '',
  target_device_id: '',
  remote_host: '127.0.0.1',
  remote_port: 8888,
  local_port: 0,
})

const deviceItems = computed(() =>
  props.devices.map((d) => ({ value: d.id, title: d.name })),
)

const canCreate = computed(
  () =>
    form.name.trim().length > 0 &&
    form.target_device_id.trim().length > 0 &&
    form.remote_port >= 1 &&
    form.remote_port <= 65535 &&
    form.local_port >= 0 &&
    form.local_port <= 65535,
)

function applyPreset(p: (typeof PRESETS)[number]) {
  form.name = p.name
  form.remote_port = p.remote_port
  form.local_port = p.local_port
}

function normalizePlatformForward(raw: Record<string, unknown>): PortForwardItem {
  const localPort = Number(raw.local_port ?? 0)
  return {
    id: String(raw.id ?? ''),
    name: String(raw.name ?? ''),
    target_device_id: String(raw.target_device_id ?? raw.agent_id ?? ''),
    target_device_name: String(raw.target_device_name ?? raw.device_name ?? raw.target_device_id ?? ''),
    remote_host: String(raw.remote_host ?? '127.0.0.1'),
    remote_port: Number(raw.remote_port ?? 0),
    local_port: localPort,
    active: Boolean(raw.active ?? false),
    open_url: typeof raw.open_url === 'string' ? raw.open_url : localPort > 0 ? `http://127.0.0.1:${localPort}` : '',
  }
}

async function loadForwards(silent = false, force = false) {
  const startScopeGen = scopeGen
  const reqSeq = ++loadSeq
  if (!silent) {
    loading.value = true
    error.value = ''
  }
  try {
    let next: PortForwardItem[]
    if (isSuperAdmin.value) {
      const qs = new URLSearchParams()
      if (props.userId?.trim()) qs.set('user_id', props.userId.trim())
      if (props.agentId?.trim()) qs.set('agent_id', props.agentId.trim())
      const suffix = qs.toString() ? `?${qs.toString()}` : ''
      const res = await api.get<{ forwards?: Record<string, unknown>[]; items?: Record<string, unknown>[] }>(
        `/platform/port-forwards${suffix}`,
      )
      const list = res?.forwards ?? res?.items ?? []
      next = list.map(normalizePlatformForward)
    } else if (isTauriRuntime()) {
      next = await fetchSwr(
        FORWARDS_CACHE_KEY,
        () => getPlatformAdapter().forwards.list(),
        { staleTimeMs: FORWARDS_STALE_MS, force },
      )
    } else {
      next = await getPlatformAdapter().forwards.list()
    }
    if (startScopeGen !== scopeGen || reqSeq !== loadSeq) return
    forwards.value = next
    if (!isSuperAdmin.value && isTauriRuntime()) {
      setCachedResource(FORWARDS_CACHE_KEY, next)
    }
  } catch (e) {
    if (startScopeGen !== scopeGen || reqSeq !== loadSeq) return
    if (!silent) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (startScopeGen === scopeGen && reqSeq === loadSeq) {
      initialResolved.value = true
      loading.value = false
    }
  }
}

async function createForward() {
  if (!canCreate.value) return
  const startScopeGen = scopeGen
  creating.value = true
  error.value = ''
  try {
    const payload = {
      name: form.name.trim(),
      target_device_id: form.target_device_id,
      remote_host: '127.0.0.1',
      remote_port: form.remote_port,
      local_port: form.local_port,
      ...(isSuperAdmin.value && props.userId && props.userId !== '__guest__'
        ? { owner_user_id: props.userId }
        : {}),
    }
    const created = isSuperAdmin.value
      ? normalizePlatformForward(await api.post<Record<string, unknown>>('/platform/port-forwards', payload))
      : await getPlatformAdapter().forwards.create(payload)
    if (startScopeGen !== scopeGen) return
    forwards.value = [...forwards.value, created]
    if (!isSuperAdmin.value && isTauriRuntime()) {
      setCachedResource(FORWARDS_CACHE_KEY, forwards.value)
    }
    form.name = ''
    form.local_port = 0
  } catch (e) {
    if (startScopeGen === scopeGen) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (startScopeGen === scopeGen) {
      creating.value = false
    }
  }
}

async function removeForward(id: string) {
  const startScopeGen = scopeGen
  const idx = forwards.value.findIndex((f) => f.id === id)
  if (idx < 0) return
  const removed = forwards.value[idx]
  forwards.value = forwards.value.filter((f) => f.id !== id)
  error.value = ''
  try {
    if (isSuperAdmin.value) {
      await api.delete(`/platform/port-forwards/${encodeURIComponent(id)}`)
    } else {
      const res = await getPlatformAdapter().forwards.remove(id)
      if (res && typeof res === 'object' && 'ok' in res && (res as { ok?: boolean }).ok === false) {
        throw new Error((res as { error?: string }).error || 'Failed to remove port forward')
      }
      if (startScopeGen === scopeGen && isTauriRuntime()) {
        setCachedResource(FORWARDS_CACHE_KEY, forwards.value)
      }
    }
  } catch (e) {
    if (startScopeGen === scopeGen) {
      if (!forwards.value.some((f) => f.id === removed.id)) {
        const next = [...forwards.value]
        next.splice(Math.min(idx, next.length), 0, removed)
        forwards.value = next
      }
      error.value = e instanceof Error ? e.message : String(e)
    }
  }
}

async function openInBrowser(url: string) {
  await getPlatformAdapter().forwards.openUrl(url)
}

watch([() => props.userId, () => props.agentId, isSuperAdmin], () => {
  scopeGen += 1
  void loadForwards()
})

onActivated(() => {
  isPanelActive = true
  if (!hasBeenDeactivated) return
  cancelPendingActivateRefresh()
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (isPanelActive) void loadForwards(true, false)
  })
})

onDeactivated(() => {
  isPanelActive = false
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
})

onMounted(() => {
  isPanelActive = true
  void loadForwards(Boolean(cachedForwards), false)
})

onBeforeUnmount(() => {
  isPanelActive = false
  cancelPendingActivateRefresh()
})
</script>
