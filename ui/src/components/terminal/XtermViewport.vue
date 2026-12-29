<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-theme-provider theme="dark">
    <div class="mh-xterm-viewport" :data-testid="split ? 'web-terminal-split-pane' : 'web-terminal-primary-pane'">
      <div class="mh-xterm-chrome">
        <div class="d-flex align-center flex-wrap ga-2 min-w-0">
          <v-chip size="x-small" variant="tonal" color="info" class="font-mono">
            {{ session.cwd || '~' }}
          </v-chip>
          <v-chip
            size="x-small"
            :color="pane.role === 'writer' ? 'primary' : 'default'"
            variant="flat"
          >
            {{ pane.role === 'writer' ? `${t('mh.terminal.writer')} · gen ${pane.writerGen}` : t('mh.terminal.watcher') }}
          </v-chip>
          <v-chip
            size="x-small"
            :color="connectionChipColor"
            variant="tonal"
            data-testid="web-pane-connection-state"
          >
            {{ connectionChipLabel }}
          </v-chip>
          <v-chip
            v-if="session.recording_state === 'active' || session.recording_state === 'compacted'"
            size="x-small"
            color="error"
            variant="tonal"
          >
            REC
          </v-chip>
          <v-chip
            v-if="pane.webglFallbackReason"
            size="x-small"
            color="warning"
            variant="tonal"
            data-testid="web-webgl-fallback-chip"
          >
            {{ t('mh.terminal.domFallback') }}
          </v-chip>
          <span v-else class="text-caption font-mono" style="color: rgba(255, 255, 255, 0.72)">
            {{ pane.rendererMode.toUpperCase() }} · {{ pane.cols }}×{{ pane.rows }}
          </span>
        </div>

        <div class="d-flex align-center ga-1">
          <v-btn
            size="x-small"
            variant="tonal"
            color="info"
            prepend-icon="mdi-swap-horizontal"
            @click="$emit('request-conflict')"
          >
            {{ t('mh.terminal.handoffSteal') }}
          </v-btn>
          <v-btn
            size="x-small"
            variant="text"
            color="white"
            icon="mdi-magnify"
            :title="t('mh.terminal.searchBuffer')"
            @click="searchOpen = !searchOpen"
          />
          <v-btn
            v-if="!split"
            size="x-small"
            variant="text"
            color="white"
            icon="mdi-view-split-vertical"
            :title="t('mh.terminal.splitPane')"
            @click="$emit('toggle-split')"
          />
          <v-btn
            size="x-small"
            variant="text"
            color="white"
            icon="mdi-information-outline"
            :title="t('mh.terminal.inspector')"
            @click="$emit('open-inspector')"
          />
          <v-btn
            size="x-small"
            variant="text"
            color="error"
            icon="mdi-power"
            :title="t('mh.terminal.killSession')"
            @click="$emit('request-kill')"
          />
          <v-btn
            v-if="split"
            size="x-small"
            variant="text"
            color="white"
            icon="mdi-close"
            @click="$emit('close-split')"
          />
        </div>
      </div>

      <div v-if="searchOpen" class="mh-xterm-search">
        <v-text-field
          v-model="searchQuery"
          density="compact"
          variant="outlined"
          hide-details
          :placeholder="t('mh.terminal.searchBuffer')"
          @keyup.enter="runSearch('next')"
        />
        <v-btn size="x-small" variant="text" color="white" icon="mdi-chevron-up" @click="runSearch('prev')" />
        <v-btn size="x-small" variant="text" color="white" icon="mdi-chevron-down" @click="runSearch('next')" />
      </div>

      <div
        v-if="pane.connectionState === 'failed' || (pane.connectionState === 'disconnected' && pane.lastError)"
        class="mh-xterm-error font-mono"
        data-testid="web-pane-error-bar"
      >
        <span>{{ pane.lastError || 'Terminal stream disconnected' }}</span>
        <v-btn size="x-small" variant="tonal" color="info" @click="$emit('reconnect')">
          Reconnect
        </v-btn>
      </div>

      <div ref="hostRef" class="mh-xterm-canvas" data-testid="web-xterm-host" />

      <div class="mh-xterm-footer font-mono">
        <span>
          sched={{ session.latency?.local_sched_ms ?? '—' }}ms ·
          rtt={{ session.latency?.transport_rtt_ms ?? '—' }}ms ·
          pty={{ session.latency?.pty_commit_ms ?? '—' }}ms
        </span>
        <span>acked={{ pane.ackedBytes }} B · gen={{ pane.outputGeneration }}</span>
      </div>
    </div>
  </v-theme-provider>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WebTerminalSession } from '@/api/terminal'
import { webTerminalStreamManager, type WebPaneState } from './terminalStreamManager'

const props = defineProps<{
  session: WebTerminalSession
  pane: WebPaneState
  split?: boolean
}>()

defineEmits<{
  (e: 'request-conflict'): void
  (e: 'toggle-split'): void
  (e: 'close-split'): void
  (e: 'open-inspector'): void
  (e: 'request-kill'): void
  (e: 'reconnect'): void
}>()

const { t } = useI18n()
const hostRef = ref<HTMLElement | null>(null)
const searchOpen = ref(false)
const searchQuery = ref('')

const connectionChipColor = computed(() => {
  if (props.pane.connectionState === 'ready') return 'success'
  if (props.pane.connectionState === 'connecting') return 'info'
  if (props.pane.connectionState === 'failed') return 'error'
  return 'warning'
})

const connectionChipLabel = computed(() => {
  if (props.pane.connectionState === 'ready') return 'ready'
  if (props.pane.connectionState === 'connecting') return 'connecting'
  if (props.pane.connectionState === 'failed') return 'failed'
  return 'disconnected'
})

let detachFn: (() => void) | null = null
let resizeObserver: ResizeObserver | null = null

function mountViewport() {
  detachFn?.()
  detachFn = null
  const el = hostRef.value
  if (!el) return
  detachFn = webTerminalStreamManager.attachViewport(props.session.session_id, el)
  if (typeof ResizeObserver !== 'undefined') {
    resizeObserver?.disconnect()
    resizeObserver = new ResizeObserver(() => {
      webTerminalStreamManager.fitIfWriter(props.session.session_id, el)
    })
    resizeObserver.observe(el)
  }
}

function runSearch(dir: 'next' | 'prev') {
  webTerminalStreamManager.searchInPane(props.session.session_id, searchQuery.value, dir)
}

watch(
  () => props.session.session_id,
  () => mountViewport(),
)

onMounted(() => mountViewport())
onBeforeUnmount(() => {
  resizeObserver?.disconnect()
  detachFn?.()
})
</script>

<style scoped>
.mh-xterm-viewport {
  display: flex;
  flex-direction: column;
  height: clamp(360px, calc(100vh - 250px), 580px);
  border-radius: 12px;
  overflow: hidden;
  border: 1px solid rgba(128, 128, 140, 0.28);
  background: #111216;
  color: #e5e7eb;
}
.mh-xterm-chrome {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 12px;
  background: #18191f;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}
.mh-xterm-search {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  background: #1c1e26;
  border-bottom: 1px solid rgba(255, 255, 255, 0.08);
}
.mh-xterm-error {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 12px;
  font-size: 11.5px;
  color: #fecaca;
  background: rgba(127, 29, 29, 0.45);
  border-bottom: 1px solid rgba(248, 113, 113, 0.25);
}
.mh-xterm-canvas {
  flex: 1;
  min-height: 270px;
  padding: 8px;
  background: #111216;
  overflow: hidden;
}
.mh-xterm-footer {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 8px;
  padding: 5px 12px;
  font-size: 11px;
  color: rgba(255, 255, 255, 0.65);
  background: #16171d;
  border-top: 1px solid rgba(255, 255, 255, 0.08);
}
.font-mono {
  font-family: 'IBM Plex Mono', 'SF Mono', Menlo, Consolas, monospace;
}
</style>
