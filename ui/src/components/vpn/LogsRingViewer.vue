<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="lrv-shell" data-testid="logs-ring-viewer">
    <div class="lrv-bar">
      <div class="lrv-levels">
        <button
          v-for="lvl in LEVELS"
          :key="lvl"
          type="button"
          class="lrv-lvl-btn"
          :class="{ 'is-active': selectedLevel === lvl }"
          @click="selectedLevel = lvl"
        >
          {{ lvl.toUpperCase() }}
        </button>
      </div>
      <div class="lrv-controls">
        <input
          v-model="search"
          type="search"
          class="lrv-search"
          :placeholder="t('mh.vpn.logs.searchPlaceholder')"
        />
        <v-btn size="x-small" variant="outlined" @click="paused = !paused">
          {{ paused ? t('mh.vpn.logs.resume') : t('mh.vpn.logs.pause') }}
        </v-btn>
        <v-btn size="x-small" variant="tonal" color="error" @click="emit('clear')">
          {{ t('mh.vpn.logs.clear') }}
        </v-btn>
      </div>
    </div>

    <div class="lrv-box mh-mono" data-testid="lrv-list">
      <div v-for="entry in filteredLogs" :key="entry.id" class="lrv-line" :class="`lrv-lvl--${entry.level}`">
        <span class="lrv-ts mh-tabular">{{ formatTime(entry.ts_ms) }}</span>
        <span class="lrv-badge">{{ entry.level }}</span>
        <span class="lrv-msg">{{ entry.message }}</span>
      </div>
      <div v-if="filteredLogs.length === 0" class="lrv-empty">
        {{ t('mh.vpn.logs.empty') }}
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { LocalVpnLogRow } from '@/platform'

const MAX_RING_ENTRIES = 500
const LEVELS = ['all', 'debug', 'info', 'warning', 'error'] as const

const props = defineProps<{
  logs: LocalVpnLogRow[]
}>()

const emit = defineEmits<{
  (e: 'clear'): void
}>()

const { t } = useI18n()
const selectedLevel = ref<(typeof LEVELS)[number]>('all')
const search = ref('')
const paused = ref(false)
const ring = shallowRef<LocalVpnLogRow[]>([])

watch(
  () => props.logs,
  (next) => {
    if (paused.value) return
    ring.value = next.length > MAX_RING_ENTRIES ? next.slice(-MAX_RING_ENTRIES) : next
  },
  { immediate: true },
)

const filteredLogs = computed(() => {
  const q = search.value.trim().toLowerCase()
  const lvl = selectedLevel.value
  return ring.value.filter((entry) => {
    if (lvl !== 'all' && entry.level.toLowerCase() !== lvl) return false
    if (q && !entry.message.toLowerCase().includes(q)) return false
    return true
  })
})

function formatTime(tsMs: number): string {
  const d = new Date(tsMs)
  if (Number.isNaN(d.getTime())) return '--:--:--'
  return d.toTimeString().slice(0, 8)
}
</script>

<style scoped>
.lrv-shell {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.lrv-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.lrv-levels,
.lrv-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.lrv-lvl-btn {
  padding: 3px 8px;
  font-size: 11px;
  border-radius: 6px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: transparent;
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
}
.lrv-lvl-btn.is-active {
  background: rgba(var(--v-theme-primary), 0.14);
  color: rgb(var(--v-theme-primary));
  font-weight: 600;
}
.lrv-search {
  height: 28px;
  padding: 0 8px;
  border-radius: 6px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  font-size: 12px;
}
.lrv-box {
  min-height: 400px;
  height: calc(100vh - 290px);
  overflow-y: auto;
  border-radius: 12px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  padding: 10px 12px;
  font-size: 12px;
}
.lrv-line {
  display: flex;
  gap: 8px;
  padding: 2px 0;
  line-height: 1.4;
}
.lrv-ts {
  opacity: 0.6;
  flex-shrink: 0;
}
.lrv-badge {
  min-width: 56px;
  text-transform: uppercase;
  font-weight: 600;
  flex-shrink: 0;
}
.lrv-lvl--error .lrv-badge {
  color: #dc2626;
}
.lrv-lvl--warning .lrv-badge {
  color: #d97706;
}
.lrv-lvl--info .lrv-badge {
  color: #0284c7;
}
.lrv-msg {
  word-break: break-word;
}
.lrv-empty {
  text-align: center;
  padding: 36px 12px;
  opacity: 0.6;
}
</style>
