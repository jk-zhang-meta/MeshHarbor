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
        <v-btn
          size="x-small"
          :variant="paused ? 'tonal' : 'outlined'"
          :color="paused ? 'warning' : undefined"
          @click="paused = !paused"
        >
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
  gap: 10px;
}
.lrv-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.lrv-levels {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  background: var(--mh-seg-track);
  border: 1px solid var(--mh-hairline-subtle);
  border-radius: 9px;
  padding: 2px;
  gap: 2px;
}
.lrv-controls {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.lrv-lvl-btn {
  height: 26px;
  padding: 0 9px;
  font-size: 11px;
  font-weight: 500;
  border-radius: 7px;
  border: 0;
  background: transparent;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  cursor: pointer;
  transition: background-color 140ms ease, color 140ms ease, box-shadow 140ms ease;
}
.lrv-lvl-btn:not(.is-active):hover {
  color: rgb(var(--v-theme-on-surface));
  background: rgba(var(--v-theme-on-surface), 0.05);
}
.lrv-lvl-btn.is-active {
  background: var(--mh-seg-thumb);
  color: var(--mh-seg-thumb-ink);
  box-shadow: var(--mh-seg-thumb-shadow);
  font-weight: 600;
}
.lrv-search {
  height: 30px;
  padding: 0 10px;
  border-radius: 9px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface);
  color: rgb(var(--v-theme-on-surface));
  font-size: 12px;
  min-width: 196px;
  outline: none;
  box-shadow: inset 0 0.5px 1px rgba(0, 0, 0, 0.04);
  transition: border-color 140ms ease, box-shadow 140ms ease;
}
.lrv-search::placeholder {
  color: rgba(var(--v-theme-on-surface), 0.46);
}
.lrv-search:hover:not(:focus) {
  border-color: var(--mh-border-hover);
}
.lrv-search:focus {
  border-color: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.16);
}
.lrv-box {
  min-height: 400px;
  height: calc(100vh - 290px);
  overflow-y: auto;
  border-radius: 14px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  padding: 10px 12px;
  font-size: 12px;
}
.lrv-line {
  display: flex;
  align-items: baseline;
  gap: 8px;
  padding: 3px 6px;
  border-radius: 6px;
  line-height: 1.45;
  border-bottom: 1px solid var(--mh-hairline-subtle);
}
.lrv-line:last-child {
  border-bottom: 0;
}
.lrv-line:hover {
  background: var(--mh-surface-subtle);
}
.lrv-ts {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  flex-shrink: 0;
}
.lrv-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 58px;
  padding: 0 6px;
  border-radius: 999px;
  font-size: 10.5px;
  text-transform: uppercase;
  font-weight: 600;
  flex-shrink: 0;
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.lrv-lvl--error .lrv-badge {
  background: var(--mh-tonal-error-bg);
  color: var(--mh-error-ink);
}
.lrv-lvl--warning .lrv-badge {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}
.lrv-lvl--info .lrv-badge {
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}
.lrv-msg {
  word-break: break-word;
}
.lrv-empty {
  text-align: center;
  padding: 36px 12px;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
</style>
