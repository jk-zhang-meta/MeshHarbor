<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="cvt-shell" data-testid="connections-virtual-table">
    <div class="cvt-bar">
      <input
        v-model="filter"
        type="search"
        class="cvt-search"
        :placeholder="t('mh.vpn.connections.searchPlaceholder')"
        data-testid="cvt-search"
      />
      <div class="cvt-actions">
        <span class="cvt-count mh-tabular">{{ filtered.length }}</span>
        <v-btn
          size="x-small"
          :variant="paused ? 'tonal' : 'outlined'"
          :color="paused ? 'warning' : undefined"
          @click="paused = !paused"
        >
          {{ paused ? t('mh.vpn.logs.resume') : t('mh.vpn.logs.pause') }}
        </v-btn>
        <v-btn
          size="x-small"
          variant="tonal"
          color="error"
          :disabled="filtered.length === 0"
          data-testid="cvt-close-all"
          @click="emit('closeAll')"
        >
          {{ t('mh.vpn.connections.closeAll') }}
        </v-btn>
      </div>
    </div>

    <div class="cvt-head-row">
      <span>{{ t('mh.vpn.connections.host') }}</span>
      <span>{{ t('mh.vpn.connections.rule') }}</span>
      <span>{{ t('mh.vpn.connections.chains') }}</span>
      <span>{{ t('mh.vpn.connections.process') }}</span>
      <span>{{ t('mh.vpn.connections.traffic') }}</span>
      <span />
    </div>

    <div
      class="cvt-viewport"
      :style="{ height: `${viewportHeight}px` }"
      @scroll.passive="onScroll"
    >
      <div class="cvt-spacer" :style="{ height: `${filtered.length * ROW_HEIGHT}px` }">
        <div class="cvt-window" :style="{ transform: `translate3d(0, ${startIdx * ROW_HEIGHT}px, 0)` }">
          <div
            v-for="row in visibleRows"
            :key="row.id"
            class="cvt-row"
            :style="{ height: `${ROW_HEIGHT}px` }"
            data-testid="cvt-row"
          >
            <span class="cvt-cell mh-mono text-truncate" :title="`${row.host}:${row.dst_port ?? ''}`">
              {{ row.host }}<template v-if="row.dst_port">:{{ row.dst_port }}</template>
            </span>
            <span class="cvt-cell text-truncate" :title="row.rule">{{ row.rule }}</span>
            <span class="cvt-cell text-truncate" :title="row.chains.join(' → ')">
              {{ row.chains.join(' → ') }}
            </span>
            <span class="cvt-cell mh-mono text-truncate">{{ row.process || '—' }}</span>
            <span class="cvt-cell mh-tabular">
              ↓{{ fmt(row.download) }} / ↑{{ fmt(row.upload) }}
            </span>
            <button
              type="button"
              class="cvt-close-btn"
              :aria-label="t('common.close')"
              @click="emit('closeOne', row.id)"
            >
              ×
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type { LocalVpnConnectionRow } from '@/platform'

const ROW_HEIGHT = 38
const OVERSCAN = 5

const props = withDefaults(
  defineProps<{
    connections: LocalVpnConnectionRow[]
    viewportHeight?: number
  }>(),
  { viewportHeight: 360 },
)

const emit = defineEmits<{
  (e: 'closeOne', id: string): void
  (e: 'closeAll'): void
}>()

const { t } = useI18n()
const filter = ref('')
const paused = ref(false)
const scrollTop = ref(0)
const snapshot = shallowRef<LocalVpnConnectionRow[]>(props.connections)

watch(
  () => props.connections,
  (next) => {
    if (!paused.value) snapshot.value = next
  },
  { immediate: true },
)

const filtered = computed(() => {
  const q = filter.value.trim().toLowerCase()
  const list = snapshot.value
  if (!q) return list
  return list.filter(
    (c) =>
      c.host.toLowerCase().includes(q) ||
      (c.process ?? '').toLowerCase().includes(q) ||
      c.rule.toLowerCase().includes(q) ||
      c.chains.some((ch) => ch.toLowerCase().includes(q)),
  )
})

const startIdx = computed(() => Math.max(0, Math.floor(scrollTop.value / ROW_HEIGHT) - OVERSCAN))
const visibleCount = computed(() => Math.ceil(props.viewportHeight / ROW_HEIGHT) + OVERSCAN * 2)
const visibleRows = computed(() =>
  filtered.value.slice(startIdx.value, startIdx.value + visibleCount.value),
)

function onScroll(ev: Event) {
  const el = ev.target as HTMLElement | null
  if (el) scrollTop.value = el.scrollTop
}

function fmt(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0B'
  if (bytes < 1024) return `${bytes}B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}K`
  return `${(bytes / (1024 * 1024)).toFixed(1)}M`
}
</script>

<style scoped>
.cvt-shell {
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.cvt-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.cvt-search {
  height: 30px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  font-size: 12px;
  min-width: 220px;
}
.cvt-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.cvt-count {
  font-size: 12px;
  opacity: 0.7;
}
.cvt-head-row,
.cvt-row {
  display: grid;
  grid-template-columns: 2fr 1.2fr 1.6fr 1fr 1.2fr 28px;
  align-items: center;
  gap: 8px;
  padding: 0 10px;
  font-size: 12px;
  box-sizing: border-box;
}
.cvt-head-row {
  font-weight: 600;
  opacity: 0.72;
  padding-bottom: 4px;
}
.cvt-viewport {
  overflow-y: auto;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 8px;
  contain: strict;
}
.cvt-spacer {
  position: relative;
}
.cvt-window {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
}
.cvt-row {
  border-bottom: 1px solid rgba(var(--v-border-color), 0.1);
}
.cvt-cell {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.cvt-close-btn {
  border: 0;
  background: transparent;
  cursor: pointer;
  color: rgb(var(--v-theme-error));
  font-size: 15px;
}
</style>
