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
        <span class="cvt-count mh-tabular">
          {{ filtered.length }} {{ isZh ? '条连接' : 'connections' }}
        </span>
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

    <div class="cvt-card">
      <div class="cvt-head-row">
        <span>{{ t('mh.vpn.connections.host') }}</span>
        <span>{{ t('mh.vpn.connections.rule') }}</span>
        <span>{{ t('mh.vpn.connections.chains') }}</span>
        <span>{{ t('mh.vpn.connections.process') }}</span>
        <span>{{ t('mh.vpn.connections.traffic') }}</span>
        <span />
      </div>

      <div
        ref="viewportRef"
        class="cvt-viewport"
        :style="{ height: `${renderedViewportHeight}px` }"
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
  </div>
</template>

<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { scheduleAfterPaint } from '@/composables/useKeepAliveState'
import type { LocalVpnConnectionRow } from '@/platform'

const ROW_HEIGHT = 38
const OVERSCAN = 5
const FALLBACK_VIEWPORT_HEIGHT = 500
const MIN_VIEWPORT_HEIGHT = 380

const props = withDefaults(
  defineProps<{
    connections: LocalVpnConnectionRow[]
    viewportHeight?: number
  }>(),
  { viewportHeight: undefined },
)

const emit = defineEmits<{
  (e: 'closeOne', id: string): void
  (e: 'closeAll'): void
}>()

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const filter = ref('')
const paused = ref(false)
const scrollTop = ref(0)
const viewportRef = ref<HTMLElement | null>(null)
const measuredHeight = ref(FALLBACK_VIEWPORT_HEIGHT)
const effectiveViewportHeight = computed(() => props.viewportHeight ?? measuredHeight.value)
const snapshot = shallowRef<LocalVpnConnectionRow[]>(props.connections)

function updateHeight() {
  if (typeof window === 'undefined' || props.viewportHeight != null) return
  const el = viewportRef.value
  if (!el || window.innerHeight <= 0) return
  const avail = Math.floor(window.innerHeight - el.getBoundingClientRect().top - 24)
  if (Number.isFinite(avail) && avail > 0) {
    measuredHeight.value = Math.max(MIN_VIEWPORT_HEIGHT, avail)
  }
}

let resizeAttached = false

function attachResizeListener() {
  if (typeof window !== 'undefined' && !resizeAttached) {
    window.addEventListener('resize', updateHeight, { passive: true })
    resizeAttached = true
  }
}

function detachResizeListener() {
  if (typeof window !== 'undefined' && resizeAttached) {
    window.removeEventListener('resize', updateHeight)
    resizeAttached = false
  }
}

let cancelActivateMeasure: (() => void) | null = null
let isTableActive = true

function cancelPendingActivateMeasure() {
  if (cancelActivateMeasure) {
    cancelActivateMeasure()
    cancelActivateMeasure = null
  }
}

onMounted(() => {
  isTableActive = true
  updateHeight()
  attachResizeListener()
})

onActivated(() => {
  isTableActive = true
  cancelPendingActivateMeasure()
  // Retain prior measuredHeight for Frame 1; re-measure after paint.
  cancelActivateMeasure = scheduleAfterPaint(() => {
    cancelActivateMeasure = null
    if (!isTableActive) return
    attachResizeListener()
    updateHeight()
  })
})

onDeactivated(() => {
  isTableActive = false
  cancelPendingActivateMeasure()
  detachResizeListener()
})

onBeforeUnmount(() => {
  isTableActive = false
  cancelPendingActivateMeasure()
  detachResizeListener()
})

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

const renderedViewportHeight = computed(() => {
  if (props.viewportHeight != null) return props.viewportHeight
  const contentH = filtered.value.length * ROW_HEIGHT
  if (contentH > 0 && contentH < effectiveViewportHeight.value) {
    return Math.max(120, contentH)
  }
  return effectiveViewportHeight.value
})

const startIdx = computed(() => Math.max(0, Math.floor(scrollTop.value / ROW_HEIGHT) - OVERSCAN))
const visibleCount = computed(() => Math.ceil(effectiveViewportHeight.value / ROW_HEIGHT) + OVERSCAN * 2)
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
  gap: 10px;
}
.cvt-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.cvt-search {
  height: 32px;
  padding: 0 11px;
  border-radius: 9px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface);
  color: rgb(var(--v-theme-on-surface));
  font-size: 12.5px;
  min-width: 224px;
  outline: none;
  box-shadow: inset 0 0.5px 1px rgba(0, 0, 0, 0.04);
  transition: border-color 140ms ease, box-shadow 140ms ease;
}
.cvt-search::placeholder {
  color: rgba(var(--v-theme-on-surface), 0.46);
}
.cvt-search:hover:not(:focus) {
  border-color: var(--mh-border-hover);
}
.cvt-search:focus {
  border-color: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.16);
}
.cvt-actions {
  display: flex;
  align-items: center;
  gap: 8px;
}
.cvt-count {
  font-size: 11px;
  font-weight: 600;
  padding: 3px 9px;
  border-radius: 999px;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
}
.cvt-card {
  border: 1px solid var(--mh-border-strong);
  border-radius: 14px;
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
.cvt-head-row,
.cvt-row {
  display: grid;
  grid-template-columns: 2fr 1.2fr 1.6fr 1fr 1.2fr 28px;
  align-items: center;
  gap: 8px;
  padding: 0 12px;
  font-size: 12px;
  box-sizing: border-box;
}
.cvt-head-row {
  height: 36px;
  font-size: 11.5px;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  background: var(--mh-surface-subtle);
  border-bottom: 1px solid var(--mh-hairline);
}
.cvt-viewport {
  overflow-y: auto;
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
  border-bottom: 1px solid var(--mh-hairline-subtle);
  transition: background-color 110ms ease;
}
.cvt-row:hover {
  background: var(--mh-surface-hover);
}
.cvt-cell {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.cvt-close-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 22px;
  height: 22px;
  border-radius: 6px;
  border: 0;
  background: transparent;
  cursor: pointer;
  color: var(--mh-error-ink);
  font-size: 15px;
  line-height: 1;
  transition: background-color 120ms ease;
}
.cvt-close-btn:hover {
  background: var(--mh-tonal-error-bg);
}
</style>
