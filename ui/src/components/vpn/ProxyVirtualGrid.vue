<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="pvg-shell" data-testid="proxy-virtual-grid">
    <!-- Toolbar -->
    <div class="pvg-toolbar">
      <div class="pvg-toolbar-left">
        <input
          v-model="search"
          type="search"
          class="pvg-search"
          :placeholder="t('mh.vpn.groups.searchPlaceholder')"
          data-testid="pvg-search-input"
        />
        <div class="pvg-segmented" role="group" :aria-label="t('mh.vpn.groups.sortLabel')">
          <button
            type="button"
            class="pvg-seg-btn"
            :class="{ 'is-active': sortMode === 'default' }"
            data-testid="pvg-sort-default"
            @click="sortMode = 'default'"
          >
            {{ t('mh.vpn.groups.sortDefault') }}
          </button>
          <button
            type="button"
            class="pvg-seg-btn"
            :class="{ 'is-active': sortMode === 'latency' }"
            data-testid="pvg-sort-latency"
            @click="sortMode = 'latency'"
          >
            {{ t('mh.vpn.groups.sortLatency') }}
          </button>
          <button
            type="button"
            class="pvg-seg-btn"
            :class="{ 'is-active': sortMode === 'name' }"
            data-testid="pvg-sort-name"
            @click="sortMode = 'name'"
          >
            {{ t('mh.vpn.groups.sortName') }}
          </button>
        </div>
      </div>
      <div class="pvg-toolbar-right">
        <label class="pvg-toggle-label">
          <input v-model="hideUnavailable" type="checkbox" class="pvg-checkbox" data-testid="pvg-hide-unavailable" />
          <span>{{ t('mh.vpn.groups.hideUnavailable') }}</span>
        </label>
        <button
          v-if="allowProbe && groups.length > 0"
          type="button"
          class="pvg-action-btn pvg-action-btn--primary"
          :disabled="Boolean(probingAll || probingGroup)"
          data-testid="pvg-probe-all-btn"
          @click="emit('probeAll')"
        >
          <svg class="pvg-ico" viewBox="0 0 24 24" aria-hidden="true">
            <path fill="currentColor" d="M11 21h-1l1-7H7.5c-.88 0-.33-.75-.31-.78C8.48 10.94 10.42 7.54 13.01 3h1l-1 7h3.51c.4 0 .62.19.4.66C12.97 17.55 11 21 11 21Z" />
          </svg>
          <span>{{ probingAll ? t('common.loading') : t('mh.vpn.actions.probeAll') }}</span>
        </button>
        <button
          type="button"
          class="pvg-action-btn"
          data-testid="pvg-expand-all-btn"
          @click="toggleExpandAll"
        >
          {{ allExpanded ? t('mh.vpn.groups.collapseAll') : t('mh.vpn.groups.expandAll') }}
        </button>
        <span class="pvg-count-pill mh-tabular" data-testid="pvg-total-nodes">
          {{ groups.length }} {{ isZh ? '组' : 'groups' }} · {{ totalVisibleNodes }} {{ isZh ? '项' : 'items' }}
        </span>
      </div>
    </div>

    <!-- Responsive Virtual Viewport (O(visible) DOM regardless of 1,000+ nodes!) -->
    <div
      ref="viewportRef"
      class="pvg-viewport"
      :style="{ height: `${renderedViewportHeight}px` }"
      data-testid="pvg-viewport"
      @scroll.passive="onScroll"
    >
      <div class="pvg-spacer" :style="{ height: `${totalHeight}px` }">
        <div
          class="pvg-window"
          :style="{ transform: `translate3d(0, ${windowOffsetY}px, 0)` }"
        >
          <template v-for="row in visibleRows" :key="row.key">
            <!-- Group Header Row (48px fixed) -->
            <div
              v-if="row.kind === 'header'"
              class="pvg-group-header"
              :style="{ height: `${HEADER_ROW_HEIGHT}px` }"
              :data-group-name="row.group.name"
              :data-testid="`pvg-group-header-${row.group.name}`"
            >
              <button
                type="button"
                class="pvg-group-toggle"
                :aria-expanded="row.expanded"
                @click="toggleGroup(row.group.name)"
              >
                <span class="pvg-chevron" :class="{ 'is-open': row.expanded }" aria-hidden="true">
                  <svg viewBox="0 0 24 24" width="16" height="16">
                    <path fill="currentColor" d="M8.59 16.58L13.17 12L8.59 7.41L10 6l6 6l-6 6l-1.41-1.42Z" />
                  </svg>
                </span>
                <span class="pvg-group-name">{{ row.group.name }}</span>
                <span class="pvg-group-kind">{{ row.group.type }}</span>
                <span class="pvg-group-now">{{ row.group.now }}</span>
                <span v-if="row.group.exit_region || row.group.exit_ip" class="pvg-exit-pill mh-mono">
                  {{ [row.group.exit_region, row.group.exit_ip].filter(Boolean).join(' · ') }}
                </span>
                <span class="pvg-group-count mh-tabular">{{ row.nodeCount }}</span>
              </button>
              <button
                v-if="allowProbe"
                type="button"
                class="pvg-probe-btn"
                :disabled="probingGroup === row.group.name"
                :title="t('mh.vpn.actions.probeGroup')"
                :data-testid="`pvg-probe-${row.group.name}`"
                @click.stop="emit('probeGroup', row.group.name)"
              >
                <svg class="pvg-ico" viewBox="0 0 24 24" aria-hidden="true">
                  <path fill="currentColor" d="M11 21h-1l1-7H7.5c-.88 0-.33-.75-.31-.78C8.48 10.94 10.42 7.54 13.01 3h1l-1 7h3.51c.4 0 .62.19.4.66C12.97 17.55 11 21 11 21Z" />
                </svg>
              </button>
            </div>

            <!-- Virtualized Node Tile Row (64px fixed, N responsive columns) -->
            <div
              v-else
              class="pvg-node-row"
              :style="{
                height: `${NODE_ROW_HEIGHT}px`,
                gridTemplateColumns: `repeat(${effectiveColumns}, minmax(0, 1fr))`,
              }"
              data-testid="pvg-node-row"
            >
              <button
                v-for="item in row.items"
                :key="item.name"
                type="button"
                class="pvg-tile"
                :class="{
                  'pvg-tile--selected': row.selected === item.name,
                  'pvg-tile--readonly': !row.editable,
                  'pvg-tile--offline': item.alive === false,
                }"
                :disabled="!row.editable"
                :data-node-name="item.name"
                data-testid="pvg-node-tile"
                @click="row.editable && emit('selectNode', row.groupName, item.name)"
              >
                <span class="pvg-tile-top">
                  <span class="pvg-tile-name" :title="item.name">{{ item.name }}</span>
                  <span v-if="row.selected === item.name" class="pvg-tile-check">✓</span>
                </span>
                <span class="pvg-tile-meta">
                  <span class="pvg-tile-proto">
                    {{ item.protocol || item.type || 'Proxy' }}
                    <template v-if="item.region"> · {{ item.region }}</template>
                    <template v-if="item.multiplier"> · {{ item.multiplier }}</template>
                  </span>
                  <span class="pvg-tile-rtt mh-tabular" :class="rttClass(item.delay_ms)">
                    {{ formatDelay(item.delay_ms) }}
                  </span>
                </span>
              </button>
            </div>
          </template>
        </div>
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onActivated, onBeforeUnmount, onDeactivated, onMounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { scheduleAfterPaint } from '@/composables/useKeepAliveState'
import { vpnLatencyTier } from '@/utils/latencyTone'
import type { LocalVpnProxyGroup, LocalVpnProxyNode } from '@/platform'

const HEADER_ROW_HEIGHT = 48
const NODE_ROW_HEIGHT = 64
const OVERSCAN_ROWS = 4
const FALLBACK_VIEWPORT_HEIGHT = 560
const MIN_VIEWPORT_HEIGHT = 420

type VirtualRow =
  | {
      kind: 'header'
      key: string
      top: number
      height: number
      group: LocalVpnProxyGroup
      expanded: boolean
      nodeCount: number
    }
  | {
      kind: 'nodes'
      key: string
      top: number
      height: number
      groupName: string
      selected: string
      editable: boolean
      items: LocalVpnProxyNode[]
    }

interface FilteredGroupEntry {
  group: LocalVpnProxyGroup
  members: LocalVpnProxyNode[]
  editable: boolean
}

const props = withDefaults(
  defineProps<{
    groups: LocalVpnProxyGroup[]
    nodes: Record<string, LocalVpnProxyNode>
    columns?: number
    viewportHeight?: number
    probingGroup?: string | null
    probingAll?: boolean
    initialExpandedAll?: boolean
    allowProbe?: boolean
  }>(),
  {
    columns: undefined,
    viewportHeight: undefined,
    probingGroup: null,
    probingAll: false,
    initialExpandedAll: false,
    allowProbe: true,
  },
)

const emit = defineEmits<{
  (e: 'selectNode', group: string, node: string): void
  (e: 'probeGroup', group: string): void
  (e: 'probeAll'): void
}>()

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))

const search = ref('')
const sortMode = ref<'default' | 'latency' | 'name'>('default')
const hideUnavailable = ref(false)
const scrollTop = ref(0)
const viewportRef = ref<HTMLElement | null>(null)
const measuredHeight = ref(FALLBACK_VIEWPORT_HEIGHT)
const measuredColumns = ref(3)

const effectiveViewportHeight = computed(() => props.viewportHeight ?? measuredHeight.value)
const effectiveColumns = computed(() => Math.max(1, props.columns ?? measuredColumns.value))

let resizeObserver: ResizeObserver | null = null
let resizeAttached = false

function updateViewportMetrics() {
  if (typeof window === 'undefined') return
  const el = viewportRef.value
  if (!el) return
  const rect = el.getBoundingClientRect()
  if (props.viewportHeight == null && window.innerHeight > 0) {
    const avail = Math.floor(window.innerHeight - rect.top - 24)
    if (Number.isFinite(avail) && avail > 0) {
      measuredHeight.value = Math.max(MIN_VIEWPORT_HEIGHT, avail)
    }
  }
  if (props.columns == null && rect.width > 0) {
    const w = rect.width
    measuredColumns.value = w >= 1460 ? 5 : w >= 1100 ? 4 : w >= 720 ? 3 : w >= 440 ? 2 : 1
  }
}

function attachResizeListeners() {
  if (typeof window !== 'undefined' && !resizeAttached) {
    window.addEventListener('resize', updateViewportMetrics, { passive: true })
    resizeAttached = true
  }
  if (typeof ResizeObserver !== 'undefined' && viewportRef.value && !resizeObserver) {
    resizeObserver = new ResizeObserver(() => updateViewportMetrics())
    resizeObserver.observe(viewportRef.value)
  }
}

function detachResizeListeners() {
  if (typeof window !== 'undefined' && resizeAttached) {
    window.removeEventListener('resize', updateViewportMetrics)
    resizeAttached = false
  }
  resizeObserver?.disconnect()
  resizeObserver = null
}

let cancelActivateMeasure: (() => void) | null = null
let isGridActive = true

function cancelPendingActivateMeasure() {
  if (cancelActivateMeasure) {
    cancelActivateMeasure()
    cancelActivateMeasure = null
  }
}

onMounted(() => {
  isGridActive = true
  updateViewportMetrics()
  attachResizeListeners()
})

onActivated(() => {
  isGridActive = true
  cancelPendingActivateMeasure()
  // Retain prior measuredHeight/measuredColumns for Frame 1; re-measure after paint.
  cancelActivateMeasure = scheduleAfterPaint(() => {
    cancelActivateMeasure = null
    if (!isGridActive) return
    attachResizeListeners()
    updateViewportMetrics()
  })
})

onDeactivated(() => {
  isGridActive = false
  cancelPendingActivateMeasure()
  detachResizeListeners()
})

onBeforeUnmount(() => {
  isGridActive = false
  cancelPendingActivateMeasure()
  detachResizeListeners()
})

// shallowRef Set so toggling 1 or all groups triggers ONE O(visible/expanded) geometry recompute,
// never deep-proxying 1,000+ node objects!
const expandedGroups = shallowRef<Set<string>>(new Set())
let knownGroupNames = new Set<string>()

// P2-01: Watch group identities (`props.groups.map(g => g.name)`) so both array replacements
// AND in-place mutations (`push`, `splice`, rename) reconcile expansion state immediately!
watch(
  () => props.groups.map((g) => g.name),
  (groupNames) => {
    const currentNames = new Set(groupNames)
    const prevExp = expandedGroups.value
    const wasAllExpanded =
      knownGroupNames.size > 0 &&
      Array.from(knownGroupNames).every((name) => prevExp.has(name))

    const nextExp = new Set<string>()
    for (const name of prevExp) {
      if (currentNames.has(name)) nextExp.add(name)
    }

    if (knownGroupNames.size === 0 && groupNames.length > 0) {
      if (props.initialExpandedAll) {
        for (const name of groupNames) nextExp.add(name)
      } else {
        nextExp.add(groupNames[0])
      }
    } else if (groupNames.length > 0) {
      for (const name of groupNames) {
        if (!knownGroupNames.has(name) && (props.initialExpandedAll || wasAllExpanded)) {
          nextExp.add(name)
        }
      }
    }

    knownGroupNames = currentNames
    if (
      nextExp.size !== prevExp.size ||
      Array.from(nextExp).some((name) => !prevExp.has(name))
    ) {
      expandedGroups.value = nextExp
    }
  },
  { immediate: true },
)

const flatRows = shallowRef<VirtualRow[]>([])
const totalHeight = ref(0)

const allExpanded = computed(
  () => props.groups.length > 0 && props.groups.every((g) => expandedGroups.value.has(g.name)),
)

function resolveNode(name: string): LocalVpnProxyNode {
  return props.nodes[name] ?? { name, alive: true, delay_ms: null }
}

// Layer 1 (cached independently of expansion state): filter & sort group member lists ONCE per
// data/filter/sort change so Expand-All / Collapse-All never re-filters or re-sorts collapsed groups.
const filteredResult = computed<{ entries: FilteredGroupEntry[]; totalNodes: number }>(() => {
  const q = search.value.trim().toLowerCase()
  const mode = sortMode.value
  const hideDead = hideUnavailable.value
  const entries: FilteredGroupEntry[] = []
  let totalNodes = 0

  for (let gi = 0; gi < props.groups.length; gi++) {
    const group = props.groups[gi]
    const allNames = group.all
    const members: LocalVpnProxyNode[] = []
    for (let ni = 0; ni < allNames.length; ni++) {
      const node = resolveNode(allNames[ni])
      if (hideDead && (node.alive === false || node.delay_ms === 0)) continue
      if (q && !node.name.toLowerCase().includes(q) && !group.name.toLowerCase().includes(q)) {
        continue
      }
      members.push(node)
    }

    if (mode === 'latency') {
      members.sort((a, b) => {
        const da = a.delay_ms && a.delay_ms > 0 ? a.delay_ms : 999_999
        const db = b.delay_ms && b.delay_ms > 0 ? b.delay_ms : 999_999
        return da - db || a.name.localeCompare(b.name)
      })
    } else if (mode === 'name') {
      members.sort((a, b) => a.name.localeCompare(b.name))
    }

    totalNodes += members.length
    entries.push({
      group,
      members,
      editable: group.editable !== false && group.type === 'Selector',
    })
  }

  return { entries, totalNodes }
})

const totalVisibleNodes = computed(() => filteredResult.value.totalNodes)

// Layer 2: pure expansion geometry builder reading already-filtered/sorted member caches.
function rebuildGeometry() {
  const cols = effectiveColumns.value
  const exp = expandedGroups.value
  const entries = filteredResult.value.entries
  const rows: VirtualRow[] = []
  let y = 0

  for (let gi = 0; gi < entries.length; gi++) {
    const { group, members, editable } = entries[gi]
    const isExpanded = exp.has(group.name)
    rows.push({
      kind: 'header',
      key: `h:${group.name}`,
      top: y,
      height: HEADER_ROW_HEIGHT,
      group,
      expanded: isExpanded,
      nodeCount: members.length,
    })
    y += HEADER_ROW_HEIGHT

    if (isExpanded && members.length > 0) {
      for (let i = 0; i < members.length; i += cols) {
        rows.push({
          kind: 'nodes',
          key: `n:${group.name}:${i}`,
          top: y,
          height: NODE_ROW_HEIGHT,
          groupName: group.name,
          selected: group.now,
          editable,
          items: members.slice(i, i + cols),
        })
        y += NODE_ROW_HEIGHT
      }
    }
  }

  flatRows.value = rows
  totalHeight.value = y

  // Clamp tracked & DOM scrollTop after collapse/filter shrinks totalHeight.
  const maxScroll = Math.max(0, y - effectiveViewportHeight.value)
  if (scrollTop.value > maxScroll) {
    scrollTop.value = maxScroll
  }
  if (viewportRef.value && viewportRef.value.scrollTop > maxScroll) {
    viewportRef.value.scrollTop = maxScroll
  }
}

watch([filteredResult, expandedGroups, effectiveColumns, effectiveViewportHeight], rebuildGeometry, {
  immediate: true,
})

const renderedViewportHeight = computed(() => {
  if (props.viewportHeight != null) return props.viewportHeight
  if (totalHeight.value > 0 && totalHeight.value < effectiveViewportHeight.value) {
    return Math.max(120, totalHeight.value + 2)
  }
  return effectiveViewportHeight.value
})

function findFirstVisibleIndex(rows: VirtualRow[], targetY: number): number {
  let lo = 0
  let hi = rows.length - 1
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1
    const r = rows[mid]
    if (r.top + r.height <= targetY) lo = mid + 1
    else hi = mid - 1
  }
  return lo
}

const visibleSlice = computed(() => {
  const rows = flatRows.value
  if (rows.length === 0) return { rows: [] as VirtualRow[], offsetY: 0 }
  const vh = effectiveViewportHeight.value
  const maxScroll = Math.max(0, totalHeight.value - vh)
  const effectiveScroll = Math.min(Math.max(0, scrollTop.value), maxScroll)
  const startRaw = findFirstVisibleIndex(rows, effectiveScroll)
  const start = Math.max(0, startRaw - OVERSCAN_ROWS)
  const bottomY = effectiveScroll + vh
  let end = startRaw
  while (end < rows.length && rows[end].top < bottomY) end++
  end = Math.min(rows.length, end + OVERSCAN_ROWS)
  return {
    rows: rows.slice(start, end),
    offsetY: rows[start]?.top ?? 0,
  }
})

const visibleRows = computed(() => visibleSlice.value.rows)
const windowOffsetY = computed(() => visibleSlice.value.offsetY)

function onScroll(ev: Event) {
  const el = ev.target as HTMLElement | null
  if (el) {
    const maxScroll = Math.max(0, totalHeight.value - effectiveViewportHeight.value)
    scrollTop.value = Math.min(Math.max(0, el.scrollTop), maxScroll)
  }
}

function toggleGroup(name: string) {
  const next = new Set(expandedGroups.value)
  if (next.has(name)) next.delete(name)
  else next.add(name)
  expandedGroups.value = next
}

function toggleExpandAll() {
  if (allExpanded.value) {
    expandedGroups.value = new Set()
  } else {
    expandedGroups.value = new Set(props.groups.map((g) => g.name))
  }
}

function formatDelay(ms?: number | null): string {
  if (ms === null || ms === undefined) return '—'
  if (ms <= 0) return t('mh.vpn.latency.timeout')
  return `${Math.round(ms)} ms`
}

function rttClass(ms?: number | null): string {
  if (ms === null || ms === undefined) return 'pvg-rtt--none'
  const tier = vpnLatencyTier(ms)
  if (tier === 'good') return 'pvg-rtt--good'
  if (tier === 'mid') return 'pvg-rtt--mid'
  if (tier === 'warn') return 'pvg-rtt--warn'
  return 'pvg-rtt--bad'
}

defineExpose({ toggleExpandAll, toggleGroup, allExpanded, flatRows, visibleRows, scrollTop })
</script>

<style scoped>
.pvg-shell {
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.pvg-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.pvg-toolbar-left,
.pvg-toolbar-right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}
.pvg-search {
  height: 32px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  font-size: 13px;
  min-width: 190px;
}
.pvg-segmented {
  display: inline-flex;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 8px;
  overflow: hidden;
}
.pvg-seg-btn {
  padding: 5px 10px;
  font-size: 12px;
  background: transparent;
  color: rgb(var(--v-theme-on-surface));
  border: 0;
  cursor: pointer;
}
.pvg-seg-btn.is-active {
  background: rgba(var(--v-theme-primary), 0.14);
  color: rgb(var(--v-theme-primary));
  font-weight: 600;
}
.pvg-toggle-label {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  font-size: 12px;
  color: rgba(var(--v-theme-on-surface), 0.78);
  cursor: pointer;
  user-select: none;
}
.pvg-checkbox {
  width: 14px;
  height: 14px;
  margin: 0;
  accent-color: rgb(var(--v-theme-primary));
  cursor: pointer;
}
.pvg-ico {
  width: 14px;
  height: 14px;
  flex-shrink: 0;
}
.pvg-action-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 30px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease;
}
.pvg-action-btn:hover:not(:disabled) {
  border-color: rgba(var(--v-theme-primary), 0.5);
  background: rgba(var(--v-theme-primary), 0.06);
}
.pvg-action-btn--primary {
  color: rgb(var(--v-theme-primary));
  border-color: rgba(var(--v-theme-primary), 0.28);
  background: rgba(var(--v-theme-primary), 0.08);
}
.pvg-action-btn:disabled {
  opacity: 0.55;
  cursor: default;
}
.pvg-count-pill {
  font-size: 11px;
  font-weight: 500;
  padding: 3px 9px;
  border-radius: 999px;
  color: rgba(var(--v-theme-on-surface), 0.72);
  background: rgba(var(--v-theme-on-surface), 0.06);
}
.pvg-viewport {
  overflow-y: auto;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 12px;
  background: rgb(var(--v-theme-surface));
  contain: strict;
}
.pvg-spacer {
  position: relative;
  width: 100%;
}
.pvg-window {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  will-change: transform;
}
.pvg-group-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 0 12px;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.12);
  background: rgba(var(--v-theme-on-surface), 0.025);
  box-sizing: border-box;
}
.pvg-group-toggle {
  flex: 1 1 auto;
  min-width: 0;
  display: flex;
  align-items: center;
  gap: 8px;
  background: transparent;
  border: 0;
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  text-align: left;
  padding: 0;
}
.pvg-chevron {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 18px;
  height: 18px;
  flex-shrink: 0;
  color: rgba(var(--v-theme-on-surface), 0.6);
  transition: transform 140ms ease;
}
.pvg-chevron.is-open {
  transform: rotate(90deg);
}
.pvg-group-name {
  font-weight: 600;
  font-size: 13px;
}
.pvg-group-kind {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 6px;
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
}
.pvg-group-now {
  font-size: 12px;
  opacity: 0.78;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.pvg-exit-pill {
  font-size: 11px;
  padding: 1px 6px;
  border-radius: 6px;
  background: rgba(var(--v-theme-success), 0.12);
  color: rgb(var(--v-theme-success));
}
.pvg-group-count {
  margin-left: auto;
  font-size: 11px;
  opacity: 0.65;
}
.pvg-probe-btn {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 28px;
  height: 28px;
  margin-left: 8px;
  border-radius: 6px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: transparent;
  color: rgb(var(--v-theme-primary));
  cursor: pointer;
  transition: border-color 140ms ease, background 140ms ease;
}
.pvg-probe-btn:hover:not(:disabled) {
  border-color: rgba(var(--v-theme-primary), 0.5);
  background: rgba(var(--v-theme-primary), 0.08);
}
.pvg-node-row {
  display: grid;
  gap: 8px;
  padding: 6px 12px;
  box-sizing: border-box;
}
.pvg-tile {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  padding: 7px 10px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  text-align: left;
  contain: layout style paint;
  min-width: 0;
  transition: border-color 140ms ease, background 140ms ease;
}
.pvg-tile:hover:not(:disabled) {
  border-color: rgba(var(--v-theme-primary), 0.45);
  background: rgba(var(--v-theme-primary), 0.04);
}
.pvg-tile--selected {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.08);
}
.pvg-tile--offline {
  opacity: 0.58;
}
.pvg-tile--readonly {
  cursor: default;
}
.pvg-tile-top,
.pvg-tile-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  width: 100%;
  min-width: 0;
}
.pvg-tile-name {
  font-size: 12px;
  font-weight: 500;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.pvg-tile-check {
  color: rgb(var(--v-theme-primary));
  font-weight: 700;
  font-size: 12px;
}
.pvg-tile-proto {
  font-size: 11px;
  opacity: 0.68;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.pvg-tile-rtt {
  font-size: 11px;
  font-weight: 600;
  flex-shrink: 0;
}
.pvg-rtt--good {
  color: rgb(var(--v-theme-success));
}
.pvg-rtt--mid {
  color: var(--mh-primary-ink, rgb(var(--v-theme-info)));
}
.pvg-rtt--warn {
  color: rgb(var(--v-theme-warning));
}
.pvg-rtt--bad {
  color: rgb(var(--v-theme-error));
}
.pvg-rtt--none {
  opacity: 0.55;
}
</style>
