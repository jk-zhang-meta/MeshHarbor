<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div ref="shellEl" class="clash-proxies-shell">
    <!-- 2-Zone Clash Verge Rev × MeshHarbor Proxies Toolbar -->
    <div class="clash-toolbar mb-3">
      <!-- Left Zone: Template Switcher + SHA + Sync -->
      <div class="clash-toolbar-left">
        <v-btn-toggle
          :model-value="normalizedPreset"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="vpn-template-switcher"
          @update:model-value="(val) => val && emit('update:preset', String(val))"
        >
          <v-btn
            v-for="item in templateChoices"
            :key="item.id"
            :value="item.id"
            size="small"
            :data-testid="`vpn-template-btn-${item.id}`"
          >
            {{ item.label }}
          </v-btn>
        </v-btn-toggle>

        <span
          v-if="shortTemplateSha"
          class="clash-sha-pill mh-mono"
          data-testid="vpn-proxies-template-sha"
        >
          #{{ shortTemplateSha }}
        </span>

        <v-btn
          v-if="showSync"
          icon="mdi-sync"
          size="small"
          variant="outlined"
          class="clash-sync-btn"
          :loading="loadingTemplate"
          :title="t('mh.vpn.templates.syncBtn')"
          :aria-label="t('mh.vpn.templates.syncBtn')"
          data-testid="vpn-proxies-sync-template-btn"
          @click="emit('syncTemplate')"
        />
      </div>

      <!-- Right Zone: Compact Search + 3-Way Sort + Display Options + Expand + Test All -->
      <div class="clash-toolbar-right">
        <v-text-field
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="t('mh.vpn.groups.searchPlaceholder')"
          class="clash-search-input"
          data-testid="vpn-proxies-search-input"
        />

        <v-btn-toggle
          v-model="sortMode"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="vpn-proxies-sort-toggle"
        >
          <v-btn value="default" size="small" data-testid="vpn-proxies-sort-default">
            {{ t('mh.vpn.groups.sortDefault') }}
          </v-btn>
          <v-btn value="latency" size="small" data-testid="vpn-proxies-sort-latency">
            {{ t('mh.vpn.groups.sortLatency') }}
          </v-btn>
          <v-btn value="name" size="small" data-testid="vpn-proxies-sort-name">
            {{ t('mh.vpn.groups.sortName') }}
          </v-btn>
        </v-btn-toggle>

        <details class="clash-options-menu" data-testid="vpn-proxies-options-menu">
          <summary class="clash-options-trigger">
            <span class="mdi mdi-tune-variant clash-toolbar-icon" aria-hidden="true" />
            <span>{{ t('mh.vpn.groups.colsLabel') }}</span>
          </summary>
          <div class="clash-options-popover">
            <div class="clash-options-row">
              <v-btn-toggle
                v-model="groupColumns"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented clash-group-layout-toggle"
                :aria-label="t('mh.vpn.groups.groupLayoutLabel')"
                data-testid="vpn-proxies-group-layout-toggle"
              >
                <v-btn
                  value="2"
                  size="small"
                  :title="t('mh.vpn.groups.groupLayoutTwoCol')"
                  :aria-label="t('mh.vpn.groups.groupLayoutTwoCol')"
                  data-testid="vpn-proxies-group-layout-2"
                >
                  <span class="mdi mdi-view-grid-outline clash-toolbar-icon" aria-hidden="true" />
                </v-btn>
                <v-btn
                  value="1"
                  size="small"
                  :title="t('mh.vpn.groups.groupLayoutOneCol')"
                  :aria-label="t('mh.vpn.groups.groupLayoutOneCol')"
                  data-testid="vpn-proxies-group-layout-1"
                >
                  <span class="mdi mdi-view-agenda-outline clash-toolbar-icon" aria-hidden="true" />
                </v-btn>
              </v-btn-toggle>

              <v-btn-toggle
                v-model="columnLayout"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented clash-cols-toggle"
                :aria-label="t('mh.vpn.groups.colsLabel')"
                data-testid="vpn-proxies-columns-toggle"
              >
                <v-btn value="auto" size="small" data-testid="vpn-proxies-cols-auto">
                  {{ t('mh.vpn.groups.colsAuto') }}
                </v-btn>
                <v-btn value="2" size="small" data-testid="vpn-proxies-cols-2">
                  2
                </v-btn>
                <v-btn value="3" size="small" data-testid="vpn-proxies-cols-3">
                  3
                </v-btn>
                <v-btn value="4" size="small" data-testid="vpn-proxies-cols-4">
                  4
                </v-btn>
              </v-btn-toggle>
            </div>
            <div class="clash-options-row">
              <v-btn-toggle
                v-model="cardDensity"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented"
                :aria-label="t('mh.vpn.groups.densityLabel')"
                data-testid="vpn-proxies-density-toggle"
              >
                <v-btn value="basic" size="small" data-testid="vpn-proxies-density-basic">
                  {{ t('mh.vpn.groups.densityBasic') }}
                </v-btn>
                <v-btn value="detail" size="small" data-testid="vpn-proxies-density-detail">
                  {{ t('mh.vpn.groups.densityDetail') }}
                </v-btn>
              </v-btn-toggle>

              <v-btn
                :icon="hideUnavailable ? 'mdi-eye-off-outline' : 'mdi-eye-outline'"
                size="small"
                :variant="hideUnavailable ? 'tonal' : 'outlined'"
                :color="hideUnavailable ? 'primary' : undefined"
                class="clash-icon-toggle-btn"
                :aria-pressed="hideUnavailable"
                :title="t('mh.vpn.groups.hideUnavailable')"
                :aria-label="t('mh.vpn.groups.hideUnavailable')"
                data-testid="vpn-proxies-hide-unavailable-btn"
                @click="hideUnavailable = !hideUnavailable"
              />
            </div>
          </div>
        </details>

        <v-btn
          size="small"
          variant="outlined"
          :prepend-icon="allExpanded ? 'mdi-unfold-less-horizontal' : 'mdi-unfold-more-horizontal'"
          data-testid="vpn-proxies-expand-all-btn"
          @click="toggleExpandAll"
        >
          {{ allExpanded ? t('mh.vpn.groups.collapseAll') : t('mh.vpn.groups.expandAll') }}
        </v-btn>

        <span
          v-if="showProbe"
          class="d-inline-flex"
          :title="probeDisabled && probeHint ? probeHint : undefined"
        >
          <v-btn
            size="small"
            variant="tonal"
            color="primary"
            prepend-icon="mdi-flash"
            :loading="probing"
            :disabled="probeDisabled"
            data-testid="vpn-proxies-test-all-btn"
            @click="emit('probe')"
          >
            {{ t('mh.vpn.actions.probeAll') }}
          </v-btn>
        </span>
      </div>
    </div>

    <v-progress-linear
      v-if="showTemplateLoading"
      indeterminate
      color="primary"
      height="2"
      rounded
      class="mb-3"
    />

    <v-alert
      v-if="!topology?.exits?.length"
      type="info"
      variant="tonal"
      density="compact"
      class="mb-3"
    >
      {{ t('mh.vpn.groups.noExitsHint') }}
    </v-alert>

    <!-- 2-Column Side-by-Side Independent Masonry Policy Groups -->
    <div
      class="clash-group-masonry"
      :class="{ 'clash-group-masonry--single': effectiveGroupColumns === '1' }"
      :data-group-columns="effectiveGroupColumns"
      data-testid="vpn-proxy-group-masonry"
    >
      <div
        v-for="(colGroups, colIdx) in masonryColumns"
        :key="`col-${colIdx}`"
        class="clash-group-col"
        :data-col-index="colIdx"
        data-testid="vpn-proxy-group-col"
      >
        <vpn-proxy-group-card
          v-for="gvm in colGroups"
          :key="gvm.group.name"
          :name="gvm.group.name"
          :kind="gvm.group.kind"
          :kind-label="gvm.kindLabel"
          :editable="gvm.group.editable"
          :manual-only="gvm.group.manualOnly === true"
          :selected="gvm.group.selected"
          :total-option-count="gvm.group.options.length"
          :expanded="gvm.expanded"
          :visible-options="gvm.visibleOptions"
          :located-opt="gvm.locatedOpt"
          :probe-revision="gvm.probeRevision"
          :meta-revision="nodeMetaRevision"
          :chain-text="gvm.chainText"
          :status-dot-class="gvm.statusDotClass"
          :has-latency="gvm.hasLatency"
          :header-testing="gvm.headerTesting"
          :header-latency-text="gvm.headerLatencyText"
          :header-latency-tier-class="gvm.headerLatencyTierClass"
          :count-label="gvm.countLabel"
          :card-density="cardDensity"
          :column-grid-class="columnGridClass"
          :column-layout="columnLayout"
          :hide-unavailable="hideUnavailable"
          :show-probe="showProbe"
          :probe-disabled="probeDisabled"
          :probing="probing"
          :probe-hint="probeHint"
          :probe-card-action-key="probeCardActionKey"
          :labels="groupCardLabels"
          :get-node-meta="nodeMeta"
          :get-node-probe="nodeProbe"
          @toggle="toggleGroup"
          @locate="locateSelectedInGroupByName"
          @probe-group="onProbeGroup"
          @select-node="onSelectGroupByName"
          @probe-node="onProbeNode"
        />
      </div>
    </div>

    <!-- Optional inline Custom Rules block (used inside Router Gateway tab) -->
    <div v-if="showRulesSection" class="clash-inline-rules mt-4">
      <div class="d-flex align-center justify-space-between mb-2">
        <div>
          <div class="text-subtitle-2 font-weight-semibold">
            {{ t('mh.vpn.rules.title') }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{ t('mh.vpn.rules.hint') }}
          </div>
        </div>
        <span class="clash-count-label mh-tabular">
          {{ customRules.length }}
        </span>
      </div>

      <div class="d-flex align-start ga-2 mb-2">
        <v-text-field
          v-model="newRule"
          density="compact"
          variant="outlined"
          :hide-details="!ruleError"
          :error-messages="ruleError || undefined"
          :placeholder="t('mh.vpn.rules.placeholder')"
          class="mh-mono flex-grow-1"
          @update:model-value="ruleError = null"
          @keyup.enter="addRule"
        />
        <v-btn
          color="primary"
          variant="tonal"
          height="40"
          prepend-icon="mdi-plus"
          :disabled="!newRule.trim()"
          @click="addRule"
        >
          {{ t('mh.vpn.rules.add') }}
        </v-btn>
      </div>

      <div v-if="customRules.length" class="d-flex flex-wrap ga-1 mt-2">
        <v-chip
          v-for="(rule, idx) in customRules"
          :key="`${idx}:${rule}`"
          size="small"
          closable
          variant="outlined"
          class="mh-mono"
          @click:close="removeRule(idx)"
        >
          {{ rule }}
        </v-chip>
      </div>
      <div v-else class="text-caption text-medium-emphasis">
        {{ t('mh.vpn.rules.empty') }}
      </div>
    </div>
  </div>
</template>

<script setup lang="ts">
import {
  computed,
  getCurrentInstance,
  nextTick,
  onActivated,
  onDeactivated,
  onUnmounted,
  ref,
  shallowRef,
  watch,
} from 'vue'
import { useI18n } from 'vue-i18n'
import { useDelayedBusy } from '@/composables/useAsyncResource'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_TEMPLATE_PRESET,
  DELAY_TESTING_SENTINEL,
  GROUP_AUTO_SELECT,
  GROUP_FAILOVER,
  GROUP_LOAD_BALANCE,
  GROUP_NODE_SELECT,
  IMPLAUSIBLE_DELAY_MS,
  NONE_TEMPLATE_PRESET,
  buildVisibleTemplateGroups,
  classifyProxyDelay,
  compareProxyDelayValues,
  compareXboardNodeNames,
  formatMultiplierBadge,
  formatProtocolLabel,
  isPresetProxyName,
  normalizeTemplatePreset,
  proxyDelayTier,
  validateVpnCustomRuleLine,
  type CustomRuleValidationErrorCode,
  type ResolvedTemplateGroup,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnTopologyPayload,
} from '@/api/vpn'
import VpnProxyGroupCard, {
  type VpnProxyGroupLabels,
  type VpnProxyNodeProbeState,
  type VpnProxyNodeStaticMeta,
} from '@/views/vpn/VpnProxyGroupCard.vue'

const props = withDefaults(
  defineProps<{
    topology: Pick<VpnTopologyPayload, 'exits' | 'regions'> | null
    preset: string
    templatePayload?: VpnTemplatePayload | null
    templates?: VpnTemplateSummary[]
    groupSelections: Record<string, string>
    customRules?: string[]
    latenciesByName?: Record<string, number | null>
    testingNodes?: Record<string, boolean>
    sortingFrozen?: boolean
    showRulesSection?: boolean
    showProbe?: boolean
    probing?: boolean
    probeDisabled?: boolean
    probeHint?: string | null
    loadingTemplate?: boolean
    templateSha?: string | null
    showSync?: boolean
  }>(),
  {
    templatePayload: null,
    templates: () => [],
    customRules: () => [],
    latenciesByName: () => ({}),
    testingNodes: () => ({}),
    sortingFrozen: false,
    showRulesSection: false,
    showProbe: false,
    probing: false,
    probeDisabled: false,
    probeHint: null,
    loadingTemplate: false,
    templateSha: null,
    showSync: false,
  },
)

const emit = defineEmits<{
  (e: 'update:preset', value: string): void
  (e: 'update:groupSelections', value: Record<string, string>): void
  (e: 'update:customRules', value: string[]): void
  (e: 'probe'): void
  (e: 'probeGroup', groupName: string): void
  (e: 'probeNode', groupName: string, member: string): void
  (e: 'syncTemplate'): void
}>()

const instance = getCurrentInstance()

function onProbeGroup(groupName: string) {
  emit('probeGroup', groupName)
  // Backwards-compatible fallback for parents that only bind `@probe` (e.g. VpnGatewayTab)
  const vnodeProps = instance?.vnode.props
  if (!vnodeProps?.onProbeGroup && vnodeProps?.onProbe) {
    emit('probe')
  }
}

function onProbeNode(groupName: string, member: string) {
  const meta = nodeMeta(member)
  const probe = nodeProbe(member)
  if (meta.isPreset || !props.showProbe || props.probeDisabled || probe.testing) {
    return
  }
  emit('probeNode', groupName, member)
  const vnodeProps = instance?.vnode.props
  if (!vnodeProps?.onProbeNode && vnodeProps?.onProbe) {
    emit('probe')
  }
}

type SortMode = 'default' | 'latency' | 'name'
type ColumnLayout = 'auto' | '2' | '3' | '4'
type GroupColumnLayout = '2' | '1'
type CardDensity = 'basic' | 'detail'

type NodeStaticMeta = VpnProxyNodeStaticMeta
type NodeProbeState = VpnProxyNodeProbeState

interface GroupViewModel {
  readonly group: ResolvedTemplateGroup
  readonly expanded: boolean
  readonly visibleOptions: readonly string[]
  readonly locatedOpt: string | null
  readonly probeRevision: number
  readonly kindLabel: string
  readonly countLabel: string
  readonly chainText: string
  readonly statusDotClass: string
  readonly hasLatency: boolean
  readonly headerTesting: boolean
  readonly headerLatencyText: string
  readonly headerLatencyTierClass: string
}

const DEFAULT_EXPAND_LIMIT = 1
const GROUP_LAYOUT_STORAGE_KEY = 'mh_vpn_proxy_group_layout'

function readStoredGroupColumns(): GroupColumnLayout {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      const saved = window.localStorage.getItem(GROUP_LAYOUT_STORAGE_KEY)
      if (saved === '1' || saved === '2') return saved
    }
  } catch {
    /* ignore storage errors */
  }
  return '2'
}

const { t, locale } = useI18n()
const showTemplateLoading = useDelayedBusy(() => props.loadingTemplate)
const shellEl = shallowRef<HTMLElement | null>(null)
const search = ref('')
const sortMode = ref<SortMode>('default')
const groupColumns = ref<GroupColumnLayout>(readStoredGroupColumns())
watch(groupColumns, (next) => {
  try {
    if (typeof window !== 'undefined' && window.localStorage) {
      window.localStorage.setItem(GROUP_LAYOUT_STORAGE_KEY, next)
    }
  } catch {
    /* ignore storage errors */
  }
})
const columnLayout = ref<ColumnLayout>('auto')
const cardDensity = ref<CardDensity>('detail')
const hideUnavailable = ref(false)
const locatedTarget = shallowRef<{ groupName: string; opt: string } | null>(null)
const newRule = ref('')
const ruleError = ref<string | null>(null)

const isWideViewport = ref(true)
let wideMediaQuery: MediaQueryList | null = null
let wideMediaAttached = false
function onWideViewportChange(e: MediaQueryListEvent) {
  isWideViewport.value = e.matches
}
function attachWideMediaListener() {
  if (!wideMediaQuery) return
  isWideViewport.value = wideMediaQuery.matches
  if (!wideMediaAttached && typeof wideMediaQuery.addEventListener === 'function') {
    wideMediaQuery.addEventListener('change', onWideViewportChange)
    wideMediaAttached = true
  }
}
function detachWideMediaListener() {
  if (wideMediaAttached && wideMediaQuery && typeof wideMediaQuery.removeEventListener === 'function') {
    wideMediaQuery.removeEventListener('change', onWideViewportChange)
  }
  wideMediaAttached = false
}
if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
  wideMediaQuery = window.matchMedia('(min-width: 960px)')
  attachWideMediaListener()
}

const effectiveGroupColumns = computed<GroupColumnLayout>(() =>
  groupColumns.value === '2' && isWideViewport.value ? '2' : '1',
)

let locateHighlightTimer: ReturnType<typeof setTimeout> | null = null

const columnGridClass = computed(() => {
  if (columnLayout.value === '2') return 'clash-node-grid--cols-2'
  if (columnLayout.value === '3') return 'clash-node-grid--cols-3'
  if (columnLayout.value === '4') return 'clash-node-grid--cols-4'
  return ''
})

// Cached localized strings for memoized group cards (avoids repeated i18n lookups per tile)
const testingLabel = computed(() => t('mh.vpn.groups.testingLabel'))
const timeoutLabel = computed(() => t('mh.vpn.groups.timeoutLabel'))
const quotaFullLabel = computed(() => t('mh.vpn.groups.quotaFull'))
const groupCardLabels = computed<VpnProxyGroupLabels>(() => ({
  locateActive: t('mh.vpn.groups.locateActive'),
  probe: t('mh.vpn.actions.probe'),
  manualOnlyHint: t('mh.vpn.groups.manualOnlyHint'),
  testing: testingLabel.value,
  quotaFull: quotaFullLabel.value,
  checkDelay: t('mh.vpn.groups.checkDelay'),
  checkDelayHint: t('mh.vpn.groups.checkDelayHint'),
  allHiddenByFilter: t('mh.vpn.groups.allHiddenByFilter'),
  noNodes: t('mh.vpn.groups.noNodes'),
}))

const probeCardActionKey = computed(
  () => `${props.showProbe ? 1 : 0}|${props.probeDisabled ? 1 : 0}|${props.probeHint ?? ''}|${locale.value}`,
)

// Default expanded: primary selector group only (up to DEFAULT_EXPAND_LIMIT) so initial render stays crisp & fast.
const expandedGroups = shallowRef<Readonly<Record<string, boolean>>>({
  [GROUP_NODE_SELECT]: true,
})
const userToggledGroups = new Set<string>()

const normalizedPreset = computed(() => normalizeTemplatePreset(props.preset))

const templateChoices = computed(() => {
  const list: { id: string; label: string }[] = []
  const seen = new Set<string>()
  const pushChoice = (id: string, label: string) => {
    if (seen.has(id)) return
    seen.add(id)
    list.push({ id, label })
  }
  pushChoice(DEFAULT_TEMPLATE_PRESET, t('mh.vpn.preset.xboard'))
  pushChoice(NONE_TEMPLATE_PRESET, t('mh.vpn.preset.none'))
  for (const tpl of props.templates ?? []) {
    if (!seen.has(tpl.id)) {
      pushChoice(tpl.id, tpl.name || tpl.id)
    }
  }
  return list
})

const shortTemplateSha = computed(() => {
  const raw = (props.templateSha || (normalizedPreset.value !== NONE_TEMPLATE_PRESET ? props.templatePayload?.sha256 : '') || '').trim()
  if (!raw || raw === 'builtin-none') return ''
  return raw.slice(0, 8)
})

const effectiveTemplate = computed<VpnTemplatePayload>(() => {
  if (normalizedPreset.value === NONE_TEMPLATE_PRESET) {
    return BUILTIN_NONE_TEMPLATE
  }
  return props.templatePayload ?? BUILTIN_NONE_TEMPLATE
})

const resolvedGroups = computed(() =>
  buildVisibleTemplateGroups(props.topology, effectiveTemplate.value, props.groupSelections),
)

const filteredGroups = computed(() => {
  const q = (search.value || '').trim().toLowerCase()
  if (!q) return resolvedGroups.value
  return resolvedGroups.value.filter(
    (g) =>
      g.name.toLowerCase().includes(q) ||
      g.selected.toLowerCase().includes(q) ||
      g.options.some((o) => o.toLowerCase().includes(q)),
  )
})

const groupByName = computed(() => {
  const map = new Map<string, ResolvedTemplateGroup>()
  for (const g of resolvedGroups.value) {
    map.set(g.name, g)
  }
  return map
})

function compactProtocolLabel(raw?: string | null): string {
  const s = (raw ?? '').trim().toLowerCase().replace(/-/g, '_')
  if (!s) return ''
  if (s === 'ss2022' || s === 'shadowsocks2022' || s === 'shadowsocks' || s === 'ss') return 'SS'
  if (s === 'vless_reality' || s === 'vless') return 'VLESS'
  if (s === 'hysteria2' || s === 'hy2') return 'HY2'
  if (s === 'wireguard' || s === 'wg') return 'WG'
  if (s === 'mhvf1' || s === 'mhvf') return 'MHVF'
  return formatProtocolLabel(raw)
}

const exitByDisplayName = computed(() => {
  const map = new Map<
    string,
    {
      online: boolean
      name: string
      region: string
      protocol: string
      multiplier: string | null
      hardExhausted: boolean
    }
  >()
  for (const e of props.topology?.exits ?? []) {
    const primaryProto = e.endpoints?.[0]?.protocol ? compactProtocolLabel(e.endpoints[0].protocol) : ''
    const meta = {
      online: e.online,
      name: e.name,
      region: (e.region || '').trim().toUpperCase(),
      protocol: primaryProto,
      multiplier: formatMultiplierBadge(e.traffic_multiplier),
      hardExhausted: e.schedule_hint?.hard_exhausted === true,
    }
    map.set(`📍 ${e.name}`, meta)
    map.set(e.name, meta)
  }
  return map
})

const regionNameSet = computed(
  () => new Set(resolvedGroups.value.filter((g) => g.category === 'region').map((g) => g.name)),
)

function stripPinPrefix(opt: string): string {
  return opt.replace(/^📍\s*/, '').trim()
}

function kindLabel(kind: ResolvedTemplateGroup['kind']): string {
  switch (kind) {
    case 'url_test':
      return 'URLTest'
    case 'fallback':
      return 'Fallback'
    case 'load_balance':
      return 'LoadBalance'
    default:
      return 'Selector'
  }
}

// Collect unique option names ONCE (typically ~30-50 unique nodes across 20+ groups)
const uniqueOptionNames = computed<readonly string[]>(() => {
  const set = new Set<string>()
  for (const g of resolvedGroups.value) {
    if (g.selected) set.add(g.selected)
    for (const opt of g.options) {
      set.add(opt)
    }
  }
  return [...set]
})

// Precomputed O(1) static node metadata Map with object-identity reuse for v-memo
let prevNodeMetaByOpt = new Map<string, NodeStaticMeta>()
let nodeMetaTick = 0
const nodeMetaState = computed<{ map: Map<string, NodeStaticMeta>; rev: number }>(() => {
  const next = new Map<string, NodeStaticMeta>()
  const gMap = groupByName.value
  const rSet = regionNameSet.value
  const eMap = exitByDisplayName.value
  let changed = prevNodeMetaByOpt.size !== uniqueOptionNames.value.length

  for (const opt of uniqueOptionNames.value) {
    const stripped = stripPinPrefix(opt)
    const isGroup = gMap.has(opt)
    const displayName = isGroup ? opt : stripped
    const isPreset = isPresetProxyName(opt)
    const exit = eMap.get(opt)
    const onlineState = exit ? exit.online : null
    const hardExhausted = exit?.hardExhausted === true
    const multiplier = exit?.multiplier ?? null

    let kLabel: string
    const upper = opt.trim().toUpperCase()
    if (upper === 'DIRECT') kLabel = 'Direct'
    else if (upper === 'REJECT' || upper === 'REJECT-DROP') kLabel = 'Reject'
    else if (opt === GROUP_AUTO_SELECT) kLabel = 'URLTest'
    else if (opt === GROUP_FAILOVER) kLabel = 'Fallback'
    else if (opt === GROUP_LOAD_BALANCE) kLabel = 'LoadBalance'
    else if (opt === GROUP_NODE_SELECT) kLabel = 'Selector'
    else {
      const nestedGroup = gMap.get(opt)
      if (nestedGroup) kLabel = kindLabel(nestedGroup.kind)
      else if (rSet.has(opt)) kLabel = 'URLTest'
      else if (exit) kLabel = exit.protocol || 'Proxy'
      else kLabel = 'Selector'
    }

    const prev = prevNodeMetaByOpt.get(opt)
    if (
      prev &&
      prev.stripped === stripped &&
      prev.displayName === displayName &&
      prev.isPreset === isPreset &&
      prev.kindLabel === kLabel &&
      prev.onlineState === onlineState &&
      prev.hardExhausted === hardExhausted &&
      prev.multiplier === multiplier
    ) {
      next.set(opt, prev)
    } else {
      changed = true
      next.set(opt, {
        opt,
        stripped,
        displayName,
        isPreset,
        kindLabel: kLabel,
        onlineState,
        hardExhausted,
        multiplier,
      })
    }
  }
  if (changed) nodeMetaTick += 1
  prevNodeMetaByOpt = next
  return { map: next, rev: nodeMetaTick }
})
const nodeMetaMap = computed(() => nodeMetaState.value.map)
const nodeMetaRevision = computed(() => nodeMetaState.value.rev)

const FALLBACK_NODE_META: NodeStaticMeta = {
  opt: '',
  stripped: '',
  displayName: '',
  isPreset: false,
  kindLabel: 'Selector',
  onlineState: null,
  hardExhausted: false,
  multiplier: null,
}

function nodeMeta(opt: string): NodeStaticMeta {
  return nodeMetaMap.value.get(opt) ?? FALLBACK_NODE_META
}

function rawLatencyValue(
  opt: string,
  stripped: string,
  map: Record<string, number | null> | undefined,
): { present: boolean; value: number | null | undefined } {
  if (!map) return { present: false, value: undefined }
  if (Object.prototype.hasOwnProperty.call(map, opt)) {
    return { present: true, value: map[opt] }
  }
  if (stripped !== opt && Object.prototype.hasOwnProperty.call(map, stripped)) {
    return { present: true, value: map[stripped] }
  }
  return { present: false, value: undefined }
}

// Precomputed O(1) live probe/latency Map with per-node version & object-identity reuse for v-memo!
let prevNodeProbeByOpt = new Map<string, NodeProbeState>()
let probeStateTick = 0

const nodeProbeMap = computed<Map<string, NodeProbeState>>(() => {
  const next = new Map<string, NodeProbeState>()
  const latMap = props.latenciesByName
  const testMap = props.testingNodes
  const mMap = nodeMetaMap.value
  const testingText = testingLabel.value
  const timeoutText = timeoutLabel.value
  const quotaText = quotaFullLabel.value

  for (const opt of uniqueOptionNames.value) {
    const meta = mMap.get(opt) ?? FALLBACK_NODE_META
    const stripped = meta.stripped

    let testing = false
    let rttMs: number | null = null
    let timedOut = false
    let sortRawDelay: number | null | undefined = undefined

    if (!meta.isPreset) {
      const raw = rawLatencyValue(opt, stripped, latMap)
      sortRawDelay = raw.present ? raw.value : undefined
      if (testMap && (testMap[opt] === true || (stripped !== opt && testMap[stripped] === true))) {
        testing = true
      } else if (raw.present && raw.value === DELAY_TESTING_SENTINEL) {
        testing = true
      }
      if (!testing && raw.present) {
        if (
          typeof raw.value === 'number' &&
          Number.isFinite(raw.value) &&
          raw.value > 0 &&
          raw.value <= IMPLAUSIBLE_DELAY_MS
        ) {
          rttMs = raw.value
        } else {
          const state = classifyProxyDelay(raw.value)
          if (state === 'timeout' || state === 'error') {
            timedOut = true
          }
        }
      }
    }

    const tierClass =
      meta.isPreset || testing
        ? 'clash-rtt--none'
        : timedOut
          ? 'clash-rtt--bad'
          : rttMs !== null
            ? `clash-rtt--${proxyDelayTier(rttMs)}`
            : 'clash-rtt--none'

    const latencyText = timedOut
      ? timeoutText
      : rttMs !== null
        ? `${Math.round(rttMs)} ms`
        : '—'

    const unavailable =
      !meta.isPreset && (meta.onlineState === false || meta.hardExhausted || timedOut)

    let dotClass: string
    if (testing) dotClass = 'yacd-dot--testing'
    else if (meta.isPreset) dotClass = 'yacd-dot--preset'
    else if (meta.hardExhausted || meta.onlineState === false || timedOut) dotClass = 'yacd-dot--bad'
    else if (rttMs !== null) dotClass = `yacd-dot--${proxyDelayTier(rttMs)}`
    else dotClass = 'yacd-dot--none'

    let dotTooltip: string
    if (meta.isPreset) dotTooltip = opt
    else if (testing) dotTooltip = `${opt} · ${testingText}`
    else if (meta.hardExhausted) dotTooltip = `${opt} · ${quotaText}`
    else if (rttMs !== null || timedOut) dotTooltip = `${opt} · ${latencyText}`
    else dotTooltip = opt

    const prev = prevNodeProbeByOpt.get(opt)
    if (
      prev &&
      prev.testing === testing &&
      prev.rttMs === rttMs &&
      prev.timedOut === timedOut &&
      prev.tierClass === tierClass &&
      prev.latencyText === latencyText &&
      prev.dotClass === dotClass &&
      prev.dotTooltip === dotTooltip &&
      prev.unavailable === unavailable &&
      prev.sortRawDelay === sortRawDelay
    ) {
      next.set(opt, prev)
    } else {
      probeStateTick += 1
      next.set(opt, {
        ver: probeStateTick,
        testing,
        rttMs,
        timedOut,
        tierClass,
        latencyText,
        dotClass,
        dotTooltip,
        unavailable,
        sortRawDelay,
      })
    }
  }
  prevNodeProbeByOpt = next
  return next
})

const FALLBACK_NODE_PROBE: NodeProbeState = {
  ver: 0,
  testing: false,
  rttMs: null,
  timedOut: false,
  tierClass: 'clash-rtt--none',
  latencyText: '—',
  dotClass: 'yacd-dot--none',
  dotTooltip: '',
  unavailable: false,
  sortRawDelay: undefined,
}

function nodeProbe(opt: string): NodeProbeState {
  return nodeProbeMap.value.get(opt) ?? FALLBACK_NODE_PROBE
}

const committedSortLatencies = shallowRef<Record<string, number | null>>({})

watch(
  [() => props.latenciesByName, () => props.sortingFrozen],
  ([latencies, frozen]) => {
    if (!frozen) {
      committedSortLatencies.value = latencies ? { ...latencies } : {}
    }
  },
  { immediate: true },
)

// Precompute visible & sorted options ONCE per group (0 calls during template render!)
let prevVisibleOptionsByGroup = new Map<string, readonly string[]>()
const visibleOptionsByGroup = computed<Map<string, readonly string[]>>(() => {
  const next = new Map<string, readonly string[]>()
  const filterUnavailable = hideUnavailable.value
  const mode = sortMode.value
  const pMap = filterUnavailable ? nodeProbeMap.value : null
  const sortMap =
    mode === 'latency'
      ? props.sortingFrozen
        ? committedSortLatencies.value
        : props.latenciesByName
      : undefined
  const mMap = mode === 'latency' ? nodeMetaMap.value : null

  for (const g of filteredGroups.value) {
    let opts: readonly string[] = filterUnavailable
      ? g.options.filter((opt) => !(pMap!.get(opt)?.unavailable))
      : g.options

    if (mode === 'latency') {
      opts = [...opts].sort((a, b) => {
        const ma = mMap!.get(a)
        const mb = mMap!.get(b)
        const ra = ma?.isPreset ? undefined : rawLatencyValue(a, ma?.stripped ?? a, sortMap)
        const rb = mb?.isPreset ? undefined : rawLatencyValue(b, mb?.stripped ?? b, sortMap)
        return compareProxyDelayValues(
          ra?.present ? ra.value : undefined,
          rb?.present ? rb.value : undefined,
        )
      })
    } else if (mode === 'name') {
      opts = [...opts].sort((a, b) => compareXboardNodeNames(a, b))
    }

    // Reuse previous array reference when exact items match so group-level v-memo stays clean
    const prev = prevVisibleOptionsByGroup.get(g.name)
    if (
      prev &&
      prev.length === opts.length &&
      prev.every((val, idx) => val === opts[idx])
    ) {
      next.set(g.name, prev)
    } else {
      next.set(g.name, opts)
    }
  }
  prevVisibleOptionsByGroup = next
  return next
})

function resolveSelectionChain(
  group: ResolvedTemplateGroup,
  gMap: Map<string, ResolvedTemplateGroup>,
): string[] {
  const chain: string[] = []
  const visited = new Set<string>([group.name])
  let current = group.selected
  for (let depth = 0; depth < 8 && current; depth += 1) {
    chain.push(current)
    if (visited.has(current)) break
    visited.add(current)
    const nested = gMap.get(current)
    if (!nested || !nested.selected || visited.has(nested.selected)) break
    current = nested.selected
  }
  return chain
}

// Precompute full GroupViewModel per group ONCE (eliminates all header & grid recalculations per render)
const groupViewModels = computed<GroupViewModel[]>(() => {
  const groups = filteredGroups.value
  const expMap = expandedGroups.value
  const visMap = visibleOptionsByGroup.value
  const gMap = groupByName.value
  const mMap = nodeMetaMap.value
  const pMap = nodeProbeMap.value
  const loc = locatedTarget.value
  const filterUnavailable = hideUnavailable.value

  return groups.map((group) => {
    const visibleOptions = visMap.get(group.name) ?? group.options
    const expanded = expMap[group.name] === true
    const locatedOpt = loc && loc.groupName === group.name ? loc.opt : null

    // Per-group probe version hash: ONLY changes when an option IN THIS GROUP changes probe state
    let probeRevision = 0
    for (let i = 0; i < visibleOptions.length; i++) {
      const pv = pMap.get(visibleOptions[i])?.ver ?? 0
      probeRevision = ((probeRevision * 31) + pv) | 0
    }

    const chain = resolveSelectionChain(group, gMap)
    const chainText = chain.length
      ? chain.map((seg) => mMap.get(seg)?.displayName ?? stripPinPrefix(seg)).join(' › ')
      : group.selected

    const direct = group.selected
    const leaf = chain[chain.length - 1]
    const leafMeta = leaf ? mMap.get(leaf) : undefined
    const leafProbe = leaf ? pMap.get(leaf) : undefined
    const directMeta = mMap.get(direct)
    const directProbe = pMap.get(direct)

    let target = leaf || direct
    if (
      leaf &&
      leaf !== direct &&
      !leafMeta?.isPreset &&
      leafProbe &&
      (leafProbe.testing || leafProbe.rttMs !== null || leafProbe.timedOut)
    ) {
      target = leaf
    } else if (
      !directMeta?.isPreset &&
      directProbe &&
      (directProbe.testing || directProbe.rttMs !== null || directProbe.timedOut)
    ) {
      target = direct
    }

    const targetMeta = mMap.get(target) ?? FALLBACK_NODE_META
    const targetProbe = pMap.get(target) ?? FALLBACK_NODE_PROBE
    const hasLatency =
      !targetMeta.isPreset &&
      (targetProbe.testing || targetProbe.rttMs !== null || targetProbe.timedOut)

    let statusDotClass: string
    if (targetProbe.testing) {
      statusDotClass = 'clash-status-dot--testing'
    } else if (targetMeta.hardExhausted || targetMeta.onlineState === false || targetProbe.timedOut) {
      statusDotClass = 'clash-status-dot--bad'
    } else if (targetProbe.rttMs !== null) {
      statusDotClass = `clash-status-dot--${proxyDelayTier(targetProbe.rttMs)}`
    } else {
      const upper = target.trim().toUpperCase()
      statusDotClass =
        upper === 'REJECT' || upper === 'REJECT-DROP'
          ? 'clash-status-dot--bad'
          : 'clash-status-dot--good'
    }

    const countLabel =
      filterUnavailable && visibleOptions.length !== group.options.length
        ? `${visibleOptions.length}/${group.options.length}`
        : String(group.options.length)

    return {
      group,
      expanded,
      visibleOptions,
      locatedOpt,
      probeRevision,
      kindLabel: kindLabel(group.kind),
      countLabel,
      chainText,
      statusDotClass,
      hasLatency,
      headerTesting: targetProbe.testing,
      headerLatencyText: targetProbe.latencyText,
      headerLatencyTierClass: targetProbe.tierClass,
    }
  })
})

const masonryColumns = computed<GroupViewModel[][]>(() => {
  const list = groupViewModels.value
  if (!list.length) return []
  if (effectiveGroupColumns.value === '1' || list.length === 1) {
    return [list]
  }
  const left: GroupViewModel[] = []
  const right: GroupViewModel[] = []
  for (let idx = 0; idx < list.length; idx++) {
    if (idx % 2 === 0) {
      left.push(list[idx])
    } else {
      right.push(list[idx])
    }
  }
  return [left, right]
})

const allExpanded = computed(() => {
  const list = filteredGroups.value
  if (!list.length) return false
  const exp = expandedGroups.value
  return list.every((g) => exp[g.name] === true)
})

function defaultExpandedNames(groups: readonly ResolvedTemplateGroup[]): string[] {
  const names: string[] = []
  if (groups.some((g) => g.name === GROUP_NODE_SELECT) && names.length < DEFAULT_EXPAND_LIMIT) {
    names.push(GROUP_NODE_SELECT)
  }
  for (const g of groups) {
    if (names.length >= DEFAULT_EXPAND_LIMIT) break
    if (names.includes(g.name)) continue
    if (g.category === 'meta' || g.category === 'region') {
      names.push(g.name)
    }
  }
  if (names.length === 0 && groups.length > 0 && groups[0]?.name) {
    names.push(groups[0].name)
  }
  return names
}

watch(
  normalizedPreset,
  () => {
    userToggledGroups.clear()
    const nextMap: Record<string, boolean> = {}
    for (const name of defaultExpandedNames(resolvedGroups.value)) {
      nextMap[name] = true
    }
    if (!Object.keys(nextMap).length) {
      nextMap[GROUP_NODE_SELECT] = true
    }
    expandedGroups.value = nextMap
  },
  { immediate: true },
)

watch(
  resolvedGroups,
  (groups) => {
    const defaults = defaultExpandedNames(groups)
    let changed = false
    const next: Record<string, boolean> = { ...expandedGroups.value }
    for (const name of defaults) {
      if (!userToggledGroups.has(name) && next[name] === undefined) {
        next[name] = true
        changed = true
      }
    }
    if (changed) {
      expandedGroups.value = next
    }
  },
  { immediate: true },
)

function toggleGroup(name: string) {
  userToggledGroups.add(name)
  expandedGroups.value = {
    ...expandedGroups.value,
    [name]: !expandedGroups.value[name],
  }
}

// Single reactive tick toggle for Expand All / Collapse All
function toggleExpandAll() {
  const target = !allExpanded.value
  const next: Record<string, boolean> = { ...expandedGroups.value }
  for (const g of filteredGroups.value) {
    userToggledGroups.add(g.name)
    next[g.name] = target
  }
  expandedGroups.value = next
}

async function locateSelectedInGroupByName(groupName: string) {
  const group = groupByName.value.get(groupName)
  if (!group) return
  // Relax conflicting filters so the active selected node is guaranteed to render and highlight.
  if (hideUnavailable.value && nodeProbe(group.selected).unavailable) {
    hideUnavailable.value = false
  }
  const activeQuery = (search.value || '').trim().toLowerCase()
  if (activeQuery && !group.selected.toLowerCase().includes(activeQuery)) {
    search.value = ''
  }
  userToggledGroups.add(group.name)
  if (expandedGroups.value[group.name] !== true) {
    expandedGroups.value = {
      ...expandedGroups.value,
      [group.name]: true,
    }
  }
  await nextTick()
  const target = { groupName: group.name, opt: group.selected }
  locatedTarget.value = target
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
  }
  locateHighlightTimer = setTimeout(() => {
    if (
      locatedTarget.value?.groupName === target.groupName &&
      locatedTarget.value?.opt === target.opt
    ) {
      locatedTarget.value = null
    }
    locateHighlightTimer = null
  }, 1400)

  const root = shellEl.value
  if (root) {
    const groupEls = root.querySelectorAll<HTMLElement>('.clash-group-card')
    for (const gEl of groupEls) {
      if (gEl.dataset.groupName !== target.groupName) continue
      const cardEls = gEl.querySelectorAll<HTMLElement>('[data-testid="vpn-proxy-node-card"]')
      for (const nEl of cardEls) {
        if (nEl.dataset.nodeName === target.opt) {
          if (typeof nEl.scrollIntoView === 'function') {
            nEl.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' })
          }
          break
        }
      }
      break
    }
  }
}

onDeactivated(() => {
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
    locateHighlightTimer = null
  }
  detachWideMediaListener()
})

onActivated(() => {
  attachWideMediaListener()
})

onUnmounted(() => {
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
    locateHighlightTimer = null
  }
  detachWideMediaListener()
})

function onSelectGroupByName(groupName: string, editable: boolean, member: string) {
  if (!editable) return
  emit('update:groupSelections', {
    ...props.groupSelections,
    [groupName]: member,
  })
}

function formatRuleValidationError(code: CustomRuleValidationErrorCode, detail?: string): string {
  switch (code) {
    case 'unsupportedType':
      return t('mh.vpn.rules.validation.unsupportedType', { type: detail ?? '' })
    case 'invalidCidr':
      return t('mh.vpn.rules.validation.invalidCidr', { cidr: detail ?? '' })
    case 'invalidCidr6':
      return t('mh.vpn.rules.validation.invalidCidr6', { cidr: detail ?? '' })
    case 'invalidRegex':
      return t('mh.vpn.rules.validation.invalidRegex', { pattern: detail ?? '' })
    case 'tooLong':
      return t('mh.vpn.rules.validation.tooLong', { max: detail ?? '256' })
    case 'tooMany':
      return t('mh.vpn.rules.validation.tooMany', { max: detail ?? '512' })
    case 'controlChars':
      return t('mh.vpn.rules.validation.controlChars')
    default:
      return t('mh.vpn.rules.validation.format')
  }
}

function addRule() {
  const res = validateVpnCustomRuleLine(newRule.value, props.customRules.length)
  if (!res.ok) {
    ruleError.value = formatRuleValidationError(res.code, res.detail)
    return
  }
  ruleError.value = null
  if (!props.customRules.includes(res.normalized)) {
    emit('update:customRules', [...props.customRules, res.normalized])
  }
  newRule.value = ''
}

function removeRule(idx: number) {
  const next = props.customRules.filter((_, i) => i !== idx)
  emit('update:customRules', next)
}
</script>

<style scoped>
.clash-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
}

.clash-toolbar-left,
.clash-toolbar-right {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.clash-search-input {
  width: 220px;
  max-width: 100%;
}

.clash-sha-pill {
  display: inline-flex;
  align-items: center;
  height: 28px;
  padding: 0 9px;
  border-radius: 7px;
  font-size: 0.74rem;
  font-weight: 500;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.clash-sync-btn,
.clash-icon-toggle-btn {
  width: 32px !important;
  height: 32px !important;
  border-radius: 8px !important;
}

.clash-cols-toggle :deep(.v-btn),
.clash-group-layout-toggle :deep(.v-btn) {
  min-width: 32px !important;
  padding-inline: 8px !important;
}

.clash-toolbar-icon {
  font-size: 15px;
  line-height: 1;
}

.clash-options-menu {
  position: relative;
}

.clash-options-trigger {
  list-style: none;
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 32px;
  padding: 0 10px;
  border-radius: 8px;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  font-size: 0.78rem;
  font-weight: 500;
  cursor: pointer;
  user-select: none;
}

.clash-options-trigger::-webkit-details-marker {
  display: none;
}

.clash-options-popover {
  position: absolute;
  top: calc(100% + 6px);
  right: 0;
  z-index: 30;
  min-width: 260px;
  padding: 12px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
  box-shadow: 0 12px 28px rgba(0, 0, 0, 0.14);
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.clash-options-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.clash-group-masonry {
  display: flex;
  align-items: flex-start;
  gap: 12px;
}

.clash-group-masonry--single {
  flex-direction: column;
}

.clash-group-col {
  flex: 1 1 0;
  min-width: 0;
  width: 100%;
  display: flex;
  flex-direction: column;
  gap: 12px;
}

@media (max-width: 959.98px) {
  .clash-group-masonry {
    flex-direction: column;
  }

  .clash-group-layout-toggle {
    display: none;
  }
}

.clash-count-label {
  font-size: 0.7rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), 0.48);
  flex-shrink: 0;
}

.clash-inline-rules {
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
}

.min-width-0 {
  min-width: 0;
}

@media (max-width: 599.98px) {
  .clash-search-input {
    width: 100%;
  }
}
</style>
