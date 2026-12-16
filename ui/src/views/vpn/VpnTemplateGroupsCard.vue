<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="clash-proxies-shell">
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

        <v-tooltip
          v-if="showSync"
          :text="t('mh.vpn.templates.syncBtn')"
          location="bottom"
        >
          <template #activator="{ props: tooltipProps }">
            <v-btn
              v-bind="tooltipProps"
              icon="mdi-sync"
              size="small"
              variant="outlined"
              class="clash-sync-btn"
              :loading="loadingTemplate"
              :aria-label="t('mh.vpn.templates.syncBtn')"
              data-testid="vpn-proxies-sync-template-btn"
              @click="emit('syncTemplate')"
            />
          </template>
        </v-tooltip>
      </div>

      <!-- Right Zone: Compact Search + 3-Way Sort + Columns + Density + Hide Unavailable + Expand + Test All -->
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

        <v-tooltip :text="t('mh.vpn.groups.hideUnavailable')" location="bottom">
          <template #activator="{ props: tooltipProps }">
            <v-btn
              v-bind="tooltipProps"
              :icon="hideUnavailable ? 'mdi-eye-off-outline' : 'mdi-eye-outline'"
              size="small"
              :variant="hideUnavailable ? 'tonal' : 'outlined'"
              :color="hideUnavailable ? 'primary' : undefined"
              class="clash-icon-toggle-btn"
              :aria-pressed="hideUnavailable"
              :aria-label="t('mh.vpn.groups.hideUnavailable')"
              data-testid="vpn-proxies-hide-unavailable-btn"
              @click="hideUnavailable = !hideUnavailable"
            />
          </template>
        </v-tooltip>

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
      v-if="loadingTemplate"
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

    <!-- Collapsible Policy Group Stack (Clash Verge Rev) -->
    <div class="clash-group-stack">
      <div
        v-for="group in filteredGroups"
        :key="group.name"
        class="clash-group-card"
        :class="{ 'clash-group-card--open': isGroupExpanded(group.name) }"
        :data-testid="`vpn-proxy-group-${group.name}`"
      >
        <!-- Group Header -->
        <div
          role="button"
          tabindex="0"
          class="clash-group-header"
          :aria-expanded="isGroupExpanded(group.name)"
          @click="toggleGroup(group.name)"
          @keydown.enter.prevent="toggleGroup(group.name)"
          @keydown.space.prevent="toggleGroup(group.name)"
        >
          <div class="d-flex align-center ga-2 min-width-0">
            <v-icon size="18" class="clash-group-chevron text-medium-emphasis">
              {{ isGroupExpanded(group.name) ? 'mdi-chevron-down' : 'mdi-chevron-right' }}
            </v-icon>
            <span class="clash-group-title text-truncate" :title="group.name">
              {{ group.name }}
            </span>
            <span class="clash-kind-pill" :class="`clash-kind-pill--${group.kind}`">
              {{ kindLabel(group.kind) }}
            </span>
            <span
              v-if="group.manualOnly"
              class="clash-lock-pill"
              :title="t('mh.vpn.groups.manualOnlyHint')"
            >
              <v-icon size="12">mdi-lock-outline</v-icon>
            </span>
            <span class="clash-count-label mh-tabular">
              {{
                hideUnavailable && visibleOptionsFor(group).length !== group.options.length
                  ? `${visibleOptionsFor(group).length}/${group.options.length}`
                  : group.options.length
              }}
            </span>
          </div>

          <div class="d-flex align-center ga-1 flex-shrink-0">
            <span class="clash-selected-pill text-truncate" :title="group.selected">
              {{ group.selected }}
            </span>
            <span
              v-if="
                !isPresetOption(group.selected) &&
                (isOptionTesting(group.selected) ||
                  latencyForOption(group.selected) !== null ||
                  isOptionTimedOut(group.selected))
              "
              class="clash-latency-pill mh-tabular"
              :class="optionLatencyTierClass(group.selected)"
            >
              <v-progress-circular
                v-if="isOptionTesting(group.selected)"
                indeterminate
                :size="12"
                :width="2"
                color="primary"
              />
              <template v-else>
                {{ formatOptionLatency(group.selected) }}
              </template>
            </span>
            <v-btn
              icon="mdi-crosshairs-gps"
              size="x-small"
              variant="text"
              :title="t('mh.vpn.groups.locateActive')"
              :aria-label="t('mh.vpn.groups.locateActive')"
              :data-testid="`vpn-group-locate-${group.name}`"
              @click.stop="locateSelectedInGroup(group)"
            />
            <v-btn
              v-if="showProbe"
              icon="mdi-flash"
              size="x-small"
              variant="text"
              color="primary"
              :disabled="probeDisabled || probing"
              :title="probeDisabled && probeHint ? probeHint : t('mh.vpn.actions.probe')"
              :data-testid="`vpn-group-probe-${group.name}`"
              @click.stop="onProbeGroup(group.name)"
            />
          </div>
        </div>

        <!-- Collapsed Yacd-meta Colored Latency Dot Preview Strip -->
        <div
          v-if="!isGroupExpanded(group.name) && visibleOptionsFor(group).length"
          class="yacd-dot-strip"
          data-testid="vpn-group-dot-strip"
          @click="toggleGroup(group.name)"
        >
          <button
            v-for="opt in visibleOptionsFor(group)"
            :key="`dot:${group.name}:${opt}`"
            type="button"
            class="yacd-dot"
            :class="[
              optionDotClass(opt),
              { 'yacd-dot--selected': group.selected === opt },
            ]"
            :title="optionDotTooltip(opt)"
            :aria-label="optionDotTooltip(opt)"
            :data-node-name="opt"
            data-testid="vpn-group-dot"
            @click.stop="group.editable ? onSelectGroup(group, opt) : toggleGroup(group.name)"
          />
        </div>

        <!-- Expanded Clickable Dense Yacd-meta Node Card Grid -->
        <div v-if="isGroupExpanded(group.name)" class="clash-group-body">
          <div
            v-if="visibleOptionsFor(group).length"
            class="clash-node-grid"
            :class="columnGridClass"
            :data-columns="columnLayout"
            data-testid="vpn-proxy-group-grid"
          >
            <div
              v-for="opt in visibleOptionsFor(group)"
              :key="opt"
              :ref="(el) => setNodeCardRef(group.name, opt, el)"
              :role="group.editable ? 'button' : undefined"
              :tabindex="group.editable ? 0 : undefined"
              class="clash-node-card"
              :class="{
                'clash-node-card--selected': group.selected === opt,
                'clash-node-card--readonly': !group.editable,
                'clash-node-card--exhausted': exitHardExhausted(opt),
                'clash-node-card--basic': cardDensity === 'basic',
                'clash-node-card--located': locatedNodeKey === nodeRefKey(group.name, opt),
              }"
              :aria-disabled="!group.editable || undefined"
              :aria-pressed="group.editable ? group.selected === opt : undefined"
              :data-node-name="opt"
              data-testid="vpn-proxy-node-card"
              @click="onSelectGroup(group, opt)"
              @keydown.enter.prevent="onSelectGroup(group, opt)"
              @keydown.space.prevent="onSelectGroup(group, opt)"
            >
              <div class="clash-node-card-top">
                <div class="d-flex align-center ga-2 min-width-0">
                  <span
                    v-if="cardDensity === 'basic' && exitOnlineState(opt) !== null"
                    class="mh-presence__dot clash-node-dot"
                    :class="
                      exitHardExhausted(opt)
                        ? 'clash-node-dot--exhausted'
                        : exitOnlineState(opt)
                          ? 'mh-presence--online'
                          : 'mh-presence--offline'
                    "
                    aria-hidden="true"
                  />
                  <span class="clash-node-name text-truncate" :title="opt">
                    {{ opt }}
                  </span>
                </div>
                <div class="d-flex align-center ga-2 flex-shrink-0">
                  <button
                    v-if="cardDensity === 'basic' && !isPresetOption(opt)"
                    type="button"
                    class="clash-node-rtt clash-node-rtt-btn mh-tabular"
                    :class="[
                      optionLatencyTierClass(opt),
                      {
                        'clash-node-rtt-btn--clickable': showProbe && !probeDisabled && !isOptionTesting(opt),
                        'clash-node-rtt-btn--untested':
                          !isOptionTesting(opt) && latencyForOption(opt) === null && !isOptionTimedOut(opt),
                        'clash-node-rtt-btn--testing': isOptionTesting(opt),
                      },
                    ]"
                    :disabled="!showProbe || probeDisabled || isOptionTesting(opt)"
                    :title="showProbe ? (probeDisabled && probeHint ? probeHint : t('mh.vpn.groups.checkDelayHint')) : undefined"
                    :aria-label="`${opt}: ${isOptionTesting(opt) ? t('mh.vpn.groups.testingLabel') : formatOptionLatency(opt)}`"
                    data-testid="vpn-node-rtt-btn"
                    @click.stop="onProbeNode(group.name, opt)"
                    @keydown.stop
                  >
                    <v-progress-circular
                      v-if="isOptionTesting(opt)"
                      indeterminate
                      :size="12"
                      :width="2"
                      color="primary"
                      data-testid="vpn-node-rtt-spinner"
                    />
                    <template v-else-if="latencyForOption(opt) !== null || isOptionTimedOut(opt)">
                      {{ formatOptionLatency(opt) }}
                    </template>
                    <template v-else>
                      <span class="clash-rtt-dash">—</span>
                      <span v-if="showProbe && !probeDisabled" class="clash-rtt-check-label">
                        {{ t('mh.vpn.groups.checkDelay') }}
                      </span>
                    </template>
                  </button>
                  <v-icon
                    v-if="group.selected === opt"
                    size="15"
                    color="primary"
                    class="flex-shrink-0"
                  >
                    mdi-check-circle
                  </v-icon>
                </div>
              </div>
              <div
                v-if="cardDensity === 'detail'"
                class="clash-node-card-meta"
                data-testid="vpn-node-submeta"
              >
                <span class="clash-node-kind text-truncate">
                  <span
                    v-if="exitOnlineState(opt) !== null"
                    class="mh-presence__dot clash-node-dot"
                    :class="
                      exitHardExhausted(opt)
                        ? 'clash-node-dot--exhausted'
                        : exitOnlineState(opt)
                          ? 'mh-presence--online'
                          : 'mh-presence--offline'
                    "
                    aria-hidden="true"
                  />
                  <span
                    v-if="exitHardExhausted(opt)"
                    class="clash-quota-full-label text-truncate"
                    data-testid="vpn-exit-quota-full"
                  >
                    {{ t('mh.vpn.groups.quotaFull') }}
                  </span>
                  <span v-else class="text-truncate">{{ optionKindLabel(opt) }}</span>
                  <span
                    v-if="!exitHardExhausted(opt) && exitMultiplierBadge(opt)"
                    class="clash-node-multiplier mh-mono mh-tabular"
                    data-testid="vpn-node-multiplier"
                  >
                    {{ exitMultiplierBadge(opt) }}
                  </span>
                </span>
                <button
                  v-if="!isPresetOption(opt)"
                  type="button"
                  class="clash-node-rtt clash-node-rtt-btn mh-tabular flex-shrink-0"
                  :class="[
                    optionLatencyTierClass(opt),
                    {
                      'clash-node-rtt-btn--clickable': showProbe && !probeDisabled && !isOptionTesting(opt),
                      'clash-node-rtt-btn--untested':
                        !isOptionTesting(opt) && latencyForOption(opt) === null && !isOptionTimedOut(opt),
                      'clash-node-rtt-btn--testing': isOptionTesting(opt),
                    },
                  ]"
                  :disabled="!showProbe || probeDisabled || isOptionTesting(opt)"
                  :title="showProbe ? (probeDisabled && probeHint ? probeHint : t('mh.vpn.groups.checkDelayHint')) : undefined"
                  :aria-label="`${opt}: ${isOptionTesting(opt) ? t('mh.vpn.groups.testingLabel') : formatOptionLatency(opt)}`"
                  data-testid="vpn-node-rtt-btn"
                  @click.stop="onProbeNode(group.name, opt)"
                  @keydown.stop
                >
                  <v-progress-circular
                    v-if="isOptionTesting(opt)"
                    indeterminate
                    :size="12"
                    :width="2"
                    color="primary"
                    data-testid="vpn-node-rtt-spinner"
                  />
                  <template v-else-if="latencyForOption(opt) !== null || isOptionTimedOut(opt)">
                    {{ formatOptionLatency(opt) }}
                  </template>
                  <template v-else>
                    <span class="clash-rtt-dash">—</span>
                    <span v-if="showProbe && !probeDisabled" class="clash-rtt-check-label">
                      {{ t('mh.vpn.groups.checkDelay') }}
                    </span>
                  </template>
                </button>
              </div>
            </div>
          </div>
          <div v-else class="text-caption text-medium-emphasis pa-2">
            {{
              hideUnavailable && group.options.length > 0
                ? t('mh.vpn.groups.allHiddenByFilter')
                : t('mh.vpn.groups.noNodes')
            }}
          </div>
        </div>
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
  onUnmounted,
  ref,
  watch,
  type ComponentPublicInstance,
} from 'vue'
import { useI18n } from 'vue-i18n'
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
  if (isPresetOption(member) || !props.showProbe || props.probeDisabled || isOptionTesting(member)) {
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
type CardDensity = 'basic' | 'detail'

const { t } = useI18n()
const search = ref('')
const sortMode = ref<SortMode>('default')
const columnLayout = ref<ColumnLayout>('auto')
const cardDensity = ref<CardDensity>('detail')
const hideUnavailable = ref(false)
const locatedNodeKey = ref<string | null>(null)
const newRule = ref('')
const ruleError = ref<string | null>(null)

const nodeCardElements = new Map<string, HTMLElement>()
let locateHighlightTimer: ReturnType<typeof setTimeout> | null = null

const columnGridClass = computed(() => {
  if (columnLayout.value === '2') return 'clash-node-grid--cols-2'
  if (columnLayout.value === '3') return 'clash-node-grid--cols-3'
  if (columnLayout.value === '4') return 'clash-node-grid--cols-4'
  return ''
})

function nodeRefKey(groupName: string, opt: string): string {
  return `${groupName}::${opt}`
}

function setNodeCardRef(
  groupName: string,
  opt: string,
  el: Element | ComponentPublicInstance | null,
) {
  const key = nodeRefKey(groupName, opt)
  if (el instanceof HTMLElement) {
    nodeCardElements.set(key, el)
  } else {
    nodeCardElements.delete(key)
  }
}

// Default expanded: 🚀 节点选择 (Clash Verge Rev convention)
const expandedGroups = ref<Record<string, boolean>>({
  [GROUP_NODE_SELECT]: true,
})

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
  return resolvedGroups.value.filter((g) => {
    if (!q) return true
    return (
      g.name.toLowerCase().includes(q) ||
      g.selected.toLowerCase().includes(q) ||
      g.options.some((o) => o.toLowerCase().includes(q))
    )
  })
})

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
    const primaryProto = e.endpoints?.[0]?.protocol ? formatProtocolLabel(e.endpoints[0].protocol) : ''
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

const allExpanded = computed(() => {
  if (!filteredGroups.value.length) return false
  return filteredGroups.value.every((g) => expandedGroups.value[g.name] === true)
})

watch(
  normalizedPreset,
  (next) => {
    // Ensure main selector stays open when switching templates; in `none` mode also open region groups if few.
    const nextMap: Record<string, boolean> = { [GROUP_NODE_SELECT]: true }
    if (next === NONE_TEMPLATE_PRESET) {
      for (const g of resolvedGroups.value) {
        if (g.category === 'region') nextMap[g.name] = true
      }
    }
    expandedGroups.value = nextMap
  },
  { immediate: true },
)

function isGroupExpanded(name: string): boolean {
  return expandedGroups.value[name] === true
}

function toggleGroup(name: string) {
  expandedGroups.value = {
    ...expandedGroups.value,
    [name]: !expandedGroups.value[name],
  }
}

function toggleExpandAll() {
  const target = !allExpanded.value
  const next: Record<string, boolean> = {}
  for (const g of filteredGroups.value) {
    next[g.name] = target
  }
  expandedGroups.value = next
}

async function locateSelectedInGroup(group: ResolvedTemplateGroup) {
  // Relax conflicting filters so the active selected node is guaranteed to render and highlight.
  if (hideUnavailable.value && isOptionUnavailable(group.selected)) {
    hideUnavailable.value = false
  }
  const activeQuery = (search.value || '').trim().toLowerCase()
  if (activeQuery && !group.selected.toLowerCase().includes(activeQuery)) {
    search.value = ''
  }
  if (!isGroupExpanded(group.name)) {
    expandedGroups.value = {
      ...expandedGroups.value,
      [group.name]: true,
    }
  }
  await nextTick()
  const key = nodeRefKey(group.name, group.selected)
  locatedNodeKey.value = key
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
  }
  locateHighlightTimer = setTimeout(() => {
    if (locatedNodeKey.value === key) {
      locatedNodeKey.value = null
    }
    locateHighlightTimer = null
  }, 1400)

  const el = nodeCardElements.get(key)
  if (el && typeof el.scrollIntoView === 'function') {
    el.scrollIntoView({ behavior: 'smooth', block: 'center', inline: 'nearest' })
  }
}

onUnmounted(() => {
  if (locateHighlightTimer) {
    clearTimeout(locateHighlightTimer)
    locateHighlightTimer = null
  }
  nodeCardElements.clear()
})

const committedSortLatencies = ref<Record<string, number | null>>({})

watch(
  [() => props.latenciesByName, () => props.sortingFrozen],
  ([latencies, frozen]) => {
    if (!frozen) {
      committedSortLatencies.value = { ...(latencies ?? {}) }
    }
  },
  { immediate: true, deep: true },
)

function stripPinPrefix(opt: string): string {
  return opt.replace(/^📍\s*/, '').trim()
}

function isPresetOption(opt: string): boolean {
  return isPresetProxyName(opt)
}

function rawLatencyValue(
  opt: string,
  map: Record<string, number | null> | undefined,
): { present: boolean; value: number | null | undefined } {
  if (!map) return { present: false, value: undefined }
  if (Object.prototype.hasOwnProperty.call(map, opt)) {
    return { present: true, value: map[opt] }
  }
  const stripped = stripPinPrefix(opt)
  if (stripped !== opt && Object.prototype.hasOwnProperty.call(map, stripped)) {
    return { present: true, value: map[stripped] }
  }
  return { present: false, value: undefined }
}

function isOptionTesting(opt: string): boolean {
  if (isPresetOption(opt)) return false
  const tMap = props.testingNodes
  if (tMap) {
    if (tMap[opt] === true) return true
    const stripped = stripPinPrefix(opt)
    if (stripped !== opt && tMap[stripped] === true) return true
  }
  const raw = rawLatencyValue(opt, props.latenciesByName)
  return raw.present && raw.value === DELAY_TESTING_SENTINEL
}

function latencyForOption(opt: string): number | null {
  if (isPresetOption(opt) || isOptionTesting(opt)) return null
  const raw = rawLatencyValue(opt, props.latenciesByName)
  if (!raw.present || typeof raw.value !== 'number' || !Number.isFinite(raw.value)) return null
  if (raw.value <= 0 || raw.value > IMPLAUSIBLE_DELAY_MS) return null
  return raw.value
}

function isOptionTimedOut(opt: string): boolean {
  if (isPresetOption(opt) || isOptionTesting(opt)) return false
  const raw = rawLatencyValue(opt, props.latenciesByName)
  if (!raw.present) return false
  const state = classifyProxyDelay(raw.value)
  return state === 'timeout' || state === 'error'
}

function sortDelayValueForOption(
  opt: string,
  map: Record<string, number | null> | undefined,
): number | null | undefined {
  if (isPresetOption(opt)) return undefined
  const raw = rawLatencyValue(opt, map)
  return raw.present ? raw.value : undefined
}

function isOptionUnavailable(opt: string): boolean {
  if (isPresetOption(opt)) return false
  const exit = exitByDisplayName.value.get(opt)
  if (exit) {
    if (!exit.online || exit.hardExhausted) return true
  }
  return isOptionTimedOut(opt)
}

function visibleOptionsFor(group: ResolvedTemplateGroup): string[] {
  const base = hideUnavailable.value
    ? group.options.filter((opt) => !isOptionUnavailable(opt))
    : group.options

  if (sortMode.value === 'latency') {
    const sortMap = props.sortingFrozen ? committedSortLatencies.value : props.latenciesByName
    return [...base].sort((a, b) =>
      compareProxyDelayValues(
        sortDelayValueForOption(a, sortMap),
        sortDelayValueForOption(b, sortMap),
      ),
    )
  }
  if (sortMode.value === 'name') {
    return [...base].sort((a, b) => compareXboardNodeNames(a, b))
  }
  return base
}

function optionDotClass(opt: string): string {
  if (isOptionTesting(opt)) return 'yacd-dot--testing'
  if (isPresetOption(opt)) return 'yacd-dot--preset'
  if (exitHardExhausted(opt) || exitOnlineState(opt) === false || isOptionTimedOut(opt)) {
    return 'yacd-dot--bad'
  }
  const ms = latencyForOption(opt)
  if (ms !== null) {
    return `yacd-dot--${proxyDelayTier(ms)}`
  }
  return 'yacd-dot--none'
}

function optionDotTooltip(opt: string): string {
  if (isPresetOption(opt)) return opt
  if (isOptionTesting(opt)) return `${opt} · ${t('mh.vpn.groups.testingLabel')}`
  if (exitHardExhausted(opt)) return `${opt} · ${t('mh.vpn.groups.quotaFull')}`
  if (latencyForOption(opt) !== null || isOptionTimedOut(opt)) {
    return `${opt} · ${formatOptionLatency(opt)}`
  }
  return opt
}

function latencyTierClass(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return 'clash-rtt--none'
  return `clash-rtt--${proxyDelayTier(ms)}`
}

function optionLatencyTierClass(opt: string): string {
  if (isPresetOption(opt) || isOptionTesting(opt)) return 'clash-rtt--none'
  if (isOptionTimedOut(opt)) return 'clash-rtt--bad'
  return latencyTierClass(latencyForOption(opt))
}

function formatLatency(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '—'
  return `${Math.round(ms)} ms`
}

function formatOptionLatency(opt: string): string {
  if (isOptionTimedOut(opt)) return t('mh.vpn.groups.timeoutLabel')
  return formatLatency(latencyForOption(opt))
}

function exitOnlineState(opt: string): boolean | null {
  const hit = exitByDisplayName.value.get(opt)
  return hit ? hit.online : null
}

function exitHardExhausted(opt: string): boolean {
  return exitByDisplayName.value.get(opt)?.hardExhausted === true
}

function exitMultiplierBadge(opt: string): string | null {
  return exitByDisplayName.value.get(opt)?.multiplier ?? null
}

function optionKindLabel(opt: string): string {
  if (opt === 'DIRECT') return 'Direct'
  if (opt === 'REJECT') return 'Reject'
  if (opt === GROUP_AUTO_SELECT) return t('mh.vpn.kind.urlTest')
  if (opt === GROUP_FAILOVER) return t('mh.vpn.kind.fallback')
  if (opt === GROUP_LOAD_BALANCE) return t('mh.vpn.kind.loadBalance')
  if (opt === GROUP_NODE_SELECT) return t('mh.vpn.kind.select')
  if (regionNameSet.value.has(opt)) return t('mh.vpn.groups.kindRegion')
  const exit = exitByDisplayName.value.get(opt)
  if (exit) {
    const proto = exit.protocol || 'MeshFlow'
    return exit.region ? `${exit.region} · ${proto}` : proto
  }
  return t('mh.vpn.groups.kindGroup')
}

function kindLabel(kind: ResolvedTemplateGroup['kind']): string {
  switch (kind) {
    case 'url_test':
      return t('mh.vpn.kind.urlTest')
    case 'fallback':
      return t('mh.vpn.kind.fallback')
    case 'load_balance':
      return t('mh.vpn.kind.loadBalance')
    default:
      return t('mh.vpn.kind.select')
  }
}

function onSelectGroup(group: ResolvedTemplateGroup, member: string) {
  if (!group.editable) return
  emit('update:groupSelections', {
    ...props.groupSelections,
    [group.name]: member,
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

.clash-cols-toggle :deep(.v-btn) {
  min-width: 32px !important;
  padding-inline: 8px !important;
}

.clash-group-header:focus-visible,
.clash-node-card:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

@media (prefers-reduced-motion: reduce) {
  .clash-group-card,
  .clash-group-header,
  .clash-node-card {
    transition: none;
  }
}

.clash-group-stack {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.clash-group-card {
  border: 1px solid var(--mh-hairline);
  border-radius: 11px;
  background: rgb(var(--v-theme-surface));
  overflow: hidden;
  transition: border-color 140ms ease;
}

.clash-group-card--open {
  border-color: rgba(var(--v-theme-primary), 0.28);
}

.clash-group-header {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 9px 12px;
  background: transparent;
  border: none;
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: background-color 120ms ease;
}

.clash-group-header:hover {
  background: rgba(var(--v-theme-on-surface), 0.025);
}

.yacd-dot-strip {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
  padding: 0 12px 10px 36px;
  cursor: pointer;
}

.yacd-dot {
  width: 8px;
  height: 8px;
  padding: 0;
  border: none;
  border-radius: 999px;
  background: rgba(var(--v-theme-on-surface), 0.22);
  cursor: pointer;
  transition: transform 110ms ease, box-shadow 110ms ease;
}

.yacd-dot:hover {
  transform: scale(1.35);
}

.yacd-dot:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.yacd-dot--selected {
  width: 10px;
  height: 10px;
  box-shadow: 0 0 0 2px rgb(var(--v-theme-surface)), 0 0 0 3.5px rgb(var(--v-theme-primary));
}

.yacd-dot--good {
  background: rgb(var(--v-theme-success));
}

.yacd-dot--mid {
  background: rgb(var(--v-theme-info));
}

.yacd-dot--warn {
  background: rgb(var(--v-theme-warning));
}

.yacd-dot--bad {
  background: rgb(var(--v-theme-error));
}

.yacd-dot--preset {
  background: rgba(var(--v-theme-on-surface), 0.36);
}

.yacd-dot--none {
  background: rgba(var(--v-theme-on-surface), 0.2);
}

.yacd-dot--testing {
  background: rgb(var(--v-theme-primary));
  animation: yacd-dot-pulse 1s ease-in-out infinite;
}

@keyframes yacd-dot-pulse {
  0%,
  100% {
    opacity: 0.35;
  }
  50% {
    opacity: 1;
  }
}

@media (prefers-reduced-motion: reduce) {
  .yacd-dot,
  .yacd-dot--testing {
    animation: none;
    transition: none;
  }
}

.clash-group-title {
  font-size: 0.9375rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.clash-count-label {
  font-size: 0.75rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.clash-kind-pill {
  font-size: 0.7rem;
  font-weight: 500;
  padding: 1px 7px;
  border-radius: 6px;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.clash-kind-pill--select {
  background: rgba(var(--v-theme-primary), 0.1);
  color: rgb(var(--v-theme-primary));
}

.clash-kind-pill--url_test {
  background: rgba(var(--v-theme-success), 0.12);
  color: rgb(var(--v-theme-success));
}

.clash-lock-pill {
  display: inline-flex;
  align-items: center;
  color: rgba(var(--v-theme-warning), 0.9);
}

.clash-selected-pill {
  max-width: 190px;
  font-size: 0.78rem;
  font-weight: 500;
  padding: 2px 9px;
  border-radius: 6px;
  border: 1px solid var(--mh-hairline);
  background: rgba(var(--v-theme-on-surface), 0.03);
  color: rgba(var(--v-theme-on-surface), 0.86);
}

.clash-latency-pill {
  font-size: 0.75rem;
  font-weight: 600;
  min-width: 48px;
  text-align: right;
}

.clash-group-body {
  padding: 10px 12px 12px;
  border-top: 1px solid var(--mh-hairline);
  background: rgba(var(--v-theme-on-surface), 0.012);
}

.clash-node-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(176px, 1fr));
  gap: 8px;
}

.clash-node-grid--cols-2 {
  grid-template-columns: repeat(2, minmax(0, 1fr));
}

.clash-node-grid--cols-3 {
  grid-template-columns: repeat(3, minmax(0, 1fr));
}

.clash-node-grid--cols-4 {
  grid-template-columns: repeat(4, minmax(0, 1fr));
}

@media (max-width: 900px) {
  .clash-node-grid--cols-4 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 720px) {
  .clash-node-grid--cols-3 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

@media (max-width: 520px) {
  .clash-node-grid--cols-2,
  .clash-node-grid--cols-3,
  .clash-node-grid--cols-4 {
    grid-template-columns: 1fr;
  }
}

.clash-node-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-height: 52px;
  gap: 4px;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--mh-hairline);
  background: rgb(var(--v-theme-surface));
  color: inherit;
  text-align: left;
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}

.clash-node-card--basic {
  min-height: 38px;
  gap: 0;
  padding: 7px 10px;
}

.clash-node-card--located {
  border-color: rgb(var(--v-theme-primary)) !important;
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.24), inset 3px 0 0 rgb(var(--v-theme-primary)) !important;
}

.clash-node-card:hover:not(.clash-node-card--readonly) {
  border-color: rgba(var(--v-theme-primary), 0.45);
}

.clash-node-card--selected {
  border-color: rgba(var(--v-theme-primary), 0.45);
  background: rgba(var(--v-theme-primary), 0.06);
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-primary));
}

.clash-node-card--readonly {
  cursor: default;
  opacity: 0.84;
}

.clash-node-card--exhausted {
  border-color: rgba(var(--v-theme-error), 0.28);
}

.clash-node-card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}

.clash-node-name {
  font-size: 0.8125rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  line-height: 1.25;
}

.clash-node-card-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  font-size: 0.71rem;
  line-height: 1.2;
}

.clash-node-kind {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.clash-node-dot {
  width: 7px;
  height: 7px;
}

.clash-node-dot--exhausted {
  background: rgb(var(--v-theme-error)) !important;
  box-shadow: 0 0 0 2px rgba(var(--v-theme-error), 0.18);
}

.clash-quota-full-label {
  color: rgb(var(--v-theme-error));
  font-weight: 500;
}

.clash-node-multiplier {
  display: inline-flex;
  align-items: center;
  padding: 0 5px;
  border-radius: 4px;
  font-size: 0.68rem;
  font-weight: 600;
  background: rgba(var(--v-theme-warning), 0.14);
  color: rgb(var(--v-theme-warning));
  flex-shrink: 0;
}

.clash-node-rtt {
  font-weight: 600;
}

.clash-node-rtt-btn {
  display: inline-flex;
  align-items: center;
  justify-content: flex-end;
  min-width: 34px;
  min-height: 20px;
  padding: 1px 5px;
  margin: -1px -5px;
  border: none;
  border-radius: 5px;
  background: transparent;
  font-size: inherit;
  line-height: 1.25;
  cursor: default;
  transition: background-color 120ms ease, color 120ms ease;
}

.clash-node-rtt-btn--clickable {
  cursor: pointer;
}

.clash-node-rtt-btn--clickable:hover {
  background: rgba(var(--v-theme-primary), 0.12);
}

.clash-node-rtt-btn:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 1px;
}

.clash-rtt-check-label {
  display: none;
  color: rgb(var(--v-theme-primary));
  font-weight: 500;
}

.clash-node-card:hover .clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested .clash-rtt-dash,
.clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested:focus-visible .clash-rtt-dash {
  display: none;
}

.clash-node-card:hover .clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested .clash-rtt-check-label,
.clash-node-rtt-btn--clickable.clash-node-rtt-btn--untested:focus-visible .clash-rtt-check-label {
  display: inline;
}

.clash-rtt--good {
  color: rgb(var(--v-theme-success));
}

.clash-rtt--mid {
  color: rgb(var(--v-theme-info));
}

.clash-rtt--warn {
  color: rgb(var(--v-theme-warning));
}

.clash-rtt--bad {
  color: rgb(var(--v-theme-error));
}

.clash-rtt--none {
  color: rgba(var(--v-theme-on-surface), 0.42);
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
