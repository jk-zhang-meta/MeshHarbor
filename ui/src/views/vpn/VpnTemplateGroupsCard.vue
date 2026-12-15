<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="clash-proxies-shell">
    <!-- Compact Clash Verge Rev + Apple Native Proxies Toolbar -->
    <div class="clash-toolbar mb-3">
      <div class="d-flex align-center flex-wrap ga-2 flex-grow-1">
        <v-text-field
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="t('mh.vpn.groups.searchPlaceholder')"
          class="clash-search-input"
        />

        <v-btn-toggle
          v-model="sortMode"
          mandatory
          density="compact"
          variant="outlined"
          color="primary"
          divided
          class="clash-segmented"
        >
          <v-btn value="default" size="small">
            {{ t('mh.vpn.groups.sortDefault') }}
          </v-btn>
          <v-btn value="latency" size="small">
            {{ t('mh.vpn.groups.sortLatency') }}
          </v-btn>
        </v-btn-toggle>

        <v-btn
          size="small"
          variant="outlined"
          :prepend-icon="allExpanded ? 'mdi-unfold-less-horizontal' : 'mdi-unfold-more-horizontal'"
          @click="toggleExpandAll"
        >
          {{ allExpanded ? t('mh.vpn.groups.collapseAll') : t('mh.vpn.groups.expandAll') }}
        </v-btn>
      </div>

      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn-toggle
          :model-value="normalizedPreset"
          mandatory
          density="compact"
          color="primary"
          variant="outlined"
          divided
          class="clash-segmented"
          @update:model-value="(val) => val && emit('update:preset', String(val))"
        >
          <v-btn
            v-for="item in templateChoices"
            :key="item.id"
            :value="item.id"
            size="small"
          >
            {{ item.label }}
          </v-btn>
        </v-btn-toggle>

        <v-btn
          v-if="showProbe"
          size="small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-flash"
          :loading="probing"
          :disabled="probeDisabled"
          @click="emit('probe')"
        >
          {{ t('mh.vpn.actions.probeAll') }}
        </v-btn>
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
        <button
          type="button"
          class="clash-group-header"
          :aria-expanded="isGroupExpanded(group.name)"
          @click="toggleGroup(group.name)"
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
            <span class="text-caption text-medium-emphasis clash-tabular">
              {{ group.options.length }}
            </span>
          </div>

          <div class="d-flex align-center ga-2 flex-shrink-0">
            <span class="clash-selected-pill text-truncate" :title="group.selected">
              {{ group.selected }}
            </span>
            <span
              v-if="latencyForOption(group.selected) !== null"
              class="clash-latency-pill clash-tabular"
              :class="latencyTierClass(latencyForOption(group.selected))"
            >
              {{ formatLatency(latencyForOption(group.selected)) }}
            </span>
            <v-btn
              v-if="showProbe"
              icon="mdi-flash"
              size="x-small"
              variant="text"
              color="primary"
              :disabled="probeDisabled || probing"
              :title="t('mh.vpn.actions.probe')"
              @click.stop="emit('probe')"
            />
          </div>
        </button>

        <!-- Expanded Clickable 2–4 Column Node Card Grid -->
        <div v-if="isGroupExpanded(group.name)" class="clash-group-body">
          <div v-if="sortedOptionsFor(group).length" class="clash-node-grid">
            <button
              v-for="opt in sortedOptionsFor(group)"
              :key="opt"
              type="button"
              class="clash-node-card"
              :class="{
                'clash-node-card--selected': group.selected === opt,
                'clash-node-card--readonly': !group.editable,
              }"
              :disabled="!group.editable"
              :aria-pressed="group.selected === opt"
              @click="onSelectGroup(group, opt)"
            >
              <div class="clash-node-card-top">
                <span class="clash-node-name text-truncate" :title="opt">
                  {{ opt }}
                </span>
                <v-icon
                  v-if="group.selected === opt"
                  size="15"
                  color="primary"
                  class="flex-shrink-0"
                >
                  mdi-check-circle
                </v-icon>
              </div>
              <div class="clash-node-card-meta">
                <span class="clash-node-kind">
                  <span
                    v-if="exitOnlineState(opt) !== null"
                    class="clash-status-dot"
                    :class="exitOnlineState(opt) ? 'clash-status-dot--online' : 'clash-status-dot--offline'"
                  />
                  {{ optionKindLabel(opt) }}
                </span>
                <span
                  class="clash-node-rtt clash-tabular"
                  :class="latencyTierClass(latencyForOption(opt))"
                >
                  {{ formatLatency(latencyForOption(opt)) }}
                </span>
              </div>
            </button>
          </div>
          <div v-else class="text-caption text-medium-emphasis pa-2">
            {{ t('mh.vpn.groups.noNodes') }}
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
        <v-chip size="x-small" variant="tonal" class="clash-tabular">
          {{ customRules.length }}
        </v-chip>
      </div>

      <div class="d-flex align-start ga-2 mb-2">
        <v-text-field
          v-model="newRule"
          density="compact"
          variant="outlined"
          :hide-details="!ruleError"
          :error-messages="ruleError || undefined"
          :placeholder="t('mh.vpn.rules.placeholder')"
          class="text-mono flex-grow-1"
          @update:model-value="ruleError = null"
          @keyup.enter="addRule"
        />
        <v-btn
          size="small"
          color="primary"
          variant="tonal"
          prepend-icon="mdi-plus"
          class="mt-1"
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
          class="text-mono"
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
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_TEMPLATE_PRESET,
  GROUP_AUTO_SELECT,
  GROUP_FAILOVER,
  GROUP_LOAD_BALANCE,
  GROUP_NODE_SELECT,
  NONE_TEMPLATE_PRESET,
  buildVisibleTemplateGroups,
  normalizeTemplatePreset,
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
    showRulesSection?: boolean
    showProbe?: boolean
    probing?: boolean
    probeDisabled?: boolean
    loadingTemplate?: boolean
  }>(),
  {
    templatePayload: null,
    templates: () => [],
    customRules: () => [],
    latenciesByName: () => ({}),
    showRulesSection: false,
    showProbe: false,
    probing: false,
    probeDisabled: false,
    loadingTemplate: false,
  },
)

const emit = defineEmits<{
  (e: 'update:preset', value: string): void
  (e: 'update:groupSelections', value: Record<string, string>): void
  (e: 'update:customRules', value: string[]): void
  (e: 'probe'): void
}>()

const { t } = useI18n()
const search = ref('')
const sortMode = ref<'default' | 'latency'>('default')
const newRule = ref('')
const ruleError = ref<string | null>(null)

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
  const map = new Map<string, { online: boolean; name: string }>()
  for (const e of props.topology?.exits ?? []) {
    map.set(`📍 ${e.name}`, { online: e.online, name: e.name })
    map.set(e.name, { online: e.online, name: e.name })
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

function latencyForOption(opt: string): number | null {
  const map = props.latenciesByName
  if (!map) return null
  if (typeof map[opt] === 'number' && Number.isFinite(map[opt])) return map[opt]
  const stripped = opt.startsWith('📍 ') ? opt.slice(2).trim() : opt
  if (typeof map[stripped] === 'number' && Number.isFinite(map[stripped])) return map[stripped]
  return null
}

function sortedOptionsFor(group: ResolvedTemplateGroup): string[] {
  if (sortMode.value !== 'latency') return group.options
  return [...group.options].sort((a, b) => {
    const la = latencyForOption(a)
    const lb = latencyForOption(b)
    if (la !== null && lb !== null) return la - lb
    if (la !== null) return -1
    if (lb !== null) return 1
    return 0
  })
}

function latencyTierClass(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return 'clash-rtt--none'
  if (ms < 120) return 'clash-rtt--good'
  if (ms <= 260) return 'clash-rtt--warn'
  return 'clash-rtt--bad'
}

function formatLatency(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return '—'
  return `${Math.round(ms)} ms`
}

function exitOnlineState(opt: string): boolean | null {
  const hit = exitByDisplayName.value.get(opt)
  return hit ? hit.online : null
}

function optionKindLabel(opt: string): string {
  if (opt === 'DIRECT') return 'DIRECT'
  if (opt === 'REJECT') return 'REJECT'
  if (opt === GROUP_AUTO_SELECT) return 'Auto'
  if (opt === GROUP_FAILOVER) return 'Fallback'
  if (opt === GROUP_LOAD_BALANCE) return 'Balance'
  if (opt === GROUP_NODE_SELECT) return 'Selector'
  if (regionNameSet.value.has(opt)) return t('mh.vpn.groups.kindRegion')
  if (exitByDisplayName.value.has(opt)) return 'MeshFlow'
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
  gap: 10px;
}

.clash-search-input {
  min-width: 210px;
  max-width: 290px;
}

.clash-group-stack {
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.clash-group-card {
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 12px;
  background: rgb(var(--v-theme-surface));
  overflow: hidden;
  transition: border-color 140ms ease, box-shadow 140ms ease;
}

.clash-group-card--open {
  border-color: rgba(var(--v-theme-primary), 0.28);
}

.clash-group-header {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 11px 14px;
  background: transparent;
  border: none;
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: background-color 120ms ease;
}

.clash-group-header:hover {
  background: rgba(var(--v-theme-on-surface), 0.03);
}

.clash-group-title {
  font-size: 0.92rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.clash-kind-pill {
  font-size: 0.68rem;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  letter-spacing: 0.01em;
  background: rgba(var(--v-theme-on-surface), 0.07);
  color: rgba(var(--v-theme-on-surface), 0.72);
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
  max-width: 180px;
  font-size: 0.78rem;
  font-weight: 500;
  padding: 2px 9px;
  border-radius: 999px;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), 0.85);
}

.clash-latency-pill {
  font-size: 0.74rem;
  font-weight: 600;
  min-width: 48px;
  text-align: right;
}

.clash-group-body {
  padding: 10px 14px 14px;
  border-top: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgba(var(--v-theme-on-surface), 0.015);
}

.clash-node-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(185px, 1fr));
  gap: 8px;
}

.clash-node-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: inherit;
  text-align: left;
  cursor: pointer;
  transition: border-color 120ms ease, background-color 120ms ease, transform 120ms ease;
}

.clash-node-card:hover:not(:disabled) {
  border-color: rgba(var(--v-theme-primary), 0.45);
  transform: translateY(-1px);
}

.clash-node-card--selected {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.08);
  box-shadow: 0 0 0 1px rgba(var(--v-theme-primary), 0.22);
}

.clash-node-card--readonly {
  cursor: default;
  opacity: 0.85;
}

.clash-node-card-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.clash-node-name {
  font-size: 0.84rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.clash-node-card-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  font-size: 0.72rem;
}

.clash-node-kind {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  color: rgba(var(--v-theme-on-surface), 0.62);
}

.clash-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  display: inline-block;
}

.clash-status-dot--online {
  background: rgb(var(--v-theme-success));
}

.clash-status-dot--offline {
  background: rgba(var(--v-theme-on-surface), 0.3);
}

.clash-node-rtt {
  font-weight: 600;
}

.clash-tabular {
  font-variant-numeric: tabular-nums;
}

.clash-rtt--good {
  color: rgb(var(--v-theme-success));
}

.clash-rtt--warn {
  color: rgb(var(--v-theme-warning));
}

.clash-rtt--bad {
  color: rgb(var(--v-theme-error));
}

.clash-rtt--none {
  color: rgba(var(--v-theme-on-surface), 0.4);
}

.clash-inline-rules {
  padding: 14px;
  border-radius: 12px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
}

.min-width-0 {
  min-width: 0;
}
</style>
