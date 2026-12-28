<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="vrp-shell" data-testid="mcw-panel-rules">
    <div class="vrp-header">
      <v-btn-toggle
        v-if="!externalMode"
        v-model="subTab"
        mandatory
        density="compact"
        variant="outlined"
        divided
        class="mh-segmented"
        data-testid="mcw-rules-subtabs"
      >
        <v-btn value="rules" size="small" data-testid="mcw-rules-subtab-rules">
          {{ isZh ? '分流规则' : 'Rules' }}
          <span class="vrp-count mh-tabular">{{ allRuleRows.length }}</span>
        </v-btn>
        <v-btn value="providers" size="small" data-testid="mcw-rules-subtab-providers">
          {{ isZh ? '规则集' : 'Rule Providers' }}
          <span class="vrp-count mh-tabular">{{ ruleProviders.length }}</span>
        </v-btn>
      </v-btn-toggle>
      <div v-else class="text-caption text-medium-emphasis">
        {{
          activeMode === 'rules'
            ? (isZh ? `共 ${allRuleRows.length} 条生效规则，输入域名即可实时测试命中结果` : `${allRuleRows.length} active rules — enter any domain or IP to test`)
            : (isZh ? `共 ${ruleProviders.length} 个规则集` : `${ruleProviders.length} rule sets`)
        }}
      </div>

      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn
          v-if="activeMode === 'rules'"
          size="small"
          :variant="showAddForm ? 'tonal' : 'outlined'"
          color="primary"
          :prepend-icon="showAddForm ? 'mdi-close' : 'mdi-plus'"
          data-testid="mcw-rules-add-toggle"
          @click="showAddForm = !showAddForm"
        >
          {{ isZh ? '添加自定义规则' : 'Add Custom Rule' }}
        </v-btn>
        <v-btn
          v-else
          size="small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-refresh"
          :loading="refreshingProvider === '__all__'"
          :disabled="!ruleProviders.length"
          data-testid="mcw-providers-refresh-all"
          @click="emit('refresh-provider')"
        >
          {{ isZh ? '全部更新' : 'Update All' }}
        </v-btn>
      </div>
    </div>

    <!-- Sub-tab 1: Rules & Live Domain/IP Matcher -->
    <template v-if="activeMode === 'rules'">
      <div class="vrp-toolbar">
        <v-text-field
          v-model="search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="isZh ? '搜索规则类型、域名、IP 或策略组…' : 'Search rule type, domain, IP, or policy…'"
          data-testid="mcw-rules-search"
        />
        <v-text-field
          v-model="testQuery"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-flask-outline"
          class="mh-mono"
          :loading="evalLoading"
          :placeholder="isZh ? '输入域名或 IP 实时测算命中规则 (如 claude.ai)' : 'Test domain or IP match (e.g. claude.ai)'"
          data-testid="mcw-rule-tester-input"
        />
      </div>

      <!-- Live Rule Evaluation Result -->
      <div v-if="evalResult" class="vrp-eval-banner" data-testid="mcw-rule-tester-result">
        <v-icon size="16" color="primary">mdi-target</v-icon>
        <span class="mh-mono font-weight-semibold text-caption">{{ evalResult.query }}</span>
        <v-icon size="14" class="text-medium-emphasis">mdi-arrow-right</v-icon>
        <span class="vrp-target-pill" :class="targetToneClass(evalResult.target)">
          {{ evalResult.target }}
        </span>
        <span v-if="evalResult.matched_rule" class="mh-mono text-caption text-medium-emphasis">
          {{ evalResult.rule_source === 'custom' ? (isZh ? '自定义' : 'Custom') : (isZh ? '模板' : 'Template') }}
          · {{ evalResult.matched_rule }}
        </span>
        <span v-else-if="evalResult.reason" class="text-caption text-medium-emphasis">
          {{ evalResult.reason }}
        </span>
      </div>

      <!-- Collapsible Add Custom Rule Form -->
      <div v-if="showAddForm" class="vrp-add-drawer" data-testid="mcw-rules-add-form">
        <div class="vrp-add-grid">
          <v-select
            v-model="newType"
            :items="RULE_TYPES"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="isZh ? '规则类型' : 'Type'"
          />
          <v-text-field
            v-model="newPayload"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :disabled="newType === 'MATCH'"
            :label="isZh ? '匹配内容' : 'Payload'"
            :placeholder="newType === 'MATCH' ? '*' : 'example.com / 10.0.0.0/8'"
            @keyup.enter="submitCustomRule"
          />
          <v-combobox
            v-model="newPolicy"
            :items="policyOptions"
            density="compact"
            variant="outlined"
            hide-details
            :label="isZh ? '目标策略' : 'Policy'"
          />
          <v-btn
            color="primary"
            variant="flat"
            height="40"
            prepend-icon="mdi-plus"
            :loading="savingRules"
            :disabled="!canSubmitRule"
            data-testid="mcw-rules-add-submit"
            @click="submitCustomRule"
          >
            {{ isZh ? '保存规则' : 'Add' }}
          </v-btn>
        </div>
        <div v-if="formError" class="text-caption text-error mt-1">{{ formError }}</div>
      </div>

      <v-table v-if="visibleRules.length" density="compact" class="vrp-table" data-testid="mcw-rules-table">
        <thead>
          <tr>
            <th style="width: 52px" class="text-right">#</th>
            <th style="width: 146px">{{ isZh ? '类型' : 'Type' }}</th>
            <th>{{ isZh ? '匹配目标' : 'Payload' }}</th>
            <th style="width: 1%">{{ isZh ? '命中策略' : 'Policy' }}</th>
            <th style="width: 44px" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="(row, idx) in visibleRules" :key="`${row.source}:${idx}:${row.raw}`">
            <td class="text-right mh-mono mh-tabular text-caption text-medium-emphasis">{{ idx + 1 }}</td>
            <td class="text-no-wrap">
              <span class="vrp-type-badge mh-mono">{{ row.type }}</span>
            </td>
            <td class="mh-mono text-caption">
              <div class="d-flex align-center flex-wrap ga-2">
                <span>{{ row.payload }}</span>
                <span v-if="row.noResolve" class="vrp-flag">no-resolve</span>
                <span v-if="row.source === 'custom'" class="vrp-custom-tag">
                  {{ isZh ? '自定义' : 'Custom' }}
                </span>
              </div>
            </td>
            <td class="text-no-wrap">
              <span class="vrp-target-pill" :class="targetToneClass(row.target)">{{ row.target }}</span>
            </td>
            <td class="text-right">
              <v-btn
                v-if="row.source === 'custom'"
                icon="mdi-delete-outline"
                size="x-small"
                variant="text"
                color="error"
                :loading="savingRules"
                @click="deleteCustomRule(row.raw)"
              />
            </td>
          </tr>
        </tbody>
      </v-table>
      <div v-else class="text-body-2 text-medium-emphasis text-center py-8">
        {{ isZh ? '暂无匹配的分流规则' : 'No matching routing rules.' }}
      </div>

      <div v-if="filteredRules.length > displayLimit" class="vrp-foot">
        <span class="text-caption text-medium-emphasis mh-tabular">
          {{ visibleRules.length }} / {{ filteredRules.length }}
        </span>
        <v-btn size="small" variant="text" color="primary" @click="displayLimit += 200">
          {{ isZh ? '加载更多' : 'Load more' }}
        </v-btn>
      </div>
    </template>

    <!-- Sub-tab 2: Rule Providers -->
    <template v-else>
      <div class="vrp-providers-toolbar">
        <v-text-field
          v-model="providerSearch"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="isZh ? '筛选规则集名称或类型…' : 'Filter rule providers…'"
          style="max-width: 340px"
        />
        <span class="text-caption text-medium-emphasis mh-tabular">
          {{ filteredProviders.length }} / {{ ruleProviders.length }}
        </span>
      </div>

      <div v-if="filteredProviders.length" class="vrp-providers-grid" data-testid="mcw-providers-grid">
        <div v-for="p in filteredProviders" :key="p.name" class="vrp-provider-card">
          <div class="d-flex align-center justify-space-between ga-2 mb-1">
            <span class="mh-mono text-body-2 font-weight-semibold text-truncate" :title="p.name">{{ p.name }}</span>
            <v-btn
              icon="mdi-refresh"
              size="x-small"
              variant="text"
              color="primary"
              :loading="refreshingProvider === p.name"
              @click="emit('refresh-provider', p.name)"
            />
          </div>
          <div class="d-flex align-center flex-wrap ga-1 mb-2">
            <v-chip v-if="p.behavior" size="x-small" variant="tonal" color="primary" class="mh-mono">{{ p.behavior }}</v-chip>
            <v-chip v-if="p.format" size="x-small" variant="outlined" class="mh-mono">{{ p.format }}</v-chip>
            <v-chip v-if="p.vehicle_type" size="x-small" variant="outlined" class="mh-mono">{{ p.vehicle_type }}</v-chip>
          </div>
          <div class="d-flex align-center justify-space-between text-caption text-medium-emphasis mh-tabular">
            <span>{{ p.rule_count > 0 ? `${p.rule_count.toLocaleString()} ${isZh ? '条' : 'rules'}` : (isZh ? '按需加载' : 'On demand') }}</span>
            <span v-if="p.updated_at" class="text-truncate" :title="p.updated_at">{{ formatProviderUpdated(p.updated_at) }}</span>
          </div>
        </div>
      </div>
      <div v-else class="text-body-2 text-medium-emphasis text-center py-8">
        {{ isZh ? '当前配置未声明规则集。' : 'No rule providers configured.' }}
      </div>
    </template>
  </div>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onDeactivated, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import type {
  LocalVpnEvalRuleRequest,
  LocalVpnEvalRuleResponse,
  LocalVpnRuleProvider,
} from '@/platform'

const RULE_TYPES = [
  'DOMAIN-SUFFIX',
  'DOMAIN',
  'DOMAIN-KEYWORD',
  'IP-CIDR',
  'IP-CIDR6',
  'SRC-IP-CIDR',
  'DST-PORT',
  'SRC-PORT',
  'NETWORK',
  'GEOIP',
  'GEOSITE',
  'PROCESS-NAME',
  'AND',
  'OR',
  'NOT',
  'MATCH',
]

interface ParsedRuleRow {
  type: string
  payload: string
  target: string
  noResolve: boolean
  raw: string
  source: 'custom' | 'template'
}

const props = withDefaults(
  defineProps<{
    externalMode?: 'rules' | 'providers' | null
    activeRules: string[]
    customRules: string[]
    ruleProviders: LocalVpnRuleProvider[]
    groupNames: string[]
    routeMode: string
    adblockEnabled: boolean
    templatePreset?: string
    savingRules?: boolean
    refreshingProvider?: string | null
    evalRuleFn?: ((req: LocalVpnEvalRuleRequest) => Promise<LocalVpnEvalRuleResponse>) | null
  }>(),
  {
    externalMode: null,
    templatePreset: 'xboard',
    savingRules: false,
    refreshingProvider: null,
    evalRuleFn: null,
  },
)

const emit = defineEmits<{
  (e: 'save-custom-rules', rules: string[]): void
  (e: 'refresh-provider', name?: string): void
}>()

const { locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))

const subTab = ref<'rules' | 'providers'>('rules')
const activeMode = computed<'rules' | 'providers'>(() => props.externalMode ?? subTab.value)
const search = ref('')
const providerSearch = ref('')
const displayLimit = ref(150)
const showAddForm = ref(false)
const newType = ref('DOMAIN-SUFFIX')
const newPayload = ref('')
const newPolicy = ref('DIRECT')
const formError = ref('')

const testQuery = ref('')
const evalLoading = ref(false)
const evalResult = ref<LocalVpnEvalRuleResponse | null>(null)
let evalTimer: ReturnType<typeof setTimeout> | null = null
let evalSeq = 0

function formatProviderUpdated(raw?: string | null): string {
  if (!raw) return ''
  const ms = Date.parse(raw)
  if (Number.isNaN(ms)) return raw
  const d = new Date(ms)
  return d.toLocaleString(isZh.value ? 'zh-CN' : undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
}

function splitTopLevelCommas(input: string): string[] {
  const out: string[] = []
  let depth = 0
  let start = 0
  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i]
    if (ch === '(') depth += 1
    else if (ch === ')' && depth > 0) depth -= 1
    else if (ch === ',' && depth === 0) {
      out.push(input.slice(start, i).trim())
      start = i + 1
    }
  }
  out.push(input.slice(start).trim())
  return out
}

function parseRule(raw: unknown, source: 'custom' | 'template'): ParsedRuleRow | null {
  if (raw && typeof raw === 'object') {
    const rec = raw as Record<string, unknown>
    const type = String(rec.type ?? '').trim().toUpperCase()
    const payload = String(rec.payload ?? '').trim()
    const target = String(rec.proxy ?? rec.target ?? 'DIRECT').trim() || 'DIRECT'
    if (!type) return null
    const rawStr = type === 'MATCH' || type === 'FINAL' ? `${type},${target}` : `${type},${payload},${target}`
    return { type, payload: payload || (type === 'MATCH' || type === 'FINAL' ? '*' : ''), target, noResolve: Boolean(rec.no_resolve), raw: rawStr, source }
  }
  const s = String(raw || '').trim()
  if (!s || s.startsWith('#')) return null
  const parts = splitTopLevelCommas(s)
  const type = (parts[0] || '').toUpperCase()
  if (!type) return null
  if (type === 'MATCH' || type === 'FINAL') {
    return {
      type,
      payload: '*',
      target: parts[1] || 'DIRECT',
      noResolve: false,
      raw: s,
      source,
    }
  }
  const noResolve = parts.slice(3).some((p) => p.toLowerCase() === 'no-resolve')
  return {
    type,
    payload: parts[1] || '',
    target: parts[2] || 'DIRECT',
    noResolve,
    raw: s,
    source,
  }
}

const allRuleRows = computed<ParsedRuleRow[]>(() => {
  const out: ParsedRuleRow[] = []
  const customSet = new Set<string>()
  for (const r of props.customRules) {
    const p = parseRule(r, 'custom')
    if (p) {
      customSet.add(p.raw)
      out.push(p)
    }
  }
  for (const r of props.activeRules) {
    const p = parseRule(r, 'template')
    if (p && !customSet.has(p.raw)) {
      out.push(p)
    }
  }
  return out
})

const filteredRules = computed(() => {
  const q = search.value.trim().toLowerCase()
  if (!q) return allRuleRows.value
  return allRuleRows.value.filter(
    (r) =>
      r.type.toLowerCase().includes(q) ||
      r.payload.toLowerCase().includes(q) ||
      r.target.toLowerCase().includes(q),
  )
})

const visibleRules = computed(() => filteredRules.value.slice(0, displayLimit.value))

const filteredProviders = computed(() => {
  const q = providerSearch.value.trim().toLowerCase()
  if (!q) return props.ruleProviders
  return props.ruleProviders.filter(
    (p) =>
      p.name.toLowerCase().includes(q) ||
      p.behavior.toLowerCase().includes(q) ||
      p.format.toLowerCase().includes(q),
  )
})

const policyOptions = computed(() => {
  const base = ['DIRECT', 'REJECT']
  const seen = new Set(base)
  const out = [...base]
  for (const g of props.groupNames) {
    if (g && !seen.has(g)) {
      seen.add(g)
      out.push(g)
    }
  }
  return out
})

const canSubmitRule = computed(() => {
  const pol = String(newPolicy.value || '').trim()
  if (!pol) return false
  if (newType.value === 'MATCH') return true
  return newPayload.value.trim().length > 0
})

function submitCustomRule(): void {
  formError.value = ''
  const pol = String(newPolicy.value || '').trim()
  if (!pol) return
  const line =
    newType.value === 'MATCH'
      ? `MATCH,${pol}`
      : `${newType.value},${newPayload.value.trim()},${pol}`
  if (props.customRules.includes(line)) {
    formError.value = isZh.value ? '该自定义规则已存在' : 'Rule already exists'
    return
  }
  emit('save-custom-rules', [line, ...props.customRules])
  newPayload.value = ''
  showAddForm.value = false
}

function deleteCustomRule(raw: string): void {
  emit(
    'save-custom-rules',
    props.customRules.filter((r) => r.trim() !== raw.trim()),
  )
}

function targetToneClass(target: string): string {
  const t = target.toUpperCase()
  if (t === 'DIRECT') return 'vrp-target-pill--direct'
  if (t.startsWith('REJECT')) return 'vrp-target-pill--reject'
  return 'vrp-target-pill--proxy'
}

function clearEvalTimer() {
  if (evalTimer !== null) {
    clearTimeout(evalTimer)
    evalTimer = null
  }
  evalSeq += 1
  evalLoading.value = false
}

watch(testQuery, (q) => {
  if (evalTimer !== null) {
    clearTimeout(evalTimer)
    evalTimer = null
  }
  const trimmed = String(q || '').trim()
  if (!trimmed) {
    evalSeq += 1
    evalResult.value = null
    evalLoading.value = false
    return
  }
  evalTimer = setTimeout(async () => {
    evalTimer = null
    const seq = ++evalSeq
    evalLoading.value = true
    try {
      if (props.evalRuleFn) {
        const res = await props.evalRuleFn({
          query: trimmed,
          route_mode: props.routeMode,
          active_group: props.groupNames[0] ?? null,
          adblock_enabled: props.adblockEnabled,
          template_preset: props.templatePreset ?? null,
          template_rules: props.activeRules,
          custom_rules: props.customRules,
          control_plane_hosts: [],
          transport_bypass_ips: [],
        })
        if (seq === evalSeq) evalResult.value = res
      } else {
        // Lightweight client fallback if IPC evaluator is unavailable
        const lower = trimmed.toLowerCase()
        const hit = allRuleRows.value.find(
          (r) =>
            (r.type === 'DOMAIN' && r.payload.toLowerCase() === lower) ||
            (r.type === 'DOMAIN-SUFFIX' &&
              (lower === r.payload.toLowerCase() || lower.endsWith('.' + r.payload.toLowerCase()))) ||
            (r.type === 'DOMAIN-KEYWORD' && lower.includes(r.payload.toLowerCase())) ||
            r.type === 'MATCH',
        )
        if (seq === evalSeq) {
          evalResult.value = {
            query: trimmed,
            action: hit?.target === 'DIRECT' ? 'direct' : 'proxy',
            target: hit?.target ?? 'DIRECT',
            matched_rule: hit?.raw ?? null,
            rule_source: hit?.source ?? 'template',
            reason: '',
          }
        }
      }
    } catch {
      if (seq === evalSeq) evalResult.value = null
    } finally {
      if (seq === evalSeq) evalLoading.value = false
    }
  }, 160)
})

onDeactivated(clearEvalTimer)
onBeforeUnmount(clearEvalTimer)
</script>

<style scoped>
.vrp-shell {
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
.vrp-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
}
.vrp-count {
  margin-left: 6px;
  font-size: 11px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
}
.vrp-toolbar {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: 10px;
  padding: 12px 16px;
}
.vrp-eval-banner {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  margin: 0 16px 12px;
  padding: 9px 12px;
  border-radius: 10px;
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.24);
}
.vrp-add-drawer {
  margin: 0 16px 12px;
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-border-strong);
  box-shadow: var(--mh-tile-shadow);
}
.vrp-add-grid {
  display: grid;
  grid-template-columns: 165px 1fr 180px auto;
  gap: 8px;
  align-items: center;
}
@media (max-width: 780px) {
  .vrp-add-grid {
    grid-template-columns: 1fr;
  }
}
.vrp-type-badge {
  font-size: 11px;
  font-weight: 600;
  padding: 2px 7px;
  border-radius: 6px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
}
.vrp-flag {
  font-size: 10.5px;
  padding: 1px 6px;
  border-radius: 5px;
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.vrp-custom-tag {
  font-size: 10.5px;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}
.vrp-target-pill {
  display: inline-block;
  font-size: 11px;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
}
.vrp-target-pill--direct {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
}
.vrp-target-pill--reject {
  background: var(--mh-tonal-error-bg);
  color: var(--mh-error-ink);
}
.vrp-target-pill--proxy {
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}
.vrp-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 10px 16px;
  border-top: 1px solid var(--mh-hairline);
}
.vrp-providers-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline);
}
.vrp-providers-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
  gap: 10px;
  padding: 14px 16px 16px;
  background: var(--mh-canvas);
}
.vrp-provider-card {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}
.vrp-provider-card:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}
</style>
