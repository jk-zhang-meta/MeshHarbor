<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  M4 Router LAN Per-MAC / IP Policy & Read-Only ShellCrash Migration Preview.
  Wire contract matches `meshharbor_vpn_core::router_lan_policy::LanClientRule`:
    { mac, ip, label, kind, action: { type: 'proxy'|'direct'|'group'|'game_nat_a', ... }, enabled }
  Wired to:
  - GET  /api/local/router/lan-policy
  - PUT  /api/local/router/lan-policy
  - POST /api/local/router/shellcrash-preview  (STRICTLY READ-ONLY — ZERO TOUCH TO LIVE CRASHCORE)
-->
<template>
  <div class="d-flex flex-column ga-3" data-testid="vpn-router-lan-tab">
    <!-- Section A: Per-MAC / IP LAN Client Policy -->
    <v-card variant="outlined" class="pa-4">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div class="d-flex align-center ga-3">
          <span class="rlt-icon-badge">
            <v-icon color="primary" size="18">mdi-router-network</v-icon>
          </span>
          <div>
            <div class="text-subtitle-1 font-weight-semibold">
              {{ t('mh.vpn.routerLan.title') }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.routerLan.subtitle') }}
            </div>
          </div>
        </div>
        <div class="d-flex align-center ga-2 flex-wrap">
          <v-chip
            size="x-small"
            variant="tonal"
            :color="policyMeta.full_cone_supported ? 'success' : 'info'"
            data-testid="router-lan-nat-chip"
          >
            {{
              policyMeta.full_cone_supported
                ? t('mh.vpn.routerLan.natFullCone')
                : t('mh.vpn.routerLan.natPersistentSnat')
            }}
          </v-chip>
          <v-chip size="x-small" variant="outlined" class="mh-tabular" data-testid="router-lan-rule-count">
            {{ t('mh.vpn.routerLan.activeRules', { count: activeRuleCount }) }}
          </v-chip>
          <v-btn
            size="x-small"
            variant="outlined"
            prepend-icon="mdi-refresh"
            :loading="loadingPolicy"
            data-testid="router-lan-refresh-btn"
            @click="loadLanPolicy"
          >
            {{ t('common.refresh') }}
          </v-btn>
        </div>
      </div>

      <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
        {{ error }}
      </v-alert>
      <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
        {{ notice }}
      </v-alert>

      <!-- Add LAN Client Rule Form (Rust LanClientRule schema) -->
      <v-row dense class="mb-3">
        <v-col cols="12" sm="6" md="2">
          <v-text-field
            v-model="draft.label"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.vpn.routerLan.colLabel')"
            placeholder="Living Room PS5"
            data-testid="router-lan-draft-label"
          />
        </v-col>
        <v-col cols="12" sm="6" md="2">
          <v-text-field
            v-model="draft.mac"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.routerLan.colMac')"
            placeholder="aa:bb:cc:dd:ee:ff"
            data-testid="router-lan-draft-mac"
          />
        </v-col>
        <v-col cols="12" sm="6" md="2">
          <v-text-field
            v-model="draft.ip"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.routerLan.colIpCidr')"
            placeholder="192.168.1.50"
            data-testid="router-lan-draft-ip"
          />
        </v-col>
        <v-col cols="12" sm="6" md="2">
          <v-select
            v-model="draft.kind"
            :items="deviceKindChoices"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="isZh ? '设备类型' : 'Device Kind'"
            data-testid="router-lan-draft-kind"
          />
        </v-col>
        <v-col cols="12" sm="6" md="2">
          <v-select
            v-model="draft.actionType"
            :items="actionChoices"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.vpn.routerLan.colPolicy')"
            data-testid="router-lan-draft-policy"
          />
        </v-col>
        <v-col v-if="draft.actionType === 'group'" cols="12" sm="6" md="1">
          <v-text-field
            v-model="draft.groupName"
            density="compact"
            variant="outlined"
            hide-details
            :label="isZh ? '策略组' : 'Group'"
            placeholder="Proxy"
            data-testid="router-lan-draft-group"
          />
        </v-col>
        <v-col v-else-if="draft.actionType === 'game_nat_a'" cols="12" sm="6" md="1">
          <v-select
            v-model="draft.gameRegion"
            :items="gameRegionChoices"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="isZh ? '区服' : 'Region'"
            data-testid="router-lan-draft-region"
          />
        </v-col>
        <v-col cols="12" sm="6" :md="draft.actionType === 'group' || draft.actionType === 'game_nat_a' ? 1 : 2" class="d-flex align-center">
          <v-btn
            block
            size="small"
            color="primary"
            variant="tonal"
            :disabled="!canAddRule"
            data-testid="router-lan-add-btn"
            @click="addRule"
          >
            {{ t('common.add') }}
          </v-btn>
        </v-col>
      </v-row>

      <div v-if="rules.length > 0" class="rlt-table-wrap">
        <v-table density="compact" data-testid="router-lan-rules-table">
          <thead>
            <tr>
              <th>{{ t('mh.vpn.routerLan.colLabel') }}</th>
              <th>{{ isZh ? '类型' : 'Kind' }}</th>
              <th>{{ t('mh.vpn.routerLan.colMac') }}</th>
              <th>{{ t('mh.vpn.routerLan.colIpCidr') }}</th>
              <th>{{ t('mh.vpn.routerLan.colPolicy') }}</th>
              <th>{{ t('mh.vpn.routerLan.colEnabled') }}</th>
              <th class="text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(rule, idx) in rules" :key="`${rule.mac}-${idx}`" :data-testid="`router-lan-rule-${idx}`">
              <td class="text-body-2">{{ rule.label || '—' }}</td>
              <td>
                <v-chip size="x-small" variant="outlined">
                  {{ kindLabel(rule.kind) }}
                </v-chip>
              </td>
              <td class="mh-mono text-caption">{{ rule.mac || '—' }}</td>
              <td class="mh-mono text-caption">{{ rule.ip || '—' }}</td>
              <td>
                <v-chip size="x-small" variant="tonal" color="primary">
                  {{ actionLabel(rule.action) }}
                </v-chip>
              </td>
              <td>
                <v-switch
                  v-model="rule.enabled"
                  color="primary"
                  density="compact"
                  hide-details
                />
              </td>
              <td class="text-right">
                <v-btn
                  icon="mdi-delete-outline"
                  size="x-small"
                  variant="text"
                  color="error"
                  @click="removeRule(idx)"
                />
              </td>
            </tr>
          </tbody>
        </v-table>
      </div>
      <div v-else class="rlt-empty text-caption text-medium-emphasis text-center">
        {{ t('mh.vpn.routerLan.emptyRules') }}
      </div>

      <div class="d-flex justify-end mt-3">
        <v-btn
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-content-save-outline"
          :loading="savingPolicy"
          data-testid="router-lan-save-btn"
          @click="saveLanPolicy"
        >
          {{ t('common.save') }}
        </v-btn>
      </div>
    </v-card>

    <!-- Section B: ShellCrash Read-Only Migration Preview -->
    <v-card variant="outlined" class="pa-4" data-testid="router-shellcrash-card">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div class="d-flex align-center ga-3">
          <span class="rlt-icon-badge">
            <v-icon color="info" size="18">mdi-file-eye-outline</v-icon>
          </span>
          <div>
            <div class="text-subtitle-1 font-weight-semibold">
              {{ t('mh.vpn.routerLan.shellcrashTitle') }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.routerLan.shellcrashSubtitle') }}
            </div>
          </div>
        </div>
        <v-btn
          size="small"
          color="primary"
          variant="tonal"
          prepend-icon="mdi-magnify-scan"
          :loading="previewing"
          data-testid="router-shellcrash-preview-btn"
          @click="runShellCrashPreview"
        >
          {{ t('mh.vpn.routerLan.shellcrashPreviewBtn') }}
        </v-btn>
      </div>

      <!-- Explicit Safety Guarantee Banner -->
      <v-alert
        type="info"
        variant="tonal"
        density="compact"
        prepend-icon="mdi-shield-check-outline"
        class="mb-3"
        data-testid="router-shellcrash-readonly-banner"
      >
        {{ t('mh.vpn.routerLan.shellcrashReadOnlyBanner') }}
      </v-alert>

      <v-row dense class="mb-3">
        <v-col cols="12" md="6">
          <v-textarea
            v-model="othersYamlOverride"
            rows="4"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.routerLan.othersYamlLabel')"
            :placeholder="t('mh.vpn.routerLan.yamlOptionalPlaceholder')"
            data-testid="router-shellcrash-others-input"
          />
        </v-col>
        <v-col cols="12" md="6">
          <v-textarea
            v-model="rulesYamlOverride"
            rows="4"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.routerLan.rulesYamlLabel')"
            :placeholder="t('mh.vpn.routerLan.yamlOptionalPlaceholder')"
            data-testid="router-shellcrash-rules-input"
          />
        </v-col>
      </v-row>

      <div v-if="preview" class="rlt-preview-box" data-testid="router-shellcrash-preview-result">
        <div class="d-flex align-center flex-wrap ga-2 mb-2">
          <v-chip size="x-small" variant="tonal" :color="preview.detected === false ? 'default' : 'success'">
            {{
              preview.detected === false
                ? t('mh.vpn.routerLan.shellcrashNotDetected')
                : t('mh.vpn.routerLan.shellcrashDetected')
            }}
          </v-chip>
          <v-chip
            v-if="typeof preview.tls_fallback_enabled === 'boolean'"
            size="x-small"
            variant="tonal"
            :color="preview.tls_fallback_enabled ? 'primary' : 'default'"
          >
            TLS Fallback: {{ preview.tls_fallback_enabled ? 'ON' : 'OFF' }}
          </v-chip>
          <v-chip v-if="typeof preview.rule_count === 'number'" size="x-small" variant="outlined" class="mh-tabular">
            {{ t('mh.vpn.routerLan.previewRuleCount', { count: preview.rule_count }) }}
          </v-chip>
          <v-chip v-if="typeof preview.group_count === 'number'" size="x-small" variant="outlined" class="mh-tabular">
            {{ t('mh.vpn.routerLan.previewGroupCount', { count: preview.group_count }) }}
          </v-chip>
        </div>

        <div v-if="preview.tls_fallback_profiles?.length" class="text-caption mb-2">
          <strong>{{ t('mh.vpn.routerLan.tlsFallbackProfiles') }}:</strong>
          {{ preview.tls_fallback_profiles.join(', ') }}
        </div>

        <div v-if="preview.warnings?.length" class="d-flex flex-column ga-1 mb-2">
          <v-alert
            v-for="(w, i) in preview.warnings"
            :key="i"
            type="warning"
            variant="tonal"
            density="compact"
          >
            {{ w }}
          </v-alert>
        </div>

        <pre class="router-preview-json mh-mono">{{ previewJson }}</pre>
      </div>
    </v-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  getPlatformAdapter,
  type LanClientRule,
  type LanDeviceKind,
  type LanPolicyAction,
  type RouterLanPolicyResponse,
  type ShellCrashMigrationPreview,
} from '@/platform'

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))

const MAC_RE = /^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i

const loadingPolicy = ref(false)
const savingPolicy = ref(false)
const previewing = ref(false)
const error = ref('')
const notice = ref('')

const rules = ref<LanClientRule[]>([])
const policyMeta = ref<Pick<RouterLanPolicyResponse, 'full_cone_supported' | 'nat_cone_mode' | 'active_rule_count'>>({
  full_cone_supported: false,
  nat_cone_mode: 'persistent_snat_fallback',
  active_rule_count: 0,
})

const draft = reactive({
  label: '',
  mac: '',
  ip: '',
  kind: 'pc' as LanDeviceKind,
  actionType: 'proxy' as LanPolicyAction['type'],
  groupName: '',
  gameRegion: 'auto',
})

const othersYamlOverride = ref('')
const rulesYamlOverride = ref('')
const preview = ref<ShellCrashMigrationPreview | null>(null)

const deviceKindChoices = computed<Array<{ value: LanDeviceKind; title: string }>>(() => [
  { value: 'pc', title: 'PC' },
  { value: 'phone', title: isZh.value ? '手机' : 'Phone' },
  { value: 'tv', title: isZh.value ? '电视 / 盒子' : 'TV' },
  { value: 'ps5', title: 'PS5' },
  { value: 'switch', title: 'Switch' },
  { value: 'xbox', title: 'Xbox' },
  { value: 'steam_deck', title: 'Steam Deck' },
  { value: 'iot', title: 'IoT' },
  { value: 'other', title: isZh.value ? '其他' : 'Other' },
])

const actionChoices = computed<Array<{ value: LanPolicyAction['type']; title: string }>>(() => [
  { value: 'proxy', title: t('mh.vpn.routerLan.policies.vpn') },
  { value: 'direct', title: t('mh.vpn.routerLan.policies.direct') },
  { value: 'group', title: isZh.value ? '指定策略组' : 'Policy Group' },
  { value: 'game_nat_a', title: t('mh.vpn.routerLan.policies.game_boost') },
])

const gameRegionChoices = computed(() => [
  { value: 'auto', title: isZh.value ? '自动' : 'Auto' },
  { value: 'hk', title: 'HK' },
  { value: 'jp', title: 'JP' },
  { value: 'sg', title: 'SG' },
  { value: 'us_west', title: 'US-W' },
  { value: 'eu', title: 'EU' },
])

const activeRuleCount = computed(() => rules.value.filter((r) => r.enabled).length)
const canAddRule = computed(() => {
  const macOk = MAC_RE.test(normalizeMacInput(draft.mac))
  if (!macOk) return false
  if (draft.actionType === 'group' && !draft.groupName.trim()) return false
  return true
})
const previewJson = computed(() => (preview.value ? JSON.stringify(preview.value, null, 2) : ''))

function normalizeMacInput(raw?: string | null): string {
  return String(raw ?? '').trim().replace(/-/g, ':').toLowerCase()
}

function normalizeBareIp(raw?: string | null): string | null {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed) return null
  // Rust `validate_lan_ip` expects a bare `IpAddr`, never `/32` or `/128` CIDR suffix.
  const bare = trimmed.replace(/\/(?:32|128)$/, '')
  return bare || null
}

function normalizeKind(raw?: string | null): LanDeviceKind {
  const s = String(raw ?? '').trim().toLowerCase()
  if (
    s === 'phone' ||
    s === 'tv' ||
    s === 'ps5' ||
    s === 'switch' ||
    s === 'xbox' ||
    s === 'steam_deck' ||
    s === 'pc' ||
    s === 'iot' ||
    s === 'other'
  ) {
    return s
  }
  if (s === 'console') return 'ps5'
  return 'other'
}

/**
 * Normalize either canonical Rust `LanClientRule` or legacy `{ policy, ip_cidr }` entries into
 * the strict Rust `LanClientRule` shape so read/write never triggers HTTP 400.
 */
function normalizeIncomingRule(raw: unknown): LanClientRule | null {
  if (!raw || typeof raw !== 'object') return null
  const r = raw as Record<string, unknown>
  const mac = normalizeMacInput(typeof r.mac === 'string' ? r.mac : '')
  if (!mac) return null
  const ip = normalizeBareIp(
    typeof r.ip === 'string' ? r.ip : typeof r.ip_cidr === 'string' ? r.ip_cidr : null,
  )
  const label = (typeof r.label === 'string' && r.label.trim()) || mac
  const kind = normalizeKind(typeof r.kind === 'string' ? r.kind : null)
  const enabled = r.enabled !== false

  let action: LanPolicyAction = { type: 'proxy' }
  if (r.action && typeof r.action === 'object') {
    const a = r.action as Record<string, unknown>
    const tpe = String(a.type ?? '').trim().toLowerCase()
    if (tpe === 'direct') {
      action = { type: 'direct' }
    } else if (tpe === 'group') {
      const name = String(a.name ?? a.group ?? '').trim()
      action = name ? { type: 'group', name } : { type: 'proxy' }
    } else if (tpe === 'game_nat_a') {
      const region = String(a.region ?? 'auto').trim() || 'auto'
      const target =
        typeof a.target_proxy === 'string' && a.target_proxy.trim()
          ? a.target_proxy.trim()
          : typeof a.exit === 'string' && a.exit.trim()
            ? a.exit.trim()
            : null
      action = target ? { type: 'game_nat_a', region, target_proxy: target } : { type: 'game_nat_a', region }
    } else {
      action = { type: 'proxy' }
    }
  } else if (typeof r.policy === 'string') {
    const p = r.policy.trim().toLowerCase()
    if (p === 'direct') action = { type: 'direct' }
    else if (p === 'game_boost' || p === 'game_nat_a') action = { type: 'game_nat_a', region: 'auto' }
    else action = { type: 'proxy' }
  }

  return { mac, ip, label, kind, action, enabled }
}

function toWireRule(rule: LanClientRule): LanClientRule {
  const wire: LanClientRule = {
    mac: normalizeMacInput(rule.mac),
    label: (rule.label || rule.mac).trim(),
    kind: normalizeKind(rule.kind),
    action: rule.action,
    enabled: Boolean(rule.enabled),
  }
  const bareIp = normalizeBareIp(rule.ip)
  if (bareIp) wire.ip = bareIp
  return wire
}

function kindLabel(kind: LanDeviceKind): string {
  return deviceKindChoices.value.find((k) => k.value === kind)?.title ?? kind
}

function actionLabel(action: LanPolicyAction): string {
  if (action.type === 'group') {
    return `${isZh.value ? '策略组' : 'Group'}: ${action.name}`
  }
  if (action.type === 'game_nat_a') {
    const suffix = action.target_proxy || action.region.toUpperCase()
    return `${t('mh.vpn.routerLan.policies.game_boost')} (${suffix})`
  }
  const found = actionChoices.value.find((c) => c.value === action.type)
  return found ? found.title : action.type
}

function addRule() {
  const mac = normalizeMacInput(draft.mac)
  if (!MAC_RE.test(mac)) {
    error.value = isZh.value
      ? '请输入有效的 MAC 地址（例如 aa:bb:cc:dd:ee:ff）'
      : 'Enter a valid MAC address (e.g. aa:bb:cc:dd:ee:ff)'
    return
  }
  error.value = ''
  let action: LanPolicyAction
  if (draft.actionType === 'direct') {
    action = { type: 'direct' }
  } else if (draft.actionType === 'group') {
    action = { type: 'group', name: draft.groupName.trim() }
  } else if (draft.actionType === 'game_nat_a') {
    action = { type: 'game_nat_a', region: draft.gameRegion || 'auto' }
  } else {
    action = { type: 'proxy' }
  }

  const nextRule: LanClientRule = {
    mac,
    ip: normalizeBareIp(draft.ip),
    label: draft.label.trim() || mac,
    kind: draft.kind,
    action,
    enabled: true,
  }
  rules.value = [...rules.value, nextRule]
  draft.label = ''
  draft.mac = ''
  draft.ip = ''
  draft.groupName = ''
}

function removeRule(idx: number) {
  rules.value = rules.value.filter((_, i) => i !== idx)
}

async function loadLanPolicy() {
  const fn = getPlatformAdapter().localVpn.getRouterLanPolicy
  if (!fn) return
  loadingPolicy.value = true
  error.value = ''
  try {
    const res = await fn()
    rules.value = Array.isArray(res.rules)
      ? res.rules.map(normalizeIncomingRule).filter((r): r is LanClientRule => r !== null)
      : []
    policyMeta.value = {
      full_cone_supported: Boolean(res.full_cone_supported),
      nat_cone_mode: res.nat_cone_mode || 'persistent_snat_fallback',
      active_rule_count: Number(res.active_rule_count ?? rules.value.filter((r) => r.enabled).length),
    }
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loadingPolicy.value = false
  }
}

async function saveLanPolicy() {
  const fn = getPlatformAdapter().localVpn.saveRouterLanPolicy
  if (!fn) return
  savingPolicy.value = true
  error.value = ''
  notice.value = ''
  try {
    const wireRules = rules.value.map(toWireRule)
    const res = await fn(wireRules)
    rules.value = Array.isArray(res.rules)
      ? res.rules.map(normalizeIncomingRule).filter((r): r is LanClientRule => r !== null)
      : wireRules
    policyMeta.value = {
      full_cone_supported: Boolean(res.full_cone_supported),
      nat_cone_mode: res.nat_cone_mode || policyMeta.value.nat_cone_mode,
      active_rule_count: Number(res.active_rule_count ?? rules.value.filter((r) => r.enabled).length),
    }
    notice.value = t('mh.vpn.routerLan.saved')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    savingPolicy.value = false
  }
}

async function runShellCrashPreview() {
  const fn = getPlatformAdapter().localVpn.previewShellCrash
  if (!fn) return
  previewing.value = true
  error.value = ''
  try {
    const req: { others_yaml?: string; rules_yaml?: string } = {}
    if (othersYamlOverride.value.trim()) req.others_yaml = othersYamlOverride.value
    if (rulesYamlOverride.value.trim()) req.rules_yaml = rulesYamlOverride.value
    preview.value = await fn(req)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    previewing.value = false
  }
}

onMounted(() => {
  void loadLanPolicy()
})
</script>

<style scoped>
.rlt-icon-badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  width: 34px;
  height: 34px;
  border-radius: 9px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
  flex-shrink: 0;
}
.rlt-table-wrap {
  border-radius: 10px;
  border: 1px solid var(--mh-hairline);
  overflow: hidden;
  background: var(--mh-surface);
}
.rlt-empty {
  padding: 20px 16px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}
.rlt-preview-box {
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface-subtle);
  box-shadow: var(--mh-tile-shadow);
}
.router-preview-json {
  max-height: 240px;
  overflow: auto;
  margin: 0;
  padding: 10px 12px;
  border-radius: 8px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-canvas);
  font-size: 11px;
  line-height: 1.5;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
