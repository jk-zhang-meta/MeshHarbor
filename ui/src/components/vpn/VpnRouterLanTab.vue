<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  M4 Router LAN Per-MAC / IP Policy & Read-Only ShellCrash Migration Preview.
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
        <div class="d-flex align-center ga-2">
          <v-icon color="primary">mdi-router-network</v-icon>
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

      <!-- Add LAN Client Rule Form -->
      <v-row dense class="mb-3">
        <v-col cols="12" sm="3">
          <v-text-field
            v-model="draft.label"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.vpn.routerLan.colLabel')"
            placeholder="Living Room Apple TV"
            data-testid="router-lan-draft-label"
          />
        </v-col>
        <v-col cols="12" sm="3">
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
        <v-col cols="12" sm="3">
          <v-text-field
            v-model="draft.ip_cidr"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.routerLan.colIpCidr')"
            placeholder="192.168.1.50/32"
            data-testid="router-lan-draft-ip"
          />
        </v-col>
        <v-col cols="12" sm="2">
          <v-select
            v-model="draft.policy"
            :items="policyChoices"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.vpn.routerLan.colPolicy')"
            data-testid="router-lan-draft-policy"
          />
        </v-col>
        <v-col cols="12" sm="1" class="d-flex align-center">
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

      <v-table v-if="rules.length > 0" density="compact" data-testid="router-lan-rules-table">
        <thead>
          <tr>
            <th>{{ t('mh.vpn.routerLan.colLabel') }}</th>
            <th>{{ t('mh.vpn.routerLan.colMac') }}</th>
            <th>{{ t('mh.vpn.routerLan.colIpCidr') }}</th>
            <th>{{ t('mh.vpn.routerLan.colPolicy') }}</th>
            <th>{{ t('mh.vpn.routerLan.colEnabled') }}</th>
            <th class="text-right">{{ t('common.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="(rule, idx) in rules" :key="rule.id || idx" :data-testid="`router-lan-rule-${idx}`">
            <td class="text-body-2">{{ rule.label || '—' }}</td>
            <td class="mh-mono text-caption">{{ rule.mac || '—' }}</td>
            <td class="mh-mono text-caption">{{ rule.ip_cidr || '—' }}</td>
            <td>
              <v-chip size="x-small" variant="tonal" color="primary">
                {{ policyLabel(rule.policy) }}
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
      <div v-else class="text-caption text-medium-emphasis text-center py-4">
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
        <div class="d-flex align-center ga-2">
          <v-icon color="info">mdi-file-eye-outline</v-icon>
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

      <div v-if="preview" class="pa-3 rounded border" data-testid="router-shellcrash-preview-result">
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
  type LanClientPolicyAction,
  type LanClientRule,
  type RouterLanPolicyResponse,
  type ShellCrashMigrationPreview,
} from '@/platform'

const { t } = useI18n()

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
  ip_cidr: '',
  policy: 'vpn' as LanClientPolicyAction,
})

const othersYamlOverride = ref('')
const rulesYamlOverride = ref('')
const preview = ref<ShellCrashMigrationPreview | null>(null)

const policyChoices = computed<Array<{ value: LanClientPolicyAction; title: string }>>(() => [
  { value: 'vpn', title: t('mh.vpn.routerLan.policies.vpn') },
  { value: 'direct', title: t('mh.vpn.routerLan.policies.direct') },
  { value: 'game_boost', title: t('mh.vpn.routerLan.policies.game_boost') },
  { value: 'block', title: t('mh.vpn.routerLan.policies.block') },
])

const activeRuleCount = computed(() => rules.value.filter((r) => r.enabled).length)
const canAddRule = computed(() => Boolean(draft.mac.trim() || draft.ip_cidr.trim()))
const previewJson = computed(() => (preview.value ? JSON.stringify(preview.value, null, 2) : ''))

function policyLabel(action: string): string {
  const found = policyChoices.value.find((c) => c.value === action)
  return found ? found.title : action
}

function addRule() {
  if (!canAddRule.value) return
  rules.value = [
    ...rules.value,
    {
      id: `lan-${Date.now()}-${rules.value.length}`,
      label: draft.label.trim() || draft.mac.trim() || draft.ip_cidr.trim(),
      mac: draft.mac.trim() || null,
      ip_cidr: draft.ip_cidr.trim() || null,
      policy: draft.policy,
      enabled: true,
    },
  ]
  draft.label = ''
  draft.mac = ''
  draft.ip_cidr = ''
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
    rules.value = Array.isArray(res.rules) ? res.rules.map((r) => ({ ...r })) : []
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
    const res = await fn(rules.value)
    rules.value = Array.isArray(res.rules) ? res.rules.map((r) => ({ ...r })) : rules.value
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
.router-preview-json {
  max-height: 240px;
  overflow: auto;
  margin: 0;
  padding: 8px 10px;
  border-radius: 6px;
  background: rgba(var(--v-theme-on-surface), 0.04);
  font-size: 11px;
  white-space: pre-wrap;
  word-break: break-word;
}
</style>
