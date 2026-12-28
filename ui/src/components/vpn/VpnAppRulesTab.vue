<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="app-rules-panel" data-testid="vpn-app-rules-tab">
    <!-- Real Exit IP & Region Insights Card -->
    <v-card variant="outlined" class="pa-4 mb-4 arp-exit-card" data-testid="vpn-real-exit-card">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2">
        <div class="d-flex align-center ga-3">
          <span class="arp-icon-badge">
            <v-icon color="primary" size="18">mdi-earth</v-icon>
          </span>
          <div>
            <div class="text-subtitle-2 font-weight-semibold">
              {{ t('mh.vpn.appRules.exitInsightTitle') }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.appRules.exitInsightSubtitle') }}
            </div>
          </div>
        </div>
        <div class="d-flex align-center ga-2 flex-wrap">
          <v-chip size="small" variant="tonal" color="primary" class="mh-mono" data-testid="vpn-real-exit-ip">
            {{ exitIp || t('mh.vpn.appRules.exitUnknown') }}
          </v-chip>
          <v-chip v-if="exitRegion" size="small" variant="tonal" color="success" data-testid="vpn-real-exit-region">
            {{ exitRegion }}
          </v-chip>
        </div>
      </div>
    </v-card>

    <!-- Rule Builder Card -->
    <section class="arp-card">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div>
          <h3 class="text-subtitle-1 font-weight-semibold mb-0">
            {{ t('mh.vpn.appRules.title') }}
          </h3>
          <p class="text-caption text-medium-emphasis mb-0">
            {{ t('mh.vpn.appRules.subtitle') }}
          </p>
        </div>
        <v-btn
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-content-save-outline"
          :loading="saving"
          data-testid="app-rules-save-btn"
          @click="save"
        >
          {{ t('common.save') }}
        </v-btn>
      </div>

      <v-alert v-if="error" type="error" variant="tonal" density="compact" class="mb-3">
        {{ error }}
      </v-alert>
      <v-alert v-if="savedNotice" type="success" variant="tonal" density="compact" class="mb-3">
        {{ savedNotice }}
      </v-alert>

      <!-- Quick App Preset Chips -->
      <div class="arp-presets-row mb-3">
        <span class="text-caption text-medium-emphasis">{{ t('mh.vpn.appRules.presets') }}:</span>
        <v-chip
          v-for="preset in APP_PRESETS"
          :key="preset.process_name"
          size="x-small"
          variant="outlined"
          prepend-icon="mdi-plus"
          :data-testid="`app-rule-preset-${preset.display_name}`"
          @click="addPreset(preset)"
        >
          {{ preset.display_name }} ({{ preset.action }})
        </v-chip>
      </div>

      <!-- Add Custom Process Rule Form -->
      <v-row dense class="mb-3">
        <v-col cols="12" sm="4">
          <v-text-field
            v-model="draftProcess"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.appRules.processName')"
            placeholder="WeChat.exe / curl"
            data-testid="app-rule-process-input"
          />
        </v-col>
        <v-col cols="12" sm="3">
          <v-text-field
            v-model="draftDisplay"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.vpn.appRules.displayName')"
            placeholder="WeChat"
            data-testid="app-rule-display-input"
          />
        </v-col>
        <v-col cols="12" sm="3">
          <v-select
            v-model="draftAction"
            :items="actionChoices"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.vpn.appRules.action')"
            data-testid="app-rule-action-select"
          />
        </v-col>
        <v-col cols="12" sm="2" class="d-flex align-center">
          <v-btn
            block
            size="small"
            variant="tonal"
            color="primary"
            prepend-icon="mdi-plus"
            :disabled="!draftProcess.trim()"
            data-testid="app-rule-add-btn"
            @click="addCustomRule"
          >
            {{ t('mh.vpn.rules.add') }}
          </v-btn>
        </v-col>
      </v-row>

      <!-- Rules Table -->
      <div v-if="rules.length > 0" class="arp-table-wrap">
        <v-table density="compact" data-testid="app-rules-table">
          <thead>
            <tr>
              <th>{{ t('mh.vpn.appRules.enabled') }}</th>
              <th>{{ t('mh.vpn.appRules.displayName') }}</th>
              <th>{{ t('mh.vpn.appRules.processName') }}</th>
              <th>{{ t('mh.vpn.appRules.action') }}</th>
              <th class="text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="rule in rules" :key="rule.id" :data-testid="`app-rule-row-${rule.process_name}`">
              <td>
                <v-checkbox
                  v-model="rule.enabled"
                  density="compact"
                  hide-details
                  color="primary"
                />
              </td>
              <td class="font-weight-medium">{{ rule.display_name || rule.process_name }}</td>
              <td class="mh-mono text-caption">{{ rule.process_name }}</td>
              <td>
                <v-select
                  v-model="rule.action"
                  :items="actionChoices"
                  density="compact"
                  variant="plain"
                  hide-details
                  style="max-width: 180px"
                />
              </td>
              <td class="text-right">
                <v-btn
                  icon="mdi-delete-outline"
                  size="x-small"
                  variant="text"
                  color="error"
                  @click="removeRule(rule.id)"
                />
              </td>
            </tr>
          </tbody>
        </v-table>
      </div>
      <div v-else class="arp-empty text-caption text-medium-emphasis text-center">
        {{ t('mh.vpn.appRules.empty') }}
      </div>

      <!-- Applied App Routing Rules Preview -->
      <v-card v-if="compiledRules.length > 0" variant="flat" class="arp-preview pa-3 mt-3" data-testid="app-rules-preview">
        <div class="text-caption font-weight-semibold mb-1">
          {{ t('mh.vpn.appRules.compiledPreview') }}
        </div>
        <pre class="arp-preview-code mh-mono text-caption mb-0">{{ compiledRules.join('\n') }}</pre>
      </v-card>
    </section>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getPlatformAdapter, type VpnAppRule, type VpnAppRulesResponse } from '@/platform'

const APP_PRESETS: Array<Omit<VpnAppRule, 'id' | 'enabled'>> = [
  { process_name: 'WeChat.exe', display_name: 'WeChat', action: 'DIRECT' },
  { process_name: 'steam.exe', display_name: 'Steam', action: 'DIRECT' },
  { process_name: 'docker', display_name: 'Docker', action: 'PROXY' },
  { process_name: 'chrome', display_name: 'Chrome', action: 'PROXY' },
  { process_name: 'curl', display_name: 'curl', action: 'PROXY' },
  { process_name: 'ssh', display_name: 'SSH', action: 'DIRECT' },
]

const props = withDefaults(
  defineProps<{
    groupNames?: string[]
    exitIp?: string | null
    exitRegion?: string | null
    loadRules?: (() => Promise<VpnAppRulesResponse>) | null
    saveRules?: ((rules: VpnAppRule[]) => Promise<VpnAppRulesResponse>) | null
  }>(),
  {
    groupNames: () => [],
    exitIp: null,
    exitRegion: null,
    loadRules: null,
    saveRules: null,
  },
)

const { t } = useI18n()
const rules = ref<VpnAppRule[]>([])
const draftProcess = ref('')
const draftDisplay = ref('')
const draftAction = ref('DIRECT')
const saving = ref(false)
const error = ref('')
const savedNotice = ref('')

const actionChoices = computed(() => {
  const base = ['DIRECT', 'PROXY', 'REJECT']
  for (const g of props.groupNames) {
    if (g && !base.includes(g)) base.push(g)
  }
  return base
})

function sanitizeProcessToken(raw?: string | null): string {
  return String(raw ?? '').trim().replace(/[,\r\n]/g, '')
}

const compiledRules = computed(() =>
  rules.value
    .filter((r) => r.enabled && sanitizeProcessToken(r.process_name).length > 0)
    .map((r) => `PROCESS-NAME,${sanitizeProcessToken(r.process_name)},${sanitizeProcessToken(r.action)}`),
)

function addPreset(preset: Omit<VpnAppRule, 'id' | 'enabled'>) {
  if (rules.value.some((r) => r.process_name.toLowerCase() === preset.process_name.toLowerCase())) {
    return
  }
  rules.value.push({
    id: crypto?.randomUUID?.() ?? `app-${Date.now()}-${rules.value.length}`,
    process_name: preset.process_name,
    display_name: preset.display_name,
    action: preset.action,
    enabled: true,
  })
}

function addCustomRule() {
  const proc = sanitizeProcessToken(draftProcess.value)
  if (!proc) return
  rules.value.push({
    id: crypto?.randomUUID?.() ?? `app-${Date.now()}-${rules.value.length}`,
    process_name: proc,
    display_name: draftDisplay.value.trim() || proc,
    action: sanitizeProcessToken(draftAction.value) || 'DIRECT',
    enabled: true,
  })
  draftProcess.value = ''
  draftDisplay.value = ''
}

function removeRule(id: string) {
  rules.value = rules.value.filter((r) => r.id !== id)
}

async function load() {
  error.value = ''
  try {
    const res = props.loadRules
      ? await props.loadRules()
      : await getPlatformAdapter().localVpn.getAppRules()
    rules.value = Array.isArray(res?.rules)
      ? res.rules.map((r) => {
          const rec = r as VpnAppRule & { policy?: string }
          return {
            ...rec,
            process_name: String(rec.process_name ?? ''),
            display_name: String(rec.display_name ?? rec.process_name ?? ''),
            action: String(rec.action ?? rec.policy ?? 'DIRECT'),
            enabled: rec.enabled !== false,
          }
        })
      : []
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function save() {
  saving.value = true
  error.value = ''
  savedNotice.value = ''
  try {
    const sanitized = rules.value
      .map((r) => ({
        ...r,
        process_name: sanitizeProcessToken(r.process_name),
        display_name: r.display_name.trim() || sanitizeProcessToken(r.process_name),
        action: sanitizeProcessToken(r.action) || 'DIRECT',
      }))
      .filter((r) => r.process_name.length > 0)
    const res = props.saveRules
      ? await props.saveRules(sanitized)
      : await getPlatformAdapter().localVpn.saveAppRules(sanitized)
    rules.value = res.rules
    savedNotice.value = t('mh.vpn.appRules.saved')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    saving.value = false
  }
}

watch(
  () => props.loadRules,
  () => {
    void load()
  },
)

onMounted(() => {
  void load()
})
</script>

<style scoped>
.app-rules-panel {
  width: 100%;
  min-width: 0;
}
.arp-icon-badge {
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
.arp-card {
  padding: 16px 18px;
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}
.arp-presets-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}
.arp-table-wrap {
  border-radius: 10px;
  border: 1px solid var(--mh-hairline);
  overflow: hidden;
  background: var(--mh-surface);
}
.arp-empty {
  padding: 20px 16px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}
.arp-preview {
  border-radius: 10px !important;
  border: 1px solid var(--mh-border-strong) !important;
  background: var(--mh-surface-subtle) !important;
  box-shadow: var(--mh-tile-shadow) !important;
}
.arp-preview-code {
  line-height: 1.5;
  overflow-x: auto;
  color: rgb(var(--v-theme-on-surface));
}
</style>
