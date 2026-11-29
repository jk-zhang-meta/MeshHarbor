<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div>
    <!-- Core Policies: visible upfront (cards on desktop, compact summary panels on phone). -->
    <component
      :is="xs ? VExpansionPanels : 'div'"
      :class="{ 'd-flex flex-column ga-4': !xs }"
      :multiple="xs || undefined"
    >
      <SettingsGate :title="t('mh.settings.workspace')" :summary="tenantStore.current?.name ?? ''">
        <v-text-field
          :model-value="tenantStore.current?.name"
          :label="t('mh.settings.workspaceName')"
          disabled
        />
        <v-text-field
          :model-value="tenantStore.current?.slug"
          :label="t('mh.settings.slug')"
          disabled
        />
      </SettingsGate>

      <!-- Fleet RPC gate 1: governs every device in the org (needs MANAGE_TENANT). -->
      <SettingsGate
        :title="t('mh.settings.exec.title')"
        icon="mdi-console-network-outline"
        :summary="onOff(agentStore.orgExecEnabled)"
      >
        <v-alert
          type="warning"
          variant="tonal"
          density="compact"
          class="mb-4"
          icon="mdi-shield-alert-outline"
        >
          <i18n-t keypath="mh.settings.exec.warn" tag="span" scope="global">
            <template #perm><strong>EXEC_DEVICE</strong></template>
            <template #root><strong>root</strong></template>
            <template #system><strong>SYSTEM</strong></template>
            <template #user><strong>{{ t('mh.settings.exec.signedInUser') }}</strong></template>
          </i18n-t>
        </v-alert>

        <v-switch
          :model-value="agentStore.orgExecEnabled === true"
          :loading="saving"
          :disabled="saving || agentStore.orgExecEnabled === null"
          color="primary"
          density="compact"
          hide-details
          :label="t('mh.settings.exec.allow')"
          @update:model-value="onToggle"
        />
        <div class="text-caption text-medium-emphasis mt-1">
          <i18n-t keypath="mh.settings.offDeviceGate" tag="span" scope="global">
            <template #setting><code>exec_enabled</code></template>
          </i18n-t>
        </div>

        <v-alert v-if="error" type="error" variant="tonal" density="compact" class="mt-3">
          {{ error }}
        </v-alert>
      </SettingsGate>

      <!-- MeshHarbor SSH gate 1: interactive sessions, separate from diagnostic exec. -->
      <SettingsGate
        :title="t('mh.settings.ssh.title')"
        icon="mdi-console-network-outline"
        :summary="onOff(agentStore.orgSshEnabled)"
      >
        <v-alert
          type="warning"
          variant="tonal"
          density="compact"
          class="mb-4"
          icon="mdi-shield-alert-outline"
        >
          <i18n-t keypath="mh.settings.ssh.warn" tag="span" scope="global">
            <template #perm><strong>SSH_DEVICE</strong></template>
          </i18n-t>
        </v-alert>

        <v-switch
          :model-value="agentStore.orgSshEnabled === true"
          :loading="savingSsh"
          :disabled="savingSsh || agentStore.orgSshEnabled === null"
          color="primary"
          density="compact"
          hide-details
          :label="t('mh.settings.ssh.allow')"
          @update:model-value="onToggleSsh"
        />
        <div class="text-caption text-medium-emphasis mt-1">
          <i18n-t keypath="mh.settings.offDeviceGate" tag="span" scope="global">
            <template #setting><code>ssh_enabled</code></template>
          </i18n-t>
        </div>

        <v-alert v-if="sshError" type="error" variant="tonal" density="compact" class="mt-3">
          {{ sshError }}
        </v-alert>
      </SettingsGate>

      <!-- FR-101 P4b — remote-desktop session duration & idle limits. -->
      <SettingsGate
        :title="t('mh.settings.lim.title')"
        icon="mdi-timer-sand"
        :summary="limitsSummary"
        data-testid="org-rc-limits-card"
      >
        <v-select
          :model-value="agentStore.orgRcMaxSessionSecs === undefined ? null : agentStore.orgRcMaxSessionSecs ?? 0"
          :items="maxSessionOptions()"
          :label="t('mh.settings.lim.max')"
          :loading="savingMaxSession"
          :disabled="savingMaxSession || agentStore.orgRcMaxSessionSecs === undefined"
          density="compact"
          hide-details
          style="max-width: 320px"
          data-testid="org-rc-max-session"
          @update:model-value="onMaxSession"
        />
        <div class="text-caption text-medium-emphasis mt-1">
          {{ t('mh.settings.lim.maxHint') }}
        </div>
        <v-alert v-if="maxSessionError" type="error" variant="tonal" density="compact" class="mt-3">
          {{ maxSessionError }}
        </v-alert>

        <v-select
          :model-value="agentStore.orgRcIdleSecs === undefined ? null : agentStore.orgRcIdleSecs ?? 0"
          :items="idleOptions()"
          :label="t('mh.settings.lim.idle')"
          :loading="savingIdle"
          :disabled="savingIdle || agentStore.orgRcIdleSecs === undefined"
          density="compact"
          hide-details
          class="mt-4"
          style="max-width: 320px"
          data-testid="org-rc-idle"
          @update:model-value="onIdle"
        />
        <div class="text-caption text-medium-emphasis mt-1">
          {{ t('mh.settings.lim.idleHint') }}
        </div>
        <v-alert v-if="idleError" type="error" variant="tonal" density="compact" class="mt-3">
          {{ idleError }}
        </v-alert>
      </SettingsGate>
    </component>

    <!-- Advanced Policies: collapsed by default so routine policy review stays calm. -->
    <v-expansion-panels
      v-model="advancedOpen"
      class="mt-4"
      data-testid="settings-advanced-policies"
    >
      <v-expansion-panel value="advanced">
        <v-expansion-panel-title data-testid="settings-advanced-toggle">
          <div class="d-flex align-center ga-2 w-100" style="min-width: 0">
            <v-icon icon="mdi-tune-variant" color="primary" size="small" />
            <div style="min-width: 0">
              <div class="font-weight-medium">{{ t('mh.settings.advancedTitle') }}</div>
              <div class="text-caption text-medium-emphasis text-wrap">
                {{ t('mh.settings.advancedHint') }}
              </div>
            </div>
            <v-spacer />
            <span
              v-if="advancedSummary"
              class="text-caption text-medium-emphasis text-right mr-2 d-none d-sm-inline"
              data-testid="settings-advanced-summary"
            >
              {{ advancedSummary }}
            </span>
          </div>
        </v-expansion-panel-title>

        <v-expansion-panel-text>
          <div class="d-flex flex-column ga-5 pt-2">
            <!-- FR-94 — Windows SYSTEM execution requirement (hidden on older servers). -->
            <section v-if="agentStore.orgExecRequireSystem !== null">
              <v-switch
                :model-value="agentStore.orgExecRequireSystem === true"
                :loading="savingRequire"
                :disabled="savingRequire || agentStore.orgExecEnabled === null"
                color="primary"
                density="compact"
                hide-details
                :label="t('mh.settings.exec.requireSystem')"
                data-testid="exec-require-system"
                @update:model-value="onToggleRequireSystem"
              />
              <div class="text-caption text-medium-emphasis mt-1">
                <i18n-t keypath="mh.settings.exec.requireSystemHint" tag="span" scope="global">
                  <template #cmd><code>meshharbord anchor create</code></template>
                </i18n-t>
              </div>
              <v-alert
                v-if="requireError"
                type="error"
                variant="tonal"
                density="compact"
                class="mt-3"
              >
                {{ requireError }}
              </v-alert>
              <v-divider class="mt-4" />
            </section>

            <!-- FR-101 P2 — RC Session Policy (clipboard / files / audio). -->
            <section data-testid="org-rc-session-card">
              <div class="d-flex align-center ga-2 mb-2">
                <v-icon icon="mdi-shield-lock-outline" color="primary" size="small" />
                <span class="text-subtitle-1 font-weight-medium">{{ t('mh.settings.rc.title') }}</span>
                <v-chip v-if="rcFeaturesSummary" size="x-small" variant="tonal" class="ml-1">
                  {{ rcFeaturesSummary }}
                </v-chip>
              </div>
              <p class="text-body-2 text-medium-emphasis mb-3">
                <i18n-t keypath="mh.settings.rc.body" tag="span" scope="global">
                  <template #ask><strong>{{ t('mh.settings.rc.askWord') }}</strong></template>
                </i18n-t>
              </p>
              <v-select
                v-for="f in rcFeatureRows()"
                :key="f.key"
                :model-value="agentStore.orgRcSessionPolicy?.[f.key] ?? null"
                :items="rcPolicyItems()"
                :label="f.label"
                :loading="savingRcFeature === f.key"
                :disabled="savingRcFeature !== null || agentStore.orgRcSessionPolicy === null"
                density="compact"
                hide-details
                class="mb-3"
                style="max-width: 320px"
                :data-testid="`org-rc-session-${f.key}`"
                @update:model-value="(v: RcFeaturePolicy | null) => onRcFeature(f.key, v)"
              />
              <div class="text-caption text-medium-emphasis mt-1">
                <i18n-t keypath="mh.settings.rc.hint" tag="span" scope="global">
                  <template #a><code>rc_clipboard</code></template>
                  <template #b><code>rc_files</code></template>
                  <template #c><code>rc_audio</code></template>
                </i18n-t>
              </div>
              <v-alert v-if="rcSessionError" type="error" variant="tonal" density="compact" class="mt-3">
                {{ rcSessionError }}
              </v-alert>
            </section>

            <v-divider />

            <!-- FR-92 — Keep busy policy, default pattern, and collapsible history. -->
            <section data-testid="org-keep-busy-card">
              <div class="d-flex align-center ga-2 mb-2">
                <v-icon icon="mdi-cursor-default-gesture-outline" color="primary" size="small" />
                <span class="text-subtitle-1 font-weight-medium">{{ t('mh.settings.kb.title') }}</span>
                <v-chip v-if="keepBusySummary" size="x-small" variant="tonal" class="ml-1">
                  {{ keepBusySummary }}
                </v-chip>
              </div>
              <p class="text-body-2 text-medium-emphasis mb-3">
                {{ t('mh.settings.kb.body') }}
              </p>
              <v-switch
                :model-value="agentStore.orgKeepBusyDenied === false"
                :loading="savingKeepBusy"
                :disabled="savingKeepBusy || agentStore.orgKeepBusyDenied === null"
                color="primary"
                density="compact"
                hide-details
                :label="t('mh.settings.kb.allow')"
                data-testid="org-keep-busy-switch"
                @update:model-value="onToggleKeepBusy"
              />
              <div class="text-caption text-medium-emphasis mt-1">
                <i18n-t keypath="mh.settings.kb.hint" tag="span" scope="global">
                  <template #setting><code>keep_busy_enabled</code></template>
                </i18n-t>
              </div>

              <v-select
                :model-value="agentStore.orgKeepBusyDefaultPattern ?? 'circle'"
                :items="patternItems"
                :label="t('keepBusy.defaultPattern.label')"
                :loading="savingKeepBusyPattern"
                :disabled="savingKeepBusyPattern || agentStore.orgKeepBusyDenied === null"
                density="compact"
                hide-details
                class="mt-4"
                style="max-width: 320px"
                data-testid="org-keep-busy-default-pattern"
                @update:model-value="onDefaultPattern"
              />
              <div class="text-caption text-medium-emphasis mt-1">
                {{ t('keepBusy.defaultPattern.hint') }}
              </div>

              <v-alert v-if="keepBusyError" type="error" variant="tonal" density="compact" class="mt-3">
                {{ keepBusyError }}
              </v-alert>

              <v-expansion-panels
                v-model="keepBusyHistoryOpen"
                variant="accordion"
                class="mt-4"
                data-testid="org-keep-busy-history-panel"
              >
                <v-expansion-panel value="history">
                  <v-expansion-panel-title density="compact">
                    <v-icon icon="mdi-history" size="small" class="mr-2" />
                    {{ t('mh.settings.kb.historyTitle') }}
                  </v-expansion-panel-title>
                  <v-expansion-panel-text>
                    <KeepBusyHistorySection :tenant-id="tenantId" />
                  </v-expansion-panel-text>
                </v-expansion-panel>
              </v-expansion-panels>
            </section>
          </div>
        </v-expansion-panel-text>
      </v-expansion-panel>
    </v-expansion-panels>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useDisplay } from 'vuetify'
import { VExpansionPanels } from 'vuetify/components'
import { useTenantStore } from '@/stores/tenant'
import { useAgentStore, type RcFeaturePolicy, type RcSessionPolicy } from '@/stores/agents'
import { KEEP_BUSY_PATTERNS } from '@/composables/keepBusy'
import KeepBusyHistorySection from '@/components/admin/KeepBusyHistorySection.vue'
import SettingsGate from '@/components/admin/SettingsGate.vue'

const props = defineProps<{ tenantId: string }>()
const { t } = useI18n()
const tenantStore = useTenantStore()
const agentStore = useAgentStore()
const { xs } = useDisplay()

const advancedOpen = ref<string[]>([])
const keepBusyHistoryOpen = ref<string[]>([])

const saving = ref(false)
const error = ref<string | null>(null)

const savingSsh = ref(false)
const sshError = ref<string | null>(null)

async function onToggle(v: boolean | null) {
  saving.value = true
  error.value = null
  try {
    await agentStore.setOrgExecEnabled(props.tenantId, v === true)
  } catch (e) {
    error.value = (e as Error).message
  } finally {
    saving.value = false
  }
}

const savingRequire = ref(false)
const requireError = ref<string | null>(null)

async function onToggleRequireSystem(v: boolean | null) {
  savingRequire.value = true
  requireError.value = null
  try {
    await agentStore.setOrgExecRequireSystem(props.tenantId, v === true)
  } catch (e) {
    requireError.value = (e as Error).message
  } finally {
    savingRequire.value = false
  }
}

async function onToggleSsh(v: boolean | null) {
  savingSsh.value = true
  sshError.value = null
  try {
    await agentStore.setOrgSshEnabled(props.tenantId, v === true)
  } catch (e) {
    sshError.value = (e as Error).message
  } finally {
    savingSsh.value = false
  }
}

const savingKeepBusy = ref(false)
const keepBusyError = ref<string | null>(null)

async function onToggleKeepBusy(allow: boolean | null) {
  savingKeepBusy.value = true
  keepBusyError.value = null
  try {
    await agentStore.setOrgKeepBusyDenied(props.tenantId, allow !== true)
  } catch (e) {
    keepBusyError.value = (e as Error).message
  } finally {
    savingKeepBusy.value = false
  }
}

const patternItems = KEEP_BUSY_PATTERNS.map((p) => ({ title: p.label, value: p.id }))
const savingKeepBusyPattern = ref(false)

async function onDefaultPattern(pattern: string | null) {
  if (!pattern) return
  savingKeepBusyPattern.value = true
  keepBusyError.value = null
  try {
    await agentStore.setOrgKeepBusyDefaultPattern(props.tenantId, pattern)
  } catch (e) {
    keepBusyError.value = (e as Error).message
  } finally {
    savingKeepBusyPattern.value = false
  }
}

const rcFeatureRows = (): { key: keyof RcSessionPolicy; label: string; short: string }[] => [
  { key: 'clipboard', label: t('mh.settings.rc.clipboard'), short: t('mh.settings.rc.clipboard') },
  { key: 'files', label: t('mh.settings.rc.fileTransfer'), short: t('mh.settings.rc.files') },
  { key: 'audio', label: t('mh.settings.rc.audio'), short: t('mh.settings.rc.audioShort') },
]
const rcPolicyItems = (): { title: string; value: RcFeaturePolicy }[] => [
  { title: t('mh.settings.rc.on'), value: 'on' },
  { title: t('mh.settings.rc.ask'), value: 'ask' },
  { title: t('mh.settings.rc.off'), value: 'off' },
]
const savingRcFeature = ref<keyof RcSessionPolicy | null>(null)
const rcSessionError = ref<string | null>(null)

async function onRcFeature(key: keyof RcSessionPolicy, value: RcFeaturePolicy | null) {
  if (!value) return
  savingRcFeature.value = key
  rcSessionError.value = null
  try {
    await agentStore.setOrgRcSessionPolicy(props.tenantId, { [key]: value })
  } catch (e) {
    rcSessionError.value = (e as Error).message
  } finally {
    savingRcFeature.value = null
  }
}

function durationLabel(secs: number): string {
  if (secs === 0) return t('mh.settings.lim.none')
  if (secs === 60 * 60) return t('mh.settings.lim.hour')
  if (secs % 3600 === 0) {
    const h = secs / 3600
    return t('mh.settings.lim.hours', { n: h }, h)
  }
  const m = Math.round(secs / 60)
  return t('mh.settings.lim.minutes', { n: m }, m)
}
const presets = (values: number[]): { title: string; value: number }[] =>
  values.map((value) => ({ title: durationLabel(value), value }))
const maxSessionItems = (): { title: string; value: number }[] =>
  presets([0, 30 * 60, 60 * 60, 2 * 60 * 60, 4 * 60 * 60, 8 * 60 * 60, 24 * 60 * 60])
function maxSessionOptions(): { title: string; value: number }[] {
  const cur = agentStore.orgRcMaxSessionSecs
  const items = maxSessionItems()
  if (typeof cur === 'number' && cur > 0 && !items.some((i) => i.value === cur)) {
    const m = Math.round(cur / 60)
    return [...items, { title: t('mh.settings.lim.minutes', { n: m }, m), value: cur }]
  }
  return items
}
const savingMaxSession = ref(false)
const maxSessionError = ref<string | null>(null)

async function onMaxSession(secs: number | null) {
  if (secs === null) return
  savingMaxSession.value = true
  maxSessionError.value = null
  try {
    await agentStore.setOrgRcMaxSessionSecs(props.tenantId, secs === 0 ? null : secs)
  } catch (e) {
    maxSessionError.value = (e as Error).message
  } finally {
    savingMaxSession.value = false
  }
}

const idleItems = (): { title: string; value: number }[] =>
  presets([0, 5 * 60, 15 * 60, 30 * 60, 60 * 60, 2 * 60 * 60])
function idleOptions(): { title: string; value: number }[] {
  const cur = agentStore.orgRcIdleSecs
  const items = idleItems()
  if (typeof cur === 'number' && cur > 0 && !items.some((i) => i.value === cur)) {
    const m = Math.round(cur / 60)
    return [...items, { title: t('mh.settings.lim.minutes', { n: m }, m), value: cur }]
  }
  return items
}
const savingIdle = ref(false)
const idleError = ref<string | null>(null)

async function onIdle(secs: number | null) {
  if (secs === null) return
  savingIdle.value = true
  idleError.value = null
  try {
    await agentStore.setOrgRcIdleSecs(props.tenantId, secs === 0 ? null : secs)
  } catch (e) {
    idleError.value = (e as Error).message
  } finally {
    savingIdle.value = false
  }
}

function onOff(v: boolean | null): string {
  return v === null ? '' : v ? t('mh.settings.rc.on') : t('mh.settings.rc.off')
}
function joinParts(parts: string[]): string {
  return parts.map((p) => p.replace(/ /g, ' ')).join(' · ')
}
const keepBusySummary = computed(() =>
  agentStore.orgKeepBusyDenied === null
    ? ''
    : agentStore.orgKeepBusyDenied
      ? t('mh.settings.kb.notAllowed')
      : t('mh.settings.kb.allowed'),
)
const rcFeaturesSummary = computed(() => {
  const p = agentStore.orgRcSessionPolicy
  if (!p) return ''
  const limited = rcFeatureRows()
    .filter((f) => p[f.key] === 'ask' || p[f.key] === 'off')
    .map((f) => `${f.short}: ${t(`mh.settings.rc.pol.${p[f.key]}`)}`)
  return limited.length ? joinParts(limited) : t('mh.settings.rc.allOn')
})
const limitsSummary = computed(() => {
  const max = agentStore.orgRcMaxSessionSecs
  const idle = agentStore.orgRcIdleSecs
  if (max === undefined && idle === undefined) return ''
  const parts: string[] = []
  if (typeof max === 'number' && max > 0) {
    parts.push(t('mh.settings.lim.maxPart', { d: maxSessionOptions().find((i) => i.value === max)?.title }))
  }
  if (typeof idle === 'number' && idle > 0) {
    parts.push(t('mh.settings.lim.idlePart', { d: idleOptions().find((i) => i.value === idle)?.title }))
  }
  return parts.length ? joinParts(parts) : t('mh.settings.lim.noLimits')
})
const advancedSummary = computed(() => {
  const parts = [rcFeaturesSummary.value, keepBusySummary.value].filter(Boolean)
  return parts.join(' · ')
})

onMounted(() => {
  void agentStore.fetchOrgRcSessionLimits(props.tenantId)
  void agentStore.fetchOrgExecEnabled(props.tenantId)
  void agentStore.fetchOrgSshEnabled(props.tenantId)
  void agentStore.fetchOrgKeepBusyDenied(props.tenantId)
  void agentStore.fetchOrgRcSessionPolicy(props.tenantId)
})
</script>
