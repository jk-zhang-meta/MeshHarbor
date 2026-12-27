<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Temporary devices: invite a machine for a while with an 8-digit code (no
     account on that side), make an enrolled device temporary, renew, end by
     hand — and the full history of every invitation, which is never deleted.

     The code is shown exactly ONCE, in the create response; the list can
     never return it. -->
<template>
  <v-card v-if="available" data-testid="temp-devices">
    <v-card-title class="d-flex align-center flex-wrap ga-2">
      <v-icon icon="mdi-timer-sand" color="primary" class="mr-1" />
      <span>{{ t('tempDevices.title') }}</span>
      <v-spacer />
      <v-btn
        icon="mdi-refresh"
        size="small"
        variant="text"
        :loading="loadingList"
        :aria-label="t('tempDevices.refresh')"
        :title="t('tempDevices.refresh')"
        @click="refresh"
      />
      <v-btn size="small" variant="tonal" prepend-icon="mdi-swap-horizontal" @click="openConvert">
        {{ t('tempDevices.convert') }}
      </v-btn>
      <v-btn color="primary" size="small" prepend-icon="mdi-account-plus" data-testid="temp-invite" @click="openCreate">
        {{ t('tempDevices.invite') }}
      </v-btn>
    </v-card-title>
    <v-card-text>
      <p class="text-body-2 text-medium-emphasis mb-2">{{ t('tempDevices.intro') }}</p>
      <p class="text-caption text-medium-emphasis mb-3">{{ t('deviceFeatures.hostDecides') }}</p>
      <v-btn-toggle v-model="filter" density="compact" mandatory class="mb-3" color="primary" variant="outlined">
        <v-btn value="active" size="small" data-testid="temp-filter-active">
          {{ t('tempDevices.filter.active') }}
          <v-chip v-if="activeRowsCount > 0" size="x-small" variant="tonal" color="primary" class="ml-1">
            {{ activeRowsCount }}
          </v-chip>
        </v-btn>
        <v-btn value="all" size="small" data-testid="temp-filter-all">
          {{ t('tempDevices.filter.all') }}
          <v-chip v-if="rows.length > 0" size="x-small" variant="tonal" class="ml-1">
            {{ rows.length }}
          </v-chip>
        </v-btn>
      </v-btn-toggle>
      <v-table v-if="shown.length" density="compact" class="table-stack-xs">
        <thead>
          <tr>
            <th>{{ t('tempDevices.col.device') }}</th>
            <th>{{ t('tempDevices.col.state') }}</th>
            <th>{{ t('tempDevices.col.until') }}</th>
            <th>{{ t('deviceFeatures.title') }}</th>
            <th>{{ t('tempDevices.col.history') }}</th>
            <th class="text-right">{{ t('tempDevices.col.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in shown" :key="r.id" :data-testid="`temp-row-${r.id}`">
            <td>
              <div class="d-flex align-center flex-wrap ga-1">
                <span class="font-weight-medium">{{ r.device_name || r.label || t('tempDevices.notJoined') }}</span>
                <v-btn
                  v-if="r.device_name"
                  :icon="copiedKey === `name:${r.id}` ? 'mdi-check' : 'mdi-content-copy'"
                  size="x-small"
                  variant="text"
                  density="compact"
                  :color="copiedKey === `name:${r.id}` ? 'success' : undefined"
                  data-testid="temp-copy-name-btn"
                  :aria-label="t('mh.dev.copyNameFor', { name: r.device_name })"
                  :title="copiedKey === `name:${r.id}` ? t('tempDevices.copied') : t('mh.dev.copyNameTip', { name: r.device_name })"
                  @click="copyText(r.device_name, `name:${r.id}`)"
                />
                <v-chip v-if="r.converted" size="x-small" variant="outlined">{{ t('tempDevices.converted') }}</v-chip>
                <v-chip v-if="r.gpu_server" size="x-small" color="info" variant="tonal" prepend-icon="mdi-expansion-card">{{ t('tempDevices.gpuServerBadge') }}</v-chip>
              </div>
              <div v-if="r.label && r.device_name" class="text-caption text-medium-emphasis">{{ r.label }}</div>
              <div v-if="r.device_os" class="text-caption text-medium-emphasis">{{ r.device_os }}</div>
            </td>
            <td :data-label="t('tempDevices.col.state')">
              <div class="d-flex align-center flex-wrap ga-1">
                <v-chip size="x-small" :color="stateColor(r)" variant="tonal" :data-testid="`temp-state-${r.id}`">
                  {{ stateText(r) }}
                </v-chip>
                <v-chip
                  v-if="isExpiringSoon(r)"
                  size="x-small"
                  color="warning"
                  variant="tonal"
                  :data-testid="`temp-expiring-${r.id}`"
                >
                  {{ t('tempDevices.expiringSoon') }}
                </v-chip>
                <v-chip v-if="r.removal_pending" size="x-small" color="warning" variant="outlined">
                  {{ t('tempDevices.removalPending') }}
                </v-chip>
              </div>
              <div v-if="phaseHint(r)" class="text-caption text-medium-emphasis mt-1">
                {{ phaseHint(r) }}
              </div>
              <div v-if="r.state === 'ended'" class="text-caption text-medium-emphasis mt-1">
                {{ reasonText(r) }} · {{ fmt(r.ended_at_ms) }}
              </div>
            </td>
            <td :data-label="t('tempDevices.col.until')">
              <!-- State is independent: selected features do not claim the host is online. -->
              {{ fmt(r.access_until_ms) }}
              <div v-if="r.state !== 'ended'" class="text-caption text-medium-emphasis">
                {{ t('tempDevices.left', { left: remaining(r.access_until_ms) }) }}
              </div>
            </td>
            <td :data-label="t('deviceFeatures.title')">
              <DeviceFeatureSummary :features="r.features" :revocation-pending="r.revocation_pending" />
            </td>
            <td :data-label="t('tempDevices.col.history')" class="text-caption">
              <div>{{ t('tempDevices.created', { when: fmt(r.created_at_ms) }) }}</div>
              <div v-if="r.redeemed_at_ms">{{ t('tempDevices.joined', { when: fmt(r.redeemed_at_ms) }) }}</div>
              <div v-for="(x, i) in r.renewals" :key="i">
                {{ t('tempDevices.renewedLine', { when: fmt(x.at_ms), until: fmt(x.until_ms) }) }}
              </div>
            </td>
            <td class="text-right text-no-wrap">
              <template v-if="r.state !== 'ended'">
                <v-btn size="x-small" variant="text" :disabled="rowBusyId === r.id" @click="openRenew(r)">
                  {{ t('tempDevices.renew') }}
                </v-btn>
                <v-btn
                  v-if="r.state === 'enrolled' && r.agent_id && r.can_make_permanent !== false"
                  size="x-small"
                  variant="text"
                  :loading="rowBusyId === r.id"
                  :disabled="rowBusyId === r.id"
                  :data-testid="`temp-permanent-${r.id}`"
                  @click="askMakePermanent(r)"
                >
                  {{ t('tempDevices.permanent') }}
                </v-btn>
                <v-tooltip
                  v-else-if="r.state === 'enrolled' && r.agent_id && r.can_make_permanent === false"
                  :text="t('tempDevices.hostScopedHint')"
                  location="top"
                  max-width="280"
                >
                  <template #activator="{ props: tipProps }">
                    <v-icon
                      v-bind="tipProps"
                      icon="mdi-shield-lock-outline"
                      size="small"
                      class="mx-1 text-medium-emphasis"
                      :data-testid="`temp-host-scoped-${r.id}`"
                    />
                  </template>
                </v-tooltip>
                <v-btn
                  size="x-small"
                  variant="text"
                  color="error"
                  :loading="rowBusyId === r.id"
                  :disabled="rowBusyId === r.id"
                  :data-testid="`temp-revoke-${r.id}`"
                  @click="askRevoke(r)"
                >
                  {{ t('tempDevices.revoke') }}
                </v-btn>
              </template>
            </td>
          </tr>
        </tbody>
      </v-table>
      <div v-else class="text-center pa-4 text-medium-emphasis">{{ t('tempDevices.empty') }}</div>
      <v-alert v-if="error" type="error" variant="tonal" density="compact" class="mt-3">
        <div class="d-flex align-center justify-space-between ga-2">
          <span>{{ error }}</span>
          <v-btn size="x-small" variant="text" @click="refresh">{{ t('tempDevices.refresh') }}</v-btn>
        </div>
      </v-alert>
    </v-card-text>
  </v-card>

  <v-progress-linear v-else-if="loadingList" indeterminate />
  <v-alert v-else-if="available === false" type="info" variant="tonal">
    {{ t('mh.deviceInvitations.unavailable') }}
  </v-alert>

  <!-- Create: form with quick duration presets -> one-time code + live connection progress. -->
  <v-dialog v-model="createOpen" max-width="580" :persistent="!!created" :fullscreen="fullscreen">
    <v-card>
      <v-card-title class="d-flex align-center ga-2">
        <v-icon :icon="created ? 'mdi-key-variant' : 'mdi-account-plus'" color="primary" size="small" />
        <span>{{ created ? t('tempDevices.codeTitle') : t('tempDevices.invite') }}</span>
      </v-card-title>
      <v-card-text v-if="!created">
        <div class="text-caption text-medium-emphasis mb-1">{{ t('tempDevices.presets.label') }}</div>
        <div class="d-flex flex-wrap ga-2 mb-3">
          <v-chip
            v-for="preset in DURATION_PRESETS"
            :key="preset.key"
            size="small"
            :color="isPresetSelected(form, preset) ? 'primary' : undefined"
            :variant="isPresetSelected(form, preset) ? 'flat' : 'tonal'"
            :data-testid="`temp-preset-${preset.key}`"
            @click="applyPreset(form, preset)"
          >
            {{ t(`tempDevices.presets.${preset.key}`) }}
          </v-chip>
        </div>
        <duration-fields v-model:amount="form.amount" v-model:unit="form.unit" :units="units" :label="t('tempDevices.duration')" />
        <div v-if="createExpiryPreview" class="text-caption text-medium-emphasis mt-1 mb-2">
          {{ t('tempDevices.validUntilPreview', { until: createExpiryPreview }) }}
        </div>
        <v-text-field
          v-model="form.label"
          :label="t('tempDevices.label')"
          density="compact"
          class="mt-2"
          :hint="t('tempDevices.labelHint')"
          persistent-hint
        />
        <v-expansion-panels v-model="advancedOpen" variant="accordion" class="mt-3">
          <v-expansion-panel value="adv" elevation="0" class="temp-adv-panel">
            <v-expansion-panel-title class="text-body-2 py-2 px-3">
              {{ t('tempDevices.advancedOptions') }}
              <v-chip v-if="form.roles.length || form.gpu_server" size="x-small" color="primary" variant="tonal" class="ml-2">
                {{ form.roles.length + (form.gpu_server ? 1 : 0) }}
              </v-chip>
            </v-expansion-panel-title>
            <v-expansion-panel-text>
              <v-select
                v-model="form.roles"
                :items="roleItems"
                :label="t('tempDevices.roles')"
                :hint="t('tempDevices.rolesHint')"
                persistent-hint
                multiple
                chips
                density="compact"
              />
              <v-checkbox
                v-model="form.gpu_server"
                density="compact"
                hide-details
                :label="t('tempDevices.gpuServerLabel')"
                class="mt-2"
              />
              <p class="text-caption text-medium-emphasis mb-0">{{ t('tempDevices.gpuServerHint') }}</p>
            </v-expansion-panel-text>
          </v-expansion-panel>
        </v-expansion-panels>
        <v-alert v-if="formError" type="error" variant="tonal" density="compact" class="mt-3">{{ formError }}</v-alert>
      </v-card-text>
      <v-card-text v-else>
        <div class="code-big" data-testid="temp-code">{{ created.code }}</div>
        <div class="d-flex flex-wrap ga-2 mt-2">
          <v-btn
            color="primary"
            variant="tonal"
            size="small"
            class="flex-grow-1"
            data-testid="temp-copy-code"
            :prepend-icon="copiedKey === 'code' ? 'mdi-check' : 'mdi-content-copy'"
            @click="copyInviteCode"
          >
            {{ copiedKey === 'code' ? t('tempDevices.copied') : t('tempDevices.copy') }}
          </v-btn>
          <v-btn
            variant="outlined"
            size="small"
            class="flex-grow-1"
            data-testid="temp-copy-instructions"
            :prepend-icon="copiedKey === 'instructions' ? 'mdi-check' : 'mdi-text-box-outline'"
            @click="copyInviteInstructions"
          >
            {{ copiedKey === 'instructions' ? t('tempDevices.copied') : t('tempDevices.copyInstructions') }}
          </v-btn>
          <v-btn
            variant="outlined"
            size="small"
            data-testid="temp-copy-cli"
            :prepend-icon="copiedKey === 'cli' ? 'mdi-check' : 'mdi-console-line'"
            @click="copyInviteCli"
          >
            {{ copiedKey === 'cli' ? t('tempDevices.copied') : t('tempDevices.copyCli') }}
          </v-btn>
        </div>
        <v-alert v-if="copyError" type="warning" variant="tonal" density="compact" class="mt-2">
          {{ copyError }}
        </v-alert>
        <p class="text-body-2 mt-3 mb-1">{{ t('tempDevices.codeHow') }}</p>
        <p class="text-caption text-medium-emphasis mb-2">
          {{ t('tempDevices.codeCli') }} <code class="temp-cli-code">{{ created.join_command }}</code>
        </p>
        <v-alert type="info" variant="tonal" density="compact" class="mt-2">
          {{ t('tempDevices.codeOnce', { until: fmt(created.access_until_ms) }) }}
        </v-alert>

        <!-- Live 3s connection progress tracker -->
        <div class="live-tracker mt-3 pa-3" data-testid="temp-live-tracker">
          <div class="d-flex align-center justify-space-between mb-2">
            <span class="text-caption font-weight-medium">{{ t('tempDevices.liveTitle') }}</span>
            <v-chip size="x-small" :color="stateColor(liveRow)" variant="tonal" data-testid="temp-live-phase">
              {{ stateText(liveRow) }}
            </v-chip>
          </div>
          <div class="live-steps">
            <div v-for="step in liveSteps" :key="step.key" class="live-step d-flex align-center ga-2 text-body-2">
              <v-icon
                :icon="step.state === 'done' ? 'mdi-check-circle' : step.state === 'active' ? 'mdi-loading' : 'mdi-circle-outline'"
                :color="step.state === 'done' ? 'success' : step.state === 'active' ? 'primary' : 'grey'"
                size="16"
                :class="{ 'spin-icon mh-ambient-animation': step.state === 'active' }"
              />
              <span :class="step.state === 'pending' ? 'text-medium-emphasis' : ''">{{ step.label }}</span>
            </div>
          </div>
          <v-alert
            v-if="liveRow.connection_phase === 'online'"
            type="success"
            variant="tonal"
            density="compact"
            class="mt-2"
            data-testid="temp-live-ready"
          >
            <div class="d-flex align-center justify-space-between flex-wrap ga-2">
              <span>{{ t('tempDevices.liveReady', { name: liveRow.device_name || created.label || created.id }) }}</span>
              <v-btn
                v-if="liveRow.device_name"
                size="x-small"
                variant="tonal"
                prepend-icon="mdi-content-copy"
                @click="copyText(liveRow.device_name, 'live-name')"
              >
                {{ t('mh.dev.copyNameTip', { name: liveRow.device_name }) }}
              </v-btn>
            </div>
          </v-alert>
          <v-alert
            v-else-if="liveRow.connection_phase === 'registered_never_connected'"
            type="warning"
            variant="tonal"
            density="compact"
            class="mt-2"
            data-testid="temp-live-stuck"
          >
            {{ t('tempDevices.liveStuckHint') }}
          </v-alert>
        </div>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn v-if="!created" variant="text" @click="createOpen = false">{{ t('common.cancel') }}</v-btn>
        <v-btn v-if="!created" color="primary" :loading="busy" data-testid="temp-create-submit" @click="create">{{ t('tempDevices.create') }}</v-btn>
        <v-btn v-else color="primary" data-testid="temp-create-done" @click="requestCloseCreate">{{ t('tempDevices.done') }}</v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Renew -->
  <v-dialog v-model="renewOpen" max-width="460">
    <v-card>
      <v-card-title>{{ t('tempDevices.renewTitle') }}</v-card-title>
      <v-card-text>
        <p class="text-body-2 mb-2">{{ t('tempDevices.renewFrom', { until: renewing ? fmt(renewing.access_until_ms) : '' }) }}</p>
        <div class="d-flex flex-wrap ga-2 mb-3">
          <v-chip
            v-for="preset in DURATION_PRESETS.slice(0, 4)"
            :key="preset.key"
            size="small"
            :color="isPresetSelected(renewForm, preset) ? 'primary' : undefined"
            :variant="isPresetSelected(renewForm, preset) ? 'flat' : 'tonal'"
            @click="applyPreset(renewForm, preset)"
          >
            +{{ t(`tempDevices.presets.${preset.key}`) }}
          </v-chip>
        </div>
        <duration-fields v-model:amount="renewForm.amount" v-model:unit="renewForm.unit" :units="units" :label="t('tempDevices.extendBy')" />
        <div v-if="renewExpiryPreview" class="text-caption text-medium-emphasis mt-1">
          {{ t('tempDevices.renewPreview', { until: renewExpiryPreview }) }}
        </div>
        <v-alert v-if="formError" type="error" variant="tonal" density="compact" class="mt-3">{{ formError }}</v-alert>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="renewOpen = false">{{ t('common.cancel') }}</v-btn>
        <v-btn color="primary" :loading="busy" @click="renew">{{ t('tempDevices.renew') }}</v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Make an enrolled device temporary -->
  <v-dialog v-model="convertOpen" max-width="560" :fullscreen="fullscreen">
    <v-card>
      <v-card-title>{{ t('tempDevices.convert') }}</v-card-title>
      <v-card-text>
        <v-alert type="warning" variant="tonal" density="compact" class="mb-3">{{ t('tempDevices.convertWarn') }}</v-alert>
        <v-autocomplete
          v-model="convertForm.agents"
          :items="deviceItems"
          :label="t('tempDevices.devices')"
          multiple
          chips
          closable-chips
          density="compact"
        />
        <duration-fields v-model:amount="convertForm.amount" v-model:unit="convertForm.unit" :units="units" :label="t('tempDevices.duration')" />
        <v-select
          v-model="convertForm.roles"
          :items="roleItems"
          :label="t('tempDevices.roles')"
          :hint="t('tempDevices.rolesHint')"
          persistent-hint
          multiple
          chips
          density="compact"
          class="mt-2"
        />
        <v-alert v-if="formError" type="error" variant="tonal" density="compact" class="mt-3">{{ formError }}</v-alert>
        <v-alert v-if="convertDone" type="success" variant="tonal" density="compact" class="mt-3">{{ convertDone }}</v-alert>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="convertOpen = false">{{ t('common.close') }}</v-btn>
        <v-btn color="primary" :loading="busy" :disabled="!convertForm.agents.length" @click="convert">{{ t('tempDevices.convertGo') }}</v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Safe confirmation dialog (replaces window.confirm for revoke / make-permanent / close uncopied code) -->
  <ConfirmDialog
    v-model="confirmOpen"
    :title="confirmTitle"
    :message="confirmMessage"
    :confirm-color="confirmColor"
    @confirm="onConfirmAction"
  />
</template>

<script setup lang="ts">
import { computed, defineComponent, h, onActivated, onBeforeUnmount, onDeactivated, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { VSelect, VTextField } from 'vuetify/components'
import { api, ApiError } from '@/api/client'
import { useAgentStore } from '@/stores/agents'
import { useRoleStore } from '@/stores/role'
import { useResponsiveDialog } from '@/composables/useResponsiveDialog'
import { useSnackbar } from '@/composables/useSnackbar'
import { useVisibleClock } from '@/composables/useVisibleClock'
import ConfirmDialog from '@/components/common/ConfirmDialog.vue'
import DeviceFeatureSummary from './DeviceFeatureSummary.vue'
import type { DeviceAccessFeatures } from '@/utils/deviceFeatures'

interface Renewal { at_ms: number; by: string; previous_until_ms: number; until_ms: number }
type ConnectionPhase =
  | 'waiting_accept'
  | 'redeeming'
  | 'registered_never_connected'
  | 'control_only'
  | 'online'
  | 'stale'
  | 'offline'
  | 'ended'

interface InviteRow {
  id: string
  inviter_user_id: string
  owner_user_id?: string | null
  label: string
  allow_role_ids: string[]
  state: 'open' | 'redeemed' | 'enrolled' | 'ended'
  access_until_ms: number
  created_at_ms: number
  redeemed_at_ms: number | null
  agent_id: string | null
  staged_agent_id?: string | null
  device_name: string | null
  device_os: string | null
  ended_at_ms: number | null
  end_reason: string | null
  ended_by: string | null
  converted: boolean
  is_guest?: boolean
  renewals: Renewal[]
  features?: DeviceAccessFeatures | null
  features_revision?: number
  revocation_pending?: boolean
  gpu_server?: boolean
  connection_phase?: ConnectionPhase
  agent_status?: string | null
  agent_last_seen_ms?: number | null
  agent_ever_connected?: boolean
  overlay_joined?: boolean
  can_make_permanent?: boolean
  removal_pending?: boolean
}
interface ListResponse {
  items: InviteRow[]
  active_count?: number
  server_now_ms?: number
}
interface Created extends InviteRow { code: string; join_command: string }

const props = withDefaults(
  defineProps<{
    tenantId: string
    superAdmin?: boolean
    userId?: string | null
    accountScope?: 'all' | 'guest_only' | 'account'
    agentId?: string | null
  }>(),
  {
    superAdmin: false,
    userId: null,
    accountScope: 'all',
    agentId: null,
  },
)
const emit = defineEmits<{ updated: [activeCount: number] }>()

const { t, locale } = useI18n()
const agentStore = useAgentStore()
const roleStore = useRoleStore()
const { fullscreen } = useResponsiveDialog()
const { showSuccess, showError } = useSnackbar()

/** Seconds per unit. A month is 30 days and a year 365, said in the UI. */
const UNIT_SECS: Record<string, number> = {
  minute: 60,
  hour: 3600,
  day: 86_400,
  week: 604_800,
  month: 2_592_000,
  year: 31_536_000,
}

const DURATION_PRESETS = [
  { key: '1h', amount: 1, unit: 'hour' },
  { key: '4h', amount: 4, unit: 'hour' },
  { key: '24h', amount: 24, unit: 'hour' },
  { key: '7d', amount: 7, unit: 'day' },
  { key: '30d', amount: 1, unit: 'month' },
] as const

const units = computed(() =>
  Object.keys(UNIT_SECS).map((u) => ({ value: u, title: t(`tempDevices.unit.${u}`) })),
)

/** Amount + unit, side by side. */
const DurationFields = defineComponent({
  props: { amount: Number, unit: String, units: Array, label: String },
  emits: ['update:amount', 'update:unit'],
  setup(p, { emit: fieldEmit }) {
    return () =>
      h('div', { class: 'd-flex ga-2' }, [
        h(VTextField, {
          modelValue: p.amount,
          'onUpdate:modelValue': (v: string) => fieldEmit('update:amount', Number(v)),
          type: 'number',
          min: 1,
          label: p.label,
          density: 'compact',
          style: 'max-width: 160px',
        }),
        h(VSelect, {
          modelValue: p.unit,
          'onUpdate:modelValue': (v: string) => fieldEmit('update:unit', v),
          items: p.units as unknown[],
          density: 'compact',
        }),
      ])
  },
})

const available = ref<boolean | null>(null)
const loadingList = ref(false)
const rows = ref<InviteRow[]>([])
const error = ref<string | null>(null)
const filter = ref<'active' | 'all'>('active')
const nowMs = useVisibleClock(30_000)
const rowBusyId = ref<string | null>(null)
const copiedKey = ref('')
const copyError = ref<string | null>(null)
let copiedTimer: ReturnType<typeof setTimeout> | null = null

const activeRowsCount = computed(() => rows.value.filter((r) => r.state !== 'ended').length)
const shown = computed(() => (filter.value === 'all' ? rows.value : rows.value.filter((r) => r.state !== 'ended')))
const busy = ref(false)
const formError = ref<string | null>(null)

const roleItems = computed(() => roleStore.roles.map((r) => ({ value: r.id, title: r.name })))
const temporaryAgents = computed(
  () => new Set(rows.value.filter((r) => r.state === 'enrolled' && r.agent_id).map((r) => r.agent_id as string)),
)
const deviceItems = computed(() =>
  agentStore.agents
    .filter((a) => !temporaryAgents.value.has(a.id))
    .map((a) => ({ value: a.id, title: (a as { display_name?: string }).display_name || a.name })),
)

function secs(amount: number, unit: string): number {
  return Math.round((amount || 0) * (UNIT_SECS[unit] || 0))
}
function isPresetSelected(target: { amount: number; unit: string }, preset: { amount: number; unit: string }): boolean {
  return target.amount === preset.amount && target.unit === preset.unit
}
function applyPreset(target: { amount: number; unit: string }, preset: { amount: number; unit: string }) {
  target.amount = preset.amount
  target.unit = preset.unit
}
function fmt(ms: number | null | undefined): string {
  if (!ms) return ''
  return new Date(ms).toLocaleString(String(locale.value))
}
function remaining(until: number): string {
  const s = Math.max(0, Math.floor((until - nowMs.value) / 1000))
  const d = Math.floor(s / 86_400)
  const hh = Math.floor((s % 86_400) / 3600)
  const mm = Math.floor((s % 3600) / 60)
  if (d >= 1) return t('tempDevices.dh', { d, h: hh })
  if (hh >= 1) return t('tempDevices.hm', { h: hh, m: mm })
  return t('tempDevices.m', { m: Math.max(mm, s > 0 ? 1 : 0) })
}
function isExpiringSoon(r: InviteRow): boolean {
  if (r.state === 'ended') return false
  const leftMs = r.access_until_ms - nowMs.value
  return leftMs > 0 && leftMs <= 3_600_000
}
function effectivePhase(r: InviteRow): ConnectionPhase | null {
  if (r.connection_phase) return r.connection_phase
  if (r.state === 'ended' || (r.state === 'open' && r.access_until_ms <= nowMs.value)) return 'ended'
  return null
}
function stateText(r: InviteRow): string {
  const phase = effectivePhase(r)
  if (phase) return t(`tempDevices.phase.${phase}`)
  if (r.state === 'open' && r.access_until_ms <= nowMs.value) return t('tempDevices.state.ended')
  return t(`tempDevices.state.${r.state}`)
}
function stateColor(r: InviteRow): string | undefined {
  const phase = effectivePhase(r)
  if (phase) {
    switch (phase) {
      case 'online':
        return 'success'
      case 'waiting_accept':
      case 'control_only':
        return 'info'
      case 'redeeming':
      case 'registered_never_connected':
      case 'stale':
        return 'warning'
      case 'offline':
      case 'ended':
        return undefined
    }
  }
  return { open: 'info', redeemed: 'warning', enrolled: 'success', ended: undefined }[r.state]
}
function phaseHint(r: InviteRow): string {
  if (r.state === 'ended') return ''
  const phase = r.connection_phase
  if (phase === 'registered_never_connected') return t('tempDevices.neverConnectedHint')
  if (phase === 'control_only') return t('tempDevices.controlOnlyHint')
  if ((phase === 'offline' || phase === 'stale') && r.agent_last_seen_ms) {
    return t('tempDevices.lastSeen', { when: fmt(r.agent_last_seen_ms) })
  }
  return ''
}
function reasonText(r: InviteRow): string {
  const key = (r.end_reason || '').replace(/^temporary_/, '')
  const known = ['expired', 'revoked', 'left', 'removed', 'unbound', 'made_permanent', 'ended_by_owner']
  return known.includes(key) ? t(`tempDevices.reason.${key}`) : r.end_reason || ''
}
function message(e: unknown): string {
  return e instanceof ApiError || e instanceof Error ? e.message : String(e)
}
function isFeatureDisabled503(e: unknown): boolean {
  if (!(e instanceof ApiError) || e.status !== 503) return false
  const msg = e.message.toLowerCase()
  return msg.includes('disabled') || msg.includes('not enabled')
}

async function copyText(text: string, key: string): Promise<boolean> {
  if (!text) return false
  copyError.value = null
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text)
    } else if (typeof document !== 'undefined' && document.body && typeof document.execCommand === 'function') {
      const ta = document.createElement('textarea')
      ta.value = text
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      ta.remove()
      if (!ok) throw new Error('execCommand copy failed')
    } else {
      throw new Error('Clipboard API unavailable')
    }
    copiedKey.value = key
    if (copiedTimer !== null) clearTimeout(copiedTimer)
    copiedTimer = setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
      copiedTimer = null
    }, 2000)
    showSuccess(t('tempDevices.copiedToast'))
    return true
  } catch {
    copyError.value = t('tempDevices.copyFailed')
    showError(t('tempDevices.copyFailed'))
    return false
  }
}

let disposed = false
let isDeactivated = false
let dirtyOnActivate = false
let tenantGen = 0
let listSeq = 0

function matchesActiveInviteScope(
  row: InviteRow,
  accountScope: 'all' | 'guest_only' | 'account',
  userId: string | null,
  agentId: string | null,
): boolean {
  if (agentId) {
    const matchedAgent = row.agent_id === agentId || row.staged_agent_id === agentId
    if (!matchedAgent) return false
  }
  if (accountScope === 'account' && userId) {
    const inviter = (row.inviter_user_id || '').trim()
    const owner = (row.owner_user_id || '').trim()
    if (inviter !== userId && owner !== userId) return false
  } else if (accountScope === 'guest_only') {
    if (row.is_guest === false) return false
    if (row.is_guest !== true && row.converted === true) return false
  }
  return true
}

function resolveEffectiveScope(): {
  accountScope: 'all' | 'guest_only' | 'account'
  userId: string | null
  agentId: string | null
  isNarrowScoped: boolean
} {
  const rawUser = typeof props.userId === 'string' && props.userId.trim() ? props.userId.trim() : null
  const accountScope: 'all' | 'guest_only' | 'account' =
    props.accountScope === 'guest_only' || rawUser === '__guest__'
      ? 'guest_only'
      : props.accountScope === 'account' || (rawUser && rawUser !== '__guest__')
        ? 'account'
        : 'all'
  const userId = accountScope === 'account' && rawUser && rawUser !== '__guest__' ? rawUser : null
  const agentId = typeof props.agentId === 'string' && props.agentId.trim() ? props.agentId.trim() : null
  const isNarrowScoped = accountScope !== 'all' || Boolean(agentId)
  return { accountScope, userId, agentId, isNarrowScoped }
}

async function refresh() {
  const seq = ++listSeq
  const gen = tenantGen
  const tid = props.tenantId
  const capturedSuperAdmin = Boolean(props.superAdmin)
  const { accountScope, userId, agentId, isNarrowScoped } = resolveEffectiveScope()
  error.value = null
  if (!tid || disposed) return
  loadingList.value = true
  try {
    // R3-P1-11: Forward active Super-Admin scope params cleanly and NEVER pass `scope=all`
    // when a specific account, guest scope, or device filter is active!
    const qs = new URLSearchParams()
    if (isNarrowScoped) {
      if (accountScope === 'guest_only') {
        qs.set('account_scope', 'guest_only')
      } else if (accountScope === 'account' && userId) {
        qs.set('user_id', userId)
      }
      if (agentId) {
        qs.set('agent_id', agentId)
      }
    } else if (capturedSuperAdmin) {
      qs.set('scope', 'all')
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    const r = await api.get<ListResponse>(`/tenant/${tid}/device-invite${suffix}`)
    if (disposed || seq !== listSeq || gen !== tenantGen || props.tenantId !== tid) return
    const filteredItems = isNarrowScoped
      ? r.items.filter((row) => matchesActiveInviteScope(row, accountScope, userId, agentId))
      : r.items
    rows.value = filteredItems
    available.value = true
    const count = isNarrowScoped
      ? filteredItems.filter((x) => x.state !== 'ended').length
      : typeof r.active_count === 'number'
        ? r.active_count
        : filteredItems.filter((x) => x.state !== 'ended').length
    emit('updated', count)
  } catch (e) {
    if (disposed || seq !== listSeq || gen !== tenantGen || props.tenantId !== tid) return
    const status = e instanceof ApiError ? e.status : 0
    if (status === 403 || status === 404 || isFeatureDisabled503(e)) {
      available.value = false
      rows.value = []
      emit('updated', 0)
    } else {
      available.value = true
      error.value = message(e)
      if (rows.value.length === 0) emit('updated', 0)
    }
  } finally {
    if (!disposed && seq === listSeq && gen === tenantGen) loadingList.value = false
  }
}

// ─── create + live 3s progress tracker ───
const createOpen = ref(false)
const created = ref<Created | null>(null)
const hasCopiedCreated = ref(false)
const advancedOpen = ref<string | undefined>(undefined)
const form = reactive({ amount: 4, unit: 'hour', label: '', roles: [] as string[], gpu_server: false })

const createExpiryPreview = computed(() => {
  const s = secs(form.amount, form.unit)
  if (!Number.isFinite(s) || s <= 0) return ''
  return fmt(nowMs.value + s * 1000)
})

function defaultLiveRow(): InviteRow {
  return {
    id: '',
    inviter_user_id: '',
    label: '',
    allow_role_ids: [],
    state: 'open',
    access_until_ms: 0,
    created_at_ms: 0,
    redeemed_at_ms: null,
    agent_id: null,
    device_name: null,
    device_os: null,
    ended_at_ms: null,
    end_reason: null,
    ended_by: null,
    converted: false,
    renewals: [],
    connection_phase: 'waiting_accept',
  }
}

const liveRow = ref<InviteRow>(defaultLiveRow())

const liveSteps = computed(() => {
  const r = liveRow.value
  const phase = r.connection_phase || (r.state === 'enrolled' ? 'online' : r.state === 'redeemed' ? 'redeeming' : 'waiting_accept')
  const accepted = r.state === 'redeemed' || r.state === 'enrolled' || Boolean(r.redeemed_at_ms)
  const connected = phase === 'control_only' || phase === 'online' || phase === 'stale'
  const networkReady = phase === 'online' || Boolean(r.overlay_joined)
  return [
    { key: 'issued', label: t('tempDevices.liveStepIssued'), state: 'done' as const },
    {
      key: 'accepted',
      label: t('tempDevices.liveStepAccepted'),
      state: accepted ? ('done' as const) : ('active' as const),
    },
    {
      key: 'online',
      label: t('tempDevices.liveStepOnline'),
      state: connected ? ('done' as const) : accepted ? ('active' as const) : ('pending' as const),
    },
    {
      key: 'network',
      label: t('tempDevices.liveStepNetwork'),
      state: networkReady ? ('done' as const) : connected ? ('active' as const) : ('pending' as const),
    },
  ]
})

let pollTimer: ReturnType<typeof setTimeout> | null = null
let pollToken = 0
let createSeq = 0

function stopLivePoll() {
  pollToken++
  if (pollTimer !== null) {
    clearTimeout(pollTimer)
    pollTimer = null
  }
}

function startLivePoll(inviteId: string, tid: string) {
  stopLivePoll()
  const token = pollToken
  const gen = tenantGen
  const tick = async () => {
    if (disposed || token !== pollToken || gen !== tenantGen || props.tenantId !== tid || !createOpen.value || !created.value) return
    try {
      const r = await api.get<ListResponse>(`/tenant/${tid}/device-invite?id=${encodeURIComponent(inviteId)}`)
      if (disposed || token !== pollToken || gen !== tenantGen || props.tenantId !== tid) return
      const match = r.items.find((x) => x.id === inviteId)
      if (match) {
        liveRow.value = match
        if (match.connection_phase === 'online' || match.state === 'ended') {
          void refresh()
          void agentStore.fetchAgents(tid)
          return
        }
      }
    } catch {
      // Transient poll failure; keep retrying while dialog is open.
    }
    if (!disposed && token === pollToken && gen === tenantGen && props.tenantId === tid && createOpen.value && created.value) {
      pollTimer = setTimeout(() => void tick(), 3000)
    }
  }
  pollTimer = setTimeout(() => void tick(), 3000)
}

function openCreate() {
  createSeq++
  stopLivePoll()
  busy.value = false
  created.value = null
  formError.value = null
  copyError.value = null
  hasCopiedCreated.value = false
  advancedOpen.value = undefined
  form.gpu_server = false
  createOpen.value = true
  void roleStore.fetchRoles(props.tenantId)
}

async function create() {
  const seq = ++createSeq
  const gen = tenantGen
  const tid = props.tenantId
  busy.value = true
  formError.value = null
  try {
    const res = await api.post<Created>(`/tenant/${tid}/device-invite`, {
      duration_secs: secs(form.amount, form.unit),
      label: form.label || undefined,
      allow_role_ids: form.roles,
      gpu_server: form.gpu_server,
    })
    if (
      disposed ||
      seq !== createSeq ||
      gen !== tenantGen ||
      !createOpen.value ||
      props.tenantId !== tid
    ) {
      return
    }
    created.value = res
    liveRow.value = { ...res, connection_phase: res.connection_phase || 'waiting_accept' }
    hasCopiedCreated.value = false
    copyError.value = null
    startLivePoll(res.id, tid)
    void refresh()
  } catch (e) {
    if (disposed || seq !== createSeq || gen !== tenantGen) return
    formError.value = message(e)
  } finally {
    if (!disposed && seq === createSeq && gen === tenantGen) busy.value = false
  }
}

async function copyInviteCode() {
  if (!created.value) return
  if (await copyText(created.value.code, 'code')) {
    hasCopiedCreated.value = true
  }
}

async function copyInviteCli() {
  if (!created.value) return
  if (await copyText(created.value.join_command, 'cli')) {
    hasCopiedCreated.value = true
  }
}

async function copyInviteInstructions() {
  if (!created.value) return
  const msg = t('tempDevices.instructionsTemplate', {
    code: created.value.code,
    until: fmt(created.value.access_until_ms),
    cli: created.value.join_command,
  })
  if (await copyText(msg, 'instructions')) {
    hasCopiedCreated.value = true
  }
}

function closeCreate() {
  createSeq++
  stopLivePoll()
  busy.value = false
  createOpen.value = false
  created.value = null
  copyError.value = null
}

function requestCloseCreate() {
  if (created.value && !hasCopiedCreated.value && liveRow.value.state === 'open') {
    openConfirm(
      t('tempDevices.closeUncopiedTitle'),
      t('tempDevices.closeUncopiedBody'),
      'warning',
      () => closeCreate(),
    )
    return
  }
  closeCreate()
}

// ─── renew ───
const renewOpen = ref(false)
const renewing = ref<InviteRow | null>(null)
const renewForm = reactive({ amount: 1, unit: 'day' })

const renewExpiryPreview = computed(() => {
  if (!renewing.value) return ''
  const s = secs(renewForm.amount, renewForm.unit)
  if (!Number.isFinite(s) || s <= 0) return ''
  const base = Math.max(renewing.value.access_until_ms, nowMs.value)
  return fmt(base + s * 1000)
})

function openRenew(r: InviteRow) {
  renewing.value = r
  formError.value = null
  renewOpen.value = true
}

async function renew() {
  if (!renewing.value) return
  const tid = props.tenantId
  const gen = tenantGen
  const target = renewing.value
  busy.value = true
  formError.value = null
  try {
    const res = await api.post<InviteRow>(`/tenant/${tid}/device-invite/${target.id}/renew`, {
      duration_secs: secs(renewForm.amount, renewForm.unit),
    })
    if (disposed || gen !== tenantGen || props.tenantId !== tid) return
    showSuccess(t('tempDevices.renewedToast', { until: fmt(res?.access_until_ms || target.access_until_ms) }))
    renewOpen.value = false
    void refresh()
  } catch (e) {
    if (disposed || gen !== tenantGen || props.tenantId !== tid) return
    formError.value = message(e)
  } finally {
    if (!disposed && gen === tenantGen) busy.value = false
  }
}

// ─── ConfirmDialog state ───
const confirmOpen = ref(false)
const confirmTitle = ref('')
const confirmMessage = ref('')
const confirmColor = ref('error')
let confirmCallback: (() => void | Promise<void>) | null = null

function openConfirm(title: string, msg: string, color: string, cb: () => void | Promise<void>) {
  confirmTitle.value = title
  confirmMessage.value = msg
  confirmColor.value = color
  confirmCallback = cb
  confirmOpen.value = true
}

function onConfirmAction() {
  const fn = confirmCallback
  confirmCallback = null
  if (fn) void fn()
}

// ─── end by hand ───
function askRevoke(r: InviteRow) {
  const name = r.device_name || r.label || r.id
  openConfirm(
    t('tempDevices.revokeTitle'),
    t(r.agent_id ? 'tempDevices.revokeConfirmDevice' : 'tempDevices.revokeConfirm', { name }),
    'error',
    () => doRevoke(r),
  )
}

async function doRevoke(r: InviteRow) {
  const tid = props.tenantId
  const gen = tenantGen
  rowBusyId.value = r.id
  try {
    await api.delete(`/tenant/${tid}/device-invite/${r.id}`)
    showSuccess(t('tempDevices.revokedToast'))
    // P1-24: Drop detached continuations after unmount or tenant switch so a
    // late Tenant A revoke never refreshes Tenant A into Tenant B's agent store.
    if (disposed || gen !== tenantGen || props.tenantId !== tid) return
    void refresh()
    void agentStore.fetchAgents(tid)
  } catch (e) {
    if (disposed || gen !== tenantGen || props.tenantId !== tid) return
    const msg = message(e)
    error.value = msg
    showError(msg)
  } finally {
    if (!disposed && gen === tenantGen && rowBusyId.value === r.id) rowBusyId.value = null
  }
}

// ─── an ordinary device again (it stays enrolled) ───
function askMakePermanent(r: InviteRow) {
  const name = r.device_name || r.id
  openConfirm(
    t('tempDevices.permanentTitle'),
    t('tempDevices.permanentConfirm', { name }),
    'primary',
    () => doMakePermanent(r),
  )
}

async function doMakePermanent(r: InviteRow) {
  const tid = props.tenantId
  const gen = tenantGen
  rowBusyId.value = r.id
  try {
    await api.delete(`/tenant/${tid}/agent/${r.agent_id}/temporary`)
    showSuccess(t('tempDevices.madePermanentToast', { name: r.device_name || r.id }))
    if (disposed || gen !== tenantGen || props.tenantId !== tid) return
    void refresh()
    void agentStore.fetchAgents(tid)
  } catch (e) {
    if (disposed || gen !== tenantGen || props.tenantId !== tid) return
    const msg = message(e)
    error.value = msg
    showError(msg)
  } finally {
    if (!disposed && gen === tenantGen && rowBusyId.value === r.id) rowBusyId.value = null
  }
}

// ─── make enrolled devices temporary ───
const convertOpen = ref(false)
const convertDone = ref<string | null>(null)
const convertForm = reactive({ agents: [] as string[], amount: 1, unit: 'year', roles: [] as string[] })
function openConvert() {
  formError.value = null
  convertDone.value = null
  convertForm.agents = []
  convertOpen.value = true
  void agentStore.fetchAgents(props.tenantId)
  void roleStore.fetchRoles(props.tenantId)
}
async function convert() {
  const tid = props.tenantId
  const gen = tenantGen
  const agentsToConvert = [...convertForm.agents]
  const durationSecs = secs(convertForm.amount, convertForm.unit)
  const allowRoleIds = [...convertForm.roles]
  busy.value = true
  formError.value = null
  convertDone.value = null
  let ok = 0
  const failed: string[] = []
  for (const id of agentsToConvert) {
    if (disposed || gen !== tenantGen || props.tenantId !== tid) break
    try {
      await api.post(`/tenant/${tid}/agent/${id}/temporary`, {
        duration_secs: durationSecs,
        allow_role_ids: allowRoleIds,
      })
      if (disposed || gen !== tenantGen || props.tenantId !== tid) break
      ok++
    } catch (e) {
      if (disposed || gen !== tenantGen || props.tenantId !== tid) break
      const name = deviceItems.value.find((d) => d.value === id)?.title || id
      failed.push(`${name}: ${message(e)}`)
    }
  }
  if (disposed || gen !== tenantGen || props.tenantId !== tid) return
  busy.value = false
  convertForm.agents = []
  if (ok) {
    convertDone.value = t('tempDevices.convertedN', { n: ok })
    showSuccess(convertDone.value)
  }
  if (failed.length) formError.value = failed.join('\n')
  void refresh()
}

onMounted(() => {
  isDeactivated = false
  void refresh()
})
onDeactivated(() => {
  isDeactivated = true
  stopLivePoll()
})
onActivated(() => {
  isDeactivated = false
  if (dirtyOnActivate) {
    dirtyOnActivate = false
    void refresh()
    return
  }
  if (
    createOpen.value &&
    created.value &&
    liveRow.value.connection_phase !== 'online' &&
    liveRow.value.state !== 'ended' &&
    props.tenantId
  ) {
    startLivePoll(created.value.id, props.tenantId)
  }
})
onBeforeUnmount(() => {
  disposed = true
  isDeactivated = true
  tenantGen++
  listSeq++
  createSeq++
  stopLivePoll()
  if (copiedTimer !== null) clearTimeout(copiedTimer)
})
function resetScopedViewState() {
  // R4-P1-10 + R5-P1-05: Immediately invalidate all in-flight creations/polls, close
  // creation, conversion, renewal, and confirmation dialogs, clear one-time invitation
  // credentials and conversion targets/selections, and reset shared busy/error states
  // on EVERY tenant or same-tenant scope change BEFORE awaiting the replacement fetch!
  createSeq++
  stopLivePoll()
  if (copiedTimer !== null) {
    clearTimeout(copiedTimer)
    copiedTimer = null
  }
  rows.value = []
  createOpen.value = false
  created.value = null
  hasCopiedCreated.value = false
  advancedOpen.value = undefined
  form.amount = 4
  form.unit = 'hour'
  form.label = ''
  form.roles = []
  form.gpu_server = false
  liveRow.value = defaultLiveRow()
  convertOpen.value = false
  convertDone.value = null
  convertForm.agents = []
  convertForm.amount = 1
  convertForm.unit = 'year'
  convertForm.roles = []
  renewOpen.value = false
  renewing.value = null
  renewForm.amount = 1
  renewForm.unit = 'day'
  confirmOpen.value = false
  confirmTitle.value = ''
  confirmMessage.value = ''
  confirmCallback = null
  busy.value = false
  rowBusyId.value = null
  error.value = null
  formError.value = null
  copyError.value = null
  copiedKey.value = ''
  emit('updated', 0)
}

watch(
  () => [props.tenantId, props.superAdmin, props.accountScope, props.userId, props.agentId],
  () => {
    tenantGen++
    listSeq++
    resetScopedViewState()
    if (isDeactivated) {
      dirtyOnActivate = true
      return
    }
    dirtyOnActivate = false
    void refresh()
  },
)
</script>

<style scoped>
.code-big {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-variant-numeric: tabular-nums;
  font-size: 2.3rem;
  font-weight: 600;
  letter-spacing: 0.16em;
  text-align: center;
  padding: 14px 12px;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgba(var(--v-theme-surface-variant), 0.35);
  user-select: all;
}
.temp-cli-code {
  word-break: break-all;
}
.temp-adv-panel {
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.live-tracker {
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.live-steps {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.spin-icon {
  animation: temp-spin 1.1s linear infinite;
}
@keyframes temp-spin {
  from { transform: rotate(0deg); }
  to { transform: rotate(360deg); }
}
</style>
