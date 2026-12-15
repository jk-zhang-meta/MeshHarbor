<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-card variant="outlined">
    <v-card-text class="pa-4">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div>
          <div class="text-subtitle-1 font-weight-semibold">
            {{ t('mh.vpn.grants.title') }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{ t('mh.vpn.grants.subtitle') }}
          </div>
        </div>
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="vpnStore.loadingAdmin"
          @click="vpnStore.fetchAdminData(tenantId)"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>

      <v-alert
        v-if="!vpnStore.adminGrants.length && !vpnStore.loadingAdmin"
        type="info"
        variant="tonal"
        density="compact"
      >
        {{ t('mh.vpn.grants.empty') }}
      </v-alert>

      <div class="d-flex flex-column ga-3">
        <v-card
          v-for="member in vpnStore.adminGrants"
          :key="member.user_id"
          variant="outlined"
          class="pa-3"
        >
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
            <div class="d-flex align-center flex-wrap ga-2">
              <span class="font-weight-semibold">
                {{ member.display_name || member.username || member.email }}
              </span>
              <span v-if="member.email" class="text-caption text-medium-emphasis">
                {{ member.email }}
              </span>
              <v-chip
                v-if="member.is_admin"
                size="x-small"
                color="primary"
                variant="tonal"
                prepend-icon="mdi-shield-crown-outline"
              >
                {{ t('mh.vpn.grants.adminAllAccess') }}
              </v-chip>
              <v-chip size="x-small" variant="outlined" class="text-mono">
                rev {{ member.credential_rev }}
              </v-chip>
              <v-chip size="x-small" variant="tonal" class="text-mono">
                {{ formatMemberUsage(member) }}
              </v-chip>
              <v-chip size="x-small" variant="tonal" class="text-mono">
                {{ formatMemberDevices(member) }}
              </v-chip>
              <v-chip
                v-if="member.quota_exceeded"
                size="x-small"
                color="error"
                variant="tonal"
              >
                {{ t('mh.vpn.quota.exceeded') }}
              </v-chip>
              <v-chip
                v-if="member.suspended"
                size="x-small"
                color="warning"
                variant="tonal"
              >
                {{ t('mh.vpn.quota.suspended') }}
              </v-chip>
            </div>
            <div class="d-flex align-center ga-2">
              <v-btn
                size="small"
                variant="outlined"
                color="warning"
                prepend-icon="mdi-restart"
                :loading="vpnStore.resettingGrantUserId === member.user_id"
                @click="resetTraffic(member)"
              >
                {{ t('mh.vpn.grants.resetTraffic') }}
              </v-btn>
              <v-btn
                v-if="!member.is_admin"
                size="small"
                color="primary"
                variant="tonal"
                prepend-icon="mdi-content-save"
                :loading="vpnStore.savingAdminGrantUserId === member.user_id"
                @click="saveGrant(member)"
              >
                {{ t('mh.vpn.grants.saveRevoke') }}
              </v-btn>
            </div>
          </div>

          <div v-if="member.is_admin" class="text-caption text-medium-emphasis">
            {{ t('mh.vpn.grants.adminNote') }}
          </div>

          <template v-else>
            <v-row dense class="mt-1">
              <v-col cols="12" md="5">
                <v-select
                  v-model="draftFor(member).allowed_exit_node_ids"
                  :label="t('mh.vpn.grants.allowedExits')"
                  :items="exitItems"
                  item-title="title"
                  item-value="value"
                  multiple
                  chips
                  closable-chips
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" md="5">
                <v-select
                  v-model="draftFor(member).allowed_entry_node_ids"
                  :label="t('mh.vpn.grants.allowedEntries')"
                  :items="entryItems"
                  item-title="title"
                  item-value="value"
                  multiple
                  chips
                  closable-chips
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" md="2" class="d-flex align-center">
                <v-switch
                  v-model="draftFor(member).allow_direct_exit"
                  :label="t('mh.vpn.grants.allowDirect')"
                  color="primary"
                  density="compact"
                  hide-details
                />
              </v-col>
            </v-row>

            <v-row dense class="mt-2">
              <v-col cols="6" sm="4" md="2">
                <v-text-field
                  v-model.number="draftFor(member).speed_limit_mbps"
                  type="number"
                  min="0"
                  :label="t('mh.vpn.grants.speedLimitMbps')"
                  :placeholder="t('mh.vpn.quota.unlimitedShort')"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6" sm="4" md="2">
                <v-text-field
                  v-model.number="draftFor(member).traffic_quota_gb"
                  type="number"
                  min="0"
                  step="1"
                  :label="t('mh.vpn.grants.trafficQuotaGb')"
                  :placeholder="t('mh.vpn.quota.unlimitedShort')"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6" sm="4" md="2">
                <v-text-field
                  v-model.number="draftFor(member).traffic_reset_day"
                  type="number"
                  min="1"
                  max="28"
                  :label="t('mh.vpn.grants.resetDay')"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6" sm="4" md="2">
                <v-text-field
                  v-model.number="draftFor(member).device_limit"
                  type="number"
                  min="0"
                  :label="t('mh.vpn.grants.deviceLimit')"
                  :placeholder="t('mh.vpn.quota.unlimitedShort')"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6" sm="4" md="2">
                <v-text-field
                  v-model.number="draftFor(member).max_concurrent_flows"
                  type="number"
                  min="0"
                  :label="t('mh.vpn.grants.maxFlows')"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6" sm="4" md="2">
                <v-text-field
                  v-model="draftFor(member).expires_at_date"
                  type="date"
                  :label="t('mh.vpn.grants.expiresAt')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                />
              </v-col>
              <v-col cols="12" class="d-flex align-center">
                <v-switch
                  v-model="draftFor(member).suspended"
                  :label="t('mh.vpn.grants.suspended')"
                  color="error"
                  density="compact"
                  hide-details
                />
              </v-col>
            </v-row>
          </template>
        </v-card>
      </div>
    </v-card-text>
  </v-card>
</template>

<script setup lang="ts">
import { computed, reactive, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BYTES_PER_GB,
  formatTrafficBytes,
  type UpdateAdminVpnGrantRequest,
  type VpnAdminMemberGrantView,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

interface GrantDraft {
  allowed_exit_node_ids: string[]
  allowed_entry_node_ids: string[]
  allow_direct_exit: boolean
  speed_limit_mbps: number | null
  traffic_quota_gb: number | null
  traffic_reset_day: number
  device_limit: number | null
  max_concurrent_flows: number | null
  expires_at_date: string
  suspended: boolean
}

const props = defineProps<{
  tenantId: string
}>()

const { t } = useI18n()
const vpnStore = useVpnStore()
const drafts = reactive<Record<string, GrantDraft>>({})

const exitItems = computed(() =>
  vpnStore.adminNodes
    .filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both')
    .map((n) => ({
      value: n.node_id,
      title: `${n.name} (${n.vpn_region_label || n.vpn_region || n.overlay_ip})`,
    })),
)

const entryItems = computed(() =>
  vpnStore.adminNodes
    .filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both')
    .map((n) => ({
      value: n.node_id,
      title: `${n.name} (${n.overlay_ip})`,
    })),
)

function msToDateInput(ms: number | null | undefined): string {
  if (!ms || ms <= 0) return ''
  try {
    return new Date(ms).toISOString().slice(0, 10)
  } catch {
    return ''
  }
}

function dateInputToMs(raw: string): number | null {
  const trimmed = (raw || '').trim()
  if (!trimmed) return null
  const ms = Date.parse(`${trimmed}T23:59:59Z`)
  return Number.isFinite(ms) && ms > 0 ? ms : null
}

function makeDraft(m: VpnAdminMemberGrantView): GrantDraft {
  return {
    allowed_exit_node_ids: [...(m.allowed_exit_node_ids || [])],
    allowed_entry_node_ids: [...(m.allowed_entry_node_ids || [])],
    allow_direct_exit: Boolean(m.allow_direct_exit),
    speed_limit_mbps: m.speed_limit_mbps ?? null,
    traffic_quota_gb:
      m.traffic_quota_bytes && m.traffic_quota_bytes > 0
        ? Math.round((m.traffic_quota_bytes / BYTES_PER_GB) * 10) / 10
        : null,
    traffic_reset_day: m.traffic_reset_day ? Math.max(1, Math.min(28, m.traffic_reset_day)) : 1,
    device_limit: m.device_limit ?? null,
    max_concurrent_flows: m.max_concurrent_flows ?? null,
    expires_at_date: msToDateInput(m.expires_at_ms),
    suspended: Boolean(m.suspended),
  }
}

function formatMemberUsage(m: VpnAdminMemberGrantView): string {
  const used = formatTrafficBytes(m.traffic_used_bytes ?? 0)
  if (m.traffic_quota_bytes && m.traffic_quota_bytes > 0) {
    return `${used} / ${formatTrafficBytes(m.traffic_quota_bytes)}`
  }
  return used
}

function formatMemberDevices(m: VpnAdminMemberGrantView): string {
  const active = m.active_devices ?? 0
  if (m.device_limit && m.device_limit > 0) {
    return t('mh.vpn.quota.devicesOf', { active, limit: m.device_limit })
  }
  return t('mh.vpn.quota.devicesActive', { active })
}

function draftFor(m: VpnAdminMemberGrantView): GrantDraft {
  if (!drafts[m.user_id]) {
    drafts[m.user_id] = makeDraft(m)
  }
  return drafts[m.user_id]
}

watch(
  () => vpnStore.adminGrants,
  (list) => {
    for (const m of list) {
      drafts[m.user_id] = makeDraft(m)
    }
  },
  { immediate: true },
)

function positiveIntOrNull(raw: unknown): number | null {
  if (raw === '' || raw === null || raw === undefined) return null
  const n = Math.floor(Number(raw))
  return Number.isFinite(n) && n > 0 ? n : null
}

async function saveGrant(member: VpnAdminMemberGrantView) {
  const draft = draftFor(member)
  const quotaGb = Number(draft.traffic_quota_gb)
  const quotaBytes =
    draft.traffic_quota_gb !== null &&
    String(draft.traffic_quota_gb) !== '' &&
    Number.isFinite(quotaGb) &&
    quotaGb > 0
      ? Math.round(quotaGb * BYTES_PER_GB)
      : null
  const resetDay = Math.max(1, Math.min(28, Math.floor(Number(draft.traffic_reset_day) || 1)))
  const payload: UpdateAdminVpnGrantRequest = {
    allowed_exit_node_ids: [...draft.allowed_exit_node_ids],
    allowed_entry_node_ids: [...draft.allowed_entry_node_ids],
    allow_direct_exit: draft.allow_direct_exit,
    speed_limit_mbps: positiveIntOrNull(draft.speed_limit_mbps),
    traffic_quota_bytes: quotaBytes,
    traffic_reset_day: resetDay,
    device_limit: positiveIntOrNull(draft.device_limit),
    max_concurrent_flows: positiveIntOrNull(draft.max_concurrent_flows),
    expires_at_ms: dateInputToMs(draft.expires_at_date),
    suspended: Boolean(draft.suspended),
  }
  await vpnStore.saveAdminGrant(props.tenantId, member.user_id, payload)
}

async function resetTraffic(member: VpnAdminMemberGrantView) {
  await vpnStore.resetAdminGrantTraffic(props.tenantId, member.user_id)
}
</script>
