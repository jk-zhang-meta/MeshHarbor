<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="alerts-view" data-testid="alerts-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <h2 class="text-h6 mb-0">{{ t('mh.alerts.title') }}</h2>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ t('mh.alerts.subtitle') }}
        </p>
      </div>
      <div class="d-flex ga-2">
        <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="loadAll">
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-plus"
          data-testid="alerts-add-rule-btn"
          @click="dialogOpen = true"
        >
          {{ t('mh.alerts.addRule') }}
        </v-btn>
      </div>
    </div>

    <component
      :is="SuperAdminScopeBar"
      v-if="showScopeBar && !embeddedInMonitoring"
      :user-id="scopeUserId"
      :agent-id="scopeAgentId"
      @update:user-id="(v: string | null) => (scopeUserId = v)"
      @update:agent-id="(v: string | null) => (scopeAgentId = v)"
    />

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <v-row dense>
      <!-- Rules Card -->
      <v-col cols="12" lg="7">
        <v-card variant="outlined">
          <v-card-title class="text-subtitle-2">{{ t('mh.alerts.rulesTitle') }}</v-card-title>
          <v-table v-if="rules.length > 0" density="compact" data-testid="alerts-rules-table">
            <thead>
              <tr>
                <th>{{ t('mh.alerts.colName') }}</th>
                <th>{{ t('mh.alerts.colKind') }}</th>
                <th>{{ t('mh.alerts.colThreshold') }}</th>
                <th>{{ t('mh.alerts.colEnabled') }}</th>
                <th class="text-right">{{ t('common.actions') }}</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="rule in rules" :key="rule.id" :data-testid="`alert-rule-${rule.id}`">
                <td class="font-weight-medium">{{ rule.name }}</td>
                <td>
                  <v-chip size="x-small" variant="tonal" color="primary">
                    {{ kindLabel(rule.kind) }}
                  </v-chip>
                </td>
                <td class="mh-tabular text-caption">
                  {{ rule.threshold ?? '—' }}<template v-if="rule.cooldown_secs != null"> · {{ rule.cooldown_secs }}s</template>
                </td>
                <td>
                  <v-switch
                    :model-value="rule.enabled"
                    color="primary"
                    density="compact"
                    hide-details
                    :data-testid="`alert-rule-toggle-${rule.id}`"
                    @update:model-value="(v) => toggleRule(rule, Boolean(v))"
                  />
                </td>
                <td class="text-right">
                  <v-btn
                    icon="mdi-delete-outline"
                    size="x-small"
                    variant="text"
                    color="error"
                    :data-testid="`alert-rule-delete-${rule.id}`"
                    @click="removeRule(rule.id)"
                  />
                </td>
              </tr>
            </tbody>
          </v-table>
          <DesktopPageLoadingShell v-else-if="!initialResolved && loading" compact />
          <div v-else class="text-caption text-medium-emphasis text-center py-6">
            {{ t('mh.alerts.emptyRules') }}
          </div>
        </v-card>
      </v-col>

      <!-- Events Timeline Card -->
      <v-col cols="12" lg="5">
        <v-card variant="outlined">
          <v-card-title class="text-subtitle-2">{{ t('mh.alerts.eventsTitle') }}</v-card-title>
          <v-list v-if="events.length > 0" density="compact" data-testid="alerts-events-list">
            <v-list-item v-for="ev in events" :key="ev.id" :data-testid="`alert-event-${ev.id}`" class="border-b">
              <template #prepend>
                <v-icon :color="severityColor(ev.severity)" size="18">mdi-bell-alert-outline</v-icon>
              </template>
              <v-list-item-title class="text-body-2">{{ ev.message }}</v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ formatEventMeta(ev) }}
              </v-list-item-subtitle>
            </v-list-item>
          </v-list>
          <DesktopPageLoadingShell v-else-if="!initialResolved && loading" compact />
          <div v-else class="text-caption text-medium-emphasis text-center py-6">
            {{ t('mh.alerts.emptyEvents') }}
          </div>
        </v-card>
      </v-col>
    </v-row>

    <!-- Create Rule Dialog -->
    <v-dialog v-model="dialogOpen" max-width="480">
      <v-card data-testid="alerts-create-dialog">
        <v-card-title>{{ t('mh.alerts.addRule') }}</v-card-title>
        <v-card-text class="d-flex flex-column ga-3">
          <v-text-field
            v-model="draft.name"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.alerts.colName')"
            data-testid="alert-draft-name"
          />
          <v-select
            v-model="draft.kind"
            :items="kindChoices"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.alerts.colKind')"
            data-testid="alert-draft-kind"
          />
          <template v-if="showScopeBar">
            <v-select
              v-model="draft.owner_user_id"
              :items="accountTargetItems"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
              clearable
              :label="t('mh.alerts.targetAccount')"
              data-testid="alert-draft-target-account"
            />
            <v-select
              v-model="draft.agent_id"
              :items="deviceTargetItems"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
              clearable
              :label="t('mh.alerts.targetDevice')"
              data-testid="alert-draft-target-device"
            />
          </template>
          <v-row dense>
            <v-col cols="6">
              <v-text-field
                v-model.number="draft.threshold"
                type="number"
                density="compact"
                variant="outlined"
                hide-details
                :label="t('mh.alerts.colThreshold')"
              />
            </v-col>
            <v-col cols="6">
              <v-text-field
                v-model.number="draft.cooldown_secs"
                type="number"
                density="compact"
                variant="outlined"
                hide-details
                :label="t('mh.alerts.cooldownSecs')"
              />
            </v-col>
          </v-row>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="dialogOpen = false">{{ t('common.cancel') }}</v-btn>
          <v-btn
            color="primary"
            variant="flat"
            :loading="creating"
            :disabled="creating || !draft.name.trim()"
            data-testid="alert-draft-save"
            @click="createRule"
          >
            {{ t('common.save') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </div>
</template>

<script setup lang="ts">
import { computed, defineAsyncComponent, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { scheduleAfterPaint, useViewActive } from '@/composables/useKeepAliveState'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import {
  getPlatformAdapter,
  isSuperAdminBuildEnabled,
  type AlertEvent,
  type AlertRule,
  type AlertRuleKind,
} from '@/platform'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useDesktopContext } from '@/composables/useDesktopContext'

defineOptions({ name: 'AlertsView' })

const props = defineProps<{ tenantId?: string }>()
const route = useRoute()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const agentStore = useAgentStore()
const desktopCtx = useDesktopContext()
const { t, te } = useI18n()
const { isActive, onActivate, onDeactivate } = useViewActive()

const showScopeBar = computed(() => isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace)
const embeddedInMonitoring = computed(() => route.name === 'monitoring-alerts')
const SuperAdminScopeBar = isSuperAdminBuildEnabled()
  ? defineAsyncComponent(() => import('@/components/workspace/SuperAdminScopeBar.vue'))
  : null

function resolveScopeUser(q: Record<string, unknown>): string | null {
  if (q.account_scope === 'guest_only' || q.user_id === '__guest__') return '__guest__'
  return typeof q.user_id === 'string' && q.user_id.trim() ? q.user_id.trim() : null
}
function resolveScopeAgent(q: Record<string, unknown>): string | null {
  const raw = q.agent_id ?? q.device_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

const scopeUserId = ref<string | null>(resolveScopeUser(route.query as Record<string, unknown>))
const scopeAgentId = ref<string | null>(resolveScopeAgent(route.query as Record<string, unknown>))

const effectiveTenantId = computed(
  () =>
    props.tenantId ||
    String(route.params.tenantId || tenantStore.current?.id || desktopCtx.desktopTenantId.value || ''),
)

const rules = ref<AlertRule[]>([])
const events = ref<AlertEvent[]>([])
const platformAccounts = ref<Array<{ user_id: string; display_name?: string; username?: string; email?: string }>>([])
const initialResolved = ref(false)
const loading = ref(false)
const creating = ref(false)
const error = ref('')
const dialogOpen = ref(false)

const draft = reactive({
  name: '',
  kind: 'device_offline' as AlertRuleKind,
  threshold: 85 as number | null,
  cooldown_secs: 300,
  owner_user_id: null as string | null,
  agent_id: null as string | null,
})

function resetCreateDraft(): void {
  draft.name = ''
  draft.kind = 'device_offline'
  draft.threshold = 85
  draft.cooldown_secs = 300
  draft.owner_user_id = null
  draft.agent_id = null
}

const accountTargetItems = computed(() =>
  platformAccounts.value.map((a) => ({
    value: a.user_id,
    title: `${a.display_name || a.username || a.user_id}${a.email ? ` (${a.email})` : ''}`,
  })),
)

const deviceTargetItems = computed(() => {
  const ownerFilter = draft.owner_user_id
  return agentStore.agents
    .filter((a) => {
      if (!ownerFilter) return true
      const raw = a as unknown as {
        owner_user_id?: string | null
        user_id?: string | null
        is_guest?: boolean | null
        guest_enrollment?: boolean | null
        ephemeral?: boolean | null
      }
      const ownerId = (raw.owner_user_id || raw.user_id || '').trim()
      const isGuest = Boolean(raw.is_guest || raw.guest_enrollment || raw.ephemeral || !ownerId)
      return !isGuest && ownerId === ownerFilter
    })
    .map((a) => ({
      value: a.id,
      title: a.display_name || a.name,
    }))
})

const kindChoices = computed<Array<{ value: AlertRuleKind; title: string }>>(() => [
  { value: 'device_offline', title: t('mh.alerts.kinds.device_offline') },
  { value: 'disk_usage_high', title: t('mh.alerts.kinds.disk_usage_high') },
  { value: 'vpn_all_timeout', title: t('mh.alerts.kinds.vpn_all_timeout') },
  { value: 'gpu_idle', title: t('mh.alerts.kinds.gpu_idle') },
  { value: 'gpu_temp_high', title: t('mh.alerts.kinds.gpu_temp_high') },
  { value: 'gpu_vram_high', title: t('mh.alerts.kinds.gpu_vram_high') },
])

function kindLabel(kind?: AlertRuleKind | string | null): string {
  if (!kind) return ''
  const alias: Record<string, string> = { gpu_temp: 'gpu_temp_high', gpu_overheat: 'gpu_temp_high' }
  const mapped = alias[String(kind)] ?? String(kind)
  const key = `mh.alerts.kinds.${mapped}`
  return te(key) ? t(key) : String(kind)
}

function formatEventMeta(ev: AlertEvent): string {
  const parts: string[] = []
  const k = kindLabel(ev.kind)
  if (k) parts.push(k)
  const dev = ev.device_name || (ev as AlertEvent & { target?: string }).target
  if (dev) parts.push(dev)
  const rawTs = ev.triggered_at_ms ?? (ev as AlertEvent & { created_at?: string }).created_at
  const ms = typeof rawTs === 'number' ? rawTs : typeof rawTs === 'string' ? Date.parse(rawTs) : NaN
  if (Number.isFinite(ms) && ms > 0) {
    parts.push(new Date(ms).toLocaleString())
  }
  return parts.join(' · ')
}

function severityColor(sev: string): string {
  if (sev === 'critical') return 'error'
  if (sev === 'warning') return 'warning'
  return 'info'
}

function normalizeAlertEvent(raw: Record<string, unknown>): AlertEvent {
  const createdMs =
    typeof raw.triggered_at_ms === 'number'
      ? raw.triggered_at_ms
      : typeof raw.created_at === 'string' && !Number.isNaN(Date.parse(raw.created_at))
        ? Date.parse(raw.created_at)
        : Date.now()
  return {
    id: String(raw.id ?? ''),
    rule_id: String(raw.rule_id ?? ''),
    kind: (raw.kind as AlertRuleKind) ?? 'device_offline',
    device_name: typeof raw.device_name === 'string' ? raw.device_name : undefined,
    severity: (raw.severity as AlertEvent['severity']) ?? 'warning',
    message: String(raw.message ?? raw.summary ?? ''),
    triggered_at_ms: createdMs,
  }
}

async function loadPlatformAccountsIfNeeded() {
  if (!isSuperAdminBuildEnabled() || !auth.isSuperAdminWorkspace) return
  if (platformAccounts.value.length > 0) return
  try {
    const mod = await import('@/api/platformAccounts')
    const res = await mod.platformAccountsApi.list()
    platformAccounts.value = res.items ?? []
  } catch {
    platformAccounts.value = []
  }
}

let loadGen = 0
let scopeGen = 0
let createGen = 0
let lastScopeKey = currentScopeKey()
const ruleToggleSeq = new Map<string, number>()

function currentScopeKey(): string {
  return `${effectiveTenantId.value}|${showScopeBar.value ? '1' : '0'}|${scopeUserId.value ?? ''}|${scopeAgentId.value ?? ''}`
}

function clearIfScopeChanged(): void {
  const nextKey = currentScopeKey()
  if (nextKey !== lastScopeKey) {
    lastScopeKey = nextKey
    scopeGen += 1
    createGen += 1
    ruleToggleSeq.clear()
    // R4-P1-10 + R5-P1-04: Immediately clear previous scope's rules & events,
    // close the creation dialog, and reset ALL draft fields + error/busy states
    // so a previously open dialog can NEVER submit stale-scope owner/agent selections!
    rules.value = []
    events.value = []
    initialResolved.value = false
    error.value = ''
    creating.value = false
    dialogOpen.value = false
    resetCreateDraft()
  }
}

async function loadAll() {
  clearIfScopeChanged()
  const gen = ++loadGen
  const capturedScopeGen = scopeGen
  const capturedScopeKey = currentScopeKey()
  const capturedTenantId = effectiveTenantId.value
  const capturedShowScope = showScopeBar.value
  const capturedAccountId = scopeUserId.value
  const capturedGuestOnly = capturedAccountId === '__guest__'
  const capturedAgentId = scopeAgentId.value

  const isCurrentRequest = () =>
    gen === loadGen &&
    capturedScopeGen === scopeGen &&
    currentScopeKey() === capturedScopeKey &&
    effectiveTenantId.value === capturedTenantId &&
    showScopeBar.value === capturedShowScope &&
    scopeUserId.value === capturedAccountId &&
    (scopeUserId.value === '__guest__') === capturedGuestOnly &&
    scopeAgentId.value === capturedAgentId

  if (!capturedTenantId && !capturedShowScope) {
    rules.value = []
    events.value = []
    loading.value = false
    return
  }
  loading.value = true
  error.value = ''
  try {
    if (capturedShowScope) {
      const qs = new URLSearchParams()
      if (capturedAccountId) qs.set('user_id', capturedAccountId)
      if (capturedAgentId) qs.set('agent_id', capturedAgentId)
      const suffix = qs.toString() ? `?${qs.toString()}` : ''
      const [rRes, eRes] = await Promise.all([
        api.get<{ rules?: AlertRule[]; items?: AlertRule[] }>(`/platform/alerts/rules${suffix}`),
        api.get<{ events?: Record<string, unknown>[]; items?: Record<string, unknown>[] }>(
          `/platform/alerts/events${suffix}`,
        ),
      ])
      // R3-P1-11: Discard stale out-of-order responses after a Super-Admin scope switch!
      if (!isCurrentRequest()) return
      rules.value = rRes?.rules ?? rRes?.items ?? []
      confirmedRuleEnabled.clear()
      for (const item of rules.value) confirmedRuleEnabled.set(item.id, item.enabled)
      events.value = (eRes?.events ?? eRes?.items ?? []).map(normalizeAlertEvent)
      void loadPlatformAccountsIfNeeded()
    } else {
      const adapter = getPlatformAdapter()
      const [r, e] = await Promise.all([
        adapter.ops.listAlertRules(capturedTenantId),
        adapter.ops.listAlertEvents(capturedTenantId),
      ])
      if (!isCurrentRequest()) return
      rules.value = r
      confirmedRuleEnabled.clear()
      for (const item of rules.value) confirmedRuleEnabled.set(item.id, item.enabled)
      events.value = e
    }
  } catch (err) {
    if (!isCurrentRequest()) return
    error.value = err instanceof Error ? err.message : String(err)
  } finally {
    if (gen === loadGen) {
      initialResolved.value = true
      loading.value = false
    }
  }
}

async function createRule() {
  clearIfScopeChanged()
  if (creating.value || (!effectiveTenantId.value && !showScopeBar.value) || !draft.name.trim()) {
    return
  }
  // R4-P1-10 + R5-P1-04 (R7): Fence creation on dedicated `createGen` + `scopeGen` +
  // `currentScopeKey()` (decoupled from `loadGen`) so a same-scope refresh NEVER skips
  // `creating.value = false`, while scope switches still fence delayed create responses!
  const capturedCreateGen = ++createGen
  const createScopeGen = scopeGen
  const createScopeKey = currentScopeKey()
  const capturedTenantId = effectiveTenantId.value
  const capturedShowScope = showScopeBar.value
  const isCurrentCreate = () =>
    capturedCreateGen === createGen &&
    createScopeGen === scopeGen &&
    currentScopeKey() === createScopeKey
  const payload = {
    name: draft.name.trim(),
    kind: draft.kind,
    enabled: true,
    threshold: draft.threshold,
    cooldown_secs: Math.max(30, draft.cooldown_secs || 300),
    ...(capturedShowScope && draft.owner_user_id ? { owner_user_id: draft.owner_user_id } : {}),
    ...(capturedShowScope && draft.agent_id ? { agent_id: draft.agent_id } : {}),
  }
  creating.value = true
  error.value = ''
  try {
    const created = capturedShowScope
      ? await api.post<AlertRule>('/platform/alerts/rules', payload)
      : await getPlatformAdapter().ops.createAlertRule(capturedTenantId, payload)
    if (!isCurrentCreate()) {
      return
    }
    rules.value = [...rules.value.filter((r) => r.id !== created.id), created]
    resetCreateDraft()
    dialogOpen.value = false
  } catch (err) {
    if (!isCurrentCreate()) return
    error.value = err instanceof Error ? err.message : String(err)
  } finally {
    if (isCurrentCreate()) {
      creating.value = false
    }
  }
}

const confirmedRuleEnabled = new Map<string, boolean>()
let dirtyScope = false
let hasBeenDeactivated = false

async function toggleRule(rule: AlertRule, enabled: boolean) {
  if (!effectiveTenantId.value && !showScopeBar.value) return
  const startScopeGen = scopeGen
  const startScopeKey = currentScopeKey()
  const capturedTenantId = effectiveTenantId.value
  const capturedShowScope = showScopeBar.value
  if (!confirmedRuleEnabled.has(rule.id)) {
    confirmedRuleEnabled.set(rule.id, rule.enabled)
  }
  const confirmedVal = confirmedRuleEnabled.get(rule.id) ?? rule.enabled
  const reqSeq = (ruleToggleSeq.get(rule.id) ?? 0) + 1
  ruleToggleSeq.set(rule.id, reqSeq)

  // Optimistic toggle
  rules.value = rules.value.map((r) => (r.id === rule.id ? { ...r, enabled } : r))
  error.value = ''
  try {
    const updated = capturedShowScope
      ? await api.patch<AlertRule>(`/platform/alerts/rules/${encodeURIComponent(rule.id)}`, { enabled })
      : await getPlatformAdapter().ops.updateAlertRule(capturedTenantId, rule.id, { enabled })
    if (
      startScopeGen !== scopeGen ||
      currentScopeKey() !== startScopeKey ||
      ruleToggleSeq.get(rule.id) !== reqSeq
    ) {
      return
    }
    confirmedRuleEnabled.set(rule.id, updated.enabled)
    rules.value = rules.value.map((r) => (r.id === rule.id ? updated : r))
  } catch (err) {
    if (startScopeGen !== scopeGen || currentScopeKey() !== startScopeKey) return
    if (ruleToggleSeq.get(rule.id) === reqSeq) {
      rules.value = rules.value.map((r) => (r.id === rule.id ? { ...r, enabled: confirmedVal } : r))
    }
    error.value = err instanceof Error ? err.message : String(err)
  }
}

async function removeRule(id: string) {
  if (!effectiveTenantId.value && !showScopeBar.value) return
  const startScopeGen = scopeGen
  const startScopeKey = currentScopeKey()
  const capturedTenantId = effectiveTenantId.value
  const capturedShowScope = showScopeBar.value
  const idx = rules.value.findIndex((r) => r.id === id)
  if (idx < 0) return
  const removed = rules.value[idx]

  // Optimistic delete
  rules.value = rules.value.filter((r) => r.id !== id)
  error.value = ''
  try {
    if (capturedShowScope) {
      await api.delete(`/platform/alerts/rules/${encodeURIComponent(id)}`)
    } else {
      await getPlatformAdapter().ops.deleteAlertRule(capturedTenantId, id)
    }
  } catch (err) {
    if (startScopeGen !== scopeGen || currentScopeKey() !== startScopeKey) return
    if (!rules.value.some((r) => r.id === removed.id)) {
      const next = [...rules.value]
      next.splice(Math.min(idx, next.length), 0, removed)
      rules.value = next
    }
    error.value = err instanceof Error ? err.message : String(err)
  }
}

function syncQueryFromRoute() {
  const q = route.query as Record<string, unknown>
  scopeUserId.value = resolveScopeUser(q)
  scopeAgentId.value = resolveScopeAgent(q)
}

watch(
  () => [
    route.query.account_scope,
    route.query.user_id,
    route.query.agent_id,
    route.query.device_id,
  ],
  () => {
    if (!isActive.value) return
    syncQueryFromRoute()
  },
)

let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

onDeactivate(() => {
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
})

onActivate(() => {
  if (!hasBeenDeactivated) return
  syncQueryFromRoute()
  if (dirtyScope) {
    dirtyScope = false
    cancelPendingActivateRefresh()
    cancelActivateRefresh = scheduleAfterPaint(() => {
      cancelActivateRefresh = null
      if (!isActive.value) return
      clearIfScopeChanged()
      confirmedRuleEnabled.clear()
      void loadAll()
    })
  }
})

onBeforeUnmount(() => {
  cancelPendingActivateRefresh()
})

watch(dialogOpen, (open) => {
  if (open) {
    if (showScopeBar.value) {
      draft.owner_user_id =
        scopeUserId.value && scopeUserId.value !== '__guest__' ? scopeUserId.value : null
      draft.agent_id = scopeAgentId.value
      void loadPlatformAccountsIfNeeded()
    } else {
      draft.owner_user_id = null
      draft.agent_id = null
    }
  }
})

watch([scopeUserId, scopeAgentId, showScopeBar, effectiveTenantId], () => {
  clearIfScopeChanged()
  confirmedRuleEnabled.clear()
  if (!isActive.value) {
    dirtyScope = true
    return
  }
  dirtyScope = false
  void loadAll()
})

onMounted(() => {
  void loadAll()
})
</script>
