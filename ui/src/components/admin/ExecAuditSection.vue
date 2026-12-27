<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-card variant="outlined">
    <v-card-title class="d-flex align-center">
      <v-icon icon="mdi-clipboard-text-clock-outline" color="primary" class="mr-2" />
      <span>{{ t('mh.audit.exec.title') }}</span>
      <v-spacer />
      <v-btn
        icon="mdi-refresh"
        size="small"
        variant="text"
        :loading="loading"
        :aria-label="t('mh.audit.refresh')"
        @click="load"
      />
    </v-card-title>

    <v-card-subtitle class="pb-2 text-wrap">
      {{ t('mh.audit.exec.subtitle') }}
    </v-card-subtitle>

    <v-card-text>
      <v-alert v-if="error" type="error" variant="tonal" density="compact" class="mb-3">
        {{ error }}
      </v-alert>

      <div v-if="!loading && !entries.length" class="text-medium-emphasis text-caption">
        {{ t('mh.audit.exec.empty') }}
      </div>

      <!-- A card per entry below 600 px (table-stack-xs): the result and the
           command or detail sat about three screens to the right. 20 cards at
           a time (100 full cards were 43,398 px), and FR-120 P4: a card shows
           what decides (the device, when, the result, the command's first two
           lines) and opens on a tap for who, how and the whole command. Six
           labelled lines a card made the page 3.3× its desktop height. -->
      <template v-else>
        <v-table density="compact" class="table-stack-xs table-stack-xs--compact">
          <thead>
            <tr>
              <th>{{ t('mh.audit.col.when') }}</th>
              <th>{{ t('mh.audit.col.device') }}</th>
              <th>{{ t('mh.audit.col.who') }}</th>
              <th>{{ t('mh.audit.col.via') }}</th>
              <th>{{ t('mh.audit.col.command') }}</th>
              <th>{{ t('mh.audit.col.result') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="e in visible"
              :key="e.request_id"
              :class="{ 'stack-open': isOpen(e.request_id) }"
            >
              <td v-if="xs">
                <button
                  type="button"
                  class="stack-toggle"
                  :aria-expanded="isOpen(e.request_id)"
                  data-testid="audit-row-toggle"
                  @click="toggle(e.request_id)"
                >
                  <span class="stack-toggle__text">
                    <span class="font-weight-medium">{{ deviceName(e.agent_id) }}</span>
                    <span class="text-caption text-medium-emphasis"> · {{ fmtWhen(e.at) }}</span>
                  </span>
                  <v-chip size="x-small" :color="resultColor(e)" variant="flat" class="flex-shrink-0">
                    {{ resultLabel(e) }}
                  </v-chip>
                  <v-icon size="small" class="flex-shrink-0" aria-hidden="true">
                    {{ isOpen(e.request_id) ? 'mdi-chevron-up' : 'mdi-chevron-down' }}
                  </v-icon>
                </button>
              </td>
              <td v-if="!xs" :data-label="t('mh.audit.col.when')" class="text-no-wrap">{{ fmtWhen(e.at) }}</td>
              <td v-if="!xs" :data-label="t('mh.audit.col.device')" class="text-no-wrap">{{ deviceName(e.agent_id) }}</td>
              <td :data-label="t('mh.audit.col.who')" class="text-no-wrap stack-detail">{{ userName(e.user_id) }}</td>
              <td :data-label="t('mh.audit.col.via')" class="stack-detail">
                <v-chip size="x-small" variant="tonal">{{ e.source }}</v-chip>
              </td>
              <td :data-label="t('mh.audit.col.command')" class="stack-block">
                <code
                  class="audit-cmd"
                  :class="{ 'audit-cmd--open': isOpen(e.request_id) }"
                  :title="e.command"
                >{{ e.command }}</code>
              </td>
              <td v-if="!xs" :data-label="t('mh.audit.col.result')" class="text-no-wrap">
                <v-chip size="x-small" :color="resultColor(e)" variant="flat">
                  {{ resultLabel(e) }}
                </v-chip>
                <v-chip
                  v-if="ranAsLabel(e)"
                  size="x-small"
                  variant="outlined"
                  class="ml-1"
                  :title="ranAsTitle(e)"
                >
                  {{ ranAsLabel(e) }}
                </v-chip>
              </td>
              <!-- The identity it ran as, spelled out: on a desktop that is
                   the chip's title, which a finger never reaches. -->
              <td v-if="xs && ranAsLabel(e)" :data-label="t('mh.audit.col.ranAs')" class="stack-detail">
                {{ ranAsTitle(e) }}
              </td>
            </tr>
          </tbody>
        </v-table>
        <div v-if="remaining" class="text-center mt-2">
          <v-btn variant="tonal" size="small" data-testid="audit-show-more" @click="showMore">
            {{ t('mh.audit.showMore', { n: nextCount }) }}
          </v-btn>
        </div>
      </template>
    </v-card-text>
  </v-card>
</template>

<script setup lang="ts">
import { computed, onActivated, onMounted, ref, watch } from 'vue'
import { useDisplay } from 'vuetify'
import { useAgentStore, type ExecAuditEntry } from '@/stores/agents'
import { deviceLabel } from '@/composables/useHideDeviceName'
import { useOpenRows } from '@/composables/useOpenRows'
import { usePhoneSlice } from '@/composables/usePhoneSlice'
import { useViewActive } from '@/composables/useKeepAliveState'
import { useI18n } from 'vue-i18n'

defineOptions({ name: 'ExecAuditSection' })

const { t, locale } = useI18n()
const { isActive } = useViewActive()

const props = defineProps<{
  tenantId: string
  /** Narrow to one device's history; omit for the whole org. */
  agentId?: string
}>()

const agentStore = useAgentStore()
const entries = ref<ExecAuditEntry[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

// FR-116 P3d — a phone shows 20 cards at a time. FR-120 P4 — each card shows
// what decides and opens on a tap for the rest, the whole command included
// (`title` is the desktop's way to the whole of it, and a touch screen has no
// hover).
const { xs } = useDisplay()
const { visible, remaining, nextCount, showMore } = usePhoneSlice(entries)
const { isOpen, toggle } = useOpenRows<string>()

/** Human wording for each refusal, so a reader learns WHICH gate said no.
 *  "Denied" alone would throw away the only useful part of the record. */
/** Refusal codes this UI names; any other is shown as sent. */
const DENY_CODES = new Set([
  'org_disabled',
  'no_permission',
  'device_disabled',
  'caller_not_allowed',
  'shell_not_allowed',
  'origin_not_allowed',
  'unsupported',
  'offline',
  'consent_denied',
  'rate_limited',
  'agent_disabled',
  'system_required',
  'claim_refused',
  'run_as_unavailable',
])

/** FR-94 — the identity the server sent the command to. `worker` stays
 *  unlabelled on purpose: it is every device before FR-94 (root on Linux). */
function ranAsLabel(e: ExecAuditEntry): string | null {
  return e.ran_as === 'system' || e.ran_as === 'console_user' ? t(`mh.audit.ranAs.${e.ran_as}`) : null
}

function ranAsTitle(e: ExecAuditEntry): string {
  return e.ran_as === 'system'
    ? t('mh.audit.ranAsSystemTitle')
    : t('mh.audit.ranAsUserTitle')
}

const deviceNames = computed(() => {
  const m: Record<string, string> = {}
  for (const a of agentStore.agents) m[a.id] = deviceLabel(a)
  return m
})

const userNames = computed(() => {
  const m: Record<string, string> = {}
  for (const u of agentStore.tenantMembers) m[u.user_id] = u.display_name || u.nickname || u.user_id
  return m
})

function deviceName(id: string): string {
  return deviceNames.value[id] ?? id.slice(0, 8)
}

function userName(id: string): string {
  // FR-94 — a refused claim names no user: the device's service asked.
  if (/^0{24}$/.test(id)) return t('mh.audit.deviceService')
  return userNames.value[id] ?? id.slice(0, 8)
}

function resultLabel(e: ExecAuditEntry): string {
  if (e.denied) return DENY_CODES.has(e.denied) ? t(`mh.audit.deny.${e.denied}`) : e.denied
  if (e.exit_code === 0) return t('mh.audit.ok')
  return t('mh.audit.exit', { code: e.exit_code ?? '?' })
}

function resultColor(e: ExecAuditEntry): string {
  if (e.denied) return 'error'
  return e.exit_code === 0 ? 'success' : 'warning'
}

function fmtWhen(at: string): string {
  const d = new Date(at)
  return Number.isNaN(d.getTime()) ? at : d.toLocaleString(String(locale.value))
}

async function load() {
  loading.value = true
  error.value = null
  try {
    const res = await agentStore.fetchExecAudit(props.tenantId, {
      agentId: props.agentId,
      perPage: 100,
    })
    entries.value = res.items
  } catch (e) {
    error.value = (e as Error).message
    entries.value = []
  } finally {
    loading.value = false
  }
}

let dirtyReload = false

watch(
  () => [props.tenantId, props.agentId] as const,
  () => {
    if (!isActive.value) {
      entries.value = []
      dirtyReload = true
      return
    }
    dirtyReload = false
    void load()
    if (!agentStore.tenantMembers.length) {
      void agentStore.fetchTenantMembers(props.tenantId)
    }
  },
)

onMounted(() => {
  void load()
  if (!agentStore.tenantMembers.length) {
    void agentStore.fetchTenantMembers(props.tenantId)
  }
})

onActivated(() => {
  if (dirtyReload) {
    dirtyReload = false
    void load()
    if (!agentStore.tenantMembers.length) {
      void agentStore.fetchTenantMembers(props.tenantId)
    }
  }
})

defineExpose({ load })
</script>

<style scoped>
.audit-cmd {
  font-size: 0.75rem;
  /* Long one-liners are the norm here; clamp rather than let one row blow
     the table's width out. */
  display: inline-block;
  max-width: 42ch;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
  vertical-align: bottom;
}
/* A phone stacks the row into a card (table-stack-xs), so the command has
   the card's whole width and nothing to blow out. It shows two lines until
   its card is opened (`title`, above, is the desktop's way in, and a touch
   screen has no hover). A script showed in full ran to 1,936 px in one
   card. */
@media (max-width: 599.98px) {
  .audit-cmd {
    display: -webkit-box;
    -webkit-box-orient: vertical;
    -webkit-line-clamp: 2;
    line-clamp: 2;
    max-width: 100%;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }
  .audit-cmd--open {
    display: block;
    -webkit-line-clamp: unset;
    line-clamp: none;
  }
}
</style>
