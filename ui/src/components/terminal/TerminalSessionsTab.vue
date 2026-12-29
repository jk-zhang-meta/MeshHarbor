<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="d-flex flex-column ga-3" data-testid="web-sessions-tab">
    <v-alert
      v-if="bannerMessage"
      :type="bannerTone"
      variant="tonal"
      closable
      density="compact"
      @click:close="$emit('clear-banner')"
    >
      {{ bannerMessage }}
    </v-alert>

    <v-card v-if="sessions.length === 0" variant="outlined" class="pa-8 text-center">
      <v-icon size="36" color="medium-emphasis">mdi-console</v-icon>
      <div class="text-subtitle-1 font-weight-medium mt-2">{{ t('mh.terminal.emptySessions') }}</div>
      <div class="text-body-2 text-medium-emphasis mt-1">
        {{ t('mh.terminal.emptySessionsDesc') }}
      </div>
    </v-card>

    <v-row v-else dense>
      <!-- Left Session Rail -->
      <v-col cols="12" md="4" lg="3">
        <v-card variant="outlined" class="rounded-lg overflow-hidden" data-testid="web-sessions-rail">
          <div class="pa-3 border-b">
            <v-text-field
              v-model="search"
              density="compact"
              variant="outlined"
              hide-details
              prepend-inner-icon="mdi-magnify"
              :placeholder="t('mh.terminal.filterPlaceholder')"
              class="mb-2"
            />
            <div class="d-flex flex-wrap ga-1">
              <v-chip
                v-for="flt in filterOptions"
                :key="flt.value"
                size="x-small"
                :color="stateFilter === flt.value ? 'primary' : undefined"
                :variant="stateFilter === flt.value ? 'flat' : 'tonal'"
                @click="stateFilter = flt.value"
              >
                {{ flt.label }}
              </v-chip>
            </div>
          </div>

          <v-list density="compact" nav class="pa-2" style="max-height: 460px; overflow-y: auto">
            <v-list-item
              v-for="sess in filteredSessions"
              :key="sess.session_id"
              :active="wsState.activeTabId === sess.session_id"
              rounded="lg"
              class="mb-1"
              :data-testid="`web-session-item-${sess.short_id}`"
              @click="$emit('open-session', sess)"
            >
              <template #prepend>
                <span :class="statusColorClass(sess)" class="mr-2 font-weight-bold">
                  {{ statusGlyph(sess) }}
                </span>
              </template>
              <v-list-item-title class="text-body-2 font-weight-medium">
                {{ sess.name || sess.short_id }}
              </v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ sess.device_name }} · {{ sess.fg_process || `exit ${sess.exit_code ?? 0}` }} ·
                {{
                  sess.carrier_kind === 'offline'
                    ? t('mh.terminal.offline')
                    : `${sess.carrier_kind} ${sess.carrier_rtt_ms ?? '—'}ms`
                }}
              </v-list-item-subtitle>
              <template #append>
                <v-btn
                  size="x-small"
                  variant="text"
                  icon="mdi-information-outline"
                  @click.stop="inspectorSession = sess"
                />
              </template>
            </v-list-item>
          </v-list>
        </v-card>
      </v-col>

      <!-- Right Multi-Tab + Split-Pane Workbench -->
      <v-col cols="12" md="8" lg="9">
        <div class="d-flex align-center flex-wrap ga-2 mb-2">
          <v-chip
            v-for="tabId in wsState.openTabIds"
            :key="tabId"
            size="small"
            closable
            :color="wsState.activeTabId === tabId ? 'primary' : 'default'"
            :variant="wsState.activeTabId === tabId ? 'flat' : 'tonal'"
            @click="manager.setActiveTab(tabId)"
            @click:close="manager.closeTab(tabId)"
          >
            {{ sessionById(tabId)?.name || tabId.slice(0, 8) }}
          </v-chip>
          <span class="text-caption text-medium-emphasis ml-auto font-mono">
            WebGL {{ wsState.activeWebglContexts }}/2 · WSS ≤512 KiB/stream
          </span>
        </div>

        <v-row v-if="activeSession && activePane" dense>
          <v-col :cols="12" :xl="splitSession && splitPane ? 6 : 12">
            <XtermViewport
              :session="activeSession"
              :pane="activePane"
              @request-conflict="conflictSession = activeSession"
              @toggle-split="toggleSplitPane"
              @open-inspector="inspectorSession = activeSession"
              @request-kill="killSession = activeSession"
              @reconnect="manager.reconnectPane(tenantId, activeSession)"
            />
          </v-col>
          <v-col v-if="splitSession && splitPane" cols="12" xl="6">
            <XtermViewport
              :session="splitSession"
              :pane="splitPane"
              split
              @request-conflict="conflictSession = splitSession"
              @close-split="manager.setSplitTab(null)"
              @open-inspector="inspectorSession = splitSession"
              @request-kill="killSession = splitSession"
              @reconnect="manager.reconnectPane(tenantId, splitSession)"
            />
          </v-col>
        </v-row>
      </v-col>
    </v-row>

    <!-- Writer Conflict Dialog -->
    <v-dialog v-model="conflictDialogOpen" max-width="480">
      <v-card v-if="conflictSession">
        <v-card-title>{{ t('mh.terminal.writerConflictTitle') }}</v-card-title>
        <v-card-text>
          <p class="text-body-2 mb-3">
            {{ t('mh.terminal.writerConflictDesc', { name: conflictSession.name || conflictSession.short_id }) }}
          </p>
          <div class="d-flex flex-column ga-2">
            <v-btn
              color="primary"
              variant="tonal"
              block
              :loading="controlBusy"
              data-testid="web-btn-control-handoff"
              @click="resolveConflict('handoff')"
            >
              {{ t('mh.terminal.actionHandoff') }}
            </v-btn>
            <v-btn
              color="warning"
              variant="tonal"
              block
              :loading="controlBusy"
              data-testid="web-btn-control-steal"
              @click="resolveConflict('steal')"
            >
              {{ t('mh.terminal.actionSteal') }}
            </v-btn>
            <v-btn
              variant="outlined"
              block
              :loading="controlBusy"
              data-testid="web-btn-control-watch"
              @click="resolveConflict('watch')"
            >
              {{ t('mh.terminal.actionWatch') }}
            </v-btn>
          </div>
        </v-card-text>
      </v-card>
    </v-dialog>

    <!-- Kill Confirmation Dialog -->
    <v-dialog v-model="killDialogOpen" max-width="440">
      <v-card v-if="killSession">
        <v-card-title>{{ t('mh.terminal.killTitle') }}</v-card-title>
        <v-card-text>
          {{ t('mh.terminal.killDesc', { name: killSession.name || killSession.short_id }) }}
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="killSession = null">{{ t('common.cancel') }}</v-btn>
          <v-btn color="error" variant="flat" @click="confirmKill">{{ t('mh.terminal.killConfirm') }}</v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Session Inspector Drawer -->
    <v-navigation-drawer v-model="inspectorOpen" location="right" temporary width="420">
      <div v-if="inspectorSession" class="pa-4 d-flex flex-column ga-3">
        <div class="d-flex align-center justify-space-between">
          <div>
            <div class="text-subtitle-1 font-weight-bold">
              {{ inspectorSession.name || inspectorSession.short_id }}
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ inspectorSession.remote_user }}@{{ inspectorSession.device_name }} · {{ inspectorSession.cwd || '~' }}
            </div>
          </div>
          <v-btn icon="mdi-close" size="small" variant="text" @click="inspectorSession = null" />
        </div>

        <v-card variant="outlined" class="pa-3">
          <div class="text-caption font-weight-bold text-uppercase mb-2">
            {{ t('mh.terminal.persistenceCaps') }}
          </div>
          <div
            v-for="[label, val] in persistenceRows(inspectorSession)"
            :key="label"
            class="d-flex justify-space-between py-1 text-body-2"
          >
            <span>{{ label }}</span>
            <v-chip size="x-small" :color="val === 'yes' ? 'success' : val === 'degraded' ? 'warning' : 'default'">
              {{ val }}
            </v-chip>
          </div>
        </v-card>

        <v-card variant="outlined" class="pa-3">
          <div class="text-caption font-weight-bold text-uppercase mb-2">
            {{ t('mh.terminal.commandBlocks') }}
          </div>
          <div v-for="blk in inspectorSession.command_blocks" :key="blk.block_id" class="mb-2 pa-2 rounded bg-surface-variant">
            <div class="d-flex justify-space-between align-center mb-1">
              <v-chip size="x-small" color="primary" variant="tonal">{{ blk.provenance }}</v-chip>
              <v-chip size="x-small" :color="blk.exit_code === 0 ? 'success' : blk.exit_code === null ? 'info' : 'error'">
                {{ blk.exit_code === null ? 'running' : `exit ${blk.exit_code}` }}
              </v-chip>
            </div>
            <div class="text-caption font-mono">{{ blk.command_text || '(unavailable)' }}</div>
          </div>
        </v-card>
      </div>
    </v-navigation-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import type { WebTerminalSession } from '@/api/terminal'
import { webTerminalStreamManager } from './terminalStreamManager'
import XtermViewport from './XtermViewport.vue'

const props = defineProps<{
  tenantId: string
  sessions: WebTerminalSession[]
  bannerMessage: string | null
  bannerTone: 'info' | 'warning' | 'error'
}>()

const emit = defineEmits<{
  (e: 'open-session', sess: WebTerminalSession, inSplit?: boolean): void
  (e: 'control-session', sess: WebTerminalSession, action: 'handoff' | 'steal' | 'watch'): void
  (e: 'kill-session', sess: WebTerminalSession): void
  (e: 'clear-banner'): void
}>()

const { t } = useI18n()
const manager = webTerminalStreamManager
const wsState = manager.reactiveState

const search = ref('')
const stateFilter = ref<'all' | 'running' | 'detached' | 'exited'>('all')
const conflictSession = ref<WebTerminalSession | null>(null)
const controlBusy = ref(false)
const killSession = ref<WebTerminalSession | null>(null)
const inspectorSession = ref<WebTerminalSession | null>(null)

const conflictDialogOpen = computed({
  get: () => Boolean(conflictSession.value),
  set: (v: boolean) => {
    if (!v) conflictSession.value = null
  },
})
const killDialogOpen = computed({
  get: () => Boolean(killSession.value),
  set: (v: boolean) => {
    if (!v) killSession.value = null
  },
})
const inspectorOpen = computed({
  get: () => Boolean(inspectorSession.value),
  set: (v: boolean) => {
    if (!v) inspectorSession.value = null
  },
})

const filterOptions = computed(() => [
  { value: 'all' as const, label: t('mh.terminal.filterAll') },
  { value: 'running' as const, label: t('mh.terminal.filterRunning') },
  { value: 'detached' as const, label: t('mh.terminal.filterDetached') },
  { value: 'exited' as const, label: t('mh.terminal.filterExited') },
])

const filteredSessions = computed(() => {
  const q = search.value.trim().toLowerCase()
  return props.sessions.filter((s) => {
    if (stateFilter.value === 'running' && s.process_state !== 'running') return false
    if (stateFilter.value === 'detached' && s.attachment_state !== 'detached') return false
    if (stateFilter.value === 'exited' && s.process_state !== 'exited' && s.process_state !== 'lost') {
      return false
    }
    if (!q) return true
    return `${s.name ?? ''} ${s.short_id} ${s.device_name} ${s.fg_process ?? ''} ${s.tags.join(' ')}`
      .toLowerCase()
      .includes(q)
  })
})

function sessionById(id: string | null): WebTerminalSession | null {
  if (!id) return null
  return props.sessions.find((s) => s.session_id === id) ?? null
}

const activeSession = computed(() => sessionById(wsState.activeTabId))
const activePane = computed(() => (wsState.activeTabId ? wsState.panes[wsState.activeTabId] ?? null : null))
const splitSession = computed(() => sessionById(wsState.splitTabId))
const splitPane = computed(() => (wsState.splitTabId ? wsState.panes[wsState.splitTabId] ?? null : null))

function statusGlyph(s: WebTerminalSession): string {
  if (s.connectivity_state === 'offline') return '○'
  if (s.process_state === 'exited') return s.exit_code === 0 ? '✓' : '✕'
  if (s.process_state === 'lost') return '✕'
  if (s.attachment_state === 'detached') return '◐'
  return '●'
}

function statusColorClass(s: WebTerminalSession): string {
  if (s.connectivity_state === 'offline') return 'text-medium-emphasis'
  if (s.process_state === 'exited') return s.exit_code === 0 ? 'text-success' : 'text-error'
  if (s.attachment_state === 'detached') return 'text-warning'
  return 'text-success'
}

function toggleSplitPane() {
  if (wsState.splitTabId) {
    manager.setSplitTab(null)
    return
  }
  const other = props.sessions.find((s) => s.session_id !== wsState.activeTabId)
  if (other) emit('open-session', other, true)
}

function resolveConflict(action: 'handoff' | 'steal' | 'watch') {
  if (!conflictSession.value) return
  // Board C P1 #24: delegate to server-side control endpoint — UI role updates
  // ONLY after the server acknowledges the transition!
  const target = conflictSession.value
  conflictSession.value = null
  emit('control-session', target, action)
}

function confirmKill() {
  if (!killSession.value) return
  emit('kill-session', killSession.value)
  killSession.value = null
}

function persistenceRows(sess: WebTerminalSession): Array<[string, string]> {
  return [
    ['Daemon Restart', sess.persistence_caps.survives_daemon_restart],
    ['Package Upgrade', sess.persistence_caps.survives_package_upgrade],
    ['User Logout', sess.persistence_caps.survives_user_logout],
    ['Host Crash', sess.persistence_caps.survives_host_crash],
    ['Host Reboot', sess.persistence_caps.survives_reboot],
  ]
}
</script>
