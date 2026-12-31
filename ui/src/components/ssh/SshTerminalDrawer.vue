<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-navigation-drawer
    :model-value="modelValue"
    location="right"
    temporary
    :width="760"
    class="ssh-drawer"
    data-testid="ssh-terminal-drawer"
    @update:model-value="(v) => emit('update:modelValue', Boolean(v))"
  >
    <div class="ssh-drawer-shell">
      <!-- Header with Persistent Active-Host Badge -->
      <header class="ssh-drawer-head">
        <div class="d-flex align-center ga-2 min-width-0">
          <v-icon color="primary">mdi-console-network-outline</v-icon>
          <span class="font-weight-semibold text-subtitle-1 text-truncate">
            {{ t('mh.sshDrawer.title') }}
          </span>
          <v-chip
            v-if="activeTab"
            size="small"
            variant="flat"
            :color="activeTab.connected ? 'primary' : 'error'"
            class="mh-mono"
            data-testid="ssh-active-host-badge"
          >
            {{ activeTab.agentName }}
            <template v-if="!activeTab.connected"> · {{ t('mh.sshDrawer.disconnected') }}</template>
          </v-chip>
        </div>
        <div class="d-flex align-center ga-1">
          <v-btn
            size="x-small"
            variant="tonal"
            prepend-icon="mdi-code-braces"
            data-testid="ssh-toggle-snippets-btn"
            @click="showSnippets = !showSnippets"
          >
            {{ t('mh.sshDrawer.snippets') }}
          </v-btn>
          <v-btn
            size="x-small"
            variant="outlined"
            prepend-icon="mdi-table-split-cell"
            :disabled="batchTargets.length === 0"
            data-testid="ssh-batch-inspect-btn"
            @click="mode = mode === 'batch' ? 'terminal' : 'batch'"
          >
            {{ t('mh.sshDrawer.batchCompare') }} ({{ batchTargets.length }})
          </v-btn>
          <v-btn
            icon="mdi-close"
            size="x-small"
            variant="text"
            :aria-label="t('common.close')"
            @click="emit('update:modelValue', false)"
          />
        </div>
      </header>

      <!-- Multi-Host Tab Strip (Zero Implicit Broadcast) -->
      <div class="ssh-tabs-strip" role="tablist" data-testid="ssh-host-tabs">
        <button
          v-for="tab in tabs"
          :key="tab.id"
          type="button"
          role="tab"
          class="ssh-tab-pill"
          :class="{
            'is-active': tab.id === activeTabId,
            'is-disconnected': !tab.connected,
          }"
          :aria-selected="tab.id === activeTabId"
          :data-testid="`ssh-tab-${tab.agentId}`"
          @click="activeTabId = tab.id"
        >
          <span class="ssh-tab-dot" :class="tab.connected ? 'is-online' : 'is-offline'" />
          <span class="text-truncate">{{ tab.agentName }}</span>
          <span
            v-if="!tab.connected"
            class="ssh-tab-off-badge"
            data-testid="ssh-tab-disconnected-indicator"
          >
            !
          </span>
          <span class="ssh-tab-close" @click.stop="closeTab(tab.id)">×</span>
        </button>

        <v-menu v-if="availableTargets.length > 0">
          <template #activator="{ props: menuProps }">
            <v-btn
              v-bind="menuProps"
              size="x-small"
              variant="text"
              prepend-icon="mdi-plus"
              data-testid="ssh-add-tab-btn"
            >
              {{ t('mh.sshDrawer.addHost') }}
            </v-btn>
          </template>
          <v-list density="compact">
            <v-list-item
              v-for="dev in availableTargets"
              :key="dev.id"
              :title="dev.name"
              :subtitle="dev.online ? t('mh.vpn.device.online') : t('mh.vpn.device.offline')"
              @click="openHostTab(dev)"
            />
          </v-list>
        </v-menu>
      </div>

      <!-- Saved Ops Snippets Strip -->
      <div v-if="showSnippets" class="ssh-snippets-panel" data-testid="ssh-snippets-panel">
        <div class="d-flex align-center justify-space-between mb-2">
          <span class="text-caption font-weight-semibold">{{ t('mh.sshDrawer.savedSnippets') }}</span>
          <v-btn size="x-small" variant="text" prepend-icon="mdi-plus" @click="snippetDialog = true">
            {{ t('mh.sshDrawer.newSnippet') }}
          </v-btn>
        </div>
        <div class="d-flex flex-wrap ga-2">
          <div
            v-for="snip in snippets"
            :key="snip.id"
            class="ssh-snippet-chip"
            :data-testid="`ssh-snippet-${snip.id}`"
          >
            <button
              type="button"
              class="ssh-snippet-run"
              :title="snip.command"
              @click="insertSnippet(snip)"
            >
              <span>{{ snip.name }}</span>
              <span v-if="snip.read_only" class="ssh-ro-badge">{{ t('mh.sshDrawer.readOnly') }}</span>
            </button>
            <button
              type="button"
              class="ssh-snippet-del"
              :aria-label="t('common.delete')"
              @click="deleteSnippet(snip.id)"
            >
              ×
            </button>
          </div>
          <span v-if="snippets.length === 0" class="text-caption text-medium-emphasis">
            {{ t('mh.sshDrawer.noSnippets') }}
          </span>
        </div>
      </div>

      <!-- Mode A: Batch Read-Only Snippet Comparison Table (M13) -->
      <div v-if="mode === 'batch'" class="ssh-batch-body" data-testid="ssh-batch-compare-panel">
        <v-alert type="info" variant="tonal" density="compact" class="mb-3">
          {{ t('mh.sshDrawer.batchReadOnlyNote') }}
        </v-alert>
        <div class="d-flex align-center ga-2 mb-3">
          <v-select
            v-model="selectedBatchSnippetId"
            :items="readOnlySnippetOptions"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.sshDrawer.selectReadOnlySnippet')"
            data-testid="ssh-batch-snippet-select"
          />
          <v-btn
            color="primary"
            size="small"
            variant="flat"
            prepend-icon="mdi-play"
            :loading="batchRunning"
            :disabled="!selectedBatchSnippetId || batchTargets.length === 0"
            data-testid="ssh-batch-run-btn"
            @click="runBatchReadOnlySnippet"
          >
            {{ t('mh.sshDrawer.runAcrossHosts', { n: batchTargets.length }) }}
          </v-btn>
        </div>

        <v-table v-if="batchResults.length > 0" density="compact" data-testid="ssh-batch-results-table">
          <thead>
            <tr>
              <th>{{ t('mh.sshDrawer.colHost') }}</th>
              <th>{{ t('mh.sshDrawer.colStatus') }}</th>
              <th>{{ t('mh.sshDrawer.colOutput') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in batchResults" :key="row.agentId" :data-testid="`ssh-batch-row-${row.agentId}`">
              <td class="font-weight-medium">{{ row.agentName }}</td>
              <td>
                <v-chip size="x-small" variant="tonal" :color="row.ok ? 'success' : 'error'">
                  {{ row.ok ? `exit ${row.exitCode}` : 'error' }}
                </v-chip>
              </td>
              <td>
                <pre class="ssh-batch-pre mh-mono">{{ row.output }}</pre>
              </td>
            </tr>
          </tbody>
        </v-table>
      </div>

      <!-- Mode B: Interactive Single-Active-Host Terminal + Drag-Drop Bulk SFTP -->
      <div
        v-else
        class="ssh-terminal-body"
        :class="{ 'is-dragging': isDraggingFiles }"
        @dragover.prevent="isDraggingFiles = true"
        @dragleave.prevent="isDraggingFiles = false"
        @drop.prevent="onDropFiles"
      >
        <v-alert
          v-if="activeTab && !activeTab.connected"
          type="error"
          variant="tonal"
          density="compact"
          class="mb-2"
          data-testid="ssh-disconnected-alert"
        >
          {{ t('mh.sshDrawer.hostDisconnectedHint', { name: activeTab.agentName }) }}
        </v-alert>

        <!-- Virtualized, Bounded Output Viewport (<= 2,000 lines, <= 2 MiB) -->
        <div
          ref="outputViewportRef"
          class="ssh-output mh-mono"
          data-testid="ssh-terminal-output"
          @scroll.passive="onOutputScroll"
        >
          <div v-if="!activeTab" class="ssh-empty">
            {{ t('mh.sshDrawer.pickHostHint') }}
          </div>
          <div
            v-else
            class="ssh-output-spacer"
            :style="{ height: `${outputTotalHeight}px` }"
          >
            <div
              class="ssh-output-window"
              :style="{ transform: `translate3d(0, ${outputOffsetY}px, 0)` }"
            >
              <div
                v-for="row in visibleOutputRows"
                :key="row.key"
                class="ssh-output-line"
                :class="`ssh-output-line--${row.kind}`"
                :style="{ height: `${OUTPUT_LINE_HEIGHT}px` }"
                data-testid="ssh-output-line"
              >
                <template v-if="row.kind === 'prompt'">
                  <span class="ssh-prompt-host">{{ row.host }} $</span>
                  <span>{{ row.text }}</span>
                </template>
                <template v-else>{{ row.text }}</template>
              </div>
            </div>
          </div>
        </div>

        <!-- Drag & Drop Quick Drop File Transfer Strip -->
        <div v-if="sftpStatus" class="ssh-sftp-status text-caption" data-testid="ssh-sftp-status">
          <v-icon size="14" color="primary" class="mr-1">mdi-file-upload-outline</v-icon>
          <span>{{ sftpStatus }}</span>
        </div>

        <!-- Command Input (Strictly Active Tab Only — Per-Tab Draft, Zero Implicit Broadcast!) -->
        <div class="ssh-input-bar">
          <v-textarea
            ref="commandTextareaRef"
            v-model="commandInput"
            rows="2"
            auto-grow
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono flex-grow-1"
            :disabled="!activeTab || !activeTab.connected || executing"
            :placeholder="activeTab ? t('mh.sshDrawer.inputPlaceholder', { name: activeTab.agentName }) : ''"
            data-testid="ssh-command-input"
            @paste="onPaste"
            @keydown.ctrl.enter.prevent="submitActiveCommand()"
          />
          <v-btn
            color="primary"
            variant="flat"
            size="small"
            prepend-icon="mdi-send"
            :loading="executing"
            :disabled="!activeTab || !activeTab.connected || !commandInput.trim()"
            data-testid="ssh-send-btn"
            @click="submitActiveCommand()"
          >
            {{ t('mh.console.run') }}
          </v-btn>
        </div>
      </div>
    </div>

    <!-- Multiline Paste Guard Modal -->
    <v-dialog v-model="pasteGuardOpen" max-width="520" persistent>
      <v-card v-if="pasteGuardOpen" data-testid="ssh-multiline-paste-dialog">
        <v-card-title class="d-flex align-center ga-2">
          <v-icon color="warning">mdi-alert-outline</v-icon>
          <span>{{ t('mh.sshDrawer.multilinePasteTitle') }}</span>
        </v-card-title>
        <v-card-text>
          <p class="text-body-2 mb-2">
            {{
              t('mh.sshDrawer.multilinePasteBody', {
                lines: pendingPasteLines,
                host: pendingPasteSelection?.hostName || '',
              })
            }}
          </p>
          <pre class="ssh-paste-preview mh-mono">{{ pendingPasteText }}</pre>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" data-testid="ssh-paste-cancel-btn" @click="cancelMultilinePaste">
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn color="warning" variant="flat" data-testid="ssh-paste-confirm-btn" @click="confirmMultilinePaste">
            {{ t('mh.sshDrawer.pasteAnyway') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Create Snippet Dialog -->
    <v-dialog v-model="snippetDialog" max-width="480">
      <v-card data-testid="ssh-create-snippet-dialog">
        <v-card-title>{{ t('mh.sshDrawer.newSnippet') }}</v-card-title>
        <v-card-text class="d-flex flex-column ga-3">
          <v-text-field
            v-model="newSnippet.name"
            density="compact"
            variant="outlined"
            hide-details
            :label="t('mh.sshDrawer.snippetName')"
            data-testid="ssh-snippet-name-input"
          />
          <v-textarea
            v-model="newSnippet.command"
            rows="3"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.console.command')"
            data-testid="ssh-snippet-cmd-input"
          />
          <v-checkbox
            v-model="newSnippet.read_only"
            density="compact"
            hide-details
            color="primary"
            :label="t('mh.sshDrawer.snippetReadOnlyLabel')"
            data-testid="ssh-snippet-ro-checkbox"
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" @click="snippetDialog = false">{{ t('common.cancel') }}</v-btn>
          <v-btn
            color="primary"
            variant="flat"
            :disabled="!newSnippet.name.trim() || !newSnippet.command.trim()"
            data-testid="ssh-snippet-save-btn"
            @click="createSnippet"
          >
            {{ t('common.save') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </v-navigation-drawer>
</template>

<script setup lang="ts">
import { computed, nextTick, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getPlatformAdapter, type OpsSnippet, type UnsubscribeFn } from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import { useAgentStore } from '@/stores/agents'

const MAX_HISTORY_LINES = 2000
const MAX_HISTORY_BYTES = 2 * 1024 * 1024
const MAX_QUICKDROP_BYTES = 512 * 1024 * 1024
const OUTPUT_LINE_HEIGHT = 20
const OUTPUT_VIEWPORT_HEIGHT = 420
const OUTPUT_OVERSCAN = 12
const TERMINAL_UPLOAD_STATUSES = new Set(['completed', 'cancelled', 'failed', 'rejected'])

export interface SshHostTarget {
  id: string
  tenantId?: string | null
  name: string
  online: boolean
  tags?: string[]
}

export interface SshHistoryEntry {
  command: string
  stdout?: string
  stderr?: string
  error?: string
  exitCode?: number | null
}

interface HostTab {
  id: string
  agentId: string
  tenantId: string
  agentName: string
  connected: boolean
  draft: string
  history: SshHistoryEntry[]
}

interface OutputDisplayLine {
  key: string
  kind: 'prompt' | 'stdout' | 'stderr'
  host?: string
  text: string
}

const props = withDefaults(
  defineProps<{
    modelValue: boolean
    tenantId: string
    targets: SshHostTarget[]
    initialHostId?: string | null
    batchTargetIds?: string[]
  }>(),
  {
    initialHostId: null,
    batchTargetIds: () => [],
  },
)

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
}>()

const { t } = useI18n()
const platformStore = usePlatformStore()
const agentStore = useAgentStore()

const tabs = ref<HostTab[]>([])
const activeTabId = ref<string | null>(null)
const mode = ref<'terminal' | 'batch'>('terminal')
const showSnippets = ref(true)
const snippets = ref<OpsSnippet[]>([])
const executing = ref(false)
const isDraggingFiles = ref(false)
const sftpStatus = ref('')
const activeUploadCount = ref(0)

const outputViewportRef = ref<HTMLElement | null>(null)
const outputScrollTop = ref(0)
const outputViewportHeight = ref(OUTPUT_VIEWPORT_HEIGHT)
const commandTextareaRef = ref<{ $el?: HTMLElement } | null>(null)
let outputResizeObserver: ResizeObserver | null = null

// Per-tab command draft binding (draft stays isolated to each host tab!).
const commandInput = computed({
  get: () => activeTab.value?.draft ?? '',
  set: (val: string) => {
    if (activeTab.value) {
      activeTab.value.draft = val
    }
  },
})

// Multiline paste guard preserving immutable originating tab identity + cursor selection range (`P2-09`)
const pasteGuardOpen = ref(false)
const pendingPasteText = ref('')
const pendingPasteSelection = ref<{
  tabId: string
  hostName: string
  start: number
  end: number
} | null>(null)
const pendingPasteLines = computed(() =>
  pendingPasteText.value ? pendingPasteText.value.split(/\r?\n/).length : 0,
)

// Snippet creation
const snippetDialog = ref(false)
const newSnippet = reactive({
  name: '',
  command: '',
  read_only: true,
})

// Batch read-only snippet runner
const selectedBatchSnippetId = ref<string | null>(null)
const batchRunning = ref(false)
const batchResults = ref<Array<{ agentId: string; agentName: string; ok: boolean; exitCode: number | null; output: string }>>([])

const activeTab = computed(() => tabs.value.find((tab) => tab.id === activeTabId.value) ?? null)

const availableTargets = computed(() =>
  props.targets.filter((target) => !tabs.value.some((tab) => tab.agentId === target.id)),
)

const batchTargets = computed(() => {
  const ids = new Set(props.batchTargetIds)
  if (ids.size > 0) return props.targets.filter((t) => ids.has(t.id) && t.online)
  return tabs.value
    .filter((tab) => tab.connected)
    .map((tab) => ({
      id: tab.agentId,
      tenantId: tab.tenantId,
      name: tab.agentName,
      online: tab.connected,
    }))
})

const readOnlySnippetOptions = computed(() =>
  snippets.value
    .filter((s) => s.read_only)
    .map((s) => ({ title: `${s.name} (${s.command})`, value: s.id })),
)

const utf8Encoder = new TextEncoder()

function utf8ByteLength(s: string): number {
  return utf8Encoder.encode(s).byteLength
}

function truncateTailByBytes(text: string, maxBytes: number): string {
  if (utf8ByteLength(text) <= maxBytes) return text
  const prefix = '[output truncated]\n'
  const budget = Math.max(0, maxBytes - utf8ByteLength(prefix))
  const bytes = utf8Encoder.encode(text)
  const tail = bytes.subarray(Math.max(0, bytes.length - budget))
  return `${prefix}${new TextDecoder().decode(tail)}`
}

function countLines(text: string): number {
  return text ? text.split(/\r?\n/).length : 0
}

function entryLineCount(entry: SshHistoryEntry): number {
  let count = Math.max(1, countLines(entry.command || ''))
  if (entry.stdout) count += countLines(entry.stdout)
  if (entry.stderr) count += countLines(entry.stderr)
  if (entry.error) count += countLines(entry.error)
  return count
}

function entryByteSize(entry: SshHistoryEntry): number {
  return (
    utf8ByteLength(entry.command || '') +
    utf8ByteLength(entry.stdout || '') +
    utf8ByteLength(entry.stderr || '') +
    utf8ByteLength(entry.error || '')
  )
}

function trimTextTailLines(text: string, maxLines: number): string {
  if (maxLines <= 0) return ''
  const lines = text.split(/\r?\n/)
  if (lines.length <= maxLines) return text
  return lines.slice(lines.length - maxLines).join('\n')
}

/**
 * P2-08: Fit one entry into ONE shared aggregate byte + line budget across
 * `command`, `stdout`, `stderr`, and `error` so total memory & lines can NEVER
 * exceed `MAX_HISTORY_BYTES` or `MAX_HISTORY_LINES`.
 */
function fitEntryWithinBudget(
  rawEntry: SshHistoryEntry,
  maxBytes: number,
  maxLines: number,
): SshHistoryEntry {
  const cmdMaxBytes = Math.min(16_384, maxBytes)
  const cmdMaxLines = Math.max(1, Math.min(128, maxLines))
  const command = trimTextTailLines(truncateTailByBytes(rawEntry.command || '', cmdMaxBytes), cmdMaxLines)
  let remBytes = Math.max(0, maxBytes - utf8ByteLength(command))
  let remLines = Math.max(0, maxLines - Math.max(1, countLines(command)))

  const fitField = (val: string | undefined): string | undefined => {
    if (!val || remBytes <= 0 || remLines <= 0) return undefined
    const trimmed = trimTextTailLines(truncateTailByBytes(val, remBytes), remLines)
    if (!trimmed) return undefined
    remBytes = Math.max(0, remBytes - utf8ByteLength(trimmed))
    remLines = Math.max(0, remLines - countLines(trimmed))
    return trimmed
  }

  return {
    command,
    stdout: fitField(rawEntry.stdout),
    stderr: fitField(rawEntry.stderr),
    error: fitField(rawEntry.error),
    exitCode: rawEntry.exitCode,
  }
}

function appendBoundedHistory(tab: HostTab, rawEntry: SshHistoryEntry) {
  const entry = fitEntryWithinBudget(rawEntry, MAX_HISTORY_BYTES, MAX_HISTORY_LINES)
  tab.history.push(entry)

  let totalLines = 0
  let totalBytes = 0
  for (const h of tab.history) {
    totalLines += entryLineCount(h)
    totalBytes += entryByteSize(h)
  }

  while (tab.history.length > 1 && (totalLines > MAX_HISTORY_LINES || totalBytes > MAX_HISTORY_BYTES)) {
    const dropped = tab.history.shift()!
    totalLines -= entryLineCount(dropped)
    totalBytes -= entryByteSize(dropped)
  }

  if (tab.history.length === 1 && (totalLines > MAX_HISTORY_LINES || totalBytes > MAX_HISTORY_BYTES)) {
    tab.history[0] = fitEntryWithinBudget(tab.history[0], MAX_HISTORY_BYTES, MAX_HISTORY_LINES)
  }
}

const flattenedOutputLines = computed<OutputDisplayLine[]>(() => {
  const tab = activeTab.value
  if (!tab) return []
  const lines: OutputDisplayLine[] = []
  for (let i = 0; i < tab.history.length; i++) {
    const entry = tab.history[i] as SshHistoryEntry & { cmd?: string }
    const cmdText = entry.command ?? entry.cmd ?? ''
    // N-P2-01: split multiline prompts into individual rows so fixed-height virtualization never clips lines.
    const cmdParts = cmdText.split(/\r?\n/)
    for (let c = 0; c < cmdParts.length; c++) {
      lines.push({
        key: `p-${i}-${c}`,
        kind: 'prompt',
        host: c === 0 ? tab.agentName : '>',
        text: cmdParts[c],
      })
    }
    if (entry.stdout) {
      const parts = entry.stdout.split(/\r?\n/)
      for (let j = 0; j < parts.length; j++) {
        lines.push({ key: `o-${i}-${j}`, kind: 'stdout', text: parts[j] })
      }
    }
    if (entry.stderr) {
      const parts = entry.stderr.split(/\r?\n/)
      for (let j = 0; j < parts.length; j++) {
        lines.push({ key: `e-${i}-${j}`, kind: 'stderr', text: parts[j] })
      }
    }
    if (entry.error) {
      const parts = entry.error.split(/\r?\n/)
      for (let j = 0; j < parts.length; j++) {
        lines.push({ key: `x-${i}-${j}`, kind: 'stderr', text: parts[j] })
      }
    }
  }
  return lines.length > MAX_HISTORY_LINES ? lines.slice(lines.length - MAX_HISTORY_LINES) : lines
})

const outputTotalHeight = computed(() => flattenedOutputLines.value.length * OUTPUT_LINE_HEIGHT)

const visibleOutputSlice = computed(() => {
  const rows = flattenedOutputLines.value
  if (rows.length === 0) return { rows: [] as OutputDisplayLine[], offsetY: 0 }
  const viewportHeight = Math.max(OUTPUT_LINE_HEIGHT, outputViewportHeight.value)
  const maxScroll = Math.max(0, outputTotalHeight.value - viewportHeight)
  const scroll = Math.min(Math.max(0, outputScrollTop.value), maxScroll)
  const startRaw = Math.floor(scroll / OUTPUT_LINE_HEIGHT)
  const start = Math.max(0, startRaw - OUTPUT_OVERSCAN)
  const visibleCount = Math.ceil(viewportHeight / OUTPUT_LINE_HEIGHT) + OUTPUT_OVERSCAN * 2
  const end = Math.min(rows.length, start + visibleCount)
  return {
    rows: rows.slice(start, end),
    offsetY: start * OUTPUT_LINE_HEIGHT,
  }
})

const visibleOutputRows = computed(() => visibleOutputSlice.value.rows)
const outputOffsetY = computed(() => visibleOutputSlice.value.offsetY)

function onOutputScroll(ev: Event) {
  const el = ev.target as HTMLElement | null
  if (el) outputScrollTop.value = el.scrollTop
}

let unsubTransferProgress: UnsubscribeFn | null = null
let resetSeq = 0

let releaseSshLease: (() => void) | null = null

// Eviction lease derives strictly from live open sessions / running commands /
// active file uploads — INDEPENDENT of drawer open/close visibility!
const hasLiveSessionOrWork = computed(
  () =>
    tabs.value.length > 0 ||
    executing.value ||
    batchRunning.value ||
    activeUploadCount.value > 0,
)

function syncEvictionLease() {
  const shouldHold = hasLiveSessionOrWork.value
  if (shouldHold && !releaseSshLease) {
    releaseSshLease = platformStore.acquireUiLease('ssh_session_active')
  } else if (!shouldHold && releaseSshLease) {
    releaseSshLease()
    releaseSshLease = null
  }
}

watch(hasLiveSessionOrWork, () => {
  syncEvictionLease()
})

function openHostTab(target: SshHostTarget) {
  const targetTid = target.tenantId?.trim() || props.tenantId
  const existing = tabs.value.find((tab) => tab.agentId === target.id)
  if (existing) {
    existing.connected = target.online
    existing.tenantId = targetTid
    activeTabId.value = existing.id
    return
  }
  const tab: HostTab = {
    id: `ssh-${target.id}`,
    agentId: target.id,
    tenantId: targetTid,
    agentName: target.name,
    connected: target.online,
    draft: '',
    history: [],
  }
  tabs.value = [...tabs.value, tab]
  activeTabId.value = tab.id
  syncEvictionLease()
}

function closeTab(id: string) {
  // P2-09: cancel any pending multiline paste targeting the closed tab!
  if (pendingPasteSelection.value?.tabId === id) {
    cancelMultilinePaste()
  }
  tabs.value = tabs.value.filter((tab) => tab.id !== id)
  if (activeTabId.value === id) {
    activeTabId.value = tabs.value[0]?.id ?? null
  }
  syncEvictionLease()
}

function onPaste(ev: ClipboardEvent) {
  const text = ev.clipboardData?.getData('text/plain') ?? ''
  if (/[\r\n]/.test(text)) {
    ev.preventDefault()
    const originating = activeTab.value
    if (!originating) return
    const target = ev.target as HTMLTextAreaElement | null
    const current = originating.draft
    const start =
      typeof target?.selectionStart === 'number' ? target.selectionStart : current.length
    const end =
      typeof target?.selectionEnd === 'number' ? target.selectionEnd : start
    pendingPasteText.value = text
    pendingPasteSelection.value = {
      tabId: originating.id,
      hostName: originating.agentName,
      start,
      end,
    }
    pasteGuardOpen.value = true
  }
}

function confirmMultilinePaste() {
  const pasted = pendingPasteText.value
  const sel = pendingPasteSelection.value
  // P2-09: strictly bind insertion to the originating tab — NEVER fall back to another host!
  const targetTab = sel ? tabs.value.find((item) => item.id === sel.tabId) ?? null : null
  if (targetTab && sel) {
    const prev = targetTab.draft
    const start = Math.min(Math.max(0, sel.start), prev.length)
    const end = Math.min(Math.max(start, sel.end), prev.length)
    targetTab.draft = `${prev.slice(0, start)}${pasted}${prev.slice(end)}`
    const nextCursor = start + pasted.length
    void nextTick(() => {
      const textarea = commandTextareaRef.value?.$el?.querySelector('textarea')
      if (textarea && activeTabId.value === targetTab.id) {
        textarea.setSelectionRange(nextCursor, nextCursor)
      }
    })
  }
  pendingPasteText.value = ''
  pendingPasteSelection.value = null
  pasteGuardOpen.value = false
}

function cancelMultilinePaste() {
  pendingPasteText.value = ''
  pendingPasteSelection.value = null
  pasteGuardOpen.value = false
}

async function submitActiveCommand(overrideCmd?: string) {
  const tab = activeTab.value
  const cmd = (overrideCmd ?? commandInput.value).trim()
  if (!tab || !tab.connected || !cmd || executing.value) return
  const reqEpoch = platformStore.accountEpoch
  const startResetSeq = resetSeq
  const isCurrent = () => platformStore.accountEpoch === reqEpoch && resetSeq === startResetSeq
  const targetTabId = tab.id
  executing.value = true
  if (!overrideCmd) tab.draft = ''
  try {
    // Strictly targets ONLY `tab.agentId` in its owning tenant — ZERO implicit broadcast!
    const res = await agentStore.execOnAgent(tab.tenantId || props.tenantId, tab.agentId, {
      shell: '',
      command: cmd,
      timeout_ms: 30_000,
    })
    // N-P1-11: Discard completions superseded by account switch / logout.
    if (!isCurrent()) return
    const currentTab = tabs.value.find((item) => item.id === targetTabId)
    if (!currentTab) return
    appendBoundedHistory(currentTab, {
      command: cmd,
      stdout: res.stdout,
      stderr: res.stderr,
      error: res.error ?? undefined,
      exitCode: res.exit_code,
    })
  } catch (e) {
    if (!isCurrent()) return
    const currentTab = tabs.value.find((item) => item.id === targetTabId)
    if (!currentTab) return
    appendBoundedHistory(currentTab, {
      command: cmd,
      error: e instanceof Error ? e.message : String(e),
    })
  } finally {
    if (isCurrent()) {
      executing.value = false
    }
  }
}

function insertSnippet(snip: OpsSnippet) {
  commandInput.value = snip.command
}

async function loadSnippets() {
  try {
    snippets.value = await getPlatformAdapter().ops.listSnippets()
  } catch {
    snippets.value = []
  }
}

async function createSnippet() {
  const saved = await getPlatformAdapter().ops.saveSnippet({
    name: newSnippet.name.trim(),
    command: newSnippet.command.trim(),
    read_only: newSnippet.read_only,
    tags: [],
  })
  snippets.value = [...snippets.value, saved]
  newSnippet.name = ''
  newSnippet.command = ''
  newSnippet.read_only = true
  snippetDialog.value = false
}

async function deleteSnippet(id: string) {
  await getPlatformAdapter().ops.deleteSnippet(id)
  snippets.value = snippets.value.filter((s) => s.id !== id)
}

async function runBatchReadOnlySnippet() {
  const snip = snippets.value.find((s) => s.id === selectedBatchSnippetId.value)
  // Enforce strictly read-only snippets for batch execution
  if (!snip || !snip.read_only) return
  const reqEpoch = platformStore.accountEpoch
  const startResetSeq = resetSeq
  const isCurrent = () => platformStore.accountEpoch === reqEpoch && resetSeq === startResetSeq
  batchRunning.value = true
  batchResults.value = []
  try {
    const settled = await Promise.all(
      batchTargets.value.map(async (target) => {
        try {
          const res = await agentStore.execOnAgent(target.tenantId || props.tenantId, target.id, {
            shell: '',
            command: snip.command,
            timeout_ms: 20_000,
          })
          return {
            agentId: target.id,
            agentName: target.name,
            ok: !res.error && (res.exit_code ?? 0) === 0,
            exitCode: res.exit_code ?? null,
            output: [res.stdout, res.stderr, res.error].filter(Boolean).join('\n') || '(empty)',
          }
        } catch (e) {
          return {
            agentId: target.id,
            agentName: target.name,
            ok: false,
            exitCode: null,
            output: e instanceof Error ? e.message : String(e),
          }
        }
      }),
    )
    if (!isCurrent()) return
    batchResults.value = settled
  } finally {
    if (isCurrent()) {
      batchRunning.value = false
    }
  }
}

async function ensureTransferProgressSubscription() {
  if (unsubTransferProgress) return
  const eventsApi = getPlatformAdapter().events
  if (!eventsApi?.subscribe) return
  try {
    unsubTransferProgress = await eventsApi.subscribe<{
      transfer_id?: string
      status?: string
      error?: string | null
      auth_epoch?: number
      account_epoch?: number
    }>('quickdrop-progress', (ev) => {
      if (!ev?.transfer_id || !ev?.status) return
      // P1-07 + R4-P1-07: Funnel ALL progress events with epoch metadata through
      // platformStore's shared terminal-status cache so stale epochs are rejected!
      platformStore.recordQuickDropProgress(ev.transfer_id, ev.status, ev.error, {
        auth_epoch: ev.auth_epoch,
        account_epoch: ev.account_epoch,
      })
    })
  } catch {
    /* ignore */
  }
}

async function onDropFiles(ev: DragEvent) {
  isDraggingFiles.value = false
  const tab = activeTab.value
  const files = Array.from(ev.dataTransfer?.files ?? [])
  if (!tab || files.length === 0) return

  const oversized = files.find((f) => f.size > MAX_QUICKDROP_BYTES)
  if (oversized) {
    sftpStatus.value = t('mh.quickDrop.fileTooLarge')
    return
  }

  const reqEpoch = platformStore.accountEpoch
  const startResetSeq = resetSeq
  const isCurrent = () => platformStore.accountEpoch === reqEpoch && resetSeq === startResetSeq

  await ensureTransferProgressSubscription()
  // R4-P1-11: Re-check accountEpoch + resetSeq IMMEDIATELY AFTER subscription setup
  // BEFORE incrementing `activeUploadCount` or mutating `sftpStatus` so a mid-setup
  // account reset NEVER leaks `activeUploadCount` or holds `ssh_session_active` forever!
  if (!isCurrent() || !tabs.value.some((item) => item.id === tab.id)) {
    return
  }

  activeUploadCount.value += 1
  sftpStatus.value = t('mh.sshDrawer.uploadingFiles', { count: files.length, host: tab.agentName })
  let completedCount = 0
  try {
    for (const file of files) {
      if (!isCurrent()) return
      const nativePath = (file as File & { path?: string }).path
      const safePath =
        typeof nativePath === 'string' && (nativePath.includes('/') || nativePath.includes('\\'))
          ? nativePath
          : undefined
      const res = await getPlatformAdapter().transfers.sendQuickDrop({
        target_device_id: tab.agentId,
        kind: 'file',
        file,
        file_path: safePath,
        file_name: file.name,
        bytes_total: file.size,
      })
      if (!isCurrent()) return

      if (res.ok === false || res.status === 'failed') {
        throw new Error(res.error || `Quick Drop transfer ${file.name} was rejected`)
      }

      const cleanId = typeof res.transfer_id === 'string' ? res.transfer_id.trim() : ''
      let finalStatus: string = res.status
      let finalError: string | null | undefined = res.error

      if (cleanId && TERMINAL_UPLOAD_STATUSES.has(finalStatus)) {
        platformStore.recordQuickDropProgress(cleanId, finalStatus, finalError)
      } else if (!TERMINAL_UPLOAD_STATUSES.has(finalStatus)) {
        if (!cleanId) {
          throw new Error(
            `Quick Drop transfer ${file.name} returned non-terminal status ${finalStatus} without transfer_id`,
          )
        }
        // Check shared terminal-status cache FIRST before waiting (handles early terminal events!).
        const cached = platformStore.getQuickDropTerminalState(cleanId)
        if (cached) {
          finalStatus = cached.status
          finalError = cached.error
        } else {
          // Never report delivered before terminal transfer confirmation!
          sftpStatus.value = t('mh.sshDrawer.transferPending', {
            name: file.name,
            status: finalStatus,
            host: tab.agentName,
          })
          const terminal = await platformStore.waitForQuickDropTerminal(cleanId)
          if (!isCurrent()) return
          finalStatus = terminal.status
          finalError = terminal.error
        }
      }

      if (finalStatus !== 'completed') {
        throw new Error(finalError || `Quick Drop transfer ${file.name} ended with status: ${finalStatus}`)
      }
      completedCount += 1
    }
    if (isCurrent()) {
      sftpStatus.value = t('mh.sshDrawer.uploadedFiles', { count: completedCount, host: tab.agentName })
    }
  } catch (e) {
    if (isCurrent()) {
      sftpStatus.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    // Every increment is matched 1:1 unless `clearSensitiveHistory()` already reset
    // `activeUploadCount` to 0 and released the eviction lease!
    if (isCurrent()) {
      activeUploadCount.value = Math.max(0, activeUploadCount.value - 1)
    }
  }
}

/** Clear all sensitive terminal history, retained tabs, drafts, and paste dialogs immediately on account reset (`N-P1-11`). */
function clearSensitiveHistory() {
  resetSeq += 1
  for (const tab of tabs.value) {
    tab.history = []
    tab.draft = ''
  }
  tabs.value = []
  activeTabId.value = null
  cancelMultilinePaste()
  batchResults.value = []
  sftpStatus.value = ''
  executing.value = false
  batchRunning.value = false
  activeUploadCount.value = 0
  outputScrollTop.value = 0
  syncEvictionLease()
}

watch(
  [() => props.modelValue, () => props.initialHostId],
  ([open, hostId]) => {
    if (open && hostId) {
      const target = props.targets.find((item) => item.id === hostId)
      if (target) openHostTab(target)
    }
    if (open && snippets.value.length === 0) {
      void loadSnippets()
    }
    syncEvictionLease()
  },
  { immediate: true },
)

watch(
  () => props.targets,
  (list) => {
    const byId = new Map(list.map((d) => [d.id, d]))
    for (const tab of tabs.value) {
      const updated = byId.get(tab.agentId)
      if (updated) tab.connected = updated.online
    }
  },
)

watch(
  outputViewportRef,
  (el) => {
    outputResizeObserver?.disconnect()
    outputResizeObserver = null
    if (!el) return
    if (el.clientHeight > 0) {
      outputViewportHeight.value = el.clientHeight
    }
    if (typeof ResizeObserver !== 'undefined') {
      outputResizeObserver = new ResizeObserver((entries) => {
        const h = entries[0]?.contentRect?.height ?? el.clientHeight
        if (h > 0) outputViewportHeight.value = h
      })
      outputResizeObserver.observe(el)
    }
  },
  { immediate: true },
)

onMounted(() => {
  window.addEventListener('mh:account-cleared', clearSensitiveHistory)
  window.addEventListener('mh:session-ended', clearSensitiveHistory)
})

onUnmounted(() => {
  window.removeEventListener('mh:account-cleared', clearSensitiveHistory)
  window.removeEventListener('mh:session-ended', clearSensitiveHistory)
  outputResizeObserver?.disconnect()
  outputResizeObserver = null
  unsubTransferProgress?.()
  unsubTransferProgress = null
  if (releaseSshLease) {
    releaseSshLease()
    releaseSshLease = null
  }
})

defineExpose({
  openHostTab,
  closeTab,
  clearSensitiveHistory,
  tabs,
  commandInput,
  flattenedOutputLines,
  visibleOutputRows,
  appendBoundedHistory,
  submitActiveCommand,
  onDropFiles,
})
</script>

<style scoped>
.ssh-drawer-shell {
  display: flex;
  flex-direction: column;
  height: 100%;
  background: rgb(var(--v-theme-surface));
}
.ssh-drawer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 10px 14px;
  border-bottom: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.ssh-tabs-strip {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 8px 14px;
  overflow-x: auto;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.14);
}
.ssh-tab-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  max-width: 190px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: transparent;
  color: rgb(var(--v-theme-on-surface));
  font-size: 12px;
  cursor: pointer;
}
.ssh-tab-pill.is-active {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.12);
  font-weight: 600;
}
.ssh-tab-pill.is-disconnected {
  border-color: rgb(var(--v-theme-error));
}
.ssh-tab-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}
.ssh-tab-dot.is-online {
  background: #16a34a;
}
.ssh-tab-dot.is-offline {
  background: #dc2626;
}
.ssh-tab-off-badge {
  color: #dc2626;
  font-weight: 700;
}
.ssh-tab-close {
  opacity: 0.6;
  margin-left: 2px;
}
.ssh-snippets-panel {
  padding: 8px 14px;
  border-bottom: 1px solid rgba(var(--v-border-color), 0.14);
  background: rgba(var(--v-theme-on-surface), 0.02);
}
.ssh-snippet-chip {
  display: inline-flex;
  align-items: center;
  border-radius: 8px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  overflow: hidden;
  font-size: 12px;
}
.ssh-snippet-run {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 8px;
  background: transparent;
  border: 0;
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
}
.ssh-ro-badge {
  font-size: 10px;
  padding: 0 5px;
  border-radius: 4px;
  background: rgba(var(--v-theme-primary), 0.14);
  color: rgb(var(--v-theme-primary));
}
.ssh-snippet-del {
  padding: 3px 6px;
  background: transparent;
  border: 0;
  border-left: 1px solid rgba(var(--v-border-color), 0.16);
  cursor: pointer;
  color: rgb(var(--v-theme-error));
}
.ssh-terminal-body,
.ssh-batch-body {
  flex: 1 1 0;
  min-height: 0;
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  gap: 10px;
}
.ssh-terminal-body.is-dragging {
  outline: 2px dashed rgb(var(--v-theme-primary));
  outline-offset: -6px;
}
.ssh-output {
  flex: 1 1 0;
  min-height: 0;
  overflow: auto;
  border-radius: 8px;
  background: #0f172a;
  color: #e2e8f0;
  padding: 12px;
  font-size: 12px;
}
.ssh-output-spacer {
  position: relative;
  min-width: 100%;
}
.ssh-output-window {
  position: absolute;
  top: 0;
  left: 0;
  min-width: 100%;
  width: max-content;
  will-change: transform;
}
.ssh-output-line {
  display: flex;
  align-items: center;
  gap: 8px;
  line-height: 20px;
  white-space: pre;
}
.ssh-output-line--prompt {
  color: #38bdf8;
  font-weight: 600;
}
.ssh-output-line--stderr {
  color: #f87171;
}
.ssh-empty {
  opacity: 0.65;
  text-align: center;
  padding: 40px 12px;
}
.ssh-entry {
  margin-bottom: 10px;
}
.ssh-prompt-line {
  display: flex;
  gap: 8px;
  color: #38bdf8;
  font-weight: 600;
}
.ssh-stdout {
  margin: 4px 0 0;
  white-space: pre-wrap;
  word-break: break-word;
}
.ssh-stderr {
  margin: 4px 0 0;
  color: #f87171;
  white-space: pre-wrap;
  word-break: break-word;
}
.ssh-input-bar {
  display: flex;
  align-items: flex-end;
  gap: 8px;
}
.ssh-paste-preview,
.ssh-batch-pre {
  max-height: 180px;
  overflow: auto;
  padding: 8px;
  border-radius: 6px;
  background: rgba(var(--v-theme-on-surface), 0.05);
  font-size: 12px;
  white-space: pre-wrap;
  word-break: break-word;
  margin: 0;
}
</style>
