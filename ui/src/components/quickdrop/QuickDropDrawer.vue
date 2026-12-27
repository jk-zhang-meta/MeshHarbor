<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 quickdrop-panel" data-testid="quickdrop-drawer">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <div class="d-flex align-center ga-2">
          <v-icon color="primary">mdi-send-circle-outline</v-icon>
          <h2 class="text-h6 mb-0">{{ t('mh.quickDrop.title') }}</h2>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ t('mh.quickDrop.subtitle') }}
        </p>
      </div>
      <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" @click="loadConfig">
        {{ t('common.refresh') }}
      </v-btn>
    </div>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- Pending Shared-Device Incoming Drops Requiring Receiver Confirmation -->
    <v-card
      v-if="(config.pending_requests ?? []).length > 0"
      variant="outlined"
      color="warning"
      class="pa-3 mb-4"
      data-testid="quickdrop-pending-card"
    >
      <div class="text-subtitle-2 font-weight-semibold mb-2">
        {{ t('mh.quickDrop.pendingTitle') }}
      </div>
      <div
        v-for="req in (config.pending_requests ?? [])"
        :key="req.transfer_id"
        class="d-flex align-center justify-space-between flex-wrap ga-2 py-2 border-t"
        :data-testid="`quickdrop-pending-${req.transfer_id}`"
      >
        <div>
          <div class="text-body-2 font-weight-medium">
            {{ req.sender_device_name }} → {{ req.file_name || req.text_preview || req.kind }}
          </div>
          <div class="text-caption text-medium-emphasis mh-tabular">
            {{ formatBytes(req.bytes_total) }} · {{ req.is_shared_device ? t('mh.quickDrop.sharedOrigin') : t('mh.quickDrop.ownOrigin') }}
          </div>
        </div>
        <div class="d-flex ga-2">
          <v-btn
            size="x-small"
            variant="outlined"
            color="error"
            :data-testid="`quickdrop-decline-${req.transfer_id}`"
            @click="respond(req, false)"
          >
            {{ t('mh.quickDrop.decline') }}
          </v-btn>
          <v-btn
            size="x-small"
            variant="flat"
            color="primary"
            :data-testid="`quickdrop-accept-${req.transfer_id}`"
            @click="respond(req, true)"
          >
            {{ t('mh.quickDrop.accept') }}
          </v-btn>
        </div>
      </div>
    </v-card>

    <v-row dense>
      <!-- Send File / Text Card -->
      <v-col cols="12" lg="7">
        <v-card variant="outlined" class="pa-4">
          <div class="text-subtitle-2 font-weight-semibold mb-3">
            {{ t('mh.quickDrop.sendTitle') }}
          </div>

          <v-select
            v-model="targetDeviceId"
            :items="targetItems"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            :label="t('mh.quickDrop.targetDevice')"
            class="mb-3"
            data-testid="quickdrop-target-select"
          />

          <v-btn-toggle
            v-model="sendKind"
            mandatory
            density="compact"
            variant="outlined"
            divided
            class="mh-segmented mb-3"
          >
            <v-btn value="file" size="small" data-testid="quickdrop-kind-file">{{ t('mh.quickDrop.kindFile') }}</v-btn>
            <v-btn value="text" size="small" data-testid="quickdrop-kind-text">{{ t('mh.quickDrop.kindText') }}</v-btn>
          </v-btn-toggle>

          <div
            v-if="sendKind === 'file'"
            class="quickdrop-dropzone mb-3"
            :class="{ 'is-dragging': dragging }"
            data-testid="quickdrop-dropzone"
            @dragover.prevent="dragging = true"
            @dragleave.prevent="dragging = false"
            @drop.prevent="onDrop"
          >
            <input
              ref="browserFileInputRef"
              type="file"
              class="d-none"
              data-testid="quickdrop-file-input"
              @change="onBrowserFileSelected"
            />
            <v-icon size="32" color="primary" class="mb-2">mdi-cloud-upload-outline</v-icon>
            <div class="text-body-2 font-weight-medium">
              {{ selectedFileName || t('mh.quickDrop.dropHint') }}
            </div>
            <div class="text-caption text-medium-emphasis mt-1">
              {{ t('mh.quickDrop.sizeLimitHint') }}
            </div>
            <v-btn
              size="x-small"
              variant="tonal"
              color="primary"
              class="mt-2"
              data-testid="quickdrop-choose-file-btn"
              @click="pickFile"
            >
              {{ t('mh.quickDrop.chooseFile') }}
            </v-btn>
          </div>

          <v-textarea
            v-else
            v-model="textBody"
            rows="4"
            density="compact"
            variant="outlined"
            :label="t('mh.quickDrop.textPayload')"
            class="mb-3"
            data-testid="quickdrop-text-input"
          />

          <div class="d-flex justify-end ga-2">
            <v-btn
              v-if="activeTransferId"
              size="small"
              variant="outlined"
              color="error"
              @click="cancelTransfer"
            >
              {{ t('common.cancel') }}
            </v-btn>
            <v-btn
              size="small"
              color="primary"
              variant="flat"
              prepend-icon="mdi-send"
              :loading="sending"
              :disabled="!canSend"
              data-testid="quickdrop-send-btn"
              @click="send"
            >
              {{ t('mh.quickDrop.sendBtn') }}
            </v-btn>
          </div>
        </v-card>
      </v-col>

      <!-- Receiver Settings Card -->
      <v-col cols="12" lg="5">
        <v-card variant="outlined" class="pa-4">
          <div class="text-subtitle-2 font-weight-semibold mb-3">
            {{ t('mh.quickDrop.receiverSettings') }}
          </div>
          <v-text-field
            v-model="config.download_dir"
            density="compact"
            variant="outlined"
            class="mh-mono mb-2"
            :label="t('mh.quickDrop.downloadDir')"
            data-testid="quickdrop-dir-input"
          />
          <v-switch
            v-model="config.auto_accept_own_devices"
            color="primary"
            density="compact"
            hide-details
            :label="t('mh.quickDrop.autoAcceptOwn')"
            data-testid="quickdrop-auto-accept-switch"
          />
          <p class="text-caption text-medium-emphasis mt-2 mb-3">
            {{ t('mh.quickDrop.receiverPolicyNote') }}
          </p>
          <div class="d-flex ga-2">
            <v-btn size="small" variant="outlined" @click="pickDir">
              {{ t('mh.quickDrop.browseDir') }}
            </v-btn>
            <v-btn size="small" color="primary" variant="tonal" data-testid="quickdrop-save-cfg-btn" @click="saveConfig">
              {{ t('common.save') }}
            </v-btn>
          </div>
        </v-card>
      </v-col>
    </v-row>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onActivated, onDeactivated, onMounted, onUnmounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { fetchSwr, setCachedResource } from '@/composables/useAsyncResource'
import { scheduleAfterPaint } from '@/composables/useKeepAliveState'
import {
  getPlatformAdapter,
  isTauriRuntime,
  type QuickDropConfig,
  type QuickDropPendingRequest,
  type UnsubscribeFn,
} from '@/platform'
import { usePlatformStore } from '@/stores/platform'

const KEY_QUICKDROP_CONFIG = 'desktop:quickdrop:config'

const MAX_QUICKDROP_BYTES = 512 * 1024 * 1024
const TERMINAL_STATUSES = new Set(['completed', 'cancelled', 'failed', 'rejected'])
const CONTROL_SUCCESS_STATUSES = new Set(['accepted', 'sending', 'completed', 'rejected', 'cancelled'])

function isControlResponseOk(
  res: { ok?: boolean; transfer_id?: string; status?: string; error?: string } | null | undefined,
): boolean {
  if (!res || typeof res !== 'object') return false
  if (res.ok === false) return false
  if (res.ok === true) return true
  const tid = typeof res.transfer_id === 'string' ? res.transfer_id.trim() : ''
  const st = typeof res.status === 'string' ? res.status.trim().toLowerCase() : ''
  return Boolean(tid && CONTROL_SUCCESS_STATUSES.has(st))
}

export interface QuickDropTarget {
  id: string
  name: string
  online: boolean
  shared?: boolean
}

const props = withDefaults(
  defineProps<{
    targets?: QuickDropTarget[]
    initialTargetId?: string | null
  }>(),
  { targets: () => [], initialTargetId: null },
)

const { t } = useI18n()
const platformStore = usePlatformStore()

function defaultQuickDropConfig(): QuickDropConfig {
  return {
    download_dir: '',
    auto_accept_own_devices: false,
    max_file_bytes: MAX_QUICKDROP_BYTES,
    pending_requests: [],
  }
}

function isAuthenticatedCloudSession(session: string): boolean {
  return session === 'signed_in' || session === 'offline_cached'
}

const config = ref<QuickDropConfig>(defaultQuickDropConfig())

const browserFileInputRef = ref<HTMLInputElement | null>(null)
const targetDeviceId = ref(props.initialTargetId || '')
const sendKind = ref<'file' | 'text'>('file')
const selectedFile = shallowRef<File | null>(null)
const selectedFilePath = ref('')
const selectedFileName = ref('')
const selectedFileBytes = ref(0)
const textBody = ref('')
const dragging = ref(false)
const sending = ref(false)
const activeTransferId = ref<string | null>(null)
const activeTransferStatus = ref<string | null>(null)
const activeTransferTargetId = ref('')
const activeTransferKind = ref<'file' | 'text'>('file')
const error = ref('')
const notice = ref('')

// P1-08: Transfer eviction lease ownership lives in `platformStore` so leases survive
// drawer unmounts and early terminal events never race lease cleanup.
let unsubProgress: UnsubscribeFn | null = null
let accountClearSeq = 0
let configLoadSeq = 0
let isMounted = false
let isViewActive = true
let bufferedProgressEvent: {
  transfer_id: string
  status: string
  error?: string | null
} | null = null
let lastLoadedAccountEpoch: number | null = null

function resetAccountState() {
  accountClearSeq += 1
  configLoadSeq += 1
  lastLoadedAccountEpoch = null
  bufferedProgressEvent = null
  selectedFile.value = null
  selectedFilePath.value = ''
  selectedFileName.value = ''
  selectedFileBytes.value = 0
  textBody.value = ''
  targetDeviceId.value = ''
  // R4-P1-08: Reset receiver settings AND send mode completely back to clean defaults
  // so a subsequent account NEVER inherits the previous account's unsaved settings!
  sendKind.value = 'file'
  config.value = defaultQuickDropConfig()
  activeTransferId.value = null
  activeTransferStatus.value = null
  activeTransferTargetId.value = ''
  activeTransferKind.value = 'file'
  dragging.value = false
  sending.value = false
  error.value = ''
  notice.value = ''
  if (browserFileInputRef.value) {
    browserFileInputRef.value.value = ''
  }
}

watch(
  [() => platformStore.accountEpoch, () => platformStore.cloudSession] as const,
  ([nextEpoch, nextSession], [prevEpoch]) => {
    if (prevEpoch !== undefined && nextEpoch !== prevEpoch) {
      resetAccountState()
    }
    // R4-P1-08: Trigger fresh loadConfig() whenever a new account signs in while mounted!
    if (isMounted && isAuthenticatedCloudSession(nextSession) && lastLoadedAccountEpoch !== nextEpoch) {
      lastLoadedAccountEpoch = nextEpoch
      void loadConfig()
    }
  },
)

watch(
  () => props.initialTargetId,
  (nextId) => {
    if (nextId && nextId.trim()) {
      targetDeviceId.value = nextId.trim()
    }
  },
  { immediate: true },
)

const targetItems = computed(() =>
  props.targets.map((d) => ({
    value: d.id,
    title: `${d.name}${d.shared ? ` (${t('mh.dev.sharedBadge')})` : ''}${d.online ? '' : ` · ${t('mh.vpn.device.offline')}`}`,
  })),
)

const canSend = computed(() => {
  if (!targetDeviceId.value) return false
  if (sendKind.value === 'text') return textBody.value.trim().length > 0
  if (getPlatformAdapter().runtime === 'desktop') {
    return Boolean(selectedFilePath.value || selectedFile.value)
  }
  return Boolean(selectedFile.value)
})

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`
}

function handleProgressEvent(ev: {
  transfer_id?: string
  status?: string
  error?: string | null
  auth_epoch?: number
  account_epoch?: number
}) {
  if (!ev?.transfer_id || !ev?.status) return
  // R4-P1-07: Ignore stale progress events from a previous account epoch!
  const eventEpoch =
    typeof ev.auth_epoch === 'number' && Number.isFinite(ev.auth_epoch)
      ? ev.auth_epoch
      : typeof ev.account_epoch === 'number' && Number.isFinite(ev.account_epoch)
        ? ev.account_epoch
        : undefined
  if (eventEpoch !== undefined && eventEpoch !== platformStore.accountEpoch) {
    return
  }
  platformStore.recordQuickDropProgress(ev.transfer_id, ev.status, ev.error, {
    auth_epoch: ev.auth_epoch,
    account_epoch: ev.account_epoch,
  })
  // Always keep platformStore leases updated, but defer reactive presentation
  // patches while deactivated inside KeepAlive until the user returns.
  if (!isViewActive) {
    if (activeTransferId.value === ev.transfer_id) {
      bufferedProgressEvent = { transfer_id: ev.transfer_id, status: ev.status, error: ev.error }
    }
    return
  }
  applyProgressPresentation(ev.transfer_id, ev.status, ev.error)
}

function applyProgressPresentation(transferId: string, status: string, err?: string | null) {
  if (activeTransferId.value === transferId) {
    activeTransferStatus.value = status
  }
  if (TERMINAL_STATUSES.has(status)) {
    if (activeTransferId.value === transferId) {
      if (status === 'failed' || status === 'rejected') {
        error.value = err || t('mh.quickDrop.transferFailed')
      } else {
        notice.value = t('mh.quickDrop.sentStatus', { status })
      }
      activeTransferId.value = null
      activeTransferStatus.value = null
      activeTransferTargetId.value = ''
    }
  }
}

function selectBrowserFile(file: File | null) {
  if (!file) return
  error.value = ''
  if (file.size > config.value.max_file_bytes) {
    error.value = t('mh.quickDrop.fileTooLarge')
    selectedFile.value = null
    selectedFilePath.value = ''
    selectedFileName.value = ''
    selectedFileBytes.value = 0
    return
  }
  selectedFile.value = file
  selectedFileName.value = file.name
  selectedFileBytes.value = file.size
  // Only retain a real OS filesystem path when provided by the desktop WebView;
  // NEVER store a bare filename as `file_path`.
  const nativePath = (file as File & { path?: string }).path
  selectedFilePath.value =
    typeof nativePath === 'string' && (nativePath.includes('/') || nativePath.includes('\\'))
      ? nativePath
      : ''
}

function onDrop(ev: DragEvent) {
  dragging.value = false
  const file = ev.dataTransfer?.files?.[0] ?? null
  selectBrowserFile(file)
}

function onBrowserFileSelected(ev: Event) {
  const input = ev.target as HTMLInputElement | null
  const file = input?.files?.[0] ?? null
  selectBrowserFile(file)
}

async function pickFile() {
  const adapter = getPlatformAdapter()
  if (adapter.runtime === 'desktop') {
    const reqEpoch = platformStore.accountEpoch
    const clearSeq = accountClearSeq
    const picked = await adapter.transfers.pickLocalFile()
    if (!picked || platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    if (picked.size && picked.size > config.value.max_file_bytes) {
      error.value = t('mh.quickDrop.fileTooLarge')
      return
    }
    selectedFile.value = null
    selectedFilePath.value = picked.path
    selectedFileName.value = picked.name
    selectedFileBytes.value = picked.size ?? 0
    return
  }
  // Browser runtime: open native <input type="file"> to obtain a real `File` with content bytes.
  browserFileInputRef.value?.click()
}

async function pickDir() {
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const dir = await getPlatformAdapter().transfers.pickDownloadDir()
  if (dir && platformStore.accountEpoch === reqEpoch && accountClearSeq === clearSeq) {
    config.value.download_dir = dir
  }
}

async function loadConfig(force = false) {
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const seq = ++configLoadSeq
  try {
    const loaded = isTauriRuntime()
      ? await fetchSwr(
          KEY_QUICKDROP_CONFIG,
          () => getPlatformAdapter().transfers.getQuickDropConfig(),
          { staleTimeMs: 15_000, force },
        )
      : await getPlatformAdapter().transfers.getQuickDropConfig()
    // R3-P1-08: Discard stale config responses superseded by account switch / clear!
    if (
      platformStore.accountEpoch !== reqEpoch ||
      accountClearSeq !== clearSeq ||
      seq !== configLoadSeq
    ) {
      return
    }
    const normalized: QuickDropConfig = {
      ...defaultQuickDropConfig(),
      ...(loaded ?? {}),
      pending_requests: Array.isArray(loaded?.pending_requests) ? loaded.pending_requests : [],
    }
    config.value = normalized
    platformStore.pendingQuickDrops = normalized.pending_requests
  } catch (e) {
    if (
      platformStore.accountEpoch !== reqEpoch ||
      accountClearSeq !== clearSeq ||
      seq !== configLoadSeq
    ) {
      return
    }
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function saveConfig() {
  error.value = ''
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  try {
    const saved = await getPlatformAdapter().transfers.saveQuickDropConfig({
      download_dir: config.value.download_dir,
      auto_accept_own_devices: config.value.auto_accept_own_devices,
    })
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    config.value = {
      ...defaultQuickDropConfig(),
      ...(saved ?? {}),
      pending_requests: Array.isArray(saved?.pending_requests)
        ? saved.pending_requests
        : (config.value.pending_requests ?? []),
    }
    if (isTauriRuntime() && saved) {
      setCachedResource(KEY_QUICKDROP_CONFIG, saved)
    }
    notice.value = t('mh.quickDrop.configSaved')
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function send() {
  if (!canSend.value || sending.value) return
  sending.value = true
  error.value = ''
  notice.value = ''
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const submittedTargetId = targetDeviceId.value
  const submittedKind = sendKind.value
  const submissionLease = platformStore.beginQuickDropSubmission()
  let leaseHandedOff = false
  try {
    const res = await getPlatformAdapter().transfers.sendQuickDrop(
      submittedKind === 'text'
        ? { target_device_id: submittedTargetId, kind: 'text', text: textBody.value }
        : {
            target_device_id: submittedTargetId,
            kind: 'file',
            file: selectedFile.value ?? undefined,
            file_path: selectedFilePath.value || undefined,
            file_name: selectedFileName.value,
            bytes_total: selectedFileBytes.value,
          },
    )
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) {
      return
    }
    const cleanId = typeof res.transfer_id === 'string' ? res.transfer_id.trim() : ''
    // N-P1-06: Reject explicit negative acknowledgements & missing transfer_id on non-terminal replies.
    if (res.ok === false || res.status === 'failed' || res.status === 'rejected') {
      error.value = res.error || t('mh.quickDrop.transferFailed')
      if (cleanId) {
        platformStore.recordQuickDropProgress(cleanId, res.status === 'rejected' ? 'rejected' : 'failed', error.value)
      }
      if (!cleanId || activeTransferId.value === cleanId) {
        activeTransferId.value = null
        activeTransferStatus.value = null
        activeTransferTargetId.value = ''
      }
      return
    }
    if (!TERMINAL_STATUSES.has(res.status) && !cleanId) {
      error.value = res.error || t('mh.quickDrop.transferFailed')
      return
    }
    if (TERMINAL_STATUSES.has(res.status)) {
      if (cleanId) {
        platformStore.recordQuickDropProgress(cleanId, res.status, res.error)
      }
      notice.value = t('mh.quickDrop.sentStatus', { status: res.status })
      if (!cleanId || activeTransferId.value === cleanId) {
        activeTransferId.value = null
        activeTransferStatus.value = null
        activeTransferTargetId.value = ''
      }
      return
    }

    // P1-08: Hand off lease ownership to the store-level registry so it survives
    // unmount AND handles early terminal events that arrived before `sendQuickDrop` returned!
    const reg = platformStore.registerQuickDropTransfer(
      cleanId,
      res.status,
      res.error,
      submissionLease,
    )
    leaseHandedOff = true
    if (reg.terminal) {
      if (reg.status === 'failed' || reg.status === 'rejected') {
        error.value = reg.error || t('mh.quickDrop.transferFailed')
      } else {
        notice.value = t('mh.quickDrop.sentStatus', { status: reg.status })
      }
      if (activeTransferId.value === cleanId) {
        activeTransferId.value = null
        activeTransferStatus.value = null
        activeTransferTargetId.value = ''
      }
    } else {
      activeTransferId.value = cleanId
      activeTransferStatus.value = reg.status
      activeTransferTargetId.value = submittedTargetId
      activeTransferKind.value = submittedKind
      notice.value = t('mh.quickDrop.sentStatus', { status: reg.status })
    }
  } catch (e) {
    if (platformStore.accountEpoch === reqEpoch && accountClearSeq === clearSeq) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (!leaseHandedOff) {
      submissionLease()
    }
    if (platformStore.accountEpoch === reqEpoch && accountClearSeq === clearSeq) {
      sending.value = false
    }
  }
}

async function respond(reqOrId: QuickDropPendingRequest | string, accept: boolean) {
  error.value = ''
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const transferId = typeof reqOrId === 'string' ? reqOrId : reqOrId.transfer_id
  const pendingReq =
    typeof reqOrId === 'string'
      ? config.value.pending_requests.find((r) => r.transfer_id === reqOrId)
      : reqOrId
  const targetId = pendingReq?.target_device_id || pendingReq?.sender_device_id || undefined
  const kind = pendingReq?.kind || 'file'
  try {
    const res = await getPlatformAdapter().transfers.respondQuickDrop(
      transferId,
      accept,
      targetId,
      kind,
    )
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    // R3-P1-04: Accept both `{ ok: true }` (central relay) AND serialized `PendingDropRequest`
    // carrying a valid non-error status (local daemon) while rejecting explicit `ok === false`!
    if (!isControlResponseOk(res)) {
      error.value = res?.error || t('mh.quickDrop.respondFailed')
      return
    }
    config.value.pending_requests = config.value.pending_requests.filter(
      (r) => r.transfer_id !== transferId,
    )
    platformStore.pendingQuickDrops = config.value.pending_requests
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function cancelTransfer() {
  const id = activeTransferId.value
  if (!id) return
  error.value = ''
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const targetId = activeTransferTargetId.value || targetDeviceId.value || undefined
  const kind = activeTransferKind.value || sendKind.value || 'file'
  try {
    const res = await getPlatformAdapter().transfers.cancelQuickDrop(id, targetId, kind)
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    if (!isControlResponseOk(res)) {
      error.value = res?.error || t('mh.quickDrop.cancelFailed')
      return
    }
    platformStore.recordQuickDropProgress(id, 'cancelled')
    // N-P2-05: Clear active selection ONLY if it still points to the cancelled transfer!
    if (activeTransferId.value === id) {
      activeTransferId.value = null
      activeTransferStatus.value = null
      activeTransferTargetId.value = ''
    }
    notice.value = t('mh.quickDrop.cancelled')
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

let cancelActivateFlush: (() => void) | null = null

function cancelPendingActivateFlush() {
  if (cancelActivateFlush) {
    cancelActivateFlush()
    cancelActivateFlush = null
  }
}

onActivated(() => {
  isViewActive = true
  if (bufferedProgressEvent) {
    cancelPendingActivateFlush()
    cancelActivateFlush = scheduleAfterPaint(() => {
      cancelActivateFlush = null
      if (!isViewActive || !bufferedProgressEvent) return
      const pending = bufferedProgressEvent
      bufferedProgressEvent = null
      applyProgressPresentation(pending.transfer_id, pending.status, pending.error)
    })
  }
})

onDeactivated(() => {
  isViewActive = false
  cancelPendingActivateFlush()
})

onMounted(async () => {
  isMounted = true
  isViewActive = true
  window.addEventListener('mh:account-cleared', resetAccountState)
  window.addEventListener('mh:session-ended', resetAccountState)
  lastLoadedAccountEpoch = platformStore.accountEpoch
  void loadConfig()
  const eventsApi = getPlatformAdapter().events
  if (eventsApi?.subscribe) {
    try {
      unsubProgress = await eventsApi.subscribe<{
        transfer_id?: string
        status?: string
        error?: string | null
        auth_epoch?: number
        account_epoch?: number
      }>('quickdrop-progress', handleProgressEvent)
    } catch {
      /* non-fatal */
    }
  }
})

onUnmounted(() => {
  isMounted = false
  isViewActive = false
  cancelPendingActivateFlush()
  window.removeEventListener('mh:account-cleared', resetAccountState)
  window.removeEventListener('mh:session-ended', resetAccountState)
  // P1-08: Unmount detaches presentation listeners ONLY; store retains transfer leases!
  unsubProgress?.()
  unsubProgress = null
})

defineExpose({
  selectedFile,
  selectedFilePath,
  selectedFileName,
  sendKind,
  textBody,
  targetDeviceId,
  config,
  activeTransferId,
  activeTransferStatus,
  error,
  notice,
  handleProgressEvent,
  resetAccountState,
})
</script>

<style scoped>
.quickdrop-dropzone {
  border: 2px dashed rgba(var(--v-border-color), 0.45);
  border-radius: 10px;
  padding: 24px 16px;
  text-align: center;
  transition: border-color 0.15s ease, background-color 0.15s ease;
}
.quickdrop-dropzone.is-dragging {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.06);
}
</style>
