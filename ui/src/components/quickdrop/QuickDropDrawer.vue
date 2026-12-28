<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 quickdrop-panel" data-testid="quickdrop-drawer">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <div class="d-flex align-center ga-2">
          <span class="qd-header-icon" aria-hidden="true">
            <SfIcon name="quickdrop" :size="17" />
          </span>
          <h2 class="text-h6 mb-0">{{ t('mh.quickDrop.title') }}</h2>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ t('mh.quickDrop.subtitle') }}
        </p>
      </div>
      <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" @click="loadConfig(true)">
        {{ t('common.refresh') }}
      </v-btn>
    </div>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- Pending Incoming Drops (Shared-Device & Cross-Account "隔空传书") -->
    <v-card
      v-if="(config.pending_requests ?? []).length > 0"
      variant="outlined"
      class="pa-3 mb-4 qd-pending-card"
      data-testid="quickdrop-pending-card"
    >
      <div class="d-flex align-center ga-2 text-subtitle-2 font-weight-semibold mb-2">
        <span class="qd-pending-dot" aria-hidden="true" />
        <span>{{ t('mh.quickDrop.pendingTitle') }}</span>
      </div>
      <div
        v-for="req in (config.pending_requests ?? [])"
        :key="req.transfer_id"
        class="d-flex align-center justify-space-between flex-wrap ga-2 py-2 border-t"
        :data-testid="`quickdrop-pending-${req.transfer_id}`"
      >
        <div class="min-width-0">
          <div class="d-flex align-center flex-wrap ga-2">
            <span class="text-body-2 font-weight-medium">
              {{ req.sender_label || req.sender_device_name }} → {{ req.file_name || req.text_preview || req.kind }}
            </span>
            <v-chip
              v-if="req.cross_account"
              size="x-small"
              variant="tonal"
              color="primary"
              :data-testid="`quickdrop-pending-cross-badge-${req.transfer_id}`"
            >
              {{ tr('跨账号 · 隔空传书', 'Cross-Account') }}
            </v-chip>
            <v-chip
              v-if="req.superadmin_auto_accept"
              size="x-small"
              variant="tonal"
              color="success"
              :data-testid="`quickdrop-pending-superadmin-badge-${req.transfer_id}`"
            >
              {{ tr('管理员直达', 'Auto-accepted by Superadmin') }}
            </v-chip>
          </div>
          <div class="text-caption text-medium-emphasis mh-tabular">
            {{ formatBytes(req.bytes_total) }} ·
            <template v-if="req.cross_account">
              {{ req.sender_device_name }}
            </template>
            <template v-else>
              {{ req.is_shared_device ? t('mh.quickDrop.sharedOrigin') : t('mh.quickDrop.ownOrigin') }}
            </template>
          </div>
        </div>
        <div v-if="!req.superadmin_auto_accept" class="d-flex ga-2 flex-shrink-0">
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
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <span class="text-subtitle-2 font-weight-semibold">
              {{ t('mh.quickDrop.sendTitle') }}
            </span>
            <v-btn-toggle
              v-if="supportsCrossAccountLookup"
              v-model="sendMode"
              mandatory
              density="compact"
              variant="outlined"
              divided
              class="mh-segmented"
              data-testid="quickdrop-mode-toggle"
            >
              <v-btn value="own" size="x-small" data-testid="quickdrop-mode-own">
                {{ tr('我的设备', 'My Devices') }}
              </v-btn>
              <v-btn value="cross" size="x-small" data-testid="quickdrop-mode-cross">
                {{ tr('发给他人账号', 'Send to Account') }}
              </v-btn>
            </v-btn-toggle>
          </div>

          <!-- Mode A: Own & Shared Devices -->
          <v-select
            v-if="!supportsCrossAccountLookup || sendMode === 'own'"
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

          <!-- Mode B: Cross-Account ("隔空传书") Safe Recipient Lookup -->
          <div v-else class="qd-cross-panel mb-3" data-testid="quickdrop-cross-panel">
            <div class="d-flex align-center ga-2 mb-2">
              <v-text-field
                v-model="recipientAccountInput"
                density="compact"
                variant="outlined"
                hide-details
                :label="tr('对方 MeshHarbor 账号（用户名或邮箱）', 'Recipient Account (username or email)')"
                :placeholder="tr('例如：alice 或 alice@example.com', 'e.g. alice or alice@example.com')"
                data-testid="quickdrop-recipient-input"
                @keydown.enter.prevent="lookupRecipient"
              />
              <v-btn
                size="small"
                color="primary"
                variant="tonal"
                :loading="lookingUpRecipient"
                :disabled="!recipientAccountInput.trim() || lookingUpRecipient"
                data-testid="quickdrop-recipient-lookup-btn"
                @click="lookupRecipient"
              >
                {{ tr('查找设备', 'Lookup') }}
              </v-btn>
            </div>

            <v-alert
              v-if="lookupError"
              type="warning"
              variant="tonal"
              density="compact"
              class="mb-2"
              data-testid="quickdrop-recipient-error"
            >
              {{ lookupError }}
            </v-alert>

            <div v-if="resolvedRecipient" class="qd-recipient-card" data-testid="quickdrop-recipient-result">
              <div class="d-flex align-center justify-space-between ga-2 mb-2">
                <span class="text-caption font-weight-semibold">
                  {{ resolvedRecipient.recipient_label }}
                </span>
                <span class="text-caption text-medium-emphasis mh-tabular">
                  {{ tr(`${resolvedRecipient.devices.length} 台在线设备`, `${resolvedRecipient.devices.length} online`) }}
                </span>
              </div>
              <div v-if="resolvedRecipient.devices.length > 0" class="qd-recipient-devices">
                <button
                  v-for="dev in resolvedRecipient.devices"
                  :key="dev.device_id"
                  type="button"
                  class="qd-recipient-device-btn"
                  :class="{ 'is-selected': selectedCrossDeviceId === dev.device_id }"
                  :disabled="!dev.online"
                  :data-testid="`quickdrop-recipient-device-${dev.device_id}`"
                  @click="selectedCrossDeviceId = dev.device_id"
                >
                  <span
                    class="qd-online-dot"
                    :class="{ 'is-offline': !dev.online }"
                    aria-hidden="true"
                  />
                  <span class="text-body-2 font-weight-medium text-truncate">{{ dev.display_name }}</span>
                  <span class="qd-os-pill">{{ formatOsKind(dev.os_kind) }}</span>
                </button>
              </div>
              <div v-else class="text-caption text-medium-emphasis">
                {{ tr('该账号当前暂无可接收的在线设备。', 'No eligible online devices available for this account.') }}
              </div>
            </div>

            <div class="text-caption text-medium-emphasis mt-2">
              {{
                tr(
                  '仅显示对方在线设备名称与系统类型，不暴露 IP 或内网地址；发送后需对方手动确认接收。',
                  'Shows only online device names and OS types—never IPs or hostnames. Recipient must confirm unless sent by a platform superadmin.',
                )
              }}
            </div>
          </div>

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
          <v-select
            v-if="supportsCrossAccountPolicy"
            :model-value="crossAccountPolicyLoaded ? crossAccountPolicy : null"
            :items="crossAccountPolicyItems"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :disabled="!crossAccountPolicyLoaded || savingConfig"
            :placeholder="tr('正在读取云端策略…', 'Loading server policy…')"
            :label="tr('跨账号接收策略（隔空传书）', 'Cross-Account Receive Policy')"
            class="mt-3"
            data-testid="quickdrop-cross-policy-select"
            @update:model-value="(v: CrossAccountDropPolicy | null) => { if (v) crossAccountPolicy = v }"
          />
          <p class="text-caption text-medium-emphasis mt-2 mb-3">
            {{ t('mh.quickDrop.receiverPolicyNote') }}
          </p>
          <div class="d-flex ga-2">
            <v-btn size="small" variant="outlined" :disabled="savingConfig" @click="pickDir">
              {{ t('mh.quickDrop.browseDir') }}
            </v-btn>
            <v-btn
              size="small"
              color="primary"
              variant="tonal"
              :loading="savingConfig"
              :disabled="savingConfig"
              data-testid="quickdrop-save-cfg-btn"
              @click="saveConfig"
            >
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
import SfIcon from '@/components/common/SfIcon.vue'
import {
  getPlatformAdapter,
  isTauriRuntime,
  type CrossAccountDropPolicy,
  type QuickDropConfig,
  type QuickDropPendingRequest,
  type QuickDropResolveRecipientResponse,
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

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const tr = (zh: string, en: string) => (isZh.value ? zh : en)
const platformStore = usePlatformStore()

function normalizeCrossAccountPolicy(raw?: string | null): CrossAccountDropPolicy {
  if (raw === 'none' || raw === 'shared_contacts' || raw === 'anyone_with_confirm') return raw
  return 'anyone_with_confirm'
}

function defaultQuickDropConfig(): QuickDropConfig {
  return {
    download_dir: '',
    auto_accept_own_devices: false,
    accept_cross_account_from: 'anyone_with_confirm',
    max_file_bytes: MAX_QUICKDROP_BYTES,
    pending_requests: [],
  }
}

function isAuthenticatedCloudSession(session: string): boolean {
  return session === 'signed_in' || session === 'offline_cached'
}

const config = ref<QuickDropConfig>(defaultQuickDropConfig())
const crossAccountPolicyLoaded = ref(false)
const crossAccountPolicyDirty = ref(false)
const savingConfig = ref(false)
let crossAccountPolicyEditSeq = 0
const crossAccountPolicy = computed<CrossAccountDropPolicy>({
  get: () => normalizeCrossAccountPolicy(config.value.accept_cross_account_from),
  set: (v) => {
    crossAccountPolicyEditSeq += 1
    crossAccountPolicyDirty.value = true
    config.value = { ...config.value, accept_cross_account_from: v }
  },
})

const crossAccountPolicyItems = computed<Array<{ value: CrossAccountDropPolicy; title: string }>>(() => [
  { value: 'none', title: tr('不接收跨账号文件', 'Do not accept (None)') },
  { value: 'shared_contacts', title: tr('仅接收共享联系人', 'Shared contacts only') },
  { value: 'anyone_with_confirm', title: tr('任何人（需手动确认）', 'Anyone (manual confirmation)') },
])

const browserFileInputRef = ref<HTMLInputElement | null>(null)
const supportsCrossAccountLookup = computed(
  () => typeof getPlatformAdapter().transfers.resolveQuickDropRecipient === 'function',
)
const supportsCrossAccountPolicy = computed(
  () =>
    typeof getPlatformAdapter().transfers.getQuickDropAccountSettings === 'function' &&
    typeof getPlatformAdapter().transfers.saveQuickDropAccountSettings === 'function',
)
const sendMode = ref<'own' | 'cross'>('own')
const targetDeviceId = ref(props.initialTargetId || '')
const recipientAccountInput = ref('')
const lookingUpRecipient = ref(false)
const lookupError = ref('')
const resolvedRecipient = ref<QuickDropResolveRecipientResponse | null>(null)
const selectedCrossDeviceId = ref('')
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
let lookupSeq = 0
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
  lookupSeq += 1
  lastLoadedAccountEpoch = null
  bufferedProgressEvent = null
  selectedFile.value = null
  selectedFilePath.value = ''
  selectedFileName.value = ''
  selectedFileBytes.value = 0
  textBody.value = ''
  sendMode.value = 'own'
  targetDeviceId.value = ''
  recipientAccountInput.value = ''
  lookingUpRecipient.value = false
  lookupError.value = ''
  resolvedRecipient.value = null
  selectedCrossDeviceId.value = ''
  // R4-P1-08: Reset receiver settings AND send mode completely back to clean defaults
  // so a subsequent account NEVER inherits the previous account's unsaved settings!
  sendKind.value = 'file'
  crossAccountPolicyLoaded.value = false
  crossAccountPolicyDirty.value = false
  savingConfig.value = false
  crossAccountPolicyEditSeq += 1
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

const activeTargetDeviceId = computed(() =>
  supportsCrossAccountLookup.value && sendMode.value === 'cross'
    ? selectedCrossDeviceId.value
    : targetDeviceId.value,
)

const canSend = computed(() => {
  if (!activeTargetDeviceId.value) return false
  if (sendKind.value === 'text') return textBody.value.trim().length > 0
  if (getPlatformAdapter().runtime === 'desktop') {
    return Boolean(selectedFilePath.value || selectedFile.value)
  }
  return Boolean(selectedFile.value)
})

function formatOsKind(raw?: string | null): string {
  const s = String(raw ?? '').trim().toLowerCase()
  if (s.includes('mac') || s.includes('darwin')) return 'macOS'
  if (s.includes('win')) return 'Windows'
  if (s.includes('linux')) return 'Linux'
  if (s.includes('ios')) return 'iOS'
  if (s.includes('android')) return 'Android'
  return raw ? String(raw) : 'Device'
}

async function lookupRecipient() {
  const query = recipientAccountInput.value.trim()
  if (!query || lookingUpRecipient.value) return
  const resolveFn = getPlatformAdapter().transfers.resolveQuickDropRecipient
  if (typeof resolveFn !== 'function') {
    lookupError.value = tr(
      '当前环境暂不支持跨账号查找，请在网页控制台使用隔空传书。',
      'Cross-account recipient lookup is unavailable in this runtime.',
    )
    return
  }
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const mySeq = ++lookupSeq
  lookingUpRecipient.value = true
  lookupError.value = ''
  resolvedRecipient.value = null
  selectedCrossDeviceId.value = ''
  try {
    const res = await resolveFn(query)
    if (
      platformStore.accountEpoch !== reqEpoch ||
      accountClearSeq !== clearSeq ||
      mySeq !== lookupSeq
    ) {
      return
    }
    resolvedRecipient.value = res
    const firstOnline = res.devices.find((d) => d.online) ?? res.devices[0]
    selectedCrossDeviceId.value = firstOnline?.device_id ?? ''
  } catch (e) {
    if (
      platformStore.accountEpoch !== reqEpoch ||
      accountClearSeq !== clearSeq ||
      mySeq !== lookupSeq
    ) {
      return
    }
    lookupError.value =
      e instanceof Error && e.message
        ? e.message
        : tr('未找到可接收该传书的在线账号或对方已关闭跨账号接收', 'Recipient not found or cross-account drops disabled')
  } finally {
    if (
      platformStore.accountEpoch === reqEpoch &&
      accountClearSeq === clearSeq &&
      mySeq === lookupSeq
    ) {
      lookingUpRecipient.value = false
    }
  }
}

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
      accept_cross_account_from: normalizeCrossAccountPolicy(loaded?.accept_cross_account_from),
      pending_requests: Array.isArray(loaded?.pending_requests) ? loaded.pending_requests : [],
    }
    const getAcctSettings = getPlatformAdapter().transfers.getQuickDropAccountSettings
    if (typeof getAcctSettings === 'function') {
      try {
        const acctSettings = await getAcctSettings()
        if (
          platformStore.accountEpoch !== reqEpoch ||
          accountClearSeq !== clearSeq ||
          seq !== configLoadSeq
        ) {
          return
        }
        if (acctSettings?.accept_cross_account_from) {
          normalized.accept_cross_account_from = normalizeCrossAccountPolicy(
            acctSettings.accept_cross_account_from,
          )
          crossAccountPolicyLoaded.value = true
        } else {
          crossAccountPolicyLoaded.value = false
        }
      } catch {
        // Keep `crossAccountPolicyLoaded = false` so unrelated saves NEVER overwrite
        // an authoritative server-side `none`/`shared_contacts` privacy policy.
        crossAccountPolicyLoaded.value = false
      }
    }
    // Always preserve an unsaved user policy choice across both succeeded and failed refreshes.
    if (crossAccountPolicyDirty.value) {
      normalized.accept_cross_account_from = normalizeCrossAccountPolicy(
        config.value.accept_cross_account_from,
      )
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
  if (savingConfig.value) return
  savingConfig.value = true
  error.value = ''
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const policyEditSeqAtStart = crossAccountPolicyEditSeq
  const chosenCrossPolicy = crossAccountPolicy.value
  try {
    const adapter = getPlatformAdapter().transfers
    let effectiveCrossPolicy = chosenCrossPolicy
    const hasAccountPolicyApi =
      typeof adapter.getQuickDropAccountSettings === 'function' &&
      typeof adapter.saveQuickDropAccountSettings === 'function'
    const shouldPersistCrossPolicy =
      hasAccountPolicyApi && crossAccountPolicyLoaded.value && crossAccountPolicyDirty.value
    // Persist authoritative account-level cross-account policy ONLY after authoritative
    // settings loaded AND the user explicitly changed it — never overwrite a stricter
    // server policy (`none` / `shared_contacts`) on unrelated saves or load failures.
    if (shouldPersistCrossPolicy) {
      const acctSaved = await adapter.saveQuickDropAccountSettings!({
        accept_cross_account_from: chosenCrossPolicy,
      })
      if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
      effectiveCrossPolicy = normalizeCrossAccountPolicy(acctSaved?.accept_cross_account_from)
      if (crossAccountPolicyEditSeq === policyEditSeqAtStart) {
        crossAccountPolicyDirty.value = false
      }
    }
    const saved = await adapter.saveQuickDropConfig({
      download_dir: config.value.download_dir,
      auto_accept_own_devices: config.value.auto_accept_own_devices,
      ...(shouldPersistCrossPolicy ? { accept_cross_account_from: effectiveCrossPolicy } : {}),
    })
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    const hasNewerPolicyEdit = crossAccountPolicyEditSeq !== policyEditSeqAtStart
    effectiveCrossPolicy = normalizeCrossAccountPolicy(
      hasNewerPolicyEdit
        ? config.value.accept_cross_account_from
        : shouldPersistCrossPolicy
          ? (saved?.accept_cross_account_from ?? effectiveCrossPolicy)
          : (config.value.accept_cross_account_from ?? saved?.accept_cross_account_from),
    )
    config.value = {
      ...defaultQuickDropConfig(),
      ...(saved ?? {}),
      accept_cross_account_from: effectiveCrossPolicy,
      pending_requests: Array.isArray(saved?.pending_requests)
        ? saved.pending_requests
        : (config.value.pending_requests ?? []),
    }
    if (isTauriRuntime() && saved) {
      setCachedResource(KEY_QUICKDROP_CONFIG, config.value)
    }
    notice.value = t('mh.quickDrop.configSaved')
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch || accountClearSeq !== clearSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (platformStore.accountEpoch === reqEpoch && accountClearSeq === clearSeq) {
      savingConfig.value = false
    }
  }
}

async function send() {
  if (!canSend.value || sending.value) return
  sending.value = true
  error.value = ''
  notice.value = ''
  const reqEpoch = platformStore.accountEpoch
  const clearSeq = accountClearSeq
  const submittedTargetId = activeTargetDeviceId.value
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
      notice.value = res.superadmin_auto_accept
        ? tr('已通过管理员直达自动送出', 'Sent with Superadmin direct delivery')
        : t('mh.quickDrop.sentStatus', { status: res.status })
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
        notice.value = res.superadmin_auto_accept
          ? tr('已通过管理员直达自动送出', 'Sent with Superadmin direct delivery')
          : t('mh.quickDrop.sentStatus', { status: reg.status })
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
      notice.value = res.superadmin_auto_accept
        ? tr('已通过管理员直达自动送出', 'Sent with Superadmin direct delivery')
        : t('mh.quickDrop.sentStatus', { status: reg.status })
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
.quickdrop-panel {
  max-width: 1280px;
  margin-inline: auto;
}

.quickdrop-panel :deep(.v-card) {
  background: var(--mh-surface) !important;
  border: 1px solid var(--mh-hairline) !important;
  border-radius: var(--mh-radius-lg) !important;
  box-shadow: var(--mh-card-shadow) !important;
}

.qd-header-icon {
  width: 32px;
  height: 32px;
  border-radius: 9px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
  box-shadow: var(--mh-tile-shadow);
  color: var(--mh-primary-ink);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.qd-pending-card {
  border-color: rgba(var(--v-theme-warning), 0.42) !important;
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-warning)), var(--mh-card-shadow) !important;
}

.qd-pending-card .border-t {
  border-top-color: var(--mh-hairline-subtle) !important;
}

.qd-pending-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: rgb(var(--v-theme-warning));
  box-shadow: 0 0 0 2.5px var(--mh-tonal-warning-bg);
  flex-shrink: 0;
}

.qd-cross-panel {
  padding: 12px;
  border-radius: var(--mh-radius);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.qd-recipient-card {
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}

.qd-recipient-devices {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.qd-recipient-device-btn {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  max-width: 100%;
  min-height: 34px;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgb(var(--v-theme-on-surface));
  cursor: pointer;
  transition:
    border-color 140ms ease-out,
    background-color 140ms ease-out,
    box-shadow 140ms ease-out,
    color 140ms ease-out;
}

.qd-recipient-device-btn:hover:not(:disabled) {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
}

.qd-recipient-device-btn:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.qd-recipient-device-btn:disabled {
  opacity: 0.48;
  cursor: not-allowed;
  box-shadow: none;
}

.qd-recipient-device-btn.is-selected {
  border-color: rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  box-shadow: 0 0 0 1px rgba(var(--v-theme-primary), 0.2);
}

.qd-recipient-device-btn.is-selected:hover:not(:disabled) {
  background: var(--mh-tonal-primary-hover);
}

.qd-online-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: rgb(var(--v-theme-success));
  box-shadow: 0 0 0 2px var(--mh-tonal-success-bg);
  flex-shrink: 0;
}

.qd-online-dot.is-offline {
  background: transparent;
  box-shadow: inset 0 0 0 1.5px rgba(var(--v-theme-on-surface), 0.36);
}

.qd-os-pill {
  font-size: 0.68rem;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 999px;
  border: 1px solid var(--mh-hairline-subtle);
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  flex-shrink: 0;
}

.qd-recipient-device-btn.is-selected .qd-os-pill {
  border-color: rgba(var(--v-theme-primary), 0.24);
  background: rgba(var(--v-theme-primary), 0.14);
  color: var(--mh-primary-ink);
}

.quickdrop-dropzone {
  border: 1.5px dashed var(--mh-border-strong);
  border-radius: var(--mh-radius);
  padding: 28px 18px;
  text-align: center;
  background: var(--mh-surface-subtle);
  transition:
    border-color 160ms ease-out,
    background-color 160ms ease-out,
    box-shadow 160ms ease-out;
}

.quickdrop-dropzone:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-surface-hover);
}

.quickdrop-dropzone.is-dragging {
  border-color: rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
  box-shadow: inset 0 0 0 1px rgba(var(--v-theme-primary), 0.22);
}

@media (prefers-reduced-motion: reduce) {
  .qd-recipient-device-btn,
  .quickdrop-dropzone {
    transition: none;
  }
}
</style>
