<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 clipboard-panel" data-testid="clipboard-sync-panel">
    <!-- Apple Universal Clipboard Single-Switch Header + Auto-Fetch Threshold -->
    <v-card variant="outlined" class="pa-4 mb-4">
      <div class="d-flex align-center justify-space-between flex-wrap ga-3">
        <div class="d-flex align-center ga-3">
          <span class="clip-header-icon" aria-hidden="true">
            <v-icon size="20">mdi-clipboard-text-multiple-outline</v-icon>
          </span>
          <div>
            <h2 class="text-h6 mb-0">{{ t('mh.clipboard.title') }}</h2>
            <p class="text-caption text-medium-emphasis mb-0">
              {{ t('mh.clipboard.subtitle') }}
            </p>
          </div>
        </div>
        <v-switch
          :model-value="config.enabled"
          color="primary"
          density="comfortable"
          hide-details
          :label="t('mh.clipboard.masterToggle')"
          data-testid="clipboard-master-toggle"
          @update:model-value="onToggleMaster"
        />
      </div>

      <v-divider class="my-3" />
      <div class="d-flex align-center justify-space-between flex-wrap ga-3">
        <div class="d-flex align-center flex-wrap ga-2">
          <v-chip size="x-small" variant="tonal" color="success" prepend-icon="mdi-flash-outline">
            {{ t('mh.clipboard.p2pFirstBadge') }}
          </v-chip>
          <span class="text-caption text-medium-emphasis">
            {{ t('mh.clipboard.safetySummary') }}
          </span>
        </div>
        <div class="d-flex align-center ga-2">
          <span class="text-caption text-medium-emphasis">{{ t('mh.clipboard.autoFetchLabel') }}:</span>
          <select
            :value="String(config.auto_fetch_max_bytes ?? DEFAULT_AUTO_FETCH)"
            class="clip-select"
            data-testid="clipboard-autofetch-select"
            @change="onChangeAutoFetch"
          >
            <option value="0">{{ t('mh.clipboard.autoFetchManual') }}</option>
            <option :value="String(5 * 1024 * 1024)">5 MiB</option>
            <option :value="String(20 * 1024 * 1024)">20 MiB</option>
            <option :value="String(50 * 1024 * 1024)">50 MiB</option>
            <option :value="String(100 * 1024 * 1024)">100 MiB</option>
          </select>
        </div>
      </div>
    </v-card>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- Multi-Modal Broadcast Composer: Text + Paste Image + Drag/Pick Multi-File -->
    <v-card
      variant="outlined"
      class="pa-4 mb-4"
      :class="{ 'clip-drop-active': dragActive }"
      data-testid="clipboard-push-card"
      @dragover.prevent="dragActive = true"
      @dragleave.prevent="dragActive = false"
      @drop.prevent="onDropFiles"
    >
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
        <span class="text-subtitle-2 font-weight-semibold">
          {{ t('mh.clipboard.pushTitle') }}
        </span>
        <div class="d-flex align-center ga-2">
          <input
            ref="fileInputRef"
            type="file"
            multiple
            class="d-none"
            data-testid="clipboard-file-input"
            @change="onFileInputChange"
          />
          <input
            ref="imageInputRef"
            type="file"
            accept="image/png,image/jpeg,image/webp,image/gif,image/bmp"
            class="d-none"
            data-testid="clipboard-image-input"
            @change="onFileInputChange"
          />
          <v-btn size="x-small" variant="outlined" prepend-icon="mdi-paperclip" @click="triggerFilePicker">
            {{ t('mh.clipboard.addFiles') }}
          </v-btn>
          <v-btn size="x-small" variant="outlined" prepend-icon="mdi-image-outline" @click="imageInputRef?.click()">
            {{ t('mh.clipboard.addImage') }}
          </v-btn>
        </div>
      </div>

      <!-- Staged Image Preview -->
      <div v-if="stagedImage" class="clip-staged-box d-flex align-center justify-space-between ga-3 mb-3">
        <div class="d-flex align-center ga-3">
          <img :src="stagedImage.dataUrl" :alt="stagedImage.name" class="clip-thumb-sm" />
          <div>
            <div class="text-body-2 font-weight-medium">{{ stagedImage.name }}</div>
            <div class="text-caption text-medium-emphasis">
              {{ stagedImage.mime }} · {{ formatBytes(stagedImage.sizeBytes) }}
            </div>
          </div>
        </div>
        <v-btn size="x-small" variant="text" icon="mdi-close" @click="stagedImage = null" />
      </div>

      <!-- Staged Files Chips -->
      <div v-if="stagedFiles.length > 0" class="clip-staged-box mb-3">
        <div class="d-flex align-center justify-space-between mb-1">
          <span class="text-caption font-weight-medium">
            {{ t('mh.clipboard.stagedFilesCount', { n: stagedFiles.length }) }}
          </span>
          <v-btn size="x-small" variant="text" @click="stagedFiles = []">{{ t('common.clear') }}</v-btn>
        </div>
        <div class="d-flex flex-wrap ga-1">
          <v-chip
            v-for="(f, idx) in stagedFiles"
            :key="`${f.name}-${idx}`"
            size="x-small"
            variant="outlined"
            closable
            prepend-icon="mdi-file-outline"
            @click:close="stagedFiles.splice(idx, 1)"
          >
            {{ f.name }} ({{ formatBytes(f.size) }})
          </v-chip>
        </div>
      </div>

      <div class="d-flex align-end ga-2 flex-wrap flex-sm-nowrap">
        <v-textarea
          v-model="pushText"
          rows="2"
          auto-grow
          density="compact"
          variant="outlined"
          hide-details
          :placeholder="t('mh.clipboard.pushPlaceholder')"
          data-testid="clipboard-push-input"
          @paste="onPasteComposer"
        />
        <v-btn
          color="primary"
          variant="flat"
          height="38"
          prepend-icon="mdi-broadcast"
          :loading="pushing"
          :disabled="!config.enabled || !canPush"
          data-testid="clipboard-push-btn"
          @click="pushBroadcast"
        >
          {{ t('mh.clipboard.pushNow') }}
        </v-btn>
      </div>
    </v-card>

    <!-- Bounded 20-Item Universal Clipboard History Ring -->
    <v-card variant="outlined" class="pa-4">
      <div class="d-flex align-center justify-space-between mb-3">
        <div class="d-flex align-center ga-2">
          <span class="text-subtitle-2 font-weight-semibold">{{ t('mh.clipboard.historyTitle') }}</span>
          <v-chip size="x-small" variant="tonal" class="mh-tabular" data-testid="clipboard-history-count">
            {{ history.length }} / 20
          </v-chip>
        </div>
        <v-btn size="x-small" variant="outlined" prepend-icon="mdi-refresh" @click="loadHistory">
          {{ t('common.refresh') }}
        </v-btn>
      </div>

      <div v-if="history.length > 0" class="clip-history-list" data-testid="clipboard-history-list">
        <div
          v-for="item in history"
          :key="item.id"
          :data-testid="`clipboard-item-${item.id}`"
          class="clip-history-row"
        >
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-1">
            <div class="d-flex align-center flex-wrap ga-2">
              <span class="text-body-2 font-weight-medium">{{ item.source_device_name }}</span>
              <v-chip size="x-small" variant="tonal">
                {{ kindLabel(item) }}
              </v-chip>
              <v-chip
                v-if="item.transport === 'p2p'"
                size="x-small"
                variant="tonal"
                color="success"
                prepend-icon="mdi-flash-outline"
              >
                {{ t('mh.clipboard.transportP2p') }}
              </v-chip>
              <v-chip
                v-else-if="item.transport === 'relay'"
                size="x-small"
                variant="tonal"
                color="info"
                prepend-icon="mdi-cloud-outline"
              >
                {{ t('mh.clipboard.transportRelay') }}
              </v-chip>
              <v-chip
                v-if="item.kind === 'files'"
                size="x-small"
                variant="tonal"
                :color="item.fetch_state === 'available' ? 'warning' : 'success'"
              >
                {{
                  item.fetch_state === 'available'
                    ? t('mh.clipboard.statusOnDemand')
                    : t('mh.clipboard.statusReady')
                }}
              </v-chip>
              <span class="text-caption text-medium-emphasis mh-tabular">
                {{ formatBytes(item.size_bytes) }}
              </span>
            </div>

            <div class="d-flex align-center ga-1">
              <v-btn
                size="x-small"
                color="primary"
                :variant="item.kind === 'files' && item.fetch_state === 'available' ? 'flat' : 'tonal'"
                :prepend-icon="
                  item.kind === 'files' && item.fetch_state === 'available'
                    ? 'mdi-download'
                    : 'mdi-content-copy'
                "
                class="clip-copy-btn"
                :data-testid="`clipboard-apply-${item.id}`"
                @click="applyItem(item.id)"
              >
                {{
                  item.kind === 'files' && item.fetch_state === 'available'
                    ? t('mh.clipboard.fetchAndCopyBtn')
                    : t('mh.clipboard.applyBtn')
                }}
              </v-btn>
            </div>
          </div>

          <!-- Image Thumbnail Preview -->
          <div v-if="item.kind === 'image_png'" class="d-flex align-center ga-3 mt-1">
            <img
              v-if="safeImageUrl(item)"
              :src="safeImageUrl(item)!"
              :alt="item.preview"
              class="clip-thumb-md"
            />
            <span class="text-caption text-medium-emphasis">{{ item.preview }}</span>
          </div>

          <!-- Files Card List -->
          <div v-else-if="item.kind === 'files'" class="clip-files-box mt-1">
            <div
              v-for="(f, fIdx) in item.files ?? []"
              :key="`${f.name}-${fIdx}`"
              class="d-flex align-center justify-space-between text-caption py-1"
            >
              <span class="d-inline-flex align-center ga-1 text-truncate">
                <v-icon size="14">mdi-file-outline</v-icon>
                <span>{{ f.name }}</span>
              </span>
              <span class="text-medium-emphasis mh-tabular ml-2">{{ formatBytes(f.size_bytes) }}</span>
            </div>
            <div v-if="!item.files?.length" class="text-caption">{{ item.preview }}</div>
          </div>

          <!-- Text Preview -->
          <div v-else class="text-body-2 text-truncate mt-1">
            {{ item.preview }}
          </div>
        </div>
      </div>
      <DesktopPageLoadingShell v-else-if="!historyResolved && historyLoading" compact />
      <div v-else class="clip-history-empty text-caption text-medium-emphasis text-center py-6">
        {{ t('mh.clipboard.historyEmpty') }}
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { fetchSwr, getCachedResource, setCachedResource } from '@/composables/useAsyncResource'
import {
  DEFAULT_CLIPBOARD_AUTO_FETCH_MAX_BYTES,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  getPlatformAdapter,
  isTauriRuntime,
  type ClipboardConfig,
  type ClipboardFileDescriptor,
  type ClipboardHistoryItem,
  type ClipboardHistoryResponse,
} from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import { useAuthStore } from '@/stores/auth'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'

const MAX_HISTORY_ITEMS = 20
const DEFAULT_AUTO_FETCH = DEFAULT_CLIPBOARD_AUTO_FETCH_MAX_BYTES
const KEY_CLIPBOARD_CONFIG = 'desktop:clipboard:config'
const KEY_CLIPBOARD_HISTORY = 'desktop:clipboard:history'
const KEY_WEB_CLIPBOARD_HISTORY = 'web:clipboard:history'
const SAFE_RASTER_MIMES = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/bmp'])

interface StagedImage {
  b64: string
  mime: string
  dataUrl: string
  sizeBytes: number
  name: string
}

interface StagedFileItem {
  name: string
  size: number
  path?: string
  file?: File
}

const { t } = useI18n()
const platformStore = usePlatformStore()
const authStore = useAuthStore()

const cachedConfig = isTauriRuntime()
  ? getCachedResource<ClipboardConfig>(KEY_CLIPBOARD_CONFIG)
  : undefined
const cachedHistory = getCachedResource<ClipboardHistoryResponse>(
  isTauriRuntime() ? KEY_CLIPBOARD_HISTORY : KEY_WEB_CLIPBOARD_HISTORY,
)

const config = ref<ClipboardConfig>(
  cachedConfig
    ? cloneConfig(cachedConfig)
    : {
        enabled: true,
        max_bytes: DEFAULT_CLIPBOARD_MAX_BYTES,
        auto_fetch_max_bytes: DEFAULT_AUTO_FETCH,
        ignore_concealed: false,
        excluded_apps: [],
      },
)
let confirmedConfig: ClipboardConfig = cloneConfig(config.value)
let saveInFlight = false
let pendingSaveConfig: ClipboardConfig | null = null
let configMutationSeq = 0
let historyReqSeq = 0

const history = ref<ClipboardHistoryItem[]>(
  Array.isArray(cachedHistory?.items) ? cachedHistory.items.slice(0, MAX_HISTORY_ITEMS) : [],
)
const historyResolved = ref(Boolean(cachedHistory))
const historyLoading = ref(false)
const pushText = ref('')
const stagedImage = ref<StagedImage | null>(null)
const stagedFiles = ref<StagedFileItem[]>([])
const dragActive = ref(false)
const pushing = ref(false)
const error = ref('')
const notice = ref('')
const fileInputRef = ref<HTMLInputElement | null>(null)
const imageInputRef = ref<HTMLInputElement | null>(null)

const canPush = computed(
  () => Boolean(stagedImage.value) || stagedFiles.value.length > 0 || Boolean(pushText.value.trim()),
)

function cloneConfig(cfg: ClipboardConfig): ClipboardConfig {
  return {
    enabled: Boolean(cfg.enabled),
    max_bytes: Math.min(cfg.max_bytes || DEFAULT_CLIPBOARD_MAX_BYTES, DEFAULT_CLIPBOARD_MAX_BYTES),
    auto_fetch_max_bytes: cfg.auto_fetch_max_bytes ?? DEFAULT_AUTO_FETCH,
    ignore_concealed: Boolean(cfg.ignore_concealed),
    excluded_apps: [...(cfg.excluded_apps ?? [])],
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  const chunkSize = 0x8000
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const chunk = bytes.subarray(i, Math.min(i + chunkSize, bytes.length))
    binary += String.fromCharCode(...chunk)
  }
  return btoa(binary)
}

function encodeUtf8Base64(text: string): string {
  return bytesToBase64(new TextEncoder().encode(text))
}

async function sha256Hex(buf: ArrayBuffer): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const digest = await crypto.subtle.digest('SHA-256', buf)
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
  }
  return '0'.repeat(64)
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`
}

function kindLabel(item: ClipboardHistoryItem): string {
  if (item.kind === 'files') return t('mh.clipboard.kindFiles', { n: item.files?.length || 1 })
  if (item.kind === 'image_png') return (item.image_mime?.replace('image/', '').toUpperCase() || 'PNG')
  return t('mh.clipboard.kindText')
}

function safeImageUrl(item: ClipboardHistoryItem): string | null {
  const b64 = (item.content_b64 || item.thumbnail_b64 || '').trim()
  if (!b64) return null
  const rawMime = (item.image_mime || 'image/png').toLowerCase().trim()
  const mime = SAFE_RASTER_MIMES.has(rawMime) ? rawMime : 'image/png'
  return `data:${mime};base64,${b64}`
}

async function stageBrowserFiles(list: FileList | File[]) {
  const files = Array.from(list)
  if (files.length === 0) return
  if (files.length === 1 && SAFE_RASTER_MIMES.has((files[0]!.type || '').toLowerCase())) {
    const f = files[0]!
    if (f.size <= DEFAULT_CLIPBOARD_MAX_BYTES) {
      const buf = await f.arrayBuffer()
      const b64 = bytesToBase64(new Uint8Array(buf))
      const mime = f.type.toLowerCase()
      stagedFiles.value = []
      stagedImage.value = {
        b64,
        mime,
        dataUrl: `data:${mime};base64,${b64}`,
        sizeBytes: buf.byteLength,
        name: f.name || 'image.png',
      }
      return
    }
  }
  stagedImage.value = null
  stagedFiles.value = [
    ...stagedFiles.value,
    ...files.map((file) => ({ name: file.name, size: file.size, file })),
  ].slice(0, 256)
}

async function triggerFilePicker() {
  const adapter = getPlatformAdapter()
  if (isTauriRuntime() && adapter.clipboard.pickFiles) {
    try {
      const picked = await adapter.clipboard.pickFiles()
      if (picked.length > 0) {
        stagedImage.value = null
        stagedFiles.value = [
          ...stagedFiles.value,
          ...picked.map((p) => ({ name: p.name, size: p.size, path: p.path })),
        ].slice(0, 256)
      }
    } catch (e) {
      error.value = e instanceof Error ? e.message : String(e)
    }
    return
  }
  fileInputRef.value?.click()
}

function onFileInputChange(e: Event) {
  const input = e.target as HTMLInputElement
  if (input.files && input.files.length > 0) {
    void stageBrowserFiles(input.files)
  }
  input.value = ''
}

function onDropFiles(e: DragEvent) {
  dragActive.value = false
  if (e.dataTransfer?.files && e.dataTransfer.files.length > 0) {
    void stageBrowserFiles(e.dataTransfer.files)
  }
}

function onPasteComposer(e: ClipboardEvent) {
  const files = e.clipboardData?.files
  if (files && files.length > 0) {
    e.preventDefault()
    void stageBrowserFiles(files)
  }
}

async function loadAll() {
  const startMutationSeq = configMutationSeq
  const reqEpoch = platformStore.accountEpoch
  try {
    const rawCfg = isTauriRuntime()
      ? await fetchSwr(KEY_CLIPBOARD_CONFIG, () => getPlatformAdapter().clipboard.getConfig(), {
          staleTimeMs: 15_000,
        })
      : await getPlatformAdapter().clipboard.getConfig()
    const loaded = cloneConfig(rawCfg)
    if (
      platformStore.accountEpoch === reqEpoch &&
      configMutationSeq === startMutationSeq &&
      !saveInFlight &&
      !pendingSaveConfig
    ) {
      confirmedConfig = cloneConfig(loaded)
      config.value = cloneConfig(loaded)
      platformStore.clipboardConfig = cloneConfig(loaded)
    }
  } catch {
    /* keep defaults */
  }
  if (platformStore.accountEpoch === reqEpoch) {
    await loadHistory(false)
  }
}

async function loadHistory(force = true) {
  const reqEpoch = platformStore.accountEpoch
  const seq = ++historyReqSeq
  if (!historyResolved.value) historyLoading.value = true
  try {
    const cacheKey = isTauriRuntime() ? KEY_CLIPBOARD_HISTORY : KEY_WEB_CLIPBOARD_HISTORY
    const res = await fetchSwr(cacheKey, () => getPlatformAdapter().clipboard.getHistory(), {
      staleTimeMs: isTauriRuntime() ? 6_000 : 8_000,
      force,
    })
    if (platformStore.accountEpoch !== reqEpoch || seq !== historyReqSeq) return
    history.value = (res.items ?? []).slice(0, MAX_HISTORY_ITEMS)
    platformStore.clipboardHistory = history.value
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch || seq !== historyReqSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (platformStore.accountEpoch === reqEpoch && seq === historyReqSeq) {
      historyResolved.value = true
      historyLoading.value = false
    }
  }
}

async function drainSaveQueue() {
  if (saveInFlight) return
  saveInFlight = true
  try {
    while (pendingSaveConfig) {
      const candidate = pendingSaveConfig
      pendingSaveConfig = null
      error.value = ''
      try {
        const saved = cloneConfig(
          await getPlatformAdapter().clipboard.saveConfig({
            enabled: candidate.enabled,
            max_bytes: Math.min(candidate.max_bytes || DEFAULT_CLIPBOARD_MAX_BYTES, DEFAULT_CLIPBOARD_MAX_BYTES),
            auto_fetch_max_bytes: candidate.auto_fetch_max_bytes ?? DEFAULT_AUTO_FETCH,
            ignore_concealed: false,
            excluded_apps: [],
          }),
        )
        confirmedConfig = cloneConfig(saved)
        if (isTauriRuntime()) {
          setCachedResource(KEY_CLIPBOARD_CONFIG, saved)
        }
        if (!pendingSaveConfig) {
          config.value = cloneConfig(saved)
          platformStore.clipboardConfig = cloneConfig(saved)
        }
      } catch (e) {
        error.value = e instanceof Error ? e.message : String(e)
        if (!pendingSaveConfig) {
          config.value = cloneConfig(confirmedConfig)
          platformStore.clipboardConfig = cloneConfig(confirmedConfig)
        }
      }
    }
  } finally {
    saveInFlight = false
  }
}

function enqueueConfigSave(next: ClipboardConfig) {
  configMutationSeq += 1
  config.value = cloneConfig(next)
  pendingSaveConfig = cloneConfig(next)
  void drainSaveQueue()
}

function onToggleMaster(val: unknown) {
  enqueueConfigSave({
    ...config.value,
    enabled: Boolean(val),
  })
}

function onChangeAutoFetch(e: Event) {
  const val = Number.parseInt((e.target as HTMLSelectElement).value, 10)
  if (Number.isFinite(val) && val >= 0) {
    enqueueConfigSave({
      ...config.value,
      auto_fetch_max_bytes: val,
    })
  }
}

async function pushBroadcast() {
  if (!canPush.value) return
  // Board C P1 #1: capture initiating account epoch & principal BEFORE any async file
  // read/hashing, and fence EVERY continuation before submitting!
  const reqEpoch = platformStore.accountEpoch
  const reqUserId = authStore.user?.id ? String(authStore.user.id) : null
  const isAccountSame = () =>
    platformStore.accountEpoch === reqEpoch &&
    (!reqUserId || String(authStore.user?.id ?? '') === reqUserId)

  pushing.value = true
  error.value = ''
  notice.value = ''
  try {
    let res: { ok: boolean; error?: string } | undefined
    if (stagedImage.value) {
      if (!isAccountSame()) return
      res = await getPlatformAdapter().clipboard.push({
        kind: 'image_png',
        content_b64: stagedImage.value.b64,
        image_mime: stagedImage.value.mime,
        expected_account_epoch: reqEpoch,
        expected_principal_id: reqUserId,
      })
    } else if (stagedFiles.value.length > 0) {
      const filesSnapshot = [...stagedFiles.value]
      const nativePaths = filesSnapshot.filter((f) => Boolean(f.path)).map((f) => f.path!)
      const browserFiles = filesSnapshot.filter((f) => Boolean(f.file) && !f.path)
      // Board C P2 #12: NEVER silently skip native-path items when mixed with browser files!
      if (nativePaths.length > 0 && browserFiles.length > 0) {
        error.value =
          'Cannot mix native file paths and browser-selected files in a single clipboard push; please clear and push each group separately.'
        return
      }
      if (nativePaths.length === filesSnapshot.length) {
        if (!isAccountSame()) return
        res = await getPlatformAdapter().clipboard.push({
          kind: 'files',
          file_paths: nativePaths,
          expected_account_epoch: reqEpoch,
          expected_principal_id: reqUserId,
        })
      } else {
        if (browserFiles.length !== filesSnapshot.length) {
          error.value = 'One or more staged files are missing readable data; please re-select them.'
          return
        }
        const descriptors: ClipboardFileDescriptor[] = []
        const inlineB64: string[] = []
        for (const item of browserFiles) {
          if (!item.file) continue
          const buf = await item.file.arrayBuffer()
          if (!isAccountSame()) return
          const sha = await sha256Hex(buf)
          if (!isAccountSame()) return
          descriptors.push({
            name: item.name,
            size_bytes: buf.byteLength,
            sha256: sha,
            mime: item.file.type || 'application/octet-stream',
          })
          inlineB64.push(bytesToBase64(new Uint8Array(buf)))
        }
        if (!isAccountSame()) return
        res = await getPlatformAdapter().clipboard.push({
          kind: 'files',
          files: descriptors,
          inline_files_b64: inlineB64,
          expected_account_epoch: reqEpoch,
          expected_principal_id: reqUserId,
        })
      }
    } else {
      const raw = pushText.value
      const byteLen = new TextEncoder().encode(raw).length
      if (byteLen > config.value.max_bytes) {
        error.value = t('mh.clipboard.tooLarge')
        return
      }
      if (!isAccountSame()) return
      res = await getPlatformAdapter().clipboard.push({
        kind: 'text',
        content_b64: encodeUtf8Base64(raw),
        expected_account_epoch: reqEpoch,
        expected_principal_id: reqUserId,
      })
    }
    if (!isAccountSame()) return
    if (!res || res.ok !== true) {
      error.value = res?.error || t('mh.clipboard.pushFailed')
      return
    }
    pushText.value = ''
    stagedImage.value = null
    stagedFiles.value = []
    notice.value = t('mh.clipboard.pushedAll')
    await loadHistory()
  } catch (e) {
    if (!isAccountSame()) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (isAccountSame()) {
      pushing.value = false
    }
  }
}

async function applyItem(itemId: string) {
  const reqEpoch = platformStore.accountEpoch
  error.value = ''
  notice.value = ''
  try {
    const res = await getPlatformAdapter().clipboard.apply(itemId)
    if (platformStore.accountEpoch !== reqEpoch) return
    if (!res || res.ok !== true) {
      error.value = res?.error || t('mh.clipboard.applyFailed')
      return
    }
    notice.value = t('mh.clipboard.applied')
    await loadHistory()
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

function clearHistoryOnAccountReset() {
  historyReqSeq += 1
  history.value = []
  pushText.value = ''
  stagedImage.value = null
  stagedFiles.value = []
  pushing.value = false
  error.value = ''
  notice.value = ''
}

onMounted(() => {
  window.addEventListener('mh:account-cleared', clearHistoryOnAccountReset)
  window.addEventListener('mh:session-ended', clearHistoryOnAccountReset)
  void loadAll()
})

onUnmounted(() => {
  window.removeEventListener('mh:account-cleared', clearHistoryOnAccountReset)
  window.removeEventListener('mh:session-ended', clearHistoryOnAccountReset)
})

defineExpose({ clearHistoryOnAccountReset, history, config })
</script>

<style scoped>
.clipboard-panel {
  max-width: 1280px;
  margin-inline: auto;
}

.clipboard-panel :deep(.v-card) {
  background: var(--mh-surface) !important;
  border: 1px solid var(--mh-hairline) !important;
  border-radius: var(--mh-radius-lg) !important;
  box-shadow: var(--mh-card-shadow) !important;
}

.clip-drop-active {
  border-color: rgb(var(--v-theme-primary)) !important;
}

.clip-header-icon {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.clip-select {
  height: 28px;
  padding: 0 10px;
  border-radius: var(--mh-radius-sm);
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  color: rgb(var(--v-theme-on-surface));
  font-size: 0.78rem;
}

.clip-staged-box {
  padding: 10px 12px;
  border-radius: var(--mh-radius);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.clip-thumb-sm {
  width: 64px;
  height: 44px;
  object-fit: cover;
  border-radius: 6px;
  border: 1px solid var(--mh-hairline);
}

.clip-thumb-md {
  max-width: 180px;
  max-height: 112px;
  object-fit: contain;
  border-radius: 8px;
  border: 1px solid var(--mh-hairline);
}

.clip-files-box {
  padding: 6px 10px;
  border-radius: var(--mh-radius-sm);
  background: var(--mh-tile-bg);
  border: 1px solid var(--mh-hairline-subtle);
}

.clip-history-list {
  background: var(--mh-surface-subtle) !important;
  border: 1px solid var(--mh-hairline);
  border-radius: var(--mh-radius);
  padding: 6px !important;
  overflow: hidden;
}

.clip-history-row {
  position: relative;
  border-radius: var(--mh-radius-sm);
  padding: 10px 12px;
  transition: background-color 130ms ease-out;
}

.clip-history-row:not(:last-child)::after {
  content: '';
  position: absolute;
  left: 12px;
  right: 12px;
  bottom: 0;
  height: 1px;
  background: var(--mh-hairline-subtle);
  pointer-events: none;
}

.clip-history-row:hover {
  background: var(--mh-tile-bg);
}

.clip-history-empty {
  border: 1px dashed var(--mh-border-strong);
  border-radius: var(--mh-radius);
  background: var(--mh-surface-subtle);
}
</style>
