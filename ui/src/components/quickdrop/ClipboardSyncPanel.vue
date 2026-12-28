<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 clipboard-panel" data-testid="clipboard-sync-panel">
    <!-- Apple Universal Clipboard Style Single-Switch Header -->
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

      <!-- Quiet Safety Guardrails Summary + Excluded Password Manager Apps -->
      <v-divider class="my-3" />
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
        <span class="text-caption text-medium-emphasis">
          {{ t('mh.clipboard.safetySummary') }}
        </span>
        <v-chip size="x-small" variant="tonal" color="success" prepend-icon="mdi-shield-check-outline">
          {{ t('mh.clipboard.concealedProtected') }}
        </v-chip>
      </div>
      <div class="d-flex align-center flex-wrap ga-1" data-testid="clipboard-excluded-apps">
        <span class="text-caption text-medium-emphasis mr-1">{{ t('mh.clipboard.excludedApps') }}:</span>
        <v-chip
          v-for="appName in config.excluded_apps"
          :key="appName"
          size="x-small"
          variant="outlined"
          closable
          @click:close="removeExcludedApp(appName)"
        >
          {{ appName }}
        </v-chip>
        <div class="d-inline-flex align-center ga-1 ml-1">
          <input
            v-model="newExcludedApp"
            type="text"
            class="clip-app-input"
            :placeholder="t('mh.clipboard.addAppPlaceholder')"
            data-testid="clipboard-add-app-input"
            @keydown.enter.prevent="addExcludedApp"
          />
          <v-btn size="x-small" variant="text" icon="mdi-plus" @click="addExcludedApp" />
        </div>
      </div>
    </v-card>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- 1-Click Broadcast Push to All Own Online Devices -->
    <v-card variant="outlined" class="pa-4 mb-4">
      <div class="text-subtitle-2 font-weight-semibold mb-2">
        {{ t('mh.clipboard.pushTitle') }}
      </div>
      <div class="d-flex align-end ga-2">
        <v-textarea
          v-model="pushText"
          rows="2"
          auto-grow
          density="compact"
          variant="outlined"
          hide-details
          :placeholder="t('mh.clipboard.pushPlaceholder')"
          data-testid="clipboard-push-input"
        />
        <v-btn
          color="primary"
          variant="flat"
          height="38"
          prepend-icon="mdi-broadcast"
          :loading="pushing"
          :disabled="!config.enabled || !pushText.trim()"
          data-testid="clipboard-push-btn"
          @click="pushBroadcast"
        >
          {{ t('mh.clipboard.pushNow') }}
        </v-btn>
      </div>
    </v-card>

    <!-- Bounded 20-Item Encrypted Clipboard History Ring (Cleared on Logout) -->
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

      <v-list v-if="history.length > 0" density="compact" class="clip-history-list" data-testid="clipboard-history-list">
        <v-list-item
          v-for="item in history"
          :key="item.id"
          :data-testid="`clipboard-item-${item.id}`"
          class="clip-history-row"
        >
          <v-list-item-title class="text-body-2 text-truncate">
            {{ item.preview }}
          </v-list-item-title>
          <v-list-item-subtitle class="text-caption">
            {{ formatItemMeta(item) }}
          </v-list-item-subtitle>
          <template #append>
            <v-btn
              size="x-small"
              color="primary"
              variant="tonal"
              prepend-icon="mdi-content-copy"
              class="clip-copy-btn"
              :data-testid="`clipboard-apply-${item.id}`"
              @click="applyItem(item.id)"
            >
              {{ t('mh.clipboard.applyBtn') }}
            </v-btn>
          </template>
        </v-list-item>
      </v-list>
      <DesktopPageLoadingShell v-else-if="!historyResolved && historyLoading" compact />
      <div v-else class="clip-history-empty text-caption text-medium-emphasis text-center py-6">
        {{ t('mh.clipboard.historyEmpty') }}
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { onMounted, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { fetchSwr, getCachedResource, setCachedResource } from '@/composables/useAsyncResource'
import {
  DEFAULT_CLIPBOARD_EXCLUDED_APPS,
  DEFAULT_CLIPBOARD_MAX_BYTES,
  getPlatformAdapter,
  isTauriRuntime,
  type ClipboardConfig,
  type ClipboardHistoryItem,
  type ClipboardHistoryResponse,
} from '@/platform'
import { usePlatformStore } from '@/stores/platform'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'

const MAX_HISTORY_ITEMS = 20
const KEY_CLIPBOARD_CONFIG = 'desktop:clipboard:config'
const KEY_CLIPBOARD_HISTORY = 'desktop:clipboard:history'
const KEY_WEB_CLIPBOARD_HISTORY = 'web:clipboard:history'

const { t } = useI18n()
const platformStore = usePlatformStore()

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
        ignore_concealed: true,
        excluded_apps: [...DEFAULT_CLIPBOARD_EXCLUDED_APPS],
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
const newExcludedApp = ref('')

function formatItemMeta(item: ClipboardHistoryItem): string {
  const rec = item as ClipboardHistoryItem & { source_device?: string }
  return [rec.source_device_name || rec.source_device, item.kind, formatBytes(item.size_bytes)]
    .filter(Boolean)
    .join(' · ')
}
const pushText = ref('')
const pushing = ref(false)
const error = ref('')
const notice = ref('')

function cloneConfig(cfg: ClipboardConfig): ClipboardConfig {
  return {
    enabled: Boolean(cfg.enabled),
    max_bytes: Math.min(cfg.max_bytes || DEFAULT_CLIPBOARD_MAX_BYTES, DEFAULT_CLIPBOARD_MAX_BYTES),
    ignore_concealed: cfg.ignore_concealed !== false,
    excluded_apps: [...(cfg.excluded_apps ?? [])],
  }
}

function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text)
  let binary = ''
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
  return btoa(binary)
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${(n / (1024 * 1024)).toFixed(1)} MiB`
}

async function loadAll() {
  // P2-11a & N-P1-11: Sequence initial config load against user mutations and account resets!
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
            ignore_concealed: true,
            excluded_apps: [...candidate.excluded_apps],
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
          // Restore last confirmed persisted state so the UI never diverges on failure.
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

function addExcludedApp() {
  const name = newExcludedApp.value.trim()
  if (!name || config.value.excluded_apps.includes(name)) return
  newExcludedApp.value = ''
  enqueueConfigSave({
    ...config.value,
    excluded_apps: [...config.value.excluded_apps, name],
  })
}

function removeExcludedApp(name: string) {
  enqueueConfigSave({
    ...config.value,
    excluded_apps: config.value.excluded_apps.filter((a) => a !== name),
  })
}

async function pushBroadcast() {
  const raw = pushText.value
  if (!raw.trim()) return
  const byteLen = new TextEncoder().encode(raw).length
  if (byteLen > config.value.max_bytes) {
    error.value = t('mh.clipboard.tooLarge')
    return
  }
  const reqEpoch = platformStore.accountEpoch
  pushing.value = true
  error.value = ''
  notice.value = ''
  try {
    // Always broadcasts to ALL own online devices (no target picker!)
    const res = await getPlatformAdapter().clipboard.push({
      kind: 'text',
      content_b64: encodeUtf8Base64(raw),
    })
    if (platformStore.accountEpoch !== reqEpoch) return
    if (!res || res.ok !== true) {
      error.value = res?.error || t('mh.clipboard.pushFailed')
      return
    }
    pushText.value = ''
    notice.value = t('mh.clipboard.pushedAll')
    await loadHistory()
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (platformStore.accountEpoch === reqEpoch) {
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
  } catch (e) {
    if (platformStore.accountEpoch !== reqEpoch) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

function clearHistoryOnAccountReset() {
  historyReqSeq += 1
  history.value = []
  pushText.value = ''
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

.clip-app-input {
  height: 26px;
  padding: 0 9px;
  border-radius: var(--mh-radius-sm);
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgb(var(--v-theme-on-surface));
  font-size: 0.75rem;
  width: 150px;
  transition:
    border-color 140ms ease-out,
    box-shadow 140ms ease-out;
}

.clip-app-input::placeholder {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.clip-app-input:hover {
  border-color: var(--mh-border-hover);
}

.clip-app-input:focus {
  outline: none;
  border-color: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.16);
}

.clip-history-list {
  background: var(--mh-surface-subtle) !important;
  border: 1px solid var(--mh-hairline);
  border-radius: var(--mh-radius);
  padding: 4px !important;
  overflow: hidden;
}

.clip-history-row {
  position: relative;
  border-radius: var(--mh-radius-sm) !important;
  padding: 8px 12px !important;
  min-height: 48px !important;
  background: transparent;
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

.clip-history-row :deep(.v-list-item-title) {
  font-weight: 500;
  color: rgb(var(--v-theme-on-surface));
}

.clip-history-row :deep(.v-list-item-subtitle) {
  margin-top: 2px;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  opacity: 1;
}

.clip-copy-btn {
  border: 1px solid rgba(var(--v-theme-primary), 0.24) !important;
  background: var(--mh-tonal-primary-bg) !important;
  color: var(--mh-primary-ink) !important;
  box-shadow: var(--mh-btn-shadow) !important;
  border-radius: var(--mh-radius-sm) !important;
  font-weight: 500;
  transition:
    background-color 130ms ease-out,
    border-color 130ms ease-out;
}

.clip-copy-btn:hover {
  background: var(--mh-tonal-primary-hover) !important;
  border-color: var(--mh-border-hover) !important;
}

.clip-history-empty {
  border: 1px dashed var(--mh-border-strong);
  border-radius: var(--mh-radius);
  background: var(--mh-surface-subtle);
}

@media (prefers-reduced-motion: reduce) {
  .clip-app-input,
  .clip-history-row,
  .clip-copy-btn {
    transition: none;
  }
}
</style>
