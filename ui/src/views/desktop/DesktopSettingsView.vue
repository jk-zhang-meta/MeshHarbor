<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 dset-root" data-testid="desktop-settings-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div>
        <h1 class="text-h5 font-weight-semibold mb-0">{{ tr('设置', 'Settings') }}</h1>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('管理开机自启、外观与语言、文件目录、系统权限与本机服务。', 'Manage startup, appearance, language, downloads, permissions, and local service.') }}
        </p>
      </div>
      <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="loadAll({ force: true })">
        {{ t('common.refresh') }}
      </v-btn>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <DesktopPageLoadingShell
      v-if="!initialResolved && loading"
      compact
      :loading-label="tr('正在加载本机设置…', 'Loading settings…')"
    />

    <div v-else class="dset-stack">
      <!-- Group 1: General & Startup -->
      <section class="dset-block">
        <div class="dset-label">{{ tr('常规与启动', 'General & Startup') }}</div>
        <div class="dset-group">
          <div class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ tr('登录系统时后台静默启动', 'Start silently on login') }}</div>
              <div class="dset-desc">{{ tr('保持本机设备网络与代理服务随时待命，不弹出窗口打扰。', 'Keep your device network and proxy service ready in the background.') }}</div>
            </div>
            <v-switch
              :model-value="autostart"
              color="primary"
              density="compact"
              hide-details
              @update:model-value="(v) => toggleAutostart(Boolean(v))"
            />
          </div>

          <div class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ tr('快传文件保存目录', 'Download Folder') }}</div>
              <div class="dset-desc mh-mono text-truncate">{{ filesDir || '—' }}</div>
            </div>
            <div class="d-flex align-center ga-2 flex-shrink-0">
              <v-btn size="x-small" variant="outlined" @click="pickFilesDir">{{ tr('更改', 'Browse') }}</v-btn>
              <v-btn size="x-small" variant="text" icon="mdi-folder-open-outline" :title="tr('打开目录', 'Open folder')" @click="openFilesDir" />
            </div>
          </div>
        </div>
      </section>

      <!-- Group 2: Appearance & Language -->
      <section class="dset-block">
        <div class="dset-label">{{ tr('外观与语言', 'Appearance & Language') }}</div>
        <div class="dset-group">
          <div class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ tr('界面外观', 'Theme') }}</div>
              <div class="dset-desc">{{ tr('选择浅色或深色界面外观。', 'Choose light or dark interface appearance.') }}</div>
            </div>
            <v-btn-toggle
              :model-value="isDark ? 'dark' : 'light'"
              mandatory
              density="compact"
              variant="outlined"
              divided
              class="mh-segmented"
              @update:model-value="(v) => setTheme(String(v) === 'dark')"
            >
              <v-btn value="light" size="x-small">
                <template #prepend><SfIcon name="sun" :size="13" /></template>
                {{ tr('浅色', 'Light') }}
              </v-btn>
              <v-btn value="dark" size="x-small">
                <template #prepend><SfIcon name="moon" :size="13" /></template>
                {{ tr('深色', 'Dark') }}
              </v-btn>
            </v-btn-toggle>
          </div>

          <div class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ tr('显示语言', 'Language') }}</div>
              <div class="dset-desc">{{ tr('切换应用界面使用的语言。', 'Choose the display language for MeshHarbor.') }}</div>
            </div>
            <v-btn-toggle
              :model-value="isZh ? 'zh-CN' : 'en'"
              mandatory
              density="compact"
              variant="outlined"
              divided
              class="mh-segmented"
              @update:model-value="(v) => setLang(String(v))"
            >
              <v-btn value="zh-CN" size="x-small">简体中文</v-btn>
              <v-btn value="en" size="x-small">English</v-btn>
            </v-btn-toggle>
          </div>
        </div>
      </section>

      <!-- Group 3: System Permissions (when applicable, e.g. macOS) -->
      <section v-if="permissions.length > 0" class="dset-block">
        <div class="dset-label">{{ tr('隐私与系统权限', 'Privacy & Permissions') }}</div>
        <div class="dset-group">
          <div v-for="perm in permissions" :key="perm.id" class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ perm.label }}</div>
              <div class="dset-desc">{{ perm.desc }}</div>
            </div>
            <div class="d-flex align-center ga-2 flex-shrink-0">
              <v-chip size="x-small" variant="tonal" :color="perm.granted ? 'success' : 'warning'">
                {{ perm.granted ? tr('已授权', 'Granted') : tr('需要授权', 'Needed') }}
              </v-chip>
              <v-btn v-if="!perm.granted" size="x-small" variant="outlined" @click="requestPerm(perm.id)">
                {{ tr('前往授权', 'Grant') }}
              </v-btn>
            </div>
          </div>
        </div>
      </section>

      <!-- Group 4: Service, Folders & Troubleshooting -->
      <section class="dset-block">
        <div class="dset-label">{{ tr('本机服务与故障排查', 'Local Service & Troubleshooting') }}</div>
        <div class="dset-group">
          <div class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ tr('本机服务控制', 'Local Service') }}</div>
              <div class="dset-desc">
                {{ tr('当前版本', 'Version') }}:
                <span class="mh-mono">{{ formatDisplayVersion(status?.agent_version) || '—' }}</span>
                · {{ tr('遇到连接异常时可重启后台服务。', 'Restart the local service if connections stall.') }}
              </div>
            </div>
            <v-btn size="x-small" variant="tonal" color="primary" prepend-icon="mdi-restart" @click="restartDaemon">
              {{ tr('重启服务', 'Restart Service') }}
            </v-btn>
          </div>

          <div class="dset-row">
            <div class="dset-copy">
              <div class="dset-title">{{ tr('本地数据与日志目录', 'Data & Log Folders') }}</div>
              <div class="dset-desc">{{ tr('打开配置文件或运行日志目录以便排查问题。', 'Open local config or log folders when troubleshooting.') }}</div>
            </div>
            <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
              <v-btn size="x-small" variant="outlined" prepend-icon="mdi-folder-cog-outline" @click="openConfigDir">
                {{ tr('配置目录', 'Config') }}
              </v-btn>
              <v-btn size="x-small" variant="outlined" prepend-icon="mdi-folder-text-outline" @click="openLogDir">
                {{ tr('日志目录', 'Logs') }}
              </v-btn>
            </div>
          </div>

          <!-- Advanced Raw Local Service Config (quiet disclosure — never clutters primary Settings) -->
          <div class="dset-row dset-row--stack">
            <details class="dset-advanced" data-testid="desktop-settings-advanced">
              <summary class="dset-advanced-summary">
                <span>{{ tr('高级技术详情（本机服务参数）', 'Advanced Technical Details (Local Service Parameters)') }}</span>
                <span class="text-caption text-medium-emphasis mh-tabular">{{ configEntries.length }}</span>
              </summary>
              <div class="mt-3">
                <v-text-field
                  v-model="configQuery"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  prepend-inner-icon="mdi-magnify"
                  :placeholder="tr('搜索参数名或说明…', 'Filter keys or descriptions…')"
                  class="mb-2"
                />
                <v-table v-if="filteredConfigEntries.length > 0" density="compact" class="dset-raw-table">
                  <thead>
                    <tr>
                      <th>Key</th>
                      <th>{{ tr('说明', 'Description') }}</th>
                      <th>{{ tr('当前值', 'Value') }}</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr v-for="entry in filteredConfigEntries.slice(0, 60)" :key="entry.key">
                      <td class="mh-mono text-caption">{{ entry.key }}</td>
                      <td class="text-caption text-medium-emphasis">{{ entry.description }}</td>
                      <td class="mh-mono text-caption">{{ entry.value ?? 'default' }}</td>
                    </tr>
                  </tbody>
                </v-table>
                <div v-else class="text-caption text-medium-emphasis py-3 text-center">
                  {{ tr('暂无匹配的参数项。', 'No matching service parameters.') }}
                </div>
              </div>
            </details>
          </div>
        </div>
      </section>
    </div>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useTheme } from 'vuetify'
import { fetchSwr, getCachedResource, setCachedResource } from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useViewActive } from '@/composables/useKeepAliveState'
import { setLocale, type LocaleCode } from '@/plugins/i18n'
import { isTauriRuntime } from '@/platform'
import { invokeDesktop, useDesktopContext } from '@/composables/useDesktopContext'
import SfIcon from '@/components/common/SfIcon.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import { formatDisplayVersion } from '@/utils/format'

defineOptions({ name: 'DesktopSettingsView' })

const SETTINGS_STALE_MS = 20_000
const KEY_AUTOSTART = 'desktop:settings:autostart'
const KEY_PERMS = 'desktop:settings:permissions'

interface PermissionStatePayload {
  applicable?: boolean
  screen_recording?: boolean
  accessibility?: boolean
}

const { t, locale } = useI18n()
const theme = useTheme()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const tr = (zh: string, en: string) => (isZh.value ? zh : en)
const isDark = computed(() => theme.global.current.value.dark)
const { isActive, onActivate, onDeactivate } = useViewActive()
const { status } = useDesktopContext()

const cachedAutostart = getCachedResource<{ enabled?: boolean } | boolean>(KEY_AUTOSTART)
const cachedPerms = getCachedResource<PermissionStatePayload>(KEY_PERMS)

const initialResolved = ref(cachedAutostart !== undefined && cachedPerms !== undefined)
const loading = ref(false)
const autostart = ref(
  cachedAutostart !== undefined
    ? typeof cachedAutostart === 'boolean'
      ? cachedAutostart
      : Boolean(cachedAutostart?.enabled)
    : true,
)
const filesDir = ref('')
const permissionState = ref<PermissionStatePayload | null>(cachedPerms ?? null)
const configEntries = ref<Array<{ key: string; value?: string | null; description: string }>>([])
const configQuery = ref('')
const notice = ref('')
const error = ref('')

let autostartSeq = 0
let confirmedAutostart = autostart.value
let lastLoadedAt = 0
let hasBeenDeactivated = false
let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

const permissions = computed(() => {
  const p = permissionState.value
  if (!p || p.applicable !== true) return []
  return [
    {
      id: 'screen',
      label: tr('屏幕录制', 'Screen Recording'),
      desc: tr('允许其他设备通过远程桌面查看本机画面。', 'Required for remote desktop screen capture on this device.'),
      granted: Boolean(p.screen_recording),
    },
    {
      id: 'input',
      label: tr('辅助功能', 'Accessibility'),
      desc: tr('允许远程桌面控制本机鼠标与键盘输入。', 'Required for remote mouse and keyboard control.'),
      granted: Boolean(p.accessibility),
    },
  ]
})

const filteredConfigEntries = computed(() => {
  const q = configQuery.value.trim().toLowerCase()
  if (!q) return configEntries.value
  return configEntries.value.filter((e) =>
    [e.key, e.description, e.value].filter(Boolean).some((v) => String(v).toLowerCase().includes(q)),
  )
})

function setTheme(dark: boolean) {
  const name = dark ? 'dark' : 'light'
  theme.global.name.value = name
  try {
    localStorage.setItem('meshharbor-theme', name)
  } catch {
    /* ignore */
  }
  if (isTauriRuntime()) {
    void invokeDesktop('cmd_ui_appearance_set', { mode: name }).catch(() => {})
  }
}

function setLang(code: string) {
  const target: LocaleCode = code.startsWith('zh') ? 'zh-CN' : 'en'
  setLocale(target)
  if (isTauriRuntime()) {
    void invokeDesktop('set_ui_language', { language: target }).catch(() => {})
  }
}

async function loadAll(opts: { silent?: boolean; force?: boolean } = {}) {
  const silent = opts.silent ?? false
  const force = opts.force ?? false
  const startAutostartSeq = autostartSeq
  if (!silent) {
    loading.value = true
    error.value = ''
  }
  const swrOpts = { staleTimeMs: SETTINGS_STALE_MS, force }
  const [as, fd, perms, cfg] = await Promise.allSettled([
    fetchSwr(KEY_AUTOSTART, () => invokeDesktop<{ enabled?: boolean } | boolean>('cmd_autostart_get'), swrOpts),
    invokeDesktop<{ effective?: string; path?: string }>('cmd_files_dir_view'),
    fetchSwr(KEY_PERMS, () => invokeDesktop<PermissionStatePayload>('cmd_permissions'), swrOpts),
    invokeDesktop<typeof configEntries.value>('cmd_config_entries'),
  ])

  if (as.status === 'fulfilled' && autostartSeq === startAutostartSeq) {
    const val = typeof as.value === 'boolean' ? as.value : Boolean(as.value?.enabled)
    autostart.value = val
    confirmedAutostart = val
  }
  if (fd.status === 'fulfilled') {
    filesDir.value = fd.value?.effective || fd.value?.path || ''
  }
  if (perms.status === 'fulfilled' && perms.value && typeof perms.value === 'object') {
    permissionState.value = perms.value
  }
  if (cfg.status === 'fulfilled' && Array.isArray(cfg.value)) {
    configEntries.value = cfg.value
  }
  lastLoadedAt = Date.now()
  initialResolved.value = true
  if (!silent) {
    loading.value = false
  }
}

async function toggleAutostart(enabled: boolean) {
  const baseline = confirmedAutostart
  const reqSeq = ++autostartSeq
  autostart.value = enabled
  error.value = ''
  try {
    await invokeDesktop('cmd_autostart_set', { enabled })
    if (reqSeq !== autostartSeq) return
    confirmedAutostart = enabled
    setCachedResource(KEY_AUTOSTART, { enabled })
    notice.value = enabled ? tr('已开启开机自启', 'Autostart enabled') : tr('已关闭开机自启', 'Autostart disabled')
  } catch (e) {
    if (reqSeq === autostartSeq) {
      autostart.value = baseline
    }
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function pickFilesDir() {
  const picked = await invokeDesktop<string | null>('cmd_pick_files_dir').catch(() => null)
  if (picked) {
    filesDir.value = picked
    notice.value = tr('已更新保存目录', 'Download folder updated')
  }
}

async function openFilesDir() { await invokeDesktop('cmd_open_files_dir').catch(() => {}) }
async function openConfigDir() { await invokeDesktop('cmd_open_config_dir').catch(() => {}) }
async function openLogDir() { await invokeDesktop('cmd_open_log_dir').catch(() => {}) }
async function requestPerm(which: string) {
  error.value = ''
  try {
    await invokeDesktop('cmd_request_permission', { which })
    notice.value = tr('已打开系统权限设置，授权后请点击刷新', 'Opened system permission settings — refresh after granting')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function restartDaemon() {
  try {
    await invokeDesktop('cmd_restart_daemon', { reason: 'desktop-settings' })
    notice.value = tr('已发送重启本机服务指令', 'Local service restart requested')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

onActivate(() => {
  if (!hasBeenDeactivated) return
  if (Date.now() - lastLoadedAt > SETTINGS_STALE_MS) {
    cancelPendingActivateRefresh()
    cancelActivateRefresh = scheduleAfterPaint(() => {
      cancelActivateRefresh = null
      if (isActive.value) void loadAll({ silent: true })
    })
  }
})

onDeactivate(() => {
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
})

onMounted(() => {
  void loadAll({ silent: cachedAutostart !== undefined || cachedPerms !== undefined })
})

onBeforeUnmount(() => {
  cancelPendingActivateRefresh()
})
</script>

<style scoped>
.dset-root {
  max-width: 920px;
}
.dset-stack {
  display: flex;
  flex-direction: column;
  gap: 22px;
}
.dset-label {
  font-size: 0.78rem;
  font-weight: 600;
  letter-spacing: -0.005em;
  color: rgba(var(--v-theme-on-surface), 0.68);
  margin-bottom: 7px;
  padding-left: 6px;
}
.dset-group {
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
.dset-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
  transition: background-color 120ms ease;
}
.dset-row:not(.dset-row--stack):hover {
  background: var(--mh-tile-hover);
}
.dset-row:last-child {
  border-bottom: none;
}
.dset-row--stack {
  display: block;
}
.dset-copy {
  min-width: 0;
  flex: 1 1 240px;
}
.dset-title {
  font-size: 0.875rem;
  font-weight: 500;
  line-height: 1.35;
  color: rgb(var(--v-theme-on-surface));
}
.dset-desc {
  font-size: 0.76rem;
  line-height: 1.4;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-top: 2px;
}
.dset-advanced {
  width: 100%;
}
.dset-advanced-summary {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  cursor: pointer;
  user-select: none;
  font-size: 0.84rem;
  font-weight: 500;
  color: rgb(var(--v-theme-on-surface));
  transition: color 120ms ease;
}
.dset-advanced-summary:hover {
  color: var(--mh-primary-ink);
}
.dset-raw-table {
  border: 1px solid var(--mh-hairline);
  border-radius: 10px;
  overflow: hidden;
}
.dset-raw-table :deep(thead) {
  background: var(--mh-surface-subtle);
}
</style>
