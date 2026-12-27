<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-settings-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <h1 class="text-h5 font-weight-semibold mb-0">{{ tr('桌面设置', 'Desktop Settings') }}</h1>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('开机自启、外观语言、文件接收目录、系统权限与守护进程配置。', 'Autostart, appearance, download directory, OS permissions, and daemon configuration.') }}
        </p>
      </div>
      <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="loadAll">
        {{ t('common.refresh') }}
      </v-btn>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <v-row dense class="mb-4">
      <!-- General Preferences -->
      <v-col cols="12" lg="6">
        <v-card variant="outlined" class="pa-4 h-100">
          <div class="text-subtitle-2 font-weight-semibold mb-3">{{ tr('常规偏好', 'General') }}</div>
          <v-switch
            :model-value="autostart"
            color="primary"
            density="compact"
            hide-details
            class="mb-3"
            :label="tr('登录系统时后台静默启动 MeshHarbor', 'Start MeshHarbor silently on login')"
            @update:model-value="(v) => toggleAutostart(Boolean(v))"
          />
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <span class="text-body-2">{{ tr('文件保存目录', 'Download Directory') }}</span>
            <div class="d-flex align-center ga-1">
              <span class="text-caption mh-mono text-medium-emphasis">{{ filesDir || '—' }}</span>
              <v-btn size="x-small" variant="outlined" @click="pickFilesDir">{{ tr('更改', 'Browse') }}</v-btn>
              <v-btn size="x-small" variant="text" icon="mdi-folder-open-outline" @click="openFilesDir" />
            </div>
          </div>
          <div class="d-flex flex-wrap ga-2">
            <v-btn size="x-small" variant="outlined" prepend-icon="mdi-folder-cog-outline" @click="openConfigDir">
              {{ tr('配置目录', 'Config Folder') }}
            </v-btn>
            <v-btn size="x-small" variant="outlined" prepend-icon="mdi-folder-text-outline" @click="openLogDir">
              {{ tr('日志目录', 'Logs Folder') }}
            </v-btn>
            <v-btn size="x-small" variant="tonal" color="primary" prepend-icon="mdi-restart" @click="restartDaemon">
              {{ tr('重启后台服务', 'Restart Daemon') }}
            </v-btn>
          </div>
        </v-card>
      </v-col>

      <!-- System Permissions -->
      <v-col cols="12" lg="6">
        <v-card variant="outlined" class="pa-4 h-100">
          <div class="text-subtitle-2 font-weight-semibold mb-3">{{ tr('系统权限', 'System Permissions') }}</div>
          <v-list v-if="permissions.length > 0" density="compact">
            <v-list-item v-for="perm in permissions" :key="perm.id" class="px-0">
              <v-list-item-title class="text-body-2">{{ perm.label }}</v-list-item-title>
              <template #append>
                <v-chip size="x-small" variant="tonal" :color="perm.granted ? 'success' : 'warning'" class="mr-2">
                  {{ perm.granted ? tr('已授权', 'Granted') : tr('未授权', 'Needed') }}
                </v-chip>
                <v-btn
                  v-if="!perm.granted"
                  size="x-small"
                  variant="outlined"
                  @click="requestPerm(perm.id)"
                >
                  {{ tr('前往授权', 'Grant') }}
                </v-btn>
              </template>
            </v-list-item>
          </v-list>
          <div v-else class="text-caption text-medium-emphasis py-3">
            {{ tr('当前系统无需额外手动权限配置。', 'No extra OS permissions required on this platform.') }}
          </div>
        </v-card>
      </v-col>
    </v-row>

    <!-- Daemon Config Entries -->
    <v-card variant="outlined" class="pa-4">
      <div class="text-subtitle-2 font-weight-semibold mb-2">
        {{ tr('守护进程配置项', 'Daemon Configuration') }} ({{ configEntries.length }})
      </div>
      <v-table v-if="configEntries.length > 0" density="compact">
        <thead>
          <tr>
            <th>Key</th>
            <th>{{ tr('说明', 'Description') }}</th>
            <th>{{ tr('当前值', 'Value') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="entry in configEntries.slice(0, 40)" :key="entry.key">
            <td class="mh-mono text-caption">{{ entry.key }}</td>
            <td class="text-caption text-medium-emphasis">{{ entry.description }}</td>
            <td class="mh-mono text-caption">{{ entry.value ?? 'default' }}</td>
          </tr>
        </tbody>
      </v-table>
      <div v-else class="text-caption text-medium-emphasis py-4 text-center">
        {{ tr('连接守护进程后显示可调配置项。', 'Config entries load when the local daemon is running.') }}
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { invokeDesktop } from '@/composables/useDesktopContext'

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)

const loading = ref(false)
const autostart = ref(true)
const filesDir = ref('')
const permissions = ref<Array<{ id: string; label: string; granted: boolean }>>([])
const configEntries = ref<Array<{ key: string; value?: string | null; description: string }>>([])
const notice = ref('')
const error = ref('')

interface PermissionStatePayload {
  applicable?: boolean
  screen_recording?: boolean
  accessibility?: boolean
}

async function loadAll() {
  loading.value = true
  error.value = ''
  const [as, fd, perms, cfg] = await Promise.allSettled([
    invokeDesktop<{ enabled?: boolean } | boolean>('cmd_autostart_get'),
    invokeDesktop<{ effective?: string; path?: string }>('cmd_files_dir_view'),
    invokeDesktop<PermissionStatePayload>('cmd_permissions'),
    invokeDesktop<typeof configEntries.value>('cmd_config_entries'),
  ])
  if (as.status === 'fulfilled') {
    autostart.value = typeof as.value === 'boolean' ? as.value : Boolean(as.value?.enabled)
  }
  if (fd.status === 'fulfilled') {
    filesDir.value = fd.value?.effective || fd.value?.path || ''
  }
  if (perms.status === 'fulfilled' && perms.value && typeof perms.value === 'object') {
    if (perms.value.applicable === true) {
      permissions.value = [
        {
          id: 'screen',
          label: tr('屏幕录制 (Screen Recording)', 'Screen Recording'),
          granted: Boolean(perms.value.screen_recording),
        },
        {
          id: 'input',
          label: tr('辅助功能 (Accessibility)', 'Accessibility'),
          granted: Boolean(perms.value.accessibility),
        },
      ]
    } else {
      permissions.value = []
    }
  }
  if (cfg.status === 'fulfilled' && Array.isArray(cfg.value)) {
    configEntries.value = cfg.value
  }
  loading.value = false
}

async function toggleAutostart(enabled: boolean) {
  try {
    await invokeDesktop('cmd_autostart_set', { enabled })
    autostart.value = enabled
    notice.value = enabled ? tr('已开启开机自启', 'Autostart enabled') : tr('已关闭开机自启', 'Autostart disabled')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function pickFilesDir() {
  const picked = await invokeDesktop<string | null>('cmd_pick_files_dir').catch(() => null)
  if (picked) {
    filesDir.value = picked
    notice.value = tr('已更新保存目录', 'Download directory updated')
  }
}

async function openFilesDir() { await invokeDesktop('cmd_open_files_dir').catch(() => {}) }
async function openConfigDir() { await invokeDesktop('cmd_open_config_dir').catch(() => {}) }
async function openLogDir() { await invokeDesktop('cmd_open_log_dir').catch(() => {}) }
async function requestPerm(which: string) {
  error.value = ''
  try {
    await invokeDesktop('cmd_request_permission', { which })
    notice.value = tr('已打开系统权限设置，请授权后点击刷新', 'Opened system permission settings — refresh after granting')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function restartDaemon() {
  try {
    await invokeDesktop('cmd_restart_daemon', { reason: 'desktop-settings' })
    notice.value = tr('已请求重启后台服务', 'Service restart requested')
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

onMounted(() => {
  void loadAll()
})
</script>
