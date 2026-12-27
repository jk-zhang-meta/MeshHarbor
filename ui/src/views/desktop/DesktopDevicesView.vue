<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-devices-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <h1 class="text-h5 font-weight-semibold mb-0">{{ t('mh.nav.devices') }}</h1>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('通过本机守护进程管理你的所有设备：原生远控、Ping 测速、快传、端口转发与远程电源。', 'Manage all enrolled devices locally: native remote viewer, ping, Quick Drop, forwards & power.') }}
        </p>
      </div>
      <div class="d-flex ga-2">
        <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loadingDevices" @click="reload">
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn size="small" color="primary" variant="tonal" prepend-icon="mdi-account-plus-outline" to="/onboarding">
          {{ tr('账号与加入', 'Account / Join') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <!-- Search & Online Filter -->
    <div class="d-flex align-center flex-wrap ga-2 mb-3">
      <v-text-field
        v-model="search"
        density="compact"
        variant="outlined"
        hide-details
        clearable
        prepend-inner-icon="mdi-magnify"
        :placeholder="tr('搜索设备名、IP 或系统…', 'Search name, IP, or OS…')"
        style="min-width: 240px; max-width: 340px"
        data-testid="desktop-devices-search"
      />
      <v-chip-group v-model="presenceFilter" mandatory selected-class="text-primary">
        <v-chip value="all" size="small" variant="outlined">{{ tr('全部', 'All') }} ({{ devices.length }})</v-chip>
        <v-chip value="online" size="small" variant="outlined">{{ tr('在线', 'Online') }} ({{ onlineCount }})</v-chip>
        <v-chip value="offline" size="small" variant="outlined">{{ tr('离线', 'Offline') }} ({{ devices.length - onlineCount }})</v-chip>
      </v-chip-group>
    </div>

    <v-card variant="outlined">
      <v-progress-linear v-if="loadingDevices" indeterminate color="primary" />
      <v-table v-if="filteredDevices.length > 0" density="comfortable" data-testid="desktop-devices-table">
        <thead>
          <tr>
            <th>{{ tr('设备', 'Device') }}</th>
            <th>{{ tr('状态', 'Status') }}</th>
            <th>{{ tr('系统', 'OS') }}</th>
            <th>Overlay IP</th>
            <th>{{ tr('版本', 'Version') }}</th>
            <th class="text-right">{{ t('common.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="dev in filteredDevices" :key="dev.id" :data-testid="`desktop-device-row-${dev.id}`">
            <td>
              <div class="d-flex align-center ga-2">
                <v-icon size="16" :color="dev.is_online ? 'success' : 'medium-emphasis'">
                  {{ osIcon(dev.os) }}
                </v-icon>
                <div>
                  <div class="font-weight-medium text-body-2">{{ dev.display_name || dev.name }}</div>
                  <div v-if="dev.magic_dns_name" class="text-caption text-medium-emphasis mh-mono">
                    {{ dev.magic_dns_name }}
                  </div>
                </div>
              </div>
            </td>
            <td>
              <v-chip size="x-small" variant="tonal" :color="dev.is_online ? 'success' : 'default'">
                {{ dev.is_online ? tr('在线', 'Online') : tr('离线', 'Offline') }}
              </v-chip>
            </td>
            <td class="text-caption text-uppercase">{{ dev.os || '—' }}</td>
            <td class="mh-mono text-caption">{{ dev.overlay_ip || '—' }}</td>
            <td class="mh-mono text-caption">{{ formatDisplayVersion(dev.version) || '—' }}</td>
            <td class="text-right">
              <div class="d-inline-flex align-center ga-1">
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  prepend-icon="mdi-monitor-eye"
                  :disabled="!dev.is_online"
                  @click="openRemote(dev)"
                >
                  {{ tr('远控', 'Remote') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  variant="outlined"
                  prepend-icon="mdi-send-circle-outline"
                  :to="{ path: '/quickdrop', query: { agent_id: dev.id } }"
                >
                  {{ tr('快传', 'Drop') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  variant="outlined"
                  prepend-icon="mdi-transit-connection-variant"
                  :to="{ path: '/forwards', query: { agent_id: dev.id } }"
                >
                  {{ tr('转发', 'Forward') }}
                </v-btn>
                <v-btn
                  v-if="dev.overlay_ip && dev.is_online"
                  size="x-small"
                  variant="text"
                  icon="mdi-radar"
                  :title="tr('Ping 测速', 'Ping')"
                  @click="pingDevice(dev)"
                />
                <v-btn
                  v-if="!dev.is_online && (dev.tenant_id || desktopTenantId)"
                  size="x-small"
                  variant="text"
                  color="primary"
                  icon="mdi-power-plug-outline"
                  :title="tr('Wake-on-LAN 唤醒', 'Wake-on-LAN')"
                  @click="wakeDevice(dev)"
                />
              </div>
            </td>
          </tr>
        </tbody>
      </v-table>
      <div v-else class="text-center py-8 px-4">
        <v-icon size="40" color="medium-emphasis" class="mb-2">mdi-laptop-off</v-icon>
        <div class="text-body-2 font-weight-medium mb-1">
          {{ isSignedIn ? tr('暂无匹配的设备', 'No matching devices') : tr('尚未登录个人账号', 'Sign in to view your devices') }}
        </div>
        <div class="text-caption text-medium-emphasis mb-3">
          {{ isSignedIn ? tr('点击刷新同步最新设备列表。', 'Click Refresh to pull the latest fleet roster.') : tr('登录后可一键远程控制、快传文件与端口转发。', 'Sign in to unlock remote control, Quick Drop, and port forwards.') }}
        </div>
        <v-btn v-if="!isSignedIn" size="small" color="primary" variant="flat" to="/onboarding">
          {{ tr('前往登录', 'Go to Sign In') }}
        </v-btn>
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  invokeDesktop,
  refreshDesktopDevices,
  useDesktopContext,
  type DesktopDeviceItem,
} from '@/composables/useDesktopContext'
import { formatDisplayVersion } from '@/utils/format'

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { devices, loadingDevices, isSignedIn, desktopTenantId } = useDesktopContext()

const search = ref('')
const presenceFilter = ref<'all' | 'online' | 'offline'>('all')
const notice = ref('')
const error = ref('')

const onlineCount = computed(() => devices.value.filter((d) => d.is_online).length)

const filteredDevices = computed(() => {
  const q = search.value.trim().toLowerCase()
  return devices.value.filter((d) => {
    if (presenceFilter.value === 'online' && !d.is_online) return false
    if (presenceFilter.value === 'offline' && d.is_online) return false
    if (!q) return true
    return [d.display_name, d.name, d.overlay_ip, d.os, d.magic_dns_name]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q))
  })
})

function osIcon(os?: string): string {
  const low = (os || '').toLowerCase()
  if (low.includes('win')) return 'mdi-microsoft-windows'
  if (low.includes('mac') || low.includes('darwin')) return 'mdi-apple'
  if (low.includes('android')) return 'mdi-android'
  return 'mdi-linux'
}

async function reload() {
  error.value = ''
  await refreshDesktopDevices()
}

async function openRemote(dev: DesktopDeviceItem) {
  error.value = ''
  try {
    await invokeDesktop('cmd_open_remote', { agentId: dev.id, org: null })
    notice.value = tr(`正在打开 ${dev.display_name || dev.name} 的远程会话`, `Opening remote session for ${dev.display_name || dev.name}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function pingDevice(dev: DesktopDeviceItem) {
  if (!dev.overlay_ip) return
  error.value = ''
  try {
    const res = await invokeDesktop<{ rtt_ms?: number; reachable?: boolean; path?: string }>('cmd_ping', {
      target: dev.overlay_ip,
      timeoutMs: 3000,
    })
    notice.value = res?.reachable
      ? `${dev.display_name || dev.name}: ${res.rtt_ms != null ? `${res.rtt_ms.toFixed(1)} ms` : 'OK'}${res.path ? ` (${res.path})` : ''}`
      : tr(`${dev.display_name || dev.name} 暂不可达`, `${dev.display_name || dev.name} unreachable`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function wakeDevice(dev: DesktopDeviceItem) {
  const tid = dev.tenant_id || desktopTenantId.value
  if (!tid) return
  error.value = ''
  try {
    await invokeDesktop('cmd_agent_wol', { tenantId: tid, agentId: dev.id, mac: null, port: null })
    notice.value = tr(`已向 ${dev.display_name || dev.name} 发送 Wake-on-LAN 魔术包`, `Sent Wake-on-LAN packet to ${dev.display_name || dev.name}`)
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

onMounted(() => {
  void reload()
})
</script>
