<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-navigation-drawer
    :model-value="modelValue"
    location="right"
    temporary
    :width="416"
    class="ddi-drawer"
    data-testid="desktop-device-inspector"
    @update:model-value="(v) => emit('update:modelValue', v)"
  >
    <div v-if="device" class="ddi-body">
      <!-- Header -->
      <div class="ddi-head">
        <div class="d-flex align-center ga-3 min-width-0">
          <span class="ddi-os-badge" :class="{ 'ddi-os-badge--online': device.is_online }">
            <v-icon size="20" :color="device.is_online ? undefined : 'medium-emphasis'">
              {{ osIcon(device.os) }}
            </v-icon>
          </span>
          <div class="min-width-0">
            <div class="d-flex align-center flex-wrap ga-2">
              <h3 class="text-subtitle-1 font-weight-semibold text-truncate mb-0" :title="displayName">
                {{ displayName }}
              </h3>
              <v-chip v-if="device.is_self" size="x-small" color="primary" variant="tonal">
                {{ isZh ? '本机' : 'This device' }}
              </v-chip>
            </div>
            <div class="d-flex align-center flex-wrap ga-2 mt-1">
              <span
                class="mh-presence ddi-presence"
                :class="device.is_online ? 'mh-presence--online' : 'mh-presence--offline'"
              >
                <span class="mh-presence__dot" />
                {{ device.is_online ? (isZh ? '在线' : 'Online') : (isZh ? '离线' : 'Offline') }}
              </span>
              <span v-if="locationSummary" class="text-caption text-medium-emphasis text-truncate">
                {{ locationSummary }}
              </span>
            </div>
          </div>
        </div>

        <v-btn
          icon="mdi-close"
          size="small"
          variant="text"
          :aria-label="t('common.close')"
          data-testid="desktop-inspector-close"
          @click="emit('update:modelValue', false)"
        />
      </div>

      <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable @click:close="notice = ''">
        {{ notice }}
      </v-alert>
      <v-alert v-if="error" type="error" variant="tonal" density="compact" closable @click:close="error = ''">
        {{ error }}
      </v-alert>

      <!-- Top Primary Actions -->
      <div class="ddi-actions-grid" data-testid="desktop-inspector-actions">
        <v-btn
          color="primary"
          variant="flat"
          size="small"
          prepend-icon="mdi-monitor-eye"
          :disabled="!device.is_online || device.is_self"
          :loading="busy === 'remote'"
          data-testid="desktop-inspector-remote"
          @click="openRemote"
        >
          {{ isZh ? '远程桌面' : 'Remote Desktop' }}
        </v-btn>
        <v-btn
          variant="tonal"
          color="primary"
          size="small"
          prepend-icon="mdi-send-circle-outline"
          :to="{ path: '/quickdrop', query: { agent_id: device.id } }"
          data-testid="desktop-inspector-quickdrop"
        >
          {{ isZh ? '发送文件' : 'Send Files' }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-transit-connection-variant"
          :to="{ path: '/forwards', query: { agent_id: device.id } }"
          data-testid="desktop-inspector-forwards"
        >
          {{ isZh ? '端口转发' : 'Port Forward' }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-radar"
          :disabled="!device.overlay_ip || !device.is_online"
          :loading="busy === 'ping'"
          data-testid="desktop-inspector-ping"
          @click="pingDevice"
        >
          {{ isZh ? '延迟测速' : 'Ping' }}
        </v-btn>
      </div>

      <!-- Live Ping Result -->
      <div v-if="pingResult" class="ddi-ping-pill" :class="inspectorPingTone" data-testid="desktop-inspector-ping-result">
        <v-icon size="15" :color="inspectorPingColor">
          {{ pingResult.reachable ? 'mdi-check-circle-outline' : 'mdi-alert-circle-outline' }}
        </v-icon>
        <span class="text-caption mh-tabular">
          <template v-if="pingResult.reachable">
            {{ isZh ? '连通正常' : 'Reachable' }}
            <strong v-if="pingResult.rtt_ms != null" class="ml-1">{{ pingResult.rtt_ms.toFixed(1) }} ms</strong>
            <span v-if="pingResult.path" class="ddi-ping-path ml-1">({{ pingResult.path }})</span>
          </template>
          <template v-else>
            {{ isZh ? '暂不可达' : 'Unreachable' }}
          </template>
        </span>
      </div>

      <!-- Network & Identity Group -->
      <section class="ddi-section">
        <div class="ddi-section-label">{{ isZh ? '设备与网络信息' : 'Device & Network' }}</div>
        <div class="ddi-group">
          <div class="ddi-row">
            <span class="ddi-key">{{ isZh ? '设备网络地址' : 'Mesh IP' }}</span>
            <div class="d-flex align-center ga-1 min-width-0">
              <code class="ddi-val mh-mono text-truncate">{{ device.overlay_ip || '—' }}</code>
              <v-btn
                v-if="device.overlay_ip"
                :icon="copiedKey === 'overlay' ? 'mdi-check' : 'mdi-content-copy'"
                size="x-small"
                variant="text"
                :color="copiedKey === 'overlay' ? 'success' : undefined"
                @click="copyText('overlay', device.overlay_ip!)"
              />
            </div>
          </div>

          <div v-if="device.magic_dns_name" class="ddi-row">
            <span class="ddi-key">{{ isZh ? '设备域名' : 'Device DNS' }}</span>
            <div class="d-flex align-center ga-1 min-width-0">
              <code class="ddi-val mh-mono text-truncate">{{ device.magic_dns_name }}</code>
              <v-btn
                :icon="copiedKey === 'dns' ? 'mdi-check' : 'mdi-content-copy'"
                size="x-small"
                variant="text"
                :color="copiedKey === 'dns' ? 'success' : undefined"
                @click="copyText('dns', device.magic_dns_name!)"
              />
            </div>
          </div>

          <div v-if="device.public_ip || device.physical_public_ip" class="ddi-row">
            <span class="ddi-key">{{ isZh ? '公网出口 IP' : 'Public IP' }}</span>
            <div class="d-flex align-center ga-1 min-width-0">
              <code class="ddi-val mh-mono text-truncate">{{ device.public_ip || device.physical_public_ip }}</code>
              <v-btn
                :icon="copiedKey === 'pub' ? 'mdi-check' : 'mdi-content-copy'"
                size="x-small"
                variant="text"
                :color="copiedKey === 'pub' ? 'success' : undefined"
                @click="copyText('pub', (device.public_ip || device.physical_public_ip)!)"
              />
            </div>
          </div>

          <div class="ddi-row">
            <span class="ddi-key">{{ isZh ? '操作系统' : 'OS' }}</span>
            <span class="ddi-val text-uppercase">{{ device.os || '—' }}</span>
          </div>

          <div class="ddi-row">
            <span class="ddi-key">{{ isZh ? '客户端版本' : 'App Version' }}</span>
            <span class="ddi-val mh-mono">{{ formatDisplayVersion(device.version) || '—' }}</span>
          </div>

          <div v-if="device.last_seen_at" class="ddi-row">
            <span class="ddi-key">{{ isZh ? '最近活跃' : 'Last Seen' }}</span>
            <span class="ddi-val mh-tabular">{{ formatTime(device.last_seen_at) }}</span>
          </div>

          <div v-if="device.geo_level && device.geo_level !== 'coords' && locationSummary" class="ddi-row">
            <span class="ddi-key">{{ isZh ? '定位精度' : 'Location Note' }}</span>
            <span class="ddi-val text-medium-emphasis">{{ isZh ? '基于 IP 近似定位' : 'Approximate IP location' }}</span>
          </div>
        </div>
      </section>

      <!-- Tags Section -->
      <section class="ddi-section">
        <div class="ddi-section-label">{{ isZh ? '设备标签' : 'Tags' }}</div>
        <div class="ddi-group pa-3">
          <div v-if="localTags.length > 0" class="d-flex flex-wrap ga-1 mb-2">
            <v-chip
              v-for="tag in localTags"
              :key="tag"
              size="x-small"
              color="primary"
              variant="tonal"
              closable
              @click:close="removeTag(tag)"
            >
              #{{ tag }}
            </v-chip>
          </div>
          <div v-else class="text-caption text-medium-emphasis mb-2">
            {{ isZh ? '未添加标签，可用标签给设备分类（如 office、gpu）。' : 'No tags yet. Add tags to group devices (e.g. office, gpu).' }}
          </div>
          <div class="d-flex align-center ga-2">
            <v-text-field
              v-model="draftTag"
              density="compact"
              variant="outlined"
              hide-details
              :placeholder="isZh ? '输入标签名…' : 'Add tag…'"
              @keyup.enter="addTag"
            />
            <v-btn
              size="small"
              variant="tonal"
              color="primary"
              :disabled="!draftTag.trim() || busy === 'tags'"
              :loading="busy === 'tags'"
              @click="addTag"
            >
              {{ isZh ? '添加' : 'Add' }}
            </v-btn>
          </div>
        </div>
      </section>

      <!-- Wake & Safe Power Controls -->
      <section v-if="!device.is_self" class="ddi-section">
        <div class="ddi-section-label">{{ isZh ? '电源与唤醒' : 'Power & Wake' }}</div>
        <div class="ddi-group pa-3 d-flex flex-column ga-2">
          <v-btn
            v-if="!device.is_online"
            color="primary"
            variant="tonal"
            size="small"
            block
            prepend-icon="mdi-power-plug-outline"
            :loading="busy === 'wol'"
            data-testid="desktop-inspector-wol"
            @click="wakeDevice"
          >
            {{ isZh ? 'Wake-on-LAN 远程开机' : 'Wake-on-LAN' }}
          </v-btn>

          <template v-else>
            <div v-if="pendingPowerAction" class="ddi-confirm-box">
              <div class="text-caption font-weight-medium mb-2">
                {{
                  pendingPowerAction === 'reboot'
                    ? (isZh ? `确认重启「${displayName}」？正在进行的连接将暂时中断。` : `Restart "${displayName}"? Active sessions will disconnect.`)
                    : pendingPowerAction === 'shutdown'
                      ? (isZh ? `确认关闭「${displayName}」电源？关机后需通过唤醒或现场开机。` : `Shut down "${displayName}"? You will need WoL or physical access to turn it back on.`)
                      : (isZh ? `确认让「${displayName}」进入睡眠状态？` : `Put "${displayName}" to sleep?`)
                }}
              </div>
              <div class="d-flex justify-end ga-2">
                <v-btn size="x-small" variant="text" @click="pendingPowerAction = null">
                  {{ t('common.cancel') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  color="error"
                  variant="flat"
                  :loading="busy === 'power'"
                  @click="confirmPowerAction"
                >
                  {{ isZh ? '确认执行' : 'Confirm' }}
                </v-btn>
              </div>
            </div>
            <div v-else class="d-flex flex-wrap ga-2">
              <v-btn
                size="x-small"
                variant="outlined"
                prepend-icon="mdi-weather-night"
                @click="pendingPowerAction = 'sleep'"
              >
                {{ isZh ? '睡眠' : 'Sleep' }}
              </v-btn>
              <v-btn
                size="x-small"
                variant="outlined"
                prepend-icon="mdi-restart"
                @click="pendingPowerAction = 'reboot'"
              >
                {{ isZh ? '重启' : 'Restart' }}
              </v-btn>
              <v-btn
                size="x-small"
                variant="outlined"
                color="error"
                prepend-icon="mdi-power"
                @click="pendingPowerAction = 'shutdown'"
              >
                {{ isZh ? '关机' : 'Shut Down' }}
              </v-btn>
            </div>
          </template>
        </div>
      </section>
    </div>
  </v-navigation-drawer>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  invokeDesktop,
  refreshDesktopDevices,
  useDesktopContext,
  type DesktopDeviceItem,
} from '@/composables/useDesktopContext'
import { formatDisplayVersion } from '@/utils/format'
import { meshLatencyTier } from '@/utils/latencyTone'

const props = defineProps<{
  modelValue: boolean
  device: DesktopDeviceItem | null
}>()

const emit = defineEmits<{
  (e: 'update:modelValue', v: boolean): void
}>()

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
const { desktopTenantId } = useDesktopContext()

const busy = ref<'remote' | 'ping' | 'wol' | 'power' | 'tags' | null>(null)
const notice = ref('')
const error = ref('')
const copiedKey = ref('')
const pingResult = ref<{ reachable?: boolean; rtt_ms?: number; path?: string } | null>(null)
const inspectorPingColor = computed(() => {
  if (!pingResult.value) return 'medium-emphasis'
  if (!pingResult.value.reachable) return 'error'
  const tier = meshLatencyTier(pingResult.value.rtt_ms)
  if (tier === 'good') return 'success'
  if (tier === 'mid') return 'info'
  if (tier === 'warn') return 'warning'
  return 'success'
})
const inspectorPingTone = computed(() => {
  if (!pingResult.value) return ''
  if (!pingResult.value.reachable) return 'ddi-ping-pill--error'
  const tier = meshLatencyTier(pingResult.value.rtt_ms)
  if (tier === 'mid') return 'ddi-ping-pill--mid'
  if (tier === 'warn') return 'ddi-ping-pill--warn'
  if (tier === 'error') return 'ddi-ping-pill--error'
  return 'ddi-ping-pill--good'
})
const localTags = ref<string[]>([])
const draftTag = ref('')
const pendingPowerAction = ref<'sleep' | 'reboot' | 'shutdown' | null>(null)

const displayName = computed(() => props.device?.display_name || props.device?.name || '')
const locationSummary = computed(() => {
  const d = props.device
  if (!d) return ''
  return [d.city, d.country].filter(Boolean).join(', ')
})

watch(
  () => props.device,
  (dev) => {
    notice.value = ''
    error.value = ''
    pingResult.value = null
    pendingPowerAction.value = null
    draftTag.value = ''
    localTags.value = Array.isArray(dev?.tags) ? [...dev.tags] : []
  },
  { immediate: true },
)

function osIcon(os?: string): string {
  const low = (os || '').trim().toLowerCase()
  if (!low) return 'mdi-laptop'
  if (low.includes('mac') || low.includes('darwin')) return 'mdi-apple'
  if (low.includes('win')) return 'mdi-microsoft-windows'
  if (low.includes('android')) return 'mdi-android'
  if (/(?:^|[^a-z])ios(?:[^a-z]|$)/.test(low)) return 'mdi-cellphone'
  if (
    low.includes('linux') ||
    low.includes('ubuntu') ||
    low.includes('debian') ||
    low.includes('centos') ||
    low.includes('fedora') ||
    low.includes('kali') ||
    low.includes('alpine') ||
    low.includes('openwrt') ||
    low.includes('freebsd') ||
    low.includes('unix') ||
    /(?:^|[^a-z])arch(?:linux|[^a-z]|$)/.test(low)
  ) {
    return 'mdi-linux'
  }
  return 'mdi-laptop'
}

function formatTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString()
}

async function copyText(key: string, value: string) {
  try {
    await navigator.clipboard?.writeText(value)
    copiedKey.value = key
    setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1600)
  } catch {
    notice.value = value
  }
}

async function openRemote() {
  if (!props.device) return
  busy.value = 'remote'
  error.value = ''
  try {
    await invokeDesktop('cmd_open_remote', { agentId: props.device.id, org: null })
    notice.value = isZh.value
      ? `正在打开「${displayName.value}」的远程桌面`
      : `Opening remote desktop for ${displayName.value}`
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

async function pingDevice() {
  if (!props.device?.overlay_ip) return
  busy.value = 'ping'
  error.value = ''
  try {
    const raw = await invokeDesktop<{ reachable?: boolean; overlay_ip?: string; rtt_ms?: number; path?: string }>('cmd_ping', {
      target: props.device.overlay_ip,
      timeoutMs: 3000,
    })
    const rtt = typeof raw?.rtt_ms === 'number' && Number.isFinite(raw.rtt_ms) ? raw.rtt_ms : undefined
    pingResult.value = {
      reachable: raw?.reachable ?? rtt !== undefined,
      rtt_ms: rtt,
      path: raw?.path,
    }
  } catch (e) {
    pingResult.value = { reachable: false }
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

async function saveTags(nextTags: string[]) {
  if (!props.device) return
  const tid = props.device.tenant_id || desktopTenantId.value
  if (!tid) {
    error.value = isZh.value ? '请先登录账号后再编辑设备标签' : 'Sign in to edit device tags'
    return
  }
  busy.value = 'tags'
  error.value = ''
  try {
    await invokeDesktop('cmd_device_tags_set', {
      tenantId: tid,
      agentId: props.device.id,
      tags: nextTags,
    })
    localTags.value = nextTags
    notice.value = isZh.value ? '标签已保存' : 'Tags updated'
    await refreshDesktopDevices()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

async function addTag() {
  const clean = draftTag.value.trim().replace(/^#+/, '')
  if (!clean || localTags.value.includes(clean)) {
    draftTag.value = ''
    return
  }
  draftTag.value = ''
  await saveTags([...localTags.value, clean])
}

async function removeTag(tag: string) {
  await saveTags(localTags.value.filter((tItem) => tItem !== tag))
}

async function wakeDevice() {
  if (!props.device) return
  const tid = props.device.tenant_id || desktopTenantId.value
  if (!tid) return
  busy.value = 'wol'
  error.value = ''
  try {
    await invokeDesktop('cmd_agent_wol', {
      tenantId: tid,
      agentId: props.device.id,
      mac: null,
      port: null,
    })
    notice.value = isZh.value ? '已发送远程唤醒指令' : 'Wake-on-LAN signal sent'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}

async function confirmPowerAction() {
  if (!props.device || !pendingPowerAction.value) return
  const tid = props.device.tenant_id || desktopTenantId.value
  if (!tid) return
  const action = pendingPowerAction.value
  busy.value = 'power'
  error.value = ''
  try {
    await invokeDesktop('cmd_agent_power', {
      tenantId: tid,
      agentId: props.device.id,
      action,
      delaySecs: 5,
    })
    pendingPowerAction.value = null
    notice.value = isZh.value ? '已向设备下发电源指令' : 'Power command sent'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = null
  }
}
</script>

<style scoped>
:global(.v-navigation-drawer.ddi-drawer) {
  background: var(--mh-canvas) !important;
  border-inline-start: 1px solid var(--mh-hairline) !important;
  box-shadow: var(--mh-overlay-shadow) !important;
}
.ddi-body {
  padding: 20px 18px 24px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.ddi-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--mh-hairline);
}
.ddi-os-badge {
  width: 40px;
  height: 40px;
  border-radius: 11px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.56);
  flex-shrink: 0;
}
.ddi-os-badge--online {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.22);
  color: var(--mh-primary-ink);
  box-shadow: none;
}
.ddi-presence {
  font-size: 0.72rem;
  font-weight: 600;
}
.ddi-actions-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}
.ddi-ping-pill {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 9px 12px;
  border-radius: 10px;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  font-weight: 500;
}
.ddi-ping-pill--good {
  background: var(--mh-tonal-success-bg);
  border-color: rgba(var(--v-theme-success), 0.24);
  color: var(--mh-success-ink);
  box-shadow: none;
}
.ddi-ping-pill--mid {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.24);
  color: var(--mh-primary-ink);
  box-shadow: none;
}
.ddi-ping-pill--warn {
  background: var(--mh-tonal-warning-bg);
  border-color: rgba(var(--v-theme-warning), 0.26);
  color: var(--mh-warning-ink);
  box-shadow: none;
}
.ddi-ping-pill--error {
  background: var(--mh-tonal-error-bg);
  border-color: rgba(var(--v-theme-error), 0.24);
  color: var(--mh-error-ink);
  box-shadow: none;
}
.ddi-ping-path {
  opacity: 0.78;
}
.ddi-section-label {
  font-size: 0.74rem;
  font-weight: 600;
  letter-spacing: -0.004em;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-bottom: 6px;
  padding-inline: 2px;
}
.ddi-group {
  border-radius: 12px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
.ddi-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 9px 12px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
  font-size: 0.82rem;
}
.ddi-row:last-child {
  border-bottom: none;
}
.ddi-key {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  flex-shrink: 0;
}
.ddi-val {
  font-weight: 500;
  min-width: 0;
}
.ddi-confirm-box {
  padding: 11px 12px;
  border-radius: 10px;
  background: var(--mh-tonal-error-bg);
  border: 1px solid rgba(var(--v-theme-error), 0.26);
  color: rgb(var(--v-theme-on-surface));
}
</style>
