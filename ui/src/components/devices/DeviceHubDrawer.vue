<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  1-Stop Per-Device Management Hub Drawer ("By Device" axis).
  Gives instant unified management for ALL features on a selected device:
  VPN Panel, SSH Drawer, Remote Desktop, Doctor, Quick Drop, Clipboard,
  Port Forwards, Public Services, GPU, Tags/Upgrade, Alerts/Logs.
-->
<template>
  <v-navigation-drawer
    :model-value="modelValue"
    location="right"
    temporary
    :width="440"
    data-testid="device-hub-drawer"
    @update:model-value="(v) => emit('update:modelValue', v)"
  >
    <div v-if="device" class="pa-4 d-flex flex-column ga-4">
      <div class="d-flex align-center justify-space-between">
        <div>
          <div class="d-flex align-center ga-2">
            <v-icon :color="device.online ? 'success' : 'medium-emphasis'" size="18">
              {{ classIcon(device.deviceClass) }}
            </v-icon>
            <h3 class="text-subtitle-1 font-weight-semibold mb-0">{{ device.name }}</h3>
          </div>
          <div class="text-caption text-medium-emphasis mt-1">
            {{ t(`mh.deviceClass.${device.deviceClass}`) }}
            <template v-if="device.ownerLabel"> · {{ device.ownerLabel }}</template>
          </div>
        </div>
        <v-btn icon="mdi-close" size="small" variant="text" @click="emit('update:modelValue', false)" />
      </div>

      <!-- Custom Tags Strip -->
      <div v-if="device.tags.length > 0" class="d-flex align-center flex-wrap ga-1">
        <v-chip v-for="tag in device.tags" :key="tag" size="x-small" variant="tonal" color="primary">
          #{{ tag }}
        </v-chip>
      </div>

      <!-- 1-Stop Feature Actions Grid -->
      <div class="d-grid device-hub-grid ga-2" data-testid="device-hub-actions">
        <v-btn
          variant="tonal"
          color="primary"
          size="small"
          prepend-icon="mdi-shield-lock-outline"
          :to="`/tenant/${effectiveTenantId}/devices/${device.id}/vpn`"
          data-testid="device-hub-vpn"
        >
          {{ t('nav.vpn') }}
        </v-btn>
        <v-btn
          variant="tonal"
          color="primary"
          size="small"
          prepend-icon="mdi-console-network-outline"
          data-testid="device-hub-ssh"
          @click="emit('openSsh', device.id)"
        >
          {{ t('mh.sshDrawer.openBtn') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-monitor-eye"
          :to="`/tenant/${effectiveTenantId}/agent/${device.id}/remote`"
          data-testid="device-hub-remote"
        >
          {{ t('mh.deviceHub.remoteDesktop') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-send-circle-outline"
          :to="{ path: `/tenant/${effectiveTenantId}/quickdrop`, query: { agent_id: device.id } }"
          data-testid="device-hub-quickdrop"
        >
          {{ t('mh.quickDrop.title') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-clipboard-text-multiple-outline"
          :to="{ path: `/tenant/${effectiveTenantId}/clipboard`, query: { agent_id: device.id } }"
          data-testid="device-hub-clipboard"
        >
          {{ t('mh.clipboard.title') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-transit-connection-variant"
          :to="{ path: `/tenant/${effectiveTenantId}/public-ingress`, query: { tab: 'forwards', agent_id: device.id } }"
          data-testid="device-hub-forwards"
        >
          {{ t('mh.forwards.title') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-web"
          :to="{ path: `/tenant/${effectiveTenantId}/public-ingress`, query: { agent_id: device.id } }"
          data-testid="device-hub-public-ingress"
        >
          {{ t('mh.nav.publicIngress') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-expansion-card"
          :to="{ path: `/tenant/${effectiveTenantId}/gpu`, query: { agent_id: device.id } }"
          data-testid="device-hub-gpu"
        >
          {{ t('nav.gpuServers') }}
        </v-btn>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-bell-alert-outline"
          :to="{ path: `/tenant/${effectiveTenantId}/monitoring/alerts`, query: { agent_id: device.id } }"
          data-testid="device-hub-alerts"
        >
          {{ t('mh.alerts.title') }}
        </v-btn>
      </div>

      <!-- M16 Wake-on-LAN & Safe Power Control (strictly Owner or Super-Admin) -->
      <template v-if="device.canPowerControl">
        <v-divider />
        <div class="d-flex flex-column ga-2" data-testid="device-hub-power-section">
          <div class="text-caption font-weight-semibold text-medium-emphasis">
            {{ t('mh.power.sectionTitle') }}
          </div>
          <v-alert
            v-if="powerNotice"
            type="success"
            variant="tonal"
            density="compact"
            closable
            @click:close="powerNotice = ''"
          >
            {{ powerNotice }}
          </v-alert>
          <v-alert
            v-if="powerError"
            type="error"
            variant="tonal"
            density="compact"
            closable
            @click:close="powerError = ''"
          >
            {{ powerError }}
          </v-alert>
          <v-btn
            v-if="!device.online"
            color="primary"
            variant="tonal"
            size="small"
            prepend-icon="mdi-power-plug-outline"
            :loading="powerBusy"
            data-testid="device-hub-wol"
            @click="triggerWol"
          >
            {{ t('mh.power.wolWake') }}
          </v-btn>
          <div v-else class="d-flex flex-wrap ga-2" data-testid="device-hub-power-menu">
            <v-btn
              size="small"
              variant="outlined"
              prepend-icon="mdi-lock-outline"
              :disabled="powerBusy"
              data-testid="device-hub-power-lock"
              @click="askPower('lock')"
            >
              {{ t('mh.power.lock') }}
            </v-btn>
            <v-btn
              size="small"
              variant="outlined"
              prepend-icon="mdi-power-sleep"
              :disabled="powerBusy"
              data-testid="device-hub-power-sleep"
              @click="askPower('sleep')"
            >
              {{ t('mh.power.sleep') }}
            </v-btn>
            <v-btn
              size="small"
              variant="outlined"
              color="warning"
              prepend-icon="mdi-restart"
              :disabled="powerBusy"
              data-testid="device-hub-power-reboot"
              @click="askPower('reboot')"
            >
              {{ t('mh.power.reboot') }}
            </v-btn>
          </div>
        </div>
      </template>

      <v-divider />

      <v-btn
        color="primary"
        variant="outlined"
        size="small"
        prepend-icon="mdi-update"
        :disabled="!device.online"
        data-testid="device-hub-upgrade"
        @click="emit('upgrade', device.id)"
      >
        {{ t('mh.deviceHub.upgradeAgent') }}
      </v-btn>
    </div>

    <!-- Safe Power Confirmation Dialog -->
    <v-dialog v-model="confirmPowerOpen" max-width="420">
      <v-card v-if="device && pendingPowerAction" data-testid="device-hub-power-confirm-dialog">
        <v-card-title>{{ t('mh.power.confirmTitle') }}</v-card-title>
        <v-card-text>
          {{
            t('mh.power.confirmBody', {
              action: t(`mh.power.${pendingPowerAction}`),
              name: device.name,
            })
          }}
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" :disabled="powerBusy" @click="confirmPowerOpen = false">
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            :color="pendingPowerAction === 'reboot' ? 'warning' : 'primary'"
            variant="flat"
            :loading="powerBusy"
            data-testid="device-hub-power-confirm-btn"
            @click="confirmPower"
          >
            {{ t('mh.power.confirmBtn') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </v-navigation-drawer>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { getPlatformAdapter, type DevicePowerAction } from '@/platform'
import type { DeviceClass } from '@/utils/deviceTags'

export interface DeviceHubTarget {
  id: string
  tenantId?: string | null
  name: string
  online: boolean
  deviceClass: DeviceClass
  tags: string[]
  ownerLabel?: string | null
  canPowerControl?: boolean
}

const props = defineProps<{
  modelValue: boolean
  tenantId: string
  device: DeviceHubTarget | null
}>()

const emit = defineEmits<{
  'update:modelValue': [value: boolean]
  openSsh: [agentId: string]
  upgrade: [agentId: string]
}>()

const { t } = useI18n()

const effectiveTenantId = computed(() => props.device?.tenantId || props.tenantId)
const powerBusy = ref(false)
const powerNotice = ref('')
const powerError = ref('')
const confirmPowerOpen = ref(false)
const pendingPowerAction = ref<DevicePowerAction | null>(null)

watch(
  () => props.device?.id,
  () => {
    powerNotice.value = ''
    powerError.value = ''
    confirmPowerOpen.value = false
    pendingPowerAction.value = null
  },
)

function askPower(action: DevicePowerAction) {
  pendingPowerAction.value = action
  confirmPowerOpen.value = true
}

async function triggerWol() {
  if (!props.device || !effectiveTenantId.value || powerBusy.value) return
  const fn = getPlatformAdapter().ops.sendWol
  if (!fn) return
  powerBusy.value = true
  powerNotice.value = ''
  powerError.value = ''
  try {
    const res = await fn(effectiveTenantId.value, props.device.id)
    if (res?.ok === false) {
      powerError.value = res.error || t('mh.power.wolFailed')
      return
    }
    powerNotice.value = res?.relay_name
      ? t('mh.power.wolSentVia', { relay: res.relay_name })
      : t('mh.power.wolSent')
  } catch (e) {
    powerError.value = e instanceof Error ? e.message : String(e)
  } finally {
    powerBusy.value = false
  }
}

async function confirmPower() {
  if (!props.device || !pendingPowerAction.value || !effectiveTenantId.value || powerBusy.value) {
    return
  }
  const fn = getPlatformAdapter().ops.sendPower
  if (!fn) return
  const action = pendingPowerAction.value
  powerBusy.value = true
  powerNotice.value = ''
  powerError.value = ''
  try {
    const res = await fn(effectiveTenantId.value, props.device.id, action, true)
    if (res?.ok === false) {
      powerError.value = res.error || t('mh.power.powerFailed')
      return
    }
    confirmPowerOpen.value = false
    pendingPowerAction.value = null
    powerNotice.value = t('mh.power.powerSent', { action: t(`mh.power.${action}`) })
  } catch (e) {
    powerError.value = e instanceof Error ? e.message : String(e)
  } finally {
    powerBusy.value = false
  }
}

function classIcon(kind: DeviceClass): string {
  switch (kind) {
    case 'gpu':
      return 'mdi-expansion-card'
    case 'router':
      return 'mdi-router-wireless'
    case 'server':
      return 'mdi-server'
    case 'mobile':
      return 'mdi-cellphone'
    default:
      return 'mdi-laptop'
  }
}
</script>

<style scoped>
.device-hub-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
}
</style>
