<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <!-- ONE action menu for a device row, used by the desktop grid and the phone
       card alike. Keeps high-frequency primary actions (including 1-click SSH,
       Exec, and Remote Config shortcuts); deeper access, 2FA, mesh/network, and
       ownership settings live in DeviceSettingsDrawer. -->
  <v-menu v-if="row.kind === 'agent'">
    <template #activator="{ props: menuProps }">
      <v-btn
        v-bind="menuProps"
        icon="mdi-dots-vertical"
        size="small"
        variant="text"
        :aria-label="t('mh.devMenu.aria', { name: label })"
      />
    </template>
    <v-list density="compact" min-width="220">
      <v-list-item
        prepend-icon="mdi-tune"
        :title="t('mh.devMenu.settings')"
        data-testid="menu-device-settings"
        @click="emit('action', 'settings')"
      />
      <v-list-item
        prepend-icon="mdi-pencil-outline"
        :title="t('mh.devMenu.edit')"
        @click="emit('action', 'edit')"
      />
      <v-list-item
        prepend-icon="mdi-console"
        :title="t('mh.devMenu.console')"
        @click="emit('action', 'console')"
      />
      <v-list-item
        v-if="networkMounted && row.is_online && isSshCapable"
        prepend-icon="mdi-console-line"
        :title="trOr('mh.devMenu.sshSessions', 'SSH Sessions', 'SSH 会话')"
        data-testid="menu-ssh-sessions"
        @click="emit('action', 'ssh-sessions')"
      />
      <v-list-item
        v-if="networkMounted && canManageAgents !== false"
        prepend-icon="mdi-console-network-outline"
        :title="t('mh.devMenu.sshPolicy')"
        data-testid="menu-ssh-policy"
        @click="emit('action', 'ssh-policy')"
      />
      <v-list-item
        v-if="networkMounted && canOpenVpnPanel"
        prepend-icon="mdi-shield-lock-outline"
        :title="t('mh.devMenu.vpnPanel')"
        data-testid="menu-vpn-panel"
        @click="emit('action', 'vpn-panel')"
      />
      <v-list-item
        v-if="networkMounted"
        prepend-icon="mdi-web-plus"
        :title="t('mh.devMenu.exposeService')"
        data-testid="menu-expose-service"
        @click="emit('action', 'expose-service')"
      />
      <v-list-item
        v-if="canManageAgents !== false"
        prepend-icon="mdi-shield-key-outline"
        :title="t('mh.devMenu.execPolicy')"
        data-testid="menu-exec-policy"
        @click="emit('action', 'exec-policy')"
      />
      <v-list-item
        v-if="canManageAgents !== false"
        prepend-icon="mdi-cog-transfer-outline"
        :title="t('mh.devMenu.remoteConfig')"
        data-testid="menu-remote-config"
        @click="emit('action', 'remote-config')"
      />
      <v-list-item
        prepend-icon="mdi-text-box-search-outline"
        :title="t('mh.devMenu.logs')"
        @click="emit('action', 'logs')"
      />
      <v-list-item
        prepend-icon="mdi-alert-circle-outline"
        :title="t('mh.devMenu.crashes')"
        @click="emit('action', 'crashes')"
      />
      <v-list-item
        prepend-icon="mdi-update"
        :title="t('mh.devMenu.update')"
        :subtitle="updateBlocked"
        :disabled="updateBusy || !!updateBlocked"
        @click="emit('action', 'update')"
      />
      <v-list-item
        v-if="canManageAgents !== false"
        prepend-icon="mdi-expansion-card"
        :title="isGpuServer ? t('mh.devMenu.unmarkGpuServer') : t('mh.devMenu.markGpuServer')"
        data-testid="menu-gpu-server"
        @click="emit('action', 'toggle-gpu-server')"
      />
      <v-list-item
        v-if="canToggleManagement"
        prepend-icon="mdi-shield-crown-outline"
        :title="row.is_management_device ? trOr('mh.mgmtDevices.menuUnset', 'Remove Management Role', '取消管理设备') : trOr('mh.mgmtDevices.menuSet', 'Set as Management Device', '设为管理设备')"
        data-testid="menu-toggle-management"
        @click="emit('action', 'toggle-management')"
      />
      <template v-if="canPowerControl">
        <v-divider class="my-1" />
        <v-list-item
          v-if="!row.is_online"
          prepend-icon="mdi-power-plug-outline"
          :title="trOr('mh.power.wolWake', 'Wake on LAN', '局域网唤醒 (WoL)')"
          data-testid="menu-device-wol"
          @click="emit('action', 'wol')"
        />
        <template v-else>
          <v-list-item
            prepend-icon="mdi-lock-outline"
            :title="trOr('mh.power.lock', 'Lock screen', '锁定屏幕')"
            data-testid="menu-device-power-lock"
            @click="emit('action', 'power-lock')"
          />
          <v-list-item
            prepend-icon="mdi-power-sleep"
            :title="trOr('mh.power.sleep', 'Sleep', '睡眠')"
            data-testid="menu-device-power-sleep"
            @click="emit('action', 'power-sleep')"
          />
          <v-list-item
            prepend-icon="mdi-restart"
            :title="trOr('mh.power.reboot', 'Reboot', '重启设备')"
            base-color="warning"
            data-testid="menu-device-power-reboot"
            @click="emit('action', 'power-reboot')"
          />
        </template>
      </template>
      <v-divider class="my-1" />
      <v-list-item
        prepend-icon="mdi-delete"
        :title="t('mh.devMenu.delete')"
        base-color="error"
        @click="emit('action', 'delete')"
      />
    </v-list>
  </v-menu>
  <v-menu v-else-if="row.kind === 'tunnel_client'">
    <template #activator="{ props: menuProps }">
      <v-btn
        v-bind="menuProps"
        icon="mdi-dots-vertical"
        size="small"
        variant="text"
        :aria-label="t('mh.devMenu.aria', { name: label })"
      />
    </template>
    <v-list density="compact" min-width="220">
      <v-list-item
        prepend-icon="mdi-pencil-outline"
        :title="t('mh.devMenu.edit')"
        @click="emit('action', 'edit')"
      />
      <v-list-item
        v-if="node"
        prepend-icon="mdi-lan-disconnect"
        :title="node.will_rejoin ? t('mh.devMenu.evict') : t('mh.devMenu.removeMesh')"
        @click="emit('action', 'evict')"
      />
      <v-divider class="my-1" />
      <v-list-item
        v-if="client"
        prepend-icon="mdi-delete"
        :title="t('mh.devMenu.deleteTunnel')"
        base-color="error"
        @click="emit('action', 'delete-tunnel')"
      />
    </v-list>
  </v-menu>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Agent } from '@/stores/agents'
import type { DeviceRow } from '@/stores/devices'
import type { OverlayNode } from '@/stores/overlayRoutes'
import type { TunnelClient } from '@/stores/tunnelClients'

/** What the streamlined row menu can ask for. The page maps each to the
 *  settings drawer, a dialog, or a request. */
export type DeviceAction =
  | 'settings'
  | 'edit'
  | 'console'
  | 'ssh-sessions'
  | 'ssh-policy'
  | 'vpn-panel'
  | 'expose-service'
  | 'exec-policy'
  | 'remote-config'
  | 'logs'
  | 'crashes'
  | 'update'
  | 'toggle-gpu-server'
  | 'toggle-management'
  | 'wol'
  | 'power-lock'
  | 'power-sleep'
  | 'power-reboot'
  | 'delete'
  | 'evict'
  | 'delete-tunnel'

const props = withDefaults(
  defineProps<{
    row: DeviceRow
    /** The cached full agent, when loaded. Rows outside the first 100-agent
     *  cache page still render the menu from `row` and resolve the full agent
     *  on action click via `ensureAgentFor()`. */
    agent?: Agent
    /** The tunnel client, for a tunnel row — its delete needs the record. */
    client?: TunnelClient
    /** The tunnel client's overlay node, when it holds an address. */
    node?: OverlayNode
    /** Caller holds MANAGE_AGENTS (AgentsSection passes `mayManageAgents`). */
    canManageAgents?: boolean
    /** Caller can toggle this device's Management Device designation. */
    canToggleManagement?: boolean
    /** Caller is permitted to open this device's built-in VPN panel (owner or trusted Super-Admin). */
    canOpenVpnPanel?: boolean
    /** Caller is permitted to issue WoL / safe power control (strictly Owner or Super-Admin). */
    canPowerControl?: boolean
    /** FR-69 P9 — hide network-module items (SSH policy) when `network` is not mounted. */
    networkMounted?: boolean
    updateBusy?: boolean
    /** Why "Update now" will not take, when it will not (FR-67 P7). */
    updateBlocked?: string
  }>(),
  {
    canManageAgents: true,
    canToggleManagement: false,
    canOpenVpnPanel: false,
    canPowerControl: false,
    networkMounted: true,
  },
)

const emit = defineEmits<{ action: [action: DeviceAction] }>()
const { t, te, locale } = useI18n()

function trOr(key: string, enFallback: string, zhFallback: string): string {
  if (te(key)) return t(key)
  return String(locale.value).toLowerCase().startsWith('zh') ? zhFallback : enFallback
}

const label = computed(() => props.row.display_name || props.row.name)
const isGpuServer = computed(() => Boolean(props.agent?.gpu_server ?? props.row.gpu_server))
const isSshCapable = computed(() => {
  const rpc = props.agent?.capabilities?.rpc
  if (Array.isArray(rpc)) {
    return rpc.some((w) => w === 'ssh' || w === 'ssh-resume')
  }
  const os = (props.agent?.os ?? props.row.os ?? '').toLowerCase()
  return os !== 'android' && os !== 'ios'
})
</script>
