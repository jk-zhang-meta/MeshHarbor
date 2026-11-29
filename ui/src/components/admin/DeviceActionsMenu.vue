<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <!-- ONE action menu for a device row, used by the desktop grid and the phone
       card alike. Keeps only high-frequency primary actions; deeper policy,
       2FA, mesh/network, and ownership settings live in DeviceSettingsDrawer. -->
  <v-menu v-if="row.kind === 'agent' && agent">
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
        :title="agent.gpu_server ? t('mh.devMenu.unmarkGpuServer') : t('mh.devMenu.markGpuServer')"
        data-testid="menu-gpu-server"
        @click="emit('action', 'toggle-gpu-server')"
      />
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
  | 'logs'
  | 'crashes'
  | 'update'
  | 'toggle-gpu-server'
  | 'delete'
  | 'evict'
  | 'delete-tunnel'

const props = withDefaults(
  defineProps<{
    row: DeviceRow
    /** The full agent, for an agent row — no agent, no menu (its actions all
     *  need one). */
    agent?: Agent
    /** The tunnel client, for a tunnel row — its delete needs the record. */
    client?: TunnelClient
    /** The tunnel client's overlay node, when it holds an address. */
    node?: OverlayNode
    /** Caller holds MANAGE_AGENTS (AgentsSection passes `mayManageAgents`). */
    canManageAgents?: boolean
    updateBusy?: boolean
    /** Why "Update now" will not take, when it will not (FR-67 P7). */
    updateBlocked?: string
  }>(),
  {
    canManageAgents: true,
  },
)

const emit = defineEmits<{ action: [action: DeviceAction] }>()
const { t } = useI18n()

const label = computed(() => props.row.display_name || props.row.name)
</script>
