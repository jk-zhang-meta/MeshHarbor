<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <!-- Calm right-hand sheet holding per-device policy, security (incl. 2FA),
       mesh/network controls, and ownership — kept out of the table row and
       overflow menu so day-to-day scanning stays quiet. The parent owns all
       modal dialogs and write requests. -->
  <v-navigation-drawer
    :model-value="modelValue"
    location="right"
    :width="440"
    temporary
    class="device-settings-drawer"
    data-testid="device-settings-drawer"
    @update:model-value="emit('update:modelValue', $event)"
  >
    <div v-if="agent" class="d-flex flex-column h-100">
      <!-- Header -->
      <div class="drawer-header d-flex align-start ga-3 px-5 py-4">
        <div class="min-w-0 flex-grow-1">
          <div class="text-subtitle-1 font-weight-semibold text-truncate" data-testid="drawer-device-title">
            {{ deviceDisplayName }}
          </div>
          <div
            v-if="showCanonicalName"
            class="text-caption text-medium-emphasis mh-mono text-truncate"
            data-testid="drawer-device-canonical"
          >
            {{ agent.name }}
          </div>
          <div class="d-flex align-center flex-wrap ga-2 mt-2">
            <v-chip
              size="x-small"
              variant="tonal"
              :prepend-icon="osIcon(agent.os)"
              class="mh-mono"
              data-testid="drawer-os-version-chip"
            >
              {{ osVersionLabel }}
            </v-chip>
            <span
              v-if="presenceState"
              class="mh-presence text-caption"
              :class="`mh-presence--${presenceState}`"
            >
              <span class="mh-presence__dot" aria-hidden="true" />
              {{ t(`mh.dev.presence.${presenceState}`) }}
            </span>
          </div>
        </div>
        <v-btn
          icon="mdi-close"
          size="small"
          variant="text"
          :aria-label="t('common.close')"
          data-testid="device-settings-close"
          @click="emit('update:modelValue', false)"
        />
      </div>

      <!-- Scrollable content: 3 calm sections -->
      <div class="drawer-body flex-grow-1 overflow-y-auto px-5 py-4">
        <!-- 1. Access & Security -->
        <section data-testid="drawer-section-access">
          <div class="drawer-section-title mb-3">
            {{ t('mh.devDrawer.sec.accessSecurity') }}
          </div>

          <div class="mb-5" data-testid="drawer-access-policy">
            <DeviceAccessPolicyFields
              :agent="agent"
              :busy="consentBusy"
              :owned-by-me="ownedByMe"
              variant="outlined"
              @consent="(m: ConsentMode) => emit('consent', m)"
              @prompt-owner="(v: boolean) => emit('prompt-owner', v)"
              @input-mode="(m: 'free' | 'exclusive') => emit('input-mode', m)"
              @idle-minutes="(m: number) => emit('idle-minutes', m)"
              @lock-on-end="(l: LockOnEnd) => emit('lock-on-end', l)"
              @rc-overlay="(v: boolean) => emit('rc-overlay', v)"
            />
          </div>

          <div class="drawer-action-list">
            <!-- FR-129 — Two-Factor Authentication (2FA) -->
            <div class="drawer-action-row" data-testid="drawer-two-factor">
              <v-icon
                icon="mdi-two-factor-authentication"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="d-flex align-center flex-wrap ga-2">
                  <span class="text-body-2 font-weight-medium">{{ t('mh.devMenu.twoFactor') }}</span>
                  <v-chip
                    v-if="twoFactorIsOn"
                    size="x-small"
                    color="success"
                    variant="tonal"
                    prepend-icon="mdi-shield-check-outline"
                    data-testid="drawer-2fa-status"
                  >
                    {{ t('mh.devMenu.twoFactorOn') }}
                  </v-chip>
                  <v-chip
                    v-else-if="twoFactorReachable"
                    size="x-small"
                    variant="tonal"
                    data-testid="drawer-2fa-status"
                  >
                    {{ t('mh.devDrawer.twoFactorOff') }}
                  </v-chip>
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{ twoFactorReachable ? t('mh.devDrawer.twoFactorDesc') : t('mh.devMenu.twoFactorTooOld') }}
                </div>
              </div>
              <v-btn
                size="small"
                :variant="twoFactorIsOn ? 'outlined' : 'tonal'"
                :color="twoFactorIsOn ? undefined : 'primary'"
                :disabled="!twoFactorReachable"
                data-testid="drawer-two-factor-btn"
                @click="emit('two-factor')"
              >
                {{ t('mh.devDrawer.manage') }}
              </v-btn>
            </div>

            <!-- SSH Policy (FR-69 P9: gated on network module) -->
            <div v-if="networkMounted" class="drawer-action-row" data-testid="drawer-ssh-policy">
              <v-icon
                icon="mdi-console-network-outline"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="d-flex align-center flex-wrap ga-2">
                  <span class="text-body-2 font-weight-medium">{{ t('mh.devMenu.sshPolicy') }}</span>
                  <v-chip
                    size="x-small"
                    :color="sshPolicyIsOn ? 'success' : undefined"
                    variant="tonal"
                    data-testid="drawer-ssh-policy-status"
                  >
                    {{ sshPolicyIsOn ? t('mh.devDrawer.policyOn') : t('mh.devDrawer.policyOff') }}
                  </v-chip>
                </div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.sshPolicyDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                data-testid="drawer-ssh-policy-btn"
                @click="emit('ssh-policy')"
              >
                {{ t('mh.devDrawer.configure') }}
              </v-btn>
            </div>

            <!-- Remote Exec Policy -->
            <div class="drawer-action-row" data-testid="drawer-exec-policy">
              <v-icon
                icon="mdi-shield-key-outline"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="d-flex align-center flex-wrap ga-2">
                  <span class="text-body-2 font-weight-medium">{{ t('mh.devMenu.execPolicy') }}</span>
                  <v-chip
                    size="x-small"
                    :color="execPolicyIsOn ? 'success' : undefined"
                    variant="tonal"
                    data-testid="drawer-exec-policy-status"
                  >
                    {{ execPolicyIsOn ? t('mh.devDrawer.policyOn') : t('mh.devDrawer.policyOff') }}
                  </v-chip>
                </div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.execPolicyDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                data-testid="drawer-exec-policy-btn"
                @click="emit('exec-policy')"
              >
                {{ t('mh.devDrawer.configure') }}
              </v-btn>
            </div>
          </div>
        </section>

        <v-divider class="my-5" />

        <!-- 2. Network & Mesh -->
        <section data-testid="drawer-section-network">
          <div class="drawer-section-title mb-3">
            {{ t('mh.devDrawer.sec.networkMesh') }}
          </div>

          <div class="drawer-action-list">
            <!-- Network Zone (FR-124: changing zone requires MANAGE_AGENTS, never mere ownership) -->
            <div v-if="networkMounted" class="drawer-action-row" data-testid="drawer-network-zone">
              <v-icon
                icon="mdi-map-marker-path"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devDrawer.networkZone') }}</div>
                <div class="mt-1">
                  <v-chip
                    v-if="zone?.hasZone"
                    size="x-small"
                    :color="zoneChipColor(zone)"
                    variant="tonal"
                    :prepend-icon="zoneChipIcon(zone)"
                    data-testid="drawer-zone-chip"
                  >
                    {{ formatZoneChipLabel(zone, t) }}
                  </v-chip>
                  <span v-else class="text-caption text-medium-emphasis">
                    {{ t('mh.devDrawer.zoneUnassigned') }}
                  </span>
                </div>
              </div>
              <v-btn
                v-if="effectiveCanAssignZone"
                size="small"
                variant="outlined"
                data-testid="drawer-zone-assignment-btn"
                @click="emit('zone-assignment')"
              >
                {{ t('mh.devDrawer.change') }}
              </v-btn>
            </div>

            <!-- Peer Relay Policy (Admin-only, fail-closed) -->
            <div
              v-if="networkMounted && isAdmin === true"
              class="drawer-action-row"
              data-testid="drawer-peer-relay"
            >
              <v-icon
                icon="mdi-swap-horizontal-circle-outline"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="d-flex align-center flex-wrap ga-2">
                  <span class="text-body-2 font-weight-medium">{{ t('mh.devMenu.peerRelayPolicy') }}</span>
                  <v-chip
                    v-if="relayEntry"
                    size="x-small"
                    color="info"
                    variant="tonal"
                  >
                    {{ relayEntry.serving ? t('mh.dev.relayServingBadge') : t('mh.dev.relayBadge') }}
                  </v-chip>
                </div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.peerRelayDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                data-testid="drawer-peer-relay-policy-btn"
                @click="emit('peer-relay-policy')"
              >
                {{ t('mh.devDrawer.configure') }}
              </v-btn>
            </div>

            <!-- Tunnel Mesh Routes (opens existing subnet-router dialog) -->
            <div class="drawer-action-row" data-testid="drawer-routes">
              <v-icon
                icon="mdi-ip-network-outline"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devMenu.routes') }}</div>
                <div class="text-caption text-medium-emphasis">
                  {{
                    agent.routes?.length
                      ? t('mh.devDrawer.routesCount', { n: agent.routes.length }, agent.routes.length)
                      : t('mh.devDrawer.noRoutes')
                  }}
                </div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                data-testid="drawer-routes-btn"
                @click="emit('routes')"
              >
                {{ t('mh.devDrawer.configure') }}
              </v-btn>
            </div>

            <!-- Overlay Subnet Routes & Exit Node -->
            <div v-if="networkMounted && node" class="drawer-action-row" data-testid="drawer-overlay-routes">
              <v-icon
                icon="mdi-lan-connect"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devDrawer.subnetRoutesExit') }}</div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.overlayRoutesDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                :to="{ path: `/tenant/${tenantId}/network/subnet-routes`, query: { node: node.id } }"
                data-testid="drawer-overlay-routes-btn"
              >
                {{ t('mh.devDrawer.open') }}
              </v-btn>
            </div>

            <!-- Overlay ACL -->
            <div v-if="networkMounted" class="drawer-action-row" data-testid="drawer-overlay-acl">
              <v-icon
                icon="mdi-shield-lock-outline"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devMenu.overlayAcl') }}</div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.overlayAclDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="text"
                :to="{ path: `/tenant/${tenantId}/network/acl`, query: { tab: 'overlay' } }"
                data-testid="drawer-overlay-acl-btn"
              >
                {{ t('mh.devDrawer.open') }}
              </v-btn>
            </div>

            <!-- Rotate Overlay Key (FR-69 P9: network module) -->
            <div v-if="networkMounted" class="drawer-action-row" data-testid="drawer-rotate-key">
              <v-icon
                icon="mdi-key-change"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devMenu.rotateKey') }}</div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.rotateKeyDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                :loading="rotateKeyBusy"
                :disabled="rotateKeyBusy"
                data-testid="drawer-rotate-key-btn"
                @click="emit('rotate-key')"
              >
                {{ t('mh.devDrawer.rotate') }}
              </v-btn>
            </div>

            <!-- Evict from Mesh (only when overlay node exists) -->
            <div v-if="node" class="drawer-action-row" data-testid="drawer-evict">
              <v-icon
                icon="mdi-lan-disconnect"
                size="20"
                color="error"
                class="drawer-row-icon"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">
                  {{ node.will_rejoin ? t('mh.devMenu.evict') : t('mh.devMenu.removeMesh') }}
                </div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.evictDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                color="error"
                data-testid="drawer-evict-btn"
                @click="emit('evict')"
              >
                {{ node.will_rejoin ? t('mh.devDrawer.evictAction') : t('mh.devDrawer.removeAction') }}
              </v-btn>
            </div>
          </div>
        </section>

        <v-divider class="my-5" />

        <!-- 3. System & Ownership -->
        <section data-testid="drawer-section-system">
          <div class="drawer-section-title mb-3">
            {{ t('mh.devDrawer.sec.systemOwnership') }}
          </div>

          <div class="drawer-action-list">
            <!-- Remote Agent Config -->
            <div class="drawer-action-row" data-testid="drawer-remote-config">
              <v-icon
                icon="mdi-cog-transfer-outline"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devMenu.remoteConfig') }}</div>
                <div class="text-caption text-medium-emphasis">{{ t('mh.devDrawer.remoteConfigDesc') }}</div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                data-testid="drawer-remote-config-btn"
                @click="emit('remote-config')"
              >
                {{ t('mh.devDrawer.configure') }}
              </v-btn>
            </div>

            <!-- Reassign Owner (MANAGE_AGENTS) -->
            <div v-if="canManageAgents !== false" class="drawer-action-row" data-testid="drawer-reassign">
              <v-icon
                icon="mdi-account-switch"
                size="20"
                class="drawer-row-icon text-medium-emphasis"
              />
              <div class="min-w-0 flex-grow-1">
                <div class="text-body-2 font-weight-medium">{{ t('mh.devMenu.reassign') }}</div>
                <div class="text-caption text-medium-emphasis">
                  {{ ownerName ? `${t('mh.devDrawer.ownerLabel')}: ${ownerName}` : t('mh.devDrawer.reassignDesc') }}
                </div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                data-testid="drawer-reassign-btn"
                @click="emit('reassign')"
              >
                {{ t('mh.devDrawer.change') }}
              </v-btn>
            </div>
          </div>
        </section>
      </div>
    </div>
  </v-navigation-drawer>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import type { Agent, ConsentMode, LockOnEnd } from '@/stores/agents'
import type { DeviceRow } from '@/stores/devices'
import type { OverlayNode } from '@/stores/overlayRoutes'
import type { RelayDeviceView } from '@/stores/peerRelays'
import {
  formatZoneChipLabel,
  zoneChipColor,
  zoneChipIcon,
  type FormattedDeviceZone,
} from '@/utils/deviceLocation'
import { supportsTwoFactor, twoFactorOn } from '@/utils/twoFactor'
import { formatDisplayVersion } from '@/utils/format'
import DeviceAccessPolicyFields from './DeviceAccessPolicyFields.vue'

const props = withDefaults(
  defineProps<{
    modelValue: boolean
    tenantId: string
    agent: Agent | null
    row?: DeviceRow | null
    node?: OverlayNode
    zone?: FormattedDeviceZone | null
    relayEntry?: RelayDeviceView
    ownerName?: string
    /** FR-69 P9 — network-module actions stay hidden when the server does not mount `network`. */
    networkMounted?: boolean
    /** Caller holds MANAGE_AGENTS. */
    canManageAgents?: boolean
    /** Caller may assign a zone to this device (`MANAGE_AGENTS`; FR-124: never mere ownership). */
    canAssignZone?: boolean
    /** Caller holds ADMINISTRATOR / org owner (fail-closed: only admins see Relay policy). */
    isAdmin?: boolean
    consentBusy?: boolean
    ownedByMe?: boolean
    rotateKeyBusy?: boolean
  }>(),
  {
    row: null,
    zone: null,
    networkMounted: false,
    canManageAgents: true,
    canAssignZone: undefined,
    isAdmin: false,
    consentBusy: false,
    ownedByMe: false,
    rotateKeyBusy: false,
  },
)

const emit = defineEmits<{
  'update:modelValue': [open: boolean]
  consent: [mode: ConsentMode]
  'prompt-owner': [on: boolean]
  'input-mode': [mode: 'free' | 'exclusive']
  'idle-minutes': [minutes: number]
  'lock-on-end': [lock: LockOnEnd]
  'rc-overlay': [on: boolean]
  'two-factor': []
  'ssh-policy': []
  'exec-policy': []
  'zone-assignment': []
  'peer-relay-policy': []
  routes: []
  'rotate-key': []
  evict: []
  'remote-config': []
  reassign: []
}>()

const { t } = useI18n()

const effectiveCanAssignZone = computed(
  () => props.canAssignZone ?? (props.canManageAgents !== false),
)

const deviceDisplayName = computed(
  () => props.agent?.display_name || props.row?.display_name || props.agent?.name || '',
)

const showCanonicalName = computed(
  () => Boolean(props.agent?.name && deviceDisplayName.value !== props.agent.name),
)

const presenceState = computed(() => props.row?.presence ?? props.agent?.presence ?? null)

const versionText = computed(() => props.agent?.agent_version || props.row?.version || '')

const osVersionLabel = computed(() => {
  const os = osName(props.agent?.os ?? props.row?.os ?? '')
  return versionText.value ? `${os} · v${formatDisplayVersion(versionText.value)}` : os
})

const twoFactorIsOn = computed(() => twoFactorOn(props.agent?.capabilities))
const twoFactorReachable = computed(
  () => twoFactorIsOn.value || supportsTwoFactor(props.agent?.capabilities),
)
const sshPolicyIsOn = computed(() => props.agent?.ssh_policy?.mode === 'on')
const execPolicyIsOn = computed(() => props.agent?.exec_policy?.mode === 'on')

function osIcon(os: string): string {
  switch (os?.toLowerCase?.()) {
    case 'linux': return 'mdi-linux'
    case 'macos': return 'mdi-apple'
    case 'windows': return 'mdi-microsoft-windows'
    case 'android': return 'mdi-android'
    case 'ios': return 'mdi-apple-ios'
    default: return 'mdi-desktop-classic'
  }
}

function osName(os: string): string {
  const names: Record<string, string> = {
    linux: 'Linux',
    macos: 'macOS',
    windows: 'Windows',
    android: 'Android',
    ios: 'iOS',
  }
  return names[os?.toLowerCase?.()] ?? os
}
</script>

<style scoped>
.device-settings-drawer {
  max-width: 100vw !important;
}
.drawer-header {
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-border-color), var(--v-border-opacity)));
}
.drawer-section-title {
  font-size: 0.75rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  letter-spacing: 0.02em;
}
.drawer-action-list {
  display: flex;
  flex-direction: column;
  gap: 14px;
}
.drawer-action-row {
  display: flex;
  align-items: center;
  gap: 12px;
}
.drawer-row-icon {
  flex-shrink: 0;
}
</style>
