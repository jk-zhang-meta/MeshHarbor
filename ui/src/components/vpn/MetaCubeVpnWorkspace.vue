<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="mcw-shell" data-testid="metacube-vpn-workspace">
    <!-- Top Header & Live Status Strip -->
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
      <div class="d-flex align-center flex-wrap ga-2">
        <v-icon color="primary">mdi-shield-lock-outline</v-icon>
        <h2 class="text-h6 mb-0">
          {{ title || (mode === 'remote' ? t('mh.vpn.devicePanel.title') : t('mh.vpn.title')) }}
        </h2>
        <v-chip
          size="x-small"
          variant="tonal"
          :color="snapshot.running ? 'success' : 'default'"
          data-testid="mcw-running-chip"
        >
          {{ snapshot.running ? snapshot.gateway_mode.toUpperCase() : t('mh.vpn.status.stopped') }}
        </v-chip>
        <v-chip v-if="snapshot.core_version" size="x-small" variant="outlined" class="mh-mono">
          {{ snapshot.core_engine }} {{ snapshot.core_version }}
        </v-chip>
        <v-chip
          v-if="snapshot.exit_ip || snapshot.exit_region"
          size="x-small"
          variant="tonal"
          color="primary"
          class="mh-mono"
          data-testid="mcw-exit-chip"
        >
          {{ [snapshot.exit_region, snapshot.exit_ip].filter(Boolean).join(' · ') }}
        </v-chip>
      </div>
      <div class="d-flex align-center ga-2">
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="mcw-refresh-btn"
          @click="refreshAll()"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>
    </div>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- Tabs (unsupported remote operations are cleanly hidden in remote mode) -->
    <v-tabs v-model="tab" color="primary" density="compact" class="mb-3" data-testid="mcw-tabs">
      <v-tab value="overview" prepend-icon="mdi-view-dashboard-outline">{{ t('mh.vpn.tabs.home') }}</v-tab>
      <v-tab value="proxies" prepend-icon="mdi-earth">{{ t('mh.vpn.tabs.proxies') }}</v-tab>
      <v-tab
        v-if="capabilities.canManageProfiles"
        value="profiles"
        prepend-icon="mdi-rss-box"
        data-testid="mcw-tab-profiles"
      >
        {{ t('mh.vpn.subs.title') }}
      </v-tab>
      <v-tab
        v-if="capabilities.canViewConnections"
        value="connections"
        prepend-icon="mdi-lan-connect"
        data-testid="mcw-tab-connections"
      >
        {{ t('mh.vpn.tabs.connections') }}
      </v-tab>
      <v-tab
        v-if="capabilities.canViewLogs"
        value="logs"
        prepend-icon="mdi-text-box-outline"
        data-testid="mcw-tab-logs"
      >
        {{ t('mh.vpn.logs.title') }}
      </v-tab>
      <v-tab
        v-if="capabilities.canAppRules"
        value="app-rules"
        prepend-icon="mdi-application-cog-outline"
        data-testid="mcw-tab-app-rules"
      >
        {{ t('mh.vpn.appRules.tab') }}
      </v-tab>
      <v-tab
        v-if="capabilities.canGameBoost"
        value="game-boost"
        prepend-icon="mdi-gamepad-variant-outline"
        data-testid="mcw-tab-game-boost"
      >
        {{ t('mh.vpn.gameBoost.tab') }}
      </v-tab>
      <v-tab
        v-if="capabilities.canRouterLan"
        value="router-lan"
        prepend-icon="mdi-router-network"
        data-testid="mcw-tab-router-lan"
      >
        {{ t('mh.vpn.routerLan.tab') }}
      </v-tab>
      <v-tab value="maintenance" prepend-icon="mdi-wrench-outline" data-testid="mcw-tab-maintenance">
        {{ t('mh.vpn.maintenance.tab') }}
      </v-tab>
    </v-tabs>

    <!-- Tab 1: Overview -->
    <div v-if="tab === 'overview'" class="d-flex flex-column ga-3" data-testid="mcw-panel-overview">
      <v-row dense>
        <v-col cols="12" md="6">
          <v-card variant="outlined" class="pa-3">
            <div class="d-flex align-center justify-space-between mb-2">
              <span class="text-subtitle-2 font-weight-semibold">{{ t('mh.vpn.device.gatewayModeTitle') }}</span>
              <v-btn-toggle
                :model-value="snapshot.route_mode"
                mandatory
                density="compact"
                variant="outlined"
                divided
                @update:model-value="(v) => v && onRouteMode(String(v) as 'rule' | 'global' | 'direct')"
              >
                <v-btn value="rule" size="x-small">{{ t('mh.vpn.routeMode.rule') }}</v-btn>
                <v-btn value="global" size="x-small">{{ t('mh.vpn.routeMode.global') }}</v-btn>
                <v-btn value="direct" size="x-small">{{ t('mh.vpn.routeMode.direct') }}</v-btn>
              </v-btn-toggle>
            </div>
            <div class="d-flex align-center flex-wrap ga-3 mt-3">
              <v-switch
                :model-value="snapshot.system_proxy"
                color="primary"
                density="compact"
                hide-details
                :label="t('mh.vpn.device.modeProxy')"
                data-testid="mcw-sysproxy-switch"
                @update:model-value="(v) => onToggleSystemProxy(Boolean(v))"
              />
              <v-switch
                :model-value="snapshot.tun_enabled"
                color="primary"
                density="compact"
                hide-details
                :label="t('mh.vpn.device.modeTun')"
                data-testid="mcw-tun-switch"
                @update:model-value="(v) => onToggleTunMode(Boolean(v))"
              />
              <v-btn
                v-if="snapshot.running"
                size="x-small"
                color="error"
                variant="tonal"
                prepend-icon="mdi-power"
                class="ml-auto"
                data-testid="mcw-stop-vpn-btn"
                @click="onStopVpn"
              >
                {{ t('mh.vpn.actions.stopVpn') }}
              </v-btn>
            </div>
          </v-card>
        </v-col>
        <v-col cols="12" md="6">
          <TrafficSparkCanvas
            :up-bps="snapshot.up_bps"
            :down-bps="snapshot.down_bps"
            :upload-total="snapshot.upload_total"
            :download-total="snapshot.download_total"
          />
        </v-col>
      </v-row>
    </div>

    <!-- Tab 2: Virtualized Proxies (1,000+ nodes @ <= 50ms Expand-All) -->
    <div v-else-if="tab === 'proxies'" data-testid="mcw-panel-proxies">
      <ProxyVirtualGrid
        :groups="snapshot.groups"
        :nodes="snapshot.nodes"
        :probing-group="probingGroup"
        :allow-probe="capabilities.canProbe"
        @select-node="onSelectNode"
        @probe-group="onProbeGroup"
      />
    </div>

    <!-- Tab 3: Profiles & YAML Override Editor (Local Mode Only) -->
    <div
      v-else-if="tab === 'profiles' && capabilities.canManageProfiles"
      class="d-flex flex-column ga-3"
      data-testid="mcw-panel-profiles"
    >
      <v-card variant="outlined" class="pa-3">
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
          <span class="text-subtitle-2 font-weight-semibold">{{ t('mh.vpn.subs.title') }}</span>
          <v-btn size="x-small" variant="outlined" prepend-icon="mdi-sync" @click="syncSub()">
            {{ t('mh.vpn.subs.syncNow') }}
          </v-btn>
        </div>
        <div class="d-flex flex-wrap ga-2 mb-3">
          <v-chip
            v-for="sub in snapshot.subscriptions"
            :key="sub.id"
            size="small"
            :color="snapshot.active_subscription_id === sub.id ? 'primary' : undefined"
            :variant="snapshot.active_subscription_id === sub.id ? 'flat' : 'outlined'"
            :data-testid="`mcw-profile-chip-${sub.id}`"
            @click="selectSub(sub.id)"
          >
            {{ sub.name }}
            <span v-if="sub.node_count" class="ml-1 mh-tabular">({{ sub.node_count }})</span>
          </v-chip>
        </div>

        <v-alert
          v-if="pendingProfileSwitchId"
          type="warning"
          variant="tonal"
          density="compact"
          class="mb-3"
          data-testid="mcw-yaml-dirty-prompt"
        >
          <div class="d-flex align-center justify-space-between flex-wrap ga-2">
            <span>
              {{ t('mh.vpn.profiles.unsavedDraftPrompt', { profile: yamlProfileId }) }}
            </span>
            <div class="d-flex ga-2">
              <v-btn
                size="x-small"
                color="primary"
                variant="flat"
                data-testid="mcw-yaml-save-and-switch"
                @click="resolveDirtySwitch('save')"
              >
                {{ t('mh.vpn.profiles.saveAndSwitch') }}
              </v-btn>
              <v-btn
                size="x-small"
                color="error"
                variant="tonal"
                data-testid="mcw-yaml-discard-and-switch"
                @click="resolveDirtySwitch('discard')"
              >
                {{ t('mh.vpn.profiles.discardAndSwitch') }}
              </v-btn>
              <v-btn
                size="x-small"
                variant="text"
                data-testid="mcw-yaml-cancel-switch"
                @click="pendingProfileSwitchId = null"
              >
                {{ t('common.cancel') }}
              </v-btn>
            </div>
          </div>
        </v-alert>

        <v-row dense class="mb-2">
          <v-col cols="12" sm="4">
            <v-text-field
              v-model="newSubName"
              density="compact"
              variant="outlined"
              hide-details
              :label="t('mh.vpn.subs.profileName')"
            />
          </v-col>
          <v-col cols="12" sm="6">
            <v-text-field
              v-model="newSubUrl"
              density="compact"
              variant="outlined"
              hide-details
              class="mh-mono"
              :label="t('mh.vpn.subs.profileUrl')"
              placeholder="https://..."
            />
          </v-col>
          <v-col cols="12" sm="2" class="d-flex align-center">
            <v-btn
              block
              size="small"
              color="primary"
              variant="tonal"
              :disabled="!newSubName.trim() || !newSubUrl.trim()"
              @click="importSub"
            >
              {{ t('mh.vpn.subs.importBtn') }}
            </v-btn>
          </v-col>
        </v-row>
      </v-card>

      <v-card variant="outlined" class="pa-3">
        <div class="d-flex align-center justify-space-between mb-2">
          <div class="d-flex align-center ga-2">
            <span class="text-subtitle-2 font-weight-semibold">{{ t('mh.vpn.profiles.yamlOverrideTitle') }}</span>
            <v-chip v-if="yamlProfileId" size="x-small" variant="tonal" class="mh-mono" data-testid="mcw-yaml-profile-badge">
              {{ yamlProfileId }}
            </v-chip>
          </div>
          <v-btn
            size="x-small"
            color="primary"
            variant="flat"
            :loading="yamlLoading || yamlSaving"
            :disabled="!yamlDirty || !yamlProfileId || yamlLoading || profileSwitching"
            data-testid="mcw-yaml-save-btn"
            @click="saveYamlOverride"
          >
            {{ t('common.save') }}
          </v-btn>
        </div>
        <v-textarea
          v-model="yamlOverride"
          rows="7"
          density="compact"
          variant="outlined"
          hide-details
          class="mh-mono"
          :loading="yamlLoading || profileSwitching"
          :disabled="yamlLoading || profileSwitching"
          :placeholder="'# Clash YAML override (daemon protects external-controller / secret / tun)'"
          data-testid="mcw-yaml-editor"
          @update:model-value="onYamlEdited"
        />
      </v-card>
    </div>

    <!-- Tab 4: Virtualized Connections (Local Mode Only) -->
    <div v-else-if="tab === 'connections' && capabilities.canViewConnections" data-testid="mcw-panel-connections">
      <ConnectionsVirtualTable
        :connections="connections"
        @close-one="closeConn"
        @close-all="closeAllConns"
      />
    </div>

    <!-- Tab 5: Bounded Logs (Local Mode Only) -->
    <div v-else-if="tab === 'logs' && capabilities.canViewLogs" data-testid="mcw-panel-logs">
      <LogsRingViewer :logs="logs" @clear="clearLogs" />
    </div>

    <!-- Tab 6: Process Split Tunneling (M12) -->
    <div v-else-if="tab === 'app-rules' && capabilities.canAppRules" data-testid="mcw-panel-app-rules">
      <VpnAppRulesTab
        :group-names="snapshot.groups.map((g) => g.name)"
        :exit-ip="snapshot.exit_ip"
        :exit-region="snapshot.exit_region"
        :load-rules="appRulesLoader"
        :save-rules="appRulesSaver"
      />
    </div>

    <!-- Tab 7: Game Accelerator (Desktop-only / SuperAdmin remote M12) -->
    <div v-else-if="tab === 'game-boost' && capabilities.canGameBoost" data-testid="mcw-panel-game-boost">
      <VpnGameBoostTab
        :device-scope-key="gameBoostDeviceScopeKey"
        :is-remote="isRemote"
        :proxy-nodes="Object.keys(snapshot.nodes)"
        :load-game-boost="gameBoostLoader"
        :save-game-boost="gameBoostSaver"
        :probe-game-boost="gameBoostProber"
      />
    </div>

    <!-- Tab 7b: Router LAN Per-MAC Policy & Read-Only ShellCrash Preview (M4) -->
    <div v-else-if="tab === 'router-lan' && capabilities.canRouterLan" data-testid="mcw-panel-router-lan">
      <VpnRouterLanTab />
    </div>

    <!-- Tab 8: Maintenance -->
    <div v-else data-testid="mcw-panel-maintenance">
      <v-card variant="outlined" class="pa-4">
        <div class="d-flex flex-wrap ga-2">
          <v-btn
            size="small"
            variant="tonal"
            prepend-icon="mdi-cached"
            data-testid="mcw-maint-flush-fake-ip"
            @click="runMaint('flush_fake_ip')"
          >
            {{ t('mh.vpn.maintenance.flushFakeIp') }}
          </v-btn>
          <v-btn
            size="small"
            variant="tonal"
            prepend-icon="mdi-database-refresh-outline"
            data-testid="mcw-maint-update-geodata"
            @click="runMaint('update_geodata')"
          >
            {{ t('mh.vpn.maintenance.updateGeoData') }}
          </v-btn>
          <v-btn
            size="small"
            variant="tonal"
            prepend-icon="mdi-sync"
            data-testid="mcw-maint-sync-core"
            @click="runMaint('sync_core')"
          >
            {{ t('mh.vpn.maintenance.syncCore') }}
          </v-btn>
          <v-btn
            v-if="capabilities.canRestartCore"
            size="small"
            variant="tonal"
            color="warning"
            prepend-icon="mdi-restart"
            data-testid="mcw-maint-restart-core"
            @click="runMaint('restart_core')"
          >
            {{ t('mh.vpn.maintenance.restartCore') }}
          </v-btn>
        </div>
      </v-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onUnmounted, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  DEFAULT_GAME_BOOST_PRESETS,
  getPlatformAdapter,
  isSuperAdminBuildEnabled,
  type DeviceVpnCommandResponse,
  type DeviceVpnOperation,
  type LocalVpnConnectionRow,
  type LocalVpnLogRow,
  type LocalVpnSnapshot,
  type VpnAppRule,
  type VpnAppRulesResponse,
  type VpnGameBoostConfig,
} from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { usePlatformStore } from '@/stores/platform'
import ProxyVirtualGrid from './ProxyVirtualGrid.vue'
import TrafficSparkCanvas from './TrafficSparkCanvas.vue'
import ConnectionsVirtualTable from './ConnectionsVirtualTable.vue'
import LogsRingViewer from './LogsRingViewer.vue'
import VpnAppRulesTab from './VpnAppRulesTab.vue'
import VpnGameBoostTab from './VpnGameBoostTab.vue'
import VpnRouterLanTab from './VpnRouterLanTab.vue'

const props = withDefaults(
  defineProps<{
    mode?: 'local' | 'remote'
    tenantId?: string
    agentId?: string
    title?: string
    isRouter?: boolean
  }>(),
  {
    mode: 'local',
    tenantId: '',
    agentId: '',
    title: '',
    isRouter: false,
  },
)

const { t } = useI18n()
const auth = useAuthStore()
const platformStore = usePlatformStore()

const isRemote = computed(() => props.mode === 'remote')

const capabilities = computed(() =>
  isRemote.value
    ? {
        canProbe: false,
        canManageProfiles: false,
        canViewConnections: false,
        canViewLogs: false,
        canAppRules: true,
        canGameBoost: isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace,
        canRouterLan: false,
        canRestartCore: false,
      }
    : {
        canProbe: true,
        canManageProfiles: true,
        canViewConnections: true,
        canViewLogs: true,
        canAppRules: true,
        canGameBoost: getPlatformAdapter().runtime === 'desktop',
        canRouterLan: Boolean(props.isRouter || snapshot.value.gateway_mode === 'router_mix'),
        canRestartCore: true,
      },
)

const tab = ref('overview')
const loading = ref(false)
const error = ref('')
const notice = ref('')
const probingGroup = ref<string | null>(null)

function emptySnapshot(): LocalVpnSnapshot {
  return {
    running: false,
    gateway_mode: 'off',
    route_mode: 'rule',
    system_proxy: false,
    tun_enabled: false,
    core_engine: 'mihomo',
    core_version: '',
    core_installed: false,
    up_bps: 0,
    down_bps: 0,
    upload_total: 0,
    download_total: 0,
    exit_ip: null,
    exit_region: null,
    revision: 0,
    revision_epoch: 0,
    device_vpn_revision: null,
    groups: [],
    nodes: {},
    subscriptions: [],
    active_subscription_id: 'auto',
  }
}

const snapshot = shallowRef<LocalVpnSnapshot>(emptySnapshot())

const connections = shallowRef<LocalVpnConnectionRow[]>([])
const logs = shallowRef<LocalVpnLogRow[]>([])
const newSubName = ref('')
const newSubUrl = ref('')

// R3-P1-09: Maintain remote DeviceVPNService revision + epoch SEPARATELY from
// Mihomo gateway `applied_rev` so subsequent gateway refreshes never overwrite them!
const deviceCommandRevision = ref<number | null>(null)
const deviceCommandEpoch = ref<number | null>(null)
const deviceCommandAuthoritative = ref(false)

// YAML override editor state strictly bound to `yamlProfileId`
const yamlProfileId = ref('')
const yamlBaseline = ref('')
const yamlOverride = ref('')
const yamlDirty = ref(false)
const yamlLoading = ref(false)
const yamlSaving = ref(false)
const profileSwitching = ref(false)
const pendingProfileSwitchId = ref<string | null>(null)
class StaleDeviceScopeError extends Error {
  readonly staleScope = true
  constructor() {
    super('Remote device scope changed')
  }
}

let yamlLoadSeq = 0
let yamlEditRev = 0
let yamlSavePromise: Promise<boolean> | null = null
let refreshSeq = 0
let subsSeq = 0
let connectionsSeq = 0
let logsSeq = 0
let releaseYamlLease: (() => void) | null = null
// Monotonic device-scope fence so same-mode device switches (device A -> device B) immediately
// discard A's snapshot, fence in-flight commands/refreshes, and make remote loaders await B (`P1-15`).
let deviceScopeGen = 0
let activeScopeKey = ''
let snapshotLoadedScopeGen = -1
let inFlightRefresh: { scopeGen: number; reqSeq: number; promise: Promise<boolean> } | null = null
let lastRefreshedRemoteRaw: { scopeGen: number; snapshot: LocalVpnSnapshot } | null = null

function createEmptyRemoteGameBoostConfig(): VpnGameBoostConfig {
  return {
    enabled: false,
    standalone_without_vpn: true,
    active_preset_id: 'cs2',
    region: 'auto',
    exit_region: 'auto',
    target_proxy: null,
    entry_mode: 'auto',
    primary_entry_id: null,
    backup_entry_id: null,
    dual_path_enabled: true,
    exit_node_id: null,
    pin_during_match: true,
    fec_policy: 'adaptive',
    rs_k: 4,
    rs_r: 2,
    xor_k: 4,
    stagger_ms: 4,
    udp_passthrough: true,
    bypass_fake_ip: true,
    fec_mode: { mode: 'off' },
    custom_processes: [],
    custom_cidrs: [],
    presets: [...DEFAULT_GAME_BOOST_PRESETS],
    engine_mode: 'unavailable',
    telemetry: null,
  }
}

function resetScopeForKey(nextScopeKey: string, modeChanged: boolean) {
  deviceScopeGen += 1
  activeScopeKey = nextScopeKey
  snapshotLoadedScopeGen = -1
  inFlightRefresh = null
  lastRefreshedRemoteRaw = null
  refreshSeq += 1
  snapshot.value = emptySnapshot()
  deviceCommandRevision.value = null
  deviceCommandEpoch.value = null
  deviceCommandAuthoritative.value = false
  error.value = ''
  notice.value = ''
  if (modeChanged) {
    clearYamlDirty()
    yamlProfileId.value = ''
    yamlBaseline.value = ''
    yamlOverride.value = ''
    connections.value = []
    logs.value = []
    tab.value = 'overview'
  }
}

function readExplicitCommandRevision(
  raw: Record<string, unknown> | LocalVpnSnapshot | null | undefined,
): number | null {
  if (!raw || typeof raw !== 'object') return null
  const rec = raw as Record<string, unknown>
  // P1-13: Strictly read explicit command revision keys; NEVER fall back to generic `revision`.
  const explicit = rec.device_vpn_revision ?? rec.command_revision
  return typeof explicit === 'number' && Number.isFinite(explicit) ? explicit : null
}

function isSnapshotVerifiedForCommandRevision(
  raw: Record<string, unknown> | LocalVpnSnapshot | null | undefined,
  commandRevision: number | undefined,
): boolean {
  if (!raw || typeof raw !== 'object') return false
  if (
    typeof commandRevision !== 'number' ||
    !Number.isFinite(commandRevision) ||
    commandRevision <= 0
  ) {
    return false
  }
  const snapRev = readExplicitCommandRevision(raw)
  return snapRev !== null && snapRev > 0 && snapRev >= commandRevision
}

function extractInlineGameBoost(res: DeviceVpnCommandResponse): VpnGameBoostConfig | null {
  const raw = res.snapshot
  if (!raw || typeof raw !== 'object') return null
  const gb = raw.game_boost
  if (!gb || typeof gb !== 'object') return null
  if (!isSnapshotVerifiedForCommandRevision(raw, res.revision)) {
    return null
  }
  return gb as VpnGameBoostConfig
}

function syncDeviceCommandRevisionFromSnapshot(snap: LocalVpnSnapshot) {
  // R4-P1-09: Strictly explicit-only `device_vpn_revision` / `command_revision` —
  // NEVER fall back to generic `snap.revision` (or Mihomo `applied_rev`) to seed or
  // overwrite authoritative `DeviceVPNService` command revision!
  const explicitRevRaw = snap.device_vpn_revision ?? snap.command_revision
  const explicitRev =
    typeof explicitRevRaw === 'number' && Number.isFinite(explicitRevRaw) && explicitRevRaw >= 0
      ? explicitRevRaw
      : null
  const explicitEpoch =
    explicitRev !== null &&
    typeof snap.revision_epoch === 'number' &&
    Number.isFinite(snap.revision_epoch) &&
    snap.revision_epoch > 0
      ? snap.revision_epoch
      : null

  if (!deviceCommandAuthoritative.value) {
    if (explicitRev !== null) deviceCommandRevision.value = explicitRev
    if (explicitEpoch !== null) deviceCommandEpoch.value = explicitEpoch
    return
  }

  // Once authoritative revision/epoch has been learned from a DeviceVPNService response,
  // ONLY advance when the snapshot explicitly reports a strictly newer (epoch, revision)!
  const curEpoch = deviceCommandEpoch.value ?? 0
  const curRev = deviceCommandRevision.value ?? 0
  if (explicitEpoch !== null && explicitEpoch > curEpoch) {
    deviceCommandEpoch.value = explicitEpoch
    if (explicitRev !== null) deviceCommandRevision.value = explicitRev
  } else if (
    explicitRev !== null &&
    explicitRev > curRev &&
    (explicitEpoch === null || explicitEpoch === curEpoch)
  ) {
    deviceCommandRevision.value = explicitRev
  }
}

function syncYamlLease(dirty: boolean) {
  if (dirty && !releaseYamlLease) {
    releaseYamlLease = platformStore.acquireUiLease('vpn_draft_dirty')
  } else if (!dirty && releaseYamlLease) {
    releaseYamlLease()
    releaseYamlLease = null
  }
}

function onYamlEdited() {
  yamlEditRev += 1
  const dirty = yamlOverride.value !== yamlBaseline.value
  yamlDirty.value = dirty
  syncYamlLease(dirty)
}

function clearYamlDirty() {
  yamlDirty.value = false
  pendingProfileSwitchId.value = null
  syncYamlLease(false)
}

function mergeRemoteSnapshotPayload(raw: Record<string, unknown>, revision?: number, revisionEpoch?: number) {
  if (!raw || typeof raw !== 'object' || Object.keys(raw).length === 0) {
    return
  }
  // P1-13: Defense-in-depth — NEVER merge unverified/stale inline snapshot data!
  if (!isSnapshotVerifiedForCommandRevision(raw, revision)) {
    return
  }
  const cur = snapshot.value
  const gatewayMode =
    raw.gateway_mode === 'off' ||
    raw.gateway_mode === 'proxy' ||
    raw.gateway_mode === 'tun' ||
    raw.gateway_mode === 'router_mix'
      ? raw.gateway_mode
      : cur.gateway_mode
  const routeMode =
    raw.route_mode === 'rule' || raw.route_mode === 'global' || raw.route_mode === 'direct'
      ? raw.route_mode
      : cur.route_mode
  const running =
    typeof raw.running === 'boolean'
      ? raw.running
      : typeof raw.enabled === 'boolean'
        ? raw.enabled && gatewayMode !== 'off'
        : cur.running
  snapshot.value = {
    ...cur,
    running,
    gateway_mode: gatewayMode,
    route_mode: routeMode,
    system_proxy:
      typeof raw.system_proxy_enabled === 'boolean'
        ? running && raw.system_proxy_enabled
        : typeof raw.system_proxy === 'boolean'
          ? running && raw.system_proxy
          : cur.system_proxy,
    tun_enabled:
      typeof raw.tun_enabled === 'boolean' ? running && raw.tun_enabled : running && gatewayMode === 'tun',
    core_engine: typeof raw.core_engine === 'string' ? raw.core_engine : cur.core_engine,
    core_version: typeof raw.core_version === 'string' ? raw.core_version : cur.core_version,
    core_installed:
      typeof raw.core_installed === 'boolean' ? raw.core_installed : cur.core_installed,
    up_bps: typeof raw.up_bps === 'number' ? raw.up_bps : cur.up_bps,
    down_bps: typeof raw.down_bps === 'number' ? raw.down_bps : cur.down_bps,
    upload_total: typeof raw.upload_total === 'number' ? raw.upload_total : cur.upload_total,
    download_total: typeof raw.download_total === 'number' ? raw.download_total : cur.download_total,
    exit_ip: raw.exit_ip !== undefined ? (raw.exit_ip as string | null) : cur.exit_ip,
    exit_region: raw.exit_region !== undefined ? (raw.exit_region as string | null) : cur.exit_region,
    revision:
      typeof revision === 'number'
        ? revision
        : typeof raw.device_vpn_revision === 'number'
          ? raw.device_vpn_revision
          : typeof raw.command_revision === 'number'
            ? raw.command_revision
            : cur.revision,
    device_vpn_revision:
      typeof revision === 'number'
        ? revision
        : typeof raw.device_vpn_revision === 'number'
          ? raw.device_vpn_revision
          : typeof raw.command_revision === 'number'
            ? raw.command_revision
            : cur.device_vpn_revision,
    revision_epoch:
      typeof revisionEpoch === 'number'
        ? revisionEpoch
        : typeof raw.revision_epoch === 'number'
          ? raw.revision_epoch
          : cur.revision_epoch,
    groups: Array.isArray(raw.groups) ? (raw.groups as LocalVpnSnapshot['groups']) : cur.groups,
    nodes:
      raw.nodes && typeof raw.nodes === 'object'
        ? (raw.nodes as LocalVpnSnapshot['nodes'])
        : cur.nodes,
    app_rules: Array.isArray(raw.app_rules) ? (raw.app_rules as VpnAppRule[]) : cur.app_rules,
    game_boost:
      raw.game_boost !== undefined ? (raw.game_boost as VpnGameBoostConfig | null) : cur.game_boost,
  }
}

async function dispatchRemoteCommand(
  operation: DeviceVpnOperation,
  payload: Record<string, unknown>,
  opts?: { skipRefresh?: boolean },
): Promise<DeviceVpnCommandResponse> {
  // P1-15: Capture originating device scope BEFORE any `await` so delayed responses or
  // conflict retries NEVER overwrite or target a newly selected device!
  const originScopeGen = deviceScopeGen
  const originMode = props.mode
  const originTenantId = props.tenantId
  const originAgentId = props.agentId
  if (originMode !== 'remote' || !originTenantId || !originAgentId) {
    throw new Error('Remote device target is required')
  }
  const isScopeActive = () =>
    originScopeGen === deviceScopeGen &&
    props.mode === originMode &&
    props.tenantId === originTenantId &&
    props.agentId === originAgentId

  const adapter = getPlatformAdapter()
  const wasAuthoritative = deviceCommandAuthoritative.value
  const initialRev = deviceCommandRevision.value ?? 0
  const initialEpoch = deviceCommandEpoch.value ?? 0

  const sendOnce = async (expectedRev: number, revEpoch: number) => {
    if (!isScopeActive()) {
      throw new StaleDeviceScopeError()
    }
    let res: DeviceVpnCommandResponse
    try {
      res = await adapter.localVpn.sendRemoteCommand(originTenantId, originAgentId, {
        command_id: crypto?.randomUUID?.() ?? `cmd-${Date.now()}-${Math.random().toString(16).slice(2)}`,
        device_id: originAgentId,
        operation,
        expected_revision: expectedRev,
        revision_epoch: revEpoch,
        expires_at_ms: Date.now() + 60_000,
        payload,
      })
    } catch (err) {
      if (!isScopeActive()) {
        throw new StaleDeviceScopeError()
      }
      throw err
    }
    if (!isScopeActive()) {
      throw new StaleDeviceScopeError()
    }
    if (typeof res.revision === 'number' && Number.isFinite(res.revision) && res.revision >= 0) {
      deviceCommandRevision.value = res.revision
      deviceCommandAuthoritative.value = true
    }
    if (
      typeof res.revision_epoch === 'number' &&
      Number.isFinite(res.revision_epoch) &&
      res.revision_epoch >= 0
    ) {
      deviceCommandEpoch.value = res.revision_epoch
      deviceCommandAuthoritative.value = true
    }
    // P1-13: NEVER merge an unverified/stale inline `res.snapshot` into `snapshot.value`!
    if (
      res.snapshot &&
      typeof res.snapshot === 'object' &&
      Object.keys(res.snapshot).length > 0 &&
      isSnapshotVerifiedForCommandRevision(res.snapshot, res.revision)
    ) {
      mergeRemoteSnapshotPayload(res.snapshot, res.revision, res.revision_epoch)
    }
    return res
  }

  let res = await sendOnce(initialRev, initialEpoch)
  if (!isScopeActive()) {
    throw new StaleDeviceScopeError()
  }

  // R3-P1-09: If the initial command started from an unadvertised (0, 0) revision and
  // DeviceVPNService returned its authoritative (revision, revision_epoch), retry ONCE
  // automatically with the authoritative values (strictly targeting `originTenantId`/`originAgentId`)!
  if (
    res.conflict &&
    !wasAuthoritative &&
    initialRev === 0 &&
    initialEpoch === 0 &&
    typeof res.revision === 'number'
  ) {
    res = await sendOnce(res.revision, res.revision_epoch ?? 0)
    if (!isScopeActive()) {
      throw new StaleDeviceScopeError()
    }
  }

  if (res.conflict) {
    error.value = res.error || t('mh.vpn.errors.revisionConflict')
    if (!opts?.skipRefresh) {
      await refreshAll({ preserveError: true })
    }
    return res
  }
  if (!res.ok) {
    error.value = res.error || t('mh.vpn.errors.commandRejected')
    if (!opts?.skipRefresh) {
      await refreshAll({ preserveError: true })
    }
    return res
  }
  if (!opts?.skipRefresh) {
    await refreshAll()
  }
  return res
}

async function loadProfileDoc(profileId: string) {
  if (isRemote.value || !profileId) return
  const reqSeq = ++yamlLoadSeq
  const startEditRev = yamlEditRev
  yamlLoading.value = true
  try {
    const doc = await getPlatformAdapter().localVpn.getProfileDoc(profileId)
    if (reqSeq !== yamlLoadSeq || isRemote.value) return
    // R3-P1-10: Never overwrite newly typed YAML edits or release the eviction lease!
    if (yamlDirty.value || yamlEditRev !== startEditRev) {
      if (yamlProfileId.value && yamlProfileId.value !== profileId) {
        pendingProfileSwitchId.value = profileId
      }
      return
    }
    yamlProfileId.value = profileId
    yamlBaseline.value = doc.override_yaml ?? ''
    yamlOverride.value = doc.override_yaml ?? ''
    clearYamlDirty()
  } catch (e) {
    if (reqSeq !== yamlLoadSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (reqSeq === yamlLoadSeq) {
      yamlLoading.value = false
    }
  }
}

async function fetchSubscriptions() {
  if (isRemote.value) return
  const adapter = getPlatformAdapter()
  if (typeof adapter.localVpn.listSubscriptions !== 'function') return
  const reqSeq = ++subsSeq
  try {
    const res = await adapter.localVpn.listSubscriptions()
    if (reqSeq !== subsSeq || isRemote.value) return
    if (res && Array.isArray(res.items)) {
      snapshot.value = {
        ...snapshot.value,
        subscriptions: res.items,
        active_subscription_id: res.active_subscription_id || snapshot.value.active_subscription_id || 'auto',
      }
    }
  } catch {
    /* keep existing snapshot subscriptions if listSubscriptions is unavailable */
  }
}

async function fetchConnections() {
  if (isRemote.value) return
  const reqSeq = ++connectionsSeq
  try {
    const next = await getPlatformAdapter().localVpn.getConnections()
    if (reqSeq !== connectionsSeq || isRemote.value) return
    connections.value = next
  } catch (e) {
    if (reqSeq !== connectionsSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function fetchLogs() {
  if (isRemote.value) return
  const reqSeq = ++logsSeq
  try {
    const next = await getPlatformAdapter().localVpn.getLogs()
    if (reqSeq !== logsSeq || isRemote.value) return
    logs.value = next
  } catch (e) {
    if (reqSeq !== logsSeq) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function refreshAll(opts?: {
  preserveError?: boolean
  throwOnError?: boolean
  minVerifiedCommandRevision?: number
  requireGameBoost?: boolean
}): Promise<boolean> {
  const originScopeGen = deviceScopeGen
  const originIsRemote = isRemote.value
  const originTenantId = props.tenantId
  const originAgentId = props.agentId
  const reqSeq = ++refreshSeq
  loading.value = true
  if (!opts?.preserveError) error.value = ''

  const run = (async (): Promise<boolean> => {
    try {
      const adapter = getPlatformAdapter()
      if (originIsRemote) {
        if (!originTenantId || !originAgentId) {
          if (originScopeGen === deviceScopeGen && reqSeq === refreshSeq) {
            snapshot.value = emptySnapshot()
          }
          return false
        }
        const nextSnap = await adapter.localVpn.getRemoteSnapshot(originTenantId, originAgentId)
        if (originScopeGen !== deviceScopeGen || reqSeq !== refreshSeq) return false
        // P1-13: When verifying a post-command fallback refresh, validate explicit
        // `device_vpn_revision` / `command_revision` AND required `game_boost` payload
        // BEFORE mutating shared `snapshot.value` so rejected fallback data NEVER
        // contaminates `snapshot.value` (fail-closed even if `minVerifiedCommandRevision`
        // is missing, zero, or non-finite!).
        const requiresRevisionCheck =
          opts?.minVerifiedCommandRevision !== undefined || Boolean(opts?.requireGameBoost)
        const missingRequiredGameBoost =
          Boolean(opts?.requireGameBoost) &&
          (!nextSnap.game_boost || typeof nextSnap.game_boost !== 'object')
        if (
          (requiresRevisionCheck &&
            !isSnapshotVerifiedForCommandRevision(nextSnap, opts?.minVerifiedCommandRevision)) ||
          missingRequiredGameBoost
        ) {
          return false
        }
        lastRefreshedRemoteRaw = { scopeGen: originScopeGen, snapshot: nextSnap }
        syncDeviceCommandRevisionFromSnapshot(nextSnap)
        snapshot.value = {
          ...nextSnap,
          revision: deviceCommandRevision.value ?? nextSnap.revision,
          revision_epoch: deviceCommandEpoch.value ?? nextSnap.revision_epoch,
        }
        snapshotLoadedScopeGen = originScopeGen
        return true
      } else {
        const nextSnap = await adapter.localVpn.getSnapshot()
        if (originScopeGen !== deviceScopeGen || reqSeq !== refreshSeq) return false
        // Preserve previously loaded subscriptions if status omitted them until listSubscriptions updates.
        const mergedSnap: LocalVpnSnapshot =
          nextSnap.subscriptions.length === 0 && snapshot.value.subscriptions.length > 0
            ? {
                ...nextSnap,
                subscriptions: snapshot.value.subscriptions,
                active_subscription_id:
                  nextSnap.active_subscription_id || snapshot.value.active_subscription_id,
              }
            : nextSnap
        snapshot.value = mergedSnap
        snapshotLoadedScopeGen = originScopeGen
        if (tab.value === 'connections') {
          await fetchConnections()
        } else if (tab.value === 'logs') {
          await fetchLogs()
        } else if (tab.value === 'profiles') {
          await fetchSubscriptions()
          const activeId = snapshot.value.active_subscription_id || 'auto'
          if (!yamlDirty.value && yamlProfileId.value !== activeId) {
            await loadProfileDoc(activeId)
          }
        }
        return originScopeGen === deviceScopeGen
      }
    } catch (e) {
      if (originScopeGen !== deviceScopeGen || reqSeq !== refreshSeq) return false
      error.value = e instanceof Error ? e.message : String(e)
      if (opts?.throwOnError) {
        throw e
      }
      return false
    } finally {
      if (inFlightRefresh?.reqSeq === reqSeq) {
        inFlightRefresh = null
      }
      if (originScopeGen === deviceScopeGen && reqSeq === refreshSeq) {
        loading.value = false
      }
    }
  })()

  inFlightRefresh = { scopeGen: originScopeGen, reqSeq, promise: run }
  return run
}

async function applyGatewayPatch(patch: {
  enabled?: boolean
  gateway_mode?: 'off' | 'proxy' | 'tun' | 'router_mix'
  route_mode?: 'rule' | 'global' | 'direct'
  system_proxy?: boolean
  keep_core_running?: boolean
}) {
  const originScopeGen = deviceScopeGen
  error.value = ''
  try {
    if (isRemote.value) {
      await dispatchRemoteCommand(patch.enabled ? 'start' : 'stop', patch)
    } else {
      const next = await getPlatformAdapter().localVpn.apply(patch)
      if (originScopeGen !== deviceScopeGen) return
      snapshot.value = next
    }
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

// N-P1-08: Align workspace switches with tray.rs Clash Verge Rev decoupled semantics —
// toggling System Proxy or TUN OFF keeps the local mixed-port core alive; reserve full
// core shutdown strictly for explicit Stop VPN!
async function onToggleSystemProxy(desired: boolean) {
  if (isRemote.value) {
    await applyGatewayPatch({
      enabled: desired,
      gateway_mode: desired ? 'proxy' : 'off',
      system_proxy: desired,
    })
    return
  }
  await applyGatewayPatch({
    enabled: true,
    gateway_mode: 'proxy',
    system_proxy: desired,
    keep_core_running: true,
  })
}

async function onToggleTunMode(desired: boolean) {
  if (isRemote.value) {
    await applyGatewayPatch({
      enabled: desired,
      gateway_mode: desired ? 'tun' : 'off',
      system_proxy: false,
    })
    return
  }
  await applyGatewayPatch(
    desired
      ? { enabled: true, gateway_mode: 'tun', system_proxy: false, keep_core_running: true }
      : { enabled: true, gateway_mode: 'proxy', system_proxy: false, keep_core_running: true },
  )
}

async function onStopVpn() {
  await applyGatewayPatch({
    enabled: false,
    gateway_mode: 'off',
    system_proxy: false,
    keep_core_running: false,
  })
}

async function onRouteMode(mode: 'rule' | 'global' | 'direct') {
  const originScopeGen = deviceScopeGen
  error.value = ''
  try {
    if (isRemote.value) {
      await dispatchRemoteCommand('set_route_mode', { route_mode: mode })
    } else {
      await getPlatformAdapter().localVpn.setMode(mode)
      if (originScopeGen !== deviceScopeGen) return
      await refreshAll()
    }
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function onSelectNode(group: string, node: string) {
  const originScopeGen = deviceScopeGen
  error.value = ''
  try {
    if (isRemote.value) {
      await dispatchRemoteCommand('select_proxy', { group, member: node })
    } else {
      await getPlatformAdapter().localVpn.selectMember(group, node)
      if (originScopeGen !== deviceScopeGen) return
      await refreshAll()
    }
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function onProbeGroup(group: string) {
  if (isRemote.value || !capabilities.value.canProbe) return
  probingGroup.value = group
  try {
    const delays = await getPlatformAdapter().localVpn.probeGroup(group)
    const nextNodes = { ...snapshot.value.nodes }
    for (const [name, ms] of Object.entries(delays)) {
      nextNodes[name] = { ...(nextNodes[name] ?? { name }), delay_ms: ms }
    }
    snapshot.value = { ...snapshot.value, nodes: nextNodes }
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    probingGroup.value = null
  }
}

async function syncSub(profileId?: string) {
  if (isRemote.value) return
  error.value = ''
  try {
    await getPlatformAdapter().localVpn.syncSubscription(profileId)
    notice.value = t('mh.vpn.subs.synced')
    await fetchSubscriptions()
    await refreshAll()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function performProfileSwitch(profileId: string) {
  if (isRemote.value || profileSwitching.value) return
  error.value = ''
  const capturedEditRev = yamlEditRev
  profileSwitching.value = true
  try {
    await getPlatformAdapter().localVpn.selectSubscription(profileId)
    await fetchSubscriptions()
    // R3-P1-10: Re-check dirty state & edit revision AFTER awaits BEFORE calling loadProfileDoc!
    // If the user typed new edits during the switch, preserve their text and eviction lease!
    if (yamlDirty.value || yamlEditRev !== capturedEditRev) {
      pendingProfileSwitchId.value = profileId
      return
    }
    await loadProfileDoc(profileId)
    await refreshAll()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    profileSwitching.value = false
  }
}

async function selectSub(profileId: string) {
  if (isRemote.value || profileSwitching.value) return
  // P1-05a: Never discard dirty edits by reloading the already-loaded profile!
  if (profileId === yamlProfileId.value && profileId === snapshot.value.active_subscription_id) {
    return
  }
  if (yamlDirty.value && yamlProfileId.value) {
    if (profileId === yamlProfileId.value) return
    pendingProfileSwitchId.value = profileId
    return
  }
  await performProfileSwitch(profileId)
}

async function resolveDirtySwitch(choice: 'save' | 'discard') {
  const targetId = pendingProfileSwitchId.value
  if (!targetId) return
  if (choice === 'save') {
    const saved = await saveYamlOverride()
    if (!saved || yamlDirty.value) return
  } else {
    yamlOverride.value = yamlBaseline.value
    clearYamlDirty()
  }
  pendingProfileSwitchId.value = null
  await performProfileSwitch(targetId)
}

async function importSub() {
  if (isRemote.value) return
  error.value = ''
  try {
    await getPlatformAdapter().localVpn.upsertSubscription({
      name: newSubName.value.trim(),
      url: newSubUrl.value.trim(),
    })
    newSubName.value = ''
    newSubUrl.value = ''
    notice.value = t('mh.vpn.subs.imported')
    await fetchSubscriptions()
    await refreshAll()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function saveYamlOverride(): Promise<boolean> {
  if (isRemote.value) return false
  // P1-05b: Serialize concurrent saves and capture submitted (profile, text, editRev)
  // so edits typed while a save is in flight remain dirty and retain the eviction lease!
  if (yamlSavePromise) {
    await yamlSavePromise
  }
  const targetProfileId = yamlProfileId.value
  if (!targetProfileId) {
    error.value = 'No active VPN profile loaded for YAML override'
    return false
  }
  const submittedText = yamlOverride.value
  const submittedRev = yamlEditRev
  error.value = ''
  yamlSaving.value = true
  const run = (async (): Promise<boolean> => {
    try {
      await getPlatformAdapter().localVpn.saveProfileDoc(targetProfileId, submittedText)
      if (yamlProfileId.value === targetProfileId) {
        yamlBaseline.value = submittedText
        const stillDirty = yamlEditRev !== submittedRev || yamlOverride.value !== yamlBaseline.value
        yamlDirty.value = stillDirty
        syncYamlLease(stillDirty)
        if (!stillDirty) {
          pendingProfileSwitchId.value = null
        }
      }
      notice.value = t('mh.vpn.profiles.yamlSaved')
      return true
    } catch (e) {
      error.value = e instanceof Error ? e.message : String(e)
      return false
    } finally {
      yamlSaving.value = false
    }
  })()
  yamlSavePromise = run
  try {
    return await run
  } finally {
    if (yamlSavePromise === run) {
      yamlSavePromise = null
    }
  }
}

async function closeConn(id: string) {
  if (isRemote.value) return
  connectionsSeq += 1
  await getPlatformAdapter().localVpn.closeConnections(id)
  connectionsSeq += 1
  connections.value = connections.value.filter((c) => c.id !== id)
}

async function closeAllConns() {
  if (isRemote.value) return
  connectionsSeq += 1
  await getPlatformAdapter().localVpn.closeConnections()
  connectionsSeq += 1
  connections.value = []
}

async function clearLogs() {
  if (isRemote.value) return
  logsSeq += 1
  await getPlatformAdapter().localVpn.clearLogs()
  logsSeq += 1
  logs.value = []
}

async function runMaint(action: 'flush_fake_ip' | 'update_geodata' | 'restart_core' | 'sync_core') {
  const originScopeGen = deviceScopeGen
  error.value = ''
  notice.value = ''
  try {
    if (isRemote.value) {
      if (action === 'restart_core') {
        error.value = t('mh.vpn.errors.unsupportedRemoteAction')
        return
      }
      const res = await dispatchRemoteCommand(action, {})
      if (originScopeGen !== deviceScopeGen) return
      if (res.ok && !res.conflict) {
        notice.value = 'OK'
      }
      return
    }
    const msg = await getPlatformAdapter().localVpn.maintenance(action)
    if (originScopeGen !== deviceScopeGen) return
    notice.value = msg || 'OK'
    await refreshAll()
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    error.value = e instanceof Error ? e.message : String(e)
  }
}

const appRulesLoader = computed<() => Promise<VpnAppRulesResponse>>(() =>
  isRemote.value
    ? async () => ({ rules: snapshot.value.app_rules ? [...snapshot.value.app_rules] : [] })
    : () => getPlatformAdapter().localVpn.getAppRules(),
)

const appRulesSaver = computed<(rules: VpnAppRule[]) => Promise<VpnAppRulesResponse>>(() =>
  isRemote.value
    ? async (rules: VpnAppRule[]) => {
        const res = await dispatchRemoteCommand('set_app_rules', { rules })
        if (res.conflict || !res.ok) {
          throw new Error(res.error || t('mh.vpn.errors.commandRejected'))
        }
        return { rules: snapshot.value.app_rules ?? rules }
      }
    : (rules: VpnAppRule[]) => getPlatformAdapter().localVpn.saveAppRules(rules),
)

const gameBoostDeviceScopeKey = computed(() =>
  isRemote.value ? `remote:${props.tenantId ?? ''}:${props.agentId ?? ''}` : 'local',
)

const gameBoostLoader = computed<() => Promise<VpnGameBoostConfig>>(() => {
  const scopeKey = gameBoostDeviceScopeKey.value
  return isRemote.value
    ? async () => {
        if (scopeKey !== gameBoostDeviceScopeKey.value) {
          throw new StaleDeviceScopeError()
        }
        if (activeScopeKey !== scopeKey) {
          resetScopeForKey(scopeKey, false)
        }
        const targetScopeGen = deviceScopeGen
        // P1-15: Await the active refresh for THIS exact `deviceScopeGen` when snapshot
        // hasn't been populated yet — NEVER synchronously return the previous device's snapshot!
        if (snapshotLoadedScopeGen !== targetScopeGen) {
          const ok =
            inFlightRefresh && inFlightRefresh.scopeGen === targetScopeGen
              ? await inFlightRefresh.promise
              : await refreshAll()
          if (deviceScopeGen !== targetScopeGen || scopeKey !== gameBoostDeviceScopeKey.value) {
            throw new StaleDeviceScopeError()
          }
          if (!ok || snapshotLoadedScopeGen !== targetScopeGen) {
            throw new Error(error.value || 'Failed to load remote Game Boost state')
          }
        }
        if (deviceScopeGen !== targetScopeGen || scopeKey !== gameBoostDeviceScopeKey.value) {
          throw new StaleDeviceScopeError()
        }
        return snapshot.value.game_boost ?? createEmptyRemoteGameBoostConfig()
      }
    : () => getPlatformAdapter().localVpn.getGameBoost()
})

const gameBoostSaver = computed<(config: VpnGameBoostConfig) => Promise<VpnGameBoostConfig>>(() => {
  const scopeKey = gameBoostDeviceScopeKey.value
  return isRemote.value
    ? async (config: VpnGameBoostConfig) => {
        if (scopeKey !== gameBoostDeviceScopeKey.value) {
          throw new StaleDeviceScopeError()
        }
        const originScopeGen = deviceScopeGen
        const preSaveSnapshotRef = snapshot.value

        const res = await dispatchRemoteCommand(
          'set_game_boost',
          config as unknown as Record<string, unknown>,
          { skipRefresh: true },
        )
        if (originScopeGen !== deviceScopeGen || scopeKey !== gameBoostDeviceScopeKey.value) {
          throw new StaleDeviceScopeError()
        }
        if (res.conflict || !res.ok) {
          void refreshAll({ preserveError: true })
          throw new Error(res.error || t('mh.vpn.errors.commandRejected'))
        }

        // P1-13: Prefer fresh `snapshot.game_boost` returned directly by the command response.
        const inlineGameBoost = extractInlineGameBoost(res)
        if (inlineGameBoost) {
          return inlineGameBoost
        }

        // P1-13: Otherwise verify via explicit refresh for THIS exact originating scope and
        // fail closed if refresh fails or yields no updated `game_boost` snapshot!
        const preSaveRawRef =
          lastRefreshedRemoteRaw?.scopeGen === originScopeGen
            ? lastRefreshedRemoteRaw.snapshot
            : null
        const refreshed = await refreshAll({
          minVerifiedCommandRevision: res.revision,
          requireGameBoost: true,
        })
        if (originScopeGen !== deviceScopeGen || scopeKey !== gameBoostDeviceScopeKey.value) {
          throw new StaleDeviceScopeError()
        }
        if (!refreshed) {
          throw new Error(
            error.value ||
              'Failed to verify saved remote Game Boost state: remote refresh returned no updated configuration',
          )
        }
        const postSaveRaw =
          lastRefreshedRemoteRaw?.scopeGen === originScopeGen
            ? lastRefreshedRemoteRaw.snapshot
            : null
        const postSaveSnapshot = snapshot.value
        const postSaveGameBoost = postSaveRaw?.game_boost ?? null
        // P1-13: Require explicit `device_vpn_revision` / `command_revision` >= `res.revision`
        // (NEVER fall back to generic `postSaveRaw?.revision`; missing or zero fails closed!).
        const revVerified = isSnapshotVerifiedForCommandRevision(postSaveRaw, res.revision)
        if (
          !postSaveRaw ||
          !postSaveGameBoost ||
          postSaveRaw === preSaveRawRef ||
          postSaveSnapshot === preSaveSnapshotRef ||
          !revVerified
        ) {
          throw new Error(
            'Failed to verify saved remote Game Boost state: remote refresh returned no updated configuration',
          )
        }
        return postSaveGameBoost
      }
    : (config: VpnGameBoostConfig) => getPlatformAdapter().localVpn.saveGameBoost(config)
})

const gameBoostProber = computed(() => {
  if (isRemote.value) {
    // Remote device view MUST NOT fall back to probing the local machine (`P1-13`).
    return null
  }
  const adapter = getPlatformAdapter()
  return adapter.localVpn.probeGameBoost
    ? (req?: Parameters<NonNullable<typeof adapter.localVpn.probeGameBoost>>[0]) =>
        adapter.localVpn.probeGameBoost!(req)
    : null
})

watch(tab, (nextTab) => {
  if (isRemote.value) {
    if (
      (nextTab === 'profiles' && !capabilities.value.canManageProfiles) ||
      (nextTab === 'connections' && !capabilities.value.canViewConnections) ||
      (nextTab === 'logs' && !capabilities.value.canViewLogs) ||
      (nextTab === 'game-boost' && !capabilities.value.canGameBoost) ||
      (nextTab === 'router-lan' && !capabilities.value.canRouterLan)
    ) {
      tab.value = 'overview'
    }
    return
  }
  if (nextTab === 'connections') {
    void fetchConnections()
  } else if (nextTab === 'logs') {
    void fetchLogs()
  } else if (nextTab === 'profiles') {
    void (async () => {
      await fetchSubscriptions()
      const activeId = snapshot.value.active_subscription_id || 'auto'
      if (!yamlDirty.value && yamlProfileId.value !== activeId) {
        await loadProfileDoc(activeId)
      }
    })()
  }
})

watch(
  [() => props.mode, () => props.tenantId, () => props.agentId],
  ([nextMode], [prevMode]) => {
    const nextScopeKey = gameBoostDeviceScopeKey.value
    const modeChanged = prevMode !== undefined && nextMode !== prevMode
    resetScopeForKey(nextScopeKey, modeChanged)
    void refreshAll()
  },
  { immediate: true },
)

onUnmounted(() => {
  clearYamlDirty()
})
</script>
