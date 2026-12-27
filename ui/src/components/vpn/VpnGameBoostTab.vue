<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  MeshHarbor 8.0.0 Pure-Rust Zero-Mihomo Game Accelerator Console.
  - Operates independently even when daily Mihomo VPN is OFF (`pure_rust_native`),
    or in conflict-free coexistence when Mihomo VPN is ON (`coexist_with_mihomo`).
  - Completely decoupled Dual-Selector: Independent Game Entry (Primary + Optional
    Warm Backup Dual-Path Racing) × Independent Pinned Game Exit (`pin_during_match`).
  - Full FEC Anti-Loss strategy selector (Adaptive, UDPspeeder GF(2^8) Reed-Solomon,
    Dual-Path First-Packet-Wins, Wi-Fi 4ms Staggered Burst, Lightweight XOR, Off).
  - Live real UDP Echo + RFC 5780 Fresh-Socket STUN NAT telemetry dashboard.
-->
<template>
  <div class="d-flex flex-column ga-3" data-testid="vpn-game-boost-tab">
    <!-- Clean Standalone Game Boost Hero & Master Control (ZERO redundant 'Run independently' toggle!) -->
    <v-card variant="outlined" rounded="lg" class="pa-4 gb-hero-card" data-testid="game-boost-engine-banner">
      <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-3">
        <div class="d-flex align-center ga-3">
          <div class="gb-hero-icon">
            <v-icon size="24" color="primary">mdi-gamepad-variant-outline</v-icon>
          </div>
          <div>
            <div class="d-flex align-center flex-wrap ga-2">
              <span class="text-subtitle-1 font-weight-semibold">
                {{ hideHeaderTitle ? tr('运行状态', 'Boost Status') : t('mh.vpn.gameBoost.title') }}
              </span>
              <v-chip
                size="x-small"
                :color="engineBadgeColor"
                variant="tonal"
                class="font-weight-medium"
                data-testid="game-boost-engine-badge"
              >
                <v-icon start size="13">{{ engineBadgeIcon }}</v-icon>
                {{ engineBadgeLabel }}
              </v-chip>
            </div>
            <div class="text-caption text-medium-emphasis mt-1">
              {{ engineSubtitleText }}
            </div>
          </div>
        </div>

        <div class="d-flex align-center flex-wrap ga-3">
          <v-switch
            :model-value="config.enabled"
            color="primary"
            density="comfortable"
            hide-details
            :label="t('mh.vpn.gameBoost.enableToggle')"
            data-testid="game-boost-enable-toggle"
            @update:model-value="(v) => onToggleEnabled(Boolean(v))"
          />
        </div>
      </div>

      <!-- Active Game Path Strip -->
      <div
        v-if="activePathSummary"
        class="gb-path-strip d-flex align-center justify-space-between flex-wrap ga-2 mb-3"
        data-testid="game-boost-active-path"
      >
        <div class="d-flex align-center flex-wrap ga-2 text-caption">
          <v-icon size="16" color="primary">mdi-transit-connection-variant</v-icon>
          <span class="font-weight-medium">{{ tr('当前加速链路', 'Active Game Path') }}:</span>
          <span class="mh-mono font-weight-semibold">{{ activePathSummary }}</span>
          <v-chip
            v-if="config.telemetry?.match_exit_pinned ?? config.pin_during_match"
            size="x-small"
            color="success"
            variant="tonal"
            data-testid="game-boost-pinned-chip"
          >
            {{ tr('局内出口已锁定', 'Exit IP Locked') }}
          </v-chip>
        </div>

        <v-btn
          size="x-small"
          color="primary"
          variant="tonal"
          prepend-icon="mdi-radar"
          :loading="probing"
          :disabled="probeUnavailable || probing || saving || loading"
          :title="probeUnavailable ? tr('实时延迟与 NAT 检测仅支持本机设备', 'Live latency & NAT probe is local-device only') : undefined"
          data-testid="game-boost-probe-btn"
          @click="runRealProbe"
        >
          {{ tr('检测延迟与 NAT', 'Test Latency & NAT') }}
        </v-btn>
      </div>
      <div v-else class="d-flex justify-end mb-3">
        <v-btn
          size="x-small"
          color="primary"
          variant="tonal"
          prepend-icon="mdi-radar"
          :loading="probing"
          :disabled="probeUnavailable || probing || saving || loading"
          :title="probeUnavailable ? tr('实时延迟与 NAT 检测仅支持本机设备', 'Live latency & NAT probe is local-device only') : undefined"
          data-testid="game-boost-probe-btn"
          @click="runRealProbe"
        >
          {{ tr('检测延迟与 NAT', 'Test Latency & NAT') }}
        </v-btn>
      </div>

      <!-- Live Game Network Telemetry (Human-readable metrics, zero RFC/GF jargon) -->
      <div class="gb-telemetry-grid" data-testid="game-boost-telemetry">
        <div class="gb-metric">
          <div class="text-caption text-medium-emphasis">{{ t('mh.vpn.gameBoost.metricRtt') }}</div>
          <div class="text-h6 font-weight-semibold mh-tabular" data-testid="game-boost-rtt">
            {{ formatMs(config.telemetry?.rtt_ms) }}
          </div>
          <div
            v-if="rttDeltaText"
            class="text-caption text-success mh-tabular"
            data-testid="game-boost-rtt-delta"
          >
            {{ rttDeltaText }}
          </div>
        </div>

        <div class="gb-metric">
          <div class="text-caption text-medium-emphasis">{{ t('mh.vpn.gameBoost.metricDirectRtt') }}</div>
          <div class="text-h6 font-weight-semibold mh-tabular" data-testid="game-boost-direct-rtt">
            {{ formatMs(config.telemetry?.direct_rtt_ms) }}
          </div>
        </div>

        <div class="gb-metric">
          <div class="text-caption text-medium-emphasis">
            {{ tr('网络抖动', 'Jitter') }}
          </div>
          <div class="text-h6 font-weight-semibold mh-tabular" data-testid="game-boost-jitter">
            {{ formatMs(config.telemetry?.jitter_ms) }}
          </div>
        </div>

        <div class="gb-metric">
          <div class="text-caption text-medium-emphasis">
            {{ tr('丢包率（原始 → 实效）', 'Packet Loss (Raw → Effective)') }}
          </div>
          <div class="text-h6 font-weight-semibold mh-tabular" data-testid="game-boost-loss">
            {{ formattedLossMetric }}
          </div>
          <div
            v-if="fecRecoveryLabel"
            class="text-caption text-success mh-tabular"
            data-testid="game-boost-fec-loss"
          >
            {{ fecRecoveryLabel }}
          </div>
        </div>

        <div class="gb-metric">
          <div class="text-caption text-medium-emphasis">
            {{ tr('NAT 类型', 'NAT Type') }}
          </div>
          <div class="mt-1" data-testid="game-boost-nat">
            <v-chip size="x-small" :color="natBadgeColor" variant="tonal" class="font-weight-semibold">
              {{ natDisplayLabel }}
            </v-chip>
          </div>
          <div
            v-if="natBehaviorDetail"
            class="text-caption text-medium-emphasis mt-1 mh-mono"
            data-testid="game-boost-nat-detail"
          >
            {{ natBehaviorDetail }}
          </div>
        </div>

        <div class="gb-metric">
          <div class="text-caption text-medium-emphasis">
            {{ tr('稳定评分', 'Stability Score') }}
          </div>
          <div class="text-h6 font-weight-semibold mh-tabular" data-testid="game-boost-score">
            {{ formatScore(config.telemetry?.game_score) }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{ tr('越低越稳', 'Lower is better') }}
          </div>
        </div>
      </div>

      <div
        v-if="config.telemetry?.bulk_cdn_bypassed_packets"
        class="text-caption text-medium-emphasis mt-2 d-flex align-center ga-2"
        data-testid="game-boost-cdn-bypass"
      >
        <v-icon size="14">mdi-download-outline</v-icon>
        <span>{{ tr('游戏更新下载已自动直连分流：', 'Game patch downloads auto-bypassed: ') }}{{ bulkCdnBypassLabel }}</span>
      </div>
    </v-card>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- Independent Dual-Selector Row: Game Entry × Game Exit (100% Decoupled from Daily VPN!) -->
    <v-row dense data-testid="game-boost-dual-selector">
      <!-- Left: Independent Game Entry (Primary + Optional Warm Backup Dual-Path Racing) -->
      <v-col cols="12" md="6">
        <v-card variant="outlined" class="pa-4 h-100">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-2 font-weight-semibold">
                {{ tr('接入入口', 'Game Entry') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{ tr('选择就近接入节点，支持双线并发提速与自动切换', 'Nearest entry nodes with automatic dual-path failover') }}
              </div>
            </div>
            <v-btn-toggle
              :model-value="entryMode"
              mandatory
              density="compact"
              variant="outlined"
              divided
              color="primary"
              data-testid="game-boost-entry-mode-toggle"
              @update:model-value="(v) => setEntryMode(String(v) as VpnGameEntryMode)"
            >
              <v-btn value="auto" size="x-small" data-testid="game-boost-entry-auto">
                {{ tr('智能最优双入口', 'Auto Best') }}
              </v-btn>
              <v-btn value="manual" size="x-small" data-testid="game-boost-entry-manual">
                {{ tr('手动指定', 'Manual') }}
              </v-btn>
            </v-btn-toggle>
          </div>

          <v-row dense class="mb-2">
            <v-col cols="12" sm="6">
              <v-select
                v-model="primaryEntryId"
                :items="entryNodeItems"
                item-title="title"
                item-value="value"
                :disabled="entryMode !== 'manual'"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                :label="tr('主入口 (Primary Entry)', 'Primary Entry')"
                data-testid="game-boost-primary-entry-select"
              />
            </v-col>
            <v-col cols="12" sm="6">
              <v-select
                v-model="backupEntryId"
                :items="backupEntryNodeItems"
                item-title="title"
                item-value="value"
                :disabled="entryMode !== 'manual' || !dualPathEnabled"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                :label="tr('备用入口 (Backup Entry)', 'Backup Entry')"
                data-testid="game-boost-backup-entry-select"
              />
            </v-col>
          </v-row>

          <v-switch
            v-model="dualPathEnabled"
            color="primary"
            density="compact"
            hide-details
            :label="tr('启用双入口并发提速与热备切换', 'Enable dual-path racing & warm failover')"
            data-testid="game-boost-dual-path-toggle"
          />
        </v-card>
      </v-col>

      <!-- Right: Independent Game Exit (Region + Explicit Pinned Exit Node) -->
      <v-col cols="12" md="6">
        <v-card variant="outlined" class="pa-4 h-100">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-2 font-weight-semibold">
                {{ tr('区服出口', 'Game Exit') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{ tr('独立选择游戏区服出口，入口切换时保持公网 IP 不变', 'Choose your game server exit — keeps public IP stable across failover') }}
              </div>
            </div>
          </div>

          <v-row dense class="mb-2">
            <v-col cols="12" sm="6">
              <v-select
                v-model="exitRegion"
                :items="regionOptions"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                :label="t('mh.vpn.gameBoost.regionLabel')"
                data-testid="game-boost-region-select"
              />
            </v-col>
            <v-col cols="12" sm="6">
              <v-select
                v-model="exitNodeId"
                :items="exitNodeItems"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                :label="tr('指定出口节点 (Pinned Exit)', 'Pinned Exit Node (Optional)')"
                data-testid="game-boost-exit-node-select"
              />
            </v-col>
          </v-row>

          <v-switch
            v-model="pinDuringMatch"
            color="primary"
            density="compact"
            hide-details
            :label="tr('对局中锁定出口 IP（防止中途换 IP 掉线）', 'Lock exit IP during match (prevent mid-match disconnects)')"
            data-testid="game-boost-pin-match-toggle"
          />
        </v-card>
      </v-col>
    </v-row>

    <!-- Game Preset, FEC Anti-Loss Strategy & Fine Controls -->
    <v-card variant="outlined" class="pa-4">
      <div class="text-subtitle-2 font-weight-semibold mb-2">
        {{ t('mh.vpn.gameBoost.presetTitle') }}
      </div>
      <div class="d-flex flex-wrap ga-2 mb-4" data-testid="game-boost-presets">
        <v-chip
          v-for="preset in availablePresets"
          :key="preset.id"
          size="small"
          :color="config.active_preset_id === preset.id ? 'primary' : undefined"
          :variant="config.active_preset_id === preset.id ? 'flat' : 'outlined'"
          :data-testid="`game-boost-preset-${preset.id}`"
          @click="selectPreset(preset.id)"
        >
          {{ preset.name }}
        </v-chip>
      </div>

      <!-- Packet-Loss Recovery Strategy & Strength -->
      <v-row dense class="mb-3 align-center">
        <v-col cols="12" sm="6">
          <v-select
            :model-value="fecPolicy"
            :items="fecPolicyOptions"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="tr('抗丢包策略', 'Packet-Loss Recovery')"
            data-testid="game-boost-fec-select"
            @update:model-value="(v) => setFecPolicy(String(v) as VpnGameFecPolicy)"
          />
        </v-col>
        <v-col v-if="fecPolicy === 'rs_parity'" cols="12" sm="6">
          <v-select
            :model-value="rsProfileKey"
            :items="rsProfileOptions"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            :label="tr('抗丢包恢复强度', 'Recovery Strength')"
            data-testid="game-boost-rs-params"
            @update:model-value="(v) => setRsProfile(String(v))"
          />
        </v-col>
        <v-col v-else cols="12" sm="6" class="d-flex align-center flex-wrap ga-4">
          <v-switch
            v-model="config.udp_passthrough"
            color="primary"
            density="compact"
            hide-details
            :label="t('mh.vpn.gameBoost.udpPassthrough')"
            data-testid="game-boost-udp-toggle"
            @update:model-value="markUserEdit"
          />
          <v-switch
            v-model="config.bypass_fake_ip"
            color="primary"
            density="compact"
            hide-details
            :label="t('mh.vpn.gameBoost.bypassFakeIp')"
            data-testid="game-boost-fakeip-toggle"
            @update:model-value="markUserEdit"
          />
        </v-col>
      </v-row>

      <!-- Legacy Proxy Fallback Select (Coexistence) & Custom Process / CIDR Inputs -->
      <v-row dense class="mb-3">
        <v-col cols="12" sm="4">
          <v-select
            v-model="legacyTargetProxy"
            :items="proxyNodeOptions"
            density="compact"
            variant="outlined"
            hide-details
            clearable
            :disabled="isExplicitNullExit"
            :label="t('mh.vpn.gameBoost.targetProxyLabel')"
            data-testid="game-boost-proxy-select"
          />
        </v-col>
        <v-col cols="12" sm="4">
          <v-text-field
            v-model="customProcessesText"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.gameBoost.customProcesses')"
            placeholder="cs2.exe, valorant.exe"
            data-testid="game-boost-processes-input"
            @update:model-value="markUserEdit"
          />
        </v-col>
        <v-col cols="12" sm="4">
          <v-text-field
            v-model="customCidrsText"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="t('mh.vpn.gameBoost.customCidrs')"
            placeholder="162.254.192.0/21"
            data-testid="game-boost-cidrs-input"
            @update:model-value="markUserEdit"
          />
        </v-col>
      </v-row>

      <div class="d-flex align-center justify-end ga-2">
        <v-btn
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-content-save-outline"
          :loading="saving"
          data-testid="game-boost-save-btn"
          @click="saveConfig()"
        >
          {{ t('common.save') }}
        </v-btn>
      </div>
    </v-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  DEFAULT_GAME_BOOST_PRESETS,
  getPlatformAdapter,
  type VpnGameBoostConfig,
  type VpnGameEntryMode,
  type VpnGameFecMode,
  type VpnGameFecPolicy,
  type VpnGameNodeOption,
  type VpnGameProbeRequest,
  type VpnGameProbeResponse,
  type VpnGameRegion,
} from '@/platform'

const props = withDefaults(
  defineProps<{
    deviceScopeKey?: string
    refreshEpoch?: number
    isRemote?: boolean
    hideHeaderTitle?: boolean
    proxyNodes?: string[]
    loadGameBoost?: (() => Promise<VpnGameBoostConfig>) | null
    saveGameBoost?: ((config: VpnGameBoostConfig) => Promise<VpnGameBoostConfig>) | null
    probeGameBoost?: ((req?: VpnGameProbeRequest) => Promise<VpnGameProbeResponse>) | null
  }>(),
  {
    deviceScopeKey: 'local',
    refreshEpoch: 0,
    isRemote: false,
    hideHeaderTitle: false,
    proxyNodes: () => [],
    loadGameBoost: null,
    saveGameBoost: null,
    probeGameBoost: null,
  },
)

const { t, te, locale } = useI18n()
const loading = ref(false)
const saving = ref(false)
const probing = ref(false)
const error = ref('')
const notice = ref('')

// Session, device-scope, and monotonic config revision fences so account switches,
// same-mode device switches, or slow probes NEVER clobber newer state or unsaved edits (`P1-14`, `P1-15`)!
let sessionFenceGen = 0
let configRevision = 0
let loadSeq = 0
let saveSeq = 0
let probeSeq = 0

function tr(zh: string, en: string): string {
  return String(locale.value ?? '').toLowerCase().startsWith('zh') ? zh : en
}

function createDefaultGameBoostConfig(): VpnGameBoostConfig {
  return {
    enabled: false,
    standalone_without_vpn: true,
    active_preset_id: 'cs2',
    region: 'auto',
    target_proxy: null,
    entry_mode: 'auto',
    primary_entry_id: null,
    backup_entry_id: null,
    dual_path_enabled: true,
    exit_region: 'auto',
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
    available_entries: [],
    available_exits: [],
    telemetry: null,
  }
}

const config = ref<VpnGameBoostConfig>(createDefaultGameBoostConfig())
let confirmedConfig: VpnGameBoostConfig | null = null
const customProcessesText = ref('')
const customCidrsText = ref('')

const probeUnavailable = computed(() => props.isRemote && !props.probeGameBoost)

function markUserEdit() {
  configRevision += 1
}

function onToggleEnabled(nextEnabled: boolean) {
  const baseline = confirmedConfig ? { ...confirmedConfig } : { ...config.value }
  markUserEdit()
  config.value = { ...config.value, enabled: nextEnabled }
  void saveConfig(baseline)
}

const entryMode = computed<VpnGameEntryMode>(() =>
  config.value.entry_mode === 'manual' ? 'manual' : 'auto',
)

function setEntryMode(mode: VpnGameEntryMode) {
  markUserEdit()
  config.value = { ...config.value, entry_mode: mode }
}

const primaryEntryId = computed({
  get: () => config.value.primary_entry_id ?? null,
  set: (v: string | null) => {
    markUserEdit()
    const clean = v && v.trim() ? v.trim() : null
    const backup = config.value.backup_entry_id === clean ? null : config.value.backup_entry_id
    config.value = { ...config.value, primary_entry_id: clean, backup_entry_id: backup }
  },
})

const backupEntryId = computed({
  get: () => config.value.backup_entry_id ?? null,
  set: (v: string | null) => {
    markUserEdit()
    const clean = v && v.trim() ? v.trim() : null
    config.value = { ...config.value, backup_entry_id: clean }
  },
})

const dualPathEnabled = computed({
  get: () => config.value.dual_path_enabled !== false,
  set: (v: boolean) => {
    markUserEdit()
    config.value = { ...config.value, dual_path_enabled: v }
  },
})

const exitRegion = computed<VpnGameRegion>({
  get: () => (config.value.exit_region ?? config.value.region ?? 'auto') as VpnGameRegion,
  set: (v: VpnGameRegion) => {
    markUserEdit()
    config.value = { ...config.value, exit_region: v, region: v }
  },
})

const exitNodeId = computed({
  get: () => config.value.exit_node_id ?? null,
  set: (v: string | null) => {
    markUserEdit()
    const clean = v && v.trim() ? v.trim() : null
    // Clearing exit selector genuinely clears BOTH `exit_node_id` and `target_proxy` (`P1-10`).
    config.value = {
      ...config.value,
      exit_node_id: clean,
      target_proxy: clean,
    }
  },
})

const hasExplicitExitKey = computed(() => {
  const rec = config.value as unknown as Record<string, unknown>
  return Object.prototype.hasOwnProperty.call(rec, 'exit_node_id') && rec.exit_node_id !== undefined
})

const isExplicitNullExit = computed(
  () => hasExplicitExitKey.value && exitNodeId.value === null,
)

const legacyTargetProxy = computed({
  get: () => (isExplicitNullExit.value ? null : (config.value.target_proxy ?? null)),
  set: (v: string | null) => {
    markUserEdit()
    const clean = v && v.trim() ? v.trim() : null
    if (clean === null) {
      config.value = { ...config.value, exit_node_id: null, target_proxy: null }
      return
    }
    // P1-10: Never populate a non-empty `target_proxy` while `exit_node_id` is explicitly `null`
    // (which would otherwise violate explicit-null clearing semantics on save).
    if (isExplicitNullExit.value) {
      config.value = { ...config.value, exit_node_id: null, target_proxy: null }
      return
    }
    config.value = { ...config.value, target_proxy: clean }
  },
})

const pinDuringMatch = computed({
  get: () => config.value.pin_during_match !== false,
  set: (v: boolean) => {
    markUserEdit()
    config.value = { ...config.value, pin_during_match: v }
  },
})

function derivePolicyFromConfig(cfg: VpnGameBoostConfig): VpnGameFecPolicy {
  const raw = String(cfg.fec_policy ?? '').trim().toLowerCase()
  if (
    raw === 'adaptive' ||
    raw === 'rs_parity' ||
    raw === 'xor_parity' ||
    raw === 'dual_path_race' ||
    raw === 'staggered_burst' ||
    raw === 'off'
  ) {
    return raw
  }
  const fm = cfg.fec_mode?.mode
  if (fm === 'rs_parity') return 'rs_parity'
  if (fm === 'xor_parity') return 'xor_parity'
  if (fm === 'dual_duplicate' || fm === 'dual_path_race') return 'dual_path_race'
  if (fm === 'staggered_burst') return 'staggered_burst'
  if (fm === 'off') return 'off'
  return 'adaptive'
}

const fecPolicy = computed<VpnGameFecPolicy>(() => derivePolicyFromConfig(config.value))

const fecPolicyOptions = computed<Array<{ value: VpnGameFecPolicy; title: string }>>(() => [
  {
    value: 'adaptive',
    title: tr('智能自适应（推荐）', 'Adaptive (Recommended)'),
  },
  {
    value: 'rs_parity',
    title: tr('强力抗连续丢包', 'Strong burst recovery'),
  },
  {
    value: 'dual_path_race',
    title: tr('双线并发提速', 'Dual-path racing'),
  },
  {
    value: 'staggered_burst',
    title: tr('Wi-Fi 防抖双发', 'Wi-Fi anti-jitter'),
  },
  {
    value: 'xor_parity',
    title: tr('轻量丢包保护', 'Light packet protection'),
  },
  {
    value: 'off',
    title: tr('关闭（零额外流量）', 'Off (No overhead)'),
  },
])

function resolveFecParams(cfg: VpnGameBoostConfig): {
  rs_k: number
  rs_r: number
  xor_k: number
  stagger_ms: number
} {
  const fm = cfg.fec_mode
  const rs_k =
    cfg.rs_k ?? (fm?.mode === 'rs_parity' && typeof fm.k === 'number' ? fm.k : undefined) ?? 4
  const rs_r =
    cfg.rs_r ?? (fm?.mode === 'rs_parity' && typeof fm.r === 'number' ? fm.r : undefined) ?? 2
  const xor_k =
    cfg.xor_k ??
    (fm?.mode === 'xor_parity' && typeof fm.group_size === 'number' ? fm.group_size : undefined) ??
    4
  const stagger_ms =
    cfg.stagger_ms ??
    (fm?.mode === 'staggered_burst' && typeof fm.stagger_ms === 'number'
      ? fm.stagger_ms
      : undefined) ??
    4
  return { rs_k, rs_r, xor_k, stagger_ms }
}

const rsProfileKey = computed(() => {
  const { rs_k, rs_r } = resolveFecParams(config.value)
  return `${rs_k}:${rs_r}`
})

const rsProfileOptions = computed(() => {
  const options = [
    { value: '4:2', title: tr('4:2 标准抗连丢（可恢复连续 2 包丢失）', '4:2 Standard (Recovers 2 consecutive drops)') },
    { value: '4:3', title: tr('4:3 极弱网强抗连丢（可恢复连续 3 包丢失）', '4:3 Extreme (Recovers 3 consecutive drops)') },
    { value: '6:2', title: tr('6:2 低带宽抗连丢（33% 冗余开销）', '6:2 Low-Overhead (33% redundancy)') },
  ]
  const current = rsProfileKey.value
  if (!options.some((opt) => opt.value === current)) {
    options.unshift({
      value: current,
      title: tr(`${current} 自定义 RS 冗余比例`, `${current} Custom RS Ratio`),
    })
  }
  return options
})

function setRsProfile(key: string) {
  markUserEdit()
  const [kRaw, rRaw] = key.split(':')
  const k = Number(kRaw) || 4
  const r = Number(rRaw) || 2
  config.value = {
    ...config.value,
    rs_k: k,
    rs_r: r,
    fec_mode: { mode: 'rs_parity', k, r },
  }
}

function setFecPolicy(policy: VpnGameFecPolicy) {
  markUserEdit()
  const { rs_k, rs_r, xor_k, stagger_ms } = resolveFecParams(config.value)
  let nextFecMode: VpnGameFecMode
  if (policy === 'xor_parity') {
    nextFecMode = { mode: 'xor_parity', group_size: xor_k }
  } else if (policy === 'rs_parity') {
    nextFecMode = { mode: 'rs_parity', k: rs_k, r: rs_r }
  } else if (policy === 'dual_path_race') {
    nextFecMode = { mode: 'dual_duplicate' }
  } else if (policy === 'staggered_burst') {
    nextFecMode = { mode: 'staggered_burst', stagger_ms }
  } else if (policy === 'adaptive') {
    nextFecMode = { mode: 'adaptive' }
  } else {
    nextFecMode = { mode: 'off' }
  }
  config.value = {
    ...config.value,
    fec_policy: policy,
    rs_k,
    rs_r,
    xor_k,
    stagger_ms,
    fec_mode: nextFecMode,
  }
}

// NEVER guess `pure_rust_native` or `stopped` ("Ready") when daemon telemetry is absent (`P1-11`).
const effectiveEngineMode = computed<
  'pure_rust_native' | 'coexist_with_mihomo' | 'stopped' | 'unavailable'
>(() => {
  const telemetry = config.value.telemetry
  if (!telemetry) {
    return 'unavailable'
  }
  const mode = telemetry.engine_mode
  if (mode === 'pure_rust_native' || mode === 'coexist_with_mihomo' || mode === 'stopped') {
    return mode
  }
  return 'unavailable'
})

const engineBadgeColor = computed(() => {
  if (effectiveEngineMode.value === 'pure_rust_native') return 'success'
  if (effectiveEngineMode.value === 'coexist_with_mihomo') return 'primary'
  if (effectiveEngineMode.value === 'unavailable') return 'warning'
  return 'default'
})

const engineBadgeIcon = computed(() => {
  if (effectiveEngineMode.value === 'pure_rust_native') return 'mdi-lightning-bolt'
  if (effectiveEngineMode.value === 'coexist_with_mihomo') return 'mdi-layers-triple-outline'
  if (effectiveEngineMode.value === 'unavailable') return 'mdi-help-circle-outline'
  return 'mdi-power-standby'
})

const engineBadgeLabel = computed(() => {
  if (effectiveEngineMode.value === 'pure_rust_native') {
    return tr('加速已开启', 'Boost on')
  }
  if (effectiveEngineMode.value === 'coexist_with_mihomo') {
    return tr('加速已开启 · 与 VPN 共存', 'Boost on · With VPN')
  }
  if (effectiveEngineMode.value === 'unavailable') {
    return tr('状态暂不可用', 'Status unavailable')
  }
  return tr('加速未开启', 'Boost off')
})

const engineSubtitleText = computed(() => {
  if (effectiveEngineMode.value === 'pure_rust_native') {
    return tr(
      '游戏流量正在通过独立低延迟通道转发，与日常 VPN 互不影响。',
      'Game traffic is flowing through the dedicated low-latency tunnel.',
    )
  }
  if (effectiveEngineMode.value === 'coexist_with_mihomo') {
    return tr(
      '游戏流量使用独立入口与锁定区服出口，日常浏览器与 VPN 互不干扰。',
      'Game traffic uses its independent entry and locked exit alongside your daily VPN.',
    )
  }
  if (effectiveEngineMode.value === 'unavailable') {
    return tr(
      '尚未收到本机加速服务上报的状态，请确认服务正在运行。',
      'No live accelerator status reported by the local service yet.',
    )
  }
  return tr(
    '选择游戏与区服出口即可开启，无需依赖日常 VPN。',
    'Pick a game and server exit to start — works completely independently of VPN.',
  )
})

const availablePresets = computed(() =>
  config.value.presets && config.value.presets.length > 0
    ? config.value.presets
    : [...DEFAULT_GAME_BOOST_PRESETS],
)

const regionOptions = computed<Array<{ value: VpnGameRegion; title: string }>>(() => [
  { value: 'auto', title: t('mh.vpn.gameBoost.regions.auto') },
  { value: 'hk', title: t('mh.vpn.gameBoost.regions.hk') },
  { value: 'jp', title: t('mh.vpn.gameBoost.regions.jp') },
  { value: 'sg', title: t('mh.vpn.gameBoost.regions.sg') },
  { value: 'us_west', title: t('mh.vpn.gameBoost.regions.us_west') },
  { value: 'eu', title: t('mh.vpn.gameBoost.regions.eu') },
])

function formatNodeOptionTitle(n: VpnGameNodeOption): string {
  const parts = [n.name || n.id]
  if (n.region) parts.push(`[${n.region.toUpperCase()}]`)
  if (typeof n.rtt_ms === 'number' && Number.isFinite(n.rtt_ms)) {
    parts.push(`${n.rtt_ms.toFixed(0)} ms`)
  }
  return parts.join(' ')
}

const entryNodeItems = computed(() => {
  const list = (config.value.available_entries ?? []).map((n) => ({
    value: n.id,
    title: formatNodeOptionTitle(n),
  }))
  if (config.value.primary_entry_id && !list.some((i) => i.value === config.value.primary_entry_id)) {
    list.unshift({ value: config.value.primary_entry_id, title: config.value.primary_entry_id })
  }
  return list
})

const backupEntryNodeItems = computed(() => {
  const list = entryNodeItems.value.filter((i) => i.value !== primaryEntryId.value)
  if (config.value.backup_entry_id && !list.some((i) => i.value === config.value.backup_entry_id)) {
    list.unshift({ value: config.value.backup_entry_id, title: config.value.backup_entry_id })
  }
  return list
})

const exitNodeItems = computed(() => {
  const fromTopo = (config.value.available_exits ?? []).map((n) => ({
    value: n.id,
    title: formatNodeOptionTitle(n),
  }))
  const seen = new Set(fromTopo.map((i) => i.value))
  for (const name of props.proxyNodes) {
    if (!seen.has(name) && !name.includes('/') && !name.includes('\\')) {
      fromTopo.push({ value: name, title: name })
      seen.add(name)
    }
  }
  if (config.value.exit_node_id && !seen.has(config.value.exit_node_id)) {
    fromTopo.unshift({ value: config.value.exit_node_id, title: config.value.exit_node_id })
  }
  return fromTopo
})

const activePathSummary = computed(() => {
  const tel = config.value.telemetry
  const p = tel?.active_primary_entry ?? config.value.primary_entry_id
  const b = tel?.active_backup_entry ?? (dualPathEnabled.value ? config.value.backup_entry_id : null)
  const ex = tel?.active_exit_node ?? config.value.exit_node_id
  if (!p && !ex) return ''
  const entryPart = b ? `[${p || 'auto'} + ${b}]` : `[${p || 'auto'}]`
  const exitPart = `[${ex || exitRegion.value.toUpperCase()}]`
  return `${entryPart} → ${exitPart}`
})

const formattedLossMetric = computed(() => {
  const tel = config.value.telemetry
  const raw = tel?.raw_loss_pct ?? tel?.loss_pct
  const eff = tel?.effective_loss_pct
  if (raw != null && eff != null) {
    return `${raw.toFixed(1)}% → ${eff.toFixed(1)}%`
  }
  if (raw != null) return `${raw.toFixed(1)}%`
  if (eff != null) return `${eff.toFixed(1)}%`
  return '—'
})

const fecRecoveryLabel = computed(() => {
  const tel = config.value.telemetry
  const recovered = tel?.fec_recovered_packets
  const rate = tel?.fec_recovery_rate_pct
  if (typeof recovered === 'number' && recovered > 0) {
    const base = t('mh.vpn.gameBoost.fecRecoveredPackets', { count: recovered })
    return typeof rate === 'number' && rate > 0 ? `${base} (${rate.toFixed(0)}%)` : base
  }
  if (
    tel?.raw_loss_pct != null &&
    tel?.effective_loss_pct != null &&
    tel.raw_loss_pct > tel.effective_loss_pct
  ) {
    return t('mh.vpn.gameBoost.fecEffectiveShort')
  }
  return ''
})

const proxyNodeOptions = computed(() => props.proxyNodes)

const rttDeltaText = computed(() => {
  const rtt = config.value.telemetry?.rtt_ms
  const direct = config.value.telemetry?.direct_rtt_ms
  if (rtt == null || direct == null || direct <= 0) return ''
  const diff = Math.round(direct - rtt)
  if (diff <= 0) return ''
  return t('mh.vpn.gameBoost.rttImproved', { ms: diff })
})

function normalizeNatKey(raw?: string | null): string {
  const s = String(raw || '').trim().toLowerCase()
  if (!s) return 'unknown'
  if (s === 'nat-a' || s === 'nat_a' || s === 'open' || s === 'full_cone') return 'full_cone'
  if (s === 'nat-b' || s === 'nat_b' || s === 'restricted' || s === 'moderate') return 'restricted'
  if (s === 'nat-c' || s === 'nat_c' || s === 'port_restricted') return 'port_restricted'
  if (s === 'nat-d' || s === 'nat_d' || s === 'symmetric' || s === 'strict') return 'symmetric'
  return s
}

const natDisplayLabel = computed(() => {
  const tel = config.value.telemetry
  if (tel?.nat_label && tel.nat_label.trim()) return tel.nat_label.trim()
  const key = normalizeNatKey(tel?.nat_type)
  const i18nKey = `mh.vpn.gameBoost.nat.${key}`
  return te(i18nKey) ? t(i18nKey) : (tel?.nat_type || t('mh.vpn.gameBoost.nat.unknown'))
})

const natBadgeColor = computed(() => {
  const nat = normalizeNatKey(config.value.telemetry?.nat_type)
  if (nat === 'full_cone') return 'success'
  if (nat === 'restricted' || nat === 'port_restricted') return 'warning'
  if (nat === 'symmetric') return 'error'
  return 'default'
})

const natBehaviorDetail = computed(() => {
  const tel = config.value.telemetry
  const map = tel?.nat_mapping
  const filt = tel?.nat_filtering
  if (!map && !filt) return ''
  if (map === 'unknown' && filt === 'unknown') return ''
  return `M:${map ?? '—'} · F:${filt ?? '—'}`
})

const bulkCdnBypassLabel = computed(() => {
  const count = config.value.telemetry?.bulk_cdn_bypassed_packets
  if (typeof count === 'number' && count > 0) {
    return tr(`已分流 ${count} 包`, `${count} pkts bypassed`)
  }
  return tr('已开启保护', 'Active')
})

function formatMs(val?: number | null): string {
  if (val == null || !Number.isFinite(val)) return '—'
  return `${val.toFixed(1)} ms`
}

function formatScore(val?: number | null): string {
  if (val == null || !Number.isFinite(val)) return '—'
  return val.toFixed(1)
}

function selectPreset(id: string) {
  markUserEdit()
  config.value = { ...config.value, active_preset_id: id }
  const found = availablePresets.value.find((p) => p.id === id)
  if (found && found.processes.length > 0 && customProcessesText.value.trim() === '') {
    customProcessesText.value = found.processes.join(', ')
  }
}

function normalizeExitPair(
  raw: VpnGameBoostConfig,
): { hasExplicitExit: boolean; exit_node_id: string | null; target_proxy: string | null } {
  const record = raw as unknown as Record<string, unknown>
  const hasExplicitExit =
    Object.prototype.hasOwnProperty.call(record, 'exit_node_id') &&
    record.exit_node_id !== undefined
  // P1-10: Explicit `exit_node_id: null` or `""` clears BOTH `exit_node_id` and stale `target_proxy`.
  if (
    hasExplicitExit &&
    (record.exit_node_id === null || String(record.exit_node_id).trim() === '')
  ) {
    return { hasExplicitExit: true, exit_node_id: null, target_proxy: null }
  }
  const cleanExit =
    typeof raw.exit_node_id === 'string' && raw.exit_node_id.trim()
      ? raw.exit_node_id.trim()
      : null
  const cleanTargetProxy =
    typeof raw.target_proxy === 'string' && raw.target_proxy.trim()
      ? raw.target_proxy.trim()
      : null
  return { hasExplicitExit, exit_node_id: cleanExit, target_proxy: cleanTargetProxy }
}

function normalizeLoadedConfig(res: VpnGameBoostConfig): VpnGameBoostConfig {
  const derivedPolicy = derivePolicyFromConfig(res)
  const { rs_k, rs_r, xor_k, stagger_ms } = resolveFecParams(res)
  const region = (res.exit_region ?? res.region ?? 'auto') as VpnGameRegion
  const exitPair = normalizeExitPair(res)
  const normalized: VpnGameBoostConfig = {
    ...res,
    standalone_without_vpn: true,
    entry_mode: res.entry_mode ?? 'auto',
    primary_entry_id: res.primary_entry_id ?? null,
    backup_entry_id: res.backup_entry_id ?? null,
    dual_path_enabled: res.dual_path_enabled ?? true,
    exit_region: region,
    region,
    exit_node_id: exitPair.exit_node_id,
    target_proxy: exitPair.target_proxy,
    pin_during_match: res.pin_during_match ?? true,
    fec_policy: derivedPolicy,
    rs_k,
    rs_r,
    xor_k,
    stagger_ms,
    fec_mode: res.fec_mode ?? { mode: 'off' },
    presets: res.presets?.length ? res.presets : [...DEFAULT_GAME_BOOST_PRESETS],
    available_entries: res.available_entries ?? [],
    available_exits: res.available_exits ?? [],
    engine_mode: res.telemetry ? (res.telemetry.engine_mode ?? res.engine_mode ?? 'unavailable') : 'unavailable',
    telemetry: res.telemetry ?? null,
  }
  if (!exitPair.hasExplicitExit && exitPair.target_proxy !== null) {
    delete normalized.exit_node_id
  }
  return normalized
}

function resetStateForScopeOrAccount() {
  sessionFenceGen += 1
  configRevision += 1
  loadSeq += 1
  saveSeq += 1
  probeSeq += 1
  loading.value = false
  saving.value = false
  probing.value = false
  error.value = ''
  notice.value = ''
  confirmedConfig = null
  config.value = createDefaultGameBoostConfig()
  customProcessesText.value = ''
  customCidrsText.value = ''
}

async function loadConfig() {
  const startScope = props.deviceScopeKey
  const reqFence = sessionFenceGen
  const reqSeq = ++loadSeq
  const startRev = configRevision
  loading.value = true
  try {
    const res = props.loadGameBoost
      ? await props.loadGameBoost()
      : await getPlatformAdapter().localVpn.getGameBoost()
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqSeq !== loadSeq ||
      configRevision !== startRev
    ) {
      return
    }
    configRevision += 1
    const normalized = normalizeLoadedConfig(res)
    config.value = normalized
    confirmedConfig = { ...normalized }
    customProcessesText.value = (res.custom_processes ?? []).join(', ')
    customCidrsText.value = (res.custom_cidrs ?? []).join(', ')
  } catch {
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqSeq !== loadSeq ||
      configRevision !== startRev
    ) {
      return
    }
    // P1-11: Failed GET MUST leave engine status as 'unavailable' with null telemetry,
    // NEVER reporting 'stopped' ("Pure-Rust Engine Ready").
    config.value = {
      ...config.value,
      engine_mode: 'unavailable',
      telemetry: null,
    }
  } finally {
    if (
      startScope === props.deviceScopeKey &&
      reqFence === sessionFenceGen &&
      reqSeq === loadSeq
    ) {
      loading.value = false
    }
  }
}

async function saveConfig(rollbackSnapshot?: VpnGameBoostConfig) {
  const startScope = props.deviceScopeKey
  const reqFence = sessionFenceGen
  const reqSaveSeq = ++saveSeq
  const saveRev = ++configRevision
  const prevConfig: VpnGameBoostConfig = rollbackSnapshot ?? { ...config.value }
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const customProcesses = customProcessesText.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    const customCidrs = customCidrsText.value
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    const region = exitRegion.value
    const activePolicy = fecPolicy.value
    const { rs_k, rs_r, xor_k, stagger_ms } = resolveFecParams(config.value)
    const resolvedFecMode: VpnGameFecMode =
      activePolicy === 'rs_parity'
        ? { mode: 'rs_parity', k: rs_k, r: rs_r }
        : activePolicy === 'xor_parity'
          ? { mode: 'xor_parity', group_size: xor_k }
          : activePolicy === 'staggered_burst'
            ? { mode: 'staggered_burst', stagger_ms }
            : activePolicy === 'dual_path_race'
              ? { mode: 'dual_duplicate' }
              : activePolicy === 'adaptive'
                ? { mode: 'adaptive' }
                : { mode: 'off' }
    const cleanExitNodeId = exitNodeId.value
    const explicitExitPresent = hasExplicitExitKey.value
    const rawCleanTargetProxy =
      typeof config.value.target_proxy === 'string' && config.value.target_proxy.trim()
        ? config.value.target_proxy.trim()
        : null
    // P1-10: When `exit_node_id` is explicitly `null`, NEVER convert it to legacy omission
    // and NEVER preserve a non-null `target_proxy` alongside explicit `exit_node_id: null`.
    const cleanTargetProxy =
      explicitExitPresent && cleanExitNodeId === null ? null : rawCleanTargetProxy
    const payload: VpnGameBoostConfig = {
      ...config.value,
      standalone_without_vpn: true,
      entry_mode: entryMode.value,
      primary_entry_id: primaryEntryId.value,
      backup_entry_id: backupEntryId.value,
      dual_path_enabled: dualPathEnabled.value,
      exit_region: region,
      region,
      exit_node_id: cleanExitNodeId,
      target_proxy: cleanTargetProxy,
      pin_during_match: pinDuringMatch.value,
      fec_policy: activePolicy,
      fec_mode: resolvedFecMode,
      rs_k,
      rs_r,
      xor_k,
      stagger_ms,
      custom_processes: customProcesses,
      custom_cidrs: customCidrs,
    }
    if (!explicitExitPresent && cleanExitNodeId === null && cleanTargetProxy !== null) {
      delete payload.exit_node_id
    }
    const saved = props.saveGameBoost
      ? await props.saveGameBoost(payload)
      : await getPlatformAdapter().localVpn.saveGameBoost(payload)
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqSaveSeq !== saveSeq
    ) {
      return
    }
    const userEditedDuringSave = configRevision !== saveRev
    // P1-15: Increment configRevision AGAIN immediately after save resolves so any probe
    // started during the pending save interval fails `configRevision !== startConfigRev`
    // and is discarded completely.
    configRevision += 1
    if (userEditedDuringSave) {
      // User made newer edits while save was in flight: refresh live telemetry without clobbering edits (`P1-15`).
      const nextTelemetry = saved.telemetry ?? config.value.telemetry ?? null
      config.value = {
        ...config.value,
        engine_mode: nextTelemetry
          ? (nextTelemetry.engine_mode ?? saved.engine_mode ?? 'unavailable')
          : 'unavailable',
        available_entries: saved.available_entries ?? config.value.available_entries,
        available_exits: saved.available_exits ?? config.value.available_exits,
        telemetry: nextTelemetry,
      }
      return
    }
    const normalizedSaved = normalizeLoadedConfig(saved)
    config.value = normalizedSaved
    confirmedConfig = { ...normalizedSaved }
    customProcessesText.value = (saved.custom_processes ?? []).join(', ')
    customCidrsText.value = (saved.custom_cidrs ?? []).join(', ')
    notice.value = t('mh.vpn.gameBoost.saved')
  } catch (e) {
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqSaveSeq !== saveSeq
    ) {
      return
    }
    if (configRevision === saveRev) {
      config.value = prevConfig
    }
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (
      startScope === props.deviceScopeKey &&
      reqFence === sessionFenceGen &&
      reqSaveSeq === saveSeq
    ) {
      saving.value = false
    }
  }
}

async function runRealProbe() {
  if (saving.value || loading.value || probing.value) {
    return
  }
  const startScope = props.deviceScopeKey
  const reqFence = sessionFenceGen
  const reqSeq = ++probeSeq
  const startConfigRev = configRevision
  probing.value = true
  error.value = ''
  notice.value = ''
  try {
    // Remote view MUST NEVER silently fall back to localVpn.probeGameBoost (`P1-13`)!
    const probeFn = props.isRemote
      ? props.probeGameBoost
      : (props.probeGameBoost ?? getPlatformAdapter().localVpn.probeGameBoost ?? null)
    if (!probeFn) {
      throw new Error(
        props.isRemote
          ? tr('实时 UDP/STUN 探测仅支持本机设备', 'Live UDP/STUN probe is local-device only')
          : tr('当前环境不支持实时 UDP/STUN 探测', 'Live UDP/STUN probe is unavailable in this environment'),
      )
    }
    const res = await probeFn({})
    // P1-15: Discard stale probe telemetry and engine_mode completely if scope, session,
    // probe sequence, OR configRevision (save/edit/reload) changed while probe was in flight!
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqSeq !== probeSeq ||
      configRevision !== startConfigRev
    ) {
      return
    }
    const nextTelemetry = res.telemetry ?? res.config?.telemetry ?? null
    if (nextTelemetry) {
      config.value = {
        ...config.value,
        engine_mode: nextTelemetry.engine_mode ?? config.value.engine_mode,
        telemetry: nextTelemetry,
      }
    }
    if (res.ok === false) {
      error.value =
        res.notes && res.notes.length > 0
          ? res.notes.join('; ')
          : tr('UDP/STUN 实测未获取到有效响应', 'UDP/STUN probe did not collect live measurements')
    } else {
      notice.value = tr('已完成实时 UDP 延迟与 RFC 5780 STUN NAT 实测', 'Live UDP latency & RFC 5780 STUN NAT probe completed')
    }
  } catch (e) {
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqSeq !== probeSeq ||
      configRevision !== startConfigRev
    ) {
      return
    }
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (
      startScope === props.deviceScopeKey &&
      reqFence === sessionFenceGen &&
      reqSeq === probeSeq
    ) {
      probing.value = false
    }
  }
}

function onAccountReset() {
  resetStateForScopeOrAccount()
}

watch(
  [() => props.deviceScopeKey, () => props.loadGameBoost],
  ([nextScope], [prevScope]) => {
    if (prevScope !== undefined && nextScope !== prevScope) {
      resetStateForScopeOrAccount()
    } else {
      sessionFenceGen += 1
      configRevision += 1
      loadSeq += 1
      saveSeq += 1
      probeSeq += 1
    }
    void loadConfig()
  },
)

watch(
  () => props.refreshEpoch,
  (next, prev) => {
    if (prev !== undefined && next !== prev && !saving.value) {
      void loadConfig()
    }
  },
)

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('mh:account-cleared', onAccountReset)
    window.addEventListener('mh:session-ended', onAccountReset)
  }
  void loadConfig()
})

onUnmounted(() => {
  sessionFenceGen += 1
  if (typeof window !== 'undefined') {
    window.removeEventListener('mh:account-cleared', onAccountReset)
    window.removeEventListener('mh:session-ended', onAccountReset)
  }
})
</script>

<style scoped>
.gb-hero-card {
  border-radius: 12px;
}
.gb-hero-icon {
  width: 42px;
  height: 42px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: rgba(var(--v-theme-primary), 0.1);
}
.gb-path-strip {
  padding: 8px 12px;
  border-radius: 8px;
  background: rgba(var(--v-theme-primary), 0.05);
  border: 1px solid rgba(var(--v-theme-primary), 0.16);
}
.gb-telemetry-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(132px, 1fr));
  gap: 10px;
}
.gb-metric {
  padding: 10px 12px;
  border-radius: 10px;
  background: rgba(var(--v-theme-on-surface), 0.03);
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
</style>
