<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  MeshHarbor 8.6.0 UU-Accelerator-Inspired, Apple HIG Light & Dark Game Accelerator Console.
  - Operates independently even when daily Mihomo VPN is OFF (`pure_rust_native`),
    or in conflict-free coexistence when Mihomo VPN is ON (`coexist_with_mihomo`).
  - Curated 22-game + Custom preset library with Scheme A local game auto-discovery
    (local Steam `data:image/` covers — zero external CDN requests) and native `.exe` picker.
  - Mature 4-card real-time telemetry monitor + live real-sample SVG sparkline (never fake data).
  - Clean superadmin-granted Entry × Pinned Exit selector + collapsible Advanced Settings panel.
  - Preserves all P1-10..P1-15 safety, CAS, revision fencing, and fail-closed invariants.
-->
<template>
  <div class="gb-root d-flex flex-column ga-3" data-testid="vpn-game-boost-tab">
    <!-- ═══════════════════════════════════════════════════════════════════════
         1. UU-STYLE ACTIVE BOOST HERO + 4 TELEMETRY CARDS + REAL-SAMPLE SPARKLINE
    ═══════════════════════════════════════════════════════════════════════ -->
    <v-card variant="outlined" rounded="lg" class="pa-4 gb-hero-card" data-testid="game-boost-engine-banner">
      <!-- Top Hero Row: Selected Game Identity + Live Status + Primary CTA -->
      <div class="gb-hero-top">
        <div class="d-flex align-center ga-3 min-width-0">
          <div class="gb-hero-emblem" :class="{ 'is-active': config.enabled }">
            <img
              v-if="activeGameCoverUrl"
              :src="activeGameCoverUrl"
              :alt="activeGameLabel"
              class="gb-hero-cover"
            />
            <SfIcon v-else-if="activePresetMeta?.id === 'custom'" name="sliders" :size="20" />
            <span v-else class="gb-hero-monogram mh-mono">
              {{ activePresetMeta?.monogram || 'GB' }}
            </span>
          </div>
          <div class="min-width-0">
            <div class="d-flex align-center flex-wrap ga-2">
              <span class="text-subtitle-1 font-weight-semibold text-truncate" data-testid="game-boost-active-game">
                {{ activeGameLabel }}
              </span>
              <span v-if="activeCategoryLabel" class="gb-cat-pill">
                {{ activeCategoryLabel }}
              </span>
              <v-chip
                size="x-small"
                :color="engineBadgeColor"
                variant="tonal"
                class="font-weight-medium"
                data-testid="game-boost-engine-badge"
              >
                <span class="gb-status-dot mr-1" :class="`gb-status-dot--${engineBadgeColor}`" />
                {{ engineBadgeLabel }}
              </v-chip>
              <span
                v-if="isBoostActivelyRunning && formattedSessionElapsed"
                class="gb-elapsed-pill mh-mono mh-tabular"
                data-testid="game-boost-session-elapsed"
              >
                {{ formattedSessionElapsed }}
              </span>
            </div>
            <div class="text-caption text-medium-emphasis mt-1">
              {{ engineSubtitleText }}
            </div>
          </div>
        </div>

        <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
          <v-btn
            :color="config.enabled ? 'error' : 'primary'"
            :variant="config.enabled ? 'tonal' : 'flat'"
            size="small"
            :loading="saving"
            :disabled="loading"
            :aria-pressed="config.enabled"
            data-testid="game-boost-enable-toggle"
            @click="onToggleEnabled(!config.enabled)"
          >
            <template #prepend>
              <SfIcon :name="config.enabled ? 'stop' : 'bolt'" :size="14" />
            </template>
            {{ config.enabled ? tr('停止加速', 'Stop Boost') : tr('一键加速', 'Boost Now') }}
          </v-btn>
        </div>
      </div>

      <!-- Active Game Path Strip + Probe Action -->
      <div
        v-if="activePathSummary"
        class="gb-path-strip d-flex align-center justify-space-between flex-wrap ga-2 mt-3 mb-3"
        data-testid="game-boost-active-path"
      >
        <div class="d-flex align-center flex-wrap ga-2 text-caption min-width-0">
          <SfIcon name="forwards" :size="15" class="text-medium-emphasis" />
          <span class="font-weight-medium">{{ tr('当前加速链路', 'Active Game Path') }}:</span>
          <span class="text-medium-emphasis">{{ activeGameLabel }} →</span>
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
          :loading="probing"
          :disabled="probeUnavailable || probing || saving || loading"
          :title="probeUnavailable ? tr('实时延迟与 NAT 检测仅支持本机设备', 'Live latency & NAT probe is local-device only') : undefined"
          data-testid="game-boost-probe-btn"
          @click="runRealProbe"
        >
          <template #prepend>
            <SfIcon name="monitoring" :size="13" />
          </template>
          {{ tr('检测延迟与 NAT', 'Test Latency & NAT') }}
        </v-btn>
      </div>
      <div v-else class="d-flex justify-end mt-2 mb-3">
        <v-btn
          size="x-small"
          color="primary"
          variant="tonal"
          :loading="probing"
          :disabled="probeUnavailable || probing || saving || loading"
          :title="probeUnavailable ? tr('实时延迟与 NAT 检测仅支持本机设备', 'Live latency & NAT probe is local-device only') : undefined"
          data-testid="game-boost-probe-btn"
          @click="runRealProbe"
        >
          <template #prepend>
            <SfIcon name="monitoring" :size="13" />
          </template>
          {{ tr('检测延迟与 NAT', 'Test Latency & NAT') }}
        </v-btn>
      </div>

      <!-- 4 Mature Telemetry Cards (Apple HIG zero-false-red semantic scale, tabular-nums) -->
      <div class="gb-telemetry-grid" data-testid="game-boost-telemetry">
        <!-- Card 1: Real-time Latency + Reduction Delta + Direct Baseline -->
        <div class="gb-metric">
          <div class="gb-metric-head">
            <span class="text-caption text-medium-emphasis">{{ tr('实时延迟', 'Live Latency') }}</span>
            <span v-if="rttDeltaBadgeText" class="gb-delta-pill mh-tabular" data-testid="game-boost-rtt-delta">
              {{ rttDeltaBadgeText }}
            </span>
          </div>
          <div class="gb-metric-value mh-tabular" :class="rttValueToneClass" data-testid="game-boost-rtt">
            {{ formatMs(config.telemetry?.rtt_ms) }}
          </div>
          <div class="gb-metric-sub text-caption text-medium-emphasis mh-tabular">
            {{ tr('直连基准', 'Direct') }}:
            <span class="font-weight-medium" data-testid="game-boost-direct-rtt">
              {{ formatMs(config.telemetry?.direct_rtt_ms) }}
            </span>
          </div>
        </div>

        <!-- Card 2: Packet Loss & FEC Recovery -->
        <div class="gb-metric">
          <div class="gb-metric-head">
            <span class="text-caption text-medium-emphasis">{{ tr('丢包与恢复', 'Loss & Recovery') }}</span>
            <span v-if="fecRecoveryLabel" class="gb-delta-pill mh-tabular" data-testid="game-boost-fec-loss">
              {{ fecRecoveryLabel }}
            </span>
          </div>
          <div class="gb-metric-value mh-tabular" data-testid="game-boost-loss">
            {{ formattedLossMetric }}
          </div>
          <div v-if="hasLossBar" class="gb-loss-bars" aria-hidden="true">
            <div class="gb-loss-track">
              <div class="gb-loss-raw" :style="{ width: `${rawLossBarPct}%` }" />
              <div class="gb-loss-eff" :style="{ width: `${effLossBarPct}%` }" />
            </div>
          </div>
          <div class="gb-metric-sub text-caption text-medium-emphasis">
            {{ tr('原始链路丢包 → 实效丢包', 'Raw link loss → Effective loss') }}
          </div>
        </div>

        <!-- Card 3: Jitter & Stability -->
        <div class="gb-metric">
          <div class="gb-metric-head">
            <span class="text-caption text-medium-emphasis">{{ tr('网络抖动与稳定度', 'Jitter & Stability') }}</span>
            <v-chip
              v-if="stabilityBadge"
              size="x-small"
              :color="stabilityBadge.color"
              variant="tonal"
              class="font-weight-semibold"
            >
              {{ stabilityBadge.label }}
            </v-chip>
          </div>
          <div class="gb-metric-value mh-tabular" :class="jitterToneClass" data-testid="game-boost-jitter">
            {{ formatMs(config.telemetry?.jitter_ms) }}
          </div>
          <div class="gb-metric-sub text-caption text-medium-emphasis mh-tabular">
            {{ tr('综合稳定分', 'Stability') }}:
            <span class="font-weight-medium" data-testid="game-boost-score">
              {{ formatScore(config.telemetry?.game_score) }}
            </span>
            <span class="ml-1 opacity-75">({{ tr('越低越稳', 'lower is better') }})</span>
          </div>
        </div>

        <!-- Card 4: NAT Type & Bulk CDN Split -->
        <div class="gb-metric">
          <div class="gb-metric-head">
            <span class="text-caption text-medium-emphasis">{{ tr('NAT 类型与分流', 'NAT & Split') }}</span>
          </div>
          <div class="mt-1 mb-1" data-testid="game-boost-nat">
            <v-chip size="small" :color="natBadgeColor" variant="tonal" class="font-weight-semibold">
              {{ natDisplayLabel }}
            </v-chip>
          </div>
          <div
            v-if="natBehaviorDetail"
            class="text-caption text-medium-emphasis mh-mono text-truncate"
            data-testid="game-boost-nat-detail"
          >
            {{ natBehaviorDetail }}
          </div>
          <div
            v-if="config.telemetry?.bulk_cdn_bypassed_packets"
            class="gb-cdn-note text-caption mh-tabular mt-1 d-flex align-center ga-1"
            data-testid="game-boost-cdn-bypass"
          >
            <v-icon size="13" color="success">mdi-download-outline</v-icon>
            <span>{{ tr('更新直连分流', 'CDN bypass') }}: {{ bulkCdnBypassLabel }}</span>
          </div>
          <div v-else-if="!natBehaviorDetail" class="gb-metric-sub text-caption text-medium-emphasis">
            {{ tr('点击上方检测实时 NAT 映射', 'Run probe to measure live NAT') }}
          </div>
        </div>
      </div>

      <!-- Live Latency & Loss Trend Sparkline (Real Samples Only — Zero Fabricated Data) -->
      <div class="gb-spark-card mt-3" data-testid="game-boost-sparkline">
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-1">
          <span class="text-caption font-weight-medium text-medium-emphasis">
            {{ tr('实时延迟与丢包趋势', 'Live Latency & Packet-Loss Trend') }}
          </span>
          <div class="d-flex align-center ga-3 text-caption text-medium-emphasis mh-tabular">
            <span class="d-inline-flex align-center ga-1">
              <span class="gb-legend-dot gb-legend-dot--boost" />
              {{ tr('加速延迟', 'Boosted') }}
            </span>
            <span class="d-inline-flex align-center ga-1">
              <span class="gb-legend-dot gb-legend-dot--direct" />
              {{ tr('直连基准', 'Direct') }}
            </span>
            <span v-if="telemetryHistory.length > 0">
              {{ telemetryHistory.length }} {{ tr('次采样', 'samples') }}
            </span>
          </div>
        </div>

        <svg
          v-if="sparklineGeometry"
          class="gb-spark-svg"
          viewBox="0 0 600 72"
          preserveAspectRatio="none"
          role="img"
          :aria-label="tr('实时游戏延迟趋势图', 'Live game latency trend chart')"
        >
          <line x1="0" y1="18" x2="600" y2="18" class="gb-spark-grid" />
          <line x1="0" y1="36" x2="600" y2="36" class="gb-spark-grid" />
          <line x1="0" y1="54" x2="600" y2="54" class="gb-spark-grid" />
          <polyline
            v-if="sparklineGeometry.directPoints"
            :points="sparklineGeometry.directPoints"
            class="gb-spark-line-direct"
          />
          <polyline
            :points="sparklineGeometry.boostPoints"
            class="gb-spark-line-boost"
          />
          <circle
            v-for="(pt, idx) in sparklineGeometry.lossMarkers"
            :key="idx"
            :cx="pt.x"
            :cy="pt.y"
            r="3"
            class="gb-spark-loss-dot"
          />
        </svg>
        <div v-else class="gb-spark-empty text-caption text-medium-emphasis">
          {{
            tr(
              '暂无足够实测样本（点击「检测延迟与 NAT」或在加速运行中自动累计真实曲线）',
              'Waiting for live samples — run Test Latency & NAT or keep Boost active to plot real history.',
            )
          }}
        </div>
      </div>
    </v-card>

    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- ═══════════════════════════════════════════════════════════════════════
         2. CLEAN SUPERADMIN-GRANTED ENTRY × EXIT NODE SELECTOR
    ═══════════════════════════════════════════════════════════════════════ -->
    <v-card variant="outlined" rounded="lg" class="pa-4" data-testid="game-boost-dual-selector">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div>
          <div class="text-subtitle-2 font-weight-semibold">
            {{ tr('接入入口与区服出口', 'Entry & Server Exit Nodes') }}
          </div>
          <div class="text-caption text-medium-emphasis">
            {{
              tr(
                '仅展示管理员为当前账号分配的加速节点，支持入口双线热备与对局内出口锁 IP。',
                'Shows nodes assigned to your account with automatic dual-path entry and locked match exit IP.',
              )
            }}
          </div>
        </div>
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

      <v-row dense>
        <!-- Left: Game Entry -->
        <v-col cols="12" md="6">
          <div class="gb-node-pane h-100">
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
              <div class="d-flex align-center ga-2">
                <SfIcon name="forwards" :size="15" class="text-medium-emphasis" />
                <span class="text-body-2 font-weight-semibold">{{ tr('接入入口', 'Game Entry') }}</span>
                <span class="gb-count-tag mh-tabular">
                  {{ entryNodeItems.length }} {{ tr('可用', 'nodes') }}
                </span>
              </div>
              <v-btn-toggle
                :model-value="entryMode"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented"
                data-testid="game-boost-entry-mode-toggle"
                @update:model-value="(v) => setEntryMode(String(v) as VpnGameEntryMode)"
              >
                <v-btn value="auto" size="x-small" data-testid="game-boost-entry-auto">
                  {{ tr('智能最优', 'Auto Best') }}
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
                  :label="tr('主入口', 'Primary Entry')"
                  data-testid="game-boost-primary-entry-select"
                >
                  <template #item="{ item, props: itemProps }">
                    <v-list-item v-bind="itemProps" :title="undefined">
                      <div class="d-flex align-center justify-space-between ga-2 w-100">
                        <div class="d-flex align-center ga-2 min-width-0">
                          <span
                            class="gb-node-dot"
                            :class="item.raw.online === false ? 'is-off' : 'is-on'"
                          />
                          <span class="text-body-2 text-truncate">{{ item.raw.name }}</span>
                          <span v-if="item.raw.region" class="gb-region-tag">{{ item.raw.region }}</span>
                        </div>
                        <span
                          v-if="item.raw.rttMs != null"
                          class="gb-rtt-inline mh-mono mh-tabular"
                          :class="nodeRttToneClass(item.raw.rttMs)"
                        >
                          {{ Math.round(item.raw.rttMs) }} ms
                        </span>
                      </div>
                    </v-list-item>
                  </template>
                </v-select>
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
                  :label="tr('热备入口', 'Backup Entry')"
                  data-testid="game-boost-backup-entry-select"
                />
              </v-col>
            </v-row>

            <div v-if="entryNodeItems.length === 0" class="text-caption text-medium-emphasis mb-2">
              {{ tr('当前账号尚未分配专属游戏入口节点，将由服务端按默认策略调度。', 'No dedicated entry nodes assigned yet — default routing applies.') }}
            </div>

            <v-switch
              v-model="dualPathEnabled"
              color="primary"
              density="compact"
              hide-details
              :label="tr('双入口并发提速与自动热备切换', 'Dual-path racing & warm failover')"
              data-testid="game-boost-dual-path-toggle"
            />
          </div>
        </v-col>

        <!-- Right: Game Exit -->
        <v-col cols="12" md="6">
          <div class="gb-node-pane h-100">
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
              <div class="d-flex align-center ga-2">
                <SfIcon name="network" :size="15" class="text-medium-emphasis" />
                <span class="text-body-2 font-weight-semibold">{{ tr('区服出口', 'Game Exit') }}</span>
                <span class="gb-count-tag mh-tabular">
                  {{ exitNodeItems.length }} {{ tr('可用', 'nodes') }}
                </span>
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
                  :label="tr('指定出口节点', 'Pinned Exit Node')"
                  data-testid="game-boost-exit-node-select"
                >
                  <template #item="{ item, props: itemProps }">
                    <v-list-item v-bind="itemProps" :title="undefined">
                      <div class="d-flex align-center justify-space-between ga-2 w-100">
                        <div class="d-flex align-center ga-2 min-width-0">
                          <span
                            class="gb-node-dot"
                            :class="item.raw.online === false ? 'is-off' : 'is-on'"
                          />
                          <span class="text-body-2 text-truncate">{{ item.raw.name }}</span>
                          <span v-if="item.raw.region" class="gb-region-tag">{{ item.raw.region }}</span>
                        </div>
                        <span
                          v-if="item.raw.rttMs != null"
                          class="gb-rtt-inline mh-mono mh-tabular"
                          :class="nodeRttToneClass(item.raw.rttMs)"
                        >
                          {{ Math.round(item.raw.rttMs) }} ms
                        </span>
                      </div>
                    </v-list-item>
                  </template>
                </v-select>
              </v-col>
            </v-row>

            <div v-if="exitNodeItems.length === 0" class="text-caption text-medium-emphasis mb-2">
              {{ tr('当前账号尚未分配专属游戏出口节点，请联系管理员在后台分配。', 'No dedicated exit nodes assigned yet — ask your administrator to grant access.') }}
            </div>

            <v-switch
              v-model="pinDuringMatch"
              color="primary"
              density="compact"
              hide-details
              :label="tr('对局中锁定出口 IP（切换入口不掉线）', 'Lock exit IP during match (stable IP on failover)')"
              data-testid="game-boost-pin-match-toggle"
            />
          </div>
        </v-col>
      </v-row>
    </v-card>

    <!-- ═══════════════════════════════════════════════════════════════════════
         3. UU-STYLE GAME LIBRARY (DETECTED LOCAL GAMES + 22 CURATED GAMES)
    ═══════════════════════════════════════════════════════════════════════ -->
    <v-card variant="outlined" rounded="lg" class="pa-4">
      <!-- Scheme A Local Installed Games Section (Local Desktop when games detected) -->
      <div
        v-if="!isRemote && detectedGames.length > 0"
        class="mb-4"
        data-testid="game-boost-detected-section"
      >
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
          <div class="d-flex align-center ga-2">
            <SfIcon name="laptop" :size="15" class="text-medium-emphasis" />
            <span class="text-subtitle-2 font-weight-semibold">
              {{ tr('我的游戏（本机已安装）', 'My Installed Games') }}
            </span>
            <span class="gb-count-tag mh-tabular">{{ detectedGames.length }}</span>
          </div>
          <v-btn
            size="x-small"
            variant="text"
            prepend-icon="mdi-refresh"
            :loading="scanningGames"
            data-testid="game-boost-rescan-btn"
            @click="scanLocalGameLibrary"
          >
            {{ tr('重新扫描', 'Rescan') }}
          </v-btn>
        </div>

        <div class="gb-detected-grid">
          <button
            v-for="game in detectedGames"
            :key="game.id"
            type="button"
            class="gb-detected-card"
            :class="{ 'is-selected': isDetectedGameSelected(game) }"
            :data-testid="`game-boost-detected-${game.id}`"
            @click="selectDetectedGame(game)"
          >
            <div class="gb-detected-cover-wrap">
              <img
                v-if="validLocalCoverUrl(game.cover_data_url)"
                :src="validLocalCoverUrl(game.cover_data_url)!"
                :alt="game.name"
                class="gb-detected-cover-img"
              />
              <div v-else class="gb-detected-fallback">
                <span class="gb-detected-monogram mh-mono">{{ detectedGameMonogram(game) }}</span>
              </div>
              <span class="gb-source-badge">{{ formatGameSource(game.source) }}</span>
              <span v-if="isDetectedGameSelected(game)" class="gb-check-dot" aria-hidden="true" />
            </div>
            <div class="gb-detected-meta">
              <div class="text-body-2 font-weight-semibold text-truncate">{{ game.name }}</div>
              <div class="text-caption text-medium-emphasis mh-mono text-truncate">
                {{ game.processes[0] || tr('已自动识别', 'Auto-detected') }}
              </div>
            </div>
          </button>
        </div>
        <v-divider class="mt-4" />
      </div>

      <!-- Curated 22-Game Library Header + Search + Local .exe Picker -->
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div class="d-flex align-center ga-2">
          <span class="text-subtitle-2 font-weight-semibold">
            {{ tr('预设游戏库', 'Game Library') }}
          </span>
          <span class="gb-count-tag mh-tabular">{{ filteredPresets.length }}</span>
        </div>

        <div class="d-flex align-center flex-wrap ga-2">
          <v-text-field
            v-model="gameSearch"
            density="compact"
            variant="outlined"
            hide-details
            clearable
            prepend-inner-icon="mdi-magnify"
            :placeholder="tr('搜索游戏或进程名…', 'Search game or .exe…')"
            class="gb-search-input"
            data-testid="game-boost-search"
          />
          <v-btn
            v-if="canPickExecutable"
            size="small"
            variant="tonal"
            color="primary"
            :loading="pickingExe"
            data-testid="game-boost-pick-exe-btn"
            @click="pickLocalGameExecutable"
          >
            <template #prepend>
              <SfIcon name="plus" :size="14" />
            </template>
            {{ tr('添加本地游戏', 'Add Local Game') }}
          </v-btn>
        </div>
      </div>

      <!-- Category Filter Pills (Clean macOS text pills — zero cartoon clipart) -->
      <div class="gb-cat-row mb-3" role="tablist" :aria-label="tr('游戏分类', 'Game Categories')">
        <button
          v-for="cat in GAME_PRESET_CATEGORIES"
          :key="cat.id"
          type="button"
          role="tab"
          :aria-selected="selectedCategory === cat.id"
          class="gb-cat-btn"
          :class="{ 'is-active': selectedCategory === cat.id }"
          :data-testid="`game-boost-cat-${cat.id}`"
          @click="selectedCategory = cat.id"
        >
          <span>{{ isZh ? cat.labelZh : cat.labelEn }}</span>
        </button>
      </div>

      <!-- Responsive Apple-Native Architectural Monogram Game Grid (ZERO rainbow cartoon boxes) -->
      <div v-if="filteredPresets.length > 0" class="gb-game-grid" data-testid="game-boost-presets">
        <button
          v-for="preset in filteredPresets"
          :key="preset.id"
          type="button"
          class="gb-game-card"
          :class="{ 'is-selected': config.active_preset_id === preset.id }"
          :data-testid="`game-boost-preset-${preset.id}`"
          @click="selectPreset(preset.id)"
        >
          <span
            class="gb-game-icon"
            :class="{
              'is-selected': config.active_preset_id === preset.id,
              'has-cover': Boolean(detectedCoverByPresetId.get(preset.id)),
            }"
          >
            <img
              v-if="detectedCoverByPresetId.get(preset.id)"
              :src="detectedCoverByPresetId.get(preset.id)!"
              :alt="presetDisplayName(preset)"
              class="gb-game-icon-img"
            />
            <SfIcon v-else-if="preset.id === 'custom'" name="sliders" :size="15" />
            <span v-else class="gb-game-monogram mh-mono">{{ preset.monogram }}</span>
          </span>
          <div class="gb-game-copy min-width-0">
            <div class="gb-game-name text-truncate">{{ presetDisplayName(preset) }}</div>
            <div class="gb-game-sub text-truncate">{{ preset.shortTag }}</div>
          </div>
          <span
            v-if="config.active_preset_id === preset.id"
            class="gb-card-selected-dot flex-shrink-0"
            aria-hidden="true"
          />
        </button>
      </div>
      <div v-else class="text-caption text-medium-emphasis text-center py-6">
        {{ tr('未找到匹配的游戏，可点击「添加本地游戏」或切换至「自定义游戏」。', 'No matching games found — try Add Local Game or Custom Game.') }}
      </div>
    </v-card>

    <!-- ═══════════════════════════════════════════════════════════════════════
         4. PROGRESSIVE DISCLOSURE — COLLAPSIBLE ADVANCED SETTINGS PANEL
         Uses `v-show` so controls stay mounted for reactivity & test parity.
    ═══════════════════════════════════════════════════════════════════════ -->
    <v-card variant="outlined" rounded="lg" class="gb-adv-card">
      <button
        type="button"
        class="gb-adv-header"
        :aria-expanded="advancedOpen"
        data-testid="game-boost-advanced-toggle"
        @click="advancedOpen = !advancedOpen"
      >
        <div class="d-flex align-center ga-2">
          <SfIcon name="sliders" :size="15" class="text-medium-emphasis" />
          <span class="text-subtitle-2 font-weight-semibold">{{ tr('高级设置', 'Advanced Settings') }}</span>
          <span class="text-caption text-medium-emphasis">
            {{ tr('抗丢包策略、UDP 直通、跳过 Fake-IP、自定义进程与 CIDR', 'Packet-loss recovery, UDP passthrough, Fake-IP bypass, custom processes & CIDRs') }}
          </span>
        </div>
        <v-icon size="18" class="text-medium-emphasis">
          {{ advancedOpen ? 'mdi-chevron-up' : 'mdi-chevron-down' }}
        </v-icon>
      </button>

      <div v-show="advancedOpen" class="gb-adv-body pa-4 pt-3" data-testid="game-boost-advanced-panel">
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

        <v-row v-if="fecPolicy === 'rs_parity'" dense class="mb-3">
          <v-col cols="12" class="d-flex align-center flex-wrap ga-4">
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
        <v-row dense>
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
      </div>
    </v-card>
  </div>
</template>

<script setup lang="ts">
import { computed, onActivated, onDeactivated, onMounted, onUnmounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import SfIcon from '@/components/common/SfIcon.vue'
import {
  GAME_PRESET_CATEGORIES,
  buildGameMonogram,
  findCuratedGamePreset,
  inferCuratedPresetFromProcesses,
  mergeGameBoostPresets,
  resolveBackendGameBoostSelection,
  type CuratedGamePreset,
  type GamePresetCategory,
} from '@/data/gamePresets'
import {
  DEFAULT_GAME_BOOST_PRESETS,
  getPlatformAdapter,
  type DetectedLocalGame,
  type VpnGameBoostConfig,
  type VpnGameEntryMode,
  type VpnGameFecMode,
  type VpnGameFecPolicy,
  type VpnGameNodeOption,
  type VpnGamePreset,
  type VpnGameProbeRequest,
  type VpnGameProbeResponse,
  type VpnGameRegion,
  type VpnGameTelemetry,
} from '@/platform'
import { meshLatencyTier } from '@/utils/latencyTone'

const MAX_SPARKLINE_SAMPLES = 30
const DATA_IMAGE_RE = /^data:image\/(?:png|jpe?g|webp|gif);base64,[A-Za-z0-9+/=]+$/i

interface TelemetrySample {
  rttMs: number
  directRttMs: number | null
  rawLossPct: number
  effLossPct: number
}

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
const isZh = computed(() => String(locale.value ?? '').toLowerCase().startsWith('zh'))
const loading = ref(false)
const saving = ref(false)
const probing = ref(false)
const scanningGames = ref(false)
const pickingExe = ref(false)
const error = ref('')
const notice = ref('')

// UI state: game library search, category filter, collapsible advanced panel,
// Scheme A detected local games, real-sample sparkline ring, and live session timer.
const gameSearch = ref('')
const selectedCategory = ref<'all' | GamePresetCategory>('all')
const advancedOpen = ref(false)
const detectedGames = ref<DetectedLocalGame[]>([])
const localDiscoverySupported = ref(false)
const backendAdvertisedPresets = ref<readonly VpnGamePreset[] | null>(null)
const preferredCuratedPresetId = ref<string | null>(null)
const telemetryHistory = ref<TelemetrySample[]>([])
const boostStartedAtMs = ref<number | null>(null)
const elapsedNowMs = ref<number>(Date.now())
let elapsedTimer: ReturnType<typeof setInterval> | null = null
let viewActive = true

// Session, device-scope, and monotonic config revision fences so account switches,
// same-mode device switches, or slow probes NEVER clobber newer state or unsaved edits (`P1-14`, `P1-15`)!
let sessionFenceGen = 0
let configRevision = 0
let loadSeq = 0
let saveSeq = 0
let probeSeq = 0
let scanSeq = 0

function tr(zh: string, en: string): string {
  return isZh.value ? zh : en
}

function validLocalCoverUrl(url?: string | null): string | null {
  if (!url || typeof url !== 'string') return null
  const trimmed = url.trim()
  // Scheme A strict guardrail: ONLY local `data:image/...` URIs, NEVER external http/https URLs!
  return DATA_IMAGE_RE.test(trimmed) ? trimmed : null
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
const canPickExecutable = computed(
  () =>
    !props.isRemote &&
    localDiscoverySupported.value &&
    typeof getPlatformAdapter().localVpn.pickGameExecutable === 'function',
)

function markUserEdit() {
  configRevision += 1
}

function recordTelemetrySample(tel?: VpnGameTelemetry | null) {
  if (!tel || typeof tel.rtt_ms !== 'number' || !Number.isFinite(tel.rtt_ms) || tel.rtt_ms <= 0) {
    return
  }
  const sample: TelemetrySample = {
    rttMs: tel.rtt_ms,
    directRttMs:
      typeof tel.direct_rtt_ms === 'number' && Number.isFinite(tel.direct_rtt_ms) && tel.direct_rtt_ms > 0
        ? tel.direct_rtt_ms
        : null,
    rawLossPct:
      typeof tel.raw_loss_pct === 'number' && Number.isFinite(tel.raw_loss_pct)
        ? Math.max(0, tel.raw_loss_pct)
        : typeof tel.loss_pct === 'number' && Number.isFinite(tel.loss_pct)
          ? Math.max(0, tel.loss_pct)
          : 0,
    effLossPct:
      typeof tel.effective_loss_pct === 'number' && Number.isFinite(tel.effective_loss_pct)
        ? Math.max(0, tel.effective_loss_pct)
        : 0,
  }
  const next = [...telemetryHistory.value, sample]
  telemetryHistory.value =
    next.length > MAX_SPARKLINE_SAMPLES ? next.slice(next.length - MAX_SPARKLINE_SAMPLES) : next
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
    // P1-10: Never populate a non-empty `target_proxy` while `exit_node_id` is explicitly `null`.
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
  { value: 'adaptive', title: tr('智能自适应（推荐）', 'Adaptive (Recommended)') },
  { value: 'rs_parity', title: tr('强力抗连续丢包', 'Strong burst recovery') },
  { value: 'dual_path_race', title: tr('双线并发提速', 'Dual-path racing') },
  { value: 'staggered_burst', title: tr('Wi-Fi 防抖双发', 'Wi-Fi anti-jitter') },
  { value: 'xor_parity', title: tr('轻量丢包保护', 'Light packet protection') },
  { value: 'off', title: tr('关闭（零额外流量）', 'Off (No overhead)') },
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
  if (!telemetry) return 'unavailable'
  const mode = telemetry.engine_mode
  if (mode === 'pure_rust_native' || mode === 'coexist_with_mihomo' || mode === 'stopped') {
    return mode
  }
  return 'unavailable'
})

const isBoostActivelyRunning = computed(
  () =>
    config.value.enabled &&
    (effectiveEngineMode.value === 'pure_rust_native' ||
      effectiveEngineMode.value === 'coexist_with_mihomo'),
)

function syncSessionTimer() {
  if (isBoostActivelyRunning.value) {
    if (boostStartedAtMs.value === null) {
      boostStartedAtMs.value = Date.now()
      elapsedNowMs.value = boostStartedAtMs.value
    }
    if (viewActive && elapsedTimer === null) {
      elapsedTimer = setInterval(() => {
        elapsedNowMs.value = Date.now()
      }, 1000)
    }
  } else {
    boostStartedAtMs.value = null
    if (elapsedTimer !== null) {
      clearInterval(elapsedTimer)
      elapsedTimer = null
    }
  }
}

watch(isBoostActivelyRunning, () => syncSessionTimer(), { immediate: true })

const formattedSessionElapsed = computed(() => {
  if (boostStartedAtMs.value === null) return ''
  const secs = Math.max(0, Math.floor((elapsedNowMs.value - boostStartedAtMs.value) / 1000))
  const h = Math.floor(secs / 3600)
  const m = Math.floor((secs % 3600) / 60)
  const s = secs % 60
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(h)}:${pad(m)}:${pad(s)}`
})

const engineBadgeColor = computed(() => {
  if (effectiveEngineMode.value === 'pure_rust_native') return 'success'
  if (effectiveEngineMode.value === 'coexist_with_mihomo') return 'primary'
  if (effectiveEngineMode.value === 'unavailable') return 'warning'
  return 'default'
})

const engineBadgeLabel = computed(() => {
  if (effectiveEngineMode.value === 'pure_rust_native') return tr('加速已开启', 'Boost on')
  if (effectiveEngineMode.value === 'coexist_with_mihomo') return tr('加速已开启 · 与 VPN 共存', 'Boost on · With VPN')
  if (effectiveEngineMode.value === 'unavailable') return tr('状态暂不可用', 'Status unavailable')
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
    '从下方选择游戏与区服出口后点击「一键加速」，无需依赖日常 VPN。',
    'Pick a game and server exit below, then click Boost Now — works independently of VPN.',
  )
})

const curatedPresets = computed<CuratedGamePreset[]>(() =>
  mergeGameBoostPresets(config.value.presets),
)

const detectedCoverByPresetId = computed(() => {
  const map = new Map<string, string>()
  for (const g of detectedGames.value) {
    const pid = g.preset_id?.trim().toLowerCase()
    const cover = validLocalCoverUrl(g.cover_data_url)
    if (pid && cover && !map.has(pid)) {
      map.set(pid, cover)
    }
  }
  return map
})

const activePresetMeta = computed(() =>
  curatedPresets.value.find((p) => p.id === config.value.active_preset_id) ??
  findCuratedGamePreset(config.value.active_preset_id) ??
  curatedPresets.value[0],
)

function presetDisplayName(p: CuratedGamePreset): string {
  return isZh.value ? p.nameZh : p.name
}

const activeGameLabel = computed(() => {
  const meta = activePresetMeta.value
  if (meta) return presetDisplayName(meta)
  return hideHeaderTitleOrDefault()
})

function hideHeaderTitleOrDefault(): string {
  return props.hideHeaderTitle ? tr('游戏加速', 'Game Boost') : t('mh.vpn.gameBoost.title')
}

const activeGameCoverUrl = computed(() => {
  const id = config.value.active_preset_id?.trim().toLowerCase()
  return id ? (detectedCoverByPresetId.value.get(id) ?? null) : null
})

const activeCategoryLabel = computed(() => {
  const catId = activePresetMeta.value?.category
  const found = GAME_PRESET_CATEGORIES.find((c) => c.id === catId)
  if (!found) return ''
  return isZh.value ? found.labelZh : found.labelEn
})

const filteredPresets = computed(() => {
  const q = gameSearch.value.trim().toLowerCase()
  return curatedPresets.value.filter((p) => {
    if (selectedCategory.value !== 'all' && p.category !== selectedCategory.value) {
      return false
    }
    if (!q) return true
    return (
      p.id.toLowerCase().includes(q) ||
      p.name.toLowerCase().includes(q) ||
      p.nameZh.toLowerCase().includes(q) ||
      p.shortTag.toLowerCase().includes(q) ||
      p.processes.some((proc) => proc.toLowerCase().includes(q))
    )
  })
})

const regionOptions = computed<Array<{ value: VpnGameRegion; title: string }>>(() => [
  { value: 'auto', title: t('mh.vpn.gameBoost.regions.auto') },
  { value: 'hk', title: t('mh.vpn.gameBoost.regions.hk') },
  { value: 'jp', title: t('mh.vpn.gameBoost.regions.jp') },
  { value: 'sg', title: t('mh.vpn.gameBoost.regions.sg') },
  { value: 'us_west', title: t('mh.vpn.gameBoost.regions.us_west') },
  { value: 'eu', title: t('mh.vpn.gameBoost.regions.eu') },
])

interface NodeSelectItem {
  value: string
  title: string
  name: string
  region: string | null
  rttMs: number | null
  online?: boolean
}

function formatNodeOptionTitle(n: VpnGameNodeOption): string {
  const parts = [n.name || n.id]
  if (n.region) parts.push(`[${n.region.toUpperCase()}]`)
  if (typeof n.rtt_ms === 'number' && Number.isFinite(n.rtt_ms)) {
    parts.push(`${n.rtt_ms.toFixed(0)} ms`)
  }
  return parts.join(' ')
}

function toNodeSelectItem(n: VpnGameNodeOption): NodeSelectItem {
  return {
    value: n.id,
    title: formatNodeOptionTitle(n),
    name: n.name || n.id,
    region: n.region ? n.region.toUpperCase() : null,
    rttMs: typeof n.rtt_ms === 'number' && Number.isFinite(n.rtt_ms) ? n.rtt_ms : null,
    online: n.online,
  }
}

const entryNodeItems = computed<NodeSelectItem[]>(() => {
  const list = (config.value.available_entries ?? []).map(toNodeSelectItem)
  if (config.value.primary_entry_id && !list.some((i) => i.value === config.value.primary_entry_id)) {
    list.unshift({
      value: config.value.primary_entry_id,
      title: config.value.primary_entry_id,
      name: config.value.primary_entry_id,
      region: null,
      rttMs: null,
    })
  }
  return list
})

const backupEntryNodeItems = computed<NodeSelectItem[]>(() => {
  const list = entryNodeItems.value.filter((i) => i.value !== primaryEntryId.value)
  if (config.value.backup_entry_id && !list.some((i) => i.value === config.value.backup_entry_id)) {
    list.unshift({
      value: config.value.backup_entry_id,
      title: config.value.backup_entry_id,
      name: config.value.backup_entry_id,
      region: null,
      rttMs: null,
    })
  }
  return list
})

const exitNodeItems = computed<NodeSelectItem[]>(() => {
  const fromTopo = (config.value.available_exits ?? []).map(toNodeSelectItem)
  const seen = new Set(fromTopo.map((i) => i.value))
  for (const name of props.proxyNodes) {
    if (!seen.has(name) && !name.includes('/') && !name.includes('\\')) {
      fromTopo.push({ value: name, title: name, name, region: null, rttMs: null })
      seen.add(name)
    }
  }
  if (config.value.exit_node_id && !seen.has(config.value.exit_node_id)) {
    fromTopo.unshift({
      value: config.value.exit_node_id,
      title: config.value.exit_node_id,
      name: config.value.exit_node_id,
      region: null,
      rttMs: null,
    })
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

function nodeRttToneClass(ms: number): string {
  const tier = meshLatencyTier(ms)
  if (tier === 'good') return 'gb-tone--good'
  if (tier === 'mid') return 'gb-tone--mid'
  return 'gb-tone--warn'
}

// Strict zero-false-red semantic tone for boosted RTT (never error red for reachable latency!)
const rttValueToneClass = computed(() => {
  const rtt = config.value.telemetry?.rtt_ms
  if (rtt == null || !Number.isFinite(rtt)) return ''
  const tier = meshLatencyTier(rtt)
  if (tier === 'good') return 'gb-tone--good'
  if (tier === 'mid') return 'gb-tone--mid'
  if (tier === 'warn') return 'gb-tone--warn'
  return ''
})

const jitterToneClass = computed(() => {
  const j = config.value.telemetry?.jitter_ms
  if (j == null || !Number.isFinite(j)) return ''
  if (j <= 5) return 'gb-tone--good'
  if (j <= 15) return 'gb-tone--mid'
  return 'gb-tone--warn'
})

const stabilityBadge = computed(() => {
  const tel = config.value.telemetry
  const j = tel?.jitter_ms
  const effLoss = tel?.effective_loss_pct ?? tel?.loss_pct
  if (j == null && effLoss == null) return null
  const jitter = j ?? 0
  const loss = effLoss ?? 0
  if (jitter <= 5 && loss <= 0.5) {
    return { color: 'success', label: tr('极稳', 'Rock Solid') }
  }
  if (jitter <= 15 && loss <= 2) {
    return { color: 'info', label: tr('良好', 'Good') }
  }
  return { color: 'warning', label: tr('波动', 'Variable') }
})

const rttDeltaBadgeText = computed(() => {
  const rtt = config.value.telemetry?.rtt_ms
  const direct = config.value.telemetry?.direct_rtt_ms
  if (rtt == null || direct == null || direct <= 0) return ''
  const diff = Math.round(direct - rtt)
  if (diff <= 0) return ''
  const pct = Math.round((diff / direct) * 100)
  return isZh.value ? `降 ${diff} ms (-${pct}%)` : `-${diff} ms (-${pct}%)`
})

const formattedLossMetric = computed(() => {
  const tel = config.value.telemetry
  const raw = tel?.raw_loss_pct ?? tel?.loss_pct
  const eff = tel?.effective_loss_pct
  if (raw != null && eff != null) return `${raw.toFixed(1)}% → ${eff.toFixed(1)}%`
  if (raw != null) return `${raw.toFixed(1)}%`
  if (eff != null) return `${eff.toFixed(1)}%`
  return '—'
})

const hasLossBar = computed(() => {
  const tel = config.value.telemetry
  return tel != null && (tel.raw_loss_pct != null || tel.loss_pct != null || tel.effective_loss_pct != null)
})
const rawLossBarPct = computed(() => {
  const raw = config.value.telemetry?.raw_loss_pct ?? config.value.telemetry?.loss_pct ?? 0
  return Math.min(100, Math.max(0, raw * 5))
})
const effLossBarPct = computed(() => {
  const eff = config.value.telemetry?.effective_loss_pct ?? 0
  return Math.min(100, Math.max(0, eff * 5))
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

const sparklineGeometry = computed(() => {
  const samples = telemetryHistory.value
  if (samples.length < 2) return null
  const W = 600
  const H = 64
  const PAD = 6
  const allVals: number[] = []
  for (const s of samples) {
    allVals.push(s.rttMs)
    if (s.directRttMs != null) allVals.push(s.directRttMs)
  }
  const maxV = Math.max(20, ...allVals) * 1.12
  const minV = 0
  const xAt = (i: number) => (i / (samples.length - 1)) * W
  const yAt = (v: number) => H - PAD - ((v - minV) / (maxV - minV)) * (H - PAD * 2)

  const boostPoints = samples.map((s, i) => `${xAt(i).toFixed(1)},${yAt(s.rttMs).toFixed(1)}`).join(' ')
  const directPairs = samples
    .map((s, i) => (s.directRttMs != null ? `${xAt(i).toFixed(1)},${yAt(s.directRttMs).toFixed(1)}` : null))
    .filter((v): v is string => v !== null)
  const lossMarkers = samples
    .map((s, i) => (s.rawLossPct > 0 ? { x: xAt(i), y: yAt(s.rttMs) } : null))
    .filter((v): v is { x: number; y: number } => v !== null)

  return {
    boostPoints,
    directPoints: directPairs.length >= 2 ? directPairs.join(' ') : '',
    lossMarkers,
  }
})

const proxyNodeOptions = computed(() => props.proxyNodes)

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
    return tr(`${count} 包`, `${count} pkts`)
  }
  return tr('已开启', 'Active')
})

function formatMs(val?: number | null): string {
  if (val == null || !Number.isFinite(val)) return '—'
  return `${val.toFixed(1)} ms`
}

function formatScore(val?: number | null): string {
  if (val == null || !Number.isFinite(val)) return '—'
  return val.toFixed(1)
}

function formatGameSource(source: DetectedLocalGame['source']): string {
  if (source === 'steam') return 'Steam'
  if (source === 'epic') return 'Epic'
  if (source === 'riot') return 'Riot'
  if (source === 'registry') return tr('系统已装', 'Installed')
  return tr('本地', 'Local')
}

function detectedGameMonogram(game: DetectedLocalGame): string {
  const preset = findCuratedGamePreset(game.preset_id)
  if (preset) return preset.monogram
  return buildGameMonogram(game.name)
}

function isDetectedGameSelected(game: DetectedLocalGame): boolean {
  if (game.preset_id && config.value.active_preset_id === game.preset_id) return true
  if (!game.preset_id && config.value.active_preset_id === 'custom' && game.processes.length > 0) {
    const existing = customProcessesText.value
      .split(',')
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
    return game.processes.some((p) => existing.includes(p.toLowerCase()))
  }
  return false
}

function appendProcesses(procs: readonly string[]) {
  const existing = customProcessesText.value
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
  const seen = new Set(existing.map((s) => s.toLowerCase()))
  for (const p of procs) {
    const clean = p.trim()
    if (clean && !seen.has(clean.toLowerCase())) {
      existing.push(clean)
      seen.add(clean.toLowerCase())
    }
  }
  customProcessesText.value = existing.join(', ')
}

function selectPreset(id: string) {
  markUserEdit()
  preferredCuratedPresetId.value = id === 'custom' ? null : id
  const prevPreset = findCuratedGamePreset(config.value.active_preset_id)
  config.value = { ...config.value, active_preset_id: id }
  if (id === 'custom') {
    advancedOpen.value = true
    return
  }
  const found = curatedPresets.value.find((p) => p.id === id)
  if (!found || found.processes.length === 0) return
  const curText = customProcessesText.value.trim()
  const prevDefault = prevPreset?.processes.join(', ') ?? ''
  if (curText === '' || (prevDefault && curText === prevDefault)) {
    customProcessesText.value = found.processes.join(', ')
  }
}

function selectDetectedGame(game: DetectedLocalGame) {
  markUserEdit()
  if (game.preset_id && findCuratedGamePreset(game.preset_id)) {
    preferredCuratedPresetId.value = game.preset_id
    const prevPreset = findCuratedGamePreset(config.value.active_preset_id)
    config.value = { ...config.value, active_preset_id: game.preset_id }
    const curText = customProcessesText.value.trim()
    const prevDefault = prevPreset?.processes.join(', ') ?? ''
    if (game.processes.length > 0 && (curText === '' || (prevDefault && curText === prevDefault))) {
      customProcessesText.value = game.processes.join(', ')
    }
    return
  }
  preferredCuratedPresetId.value = null
  config.value = { ...config.value, active_preset_id: 'custom' }
  if (game.processes.length > 0) {
    appendProcesses(game.processes)
  }
  advancedOpen.value = true
}

async function scanLocalGameLibrary() {
  if (props.isRemote) return
  const scanFn = getPlatformAdapter().localVpn.scanLocalGames
  if (typeof scanFn !== 'function') {
    localDiscoverySupported.value = false
    return
  }
  const startScope = props.deviceScopeKey
  const reqFence = sessionFenceGen
  const reqScanSeq = ++scanSeq
  scanningGames.value = true
  try {
    const res = await scanFn()
    if (
      startScope !== props.deviceScopeKey ||
      reqFence !== sessionFenceGen ||
      reqScanSeq !== scanSeq
    ) {
      return
    }
    const supported = Boolean(res?.supported)
    localDiscoverySupported.value = supported
    detectedGames.value = supported && Array.isArray(res.games) ? res.games : []
  } catch {
    // Graceful fallback when native discovery command is unavailable on older host binaries.
    if (
      startScope === props.deviceScopeKey &&
      reqFence === sessionFenceGen &&
      reqScanSeq === scanSeq
    ) {
      localDiscoverySupported.value = false
      detectedGames.value = []
    }
  } finally {
    if (
      startScope === props.deviceScopeKey &&
      reqFence === sessionFenceGen &&
      reqScanSeq === scanSeq
    ) {
      scanningGames.value = false
    }
  }
}

async function pickLocalGameExecutable() {
  if (props.isRemote || !localDiscoverySupported.value || pickingExe.value) return
  const pickFn = getPlatformAdapter().localVpn.pickGameExecutable
  if (typeof pickFn !== 'function') return
  const startScope = props.deviceScopeKey
  const reqFence = sessionFenceGen
  pickingExe.value = true
  error.value = ''
  try {
    const res = await pickFn()
    if (startScope !== props.deviceScopeKey || reqFence !== sessionFenceGen) return
    if (!res || res.cancelled || !res.process_name?.trim()) return
    markUserEdit()
    preferredCuratedPresetId.value = null
    appendProcesses([res.process_name.trim()])
    config.value = { ...config.value, active_preset_id: 'custom' }
    advancedOpen.value = true
    notice.value = tr(
      `已添加本地游戏进程：${res.process_name.trim()}`,
      `Added local game executable: ${res.process_name.trim()}`,
    )
  } catch (e) {
    if (startScope === props.deviceScopeKey && reqFence === sessionFenceGen) {
      error.value =
        e instanceof Error && e.message
          ? e.message
          : tr('无法打开本地游戏文件选择器，请手动在高级设置中输入进程名。', 'Unable to open local executable picker; enter the process name under Advanced Settings.')
    }
  } finally {
    if (startScope === props.deviceScopeKey && reqFence === sessionFenceGen) {
      pickingExe.value = false
    }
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
  scanSeq += 1
  loading.value = false
  saving.value = false
  probing.value = false
  scanningGames.value = false
  pickingExe.value = false
  error.value = ''
  notice.value = ''
  confirmedConfig = null
  config.value = createDefaultGameBoostConfig()
  customProcessesText.value = ''
  customCidrsText.value = ''
  telemetryHistory.value = []
  detectedGames.value = []
  localDiscoverySupported.value = false
  backendAdvertisedPresets.value = null
  preferredCuratedPresetId.value = null
  boostStartedAtMs.value = null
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
    backendAdvertisedPresets.value = Array.isArray(res.presets) && res.presets.length > 0 ? res.presets : null
    const normalized = normalizeLoadedConfig(res)
    const inferredPreset = inferCuratedPresetFromProcesses(
      normalized.active_preset_id,
      res.custom_processes,
      preferredCuratedPresetId.value,
    )
    normalized.active_preset_id = inferredPreset
    config.value = normalized
    confirmedConfig = { ...normalized }
    customProcessesText.value = (res.custom_processes ?? []).join(', ')
    customCidrsText.value = (res.custom_cidrs ?? []).join(', ')
    if (normalized.active_preset_id === 'custom') {
      advancedOpen.value = true
    }
    recordTelemetrySample(normalized.telemetry)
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
    const backendSelection = resolveBackendGameBoostSelection(
      config.value.active_preset_id,
      customProcesses,
      backendAdvertisedPresets.value,
    )
    const payload: VpnGameBoostConfig = {
      ...config.value,
      active_preset_id: backendSelection.active_preset_id,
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
      custom_processes: backendSelection.custom_processes,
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
    if (Array.isArray(saved.presets) && saved.presets.length > 0) {
      backendAdvertisedPresets.value = saved.presets
    }
    const userEditedDuringSave = configRevision !== saveRev
    // P1-15: Increment configRevision AGAIN immediately after save resolves so any probe
    // started during the pending save interval fails `configRevision !== startConfigRev`
    // and is discarded completely.
    configRevision += 1
    if (userEditedDuringSave) {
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
      recordTelemetrySample(nextTelemetry)
      return
    }
    const normalizedSaved = normalizeLoadedConfig(saved)
    normalizedSaved.active_preset_id = inferCuratedPresetFromProcesses(
      normalizedSaved.active_preset_id,
      saved.custom_processes ?? backendSelection.custom_processes,
      backendSelection.mappedToCustom ? config.value.active_preset_id : preferredCuratedPresetId.value,
    )
    config.value = normalizedSaved
    confirmedConfig = { ...normalizedSaved }
    customProcessesText.value = (saved.custom_processes ?? []).join(', ')
    customCidrsText.value = (saved.custom_cidrs ?? []).join(', ')
    recordTelemetrySample(normalizedSaved.telemetry)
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
          ? tr('实时延迟与 NAT 检测仅支持本机设备', 'Live latency & NAT probe is local-device only')
          : tr('当前环境不支持实时延迟与 NAT 检测', 'Live latency & NAT probe is unavailable in this environment'),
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
      recordTelemetrySample(nextTelemetry)
    }
    if (res.ok === false) {
      error.value =
        res.notes && res.notes.length > 0
          ? res.notes.join('; ')
          : tr('延迟与 NAT 实测未获取到有效响应', 'Latency & NAT probe did not collect live measurements')
    } else {
      notice.value = tr('已完成实时延迟与 NAT 检测', 'Live latency & NAT probe completed')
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
      scanSeq += 1
    }
    void loadConfig()
    if (!props.isRemote) void scanLocalGameLibrary()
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

onActivated(() => {
  viewActive = true
  syncSessionTimer()
})

onDeactivated(() => {
  viewActive = false
  if (elapsedTimer !== null) {
    clearInterval(elapsedTimer)
    elapsedTimer = null
  }
})

onMounted(() => {
  viewActive = true
  if (typeof window !== 'undefined') {
    window.addEventListener('mh:account-cleared', onAccountReset)
    window.addEventListener('mh:session-ended', onAccountReset)
  }
  void loadConfig()
  if (!props.isRemote) void scanLocalGameLibrary()
})

onUnmounted(() => {
  viewActive = false
  sessionFenceGen += 1
  if (elapsedTimer !== null) {
    clearInterval(elapsedTimer)
    elapsedTimer = null
  }
  if (typeof window !== 'undefined') {
    window.removeEventListener('mh:account-cleared', onAccountReset)
    window.removeEventListener('mh:session-ended', onAccountReset)
  }
})
</script>

<style scoped>
.gb-root {
  min-width: 0;
}
.gb-hero-card {
  border-radius: 14px;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
}
.gb-hero-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
}
.gb-hero-emblem {
  width: 44px;
  height: 44px;
  border-radius: 11px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface-subtle);
  box-shadow: var(--mh-tile-shadow);
  color: rgb(var(--v-theme-on-surface));
  display: inline-flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  flex-shrink: 0;
  transition: background-color 140ms ease, border-color 140ms ease, color 140ms ease, box-shadow 140ms ease;
}
.gb-hero-emblem.is-active {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.42);
  color: var(--mh-primary-ink);
  box-shadow: 0 0 0 3px rgba(var(--v-theme-primary), 0.12);
}
.gb-hero-monogram {
  font-size: 0.78rem;
  font-weight: 700;
  letter-spacing: -0.02em;
}
.gb-hero-cover {
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
}
.gb-status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  display: inline-block;
  background: currentColor;
}
.gb-cat-pill,
.gb-count-tag,
.gb-region-tag {
  font-size: 0.7rem;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
  color: rgba(var(--v-theme-on-surface), 0.72);
}
.gb-elapsed-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 0.72rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
  background: var(--mh-tonal-primary-bg);
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
  color: var(--mh-primary-ink);
}
.gb-path-strip {
  padding: 9px 13px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}

/* 4 Mature Telemetry Cards */
.gb-telemetry-grid {
  display: grid;
  grid-template-columns: repeat(4, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 960px) {
  .gb-telemetry-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
@media (max-width: 540px) {
  .gb-telemetry-grid {
    grid-template-columns: 1fr;
  }
}
.gb-metric {
  padding: 13px 15px;
  border-radius: 12px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
}
.gb-metric-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.gb-metric-value {
  font-size: 1.35rem;
  line-height: 1.2;
  font-weight: 650;
  letter-spacing: -0.02em;
  font-variant-numeric: tabular-nums;
}
.gb-metric-sub {
  font-size: 0.72rem;
  line-height: 1.35;
}
.gb-delta-pill {
  font-size: 0.7rem;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
  white-space: nowrap;
}
.gb-loss-bars {
  margin-block: 2px;
}
.gb-loss-track {
  position: relative;
  height: 5px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
  overflow: hidden;
}
.gb-loss-raw {
  position: absolute;
  inset-block: 0;
  left: 0;
  background: rgba(var(--v-theme-warning), 0.48);
  border-radius: 999px;
}
.gb-loss-eff {
  position: absolute;
  inset-block: 0;
  left: 0;
  background: rgb(var(--v-theme-success));
  border-radius: 999px;
}
.gb-cdn-note {
  color: var(--mh-success-ink);
  font-weight: 500;
}

/* Zero-false-red semantic tones */
.gb-tone--good {
  color: var(--mh-success-ink);
}
.gb-tone--mid {
  color: var(--mh-primary-ink);
}
.gb-tone--warn {
  color: var(--mh-warning-ink);
}

/* Live Sparkline */
.gb-spark-card {
  padding: 12px 14px;
  border-radius: 12px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}
.gb-spark-svg {
  width: 100%;
  height: 68px;
  display: block;
}
.gb-spark-grid {
  stroke: var(--mh-hairline);
  stroke-width: 1;
}
.gb-spark-line-boost {
  fill: none;
  stroke: rgb(var(--v-theme-primary));
  stroke-width: 2.2;
  stroke-linecap: round;
  stroke-linejoin: round;
}
.gb-spark-line-direct {
  fill: none;
  stroke: rgba(var(--v-theme-on-surface), 0.36);
  stroke-width: 1.4;
  stroke-dasharray: 4 3;
}
.gb-spark-loss-dot {
  fill: rgb(var(--v-theme-warning));
}
.gb-spark-empty {
  padding: 12px 4px;
  text-align: center;
}
.gb-legend-dot {
  width: 8px;
  height: 8px;
  border-radius: 50%;
  display: inline-block;
}
.gb-legend-dot--boost {
  background: rgb(var(--v-theme-primary));
}
.gb-legend-dot--direct {
  background: rgba(var(--v-theme-on-surface), 0.38);
}

/* Node Selector Panes */
.gb-node-pane {
  padding: 15px 16px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}
.gb-node-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  flex-shrink: 0;
}
.gb-node-dot.is-on {
  background: rgb(var(--v-theme-success));
  box-shadow: 0 0 0 2px rgba(var(--v-theme-success), 0.2);
}
.gb-node-dot.is-off {
  background: rgba(var(--v-theme-on-surface), 0.32);
}
.gb-rtt-inline {
  font-size: 0.74rem;
  font-weight: 600;
  flex-shrink: 0;
}

/* Detected Local Games Strip (Scheme A) */
.gb-detected-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(172px, 1fr));
  gap: 10px;
}
.gb-detected-card {
  display: flex;
  flex-direction: column;
  text-align: left;
  border-radius: 12px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  color: rgb(var(--v-theme-on-surface));
  box-shadow: var(--mh-tile-shadow);
  overflow: hidden;
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}
.gb-detected-card:hover:not(.is-selected) {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}
.gb-detected-card.is-selected {
  border: 1.5px solid rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.14), var(--mh-tile-shadow);
}
.gb-detected-card.is-selected:hover {
  background: var(--mh-tonal-primary-hover);
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.18), var(--mh-card-shadow-hover);
}
.gb-detected-cover-wrap {
  position: relative;
  height: 76px;
  display: flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  background: var(--mh-surface-subtle);
  border-bottom: 1px solid var(--mh-hairline);
}
.gb-detected-cover-img {
  width: 100%;
  height: 100%;
  object-fit: cover;
  display: block;
}
.gb-detected-fallback {
  width: 100%;
  height: 100%;
  display: flex;
  align-items: center;
  justify-content: center;
  background: linear-gradient(
    180deg,
    rgba(var(--v-theme-on-surface), 0.025) 0%,
    rgba(var(--v-theme-on-surface), 0.07) 100%
  );
}
.gb-detected-monogram {
  font-size: 1.05rem;
  font-weight: 700;
  letter-spacing: 0.04em;
  color: rgba(var(--v-theme-on-surface), 0.72);
}
.gb-source-badge {
  position: absolute;
  top: 7px;
  left: 7px;
  font-size: 0.64rem;
  font-weight: 600;
  letter-spacing: 0.01em;
  padding: 1px 6px;
  border-radius: 5px;
  background: rgba(20, 20, 22, 0.76);
  color: #f5f5f7;
}
.gb-check-dot {
  position: absolute;
  top: 8px;
  right: 8px;
  width: 8px;
  height: 8px;
  border-radius: 50%;
  background: rgb(var(--v-theme-primary));
  box-shadow: 0 0 0 2px var(--mh-tile-bg);
}
.gb-detected-meta {
  padding: 8px 10px;
}

/* Curated 22-Game Library */
.gb-search-input {
  min-width: 200px;
  max-width: 260px;
}
.gb-cat-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}
.gb-cat-btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 5px 12px;
  border-radius: 999px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface);
  color: rgba(var(--v-theme-on-surface), 0.78);
  box-shadow: var(--mh-btn-shadow);
  font-size: 0.78rem;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 130ms ease, border-color 130ms ease, color 130ms ease, box-shadow 130ms ease;
}
.gb-cat-btn:hover:not(.is-active) {
  background: var(--mh-surface-hover);
  border-color: var(--mh-border-hover);
  color: rgb(var(--v-theme-on-surface));
}
.gb-cat-btn.is-active {
  background: var(--mh-tonal-primary-bg);
  border-color: rgba(var(--v-theme-primary), 0.5);
  color: var(--mh-primary-ink);
  box-shadow: none;
  font-weight: 600;
}
.gb-cat-btn.is-active:hover {
  background: var(--mh-tonal-primary-hover);
}
.gb-game-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(195px, 1fr));
  gap: 9px;
}
.gb-game-card {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 11px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  color: rgb(var(--v-theme-on-surface));
  box-shadow: var(--mh-tile-shadow);
  text-align: left;
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}
.gb-game-card:hover:not(.is-selected) {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}
.gb-game-card.is-selected {
  padding: 9.5px 11.5px;
  border: 1.5px solid rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.14), var(--mh-tile-shadow);
}
.gb-game-card.is-selected:hover {
  background: var(--mh-tonal-primary-hover);
  box-shadow: 0 0 0 2px rgba(var(--v-theme-primary), 0.18), var(--mh-card-shadow-hover);
}
.gb-game-icon {
  width: 34px;
  height: 34px;
  border-radius: 8px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
  color: rgba(var(--v-theme-on-surface), 0.82);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  overflow: hidden;
  flex-shrink: 0;
  transition: background-color 130ms ease, border-color 130ms ease, color 130ms ease;
}
.gb-game-icon.is-selected:not(.has-cover) {
  background: rgb(var(--v-theme-primary));
  border-color: rgb(var(--v-theme-primary));
  color: rgb(var(--v-theme-on-primary));
}
.gb-game-monogram {
  font-size: 0.68rem;
  font-weight: 700;
  letter-spacing: -0.02em;
}
.gb-card-selected-dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: rgb(var(--v-theme-primary));
}
.gb-game-icon-img {
  width: 100%;
  height: 100%;
  object-fit: cover;
}
.gb-game-copy {
  flex: 1 1 auto;
}
.gb-game-name {
  font-size: 0.84rem;
  font-weight: 600;
  line-height: 1.25;
}
.gb-game-sub {
  font-size: 0.7rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  line-height: 1.25;
}

/* Collapsible Advanced Settings */
.gb-adv-card {
  overflow: hidden;
}
.gb-adv-header {
  width: 100%;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 13px 16px;
  background: transparent;
  border: 0;
  color: rgb(var(--v-theme-on-surface));
  text-align: left;
  cursor: pointer;
  transition: background-color 120ms ease;
}
.gb-adv-header:hover {
  background: var(--mh-surface-hover);
}
.gb-adv-body {
  border-top: 1px solid var(--mh-hairline-subtle);
}
</style>
