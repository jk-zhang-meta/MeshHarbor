<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="mcw-shell" data-testid="metacube-vpn-workspace">
    <!-- Top Header & Truthful User-Facing Status Strip (ZERO internal engine/build tag noise) -->
    <div class="mcw-header mb-3">
      <div class="d-flex align-center flex-wrap ga-2 min-width-0">
        <span class="mcw-title-icon">
          <SfIcon name="vpn" :size="17" />
        </span>
        <h2 class="mcw-page-title mb-0">
          {{ title || (mode === 'remote' ? t('mh.vpn.devicePanel.title') : t('mh.vpn.title')) }}
        </h2>
        <span
          class="mh-presence mcw-status-pill"
          :class="runningStatusToneClass"
          data-testid="mcw-running-chip"
        >
          <span class="mh-presence__dot" />
          {{ runningStatusLabel }}
        </span>
        <v-chip
          v-if="!isRemote && snapshot.running && snapshot.allow_lan"
          size="x-small"
          variant="tonal"
          color="primary"
          data-testid="mcw-lan-chip"
        >
          {{ isZh ? '局域网共享已开启' : 'LAN access on' }}
        </v-chip>
        <v-chip
          v-if="displayExitChip"
          size="x-small"
          variant="tonal"
          color="primary"
          class="mh-mono"
          data-testid="mcw-exit-chip"
        >
          {{ displayExitChip }}
        </v-chip>
        <v-chip
          v-if="snapshot.client_region && !isRemote"
          size="x-small"
          variant="outlined"
          class="mh-mono"
        >
          {{ snapshot.client_region }}
        </v-chip>
      </div>

      <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
        <v-btn
          v-if="hasResidualSystemProxy"
          size="small"
          color="warning"
          variant="tonal"
          prepend-icon="mdi-wrench-outline"
          :loading="busyAction !== null"
          data-testid="mcw-repair-sysproxy-btn"
          @click="onStopVpn"
        >
          {{ isZh ? '清理残留系统代理' : 'Clear system proxy' }}
        </v-btn>
        <v-btn
          v-if="!snapshot.running"
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-power"
          :loading="busyAction === 'starting'"
          :disabled="busyAction !== null"
          data-testid="mcw-start-vpn-btn"
          @click="onStartVpn"
        >
          {{ busyAction === 'starting' ? (isZh ? '正在启动…' : 'Starting…') : (isZh ? '启动' : 'Start') }}
        </v-btn>
        <v-btn
          v-else
          size="small"
          variant="outlined"
          prepend-icon="mdi-stop-circle-outline"
          :loading="busyAction === 'stopping'"
          :disabled="busyAction !== null"
          data-testid="mcw-stop-vpn-btn"
          @click="onStopVpn"
        >
          {{ busyAction === 'stopping' ? (isZh ? '正在停止…' : 'Stopping…') : (isZh ? '停止' : 'Stop') }}
        </v-btn>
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

    <v-progress-linear
      v-if="!initialResolved && loading"
      indeterminate
      color="primary"
      height="2"
      class="mb-2 rounded"
      data-testid="mcw-initial-loading-bar"
    />
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>
    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>

    <!-- 5 Clean Primary Navigation Destinations (remote super-admin adds Game Boost when enabled) -->
    <div class="mcw-tabs-wrap mb-4">
      <v-tabs v-model="tab" color="primary" density="compact" show-arrows data-testid="mcw-tabs">
        <v-tab value="overview" prepend-icon="mdi-view-dashboard-outline" data-testid="mcw-tab-overview">
          {{ isZh ? '概览' : 'Overview' }}
        </v-tab>
        <v-tab value="proxies" prepend-icon="mdi-earth" data-testid="mcw-tab-proxies">
          {{ isZh ? '节点' : 'Proxies' }}
          <span v-if="outboundCount > 0" class="mcw-tab-badge mh-tabular">{{ outboundCount }}</span>
        </v-tab>
        <v-tab
          v-if="capabilities.canViewRules || capabilities.canAppRules"
          value="routing"
          prepend-icon="mdi-routes"
          data-testid="mcw-tab-routing"
        >
          {{ isZh ? '分流' : 'Routing' }}
        </v-tab>
        <v-tab
          v-if="showGameBoostTab"
          value="game-boost"
          prepend-icon="mdi-gamepad-variant-outline"
          data-testid="mcw-tab-game-boost"
        >
          {{ t('mh.vpn.gameBoost.tab') }}
        </v-tab>
        <v-tab
          v-if="capabilities.canViewConnections || capabilities.canViewLogs"
          value="activity"
          prepend-icon="mdi-pulse"
          data-testid="mcw-tab-activity"
        >
          {{ isZh ? '活动' : 'Activity' }}
          <span v-if="activeFlowTotal > 0" class="mcw-tab-badge mh-tabular">{{ activeFlowTotal }}</span>
        </v-tab>
        <v-tab value="settings" prepend-icon="mdi-cog-outline" data-testid="mcw-tab-settings">
          {{ isZh ? '设置' : 'Settings' }}
        </v-tab>
      </v-tabs>
    </div>

    <!-- Frame-1 instant loading shell while deferring first mount of heavy primary tab -->
    <DesktopPageLoadingShell
      v-if="isTabSwitching"
      compact
      :loading-label="switchingTabLabel"
      test-id="mcw-tab-loading-shell"
    />

    <!-- ═══════════════════════════════════════════════════════════════════════
         TAB 1: OVERVIEW — 3-ROW APPLE-NATIVE + CLASH-VERGE-REV BENTO DASHBOARD
    ═══════════════════════════════════════════════════════════════════════ -->
    <div
      v-if="isTabWarm('overview')"
      v-show="!isTabSwitching && renderedTab === 'overview'"
      class="d-flex flex-column ga-4"
      data-testid="mcw-panel-overview"
    >
      <!-- ROW 1: Current Proxy & Quick Selector | Gateway Mode, Template & Local Proxy -->
      <div class="mcw-grid-2">
        <!-- Card 1: Current Active Proxy & Inline Quick Switcher -->
        <section
          class="mcw-bento-card"
          :class="{ 'mcw-bento-card--active': snapshot.running }"
          data-testid="mcw-home-current-card"
        >
          <div class="mcw-card-head">
            <h3 class="mcw-card-title">{{ isZh ? '当前代理节点' : 'Current Proxy' }}</h3>
            <div class="d-flex align-center ga-2">
              <v-btn
                v-if="capabilities.canProbe"
                size="x-small"
                variant="outlined"
                prepend-icon="mdi-flash"
                :loading="probingAll"
                :disabled="!snapshot.groups.length"
                data-testid="mcw-home-probe-all-btn"
                @click="onProbeAllGroups"
              >
                {{ t('mh.vpn.actions.probeAll') }}
              </v-btn>
              <v-btn
                size="x-small"
                variant="tonal"
                color="primary"
                append-icon="mdi-chevron-right"
                data-testid="mcw-home-open-proxies-btn"
                @click="tab = 'proxies'"
              >
                {{ isZh ? '全部节点' : 'Proxies' }}
              </v-btn>
            </div>
          </div>

          <div class="d-flex align-center flex-wrap ga-2 mb-3 min-width-0">
            <span class="mcw-hero-node text-truncate" :title="resolvedPrimarySelection">
              {{ resolvedPrimarySelection }}
            </span>
            <span
              v-if="primarySelectionDelayMs !== null"
              class="mcw-rtt-pill mh-tabular"
              :class="rttClass(primarySelectionDelayMs)"
            >
              {{ primarySelectionDelayMs > 0 ? `${primarySelectionDelayMs} ms` : (isZh ? '超时' : 'Timeout') }}
            </span>
          </div>

          <div v-if="quickGroupItems.length" class="mcw-quick-grid mb-3">
            <v-select
              v-model="quickGroupName"
              :items="quickGroupItems"
              item-title="title"
              item-value="value"
              :label="isZh ? '策略组' : 'Group'"
              density="compact"
              variant="outlined"
              hide-details
              data-testid="mcw-quick-group-select"
            />
            <v-select
              :model-value="quickSelectedNode"
              :items="quickNodeItems"
              item-title="title"
              item-value="value"
              :label="isZh ? '出口节点' : 'Node'"
              density="compact"
              variant="outlined"
              hide-details
              :disabled="!quickGroupEditable"
              data-testid="mcw-quick-node-select"
              @update:model-value="(val) => val && quickGroupName && onSelectNode(quickGroupName, String(val))"
            />
          </div>
          <div v-else class="text-caption text-medium-emphasis mb-3">
            {{ isZh ? '同步订阅或启动 VPN 后可在此快速切换策略组与节点。' : 'Sync subscription or start VPN to quick-switch proxy nodes here.' }}
          </div>

          <div class="mcw-card-footer">
            <span class="text-caption text-medium-emphasis text-truncate">
              {{
                snapshot.route_mode === 'rule'
                  ? (isZh ? '默认策略组 · 其余规则组可分别选用节点' : 'Default group · other rule groups may use different nodes')
                  : (snapshot.active_profile_name || (isZh ? '账号订阅' : 'Account Subscription'))
              }}
            </span>
            <span class="text-caption font-weight-medium mh-tabular">
              {{ outboundCount }} {{ isZh ? '个节点' : 'nodes' }} · {{ snapshot.groups.length }} {{ isZh ? '个策略组' : 'groups' }}
            </span>
          </div>
        </section>

        <!-- Card 2: Traffic Handling, Routing Mode, Template & Local Proxy -->
        <section class="mcw-bento-card" data-testid="mcw-home-mode-card">
          <div class="mcw-card-head">
            <h3 class="mcw-card-title">{{ isZh ? '流量接管方式' : 'Traffic Handling' }}</h3>
            <v-btn-toggle
              :model-value="snapshot.route_mode"
              mandatory
              density="compact"
              variant="outlined"
              divided
              class="mh-segmented"
              data-testid="mcw-route-mode-toggle"
              @update:model-value="(v) => v && onRouteMode(String(v) as 'rule' | 'global' | 'direct')"
            >
              <v-btn value="rule" size="x-small">{{ isZh ? '按规则' : 'Rules' }}</v-btn>
              <v-btn value="global" size="x-small">{{ isZh ? '全部走代理' : 'All via proxy' }}</v-btn>
              <v-btn value="direct" size="x-small">{{ isZh ? '全部直连' : 'All direct' }}</v-btn>
            </v-btn-toggle>
          </div>

          <div class="d-flex align-center flex-wrap ga-4 mb-2">
            <v-switch
              :model-value="snapshot.system_proxy"
              color="primary"
              density="compact"
              hide-details
              :disabled="busyAction !== null"
              :label="isZh ? '系统代理' : 'System proxy'"
              data-testid="mcw-sysproxy-switch"
              @update:model-value="(v) => onToggleSystemProxy(Boolean(v))"
            />
            <v-switch
              :model-value="snapshot.tun_enabled"
              color="primary"
              density="compact"
              hide-details
              :disabled="busyAction !== null"
              :label="isZh ? '接管设备流量 (TUN)' : 'Device traffic (TUN)'"
              data-testid="mcw-tun-switch"
              @update:model-value="(v) => onToggleTunMode(Boolean(v))"
            />
            <v-switch
              v-if="!isRemote"
              :model-value="Boolean(snapshot.allow_lan)"
              color="primary"
              density="compact"
              hide-details
              :disabled="busyAction !== null"
              :label="isZh ? '局域网共享' : 'LAN sharing'"
              @update:model-value="(v) => onApplySettingsPatch({ allow_lan: Boolean(v) })"
            />
          </div>

          <!-- Truthful contextual status explanation (NEVER contradicts switches above) -->
          <div v-if="trafficHandlingNote" class="mcw-state-note text-caption text-medium-emphasis mb-3" data-testid="mcw-traffic-note">
            <v-icon size="14" class="mr-1 flex-shrink-0">mdi-information-outline</v-icon>
            <span>{{ trafficHandlingNote }}</span>
          </div>

          <!-- Template Quick Picker + Local Proxy Copy Row -->
          <div v-if="!isRemote" class="mcw-runtime-rows">
            <div class="mcw-runtime-row">
              <span class="mcw-runtime-key">{{ isZh ? '分流模板' : 'Template' }}</span>
              <div class="d-flex align-center flex-wrap ga-2">
                <v-chip
                  v-for="tpl in quickTemplateChips"
                  :key="tpl.value"
                  size="x-small"
                  :color="normalizedTemplatePreset === tpl.value ? 'primary' : undefined"
                  :variant="normalizedTemplatePreset === tpl.value ? 'flat' : 'outlined'"
                  @click="onSwitchTemplatePreset(tpl.value)"
                >
                  {{ tpl.label }}
                </v-chip>
              </div>
            </div>

            <div class="mcw-runtime-row">
              <span class="mcw-runtime-key">{{ isZh ? '本地代理端口' : 'Local Proxy' }}</span>
              <div class="d-flex align-center ga-2 min-width-0">
                <code class="mcw-proxy-code mh-mono">{{ localProxyAddress }}</code>
                <v-btn
                  size="x-small"
                  variant="tonal"
                  :color="copiedEnv ? 'success' : 'primary'"
                  :prepend-icon="copiedEnv ? 'mdi-check' : 'mdi-content-copy'"
                  data-testid="mcw-copy-proxy-env-btn"
                  @click="copyProxyEnv"
                >
                  {{ copiedEnv ? (isZh ? '已复制' : 'Copied') : (isZh ? '复制终端命令' : 'Copy Env') }}
                </v-btn>
              </div>
            </div>
          </div>
        </section>
      </div>

      <!-- ROW 2: Full-Width Real-Time Traffic Sparkline + 6 Crisp Tabular KPIs -->
      <section class="mcw-bento-card" data-testid="mcw-home-traffic-card">
        <div class="mcw-card-head mb-2">
          <div class="d-flex align-center flex-wrap ga-2">
            <h3 class="mcw-card-title">{{ isZh ? '实时吞吐与运行指标' : 'Live Throughput & Telemetry' }}</h3>
            <span class="mcw-subtle-tag mh-mono mh-tabular">
              ↓ {{ formatRate(snapshot.down_bps) }} · ↑ {{ formatRate(snapshot.up_bps) }}
            </span>
          </div>
          <span v-if="quotaSummaryLabel" class="text-caption text-medium-emphasis mh-tabular">
            {{ quotaSummaryLabel }}
          </span>
        </div>

        <TrafficSparkCanvas
          :up-bps="snapshot.up_bps"
          :down-bps="snapshot.down_bps"
          :upload-total="snapshot.upload_total"
          :download-total="snapshot.download_total"
          :width="920"
          :height="86"
        />

        <div class="mcw-kpi-grid mt-3">
          <div class="mcw-kpi-tile">
            <div class="mcw-kpi-label">{{ isZh ? '实时下载 / 上传' : 'Live Down / Up' }}</div>
            <div class="mcw-kpi-val mh-tabular">↓ {{ formatRate(snapshot.down_bps) }} · ↑ {{ formatRate(snapshot.up_bps) }}</div>
          </div>
          <div class="mcw-kpi-tile">
            <div class="mcw-kpi-label">{{ isZh ? '本次累计流量' : 'Session Transfer' }}</div>
            <div class="mcw-kpi-val mh-tabular">{{ formatBytes(snapshot.download_total + snapshot.upload_total) }}</div>
          </div>
          <div class="mcw-kpi-tile">
            <div class="mcw-kpi-label">{{ isZh ? '活跃连接 (TCP/UDP)' : 'Active Flows' }}</div>
            <div class="mcw-kpi-val mh-tabular">{{ snapshot.active_flows_tcp ?? 0 }} / {{ snapshot.active_flows_udp ?? 0 }}</div>
          </div>
          <div class="mcw-kpi-tile">
            <div class="mcw-kpi-label">{{ isZh ? '策略组 / 出口节点' : 'Groups / Nodes' }}</div>
            <div class="mcw-kpi-val mh-tabular">{{ snapshot.groups.length }} / {{ outboundCount }}</div>
          </div>
          <div class="mcw-kpi-tile">
            <div class="mcw-kpi-label">{{ isZh ? '分流规则 / 规则集' : 'Rules / Providers' }}</div>
            <div class="mcw-kpi-val mh-tabular">{{ totalRuleCount }} / {{ (snapshot.rule_providers ?? []).length }}</div>
          </div>
          <div class="mcw-kpi-tile">
            <div class="mcw-kpi-label">{{ isZh ? '保护策略' : 'Protection' }}</div>
            <div class="mcw-kpi-val">
              {{ snapshot.cn_bypass !== false ? (isZh ? '国内直连' : 'CN Direct') : (isZh ? '全流量' : 'All Proxy') }}
              · {{ snapshot.adblock_enabled ? (isZh ? '去广告开' : 'AdBlock') : (isZh ? '标准' : 'Std') }}
            </div>
          </div>
        </div>
      </section>

      <!-- ROW 3: Website Connectivity Latency Check + Live Exit IP Geo Inspector (Local Mode) -->
      <section v-if="!isRemote" class="mcw-bento-card" data-testid="mcw-home-connectivity-card">
        <div class="mcw-card-head mb-3">
          <h3 class="mcw-card-title">{{ isZh ? '网站连通性测速与出口检测' : 'Website Reachability & Exit IP' }}</h3>
          <div class="d-flex align-center ga-2">
            <v-btn
              size="x-small"
              variant="outlined"
              prepend-icon="mdi-radar"
              :loading="testingAllSites"
              data-testid="mcw-site-test-all-btn"
              @click="testAllSites"
            >
              {{ isZh ? '一键全部测速' : 'Test All Sites' }}
            </v-btn>
            <v-btn
              size="x-small"
              variant="tonal"
              color="primary"
              prepend-icon="mdi-ip-network-outline"
              :loading="loadingIpInfo"
              data-testid="mcw-ip-info-btn"
              @click="fetchExitIpInfo"
            >
              {{ isZh ? '检测出口 IP' : 'Check Exit IP' }}
            </v-btn>
          </div>
        </div>

        <div class="mcw-connectivity-split">
          <!-- Left: 5 Website Quick Latency Cards -->
          <div class="mcw-site-grid">
            <button
              v-for="site in SITE_TARGETS"
              :key="site.id"
              type="button"
              class="mcw-site-tile"
              :data-testid="`mcw-site-tile-${site.id}`"
              @click="testSingleSite(site)"
            >
              <div class="d-flex align-center ga-2 min-width-0">
                <v-icon size="16" color="primary">{{ site.icon }}</v-icon>
                <span class="text-body-2 font-weight-medium text-truncate">{{ site.name }}</span>
              </div>
              <span class="mcw-site-rtt mh-tabular" :class="siteStatusClass(site.id)">
                {{ siteStatusText(site.id) }}
              </span>
            </button>
          </div>

          <!-- Right: Live Exit IP & Geo Summary -->
          <div class="mcw-exit-geo-box" data-testid="mcw-exit-geo-panel">
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
              <span class="text-caption font-weight-semibold text-medium-emphasis">
                {{ isZh ? '本次检测出口' : 'Tested Exit Route' }}
              </span>
              <span class="text-caption mh-mono text-medium-emphasis">
                {{ exitRouteCaption }}
              </span>
            </div>
            <div class="mcw-exit-geo-rows">
              <div class="mcw-exit-row">
                <span class="mcw-runtime-key">IP</span>
                <span class="mh-mono font-weight-semibold">{{ exitIpDisplay }}</span>
              </div>
              <div class="mcw-exit-row">
                <span class="mcw-runtime-key">{{ isZh ? '国家 / 城市' : 'Location' }}</span>
                <span class="text-truncate">{{ exitLocationDisplay }}</span>
              </div>
              <div class="mcw-exit-row">
                <span class="mcw-runtime-key">{{ isZh ? '运营商 / ASN' : 'ISP / ASN' }}</span>
                <span class="text-truncate mh-mono text-caption">{{ exitIspDisplay }}</span>
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════════
         TAB 2: PROXIES — NODES + SUBSCRIPTIONS & PROFILES (2-WAY SUB-SWITCH)
    ═══════════════════════════════════════════════════════════════════════ -->
    <div
      v-if="isTabWarm('proxies')"
      v-show="!isTabSwitching && renderedTab === 'proxies'"
      class="d-flex flex-column ga-3"
      data-testid="mcw-panel-proxies"
    >
      <div class="mcw-subbar">
        <v-btn-toggle
          v-if="capabilities.canManageProfiles"
          v-model="proxiesSubTab"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="mcw-proxies-subtabs"
        >
          <v-btn value="nodes" size="small" data-testid="mcw-subtab-nodes">
            {{ isZh ? '代理节点' : 'Nodes' }}
          </v-btn>
          <v-btn value="profiles" size="small" data-testid="mcw-subtab-profiles">
            {{ isZh ? '订阅与配置' : 'Subscriptions & Profiles' }}
          </v-btn>
        </v-btn-toggle>

        <div v-if="!isRemote && proxiesSubTab === 'nodes'" class="d-flex align-center flex-wrap ga-2">
          <span class="text-caption font-weight-semibold text-medium-emphasis">
            {{ isZh ? '分流模板：' : 'Template:' }}
          </span>
          <v-chip
            v-for="tpl in quickTemplateChips"
            :key="tpl.value"
            size="x-small"
            :color="normalizedTemplatePreset === tpl.value ? 'primary' : undefined"
            :variant="normalizedTemplatePreset === tpl.value ? 'flat' : 'outlined'"
            @click="onSwitchTemplatePreset(tpl.value)"
          >
            {{ tpl.label }}
          </v-chip>
        </div>
      </div>

      <DesktopPageLoadingShell
        v-if="isProxiesSubSwitching"
        compact
        :loading-label="switchingProxiesSubLabel"
        test-id="mcw-proxies-subtab-loading-shell"
      />

      <div
        v-if="isProxiesSubWarm('nodes') || !capabilities.canManageProfiles"
        v-show="!isProxiesSubSwitching && (renderedProxiesSubTab === 'nodes' || !capabilities.canManageProfiles)"
      >
        <DesktopPageLoadingShell
          v-if="loading && snapshot.groups.length === 0"
          compact
          :loading-label="isZh ? '正在加载代理节点…' : 'Loading proxy nodes…'"
          test-id="mcw-proxies-loading-shell"
        />
        <ProxyVirtualGrid
          v-else
          :groups="snapshot.groups"
          :nodes="snapshot.nodes"
          :probing-group="probingGroup"
          :probing-all="probingAll"
          :allow-probe="capabilities.canProbe"
          @select-node="onSelectNode"
          @probe-group="onProbeGroup"
          @probe-all="onProbeAllGroups"
        />
      </div>

      <!-- Sub-panel: Subscriptions & Profiles + YAML Override Editor -->
      <div
        v-if="capabilities.canManageProfiles && !isProxiesSubSwitching && renderedProxiesSubTab === 'profiles'"
        class="d-flex flex-column ga-3"
        data-testid="mcw-panel-profiles"
      >
        <v-card variant="outlined" rounded="lg" class="pa-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-2 font-weight-semibold">{{ isZh ? '订阅与配置' : 'Subscriptions & Profiles' }}</div>
              <div v-if="quotaSummaryLabel" class="text-caption text-medium-emphasis mh-tabular">
                {{ quotaSummaryLabel }}
              </div>
            </div>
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

        <v-card variant="outlined" rounded="lg" class="pa-4">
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
            :placeholder="'# YAML override (local service protects controller, secret & TUN)'"
            data-testid="mcw-yaml-editor"
            @update:model-value="onYamlEdited"
          />
        </v-card>
      </div>
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════════
         TAB 3: ROUTING — SINGLE FLAT SEGMENTED BAR (RULES | RULE SETS | APP ROUTING)
    ═══════════════════════════════════════════════════════════════════════ -->
    <div
      v-if="(capabilities.canViewRules || capabilities.canAppRules) && isTabWarm('routing')"
      v-show="!isTabSwitching && renderedTab === 'routing'"
      class="d-flex flex-column ga-3"
      data-testid="mcw-panel-routing"
    >
      <div v-if="capabilities.canViewRules || capabilities.canAppRules" class="mcw-subbar">
        <v-btn-toggle
          v-model="routingSubTab"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="mcw-routing-subtabs"
        >
          <v-btn v-if="capabilities.canViewRules" value="rules" size="small" data-testid="mcw-subtab-rules">
            {{ isZh ? '分流规则' : 'Rules' }}
            <span v-if="totalRuleCount > 0" class="mcw-tab-badge mh-tabular">{{ totalRuleCount }}</span>
          </v-btn>
          <v-btn v-if="capabilities.canViewRules" value="providers" size="small" data-testid="mcw-subtab-providers">
            {{ isZh ? '规则集' : 'Rule Sets' }}
            <span v-if="(snapshot.rule_providers ?? []).length > 0" class="mcw-tab-badge mh-tabular">
              {{ (snapshot.rule_providers ?? []).length }}
            </span>
          </v-btn>
          <v-btn v-if="capabilities.canAppRules" value="app-rules" size="small" data-testid="mcw-subtab-app-rules">
            {{ isZh ? '应用分流' : 'App Routing' }}
          </v-btn>
        </v-btn-toggle>
      </div>

      <DesktopPageLoadingShell
        v-if="isRoutingSubSwitching"
        compact
        :loading-label="switchingRoutingSubLabel"
        test-id="mcw-routing-subtab-loading-shell"
      />

      <VpnRulesPanel
        v-else-if="capabilities.canViewRules && (renderedRoutingSubTab === 'rules' || renderedRoutingSubTab === 'providers')"
        :external-mode="renderedRoutingSubTab === 'providers' ? 'providers' : 'rules'"
        :active-rules="snapshot.active_rules ?? []"
        :custom-rules="snapshot.custom_rules ?? []"
        :rule-providers="snapshot.rule_providers ?? []"
        :group-names="snapshot.groups.map((g) => g.name)"
        :route-mode="snapshot.route_mode"
        :adblock-enabled="Boolean(snapshot.adblock_enabled)"
        :template-preset="snapshot.template_preset"
        :saving-rules="savingSettings"
        :refreshing-provider="refreshingProvider"
        :eval-rule-fn="evalRuleFn"
        @save-custom-rules="onSaveCustomRules"
        @refresh-provider="onRefreshRuleProvider"
      />

      <div v-else-if="capabilities.canAppRules" data-testid="mcw-panel-app-rules">
        <VpnAppRulesTab
          :group-names="snapshot.groups.map((g) => g.name)"
          :exit-ip="snapshot.exit_ip"
          :exit-region="snapshot.exit_region"
          :load-rules="appRulesLoader"
          :save-rules="appRulesSaver"
        />
      </div>
    </div>

    <!-- OPTIONAL REMOTE SUPER-ADMIN GAME BOOST TAB (Desktop uses standalone /game-boost sidebar route) -->
    <div
      v-if="!isTabSwitching && renderedTab === 'game-boost' && showGameBoostTab"
      data-testid="mcw-panel-game-boost"
    >
      <VpnGameBoostTab
        :device-scope-key="gameBoostDeviceScopeKey"
        :is-remote="isRemote"
        :proxy-nodes="Object.keys(snapshot.nodes)"
        :load-game-boost="gameBoostLoader"
        :save-game-boost="gameBoostSaver"
        :probe-game-boost="gameBoostProber"
      />
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════════
         TAB 4: ACTIVITY — LIVE CONNECTIONS + LOGS (2-WAY SUB-SWITCH)
    ═══════════════════════════════════════════════════════════════════════ -->
    <div
      v-if="!isTabSwitching && renderedTab === 'activity' && (capabilities.canViewConnections || capabilities.canViewLogs)"
      class="d-flex flex-column ga-3"
      data-testid="mcw-panel-activity"
    >
      <div v-if="capabilities.canViewConnections && capabilities.canViewLogs" class="mcw-subbar">
        <v-btn-toggle
          v-model="activitySubTab"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="mcw-activity-subtabs"
        >
          <v-btn value="connections" size="small" data-testid="mcw-subtab-connections">
            {{ isZh ? '活跃连接' : 'Connections' }}
            <span v-if="activeFlowTotal > 0" class="mcw-tab-badge mh-tabular">{{ activeFlowTotal }}</span>
          </v-btn>
          <v-btn value="logs" size="small" data-testid="mcw-subtab-logs">
            {{ isZh ? '运行日志' : 'Logs' }}
          </v-btn>
        </v-btn-toggle>
      </div>

      <DesktopPageLoadingShell
        v-if="isActivitySubSwitching"
        compact
        :loading-label="switchingActivitySubLabel"
        test-id="mcw-activity-subtab-loading-shell"
      />

      <div v-else-if="capabilities.canViewConnections && renderedActivitySubTab === 'connections'" data-testid="mcw-panel-connections">
        <ConnectionsVirtualTable
          :connections="connections"
          @close-one="closeConn"
          @close-all="closeAllConns"
        />
      </div>

      <div v-else-if="capabilities.canViewLogs" data-testid="mcw-panel-logs">
        <LogsRingViewer :logs="logs" @clear="clearLogs" />
      </div>
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════════
         TAB 5: SETTINGS — GROUPED SETTINGS + LAN SHARING + TROUBLESHOOTING
    ═══════════════════════════════════════════════════════════════════════ -->
    <div
      v-if="isTabWarm('settings')"
      v-show="!isTabSwitching && renderedTab === 'settings'"
      class="d-flex flex-column ga-4"
      data-testid="mcw-panel-settings-root"
    >
      <VpnSettingsPanel
        v-if="capabilities.canEditSettings"
        :snapshot="snapshot"
        :templates="templates"
        :saving="savingSettings"
        @apply="onApplySettingsPatch"
      />

      <v-card v-if="capabilities.canRouterLan" variant="outlined" rounded="lg" class="pa-4" data-testid="mcw-panel-router-lan">
        <div class="text-subtitle-2 font-weight-semibold mb-3">
          {{ isZh ? '局域网共享' : 'LAN Sharing' }}
        </div>
        <VpnRouterLanTab />
      </v-card>

      <!-- Troubleshooting & Repair (replaces top-level Maintenance tab) -->
      <v-card variant="outlined" rounded="lg" class="pa-4" data-testid="mcw-panel-maintenance">
        <div class="text-subtitle-2 font-weight-semibold mb-1">
          {{ isZh ? '故障排查与修复' : 'Troubleshooting & Repair' }}
        </div>
        <div class="text-caption text-medium-emphasis mb-3">
          {{ isZh ? '遇到域名解析异常、规则过期或网络卡顿时，可一键清理缓存或重启代理服务。' : 'Flush DNS cache, refresh geo databases, or restart the proxy service when diagnosing issues.' }}
        </div>
        <div class="d-flex flex-wrap ga-2">
          <v-btn
            size="small"
            variant="tonal"
            prepend-icon="mdi-cached"
            data-testid="mcw-maint-flush-fake-ip"
            @click="runMaint('flush_fake_ip')"
          >
            {{ isZh ? '清理 DNS 缓存' : 'Flush DNS cache' }}
          </v-btn>
          <v-btn
            size="small"
            variant="tonal"
            prepend-icon="mdi-database-refresh-outline"
            data-testid="mcw-maint-update-geodata"
            @click="runMaint('update_geodata')"
          >
            {{ isZh ? '更新地理数据库' : 'Update GeoData' }}
          </v-btn>
          <v-btn
            size="small"
            variant="tonal"
            prepend-icon="mdi-sync"
            data-testid="mcw-maint-sync-core"
            @click="runMaint('sync_core')"
          >
            {{ isZh ? '同步代理服务' : 'Sync proxy service' }}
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
            {{ isZh ? '重启代理服务' : 'Restart proxy service' }}
          </v-btn>
        </div>

        <!-- Technical details tucked quietly inside Troubleshooting -->
        <details v-if="snapshot.core_version || snapshot.listen_addr" class="mcw-diag-details mt-4" data-testid="mcw-tech-details">
          <summary class="text-caption text-medium-emphasis">
            {{ isZh ? '技术详情（用于排障）' : 'Technical details (diagnostics)' }}
          </summary>
          <div class="text-caption mh-mono text-medium-emphasis mt-2">
            Engine: {{ snapshot.core_engine || 'proxy' }}
            <template v-if="snapshot.core_version"> · Build: {{ snapshot.core_version }}</template>
            <template v-if="snapshot.listen_addr"> · Listen: {{ snapshot.listen_addr }}</template>
            <template v-if="snapshot.apply_state"> · State: {{ snapshot.apply_state }}</template>
          </div>
        </details>
      </v-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onActivated, onDeactivated, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { fetchSwr, getCachedResource, setCachedResource } from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useDeferredTab } from '@/composables/useKeepAliveState'
import {
  DEFAULT_GAME_BOOST_PRESETS,
  getPlatformAdapter,
  isSuperAdminBuildEnabled,
  isTauriRuntime,
  type DeviceVpnCommandResponse,
  type DeviceVpnOperation,
  type LocalVpnApplyPatch,
  type LocalVpnConnectionRow,
  type LocalVpnEvalRuleRequest,
  type LocalVpnEvalRuleResponse,
  type LocalVpnIpInfo,
  type LocalVpnLogRow,
  type LocalVpnSnapshot,
  type LocalVpnTemplateItem,
  type VpnAppRule,
  type VpnAppRulesResponse,
  type VpnGameBoostConfig,
} from '@/platform'
import { vpnLatencyTier } from '@/utils/latencyTone'
import { useAuthStore } from '@/stores/auth'
import { usePlatformStore } from '@/stores/platform'
import SfIcon from '@/components/common/SfIcon.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import ProxyVirtualGrid from './ProxyVirtualGrid.vue'
import TrafficSparkCanvas from './TrafficSparkCanvas.vue'
import ConnectionsVirtualTable from './ConnectionsVirtualTable.vue'
import LogsRingViewer from './LogsRingViewer.vue'
import VpnAppRulesTab from './VpnAppRulesTab.vue'
import VpnGameBoostTab from './VpnGameBoostTab.vue'
import VpnRouterLanTab from './VpnRouterLanTab.vue'
import VpnRulesPanel from './VpnRulesPanel.vue'
import VpnSettingsPanel from './VpnSettingsPanel.vue'

const SITE_TARGETS = [
  { id: 'apple', name: 'Apple', url: 'https://www.apple.com', icon: 'mdi-apple' },
  { id: 'github', name: 'GitHub', url: 'https://github.com', icon: 'mdi-github' },
  { id: 'google', name: 'Google', url: 'https://www.google.com', icon: 'mdi-google' },
  { id: 'youtube', name: 'YouTube', url: 'https://www.youtube.com', icon: 'mdi-youtube' },
  { id: 'claude', name: 'Claude', url: 'https://claude.ai', icon: 'mdi-creation-outline' },
] as const

const props = withDefaults(
  defineProps<{
    mode?: 'local' | 'remote'
    tenantId?: string
    agentId?: string
    title?: string
    isRouter?: boolean
    hideGameBoostTab?: boolean
  }>(),
  {
    mode: 'local',
    tenantId: '',
    agentId: '',
    title: '',
    isRouter: false,
    hideGameBoostTab: false,
  },
)

const { t, locale } = useI18n()
const isZh = computed(() => String(locale.value).startsWith('zh'))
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
        canViewRules: false,
        canEditSettings: false,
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
        canViewRules: true,
        canEditSettings: true,
        canAppRules: true,
        canGameBoost: getPlatformAdapter().runtime === 'desktop',
        canRouterLan: Boolean(props.isRouter || snapshot.value.gateway_mode === 'router_mix'),
        canRestartCore: true,
      },
)

const showGameBoostTab = computed(() => !props.hideGameBoostTab && capabilities.value.canGameBoost)

const tab = ref<'overview' | 'proxies' | 'routing' | 'game-boost' | 'activity' | 'settings'>('overview')
const proxiesSubTab = ref<'nodes' | 'profiles'>('nodes')
const routingSubTab = ref<'rules' | 'providers' | 'app-rules'>('rules')
const activitySubTab = ref<'connections' | 'logs'>('connections')

const {
  renderedTab,
  isSwitching: isTabSwitching,
  isWarm: isTabWarm,
  resetWarm: resetWarmTabs,
} = useDeferredTab(tab)
const {
  renderedTab: renderedProxiesSubTab,
  isSwitching: isProxiesSubSwitching,
  isWarm: isProxiesSubWarm,
  resetWarm: resetWarmProxiesSubTabs,
} = useDeferredTab(proxiesSubTab)
const {
  renderedTab: renderedRoutingSubTab,
  isSwitching: isRoutingSubSwitching,
  resetWarm: resetWarmRoutingSubTabs,
} = useDeferredTab(routingSubTab, { trackWarm: false })
const {
  renderedTab: renderedActivitySubTab,
  isSwitching: isActivitySubSwitching,
  resetWarm: resetWarmActivitySubTabs,
} = useDeferredTab(activitySubTab, { trackWarm: false })

const switchingTabLabel = computed(() => {
  switch (tab.value) {
    case 'overview':
      return isZh.value ? '正在打开概览…' : 'Opening Overview…'
    case 'proxies':
      return isZh.value ? '正在加载代理节点…' : 'Loading Proxies…'
    case 'routing':
      return isZh.value ? '正在加载分流规则…' : 'Loading Routing…'
    case 'game-boost':
      return isZh.value ? '正在加载游戏加速…' : 'Loading Game Boost…'
    case 'activity':
      return isZh.value ? '正在加载活动监控…' : 'Loading Activity…'
    case 'settings':
      return isZh.value ? '正在加载设置…' : 'Loading Settings…'
    default:
      return isZh.value ? '正在加载…' : 'Loading…'
  }
})

const switchingProxiesSubLabel = computed(() =>
  proxiesSubTab.value === 'profiles'
    ? (isZh.value ? '正在加载订阅与配置…' : 'Loading Subscriptions & Profiles…')
    : (isZh.value ? '正在加载代理节点…' : 'Loading proxy nodes…'),
)

const switchingRoutingSubLabel = computed(() => {
  if (routingSubTab.value === 'providers') {
    return isZh.value ? '正在加载规则集…' : 'Loading Rule Sets…'
  }
  if (routingSubTab.value === 'app-rules') {
    return isZh.value ? '正在加载应用分流…' : 'Loading App Routing…'
  }
  return isZh.value ? '正在加载分流规则…' : 'Loading Rules…'
})

const switchingActivitySubLabel = computed(() =>
  activitySubTab.value === 'logs'
    ? (isZh.value ? '正在加载运行日志…' : 'Loading Logs…')
    : (isZh.value ? '正在加载活跃连接…' : 'Loading Connections…'),
)
const busyAction = ref<'starting' | 'stopping' | 'switching' | null>(null)
const initialResolved = ref(false)
const loading = ref(false)
const savingSettings = ref(false)
const error = ref('')
const notice = ref('')
const probingGroup = ref<string | null>(null)
const probingAll = ref(false)
const refreshingProvider = ref<string | null>(null)
const copiedEnv = ref(false)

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
    active_rules: [],
    custom_rules: [],
    rule_providers: [],
  }
}

function initialLocalSnapshot(): LocalVpnSnapshot {
  if (!isRemote.value) {
    if (platformStore.localVpnSnapshot) {
      return platformStore.localVpnSnapshot
    }
    if (isTauriRuntime()) {
      const cached = getCachedResource<LocalVpnSnapshot>('desktop:vpn:snapshot')
      if (cached) return cached
    }
  }
  return emptySnapshot()
}

const snapshot = shallowRef<LocalVpnSnapshot>(initialLocalSnapshot())
const templates = shallowRef<LocalVpnTemplateItem[]>([])
const connections = shallowRef<LocalVpnConnectionRow[]>([])
const logs = shallowRef<LocalVpnLogRow[]>([])
const newSubName = ref('')
const newSubUrl = ref('')

// Website reachability & Exit IP diagnostics
const siteStates = reactive<Record<string, { status: 'idle' | 'checking' | 'ok' | 'err'; ms: number | null }>>({
  apple: { status: 'idle', ms: null },
  github: { status: 'idle', ms: null },
  google: { status: 'idle', ms: null },
  youtube: { status: 'idle', ms: null },
  claude: { status: 'idle', ms: null },
})
const testingAllSites = ref(false)
const loadingIpInfo = ref(false)
const ipInfo = ref<LocalVpnIpInfo | null>(null)
const ipInfoTestedAt = ref<string>('')
const ipInfoViaProxy = ref<boolean>(false)

// Quick group selector on Overview
const quickGroupName = ref('')

watch(
  () => snapshot.value.groups,
  (groups) => {
    if (!groups.length) {
      quickGroupName.value = ''
      return
    }
    if (!groups.some((g) => g.name === quickGroupName.value)) {
      const firstEditable = groups.find((g) => g.editable !== false && g.type === 'Selector')
      quickGroupName.value = firstEditable?.name ?? groups[0].name
    }
  },
  { immediate: true },
)

const quickGroupItems = computed(() =>
  snapshot.value.groups.map((g) => ({
    title: `${g.name}${g.now ? ` (${g.now})` : ''}`,
    value: g.name,
  })),
)

const quickActiveGroup = computed(
  () => snapshot.value.groups.find((g) => g.name === quickGroupName.value) ?? snapshot.value.groups[0] ?? null,
)
const quickGroupEditable = computed(
  () => Boolean(quickActiveGroup.value && quickActiveGroup.value.editable !== false && quickActiveGroup.value.type === 'Selector'),
)
const quickSelectedNode = computed(() => quickActiveGroup.value?.now ?? '')
const quickNodeItems = computed(() => {
  const g = quickActiveGroup.value
  if (!g) return []
  return g.all.map((name) => {
    const nd = snapshot.value.nodes[name]
    const delay = nd?.delay_ms && nd.delay_ms > 0 ? ` · ${nd.delay_ms} ms` : ''
    return { title: `${name}${delay}`, value: name }
  })
})

function resolveSelectionChain(startGroup?: string): { leaf: string; chain: string } {
  const byName = new Map(snapshot.value.groups.map((g) => [g.name, g]))
  const first =
    (startGroup ? byName.get(startGroup) : null) ??
    snapshot.value.groups.find((g) => g.editable !== false && g.type === 'Selector') ??
    snapshot.value.groups[0]
  if (!first) return { leaf: isZh.value ? '未选择节点' : 'No active node', chain: '' }
  const hops: string[] = [first.name]
  let cur = first.now
  const visited = new Set<string>([first.name])
  let guard = 0
  while (cur && byName.has(cur) && !visited.has(cur) && guard < 6) {
    hops.push(cur)
    visited.add(cur)
    cur = byName.get(cur)!.now
    guard += 1
  }
  const leaf = cur || first.name
  if (cur && cur !== hops[hops.length - 1]) hops.push(cur)
  return { leaf, chain: hops.join(' → ') }
}

const primaryResolution = computed(() => resolveSelectionChain(quickGroupName.value))
const resolvedPrimarySelection = computed(() => primaryResolution.value.chain || primaryResolution.value.leaf)
const primarySelectionDelayMs = computed<number | null>(() => {
  const nd = snapshot.value.nodes[primaryResolution.value.leaf]
  return typeof nd?.delay_ms === 'number' ? nd.delay_ms : null
})

const outboundCount = computed(() => {
  const nodeKeys = Object.keys(snapshot.value.nodes).length
  return Math.max(nodeKeys, snapshot.value.subscription_node_count ?? 0)
})
const totalRuleCount = computed(
  () => (snapshot.value.active_rules?.length ?? 0) + (snapshot.value.custom_rules?.length ?? 0),
)
const activeFlowTotal = computed(
  () => (snapshot.value.active_flows_tcp ?? 0) + (snapshot.value.active_flows_udp ?? 0),
)

const hasResidualSystemProxy = computed(
  () => !isRemote.value && !snapshot.value.running && Boolean(snapshot.value.system_proxy),
)

const hasConfirmedLocalListener = computed(() =>
  Boolean(snapshot.value.listen_addr || (snapshot.value.mixed_port && snapshot.value.mixed_port > 0)),
)

const runningStatusToneClass = computed(() => {
  if (hasResidualSystemProxy.value) return 'mh-presence--stale mcw-status-pill--warn'
  if (!snapshot.value.running) return 'mh-presence--offline'
  if (!snapshot.value.system_proxy && !snapshot.value.tun_enabled && !hasConfirmedLocalListener.value) {
    return 'mh-presence--stale mcw-status-pill--warn'
  }
  return 'mh-presence--online mcw-status-pill--on'
})

const runningStatusLabel = computed(() => {
  if (busyAction.value === 'starting') return isZh.value ? '正在启动…' : 'Starting…'
  if (busyAction.value === 'stopping') return isZh.value ? '正在停止…' : 'Stopping…'
  if (!initialResolved.value && loading.value) return isZh.value ? '正在同步状态…' : 'Syncing…'
  if (hasResidualSystemProxy.value) {
    return isZh.value ? '需要注意 · 系统代理仍开启' : 'Needs attention · System proxy still on'
  }
  if (!snapshot.value.running) return isZh.value ? '已停止' : 'Stopped'
  if (snapshot.value.tun_enabled && snapshot.value.system_proxy) {
    return isZh.value ? '运行中 · 设备流量 (TUN) + 系统代理' : 'Running · Device traffic + system proxy'
  }
  if (snapshot.value.tun_enabled || snapshot.value.gateway_mode === 'tun') {
    return isZh.value ? '运行中 · 接管设备流量 (TUN)' : 'Running · Device traffic (TUN)'
  }
  if (snapshot.value.system_proxy) {
    return isZh.value ? '运行中 · 系统代理已开启' : 'Running · System proxy on'
  }
  if (hasConfirmedLocalListener.value) {
    return isZh.value ? '运行中 · 仅本地端口' : 'Running · Local ports only'
  }
  return isZh.value ? '需要注意 · 无可用流量入口' : 'Needs attention · No traffic entry'
})

const trafficHandlingNote = computed(() => {
  if (hasResidualSystemProxy.value) {
    return isZh.value
      ? '代理服务已停止，但系统代理设置尚未清理，可能导致网页无法打开；点击上方按钮即可修复。'
      : 'Proxy service is stopped while the OS system proxy is still enabled. Click Clear system proxy to repair.'
  }
  if (snapshot.value.running && snapshot.value.route_mode === 'direct') {
    return isZh.value
      ? '当前为「全部直连」模式：所有流量直接访问目标网站，不经代理节点（服务保持待命）。'
      : 'All direct mode: traffic bypasses proxy nodes while the local service stays ready.'
  }
  if (snapshot.value.running && !snapshot.value.system_proxy && !snapshot.value.tun_enabled) {
    return isZh.value
      ? `当前仅本地端口 ${localProxyAddress.value} 在监听：只有手动配置了此端口的应用会经由 MeshHarbor 转发。`
      : `Only apps configured to use ${localProxyAddress.value} will connect through MeshHarbor.`
  }
  if (snapshot.value.running && snapshot.value.tun_enabled) {
    return isZh.value
      ? 'TUN 模式接管本机大多数应用流量（绕过列表与直连规则仍会生效）。'
      : 'TUN routes most device traffic through MeshHarbor (bypass rules and exclusions still apply).'
  }
  if (!snapshot.value.running) {
    return isZh.value
      ? '代理服务已停止（不影响「我的设备网络」的设备互联与远程控制）。'
      : 'Proxy service is stopped (your device mesh and remote access remain unaffected).'
  }
  return ''
})

const exitRouteCaption = computed(() => {
  if (ipInfo.value && ipInfoTestedAt.value) {
    const route = ipInfoViaProxy.value
      ? (isZh.value ? `经由 ${localProxyAddress.value}` : `Via ${localProxyAddress.value}`)
      : (isZh.value ? '本机直连' : 'Direct')
    return `${route} · ${ipInfoTestedAt.value}`
  }
  return snapshot.value.running
    ? (isZh.value ? `将经由 ${localProxyAddress.value} 检测` : `Will test via ${localProxyAddress.value}`)
    : (isZh.value ? '将经由本机直连检测' : 'Will test direct route')
})

const displayExitChip = computed(() => {
  const region = ipInfo.value?.country || snapshot.value.exit_region
  const ip = ipInfo.value?.ip || snapshot.value.exit_ip
  return [region, ip].filter(Boolean).join(' · ')
})

const localProxyPort = computed(() => snapshot.value.mixed_port ?? 7890)
const localProxyAddress = computed(() => snapshot.value.listen_addr || `127.0.0.1:${localProxyPort.value}`)
const normalizedTemplatePreset = computed(() => (snapshot.value.template_preset || 'xboard').toLowerCase())

const quickTemplateChips = computed(() => {
  const seen = new Set<string>()
  const out: Array<{ value: string; label: string }> = []
  const knownLabels: Record<string, { zh: string; en: string }> = {
    xboard: { zh: '标准分流', en: 'Standard' },
    single: { zh: '单组极简', en: 'Simple' },
    none: { zh: '订阅原样', en: 'Original' },
    mobile: { zh: '极简移动', en: 'Mobile' },
  }
  const defaults = ['xboard', 'single', 'none']
  for (const id of defaults) {
    seen.add(id)
    const lbl = knownLabels[id]
    out.push({ value: id, label: isZh.value ? lbl.zh : lbl.en })
  }
  for (const tpl of templates.value) {
    const v = tpl.id.toLowerCase()
    if (!seen.has(v)) {
      seen.add(v)
      const known = knownLabels[v]
      out.push({
        value: tpl.id,
        label: known ? (isZh.value ? known.zh : known.en) : (tpl.name || tpl.id),
      })
    }
  }
  return out
})

const quotaSummaryLabel = computed(() => {
  const ui = snapshot.value.subscription_userinfo
  if (!ui) return ''
  const used = (ui.upload ?? 0) + (ui.download ?? 0)
  const parts: string[] = []
  if (ui.total && ui.total > 0) {
    parts.push(`${isZh.value ? '已用' : 'Used'} ${formatBytes(used)} / ${formatBytes(ui.total)}`)
  } else if (used > 0) {
    parts.push(`${isZh.value ? '订阅累计' : 'Subscription'} ${formatBytes(used)}`)
  }
  if (ui.expire && ui.expire > 0) {
    parts.push(`${isZh.value ? '到期' : 'Expires'} ${new Date(ui.expire * 1000).toLocaleDateString()}`)
  }
  return parts.join(' · ')
})

const exitIpDisplay = computed(() => ipInfo.value?.ip || snapshot.value.exit_ip || (isZh.value ? '点击「检测出口 IP」获取' : 'Click Check Exit IP'))
const exitLocationDisplay = computed(() => {
  const parts = [ipInfo.value?.country, ipInfo.value?.region, ipInfo.value?.city].filter(Boolean)
  if (parts.length) return parts.join(' · ')
  return snapshot.value.exit_region || '—'
})
const exitIspDisplay = computed(() => {
  const parts = [ipInfo.value?.isp || ipInfo.value?.org, ipInfo.value?.asn].filter(Boolean)
  return parts.length ? parts.join(' · ') : '—'
})

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = bytes
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i += 1
  }
  return `${i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`
}

function formatRate(bps: number): string {
  return `${formatBytes(bps)}/s`
}

function rttClass(ms: number | null): string {
  const tier = vpnLatencyTier(ms)
  if (tier === 'good') return 'mcw-rtt--good'
  if (tier === 'mid') return 'mcw-rtt--mid'
  if (tier === 'warn') return 'mcw-rtt--warn'
  return 'mcw-rtt--bad'
}

function siteStatusText(id: string): string {
  const s = siteStates[id]
  if (!s || s.status === 'idle') return isZh.value ? '点击测速' : 'Test'
  if (s.status === 'checking') return isZh.value ? '测速中…' : 'Testing…'
  if (s.status === 'ok' && s.ms !== null) return `${s.ms} ms`
  return isZh.value ? '不可达' : 'Failed'
}

function siteStatusClass(id: string): string {
  const s = siteStates[id]
  if (!s || s.status === 'idle' || s.status === 'checking') return 'text-medium-emphasis'
  if (s.status === 'ok') return rttClass(s.ms)
  return 'mcw-rtt--bad'
}

async function testSingleSite(site: { id: string; url: string }) {
  const adapter = getPlatformAdapter()
  if (!adapter.localVpn.siteTest) return
  siteStates[site.id] = { status: 'checking', ms: null }
  try {
    const port = snapshot.value.running ? localProxyPort.value : undefined
    const res = await adapter.localVpn.siteTest(site.url, port)
    siteStates[site.id] = res.ok
      ? { status: 'ok', ms: typeof res.latency_ms === 'number' ? res.latency_ms : 0 }
      : { status: 'err', ms: null }
  } catch {
    siteStates[site.id] = { status: 'err', ms: null }
  }
}

async function testAllSites() {
  testingAllSites.value = true
  try {
    await Promise.all(SITE_TARGETS.map((s) => testSingleSite(s)))
  } finally {
    testingAllSites.value = false
  }
}

async function fetchExitIpInfo() {
  const adapter = getPlatformAdapter()
  if (!adapter.localVpn.getIpInfo) return
  loadingIpInfo.value = true
  try {
    const viaProxy = Boolean(snapshot.value.running)
    const port = viaProxy ? localProxyPort.value : undefined
    ipInfo.value = await adapter.localVpn.getIpInfo(port)
    ipInfoViaProxy.value = viaProxy
    ipInfoTestedAt.value = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    loadingIpInfo.value = false
  }
}

let copiedEnvTimer: ReturnType<typeof setTimeout> | null = null

function clearCopiedEnvTimer() {
  if (copiedEnvTimer !== null) {
    clearTimeout(copiedEnvTimer)
    copiedEnvTimer = null
  }
  copiedEnv.value = false
}

async function copyProxyEnv() {
  const addr = localProxyAddress.value
  const cmd = `export https_proxy=http://${addr} http_proxy=http://${addr} all_proxy=socks5://${addr}`
  try {
    await navigator.clipboard?.writeText(cmd)
    copiedEnv.value = true
    if (copiedEnvTimer !== null) clearTimeout(copiedEnvTimer)
    copiedEnvTimer = setTimeout(() => {
      copiedEnvTimer = null
      copiedEnv.value = false
    }, 1800)
  } catch {
    notice.value = cmd
  }
}

async function fetchTemplates() {
  if (isRemote.value) return
  const adapter = getPlatformAdapter()
  if (!adapter.localVpn.listTemplates) return
  try {
    templates.value = isTauriRuntime()
      ? await fetchSwr('desktop:vpn:templates', () => adapter.localVpn.listTemplates!(), {
          staleTimeMs: 30_000,
        })
      : await adapter.localVpn.listTemplates()
  } catch {
    /* keep built-in template fallback */
  }
}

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
let selectSeq = 0
const selectSeqByGroup = new Map<string, number>()
const confirmedGroupNow = new Map<string, string>()
let routeModeSeq = 0
let confirmedRouteMode: LocalVpnSnapshot['route_mode'] | null = null
let gatewaySeq = 0
let busyActionOpSeq = 0
let savingSettingsOpSeq = 0
let releaseYamlLease: (() => void) | null = null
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
  initialResolved.value = Boolean(
    !isRemote.value && isTauriRuntime() && getCachedResource('desktop:vpn:snapshot'),
  )
  inFlightRefresh = null
  lastRefreshedRemoteRaw = null
  refreshSeq += 1
  selectSeq += 1
  selectSeqByGroup.clear()
  confirmedGroupNow.clear()
  routeModeSeq += 1
  confirmedRouteMode = null
  gatewaySeq += 1
  busyActionOpSeq += 1
  savingSettingsOpSeq += 1
  snapshot.value = initialLocalSnapshot()
  deviceCommandRevision.value = null
  deviceCommandEpoch.value = null
  deviceCommandAuthoritative.value = false
  error.value = ''
  notice.value = ''
  ipInfo.value = null
  if (modeChanged) {
    clearYamlDirty()
    yamlProfileId.value = ''
    yamlBaseline.value = ''
    yamlOverride.value = ''
    connections.value = []
    logs.value = []
    tab.value = 'overview'
  }
  resetWarmTabs(tab.value)
  resetWarmProxiesSubTabs(proxiesSubTab.value)
  resetWarmRoutingSubTabs(routingSubTab.value)
  resetWarmActivitySubTabs(activitySubTab.value)
}

function readExplicitCommandRevision(
  raw: Record<string, unknown> | LocalVpnSnapshot | null | undefined,
): number | null {
  if (!raw || typeof raw !== 'object') return null
  const rec = raw as Record<string, unknown>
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
  silent?: boolean
}): Promise<boolean> {
  const originScopeGen = deviceScopeGen
  const originIsRemote = isRemote.value
  const originTenantId = props.tenantId
  const originAgentId = props.agentId
  const reqSeq = ++refreshSeq
  if (!opts?.silent) loading.value = true
  if (!opts?.preserveError && !opts?.silent) error.value = ''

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
        confirmedRouteMode = snapshot.value.route_mode
        confirmedGroupNow.clear()
        for (const g of snapshot.value.groups) confirmedGroupNow.set(g.name, g.now)
        snapshotLoadedScopeGen = originScopeGen
        return true
      } else {
        const nextSnap = isTauriRuntime()
          ? await fetchSwr('desktop:vpn:snapshot', () => adapter.localVpn.getSnapshot(), {
              staleTimeMs: 4_000,
              force: !opts?.silent,
            })
          : await adapter.localVpn.getSnapshot()
        if (originScopeGen !== deviceScopeGen || reqSeq !== refreshSeq) return false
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
        confirmedRouteMode = mergedSnap.route_mode
        confirmedGroupNow.clear()
        for (const g of mergedSnap.groups) confirmedGroupNow.set(g.name, g.now)
        if (isTauriRuntime()) {
          setCachedResource('desktop:vpn:snapshot', mergedSnap)
        }
        snapshotLoadedScopeGen = originScopeGen
        if (tab.value === 'activity' && activitySubTab.value === 'connections') {
          await fetchConnections()
        } else if (tab.value === 'activity' && activitySubTab.value === 'logs') {
          await fetchLogs()
        } else if (tab.value === 'proxies' && proxiesSubTab.value === 'profiles') {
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
      if (!opts?.silent) {
        error.value = e instanceof Error ? e.message : String(e)
      }
      if (opts?.throwOnError) {
        throw e
      }
      return false
    } finally {
      if (inFlightRefresh?.reqSeq === reqSeq) {
        inFlightRefresh = null
      }
      if (originScopeGen === deviceScopeGen && reqSeq === refreshSeq) {
        initialResolved.value = true
        loading.value = false
      }
    }
  })()

  inFlightRefresh = { scopeGen: originScopeGen, reqSeq, promise: run }
  return run
}

async function applyGatewayPatch(
  patch: LocalVpnApplyPatch,
  action: 'starting' | 'stopping' | 'switching' = 'switching',
) {
  const originScopeGen = deviceScopeGen
  const reqSeq = ++gatewaySeq
  const myBusyOp = ++busyActionOpSeq
  const prevSnapshot = snapshot.value
  let optimisticSnap = prevSnapshot
  // Preserve `hasResidualSystemProxy` truthfulness — NEVER clear it optimistically!
  if (!hasResidualSystemProxy.value) {
    const nextGatewayMode = patch.gateway_mode ?? prevSnapshot.gateway_mode
    const nextRunning =
      patch.enabled !== undefined
        ? Boolean(patch.enabled && nextGatewayMode !== 'off')
        : prevSnapshot.running
    const nextSystemProxy =
      patch.system_proxy !== undefined
        ? nextRunning && Boolean(patch.system_proxy)
        : nextRunning
          ? prevSnapshot.system_proxy
          : false
    const nextTunEnabled = nextRunning && nextGatewayMode === 'tun'
    optimisticSnap = {
      ...prevSnapshot,
      running: nextRunning,
      gateway_mode: nextGatewayMode,
      system_proxy: nextSystemProxy,
      tun_enabled: nextTunEnabled,
      ...(patch.route_mode !== undefined ? { route_mode: patch.route_mode } : {}),
      ...(patch.template_preset !== undefined ? { template_preset: patch.template_preset } : {}),
      ...(patch.allow_lan !== undefined ? { allow_lan: patch.allow_lan } : {}),
    }
    snapshot.value = optimisticSnap
  }
  error.value = ''
  busyAction.value = action
  const prevFields = {
    running: prevSnapshot.running,
    gateway_mode: prevSnapshot.gateway_mode,
    system_proxy: prevSnapshot.system_proxy,
    tun_enabled: prevSnapshot.tun_enabled,
    route_mode: prevSnapshot.route_mode,
    template_preset: prevSnapshot.template_preset,
    allow_lan: prevSnapshot.allow_lan,
  }
  const rollbackIfLatest = () => {
    if (originScopeGen === deviceScopeGen && reqSeq === gatewaySeq) {
      // Field-scoped rollback: restore only gateway-owned fields so concurrent
      // node selections or unrelated updates are never clobbered.
      snapshot.value = {
        ...snapshot.value,
        running: prevFields.running,
        gateway_mode: prevFields.gateway_mode,
        system_proxy: prevFields.system_proxy,
        tun_enabled: prevFields.tun_enabled,
        ...(patch.route_mode !== undefined ? { route_mode: prevFields.route_mode } : {}),
        ...(patch.template_preset !== undefined ? { template_preset: prevFields.template_preset } : {}),
        ...(patch.allow_lan !== undefined ? { allow_lan: prevFields.allow_lan } : {}),
      }
    }
  }
  try {
    if (isRemote.value) {
      const res = await dispatchRemoteCommand(
        patch.enabled ? 'start' : 'stop',
        patch as Record<string, unknown>,
      )
      if (originScopeGen !== deviceScopeGen) return
      if ((res.conflict || !res.ok) && snapshot.value === optimisticSnap) {
        rollbackIfLatest()
      }
    } else {
      const next = await getPlatformAdapter().localVpn.apply(patch)
      if (originScopeGen !== deviceScopeGen) return
      if (reqSeq === gatewaySeq) {
        snapshot.value = next
        if (isTauriRuntime()) {
          setCachedResource('desktop:vpn:snapshot', next)
        }
      }
    }
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    rollbackIfLatest()
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (originScopeGen === deviceScopeGen && myBusyOp === busyActionOpSeq) {
      busyAction.value = null
    }
  }
}

async function onStartVpn() {
  await applyGatewayPatch(
    {
      enabled: true,
      gateway_mode: 'proxy',
      system_proxy: true,
      keep_core_running: true,
    },
    'starting',
  )
}

async function onToggleSystemProxy(desired: boolean) {
  if (isRemote.value) {
    await applyGatewayPatch(
      {
        enabled: desired,
        gateway_mode: desired ? 'proxy' : 'off',
        system_proxy: desired,
      },
      'switching',
    )
    return
  }
  await applyGatewayPatch(
    {
      enabled: true,
      gateway_mode: 'proxy',
      system_proxy: desired,
      keep_core_running: true,
    },
    'switching',
  )
}

async function onToggleTunMode(desired: boolean) {
  if (isRemote.value) {
    await applyGatewayPatch(
      {
        enabled: desired,
        gateway_mode: desired ? 'tun' : 'off',
        system_proxy: false,
      },
      'switching',
    )
    return
  }
  await applyGatewayPatch(
    desired
      ? { enabled: true, gateway_mode: 'tun', system_proxy: false, keep_core_running: true }
      : { enabled: true, gateway_mode: 'proxy', system_proxy: false, keep_core_running: true },
    'switching',
  )
}

async function onStopVpn() {
  await applyGatewayPatch(
    {
      enabled: false,
      gateway_mode: 'off',
      system_proxy: false,
      keep_core_running: false,
    },
    'stopping',
  )
}

async function onSwitchTemplatePreset(preset: string) {
  if (isRemote.value || preset === normalizedTemplatePreset.value) return
  await onApplySettingsPatch({ template_preset: preset })
}

async function onApplySettingsPatch(patch: LocalVpnApplyPatch) {
  if (isRemote.value) return
  const originScopeGen = deviceScopeGen
  const reqSeq = ++gatewaySeq
  const mySettingsOp = ++savingSettingsOpSeq
  const prevSnapshot = snapshot.value
  snapshot.value = {
    ...prevSnapshot,
    ...(patch.template_preset !== undefined ? { template_preset: patch.template_preset } : {}),
    ...(patch.allow_lan !== undefined ? { allow_lan: patch.allow_lan } : {}),
    ...(patch.cn_bypass !== undefined ? { cn_bypass: patch.cn_bypass } : {}),
    ...(patch.adblock_enabled !== undefined ? { adblock_enabled: patch.adblock_enabled } : {}),
    ...(patch.custom_rules !== undefined ? { custom_rules: patch.custom_rules } : {}),
    ...(patch.route_mode !== undefined ? { route_mode: patch.route_mode } : {}),
  }
  savingSettings.value = true
  error.value = ''
  notice.value = ''
  try {
    const next = await getPlatformAdapter().localVpn.apply(patch)
    if (originScopeGen !== deviceScopeGen) return
    if (reqSeq === gatewaySeq) {
      snapshot.value = next
      if (isTauriRuntime()) {
        setCachedResource('desktop:vpn:snapshot', next)
      }
    }
    notice.value = isZh.value ? 'VPN 设置已保存并生效' : 'VPN settings saved and applied'
  } catch (e) {
    if (originScopeGen !== deviceScopeGen) return
    if (reqSeq === gatewaySeq) {
      // Field-scoped rollback: restore only the settings fields patched by this request.
      snapshot.value = {
        ...snapshot.value,
        ...(patch.template_preset !== undefined ? { template_preset: prevSnapshot.template_preset } : {}),
        ...(patch.allow_lan !== undefined ? { allow_lan: prevSnapshot.allow_lan } : {}),
        ...(patch.cn_bypass !== undefined ? { cn_bypass: prevSnapshot.cn_bypass } : {}),
        ...(patch.adblock_enabled !== undefined ? { adblock_enabled: prevSnapshot.adblock_enabled } : {}),
        ...(patch.custom_rules !== undefined ? { custom_rules: prevSnapshot.custom_rules } : {}),
        ...(patch.route_mode !== undefined ? { route_mode: prevSnapshot.route_mode } : {}),
      }
    }
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    if (originScopeGen === deviceScopeGen && mySettingsOp === savingSettingsOpSeq) {
      savingSettings.value = false
    }
  }
}

async function onSaveCustomRules(rules: string[]) {
  await onApplySettingsPatch({ custom_rules: rules })
}

async function onRefreshRuleProvider(name?: string) {
  if (isRemote.value) return
  const adapter = getPlatformAdapter()
  if (!adapter.localVpn.refreshRuleProvider) return
  refreshingProvider.value = name || '__all__'
  error.value = ''
  try {
    snapshot.value = await adapter.localVpn.refreshRuleProvider(name)
    notice.value = isZh.value ? '规则集已刷新' : 'Rule providers refreshed'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    refreshingProvider.value = null
  }
}

const evalRuleFn = computed<((req: LocalVpnEvalRuleRequest) => Promise<LocalVpnEvalRuleResponse>) | null>(() => {
  if (isRemote.value) return null
  const adapter = getPlatformAdapter()
  return adapter.localVpn.evalRule ? (req) => adapter.localVpn.evalRule!(req) : null
})

async function onRouteMode(mode: 'rule' | 'global' | 'direct') {
  const originScopeGen = deviceScopeGen
  const reqSeq = ++routeModeSeq
  if (confirmedRouteMode === null) {
    confirmedRouteMode = snapshot.value.route_mode
  }
  const baselineMode = confirmedRouteMode
  const optimisticSnap =
    snapshot.value.route_mode !== mode ? { ...snapshot.value, route_mode: mode } : snapshot.value
  if (optimisticSnap !== snapshot.value) {
    snapshot.value = optimisticSnap
  }
  error.value = ''
  const rollbackIfLatest = () => {
    if (originScopeGen === deviceScopeGen && reqSeq === routeModeSeq) {
      snapshot.value = { ...snapshot.value, route_mode: baselineMode }
    }
  }
  try {
    if (isRemote.value) {
      const res = await dispatchRemoteCommand('set_route_mode', { route_mode: mode })
      if (originScopeGen !== deviceScopeGen) return
      if (res.ok && !res.conflict && reqSeq === routeModeSeq) {
        confirmedRouteMode = mode
      } else if ((res.conflict || !res.ok) && snapshot.value === optimisticSnap) {
        rollbackIfLatest()
      }
    } else {
      await getPlatformAdapter().localVpn.setMode(mode)
      if (originScopeGen !== deviceScopeGen) return
      if (reqSeq === routeModeSeq) {
        confirmedRouteMode = mode
      }
      await refreshAll({ silent: true })
    }
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    rollbackIfLatest()
    error.value = e instanceof Error ? e.message : String(e)
  }
}

async function onSelectNode(group: string, node: string) {
  const originScopeGen = deviceScopeGen
  selectSeq += 1
  const reqSeq = (selectSeqByGroup.get(group) ?? 0) + 1
  selectSeqByGroup.set(group, reqSeq)
  const prevGroups = snapshot.value.groups
  const targetIdx = prevGroups.findIndex((g) => g.name === group)
  if (targetIdx >= 0 && !confirmedGroupNow.has(group)) {
    confirmedGroupNow.set(group, prevGroups[targetIdx].now)
  }
  const baselineNow = confirmedGroupNow.get(group) ?? (targetIdx >= 0 ? prevGroups[targetIdx].now : null)
  const optimisticSnap =
    targetIdx >= 0 && prevGroups[targetIdx].now !== node
      ? {
          ...snapshot.value,
          groups: prevGroups.map((g, idx) => (idx === targetIdx ? { ...g, now: node } : g)),
        }
      : snapshot.value
  if (optimisticSnap !== snapshot.value) {
    snapshot.value = optimisticSnap
  }
  error.value = ''
  const rollbackIfLatest = () => {
    if (
      originScopeGen === deviceScopeGen &&
      selectSeqByGroup.get(group) === reqSeq &&
      targetIdx >= 0 &&
      baselineNow !== null
    ) {
      snapshot.value = {
        ...snapshot.value,
        groups: snapshot.value.groups.map((g) => (g.name === group ? { ...g, now: baselineNow } : g)),
      }
    }
  }
  try {
    if (isRemote.value) {
      const res = await dispatchRemoteCommand('select_proxy', { group, member: node })
      if (originScopeGen !== deviceScopeGen) return
      if (res.ok && !res.conflict && selectSeqByGroup.get(group) === reqSeq) {
        confirmedGroupNow.set(group, node)
      } else if ((res.conflict || !res.ok) && snapshot.value === optimisticSnap) {
        rollbackIfLatest()
      }
    } else {
      await getPlatformAdapter().localVpn.selectMember(group, node)
      if (originScopeGen !== deviceScopeGen) return
      if (selectSeqByGroup.get(group) === reqSeq) {
        confirmedGroupNow.set(group, node)
      }
      await refreshAll({ silent: true })
    }
  } catch (e) {
    if (e instanceof StaleDeviceScopeError || originScopeGen !== deviceScopeGen) return
    rollbackIfLatest()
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

async function onProbeAllGroups() {
  if (isRemote.value || !capabilities.value.canProbe || probingAll.value) return
  probingAll.value = true
  error.value = ''
  try {
    const mergedNodes = { ...snapshot.value.nodes }
    const groupsToProbe = snapshot.value.groups.slice(0, 8)
    for (const g of groupsToProbe) {
      try {
        const delays = await getPlatformAdapter().localVpn.probeGroup(g.name)
        for (const [name, ms] of Object.entries(delays)) {
          mergedNodes[name] = { ...(mergedNodes[name] ?? { name }), delay_ms: ms }
        }
      } catch {
        /* continue remaining groups */
      }
    }
    snapshot.value = { ...snapshot.value, nodes: mergedNodes }
    notice.value = isZh.value ? '节点延迟测速已完成' : 'Proxy latency probe complete'
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    probingAll.value = false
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

        const inlineGameBoost = extractInlineGameBoost(res)
        if (inlineGameBoost) {
          return inlineGameBoost
        }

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
    return null
  }
  const adapter = getPlatformAdapter()
  return adapter.localVpn.probeGameBoost
    ? (req?: Parameters<NonNullable<typeof adapter.localVpn.probeGameBoost>>[0]) =>
        adapter.localVpn.probeGameBoost!(req)
    : null
})

watch([tab, proxiesSubTab, activitySubTab], ([nextTab, nextProxiesSub, nextActivitySub]) => {
  if (isRemote.value) {
    if (
      (nextTab === 'activity' && !capabilities.value.canViewConnections && !capabilities.value.canViewLogs) ||
      (nextTab === 'game-boost' && !showGameBoostTab.value)
    ) {
      tab.value = 'overview'
    }
    return
  }
  if (nextTab === 'activity') {
    if (nextActivitySub === 'connections') void fetchConnections()
    else if (nextActivitySub === 'logs') void fetchLogs()
  } else if (nextTab === 'settings') {
    if (templates.value.length === 0) void fetchTemplates()
  } else if (nextTab === 'proxies') {
    if (templates.value.length === 0) void fetchTemplates()
    if (nextProxiesSub === 'profiles') {
      void (async () => {
        await fetchSubscriptions()
        const activeId = snapshot.value.active_subscription_id || 'auto'
        if (!yamlDirty.value && yamlProfileId.value !== activeId) {
          await loadProfileDoc(activeId)
        }
      })()
    }
  }
})

watch(
  [() => props.mode, () => props.tenantId, () => props.agentId],
  ([nextMode], [prevMode]) => {
    const nextScopeKey = gameBoostDeviceScopeKey.value
    const modeChanged = prevMode !== undefined && nextMode !== prevMode
    resetScopeForKey(nextScopeKey, modeChanged)
    void refreshAll({ silent: !isRemote.value && isTauriRuntime() && Boolean(getCachedResource('desktop:vpn:snapshot')) })
    if (!isRemote.value) {
      void fetchTemplates()
    }
  },
  { immediate: true },
)

let hasBeenDeactivated = false
let isWorkspaceActive = true
let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

onActivated(() => {
  isWorkspaceActive = true
  if (!hasBeenDeactivated) return
  cancelPendingActivateRefresh()
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (isWorkspaceActive) void refreshAll({ silent: true })
  })
})

onDeactivated(() => {
  isWorkspaceActive = false
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
  clearCopiedEnvTimer()
})

onUnmounted(() => {
  isWorkspaceActive = false
  cancelPendingActivateRefresh()
  clearCopiedEnvTimer()
  clearYamlDirty()
})
</script>

<style scoped>
.mcw-shell {
  width: 100%;
  min-width: 0;
}
.mcw-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
}
.mcw-title-icon {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.8);
  flex-shrink: 0;
}
.mcw-page-title {
  font-size: 1.2rem;
  font-weight: 600;
  letter-spacing: -0.018em;
}
.mcw-status-pill {
  font-size: 0.74rem;
  font-weight: 600;
  padding: 3px 10px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
  border: 1px solid var(--mh-hairline-subtle);
}
.mcw-status-pill--on {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
  border-color: rgba(var(--v-theme-success), 0.22);
}
.mcw-status-pill--warn {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
  border-color: rgba(var(--v-theme-warning), 0.24);
}
.mcw-state-note {
  display: flex;
  align-items: flex-start;
  gap: 4px;
  line-height: 1.45;
  padding: 8px 12px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}
.mcw-subbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
}
.mcw-tabs-wrap {
  border-bottom: 1px solid var(--mh-hairline);
}
.mcw-tab-badge {
  margin-left: 6px;
  font-size: 11px;
  font-weight: 600;
  padding: 1px 6px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
}
.mcw-grid-2 {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 14px;
}
@media (max-width: 960px) {
  .mcw-grid-2 {
    grid-template-columns: 1fr;
  }
}
.mcw-bento-card {
  min-width: 0;
  padding: 16px 18px;
  border-radius: 14px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  transition: border-color 180ms ease-out, box-shadow 180ms ease-out;
}
.mcw-bento-card--active {
  border-color: rgba(var(--v-theme-success), 0.34);
}
.mcw-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 10px;
}
.mcw-card-title {
  font-size: 0.92rem;
  font-weight: 600;
  letter-spacing: -0.008em;
  margin: 0;
}
.mcw-hero-node {
  font-size: 1.05rem;
  font-weight: 600;
  letter-spacing: -0.012em;
  max-width: 100%;
}
.mcw-rtt-pill {
  font-size: 0.74rem;
  font-weight: 600;
  padding: 2px 8px;
  border-radius: 999px;
}
.mcw-rtt--good {
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
}
.mcw-rtt--mid {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
}
.mcw-rtt--warn {
  color: var(--mh-warning-ink);
  background: var(--mh-tonal-warning-bg);
}
.mcw-rtt--bad {
  color: var(--mh-error-ink);
  background: var(--mh-tonal-error-bg);
}
.mcw-quick-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 560px) {
  .mcw-quick-grid {
    grid-template-columns: 1fr;
  }
}
.mcw-card-footer {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding-top: 10px;
  border-top: 1px solid var(--mh-hairline);
}
.mcw-runtime-rows {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-top: 10px;
  border-top: 1px solid var(--mh-hairline);
}
.mcw-runtime-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
}
.mcw-runtime-key {
  font-size: 0.78rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.mcw-proxy-code {
  font-size: 0.76rem;
  padding: 2px 8px;
  border-radius: 6px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}
.mcw-subtle-tag {
  font-size: 0.74rem;
  font-weight: 600;
  padding: 2px 9px;
  border-radius: 999px;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}
.mcw-kpi-grid {
  display: grid;
  grid-template-columns: repeat(6, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 1120px) {
  .mcw-kpi-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}
@media (max-width: 600px) {
  .mcw-kpi-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}
.mcw-kpi-tile {
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
  min-width: 0;
}
.mcw-kpi-label {
  font-size: 0.72rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-bottom: 3px;
}
.mcw-kpi-val {
  font-size: 0.84rem;
  font-weight: 600;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}
.mcw-connectivity-split {
  display: grid;
  grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
  align-items: start;
  gap: 14px;
}
@media (max-width: 900px) {
  .mcw-connectivity-split {
    grid-template-columns: 1fr;
  }
}
.mcw-site-grid {
  display: grid;
  grid-template-columns: repeat(5, minmax(0, 1fr));
  gap: 10px;
}
@media (max-width: 820px) {
  .mcw-site-grid {
    grid-template-columns: repeat(auto-fill, minmax(126px, 1fr));
  }
}
.mcw-site-tile {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  min-height: 76px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  cursor: pointer;
  text-align: left;
  color: inherit;
  transition: border-color 150ms ease, background-color 150ms ease, box-shadow 150ms ease;
}
.mcw-site-tile:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}
.mcw-site-rtt {
  font-size: 0.75rem;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 999px;
  background: var(--mh-tonal-neutral-bg);
}
.mcw-site-rtt.mcw-rtt--good {
  color: var(--mh-success-ink);
  background: var(--mh-tonal-success-bg);
}
.mcw-site-rtt.mcw-rtt--mid {
  color: var(--mh-primary-ink);
  background: var(--mh-tonal-primary-bg);
}
.mcw-site-rtt.mcw-rtt--warn {
  color: var(--mh-warning-ink);
  background: var(--mh-tonal-warning-bg);
}
.mcw-site-rtt.mcw-rtt--bad {
  color: var(--mh-error-ink);
  background: var(--mh-tonal-error-bg);
}
.mcw-exit-geo-box {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--mh-border-strong);
  background: var(--mh-surface-subtle);
  box-shadow: var(--mh-tile-shadow);
}
.mcw-exit-geo-rows {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.mcw-exit-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  font-size: 0.82rem;
}
.mcw-proxies-template-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  padding: 10px 14px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
}
.mcw-diag-details {
  padding-top: 10px;
  border-top: 1px solid var(--mh-hairline);
}
.mcw-diag-details summary {
  cursor: pointer;
  user-select: none;
}
</style>
