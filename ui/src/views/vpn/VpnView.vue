<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 vpn-view">
    <!-- Single-Line Apple Native + Clash Verge Rev Top Bar -->
    <div class="vpn-top-header mb-4">
      <div class="d-flex align-center flex-wrap ga-3">
        <div class="d-flex align-center ga-2">
          <h1 class="text-h5 font-weight-semibold vpn-page-title">
            {{ t('mh.vpn.title') }}
          </h1>
          <v-chip
            v-if="vpnStore.isAdmin"
            size="x-small"
            variant="tonal"
            color="primary"
          >
            {{ t('mh.vpn.badge.admin') }}
          </v-chip>
        </div>

        <!-- Exact 5 Clash Verge Rev Module Tabs: 首页 | 代理 | 连接 | 规则 | 设置 -->
        <v-tabs
          v-if="tenantId"
          v-model="activeTab"
          color="primary"
          density="compact"
          class="vpn-module-tabs"
        >
          <v-tab value="home" prepend-icon="mdi-home-variant-outline">
            {{ t('mh.vpn.tabs.home') }}
          </v-tab>
          <v-tab value="proxies" prepend-icon="mdi-earth">
            {{ t('mh.vpn.tabs.proxies') }}
          </v-tab>
          <v-tab value="connections" prepend-icon="mdi-lan-connect">
            {{ t('mh.vpn.tabs.connections') }}
            <v-chip
              v-if="vpnStore.activePaths.length"
              size="x-small"
              variant="tonal"
              class="ml-1 clash-tabular"
            >
              {{ vpnStore.activePaths.length }}
            </v-chip>
          </v-tab>
          <v-tab value="rules" prepend-icon="mdi-format-list-bulleted-type">
            {{ t('mh.vpn.tabs.rules') }}
            <v-chip
              size="x-small"
              variant="tonal"
              class="ml-1 clash-tabular"
            >
              {{ totalRuleCount }}
            </v-chip>
          </v-tab>
          <v-tab value="settings" prepend-icon="mdi-cog-outline">
            {{ t('mh.vpn.tabs.settings') }}
          </v-tab>
        </v-tabs>
      </div>

      <div v-if="tenantId" class="d-flex align-center ga-2">
        <v-chip
          v-if="vpnStore.savingProfile"
          size="small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-cloud-sync-outline"
        >
          {{ t('mh.vpn.profile.saving') }}
        </v-chip>
        <v-chip
          v-else-if="profileSavedNotice"
          size="small"
          variant="tonal"
          color="success"
          prepend-icon="mdi-check"
          closable
          @click:close="profileSavedNotice = null"
        >
          {{ profileSavedNotice }}
        </v-chip>
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-refresh"
          :loading="vpnStore.loadingTopology || vpnStore.loadingTemplate"
          @click="refreshAll"
        >
          {{ t('common.refresh') }}
        </v-btn>
      </div>
    </div>

    <v-alert
      v-if="!tenantId"
      type="info"
      variant="tonal"
      class="mb-4"
    >
      {{ t('mh.vpn.selectOrgFirst') }}
    </v-alert>

    <template v-else>
      <v-alert
        v-if="vpnStore.error"
        type="error"
        variant="tonal"
        density="compact"
        class="mb-4"
      >
        {{ vpnStore.error }}
      </v-alert>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 1: 首页 (HOME)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-if="activeTab === 'home'">
        <div class="vpn-bento-grid mb-4">
          <!-- Mode & MeshHarbor Smart Route Chain Card -->
          <div class="vpn-apple-card">
            <div class="d-flex align-center justify-space-between ga-2 mb-3">
              <div>
                <div class="text-caption text-medium-emphasis text-uppercase vpn-overline">
                  {{ t('mh.vpn.controls.routeMode') }}
                </div>
                <div class="text-subtitle-1 font-weight-semibold mt-1">
                  {{ routeModeTitle }}
                </div>
              </div>
              <v-btn-toggle
                :model-value="profileDraft.route_mode"
                mandatory
                density="compact"
                color="primary"
                variant="outlined"
                divided
                @update:model-value="(val) => val && onRouteModeChange(String(val) as VpnRouteMode)"
              >
                <v-btn value="rule" size="small">{{ t('mh.vpn.routeMode.rule') }}</v-btn>
                <v-btn value="global" size="small">{{ t('mh.vpn.routeMode.global') }}</v-btn>
                <v-btn value="direct" size="small">{{ t('mh.vpn.routeMode.direct') }}</v-btn>
              </v-btn-toggle>
            </div>

            <!-- MeshHarbor Superpower: Real-Time Smart Route Chain Badge -->
            <div class="vpn-smart-chain-box" data-testid="vpn-active-path-card">
              <div class="d-flex align-center justify-space-between ga-2 mb-1">
                <span class="text-caption text-medium-emphasis d-flex align-center ga-1">
                  <v-icon size="15" color="primary">mdi-transit-connection-variant</v-icon>
                  {{ t('mh.vpn.home.smartRouteLabel') }}
                </span>
                <v-chip
                  v-if="primaryActivePath"
                  size="x-small"
                  :color="primaryActivePath.healthy ? 'success' : 'error'"
                  variant="tonal"
                  class="clash-tabular"
                  data-testid="vpn-active-path-rtt"
                >
                  {{ formatRttMs(primaryActivePath.rtt_ms) }}
                </v-chip>
              </div>
              <div
                v-if="primaryActivePath"
                class="text-body-2 font-weight-medium text-mono text-truncate"
                data-testid="vpn-active-path-summary"
              >
                {{ formatSmartChainBadge(primaryActivePath) }}
              </div>
              <div v-else class="text-body-2 text-medium-emphasis">
                {{ t('mh.vpn.home.smartRouteIdle', { online: onlineExitCount, total: vpnStore.exits.length }) }}
              </div>
            </div>

            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mt-3">
              <div class="d-flex align-center ga-3 text-caption text-medium-emphasis clash-tabular">
                <span>
                  {{ t('mh.vpn.home.exitsSummary', { online: onlineExitCount, total: vpnStore.exits.length }) }}
                </span>
                <span>·</span>
                <span>
                  {{ t('mh.vpn.home.currentSelector', { target: currentMainSelection }) }}
                </span>
              </div>
              <v-btn
                size="small"
                variant="tonal"
                color="primary"
                append-icon="mdi-arrow-right"
                @click="activeTab = 'proxies'"
              >
                {{ t('mh.vpn.home.openProxies') }}
              </v-btn>
            </div>
          </div>

          <!-- Active Server-Hosted Template Card -->
          <div class="vpn-apple-card">
            <div class="d-flex align-center justify-space-between ga-2 mb-3">
              <div>
                <div class="text-caption text-medium-emphasis text-uppercase vpn-overline">
                  {{ t('mh.vpn.templates.activeLabel') }}
                </div>
                <div class="d-flex align-center ga-2 mt-1">
                  <span class="text-subtitle-1 font-weight-semibold">
                    {{ activeTemplateDisplayName }}
                  </span>
                  <v-chip
                    v-if="activeTemplateShaShort"
                    size="x-small"
                    variant="outlined"
                    class="text-mono"
                  >
                    #{{ activeTemplateShaShort }}
                  </v-chip>
                </div>
              </div>
              <v-btn
                size="small"
                variant="outlined"
                prepend-icon="mdi-sync"
                :loading="vpnStore.loadingTemplate"
                @click="syncActiveTemplate"
              >
                {{ t('mh.vpn.templates.syncBtn') }}
              </v-btn>
            </div>

            <div class="text-caption text-medium-emphasis mb-3">
              {{ activeTemplateDescription }}
            </div>

            <div class="d-flex align-center justify-space-between flex-wrap ga-2">
              <v-btn-toggle
                :model-value="normalizedPreset"
                mandatory
                density="compact"
                color="primary"
                variant="outlined"
                divided
                @update:model-value="(val) => val && onTemplatePresetChange(String(val))"
              >
                <v-btn value="xboard" size="small">{{ t('mh.vpn.preset.xboard') }}</v-btn>
                <v-btn value="none" size="small">{{ t('mh.vpn.preset.none') }}</v-btn>
              </v-btn-toggle>
              <span class="text-caption text-medium-emphasis clash-tabular">
                {{ t('mh.vpn.templates.stats', { groups: activeTemplateGroupCount, rules: activeTemplateRuleCount }) }}
              </span>
            </div>
          </div>
        </div>

        <!-- Traffic & Quota Strip (Preserves data-testid="vpn-quota-bar") -->
        <div
          v-if="vpnStore.topology"
          class="vpn-apple-card"
          data-testid="vpn-quota-bar"
        >
          <div class="d-flex align-center justify-space-between flex-wrap ga-2">
            <div class="d-flex align-center flex-wrap ga-2">
              <v-icon size="18" :color="quotaStatusColor">mdi-gauge</v-icon>
              <span class="text-body-2 font-weight-medium clash-tabular">{{ quotaSummaryText }}</span>
              <v-chip
                v-if="usageSummary?.suspended"
                size="x-small"
                color="error"
                variant="tonal"
              >
                {{ t('mh.vpn.quota.suspended') }}
              </v-chip>
              <v-chip
                v-if="usageSummary?.quota_exceeded"
                size="x-small"
                color="error"
                variant="tonal"
              >
                {{ t('mh.vpn.quota.exceeded') }}
              </v-chip>
              <v-chip
                v-if="usageExpiryText"
                size="x-small"
                variant="outlined"
                class="text-mono"
              >
                {{ t('mh.vpn.quota.expires', { date: usageExpiryText }) }}
              </v-chip>
            </div>
            <div v-if="multipliedNodes.length" class="d-flex align-center flex-wrap ga-1">
              <v-chip
                v-for="node in multipliedNodes"
                :key="node.node_id"
                size="x-small"
                variant="tonal"
                color="warning"
                class="text-mono"
              >
                {{ node.name }} · {{ formatMultiplierBadge(node.traffic_multiplier) }}
              </v-chip>
            </div>
          </div>
          <v-progress-linear
            v-if="quotaPercent !== null"
            :model-value="quotaPercent"
            :color="quotaStatusColor"
            height="6"
            rounded
            class="mt-3"
          />
        </div>
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 2: 代理 (PROXIES — PURE CLASH VERGE REV CLICKABLE CARDS)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="activeTab === 'proxies'">
        <vpn-template-groups-card
          :topology="vpnStore.topology"
          :preset="normalizedPreset"
          :template-payload="activeTemplatePayload"
          :templates="vpnStore.templates"
          :group-selections="profileDraft.group_selections"
          :latencies-by-name="latenciesByOptionName"
          :loading-template="vpnStore.loadingTemplate"
          @update:preset="onTemplatePresetChange"
          @update:group-selections="onGroupSelectionsChange"
        />
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 3: 连接 (CONNECTIONS — SMART ROUTE PATHS & CHAIN HOPS)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="activeTab === 'connections'">
        <div class="vpn-apple-card mb-4" data-testid="vpn-active-path-card">
          <div class="d-flex align-center justify-space-between ga-2 mb-3">
            <div class="d-flex align-center ga-2">
              <v-icon size="18" color="primary">mdi-transit-connection-variant</v-icon>
              <span class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.connections.activePathsTitle') }}
              </span>
              <v-chip size="x-small" variant="tonal" class="clash-tabular">
                {{ vpnStore.activePaths.length }}
              </v-chip>
            </div>
            <v-btn
              size="small"
              variant="outlined"
              prepend-icon="mdi-refresh"
              :loading="vpnStore.loadingTopology"
              @click="refreshAll"
            >
              {{ t('common.refresh') }}
            </v-btn>
          </div>

          <div v-if="vpnStore.activePaths.length" class="d-flex flex-column ga-2">
            <div
              v-for="path in vpnStore.activePaths"
              :key="path.key"
              class="vpn-conn-row"
            >
              <div class="min-width-0">
                <div class="d-flex align-center flex-wrap ga-2">
                  <span class="text-body-2 font-weight-semibold">{{ path.target }}</span>
                  <v-chip v-if="path.group" size="x-small" variant="tonal">
                    {{ path.group }}
                  </v-chip>
                  <v-chip v-if="path.chain_name" size="x-small" color="primary" variant="tonal">
                    {{ path.chain_name }}
                  </v-chip>
                  <v-chip v-if="path.sourceLabel" size="x-small" variant="outlined">
                    {{ path.sourceLabel }}
                  </v-chip>
                </div>
                <div
                  class="text-caption text-medium-emphasis text-mono mt-1"
                  data-testid="vpn-active-path-summary"
                >
                  {{ formatActivePathLine(path) }}
                </div>
              </div>
              <div class="d-flex align-center ga-2 flex-shrink-0">
                <span
                  class="vpn-conn-rtt clash-tabular"
                  :class="rttTierClass(path.rtt_ms)"
                  data-testid="vpn-active-path-rtt"
                >
                  {{ formatRttMs(path.rtt_ms) }}
                </span>
                <v-chip
                  size="x-small"
                  :color="path.healthy ? 'success' : 'error'"
                  variant="tonal"
                >
                  {{ path.healthy ? t('mh.vpn.status.healthy') : t('mh.vpn.status.degraded') }}
                </v-chip>
              </div>
            </div>
          </div>
          <div v-else class="text-body-2 text-medium-emphasis py-6 text-center">
            {{ t('mh.vpn.connections.empty') }}
          </div>
        </div>

        <!-- Configured Multi-Hop Chains -->
        <div v-if="effectiveTransitChains.length" class="vpn-apple-card">
          <div class="d-flex align-center justify-space-between mb-3">
            <div class="d-flex align-center ga-2">
              <v-icon size="18" color="secondary">mdi-routes</v-icon>
              <span class="text-subtitle-2 font-weight-semibold">
                {{ t('mh.vpn.activePath.configuredChains') }}
              </span>
            </div>
            <v-chip size="x-small" variant="tonal" class="clash-tabular">
              {{ effectiveTransitChains.length }}
            </v-chip>
          </div>
          <div class="d-flex flex-column ga-2">
            <div
              v-for="item in effectiveTransitChains"
              :key="item.key"
              class="vpn-conn-row"
            >
              <div class="d-flex align-center flex-wrap ga-2">
                <v-chip
                  size="x-small"
                  :color="item.index === 0 ? 'primary' : 'secondary'"
                  variant="tonal"
                >
                  {{
                    item.index === 0
                      ? t('mh.vpn.transit.primaryBadge', { index: 1 })
                      : t('mh.vpn.transit.backupBadge', { index: item.index + 1 })
                  }}
                </v-chip>
                <span class="text-body-2 font-weight-medium">{{ item.name }}</span>
                <span class="text-caption text-mono text-medium-emphasis">{{ item.pathText }}</span>
              </div>
              <div class="d-flex align-center flex-wrap ga-1">
                <template v-if="item.regions.length">
                  <v-chip
                    v-for="reg in item.regions"
                    :key="reg"
                    size="x-small"
                    variant="outlined"
                    class="text-mono"
                  >
                    {{ reg }}
                  </v-chip>
                </template>
                <v-chip v-else size="x-small" variant="tonal" class="text-mono">
                  {{ t('mh.vpn.transit.allRegions') }}
                </v-chip>
                <v-chip
                  size="x-small"
                  :color="item.fallbackToAuto ? 'warning' : 'info'"
                  variant="outlined"
                >
                  {{
                    item.fallbackToAuto
                      ? t('mh.vpn.transit.autoFallbackChip')
                      : t('mh.vpn.transit.strictFailClosedChip')
                  }}
                </v-chip>
              </div>
            </div>
          </div>
        </div>
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 4: 规则 (RULES — SEARCHABLE TABLE + SURGE RULE TESTER)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="activeTab === 'rules'">
        <div class="vpn-apple-card mb-4">
          <div class="vpn-rules-toolbar mb-3">
            <v-text-field
              v-model="ruleSearch"
              density="compact"
              variant="outlined"
              hide-details
              clearable
              prepend-inner-icon="mdi-magnify"
              :placeholder="t('mh.vpn.rules.searchPlaceholder')"
              class="flex-grow-1"
            />
            <!-- Surge-Grade Killer Detail: Instant Client-Side Domain Rule Tester -->
            <v-text-field
              v-model="ruleTestInput"
              density="compact"
              variant="outlined"
              hide-details
              clearable
              maxlength="512"
              prepend-inner-icon="mdi-flask-outline"
              :placeholder="t('mh.vpn.rules.testPlaceholder')"
              class="flex-grow-1 text-mono"
              data-testid="vpn-rule-tester-input"
            />
          </div>

          <!-- Instant Rule Match Result Banner -->
          <div
            v-if="ruleTestResult"
            class="vpn-rule-test-result mb-3"
            :class="{ 'vpn-rule-test-result--warn': ruleTestResult.status === 'unsupported' }"
            data-testid="vpn-rule-tester-result"
          >
            <div v-if="ruleTestResult.status === 'unsupported'" class="d-flex align-center flex-wrap ga-2">
              <v-icon size="16" color="warning">mdi-help-circle-outline</v-icon>
              <span class="text-caption font-weight-semibold text-mono">{{ ruleTestResult.query }}</span>
              <v-icon size="14" class="text-medium-emphasis">mdi-arrow-right</v-icon>
              <v-chip size="small" color="warning" variant="tonal" class="font-weight-semibold">
                {{
                  ruleTestResult.reason === 'server_side_geoip'
                    ? t('mh.vpn.rules.testServerSideGeoip')
                    : t('mh.vpn.rules.testServerSideGeosite')
                }}
              </v-chip>
              <v-chip
                v-if="ruleTestResult.rule"
                size="x-small"
                variant="outlined"
                class="text-mono"
              >
                {{ ruleTestResult.rule.type }},{{ ruleTestResult.rule.payload }} → {{ ruleTestResult.rule.target }}
              </v-chip>
              <span
                v-if="ruleTestResult.fallbackTarget"
                class="text-caption text-medium-emphasis"
              >
                {{ t('mh.vpn.rules.testFallbackHint', { target: ruleTestResult.fallbackTarget }) }}
              </span>
            </div>
            <div v-else class="d-flex align-center flex-wrap ga-2">
              <v-icon size="16" color="primary">mdi-target</v-icon>
              <span class="text-caption font-weight-semibold text-mono">{{ ruleTestResult.query }}</span>
              <v-icon size="14" class="text-medium-emphasis">mdi-arrow-right</v-icon>
              <v-chip
                size="small"
                :color="ruleTestResult.target === 'REJECT' ? 'error' : ruleTestResult.target === 'DIRECT' ? 'success' : 'primary'"
                variant="tonal"
                class="font-weight-semibold"
              >
                {{ ruleTestResult.target }}
              </v-chip>
              <v-chip
                v-if="ruleTestResult.rule"
                size="x-small"
                variant="outlined"
                class="text-mono"
              >
                {{ ruleTestResult.rule.source === 'custom' ? t('mh.vpn.rules.sourceCustom') : t('mh.vpn.rules.sourceTemplate') }}
                · {{ ruleTestResult.rule.type }},{{ ruleTestResult.rule.payload }}
              </v-chip>
              <v-chip
                v-else-if="ruleTestReasonLabel"
                size="x-small"
                variant="outlined"
              >
                {{ ruleTestReasonLabel }}
              </v-chip>
            </div>
          </div>

          <!-- Inline Add Custom Rule Bar -->
          <div class="d-flex align-start ga-2 mb-3">
            <v-text-field
              v-model="newCustomRule"
              density="compact"
              variant="outlined"
              :hide-details="!customRuleError"
              :error-messages="customRuleError || undefined"
              :placeholder="t('mh.vpn.rules.placeholder')"
              class="text-mono flex-grow-1"
              data-testid="vpn-custom-rule-input"
              @update:model-value="customRuleError = null"
              @keyup.enter="addCustomRule"
            />
            <v-btn
              size="small"
              color="primary"
              variant="tonal"
              prepend-icon="mdi-plus"
              class="mt-1"
              :disabled="!newCustomRule.trim()"
              @click="addCustomRule"
            >
              {{ t('mh.vpn.rules.add') }}
            </v-btn>
          </div>

          <!-- Searchable Rules Table -->
          <div class="vpn-rules-table-wrap">
            <table class="vpn-rules-table">
              <thead>
                <tr>
                  <th style="width: 110px">{{ t('mh.vpn.rules.colSource') }}</th>
                  <th style="width: 145px">{{ t('mh.vpn.rules.colType') }}</th>
                  <th>{{ t('mh.vpn.rules.colPayload') }}</th>
                  <th style="width: 210px">{{ t('mh.vpn.rules.colPolicy') }}</th>
                  <th style="width: 44px" />
                </tr>
              </thead>
              <tbody>
                <tr v-for="(row, idx) in visibleRuleRows" :key="`${row.source}:${idx}:${row.raw}`">
                  <td>
                    <v-chip
                      size="x-small"
                      :color="row.source === 'custom' ? 'primary' : 'default'"
                      variant="tonal"
                    >
                      {{ row.source === 'custom' ? t('mh.vpn.rules.sourceCustom') : t('mh.vpn.rules.sourceTemplate') }}
                    </v-chip>
                  </td>
                  <td class="text-mono text-caption font-weight-semibold">{{ row.type }}</td>
                  <td class="text-mono text-caption vpn-rule-payload">{{ row.payload }}</td>
                  <td>
                    <span class="vpn-rule-target-pill">{{ row.target }}</span>
                  </td>
                  <td class="text-right">
                    <v-btn
                      v-if="row.source === 'custom'"
                      icon="mdi-delete-outline"
                      size="x-small"
                      variant="text"
                      color="error"
                      @click="removeCustomRule(row.raw)"
                    />
                  </td>
                </tr>
              </tbody>
            </table>
          </div>

          <div
            v-if="filteredRuleRows.length > ruleDisplayLimit"
            class="d-flex align-center justify-space-between mt-3"
          >
            <span class="text-caption text-medium-emphasis clash-tabular">
              {{ t('mh.vpn.rules.showingCount', { shown: visibleRuleRows.length, total: filteredRuleRows.length }) }}
            </span>
            <v-btn
              size="small"
              variant="text"
              color="primary"
              @click="ruleDisplayLimit += 200"
            >
              {{ t('common.loadMore') }}
            </v-btn>
          </div>
        </div>
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 5: 设置 (SETTINGS — TEMPLATES, PREFERENCES, GATEWAYS, ADMIN)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="activeTab === 'settings'">
        <!-- 5.1 Server-Hosted Routing Templates -->
        <div class="vpn-apple-card mb-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.templates.title') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{ t('mh.vpn.templates.subtitle') }}
              </div>
            </div>
            <v-btn
              size="small"
              variant="outlined"
              prepend-icon="mdi-sync"
              :loading="vpnStore.loadingTemplate"
              @click="syncAllTemplates"
            >
              {{ t('mh.vpn.templates.syncBtn') }}
            </v-btn>
          </div>

          <div class="vpn-template-grid">
            <button
              v-for="tpl in templateCards"
              :key="tpl.id"
              type="button"
              class="vpn-template-card"
              :class="{ 'vpn-template-card--active': normalizedPreset === tpl.id }"
              @click="onTemplatePresetChange(tpl.id)"
            >
              <div class="d-flex align-center justify-space-between ga-2 mb-1">
                <span class="text-body-2 font-weight-semibold">{{ tpl.name }}</span>
                <v-icon
                  v-if="normalizedPreset === tpl.id"
                  size="16"
                  color="primary"
                >
                  mdi-check-circle
                </v-icon>
              </div>
              <div class="text-caption text-medium-emphasis mb-2">
                {{ tpl.description }}
              </div>
              <div class="d-flex align-center flex-wrap ga-2 text-caption text-mono text-medium-emphasis clash-tabular">
                <span>{{ t('mh.vpn.templates.stats', { groups: tpl.group_count, rules: tpl.rule_count }) }}</span>
                <span v-if="tpl.sha256">· #{{ tpl.sha256.slice(0, 8) }}</span>
              </div>
            </button>
          </div>

          <!-- Admin-Only: Upload / Update Server ClashMeta YAML Template -->
          <div v-if="vpnStore.isAdmin" class="mt-4 pt-3 border-t">
            <div class="d-flex align-center justify-space-between mb-2">
              <span class="text-subtitle-2 font-weight-semibold">
                {{ t('mh.vpn.templates.adminUploadTitle') }}
              </span>
              <v-btn
                size="x-small"
                variant="text"
                color="primary"
                @click="showAdminTemplateEditor = !showAdminTemplateEditor"
              >
                {{ showAdminTemplateEditor ? t('common.close') : t('common.edit') }}
              </v-btn>
            </div>
            <div v-if="showAdminTemplateEditor" class="d-flex flex-column ga-2">
              <v-row dense>
                <v-col cols="12" sm="4">
                  <v-text-field
                    v-model="adminTemplateDraft.id"
                    :label="t('mh.vpn.templates.adminIdLabel')"
                    density="compact"
                    variant="outlined"
                    hide-details
                  />
                </v-col>
                <v-col cols="12" sm="4">
                  <v-text-field
                    v-model="adminTemplateDraft.name"
                    :label="t('mh.vpn.templates.adminNameLabel')"
                    density="compact"
                    variant="outlined"
                    hide-details
                  />
                </v-col>
                <v-col cols="12" sm="4">
                  <v-text-field
                    v-model="adminTemplateDraft.description"
                    :label="t('mh.vpn.templates.adminDescLabel')"
                    density="compact"
                    variant="outlined"
                    hide-details
                  />
                </v-col>
              </v-row>
              <v-textarea
                v-model="adminTemplateDraft.raw_yaml"
                :label="t('mh.vpn.templates.adminYamlLabel')"
                rows="6"
                density="compact"
                variant="outlined"
                hide-details
                class="text-mono"
              />
              <div class="d-flex align-center justify-space-between ga-2">
                <span v-if="adminTemplateNotice" class="text-caption text-success">
                  {{ adminTemplateNotice }}
                </span>
                <span v-else />
                <v-btn
                  size="small"
                  color="primary"
                  prepend-icon="mdi-upload"
                  :loading="vpnStore.savingTemplate"
                  :disabled="!adminTemplateDraft.id.trim() || !adminTemplateDraft.raw_yaml.trim()"
                  @click="uploadAdminTemplate"
                >
                  {{ t('mh.vpn.templates.adminUploadBtn') }}
                </v-btn>
              </div>
            </div>
          </div>
        </div>

        <!-- 5.2 Personal Routing Preferences -->
        <div class="vpn-apple-card mb-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.profile.title') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{ t('mh.vpn.profile.subtitle') }}
              </div>
            </div>
            <v-btn
              color="primary"
              size="small"
              prepend-icon="mdi-content-save"
              :loading="vpnStore.savingProfile"
              @click="onSaveProfileClick"
            >
              {{ t('mh.vpn.profile.saveBtn') }}
            </v-btn>
          </div>

          <v-row dense>
            <v-col cols="12" sm="6" md="4">
              <v-select
                v-model="profileDraft.ipv6_policy"
                :label="t('mh.vpn.controls.ipv6Policy')"
                :items="ipv6PolicyItems"
                item-title="title"
                item-value="value"
                density="compact"
                variant="outlined"
                hide-details
                @update:model-value="markDraftEdited"
              />
            </v-col>
            <v-col cols="6" sm="6" md="4" class="d-flex align-center">
              <v-switch
                v-model="profileDraft.cn_bypass"
                :label="t('mh.vpn.controls.cnBypass')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftEdited"
              />
            </v-col>
            <v-col cols="6" sm="6" md="4" class="d-flex align-center">
              <v-switch
                v-model="profileDraft.adblock_enabled"
                :label="t('mh.vpn.controls.adblock')"
                color="primary"
                density="compact"
                hide-details
                @update:model-value="markDraftEdited"
              />
            </v-col>
          </v-row>
        </div>

        <!-- 5.3 Router Gateways (when available or always accessible inside Settings) -->
        <div class="vpn-apple-card mb-4">
          <div class="d-flex align-center justify-space-between mb-3">
            <div class="d-flex align-center ga-2">
              <v-icon size="18" color="primary">mdi-router-wireless</v-icon>
              <span class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.tabs.gateways') }}
              </span>
              <v-chip
                v-if="vpnStore.manageableGateways.length"
                size="x-small"
                variant="tonal"
                class="clash-tabular"
              >
                {{ vpnStore.manageableGateways.length }}
              </v-chip>
            </div>
          </div>
          <vpn-gateway-tab :tenant-id="tenantId" />
        </div>

        <!-- 5.4 Admin Management Sub-Section (Visible ONLY to VPN Admins) -->
        <div v-if="vpnStore.isAdmin" class="vpn-apple-card">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div class="d-flex align-center ga-2">
              <v-icon size="18" color="primary">mdi-shield-crown-outline</v-icon>
              <span class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.settings.adminSectionTitle') }}
              </span>
            </div>
            <v-btn-toggle
              v-model="adminSubTab"
              mandatory
              density="compact"
              color="primary"
              variant="outlined"
              divided
            >
              <v-btn value="nodes" size="small">{{ t('mh.vpn.tabs.adminNodes') }}</v-btn>
              <v-btn value="transit" size="small">{{ t('mh.vpn.tabs.adminTransit') }}</v-btn>
              <v-btn value="grants" size="small">{{ t('mh.vpn.tabs.adminGrants') }}</v-btn>
            </v-btn-toggle>
          </div>

          <vpn-admin-nodes-tab v-if="adminSubTab === 'nodes'" :tenant-id="tenantId" />
          <vpn-admin-transit-tab v-else-if="adminSubTab === 'transit'" :tenant-id="tenantId" />
          <vpn-admin-grants-tab v-else :tenant-id="tenantId" />
        </div>
      </template>
    </template>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_TEMPLATE_PRESET,
  GROUP_NODE_SELECT,
  NONE_TEMPLATE_PRESET,
  evaluateVpnRuleMatch,
  formatActivePathSummary,
  formatMultiplierBadge,
  formatRttMs,
  formatTrafficBytes,
  normalizeClientRegions,
  normalizeTemplatePreset,
  parseVpnRuleLine,
  sortTransitChains,
  validateVpnCustomRuleLine,
  type CustomRuleValidationErrorCode,
  type ParsedVpnRuleRow,
  type PutVpnProfileRequest,
  type VpnRouteMode,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnUserProfileWire,
} from '@/api/vpn'
import { useTenantStore } from '@/stores/tenant'
import { useVpnStore, type VpnDisplayedActivePath } from '@/stores/vpn'
import VpnTemplateGroupsCard from '@/views/vpn/VpnTemplateGroupsCard.vue'
import VpnGatewayTab from '@/views/vpn/VpnGatewayTab.vue'
import VpnAdminNodesTab from '@/views/vpn/VpnAdminNodesTab.vue'
import VpnAdminTransitTab from '@/views/vpn/VpnAdminTransitTab.vue'
import VpnAdminGrantsTab from '@/views/vpn/VpnAdminGrantsTab.vue'

const { t } = useI18n()
const route = useRoute()
const tenantStore = useTenantStore()
const vpnStore = useVpnStore()

const tenantId = computed(
  () => (route.params.tenantId as string | undefined) || tenantStore.current?.id || '',
)

// Exact 5 Clash Verge Rev top modules: home | proxies | connections | rules | settings
const activeTab = ref<'home' | 'proxies' | 'connections' | 'rules' | 'settings'>('home')
const adminSubTab = ref<'nodes' | 'transit' | 'grants'>('nodes')
const profileSavedNotice = ref<string | null>(null)

const ruleSearch = ref('')
const ruleTestInput = ref('')
const newCustomRule = ref('')
const customRuleError = ref<string | null>(null)
const ruleDisplayLimit = ref(120)

const showAdminTemplateEditor = ref(false)
const adminTemplateNotice = ref<string | null>(null)
const adminTemplateDraft = reactive({
  id: DEFAULT_TEMPLATE_PRESET,
  name: 'XBoard 完整分组',
  description: '',
  raw_yaml: '',
})

function defaultProfileFields(): PutVpnProfileRequest {
  // Matches Rust `VpnUserProfile::default_for` (`crates/db/src/models/vpn.rs:237-252`).
  return {
    route_mode: 'rule',
    template_preset: DEFAULT_TEMPLATE_PRESET,
    group_selections: {},
    custom_rules: [],
    adblock_enabled: false,
    cn_bypass: true,
    ipv6_policy: 'prefer_ipv4',
  }
}

const profileDraft = reactive<{
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  adblock_enabled: boolean
  cn_bypass: boolean
  ipv6_policy: string
}>(defaultProfileFields())

const normalizedPreset = computed(() => normalizeTemplatePreset(profileDraft.template_preset))

const activeTemplatePayload = computed<VpnTemplatePayload>(() => {
  if (normalizedPreset.value === NONE_TEMPLATE_PRESET) {
    return BUILTIN_NONE_TEMPLATE
  }
  return vpnStore.templatesById[normalizedPreset.value] ?? BUILTIN_NONE_TEMPLATE
})

const templateCards = computed<VpnTemplateSummary[]>(() => {
  const byId = new Map<string, VpnTemplateSummary>()
  for (const item of vpnStore.templates) {
    byId.set(item.id, item)
  }
  if (!byId.has(DEFAULT_TEMPLATE_PRESET)) {
    const cached = vpnStore.templatesById[DEFAULT_TEMPLATE_PRESET]
    byId.set(DEFAULT_TEMPLATE_PRESET, {
      id: DEFAULT_TEMPLATE_PRESET,
      name: cached?.name || t('mh.vpn.preset.xboard'),
      description: cached?.description || t('mh.vpn.templates.xboardFallbackDesc'),
      group_count: cached?.groups.length ?? 0,
      rule_count: cached?.rules.length ?? 0,
      sha256: cached?.sha256 ?? '',
      updated_at: cached?.updated_at ?? null,
      is_default: true,
      is_builtin: false,
    })
  }
  if (!byId.has(NONE_TEMPLATE_PRESET)) {
    byId.set(NONE_TEMPLATE_PRESET, {
      id: NONE_TEMPLATE_PRESET,
      name: t('mh.vpn.preset.none'),
      description: BUILTIN_NONE_TEMPLATE.description,
      group_count: BUILTIN_NONE_TEMPLATE.groups.length,
      rule_count: BUILTIN_NONE_TEMPLATE.rules.length,
      sha256: BUILTIN_NONE_TEMPLATE.sha256,
      updated_at: null,
      is_default: false,
      is_builtin: true,
    })
  }
  return [...byId.values()].sort((a, b) => {
    if (a.id === DEFAULT_TEMPLATE_PRESET) return -1
    if (b.id === DEFAULT_TEMPLATE_PRESET) return 1
    if (a.id === NONE_TEMPLATE_PRESET) return -1
    if (b.id === NONE_TEMPLATE_PRESET) return 1
    return a.id.localeCompare(b.id)
  })
})

const activeTemplateDisplayName = computed(() => {
  if (normalizedPreset.value === NONE_TEMPLATE_PRESET) return t('mh.vpn.preset.none')
  const card = templateCards.value.find((c) => c.id === normalizedPreset.value)
  return card?.name || activeTemplatePayload.value.name || t('mh.vpn.preset.xboard')
})

const activeTemplateDescription = computed(() => {
  const card = templateCards.value.find((c) => c.id === normalizedPreset.value)
  return card?.description || activeTemplatePayload.value.description || ''
})

const activeTemplateShaShort = computed(() => {
  const sha =
    activeTemplatePayload.value.sha256 ||
    templateCards.value.find((c) => c.id === normalizedPreset.value)?.sha256 ||
    ''
  return sha && sha !== 'builtin-none' ? sha.slice(0, 8) : ''
})

const activeTemplateGroupCount = computed(() => {
  const card = templateCards.value.find((c) => c.id === normalizedPreset.value)
  return activeTemplatePayload.value.groups.length || card?.group_count || 0
})

const activeTemplateRuleCount = computed(() => {
  const card = templateCards.value.find((c) => c.id === normalizedPreset.value)
  return activeTemplatePayload.value.rules.length || card?.rule_count || 0
})

const routeModeTitle = computed(() => {
  if (profileDraft.route_mode === 'global') return t('mh.vpn.home.modeGlobalDesc')
  if (profileDraft.route_mode === 'direct') return t('mh.vpn.home.modeDirectDesc')
  return t('mh.vpn.home.modeRuleDesc')
})

const currentMainSelection = computed(
  () => profileDraft.group_selections[GROUP_NODE_SELECT] || '♻️ 自动选择',
)

const primaryActivePath = computed<VpnDisplayedActivePath | null>(
  () => vpnStore.activePaths[0] ?? null,
)

const latenciesByOptionName = computed<Record<string, number | null>>(() => {
  const map: Record<string, number | null> = {}
  for (const p of vpnStore.activePaths) {
    if (p.rtt_ms != null && Number.isFinite(p.rtt_ms)) {
      map[p.target] = p.rtt_ms
      map[`📍 ${p.target}`] = p.rtt_ms
      if (p.group) map[p.group] = p.rtt_ms
    }
  }
  return map
})

const allParsedRuleRows = computed<ParsedVpnRuleRow[]>(() => {
  const rows: ParsedVpnRuleRow[] = []
  for (const line of profileDraft.custom_rules) {
    const parsed = parseVpnRuleLine(line, 'custom')
    if (parsed) {
      rows.push(parsed)
    } else if (line.trim()) {
      rows.push({
        type: 'INVALID',
        payload: line,
        target: '—',
        raw: line,
        source: 'custom',
      })
    }
  }
  for (const line of activeTemplatePayload.value.rules) {
    const parsed = parseVpnRuleLine(line, 'template')
    if (parsed) rows.push(parsed)
  }
  return rows
})

const totalRuleCount = computed(() => allParsedRuleRows.value.length)

const filteredRuleRows = computed(() => {
  const q = (ruleSearch.value || '').trim().toLowerCase()
  if (!q) return allParsedRuleRows.value
  return allParsedRuleRows.value.filter(
    (r) =>
      r.type.toLowerCase().includes(q) ||
      r.payload.toLowerCase().includes(q) ||
      r.target.toLowerCase().includes(q),
  )
})

const visibleRuleRows = computed(() =>
  filteredRuleRows.value.slice(0, ruleDisplayLimit.value),
)

const ruleTestResult = computed(() =>
  evaluateVpnRuleMatch(
    ruleTestInput.value,
    profileDraft.custom_rules,
    activeTemplatePayload.value.rules,
    {
      routeMode: profileDraft.route_mode,
      adblockEnabled: profileDraft.adblock_enabled,
      activeGroup: GROUP_NODE_SELECT,
    },
  ),
)

const ruleTestReasonLabel = computed(() => {
  const res = ruleTestResult.value
  if (!res) return ''
  switch (res.reason) {
    case 'private_ip':
      return t('mh.vpn.rules.reasonPrivateIp')
    case 'adblock':
      return t('mh.vpn.rules.reasonAdblock')
    case 'route_mode_direct':
      return t('mh.vpn.rules.reasonModeDirect')
    case 'route_mode_global':
      return t('mh.vpn.rules.reasonModeGlobal')
    default:
      return ''
  }
})

const ipv6PolicyItems = computed(() => [
  { value: 'prefer_ipv4', title: t('mh.vpn.ipv6.preferIpv4') },
  { value: 'dual_stack', title: t('mh.vpn.ipv6.dualStack') },
  { value: 'disable', title: t('mh.vpn.ipv6.disable') },
])

const onlineExitCount = computed(() => vpnStore.exits.filter((e) => e.online).length)

const usageSummary = computed(() => vpnStore.topology?.usage ?? null)

function resolveNodeName(nodeId: string): string {
  const exit = vpnStore.exits.find((e) => e.node_id === nodeId)
  if (exit) return exit.name
  const entry = vpnStore.entries.find((e) => e.node_id === nodeId)
  if (entry) return entry.name
  const adminNode = vpnStore.adminNodes.find((n) => n.node_id === nodeId)
  if (adminNode) return adminNode.name
  return nodeId
}

function formatActivePathLine(path: VpnDisplayedActivePath): string {
  return formatActivePathSummary(
    {
      ...path,
      chain_name: null,
    },
    {
      viaLabel: (hops) => t('mh.vpn.path.viaEntry', { entry: hops }),
      directLabel: t('mh.vpn.path.direct'),
      resolveNodeName,
    },
  )
}

function formatSmartChainBadge(path: VpnDisplayedActivePath): string {
  const hops =
    Array.isArray(path.hop_names) && path.hop_names.length
      ? [...path.hop_names, path.target].join(' → ')
      : path.entry_name
        ? `${path.entry_name} → ${path.target}`
        : path.entry_node_id
          ? `${resolveNodeName(path.entry_node_id)} → ${path.target}`
          : `${t('mh.vpn.path.direct')} → ${path.target}`
  const parts = [hops]
  if (path.transport) parts.push(path.transport)
  return parts.join(' · ')
}

function rttTierClass(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return 'vpn-rtt--none'
  if (ms < 120) return 'vpn-rtt--good'
  if (ms <= 260) return 'vpn-rtt--warn'
  return 'vpn-rtt--bad'
}

const effectiveTransitChains = computed(() => {
  const out: {
    key: string
    index: number
    name: string
    regions: string[]
    pathText: string
    fallbackToAuto: boolean
  }[] = []
  for (const pol of vpnStore.topologyTransitPolicies) {
    const sorted = sortTransitChains(pol.transit_chains)
    if (!sorted.length) continue
    const exitLabel = pol.target_exit_node_id
      ? resolveNodeName(pol.target_exit_node_id)
      : t('mh.vpn.transit.exitSuffix')
    const fallbackToAuto = pol.fallback_to_auto === true
    sorted.forEach((chain, idx) => {
      out.push({
        key: `${pol.id}:${idx}:${chain.name}`,
        index: idx,
        name: chain.name || t('mh.vpn.transit.defaultChainName', { index: idx + 1 }),
        regions: normalizeClientRegions(chain.client_regions),
        pathText: [...chain.hop_node_ids.map(resolveNodeName), exitLabel].join(' → '),
        fallbackToAuto,
      })
    })
  }
  return out
})

const multipliedNodes = computed(() => {
  const seen = new Set<string>()
  const out = []
  for (const n of [...vpnStore.exits, ...vpnStore.entries]) {
    if (seen.has(n.node_id)) continue
    seen.add(n.node_id)
    if (formatMultiplierBadge(n.traffic_multiplier)) {
      out.push(n)
    }
  }
  return out
})

const quotaPercent = computed<number | null>(() => {
  const u = usageSummary.value
  if (!u || !u.traffic_quota_bytes || u.traffic_quota_bytes <= 0) return null
  return Math.min(100, Math.round((u.traffic_used_bytes / u.traffic_quota_bytes) * 100))
})

const quotaStatusColor = computed(() => {
  const u = usageSummary.value
  if (u?.suspended || u?.quota_exceeded) return 'error'
  if (quotaPercent.value !== null && quotaPercent.value >= 85) return 'warning'
  return 'primary'
})

const usageExpiryText = computed(() => {
  const ms = usageSummary.value?.expires_at_ms
  if (!ms || ms <= 0) return ''
  try {
    return new Date(ms).toLocaleDateString()
  } catch {
    return ''
  }
})

const quotaSummaryText = computed(() => {
  const topo = vpnStore.topology
  const u = usageSummary.value
  if (!topo) return ''
  if (topo.is_admin && (!u || (!u.traffic_quota_bytes && !u.speed_limit_mbps && !u.device_limit))) {
    return t('mh.vpn.quota.unlimitedAdmin')
  }
  if (!u) return t('mh.vpn.quota.unlimited')
  const parts: string[] = []
  if (u.traffic_quota_bytes && u.traffic_quota_bytes > 0) {
    parts.push(
      t('mh.vpn.quota.usedOf', {
        used: formatTrafficBytes(u.traffic_used_bytes),
        quota: formatTrafficBytes(u.traffic_quota_bytes),
      }),
    )
  } else {
    parts.push(
      t('mh.vpn.quota.usedUnlimited', {
        used: formatTrafficBytes(u.traffic_used_bytes),
      }),
    )
  }
  if (u.speed_limit_mbps && u.speed_limit_mbps > 0) {
    parts.push(t('mh.vpn.quota.speedLimit', { mbps: u.speed_limit_mbps }))
  } else {
    parts.push(t('mh.vpn.quota.speedUnlimited'))
  }
  if (u.device_limit && u.device_limit > 0) {
    parts.push(
      t('mh.vpn.quota.devicesOf', {
        active: u.active_devices,
        limit: u.device_limit,
      }),
    )
  } else {
    parts.push(t('mh.vpn.quota.devicesActive', { active: u.active_devices }))
  }
  if (u.traffic_reset_day >= 1 && u.traffic_reset_day <= 28) {
    parts.push(t('mh.vpn.quota.resetDay', { day: u.traffic_reset_day }))
  }
  return parts.join(' · ')
})

const loadedProfileRevision = ref<number>(0)
const loadedProfileBaseline = ref<PutVpnProfileRequest | null>(defaultProfileFields())

let tenantGeneration = 0
let isUnmounted = false
let draftEditSeq = 0
let saveSeq = 0
let pendingSaveTarget: { gen: number; tenantId: string; seq: number } | null = null
let activeSaveLoop: { gen: number; promise: Promise<void> } | null = null

function isCurrentGeneration(gen: number, pinnedTenantId: string): boolean {
  return !isUnmounted && gen === tenantGeneration && tenantId.value === pinnedTenantId
}

function markDraftEdited() {
  draftEditSeq += 1
}

function applyFieldsToProfileDraft(fields: PutVpnProfileRequest) {
  profileDraft.route_mode = fields.route_mode
  profileDraft.template_preset = fields.template_preset
  profileDraft.group_selections = { ...fields.group_selections }
  profileDraft.custom_rules = [...fields.custom_rules]
  profileDraft.adblock_enabled = fields.adblock_enabled
  profileDraft.cn_bypass = fields.cn_bypass
  profileDraft.ipv6_policy = fields.ipv6_policy
}

function resetProfileDraftToDefaults() {
  const defaults = defaultProfileFields()
  applyFieldsToProfileDraft(defaults)
  loadedProfileRevision.value = 0
  loadedProfileBaseline.value = defaults
}

function captureProfileDraft(): PutVpnProfileRequest {
  return {
    route_mode: profileDraft.route_mode,
    template_preset: normalizeTemplatePreset(profileDraft.template_preset),
    group_selections: { ...profileDraft.group_selections },
    custom_rules: [...profileDraft.custom_rules],
    adblock_enabled: profileDraft.adblock_enabled,
    cn_bypass: profileDraft.cn_bypass,
    ipv6_policy: profileDraft.ipv6_policy,
  }
}

function snapshotProfileFields(p: VpnUserProfileWire): PutVpnProfileRequest {
  return {
    route_mode: p.route_mode || 'rule',
    template_preset: normalizeTemplatePreset(p.template_preset),
    group_selections: { ...(p.group_selections || {}) },
    custom_rules: [...(p.custom_rules || [])],
    adblock_enabled: Boolean(p.adblock_enabled),
    cn_bypass: p.cn_bypass !== false,
    ipv6_policy: p.ipv6_policy || 'prefer_ipv4',
  }
}

function hydrateProfile(p: VpnUserProfileWire | null | undefined) {
  if (!p) {
    resetProfileDraftToDefaults()
    return
  }
  const fields = snapshotProfileFields(p)
  applyFieldsToProfileDraft(fields)
  loadedProfileRevision.value = typeof p.revision === 'number' ? p.revision : 0
  loadedProfileBaseline.value = fields
}

async function ensureActiveTemplateLoaded(
  tid: string,
  templateId: string,
  force = false,
  gen = tenantGeneration,
) {
  const norm = normalizeTemplatePreset(templateId)
  if (!tid || norm === NONE_TEMPLATE_PRESET || !isCurrentGeneration(gen, tid)) return
  await vpnStore.fetchTemplate(tid, norm, { force }).catch(() => {})
}

async function loadAll(tid: string, gen = tenantGeneration) {
  if (!tid || !isCurrentGeneration(gen, tid)) return
  const topo = await vpnStore.fetchTopology(tid)
  if (!topo || !isCurrentGeneration(gen, tid)) return
  hydrateProfile(topo.profile ?? null)
  await Promise.all([
    vpnStore.fetchTemplates(tid).catch(() => {}),
    ensureActiveTemplateLoaded(tid, profileDraft.template_preset, false, gen),
  ])
  if (!isCurrentGeneration(gen, tid)) return
  if (topo.is_admin) {
    await vpnStore.fetchAdminData(tid).catch(() => {})
  }
}

async function refreshAll() {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  await loadAll(pinnedTenantId, gen)
}

async function syncActiveTemplate() {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  await vpnStore.fetchTemplates(pinnedTenantId).catch(() => {})
  if (!isCurrentGeneration(gen, pinnedTenantId)) return
  await ensureActiveTemplateLoaded(pinnedTenantId, normalizedPreset.value, true, gen)
}

async function syncAllTemplates() {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  await vpnStore.fetchTemplates(pinnedTenantId).catch(() => {})
  if (!isCurrentGeneration(gen, pinnedTenantId)) return
  await ensureActiveTemplateLoaded(pinnedTenantId, normalizedPreset.value, true, gen)
}

function onRouteModeChange(mode: VpnRouteMode) {
  if (profileDraft.route_mode === mode) return
  profileDraft.route_mode = mode
  markDraftEdited()
  void saveProfile().catch(() => {})
}

async function onTemplatePresetChange(nextId: string) {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  const norm = normalizeTemplatePreset(nextId)
  profileDraft.template_preset = norm
  markDraftEdited()
  if (norm !== NONE_TEMPLATE_PRESET) {
    await ensureActiveTemplateLoaded(pinnedTenantId, norm, false, gen)
    if (!isCurrentGeneration(gen, pinnedTenantId)) return
  }
  await saveProfile().catch(() => {})
}

function onGroupSelectionsChange(nextSelections: Record<string, string>) {
  profileDraft.group_selections = nextSelections
  markDraftEdited()
  void saveProfile().catch(() => {})
}

function onSaveProfileClick() {
  void saveProfile().catch(() => {})
}

function formatCustomRuleError(code: CustomRuleValidationErrorCode, detail?: string): string {
  switch (code) {
    case 'unsupportedType':
      return t('mh.vpn.rules.validation.unsupportedType', { type: detail ?? '' })
    case 'invalidCidr':
      return t('mh.vpn.rules.validation.invalidCidr', { cidr: detail ?? '' })
    case 'invalidCidr6':
      return t('mh.vpn.rules.validation.invalidCidr6', { cidr: detail ?? '' })
    case 'invalidRegex':
      return t('mh.vpn.rules.validation.invalidRegex', { pattern: detail ?? '' })
    case 'tooLong':
      return t('mh.vpn.rules.validation.tooLong', { max: detail ?? '256' })
    case 'tooMany':
      return t('mh.vpn.rules.validation.tooMany', { max: detail ?? '512' })
    case 'controlChars':
      return t('mh.vpn.rules.validation.controlChars')
    default:
      return t('mh.vpn.rules.validation.format')
  }
}

function addCustomRule() {
  const validation = validateVpnCustomRuleLine(newCustomRule.value, profileDraft.custom_rules.length)
  if (!validation.ok) {
    customRuleError.value = formatCustomRuleError(validation.code, validation.detail)
    return
  }
  customRuleError.value = null
  if (!profileDraft.custom_rules.includes(validation.normalized)) {
    profileDraft.custom_rules = [validation.normalized, ...profileDraft.custom_rules]
    markDraftEdited()
    void saveProfile().catch(() => {})
  }
  newCustomRule.value = ''
}

function removeCustomRule(raw: string) {
  profileDraft.custom_rules = profileDraft.custom_rules.filter((r) => r !== raw)
  markDraftEdited()
  void saveProfile().catch(() => {})
}

async function uploadAdminTemplate() {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  adminTemplateNotice.value = null
  const saved = await vpnStore.saveAdminTemplate(pinnedTenantId, adminTemplateDraft.id.trim(), {
    name: adminTemplateDraft.name.trim() || null,
    description: adminTemplateDraft.description.trim() || null,
    raw_yaml: adminTemplateDraft.raw_yaml,
  })
  if (!isCurrentGeneration(gen, pinnedTenantId)) return
  adminTemplateNotice.value = t('mh.vpn.templates.adminUploaded', {
    id: saved.id,
    sha: saved.sha256.slice(0, 8),
  })
}

function mergeProfileDraftOntoLatest(
  latest: VpnUserProfileWire,
  base: PutVpnProfileRequest | null,
  draft: PutVpnProfileRequest,
): PutVpnProfileRequest {
  const merged = snapshotProfileFields(latest)
  if (!base) {
    return {
      ...draft,
      group_selections: { ...draft.group_selections },
      custom_rules: [...draft.custom_rules],
      expected_revision: latest.revision,
    }
  }
  if (draft.route_mode !== base.route_mode) merged.route_mode = draft.route_mode
  if (draft.template_preset !== base.template_preset) merged.template_preset = draft.template_preset
  if (draft.adblock_enabled !== base.adblock_enabled) merged.adblock_enabled = draft.adblock_enabled
  if (draft.cn_bypass !== base.cn_bypass) merged.cn_bypass = draft.cn_bypass
  if (draft.ipv6_policy !== base.ipv6_policy) merged.ipv6_policy = draft.ipv6_policy
  if (JSON.stringify(draft.custom_rules) !== JSON.stringify(base.custom_rules)) {
    merged.custom_rules = [...draft.custom_rules]
  }
  const allGroupKeys = new Set([
    ...Object.keys(base.group_selections),
    ...Object.keys(draft.group_selections),
  ])
  for (const key of allGroupKeys) {
    if (draft.group_selections[key] !== base.group_selections[key]) {
      if (draft.group_selections[key] === undefined) {
        delete merged.group_selections[key]
      } else {
        merged.group_selections[key] = draft.group_selections[key]
      }
    }
  }
  merged.expected_revision = latest.revision
  return merged
}

async function saveProfile(): Promise<void> {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return

  const mySaveSeq = ++saveSeq
  pendingSaveTarget = { gen, tenantId: pinnedTenantId, seq: mySaveSeq }

  // Serialize overlapping saves within the same tenant generation so rapid edits
  // coalesce and an older in-flight save/409 retry can never overwrite a newer edit.
  if (activeSaveLoop && activeSaveLoop.gen === gen) {
    return activeSaveLoop.promise
  }

  const runLoop = async () => {
    let outerPasses = 0
    while (
      pendingSaveTarget &&
      pendingSaveTarget.gen === gen &&
      pendingSaveTarget.tenantId === pinnedTenantId &&
      isCurrentGeneration(gen, pinnedTenantId) &&
      outerPasses < 20
    ) {
      outerPasses += 1
      pendingSaveTarget = null
      const attemptSaveSeq = saveSeq
      const attemptEditSeq = draftEditSeq
      const baselineSnapshot: PutVpnProfileRequest | null = loadedProfileBaseline.value
        ? {
            ...loadedProfileBaseline.value,
            group_selections: { ...loadedProfileBaseline.value.group_selections },
            custom_rules: [...loadedProfileBaseline.value.custom_rules],
          }
        : null
      const intendedDraft = captureProfileDraft()
      let req: PutVpnProfileRequest = {
        ...intendedDraft,
        group_selections: { ...intendedDraft.group_selections },
        custom_rules: [...intendedDraft.custom_rules],
        expected_revision: loadedProfileRevision.value,
      }
      profileSavedNotice.value = null

      for (let attempt = 0; attempt < 3; attempt++) {
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        if (saveSeq !== attemptSaveSeq) {
          pendingSaveTarget = { gen, tenantId: pinnedTenantId, seq: saveSeq }
          break
        }
        try {
          const saved = await vpnStore.saveProfile(pinnedTenantId, req)
          if (!isCurrentGeneration(gen, pinnedTenantId)) return
          const savedFields = snapshotProfileFields(saved)
          loadedProfileRevision.value = typeof saved.revision === 'number' ? saved.revision : 0
          loadedProfileBaseline.value = savedFields
          if (draftEditSeq === attemptEditSeq && saveSeq === attemptSaveSeq) {
            applyFieldsToProfileDraft(savedFields)
            profileSavedNotice.value = t('mh.vpn.profile.savedNotice', { rev: saved.revision })
          } else if (saveSeq !== attemptSaveSeq) {
            pendingSaveTarget = { gen, tenantId: pinnedTenantId, seq: saveSeq }
          }
          break
        } catch (err) {
          if (!isCurrentGeneration(gen, pinnedTenantId)) return
          const status = (err as { status?: number } | null)?.status
          if (status !== 409 || (attempt === 2 && saveSeq === attemptSaveSeq)) {
            throw err
          }
          const topo = await vpnStore.fetchTopology(pinnedTenantId)
          if (!isCurrentGeneration(gen, pinnedTenantId)) return
          if (!topo?.profile) {
            if (saveSeq !== attemptSaveSeq) {
              loadedProfileRevision.value = 0
              loadedProfileBaseline.value = defaultProfileFields()
              pendingSaveTarget = { gen, tenantId: pinnedTenantId, seq: saveSeq }
              break
            }
            throw err
          }
          loadedProfileRevision.value = topo.profile.revision
          if (saveSeq !== attemptSaveSeq || draftEditSeq !== attemptEditSeq) {
            // Abandon the superseded older draft; rebase the latest user draft onto
            // the fresh server revision and flush ONLY the latest draft in the next pass.
            const latestMerged = mergeProfileDraftOntoLatest(
              topo.profile,
              baselineSnapshot,
              captureProfileDraft(),
            )
            applyFieldsToProfileDraft(latestMerged)
            loadedProfileBaseline.value = snapshotProfileFields(topo.profile)
            pendingSaveTarget = { gen, tenantId: pinnedTenantId, seq: saveSeq }
            break
          }
          req = mergeProfileDraftOntoLatest(topo.profile, baselineSnapshot, intendedDraft)
        }
      }
    }
  }

  const promise = runLoop().finally(() => {
    if (activeSaveLoop?.promise === promise) {
      activeSaveLoop = null
    }
  })
  activeSaveLoop = { gen, promise }
  return promise
}

watch(
  tenantId,
  (tid) => {
    tenantGeneration += 1
    draftEditSeq = 0
    saveSeq = 0
    pendingSaveTarget = null
    profileSavedNotice.value = null
    adminTemplateNotice.value = null
    customRuleError.value = null
    resetProfileDraftToDefaults()
    if (tid) {
      void loadAll(tid, tenantGeneration)
    } else {
      vpnStore.reset()
    }
  },
  { immediate: true },
)

onUnmounted(() => {
  isUnmounted = true
  tenantGeneration += 1
  pendingSaveTarget = null
})
</script>

<style scoped>
.vpn-top-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  padding-bottom: 12px;
  border-bottom: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}

.vpn-page-title {
  letter-spacing: -0.02em;
}

.vpn-bento-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 14px;
}

.vpn-apple-card {
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 14px;
  padding: 16px 18px;
  background: rgb(var(--v-theme-surface));
}

.vpn-overline {
  letter-spacing: 0.06em;
  font-weight: 600;
}

.vpn-smart-chain-box {
  padding: 10px 12px;
  border-radius: 10px;
  background: rgba(var(--v-theme-on-surface), 0.03);
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}

.vpn-conn-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}

.vpn-conn-rtt {
  font-size: 0.78rem;
  font-weight: 600;
}

.vpn-rtt--good {
  color: rgb(var(--v-theme-success));
}

.vpn-rtt--warn {
  color: rgb(var(--v-theme-warning));
}

.vpn-rtt--bad {
  color: rgb(var(--v-theme-error));
}

.vpn-rtt--none {
  color: rgba(var(--v-theme-on-surface), 0.45);
}

.vpn-rules-toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
}

.vpn-rule-test-result {
  padding: 9px 12px;
  border-radius: 10px;
  border: 1px solid rgba(var(--v-theme-primary), 0.35);
  background: rgba(var(--v-theme-primary), 0.06);
}

.vpn-rule-test-result--warn {
  border-color: rgba(var(--v-theme-warning), 0.45);
  background: rgba(var(--v-theme-warning), 0.08);
}

.vpn-rules-table-wrap {
  overflow-x: auto;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  border-radius: 10px;
}

.vpn-rules-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.82rem;
}

.vpn-rules-table th {
  text-align: left;
  padding: 8px 12px;
  font-size: 0.72rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.62);
  background: rgba(var(--v-theme-on-surface), 0.03);
  border-bottom: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}

.vpn-rules-table td {
  padding: 7px 12px;
  border-bottom: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  vertical-align: middle;
}

.vpn-rules-table tr:last-child td {
  border-bottom: none;
}

.vpn-rule-payload {
  word-break: break-all;
}

.vpn-rule-target-pill {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.75rem;
  font-weight: 500;
  background: rgba(var(--v-theme-on-surface), 0.06);
}

.vpn-template-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 10px;
}

.vpn-template-card {
  text-align: left;
  padding: 12px 14px;
  border-radius: 12px;
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
  background: rgb(var(--v-theme-surface));
  color: inherit;
  cursor: pointer;
  transition: border-color 140ms ease, background-color 140ms ease;
}

.vpn-template-card:hover {
  border-color: rgba(var(--v-theme-primary), 0.45);
}

.vpn-template-card--active {
  border-color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.07);
}

.clash-tabular {
  font-variant-numeric: tabular-nums;
}

.min-width-0 {
  min-width: 0;
}
</style>
