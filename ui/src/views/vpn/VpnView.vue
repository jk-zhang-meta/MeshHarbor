<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 vpn-view">
    <!-- ═══════════════════════════════════════════════════════════════════════
         PERSONALWEB SUPER-ADMIN CONSOLE (`authStore.isSuperAdminWorkspace`)
         Pure 4-tab Global VPN Super-Admin Console (ZERO personal client tabs!)
    ═══════════════════════════════════════════════════════════════════════ -->
    <template v-if="isSuperAdminConsole">
      <div data-testid="vpn-superadmin-console">
        <header class="vpn-header mb-4">
          <div class="vpn-header-row">
            <div class="vpn-title-block">
              <div class="d-flex align-center flex-wrap ga-2">
                <h1 class="mh-page-title vpn-page-title">
                  {{ t('mh.vpn.superAdmin.title') }}
                </h1>
                <span
                  v-if="tenantId"
                  class="mh-presence vpn-live-pill mh-tabular"
                  :class="onlineExitCount > 0 ? 'mh-presence--online vpn-live-pill--online' : 'mh-presence--offline'"
                >
                  <span class="mh-presence__dot" />
                  {{ t('mh.vpn.home.onlineExitsBadge', { online: onlineExitCount, total: vpnStore.exits.length }) }}
                </span>
                <v-chip size="x-small" variant="tonal" color="primary">
                  {{ t('mh.vpn.badge.admin') }}
                </v-chip>
              </div>
              <p class="vpn-page-subtitle">
                {{ t('mh.vpn.superAdmin.subtitle') }}
              </p>
            </div>

            <div v-if="tenantId" class="vpn-header-actions">
              <v-btn
                variant="outlined"
                size="small"
                prepend-icon="mdi-refresh"
                :loading="vpnStore.loadingTopology || vpnStore.loadingTemplate"
                data-testid="vpn-sa-refresh-btn"
                @click="refreshAll"
              >
                {{ t('common.refresh') }}
              </v-btn>
            </div>
          </div>

          <div v-if="tenantId" class="vpn-tabs-bar">
            <v-tabs
              v-model="superAdminTab"
              color="primary"
              density="comfortable"
              class="vpn-module-tabs"
              data-testid="vpn-superadmin-tabs"
            >
              <v-tab value="matrix" prepend-icon="mdi-grid" data-testid="vpn-sa-tab-matrix">
                {{ t('mh.vpn.superAdmin.tabs.matrixNodes') }}
              </v-tab>
              <v-tab value="subscriptions" prepend-icon="mdi-account-key-outline" data-testid="vpn-sa-tab-subscriptions">
                {{ t('mh.vpn.superAdmin.tabs.subscriptions') }}
              </v-tab>
              <v-tab value="policies" prepend-icon="mdi-tune-variant" data-testid="vpn-sa-tab-policies">
                {{ t('mh.vpn.superAdmin.tabs.policies') }}
              </v-tab>
              <v-tab value="devices" prepend-icon="mdi-router-wireless" data-testid="vpn-sa-tab-devices">
                {{ t('mh.vpn.superAdmin.tabs.devicePanels') }}
              </v-tab>
            </v-tabs>
          </div>
        </header>

        <v-alert v-if="!tenantId" type="info" variant="tonal" class="mb-4">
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

          <section v-if="isSuperAdminTabSwitching" class="vpn-surface">
            <DesktopPageLoadingShell
              compact
              :loading-label="superAdminTabLoadingLabel"
              test-id="vpn-sa-tab-loading"
            />
          </section>

          <!-- Tab 1: 线路矩阵与节点 (2D Matrix + Lines & Exits + Node Roles & Capacity) -->
          <section v-else-if="renderedSuperAdminTab === 'matrix'" class="vpn-surface" data-testid="vpn-sa-panel-matrix">
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
              <v-btn-toggle
                v-model="saMatrixSub"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented"
                data-testid="vpn-sa-matrix-subtabs"
              >
                <v-btn value="matrix" size="small" data-testid="vpn-sa-matrix-sub-grid">
                  {{ t('mh.vpn.superAdmin.sub.matrixLines') }}
                </v-btn>
                <v-btn value="nodes" size="small" data-testid="vpn-sa-matrix-sub-nodes">
                  {{ t('mh.vpn.tabs.adminNodes') }}
                </v-btn>
              </v-btn-toggle>
            </div>
            <DesktopPageLoadingShell
              v-if="isSaMatrixSubSwitching"
              compact
              :loading-label="saMatrixSubLoadingLabel"
              test-id="vpn-sa-matrix-sub-loading"
            />
            <vpn-admin-matrix-tab
              v-else-if="renderedSaMatrixSub === 'matrix'"
              :tenant-id="tenantId"
              initial-section="matrix"
              :allowed-sections="['matrix', 'nodes']"
            />
            <vpn-admin-nodes-tab v-else :tenant-id="tenantId" />
          </section>

          <!-- Tab 2: 账号订阅 (1 Account = 1 Unique Subscription, all platform accounts) -->
          <section v-else-if="renderedSuperAdminTab === 'subscriptions'" class="vpn-surface" data-testid="vpn-sa-panel-subscriptions">
            <vpn-admin-matrix-tab
              :tenant-id="tenantId"
              initial-section="subscriptions"
              :allowed-sections="['subscriptions']"
              :focus-user-id="focusUserIdFromRoute"
            />
          </section>

          <!-- Tab 3: 权限分组、模板与转发策略 -->
          <section v-else-if="renderedSuperAdminTab === 'policies'" class="vpn-surface" data-testid="vpn-sa-panel-policies">
            <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
              <v-btn-toggle
                v-model="saPoliciesSub"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented"
                data-testid="vpn-sa-policies-subtabs"
              >
                <v-btn value="groups" size="small" data-testid="vpn-sa-policies-sub-groups">
                  {{ t('mh.vpn.superAdmin.sub.groups') }}
                </v-btn>
                <v-btn value="templates" size="small" data-testid="vpn-sa-policies-sub-templates">
                  {{ t('mh.vpn.tabs.adminTemplates') }}
                </v-btn>
                <v-btn value="transit" size="small" data-testid="vpn-sa-policies-sub-transit">
                  {{ t('mh.vpn.tabs.adminTransit') }}
                </v-btn>
              </v-btn-toggle>
            </div>

            <DesktopPageLoadingShell
              v-if="isSaPoliciesSubSwitching"
              compact
              :loading-label="saPoliciesSubLoadingLabel"
              test-id="vpn-sa-policies-sub-loading"
            />
            <vpn-admin-matrix-tab
              v-else-if="renderedSaPoliciesSub === 'groups'"
              :tenant-id="tenantId"
              initial-section="groups"
              :allowed-sections="['groups']"
            />
            <vpn-admin-transit-tab v-else-if="renderedSaPoliciesSub === 'transit'" :tenant-id="tenantId" />
            <div v-else data-testid="vpn-admin-templates-panel">
              <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
                <div>
                  <div class="text-subtitle-2 font-weight-semibold">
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

              <div class="vpn-template-grid mb-4">
                <div
                  v-for="tpl in templateCards"
                  :key="tpl.id"
                  class="vpn-template-card"
                  :class="{ 'vpn-template-card--active': normalizedPreset === tpl.id }"
                >
                  <div class="d-flex align-center justify-space-between ga-2 mb-1">
                    <span class="text-body-2 font-weight-semibold">{{ templateCardLabel(tpl) }}</span>
                    <v-btn
                      v-if="tpl.id !== NONE_TEMPLATE_PRESET"
                      size="x-small"
                      variant="text"
                      color="primary"
                      :data-testid="`vpn-admin-template-edit-${tpl.id}`"
                      @click="selectTemplateForEdit(tpl)"
                    >
                      {{ t('mh.vpn.templates.adminSelectToEdit') }}
                    </v-btn>
                  </div>
                  <div class="text-caption text-medium-emphasis mb-2">
                    {{ tpl.description }}
                  </div>
                  <div class="d-flex align-center flex-wrap ga-2 text-caption mh-mono text-medium-emphasis mh-tabular">
                    <span>{{ tpl.id }}</span>
                    <span>·</span>
                    <span>{{ t('mh.vpn.templates.stats', { groups: tpl.group_count, rules: tpl.rule_count }) }}</span>
                    <span v-if="tpl.sha256 && tpl.sha256 !== 'builtin-none'">· #{{ tpl.sha256.slice(0, 8) }}</span>
                  </div>
                </div>
              </div>

              <div class="vpn-admin-editor-wrap" data-testid="vpn-admin-template-editor">
                <div class="text-subtitle-2 font-weight-semibold mb-3">
                  {{ t('mh.vpn.templates.adminUploadTitle') }}
                </div>
                <div class="d-flex flex-column ga-3">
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
                    rows="7"
                    density="compact"
                    variant="outlined"
                    hide-details
                    class="mh-mono"
                    data-testid="vpn-admin-template-yaml-input"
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
                      data-testid="vpn-admin-template-upload-btn"
                      @click="uploadAdminTemplate"
                    >
                      {{ t('mh.vpn.templates.adminUploadBtn') }}
                    </v-btn>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <!-- Tab 4: 全网设备 VPN 面板 -->
          <section v-else class="vpn-surface" data-testid="vpn-sa-panel-devices">
            <vpn-device-panels-tab :tenant-id="tenantId" super-admin />
          </section>
        </template>
      </div>
    </template>

    <!-- ═══════════════════════════════════════════════════════════════════════
         PERSONAL ACCOUNT MODE (`!authStore.isSuperAdminWorkspace`, e.g. :443)
         Strictly personal subscription + own device VPN panels (ZERO Admin tab!)
    ═══════════════════════════════════════════════════════════════════════ -->
    <template v-else>
    <!-- 2-Tier MeshHarbor Native Header (Matches GpuServersView & DevicesView) -->
    <header class="vpn-header mb-4" data-testid="vpn-personal-console">
      <!-- Tier 1: Title, Presence, Zone + Actions (ZERO Admin badge on :443) -->
      <div class="vpn-header-row">
        <div class="vpn-title-block">
          <div class="d-flex align-center flex-wrap ga-2">
            <h1 class="mh-page-title vpn-page-title">
              {{ t('mh.vpn.title') }}
            </h1>
            <span
              v-if="tenantId"
              class="mh-presence vpn-live-pill mh-tabular"
              :class="onlineExitCount > 0 ? 'mh-presence--online vpn-live-pill--online' : 'mh-presence--offline'"
            >
              <span class="mh-presence__dot" />
              {{ t('mh.vpn.home.onlineExitsBadge', { online: onlineExitCount, total: vpnStore.exits.length }) }}
            </span>
            <span
              v-if="tenantId"
              class="vpn-zone-pill mh-mono"
              :class="{ 'vpn-zone-pill--active': Boolean(vpnStore.clientRegionCode) }"
              data-testid="vpn-client-zone-badge"
            >
              <v-icon size="13">mdi-map-marker-radius-outline</v-icon>
              <span>
                {{
                  vpnStore.clientRegionCode
                    ? t('mh.vpn.home.zoneBadge', { zone: vpnStore.clientRegionCode })
                    : t('mh.vpn.home.zoneAuto')
                }}
              </span>
            </span>
          </div>
          <p class="vpn-page-subtitle">
            {{ t('mh.vpn.subtitle') }}
          </p>
        </div>

        <div v-if="tenantId" class="vpn-header-actions">
          <!-- Apple-Native Target Device Switcher (Account Default vs Any Manageable Device) -->
          <div
            v-if="vpnStore.manageableGateways.length > 0"
            class="vpn-device-switcher-wrap"
            data-testid="vpn-device-switcher-wrap"
          >
            <v-select
              :model-value="selectedDeviceId"
              :items="targetDeviceItems"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
              class="vpn-device-switcher"
              :aria-label="t('mh.vpn.device.switcherLabel')"
              data-testid="vpn-device-switcher"
              @update:model-value="(val) => onSelectTargetDevice(String(val ?? ''))"
            >
              <template #selection="{ item }">
                <div class="vpn-device-selection min-width-0">
                  <v-icon
                    v-if="item.raw.isAccountDefault"
                    size="15"
                    class="flex-shrink-0 text-medium-emphasis"
                  >
                    mdi-account-circle-outline
                  </v-icon>
                  <span
                    v-else
                    class="vpn-device-dot flex-shrink-0"
                    :class="item.raw.online ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
                  />
                  <span class="vpn-device-selection-name text-truncate">
                    {{ item.raw.title }}
                  </span>
                  <span
                    v-if="!item.raw.isAccountDefault && item.raw.statusTag"
                    class="vpn-device-mode-pill mh-mono flex-shrink-0"
                    :class="item.raw.isActive ? 'vpn-device-mode-pill--on' : 'vpn-device-mode-pill--off'"
                  >
                    {{ item.raw.statusTag }}
                  </span>
                </div>
              </template>
              <template #item="{ item, props: itemProps }">
                <v-list-item
                  v-bind="itemProps"
                  :title="undefined"
                  density="compact"
                  :data-testid="
                    item.raw.isAccountDefault
                      ? 'vpn-device-option-default'
                      : `vpn-device-option-${item.raw.value}`
                  "
                >
                  <template #prepend>
                    <v-icon
                      v-if="item.raw.isAccountDefault"
                      size="16"
                      class="mr-2 text-medium-emphasis"
                    >
                      mdi-account-circle-outline
                    </v-icon>
                    <span
                      v-else
                      class="vpn-device-dot mr-2"
                      :class="item.raw.online ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
                    />
                  </template>
                  <v-list-item-title class="text-body-2 font-weight-medium">
                    {{ item.raw.title }}
                  </v-list-item-title>
                  <template v-if="!item.raw.isAccountDefault && item.raw.statusTag" #append>
                    <span
                      class="vpn-device-mode-pill mh-mono ml-2"
                      :class="item.raw.isActive ? 'vpn-device-mode-pill--on' : 'vpn-device-mode-pill--off'"
                    >
                      {{ item.raw.statusTag }}
                    </span>
                  </template>
                </v-list-item>
              </template>
            </v-select>
          </div>

          <v-chip
            v-if="isDeviceMode ? selectedDeviceSaving : vpnStore.savingProfile"
            size="small"
            variant="tonal"
            color="primary"
            prepend-icon="mdi-cloud-sync-outline"
          >
            {{ isDeviceMode ? t('mh.vpn.device.pushing') : t('mh.vpn.profile.saving') }}
          </v-chip>
          <v-chip
            v-else-if="isDeviceMode ? deviceSavedNotice : profileSavedNotice"
            size="small"
            variant="tonal"
            color="success"
            prepend-icon="mdi-check"
            closable
            @click:close="isDeviceMode ? (deviceSavedNotice = null) : (profileSavedNotice = null)"
          >
            {{ isDeviceMode ? deviceSavedNotice : profileSavedNotice }}
          </v-chip>
          <v-btn
            variant="outlined"
            size="small"
            prepend-icon="mdi-refresh"
            :loading="vpnStore.loadingTopology || vpnStore.loadingTemplate || selectedDeviceLoading"
            @click="refreshAll"
          >
            {{ t('common.refresh') }}
          </v-btn>
        </div>
      </div>

      <!-- Tier 2: Full-Width Clean Navigation Tabs -->
      <div v-if="tenantId" class="vpn-tabs-bar">
        <v-tabs
          v-model="activeTab"
          color="primary"
          density="comfortable"
          class="vpn-module-tabs"
          data-testid="vpn-module-tabs"
        >
          <v-tab
            value="home"
            prepend-icon="mdi-home-variant-outline"
            data-testid="vpn-tab-home"
          >
            {{ t('mh.vpn.tabs.home') }}
          </v-tab>
          <v-tab
            value="proxies"
            prepend-icon="mdi-earth"
            data-testid="vpn-tab-proxies"
          >
            {{ t('mh.vpn.tabs.proxies') }}
          </v-tab>
          <v-tab
            value="connections"
            prepend-icon="mdi-lan-connect"
            data-testid="vpn-tab-connections"
          >
            {{ t('mh.vpn.tabs.connections') }}
            <span v-if="connectionsTabBadgeCount > 0" class="vpn-tab-count mh-tabular">
              {{ connectionsTabBadgeCount }}
            </span>
          </v-tab>
          <v-tab
            value="rules"
            prepend-icon="mdi-format-list-bulleted-type"
            data-testid="vpn-tab-rules"
          >
            {{ t('mh.vpn.tabs.rules') }}
            <span class="vpn-tab-count mh-tabular">
              {{ totalRuleCount }}
            </span>
          </v-tab>
          <v-tab
            value="settings"
            prepend-icon="mdi-cog-outline"
            data-testid="vpn-tab-settings"
          >
            {{ t('mh.vpn.tabs.settings') }}
          </v-tab>
        </v-tabs>
      </div>
    </header>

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

      <section v-if="isMainTabSwitching" class="vpn-surface">
        <DesktopPageLoadingShell
          compact
          :loading-label="mainTabLoadingLabel"
          test-id="vpn-tab-loading"
        />
      </section>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 1: HOME — CLASH VERGE REV 3-ROW LAYOUT (NO SUBSCRIPTION, NO CLASH INFO)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="renderedActiveTab === 'home'">
        <!-- REMOTE DEVICE HOME SURFACE (When a specific device is selected in top switcher) -->
        <div
          v-if="isDeviceMode"
          class="vpn-home-layout"
          data-testid="vpn-device-home-panel"
        >
          <!-- Remote Device Control Hero Card -->
          <section
            class="vpn-surface vpn-bento-card vpn-mode-card vpn-device-hero-card"
            :class="{ 'vpn-mode-card--online': selectedDeviceOnline && selectedDeviceIsRunning }"
            data-testid="vpn-device-control-card"
          >
            <div class="vpn-device-hero-head">
              <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                <v-icon size="20" color="primary" class="flex-shrink-0">
                  {{ selectedDeviceSupportsRouterMix ? 'mdi-router-wireless' : 'mdi-server-network-outline' }}
                </v-icon>
                <h2
                  class="vpn-device-hero-name text-truncate"
                  data-testid="vpn-device-home-name"
                >
                  {{ selectedDeviceDisplayName }}
                </h2>
                <span
                  class="mh-presence vpn-live-pill"
                  :class="selectedDeviceOnline ? 'mh-presence--online vpn-live-pill--online' : 'mh-presence--offline'"
                  data-testid="vpn-device-online-pill"
                >
                  <span class="mh-presence__dot" />
                  {{ selectedDeviceOnline ? t('mh.vpn.device.online') : t('mh.vpn.device.offline') }}
                </span>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="selectedDeviceConvergence.color"
                  class="mh-tabular"
                  data-testid="vpn-device-convergence-pill"
                >
                  {{ selectedDeviceConvergence.label }}
                </v-chip>
              </div>

              <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
                <v-btn
                  size="small"
                  :color="selectedDeviceIsRunning ? 'error' : 'primary'"
                  :variant="selectedDeviceIsRunning ? 'tonal' : 'flat'"
                  :prepend-icon="selectedDeviceIsRunning ? 'mdi-stop-circle-outline' : 'mdi-power'"
                  :loading="selectedDeviceSaving"
                  :disabled="!isSelectedDeviceHydrated"
                  data-testid="vpn-device-power-btn"
                  @click="onToggleSelectedDevicePower"
                >
                  {{ selectedDeviceIsRunning ? t('mh.vpn.device.stopBtn') : t('mh.vpn.device.startBtn') }}
                </v-btn>
              </div>
            </div>

            <v-alert
              v-if="selectedDeviceError"
              type="error"
              variant="tonal"
              density="compact"
              class="mb-3"
              data-testid="vpn-device-apply-error"
            >
              {{ selectedDeviceError }}
            </v-alert>

            <v-alert
              v-if="!selectedDeviceOnline"
              type="warning"
              variant="tonal"
              density="compact"
              class="mb-3"
              data-testid="vpn-device-offline-alert"
            >
              {{ t('mh.vpn.device.offlineHint') }}
            </v-alert>

            <v-alert
              v-if="selectedDeviceLoadError && !isSelectedDeviceHydrated"
              type="error"
              variant="tonal"
              density="compact"
              class="mb-3"
              data-testid="vpn-device-load-error"
            >
              <div class="d-flex align-center justify-space-between flex-wrap ga-2">
                <span>{{ t('mh.vpn.device.loadFailedHint') }}</span>
                <v-btn
                  size="x-small"
                  variant="tonal"
                  color="error"
                  prepend-icon="mdi-refresh"
                  :loading="selectedDeviceLoading"
                  data-testid="vpn-device-retry-load-btn"
                  @click="retryLoadSelectedDevice"
                >
                  {{ t('mh.vpn.device.retryLoad') }}
                </v-btn>
              </div>
            </v-alert>

            <div
              v-else-if="!isSelectedDeviceHydrated"
              class="d-flex align-center ga-2 text-caption text-medium-emphasis py-3"
              data-testid="vpn-device-hydrating-state"
            >
              <v-progress-circular
                indeterminate
                :size="14"
                :width="2"
                color="primary"
              />
              <span>{{ t('mh.vpn.device.loadingState') }}</span>
            </div>

            <template v-if="selectedDeviceDraft">
              <div class="vpn-home-row-2">
                <!-- Gateway Mode Segmented Toggle -->
                <div class="vpn-device-control-block">
                  <div class="d-flex align-center justify-space-between ga-2 mb-2">
                    <span class="vpn-device-control-label">
                      {{ t('mh.vpn.device.gatewayModeTitle') }}
                    </span>
                    <span class="vpn-subtle-meta mh-mono">
                      {{ selectedDeviceStatusTag }}
                    </span>
                  </div>
                  <v-btn-toggle
                    :model-value="selectedDeviceDraft.gateway_mode"
                    density="compact"
                    variant="outlined"
                    divided
                    :disabled="!selectedDeviceOnline || !isSelectedDeviceHydrated"
                    class="mh-segmented vpn-mode-segmented-full"
                    data-testid="vpn-device-gateway-mode-toggle"
                    @update:model-value="(val) => val && onSelectedDeviceGatewayModeChange(String(val) as VpnGatewayMode)"
                  >
                    <v-btn
                      value="proxy"
                      size="small"
                      class="flex-grow-1"
                      data-testid="vpn-device-mode-proxy"
                    >
                      {{ t('mh.vpn.device.modeProxy') }}
                    </v-btn>
                    <v-btn
                      value="tun"
                      size="small"
                      class="flex-grow-1"
                      data-testid="vpn-device-mode-tun"
                    >
                      {{ t('mh.vpn.device.modeTun') }}
                    </v-btn>
                    <v-btn
                      v-if="selectedDeviceSupportsRouterMix"
                      value="router_mix"
                      size="small"
                      class="flex-grow-1"
                      data-testid="vpn-device-mode-router-mix"
                    >
                      {{ t('mh.vpn.device.modeRouterMix') }}
                    </v-btn>
                  </v-btn-toggle>
                  <p class="vpn-mode-desc">
                    {{ selectedDeviceGatewayModeDesc }}
                  </p>
                </div>

                <!-- Route Mode Segmented Toggle -->
                <div class="vpn-device-control-block">
                  <div class="d-flex align-center justify-space-between ga-2 mb-2">
                    <span class="vpn-device-control-label">
                      {{ t('mh.vpn.device.routeModeTitle') }}
                    </span>
                    <span class="vpn-subtle-meta">
                      {{ routeModeLabel }}
                    </span>
                  </div>
                  <v-btn-toggle
                    :model-value="selectedDeviceDraft.route_mode"
                    mandatory
                    density="compact"
                    variant="outlined"
                    divided
                    :disabled="!isSelectedDeviceHydrated"
                    class="mh-segmented vpn-mode-segmented-full"
                    data-testid="vpn-device-route-mode-toggle"
                    @update:model-value="(val) => val && onRouteModeChange(String(val) as VpnRouteMode)"
                  >
                    <v-btn
                      value="rule"
                      size="small"
                      class="flex-grow-1"
                      data-testid="vpn-device-route-rule"
                    >
                      {{ t('mh.vpn.routeMode.rule') }}
                    </v-btn>
                    <v-btn
                      value="global"
                      size="small"
                      class="flex-grow-1"
                      data-testid="vpn-device-route-global"
                    >
                      {{ t('mh.vpn.routeMode.global') }}
                    </v-btn>
                    <v-btn
                      value="direct"
                      size="small"
                      class="flex-grow-1"
                      data-testid="vpn-device-route-direct"
                    >
                      {{ t('mh.vpn.routeMode.direct') }}
                    </v-btn>
                  </v-btn-toggle>
                  <p class="vpn-mode-desc">
                    {{ routeModeTitle }}
                  </p>
                </div>
              </div>

              <!-- CLI Proxy Env Helper Strip + Quick Actions -->
              <div class="vpn-device-env-strip mt-4" data-testid="vpn-device-proxy-env-box">
                <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
                  <div class="d-flex align-center flex-wrap ga-2">
                    <span class="vpn-device-control-label">
                      {{ t('mh.vpn.device.proxyEnvTitle') }}
                    </span>
                    <span
                      v-if="!selectedDeviceProxyPortInfo.isReported"
                      class="vpn-subtle-meta"
                      data-testid="vpn-device-proxy-env-default-hint"
                    >
                      {{ t('mh.vpn.device.proxyEnvDefaultPortHint', { port: selectedDeviceProxyPortInfo.port }) }}
                    </span>
                  </div>
                  <div class="d-flex align-center flex-wrap ga-2">
                    <v-btn
                      size="x-small"
                      variant="tonal"
                      :color="copyProxyEnvCopied ? 'success' : 'primary'"
                      :prepend-icon="copyProxyEnvCopied ? 'mdi-check' : 'mdi-content-copy'"
                      data-testid="vpn-device-copy-proxy-env-btn"
                      @click="copyDeviceProxyEnv"
                    >
                      {{
                        copyProxyEnvCopied
                          ? t('mh.vpn.device.copiedProxyEnv')
                          : t('mh.vpn.device.copyProxyEnv')
                      }}
                    </v-btn>
                    <span
                      class="d-inline-flex"
                      :title="!canTestAllProxies && testAllDisabledReason ? testAllDisabledReason : undefined"
                    >
                      <v-btn
                        size="x-small"
                        variant="outlined"
                        prepend-icon="mdi-flash"
                        :loading="probingAll"
                        :disabled="!canTestAllProxies"
                        data-testid="vpn-device-home-test-all-btn"
                        @click="testAllProxies()"
                      >
                        {{ t('mh.vpn.actions.probeAll') }}
                      </v-btn>
                    </span>
                    <v-btn
                      size="x-small"
                      variant="outlined"
                      append-icon="mdi-chevron-right"
                      data-testid="vpn-device-home-open-proxies-btn"
                      @click="activeTab = 'proxies'"
                    >
                      {{ t('mh.vpn.home.openProxies') }}
                    </v-btn>
                  </div>
                </div>
                <code class="vpn-device-env-code mh-mono" data-testid="vpn-device-proxy-env-cmd">{{ selectedDeviceProxyEnvCmd }}</code>
              </div>
            </template>
          </section>

          <!-- Allowed Exit Nodes Scope Card (Non-disruptive per-device exit scoping) -->
          <section class="vpn-surface vpn-device-exit-scope-card" data-testid="vpn-device-exit-scope-card">
            <div class="vpn-card-head">
              <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                <v-icon size="18" color="primary" class="flex-shrink-0">mdi-earth</v-icon>
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.device.exitScopeTitle') }}
                </h2>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="selectedDeviceExitScopeDraftIds.length ? 'primary' : 'default'"
                  class="mh-tabular"
                  data-testid="vpn-device-exit-scope-pill"
                >
                  {{ selectedDeviceExitScopeSummaryLabel }}
                </v-chip>
                <v-chip
                  v-if="selectedDeviceExitScopeDirty"
                  size="x-small"
                  variant="tonal"
                  color="warning"
                  data-testid="vpn-device-exit-scope-unsaved-pill"
                >
                  {{ t('mh.vpn.device.exitScopeUnsaved') }}
                </v-chip>
              </div>
              <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
                <v-btn
                  size="x-small"
                  variant="outlined"
                  prepend-icon="mdi-earth"
                  :disabled="
                    !isSelectedDeviceHydrated ||
                    selectedDeviceExitScopeSaving ||
                    (selectedDeviceSavedExitScopeIds.length === 0 && !selectedDeviceExitScopeDirty)
                  "
                  data-testid="vpn-device-exit-scope-inherit-btn"
                  @click="inheritAllSelectedDeviceExits"
                >
                  {{ t('mh.vpn.device.exitScopeInheritAll') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="flat"
                  prepend-icon="mdi-check"
                  :loading="selectedDeviceExitScopeSaving"
                  :disabled="!isSelectedDeviceHydrated || !selectedDeviceExitScopeDirty"
                  data-testid="vpn-device-exit-scope-apply-btn"
                  @click="applySelectedDeviceExitScope()"
                >
                  {{ t('mh.vpn.device.exitScopeApply') }}
                </v-btn>
              </div>
            </div>

            <p class="vpn-card-hint mb-3">
              {{ t('mh.vpn.device.exitScopeSub') }}
            </p>

            <v-alert
              v-if="selectedDeviceExitScopeError"
              type="error"
              variant="tonal"
              density="compact"
              class="mb-3"
              data-testid="vpn-device-exit-scope-error"
            >
              {{ selectedDeviceExitScopeError }}
            </v-alert>

            <v-alert
              v-else-if="selectedDeviceExitScopeNotice"
              type="success"
              variant="tonal"
              density="compact"
              class="mb-3"
              data-testid="vpn-device-exit-scope-notice"
            >
              {{ selectedDeviceExitScopeNotice }}
            </v-alert>

            <div
              v-if="selectedDeviceSelectableExits.length || selectedDeviceStaleExitIds.length"
              class="vpn-device-exit-chips"
              data-testid="vpn-device-exit-scope-chips"
            >
              <button
                v-for="exit in selectedDeviceSelectableExits"
                :key="exit.node_id"
                type="button"
                class="vpn-device-exit-chip"
                :class="{ 'vpn-device-exit-chip--selected': isExitSelectedInDraft(exit.node_id) }"
                :aria-pressed="isExitSelectedInDraft(exit.node_id)"
                :disabled="!isSelectedDeviceHydrated || selectedDeviceExitScopeSaving"
                :title="exit.display_name && exit.display_name !== exit.name ? `${exit.display_name} (${exit.name})` : exit.name"
                :data-testid="`vpn-device-exit-scope-chip-${exit.node_id}`"
                @click="toggleSelectedDeviceExitScope(exit.node_id)"
              >
                <span
                  class="vpn-device-dot"
                  :class="exit.online ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
                  aria-hidden="true"
                />
                <span class="vpn-device-exit-chip__name">{{ exit.display_name || exit.name }}</span>
                <span
                  v-if="exit.region || exit.region_label"
                  class="vpn-device-exit-chip__region"
                >
                  {{ regionLabelForCode(exit.region, exit.region_label) }}
                </span>
              </button>
              <button
                v-for="staleId in selectedDeviceStaleExitIds"
                :key="`stale-${staleId}`"
                type="button"
                class="vpn-device-exit-chip vpn-device-exit-chip--selected vpn-device-exit-chip--stale"
                :aria-pressed="true"
                :disabled="!isSelectedDeviceHydrated || selectedDeviceExitScopeSaving"
                :title="t('mh.vpn.device.exitScopeUnavailableTip', { id: staleId })"
                :data-testid="`vpn-device-exit-scope-stale-chip-${staleId}`"
                @click="toggleSelectedDeviceExitScope(staleId)"
              >
                <span class="vpn-device-dot vpn-device-dot--offline" aria-hidden="true" />
                <span class="vpn-device-exit-chip__name">
                  {{ t('mh.vpn.device.exitScopeUnavailable', { id: formatShortExitId(staleId) }) }}
                </span>
                <span class="vpn-device-exit-chip__remove" aria-hidden="true">×</span>
              </button>
            </div>
            <div v-else class="text-body-2 text-medium-emphasis py-2">
              {{ t('mh.vpn.device.exitScopeNoExits') }}
            </div>
          </section>

          <!-- Live Active Paths for Selected Device -->
          <section class="vpn-surface" data-testid="vpn-device-active-paths-card">
            <div class="vpn-card-head">
              <div class="d-flex align-center flex-wrap ga-2">
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.device.activePathsTitle') }}
                </h2>
                <span class="vpn-count-badge mh-tabular">
                  {{ selectedDeviceActivePaths.length }}
                </span>
                <span
                  v-if="selectedDeviceThroughputText"
                  class="vpn-subtle-tag vpn-subtle-tag--primary mh-mono mh-tabular"
                >
                  {{ selectedDeviceThroughputText }}
                </span>
              </div>
              <span
                v-if="selectedDeviceCoreLabel"
                class="mh-presence mh-mono vpn-runtime-engine"
                :class="selectedDeviceOnline ? 'mh-presence--online' : 'mh-presence--offline'"
              >
                <span class="mh-presence__dot" />
                <span>{{ selectedDeviceCoreLabel }}</span>
              </span>
            </div>

            <div v-if="selectedDeviceActivePaths.length" class="vpn-path-list">
              <div
                v-for="path in selectedDeviceActivePaths"
                :key="path.key"
                class="vpn-path-row"
                :class="path.healthy ? 'vpn-path-row--healthy' : 'vpn-path-row--degraded'"
                data-testid="vpn-device-active-path-row"
              >
                <div class="min-width-0">
                  <div class="d-flex align-center flex-wrap ga-2">
                    <span class="text-body-2 font-weight-semibold">
                      {{ path.resolvedExit }}
                    </span>
                    <span v-if="path.group" class="vpn-subtle-tag">
                      {{ path.group }}
                    </span>
                    <span
                      v-if="path.transportLabel"
                      class="vpn-subtle-tag vpn-subtle-tag--primary mh-mono"
                    >
                      {{ path.transportLabel }}
                    </span>
                  </div>
                  <div class="vpn-path-meta mh-mono mt-1">
                    <span>{{ t('mh.vpn.connections.exitLabel') }}: {{ path.resolvedExit }}</span>
                    <span class="vpn-meta-sep">·</span>
                    <span>{{ t('mh.vpn.connections.entryLabel') }}: {{ path.resolvedEntry }}</span>
                  </div>
                </div>
                <div class="d-flex align-center ga-3 flex-shrink-0">
                  <span
                    class="vpn-conn-rtt mh-tabular"
                    :class="rttTierClass(path.rtt_ms)"
                    data-testid="vpn-device-path-rtt"
                  >
                    {{ formatRttMs(path.rtt_ms) }}
                  </span>
                  <span
                    class="mh-presence"
                    :class="path.healthy ? 'mh-presence--online' : 'vpn-presence--error'"
                  >
                    <span class="mh-presence__dot" />
                    {{ path.healthy ? t('mh.vpn.status.healthy') : t('mh.vpn.status.degraded') }}
                  </span>
                </div>
              </div>
            </div>
            <div v-else class="text-body-2 text-medium-emphasis py-6 text-center">
              {{ t('mh.vpn.device.noActivePaths') }}
            </div>
          </section>
        </div>

        <!-- ACCOUNT DEFAULT HOME SURFACE (Existing 3-Row Clash Verge Rev Layout) -->
        <div v-else class="vpn-home-layout">
          <!-- ROW 1: 2 Balanced Cards — Current Proxy & Quick Selector | Proxy Mode & Core Runtime -->
          <div class="vpn-home-row-2">
            <!-- CARD 1: Current Proxy & Inline Quick Group/Node Selector -->
            <section
              class="vpn-surface vpn-bento-card vpn-mode-card"
              :class="{ 'vpn-mode-card--online': onlineExitCount > 0 }"
              data-testid="vpn-home-mode-card"
            >
              <div class="vpn-card-head">
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.home.currentNodeTitle') }}
                </h2>

                <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
                  <span
                    class="d-inline-flex"
                    :title="!canTestAllProxies && testAllDisabledReason ? testAllDisabledReason : undefined"
                  >
                    <v-btn
                      size="x-small"
                      variant="outlined"
                      prepend-icon="mdi-flash"
                      :loading="probingAll"
                      :disabled="!canTestAllProxies"
                      data-testid="vpn-home-test-all-btn"
                      @click="testAllProxies()"
                    >
                      {{ t('mh.vpn.actions.probeAll') }}
                    </v-btn>
                  </span>
                  <v-btn
                    size="x-small"
                    variant="tonal"
                    color="primary"
                    append-icon="mdi-chevron-right"
                    data-testid="vpn-home-open-proxies-btn"
                    @click="activeTab = 'proxies'"
                  >
                    {{ t('mh.vpn.home.openProxies') }}
                  </v-btn>
                </div>
              </div>

              <!-- Clean Active Selection Line (Zero raw exit host / zone / entry clutter) -->
              <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                <span
                  class="vpn-hero-selection text-truncate"
                  :title="currentMainSelection"
                  data-testid="vpn-home-active-selection"
                >
                  {{ currentMainSelection }}
                </span>
                <span
                  v-if="primaryActivePath && primaryActivePath.rtt_ms != null"
                  class="vpn-rtt-pill mh-tabular"
                  :class="rttTierClass(primaryActivePath.rtt_ms)"
                  data-testid="vpn-active-path-rtt"
                >
                  {{ formatRttMs(primaryActivePath.rtt_ms) }}
                </span>
              </div>

              <!-- Inline Quick Policy Group + Active Node Selectors (Updates group_selections immediately) -->
              <div class="vpn-quick-selector-grid mt-3">
                <v-select
                  v-model="quickSelectedGroupName"
                  :items="quickGroupItems"
                  item-title="title"
                  item-value="value"
                  :label="t('mh.vpn.home.quickGroupLabel')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :disabled="!quickGroupItems.length"
                  data-testid="vpn-home-quick-group-select"
                />
                <v-select
                  :model-value="quickSelectedNodeValue"
                  :items="quickNodeItems"
                  item-title="title"
                  item-value="value"
                  :label="t('mh.vpn.home.quickNodeLabel')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :disabled="!quickActiveGroup || !quickActiveGroup.editable || !quickNodeItems.length"
                  data-testid="vpn-home-quick-node-select"
                  @update:model-value="(val) => val && onQuickNodeSelect(String(val))"
                />
              </div>

              <!-- Compact Core Engine Footer Row -->
              <div class="vpn-runtime-row vpn-card-foot-core" data-testid="vpn-home-core-engine-row">
                <span class="vpn-runtime-row-key">{{ t('mh.vpn.home.coreEngineRow') }}</span>
                <span
                  class="mh-presence mh-mono vpn-runtime-engine"
                  :class="vpnStore.coreInfo.installed ? 'mh-presence--online' : 'mh-presence--stale'"
                  data-testid="vpn-home-core-badge"
                >
                  <span class="mh-presence__dot" />
                  <span class="text-high-emphasis">{{ coreEngineBadgeLabel }}</span>
                </span>
              </div>
            </section>

            <!-- CARD 2: Proxy Mode & Runtime -->
            <section class="vpn-surface vpn-bento-card" data-testid="vpn-home-network-card">
              <div class="vpn-card-head">
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.home.proxyModeRuntimeTitle') }}
                </h2>
                <span class="vpn-subtle-meta">
                  {{ routeModeLabel }}
                </span>
              </div>

              <!-- Clean .mh-segmented [Rule | Global | Direct] + 1-line Description -->
              <div class="vpn-mode-segment-block">
                <v-btn-toggle
                  :model-value="profileDraft.route_mode"
                  mandatory
                  density="compact"
                  variant="outlined"
                  divided
                  class="mh-segmented vpn-mode-segmented-full"
                  data-testid="vpn-route-mode-toggle"
                  @update:model-value="(val) => val && onRouteModeChange(String(val) as VpnRouteMode)"
                >
                  <v-btn value="rule" size="small" class="flex-grow-1">
                    {{ t('mh.vpn.routeMode.rule') }}
                  </v-btn>
                  <v-btn value="global" size="small" class="flex-grow-1">
                    {{ t('mh.vpn.routeMode.global') }}
                  </v-btn>
                  <v-btn value="direct" size="small" class="flex-grow-1">
                    {{ t('mh.vpn.routeMode.direct') }}
                  </v-btn>
                </v-btn-toggle>
                <p class="vpn-mode-desc">
                  {{ routeModeTitle }}
                </p>
              </div>

              <!-- Clean Compact Runtime Hairline Rows -->
              <div class="vpn-runtime-list">
                <div
                  v-if="showTlsFallbackBadge"
                  class="vpn-runtime-row"
                  data-testid="vpn-home-tls-fallback-row"
                >
                  <span class="vpn-runtime-row-key">{{ t('mh.vpn.home.tlsFallbackRow') }}</span>
                  <span class="vpn-tls-pill" data-testid="vpn-home-tls-fallback-badge">
                    <v-icon size="12">mdi-shield-sync-outline</v-icon>
                    <span>{{ t('mh.vpn.home.tlsFallbackBadge') }}</span>
                  </span>
                </div>

                <div class="vpn-runtime-row">
                  <span class="vpn-runtime-row-key">{{ t('mh.vpn.home.activeTemplateRow') }}</span>
                  <button
                    type="button"
                    class="vpn-template-link mh-tabular"
                    data-testid="vpn-home-template-link"
                    @click="activeTab = 'proxies'"
                  >
                    <span>
                      {{
                        t('mh.vpn.home.templateSummaryValue', {
                          name: activeTemplateDisplayName,
                          rules: activeTemplateRuleCount,
                        })
                      }}
                    </span>
                    <v-icon size="14">mdi-arrow-top-right</v-icon>
                  </button>
                </div>

                <div class="vpn-runtime-row">
                  <span class="vpn-runtime-row-key">{{ t('mh.vpn.home.protectionRow') }}</span>
                  <div class="vpn-runtime-policy-inline">
                    <span class="vpn-subtle-tag">{{ activeIpv6PolicyLabel }}</span>
                    <span
                      class="mh-presence vpn-protection-item"
                      :class="profileDraft.cn_bypass ? 'mh-presence--online' : 'mh-presence--offline'"
                    >
                      <span class="mh-presence__dot" />
                      <span class="text-high-emphasis">{{ t('mh.vpn.controls.cnBypass') }}</span>
                    </span>
                    <span
                      class="mh-presence vpn-protection-item"
                      :class="profileDraft.adblock_enabled ? 'mh-presence--online' : 'mh-presence--offline'"
                    >
                      <span class="mh-presence__dot" />
                      <span class="text-high-emphasis">{{ t('mh.vpn.controls.adblock') }}</span>
                    </span>
                  </div>
                </div>
              </div>
            </section>
          </div>

          <!-- ROW 2: Full-Width Traffic & Quota Card -->
          <section
            class="vpn-surface vpn-traffic-full-card"
            data-testid="vpn-quota-bar"
          >
            <div class="vpn-card-head">
              <div class="d-flex align-center flex-wrap ga-2">
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.home.trafficTitle') }}
                </h2>
                <span
                  v-if="liveThroughput.hasLive"
                  class="vpn-subtle-tag vpn-subtle-tag--primary mh-mono mh-tabular"
                >
                  ↓ {{ formatThroughputBps(liveThroughput.rxBps) }} · ↑ {{ formatThroughputBps(liveThroughput.txBps) }}
                </span>
              </div>
              <div class="d-flex align-center flex-wrap ga-2">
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
                <span
                  v-if="usageExpiryText"
                  class="vpn-subtle-meta mh-mono mh-tabular"
                >
                  {{ t('mh.vpn.quota.expires', { date: usageExpiryText }) }}
                </span>
              </div>
            </div>

            <!-- Wide Sleek Frameless SVG Sparkline (Zero rAF loops) -->
            <div class="vpn-sparkline-canvas vpn-sparkline-canvas--wide" data-testid="vpn-throughput-sparkline">
              <svg
                viewBox="0 0 640 72"
                preserveAspectRatio="none"
                class="vpn-sparkline-svg"
                role="img"
                :aria-label="t('mh.vpn.home.trafficTitle')"
              >
                <defs>
                  <linearGradient :id="sparklineGradientId" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stop-color="currentColor" stop-opacity="0.18" />
                    <stop offset="100%" stop-color="currentColor" stop-opacity="0" />
                  </linearGradient>
                </defs>
                <line x1="0" y1="18" x2="640" y2="18" stroke="currentColor" stroke-opacity="0.08" stroke-width="1" />
                <line x1="0" y1="38" x2="640" y2="38" stroke="currentColor" stroke-opacity="0.08" stroke-width="1" />
                <line x1="0" y1="58" x2="640" y2="58" stroke="currentColor" stroke-opacity="0.1" stroke-width="1" />
                <path :d="sparklineGeometry.areaPath" :fill="`url(#${sparklineGradientId})`" />
                <path
                  :d="sparklineGeometry.linePath"
                  fill="none"
                  stroke="currentColor"
                  stroke-width="1.75"
                  stroke-linecap="round"
                  stroke-linejoin="round"
                />
                <circle
                  v-if="sparklineGeometry.lastPoint"
                  :cx="sparklineGeometry.lastPoint.x"
                  :cy="sparklineGeometry.lastPoint.y"
                  r="2.8"
                  fill="currentColor"
                />
              </svg>
            </div>

            <!-- 6-Tile Crisp KPI Grid -->
            <div class="vpn-kpi-6-grid" data-testid="vpn-home-kpi-grid">
              <div class="vpn-kpi-tile">
                <div class="vpn-metric-label">{{ t('mh.vpn.home.usedQuotaLabel') }}</div>
                <div class="vpn-metric-value mh-tabular" :title="usedQuotaKpi">{{ usedQuotaKpi }}</div>
              </div>
              <div class="vpn-kpi-tile">
                <div class="vpn-metric-label">{{ t('mh.vpn.home.speedLimitLabel') }}</div>
                <div class="vpn-metric-value mh-tabular">{{ speedLimitKpi }}</div>
              </div>
              <div class="vpn-kpi-tile">
                <div class="vpn-metric-label">{{ t('mh.vpn.home.devicesLabel') }}</div>
                <div class="vpn-metric-value mh-tabular">{{ devicesKpi }}</div>
              </div>
              <div class="vpn-kpi-tile">
                <div class="vpn-metric-label">
                  {{ liveThroughput.hasLive ? t('mh.vpn.home.throughputLabel') : t('mh.vpn.home.activePathsLabel') }}
                </div>
                <div class="vpn-metric-value mh-tabular">
                  {{
                    liveThroughput.hasLive
                      ? `↓ ${formatThroughputBps(liveThroughput.rxBps)} · ↑ ${formatThroughputBps(liveThroughput.txBps)}`
                      : t('mh.vpn.home.activePathsCount', { count: vpnStore.activePaths.length })
                  }}
                </div>
              </div>
              <div class="vpn-kpi-tile">
                <div class="vpn-metric-label">{{ t('mh.vpn.home.onlineExitsKpiLabel') }}</div>
                <div class="vpn-metric-value mh-tabular">{{ onlineExitCount }} / {{ vpnStore.exits.length }}</div>
              </div>
              <div class="vpn-kpi-tile">
                <div class="vpn-metric-label">
                  {{
                    isSuperAdminConsole
                      ? t('mh.vpn.home.authorizedEntriesRow')
                      : t('mh.vpn.home.availableRegionsKpiLabel')
                  }}
                </div>
                <div class="vpn-metric-value mh-tabular">
                  {{
                    isSuperAdminConsole
                      ? `${onlineAuthorizedEntryCount} / ${vpnStore.entries.length}`
                      : vpnStore.regions.length
                  }}
                </div>
              </div>
            </div>

            <!-- Hairline Quota Footer & Multipliers -->
            <div class="vpn-card-foot">
              <div class="d-flex align-center justify-space-between ga-2 text-caption text-medium-emphasis mh-tabular">
                <span class="text-truncate">{{ quotaSummaryText || t('mh.vpn.quota.unlimited') }}</span>
                <span v-if="quotaPercent !== null" class="font-weight-semibold text-high-emphasis flex-shrink-0">
                  {{ quotaPercent }}%
                </span>
              </div>
              <v-progress-linear
                v-if="quotaPercent !== null"
                :model-value="quotaPercent"
                :color="quotaStatusColor"
                height="5"
                rounded
                class="mt-2"
              />
              <div v-if="multipliedNodes.length" class="d-flex align-center flex-wrap ga-2 mt-2">
                <span class="text-caption text-medium-emphasis">
                  {{ t('mh.vpn.home.multipliersLabel') }}
                </span>
                <span
                  v-for="node in multipliedNodes"
                  :key="node.node_id"
                  class="vpn-multiplier-tag mh-mono mh-tabular"
                  :title="topologyNodeLabel(node) !== node.name ? `${topologyNodeLabel(node)} (${node.name})` : node.name"
                >
                  {{ topologyNodeLabel(node) }} · {{ formatMultiplierBadge(node.traffic_multiplier) }}
                </span>
              </div>
            </div>
          </section>

          <!-- ROW 2.5: My Unique MeshHarbor Subscription -->
          <vpn-subscriptions-card :tenant-id="tenantId" @synced="refreshAll" />

          <!-- ROW 2.75: Built-in Default Account-Scoped Per-Device VPN Panels -->
          <section class="vpn-surface">
            <vpn-device-panels-tab :tenant-id="tenantId" />
          </section>

          <!-- ROW 3: Full-Width Website Reachability & Active Exit Region Overview (Pure User-Facing Clash Verge Module) -->
          <section
            class="vpn-surface vpn-bento-card"
            data-testid="vpn-home-site-test-card"
          >
            <div class="vpn-card-head">
              <h2 class="vpn-card-title">
                {{ t('mh.vpn.home.siteTestTitle') }}
              </h2>
              <v-btn
                size="x-small"
                variant="outlined"
                prepend-icon="mdi-radar"
                :loading="testingAllSites"
                data-testid="vpn-home-site-test-all-btn"
                @click="testAllSites"
              >
                {{ t('mh.vpn.home.siteTestRunAll') }}
              </v-btn>
            </div>

            <div class="vpn-site-geo-split">
              <!-- Left Panel: 5-Tile Website Quick Check -->
              <div class="vpn-site-panel">
                <div class="vpn-site-grid" data-testid="vpn-home-site-grid">
                  <button
                    v-for="site in SITE_CHECK_TARGETS"
                    :key="site.id"
                    type="button"
                    class="vpn-site-tile"
                    :class="{ 'vpn-site-tile--checking': siteCheckState[site.id].status === 'checking' }"
                    :data-testid="`vpn-home-site-tile-${site.id}`"
                    @click="testSiteReachability(site.id)"
                  >
                    <div class="vpn-site-tile-head">
                      <v-icon size="16" class="vpn-site-icon">{{ site.icon }}</v-icon>
                      <span class="vpn-site-name text-truncate">{{ site.name }}</span>
                    </div>
                    <span
                      class="vpn-site-latency mh-tabular"
                      :class="siteLatencyClass(site.id)"
                    >
                      {{ formatSiteStatus(site.id) }}
                    </span>
                  </button>
                </div>

                <p class="vpn-site-note" data-testid="vpn-home-site-browser-note">
                  <v-icon size="13" class="flex-shrink-0">mdi-information-outline</v-icon>
                  <span>{{ t('mh.vpn.home.siteTestBrowserNote') }}</span>
                </p>
              </div>

              <!-- Right Panel: Active Exit Geo / Region Summary -->
              <div class="vpn-exit-geo-panel" data-testid="vpn-home-exit-geo-summary">
                <div class="d-flex align-center justify-space-between ga-2 mb-2">
                  <span class="vpn-exit-geo-heading">{{ t('mh.vpn.home.exitSummaryTitle') }}</span>
                  <span class="vpn-subtle-meta mh-tabular">
                    {{
                      t('mh.vpn.home.exitSummaryRegionsCount', {
                        regions: vpnStore.regions.length,
                        online: onlineExitCount,
                        total: vpnStore.exits.length,
                      })
                    }}
                  </span>
                </div>
                <div class="vpn-exit-geo-rows">
                  <div class="vpn-exit-geo-row">
                    <span class="vpn-runtime-row-key">{{ t('mh.vpn.home.exitSummaryRegion') }}</span>
                    <span class="vpn-runtime-row-val text-truncate">
                      {{ activeExitGeoSummary.regionLabel }}
                    </span>
                  </div>
                  <div class="vpn-exit-geo-row">
                    <span class="vpn-runtime-row-key">{{ t('mh.vpn.home.exitSummaryRtt') }}</span>
                    <span
                      class="vpn-conn-rtt mh-tabular"
                      :class="rttTierClass(activeExitGeoSummary.rttMs)"
                    >
                      {{ formatRttMs(activeExitGeoSummary.rttMs) }}
                    </span>
                  </div>
                  <div class="vpn-exit-geo-row">
                    <span class="vpn-runtime-row-key">
                      {{
                        isSuperAdminConsole
                          ? t('mh.vpn.home.exitSummaryChain')
                          : t('mh.vpn.home.exitSummaryRoute')
                      }}
                    </span>
                    <span
                      class="vpn-runtime-row-val mh-mono text-truncate"
                      :title="activeExitGeoSummary.routeText"
                    >
                      {{ activeExitGeoSummary.routeText }}
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </div>
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 3: CONNECTIONS — LIVE MIHOMO CONNECTIONS + ENTRY LOAD + PATHS
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="renderedActiveTab === 'connections'">
        <div class="d-flex flex-column ga-4">
          <div
            v-if="isDeviceMode"
            class="vpn-device-context-bar"
            data-testid="vpn-device-connections-banner"
          >
            <div class="d-flex align-center flex-wrap ga-2 min-width-0">
              <span
                class="vpn-device-dot flex-shrink-0"
                :class="selectedDeviceOnline ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
              />
              <span class="text-body-2 font-weight-medium text-truncate">
                {{ t('mh.vpn.device.connectionsBanner', { name: selectedDeviceDisplayName }) }}
              </span>
            </div>
            <v-chip
              size="x-small"
              variant="tonal"
              :color="selectedDeviceConvergence.color"
              class="mh-tabular flex-shrink-0"
            >
              {{ selectedDeviceConvergence.label }}
            </v-chip>
          </div>

          <!-- Searchable Clash Verge Live Mihomo Connections Table -->
          <section
            v-if="scopedLiveConnections.length > 0"
            class="vpn-surface vpn-surface--table"
            data-testid="vpn-live-connections-card"
          >
            <div class="vpn-section-header">
              <div class="d-flex align-center flex-wrap ga-2">
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.connections.liveConnectionsTitle') }}
                </h2>
                <span class="vpn-count-badge mh-tabular">
                  {{
                    filteredLiveConnections.length === scopedLiveConnections.length
                      ? scopedLiveConnections.length
                      : `${filteredLiveConnections.length} / ${scopedLiveConnections.length}`
                  }}
                </span>
                <span class="vpn-subtle-meta mh-mono mh-tabular">
                  ↑ {{ formatTrafficBytes(liveConnectionsTotals.upload) }} · ↓ {{ formatTrafficBytes(liveConnectionsTotals.download) }}
                </span>
              </div>
              <v-text-field
                v-model="connectionSearch"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                prepend-inner-icon="mdi-magnify"
                :placeholder="t('mh.vpn.connections.searchPlaceholder')"
                class="vpn-conn-search-input"
                data-testid="vpn-live-connections-search"
              />
            </div>

            <v-table v-if="filteredLiveConnections.length" density="compact" class="vpn-clean-table">
              <thead>
                <tr>
                  <th>{{ t('mh.vpn.connections.colHost') }}</th>
                  <th>{{ t('mh.vpn.connections.colRule') }}</th>
                  <th>{{ t('mh.vpn.connections.colChain') }}</th>
                  <th style="width: 150px">{{ t('mh.vpn.connections.colProcess') }}</th>
                  <th style="width: 185px" class="text-right">{{ t('mh.vpn.connections.colTraffic') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="conn in visibleLiveConnections"
                  :key="conn.key"
                  v-memo="[
                    conn.hostPort,
                    conn.network,
                    conn.rule,
                    conn.displayChain,
                    conn.sourceLabel,
                    conn.process,
                    conn.uploadBytes,
                    conn.downloadBytes,
                  ]"
                  data-testid="vpn-live-connection-row"
                >
                  <td class="mh-mono text-caption vpn-rule-payload">
                    <div class="d-flex align-center flex-wrap ga-2">
                      <span
                        v-if="conn.network"
                        class="vpn-proto-tag mh-mono"
                        :class="{ 'vpn-proto-tag--udp': conn.network === 'UDP' }"
                      >
                        {{ conn.network }}
                      </span>
                      <span class="font-weight-semibold text-high-emphasis">{{ conn.hostPort }}</span>
                    </div>
                  </td>
                  <td class="mh-mono text-caption">
                    <span class="vpn-rule-target-pill">{{ conn.rule }}</span>
                  </td>
                  <td class="text-caption">
                    <div class="d-flex align-center flex-wrap ga-2">
                      <span :title="conn.displayChain" data-testid="vpn-live-connection-chain">{{ conn.displayChain }}</span>
                      <span v-if="conn.sourceLabel" class="vpn-subtle-tag">
                        {{ conn.sourceLabel }}
                      </span>
                    </div>
                  </td>
                  <td class="mh-mono text-caption text-medium-emphasis">
                    {{ conn.process || '—' }}
                  </td>
                  <td class="mh-mono text-caption text-right mh-tabular text-no-wrap">
                    ↑ {{ formatTrafficBytes(conn.uploadBytes) }} · ↓ {{ formatTrafficBytes(conn.downloadBytes) }}
                  </td>
                </tr>
              </tbody>
            </v-table>
            <div v-else class="text-caption text-medium-emphasis py-6 text-center">
              {{ t('mh.vpn.connections.searchEmpty') }}
            </div>
            <div
              v-if="filteredLiveConnections.length > connectionDisplayLimit"
              class="vpn-table-foot"
              data-testid="vpn-live-connections-pagination"
            >
              <span class="text-caption text-medium-emphasis mh-tabular">
                {{ visibleLiveConnections.length }} / {{ filteredLiveConnections.length }}
              </span>
              <v-btn
                size="small"
                variant="text"
                color="primary"
                data-testid="vpn-live-connections-load-more"
                @click="connectionDisplayLimit += 100"
              >
                {{ t('common.loadMore') }}
              </v-btn>
            </div>
          </section>

          <!-- Multi-Entry Load Balancing (Super-Admin Workspace Only, Grouped By Zone) -->
          <section
            v-if="isSuperAdminConsole"
            class="vpn-surface"
            data-testid="vpn-connections-entry-loads"
          >
            <div class="vpn-card-head">
              <div class="d-flex align-center flex-wrap ga-2">
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.connections.entryLoadsTitle') }}
                </h2>
                <v-chip size="x-small" variant="tonal" color="primary">
                  {{ t('mh.vpn.tabs.admin') }}
                </v-chip>
              </div>
              <span class="vpn-count-badge mh-tabular" data-testid="vpn-connections-entry-loads-count">
                {{ onlineEntryCount }} / {{ vpnStore.entryLoads.length }}
              </span>
            </div>

            <p class="vpn-card-hint">
              {{ t('mh.vpn.connections.entryLoadsAdminHint') }}
            </p>

            <div v-if="entryLoadsByZone.length" class="vpn-zone-partitions">
              <div
                v-for="partition in entryLoadsByZone"
                :key="partition.zone"
                class="vpn-entry-zone-group"
                :data-zone="partition.zone"
                data-testid="vpn-entry-zone-group"
              >
                <div class="vpn-entry-zone-head">
                  <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                    <span class="vpn-zone-code-tag mh-mono">
                      {{ partition.zone === 'OTHER' ? '—' : partition.zone }}
                    </span>
                    <span class="vpn-entry-zone-title text-truncate">
                      {{ partition.label }}
                    </span>
                    <span
                      v-if="partition.isClientZone"
                      class="vpn-subtle-tag vpn-subtle-tag--primary"
                    >
                      {{ t('mh.vpn.connections.zoneClientTag') }}
                    </span>
                  </div>
                  <div class="d-flex align-center ga-3 flex-shrink-0 mh-tabular">
                    <span
                      v-if="partition.totalActiveFlows !== null"
                      class="vpn-subtle-meta"
                    >
                      {{ t('mh.vpn.connections.zoneFlows', { count: partition.totalActiveFlows }) }}
                    </span>
                    <span class="vpn-count-badge" data-testid="vpn-entry-zone-count">
                      {{ partition.onlineCount }} / {{ partition.totalCount }}
                    </span>
                  </div>
                </div>

                <div class="vpn-entry-load-grid">
                  <div
                    v-for="entry in partition.entries"
                    :key="entry.node_id"
                    class="vpn-load-card"
                    :class="entry.online ? 'vpn-load-card--online' : 'vpn-load-card--offline'"
                    data-testid="vpn-connections-entry-tile"
                  >
                    <div class="d-flex align-center justify-space-between ga-2">
                      <div class="d-flex align-center ga-2 min-width-0">
                        <span class="text-body-2 font-weight-semibold text-truncate">{{ entry.name }}</span>
                        <span v-if="entry.region" class="vpn-entry-region mh-mono">{{ entry.region }}</span>
                      </div>
                      <span class="vpn-conn-rtt mh-tabular flex-shrink-0" :class="rttTierClass(entry.rttMs)">
                        {{ formatRttMs(entry.rttMs) }}
                      </span>
                    </div>

                    <div class="d-flex align-center justify-space-between ga-2 text-caption text-medium-emphasis mh-tabular">
                      <span class="text-truncate">
                        <template v-if="entry.activeFlows !== null">
                          {{ t('mh.vpn.home.entryFlows', { count: entry.activeFlows }) }}
                        </template>
                        <template v-else-if="entry.protocolCount > 0">
                          {{ t('mh.vpn.connections.protocolsCount', { count: entry.protocolCount }) }}
                        </template>
                        <template v-else>
                          {{ entry.online ? t('mh.vpn.home.entryReady') : t('mh.vpn.home.entryOffline') }}
                        </template>
                      </span>
                      <span v-if="entry.loadPercent !== null" class="flex-shrink-0">
                        {{ entry.loadPercent }}%
                      </span>
                    </div>

                    <div v-if="entry.loadPercent !== null" class="vpn-load-track">
                      <span class="vpn-load-fill" :style="{ width: `${entry.loadPercent}%` }" />
                    </div>
                  </div>
                </div>
              </div>
            </div>
            <div v-else class="text-caption text-medium-emphasis py-2">
              {{ t('mh.vpn.connections.entryLoadsEmpty') }}
            </div>
          </section>

          <!-- Active Paths (User-facing Exit/Group/RTT; Entry hops shown to Admins only) -->
          <section class="vpn-surface" data-testid="vpn-active-path-card">
            <div class="vpn-card-head">
              <h2 class="vpn-card-title">
                {{ t('mh.vpn.connections.activePathsTitle') }}
              </h2>
              <span class="vpn-count-badge mh-tabular">
                {{ scopedActivePaths.length }}
              </span>
            </div>

            <div v-if="scopedActivePaths.length" class="vpn-path-list">
              <div
                v-for="path in scopedActivePaths"
                :key="path.key"
                class="vpn-path-row"
                :class="path.healthy ? 'vpn-path-row--healthy' : 'vpn-path-row--degraded'"
                data-testid="vpn-connection-path-row"
              >
                <div class="min-width-0">
                  <div class="d-flex align-center flex-wrap ga-2">
                    <span class="text-body-2 font-weight-semibold">{{ path.target }}</span>
                    <span
                      v-if="path.traffic_class"
                      class="vpn-tc-tag"
                      :class="`vpn-tc-tag--${trafficClassMeta(path.traffic_class).color}`"
                      data-testid="vpn-path-traffic-class"
                    >
                      {{ trafficClassMeta(path.traffic_class).label }}
                    </span>
                    <span v-if="path.group" class="vpn-subtle-tag">
                      {{ path.group }}
                    </span>
                    <span
                      v-if="isSuperAdminConsole && path.chain_name"
                      class="vpn-subtle-tag vpn-subtle-tag--primary"
                    >
                      {{ path.chain_name }}
                    </span>
                    <span v-if="path.sourceLabel" class="vpn-subtle-meta">
                      {{ path.sourceLabel }}
                    </span>
                  </div>

                  <div class="vpn-path-meta mh-mono mt-1">
                    <template v-if="isSuperAdminConsole">
                      <span>{{ t('mh.vpn.connections.entryLabel') }}: {{ resolvePathEntryLabel(path) }}</span>
                      <span class="vpn-meta-sep">·</span>
                    </template>
                    <span>{{ t('mh.vpn.connections.exitLabel') }}: {{ path.target }}</span>
                    <template v-if="path.transport">
                      <span class="vpn-meta-sep">·</span>
                      <span>{{ formatProtocolLabel(path.transport) }}</span>
                    </template>
                  </div>

                  <div
                    class="text-caption text-medium-emphasis mh-mono mt-1"
                    data-testid="vpn-active-path-summary"
                  >
                    {{ formatConnectionPathSummary(path) }}
                  </div>
                </div>

                <div class="d-flex align-center ga-3 flex-shrink-0">
                  <span
                    class="vpn-conn-rtt mh-tabular"
                    :class="rttTierClass(path.rtt_ms)"
                    data-testid="vpn-active-path-rtt"
                  >
                    {{ formatRttMs(path.rtt_ms) }}
                  </span>
                  <span
                    class="mh-presence"
                    :class="path.healthy ? 'mh-presence--online' : 'vpn-presence--error'"
                  >
                    <span class="mh-presence__dot" />
                    {{ path.healthy ? t('mh.vpn.status.healthy') : t('mh.vpn.status.degraded') }}
                  </span>
                </div>
              </div>
            </div>
            <div v-else class="text-body-2 text-medium-emphasis py-6 text-center">
              {{ t('mh.vpn.connections.empty') }}
            </div>
          </section>

          <!-- Configured Multi-Hop Chains (Super-Admin Workspace Only) -->
          <section v-if="isSuperAdminConsole && effectiveTransitChains.length" class="vpn-surface">
            <div class="vpn-card-head">
              <h2 class="vpn-card-title">
                {{ t('mh.vpn.activePath.configuredChains') }}
              </h2>
              <span class="vpn-count-badge mh-tabular">
                {{ effectiveTransitChains.length }}
              </span>
            </div>
            <div class="vpn-path-list">
              <div
                v-for="item in effectiveTransitChains"
                :key="item.key"
                class="vpn-path-row"
              >
                <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                  <span
                    class="vpn-subtle-tag"
                    :class="{ 'vpn-subtle-tag--primary': item.index === 0 }"
                  >
                    {{
                      item.index === 0
                        ? t('mh.vpn.transit.primaryBadge', { index: 1 })
                        : t('mh.vpn.transit.backupBadge', { index: item.index + 1 })
                    }}
                  </span>
                  <span class="text-body-2 font-weight-semibold">{{ item.name }}</span>
                  <span class="text-caption mh-mono text-medium-emphasis">{{ item.pathText }}</span>
                </div>
                <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
                  <span v-if="item.regions.length" class="vpn-subtle-meta mh-mono">
                    {{ item.regions.join(', ') }}
                  </span>
                  <span v-else class="vpn-subtle-meta mh-mono">
                    {{ t('mh.vpn.transit.allRegions') }}
                  </span>
                  <span
                    class="vpn-subtle-tag"
                    :class="item.fallbackToAuto ? 'vpn-subtle-tag--warn' : ''"
                  >
                    {{
                      item.fallbackToAuto
                        ? t('mh.vpn.transit.autoFallbackChip')
                        : t('mh.vpn.transit.strictFailClosedChip')
                    }}
                  </span>
                </div>
              </div>
            </div>
          </section>
        </div>
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 4: RULES — SHELLCRASH / YACD-META TWO-TAB LAYOUT (RULES + RULE PROVIDERS)
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="renderedActiveTab === 'rules'">
        <div
          v-if="isDeviceMode"
          class="vpn-device-context-bar mb-4"
          data-testid="vpn-device-rules-banner"
        >
          <div class="d-flex align-center flex-wrap ga-2 min-width-0">
            <span
              class="vpn-device-dot flex-shrink-0"
              :class="selectedDeviceOnline ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
            />
            <span class="text-body-2 font-weight-medium text-truncate">
              {{ t('mh.vpn.device.rulesBanner', { name: selectedDeviceDisplayName }) }}
            </span>
          </div>
          <v-chip
            size="x-small"
            variant="tonal"
            :color="selectedDeviceConvergence.color"
            class="mh-tabular flex-shrink-0"
          >
            {{ selectedDeviceConvergence.label }}
          </v-chip>
        </div>
        <v-alert
          v-if="isDeviceMode && selectedDeviceLoadError && !isSelectedDeviceHydrated"
          type="error"
          variant="tonal"
          density="compact"
          class="mb-4"
          data-testid="vpn-device-rules-load-error"
        >
          <div class="d-flex align-center justify-space-between flex-wrap ga-2">
            <span>{{ t('mh.vpn.device.loadFailedHint') }}</span>
            <v-btn
              size="x-small"
              variant="tonal"
              color="error"
              prepend-icon="mdi-refresh"
              :loading="selectedDeviceLoading"
              data-testid="vpn-device-retry-load-btn"
              @click="retryLoadSelectedDevice"
            >
              {{ t('mh.vpn.device.retryLoad') }}
            </v-btn>
          </div>
        </v-alert>
        <div
          v-else-if="isDeviceMode && !isSelectedDeviceHydrated"
          class="d-flex align-center ga-2 text-caption text-medium-emphasis mb-3"
          data-testid="vpn-device-rules-hydrating"
        >
          <v-progress-circular
            indeterminate
            :size="14"
            :width="2"
            color="primary"
          />
          <span>{{ t('mh.vpn.device.loadingState') }}</span>
        </div>
        <section class="vpn-surface vpn-surface--table" data-testid="vpn-rules-surface">
          <!-- Yacd-meta Sub-Tab Header: Rules | Rule Providers -->
          <div class="vpn-rules-subhead">
            <v-btn-toggle
              v-model="rulesSubTab"
              mandatory
              density="compact"
              variant="outlined"
              divided
              class="mh-segmented"
              data-testid="vpn-rules-subtabs"
            >
              <v-btn value="rules" size="small" data-testid="vpn-rules-subtab-rules">
                {{ t('mh.vpn.rules.tabRules') }}
                <span class="vpn-subtab-count mh-tabular">{{ totalRuleCount }}</span>
              </v-btn>
              <v-btn value="providers" size="small" data-testid="vpn-rules-subtab-providers">
                {{ t('mh.vpn.rules.tabProviders') }}
                <span class="vpn-subtab-count mh-tabular">{{ ruleProviders.length }}</span>
              </v-btn>
            </v-btn-toggle>

            <div class="d-flex align-center flex-wrap ga-2">
              <v-btn
                v-if="rulesSubTab === 'rules'"
                size="small"
                :variant="showAddRuleForm ? 'tonal' : 'outlined'"
                color="primary"
                :prepend-icon="showAddRuleForm ? 'mdi-close' : 'mdi-plus'"
                :disabled="!canEditSelectedDevice"
                data-testid="vpn-rules-add-toggle-btn"
                @click="showAddRuleForm = !showAddRuleForm"
              >
                {{ t('mh.vpn.rules.add') }}
              </v-btn>
              <v-btn
                v-else
                size="small"
                variant="tonal"
                color="primary"
                prepend-icon="mdi-refresh"
                :loading="updatingAllProviders"
                :disabled="!ruleProviders.length"
                data-testid="vpn-rule-providers-update-all-btn"
                @click="updateAllRuleProviders"
              >
                {{ t('mh.vpn.rules.providersUpdateAll') }}
              </v-btn>
            </div>
          </div>

          <DesktopPageLoadingShell
            v-if="isRulesSubTabSwitching"
            compact
            :loading-label="rulesSubTabLoadingLabel"
            test-id="vpn-rules-subtab-loading"
          />

          <!-- SUB-TAB 1: RULES -->
          <template v-else-if="renderedRulesSubTab === 'rules'">
            <div class="vpn-rules-controls">
              <!-- Side-by-Side Search + Instant Domain/IP Tester -->
              <div class="vpn-rules-toolbar">
                <v-text-field
                  v-model="ruleSearch"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  prepend-inner-icon="mdi-magnify"
                  :placeholder="t('mh.vpn.rules.searchPlaceholder')"
                  data-testid="vpn-rules-search-input"
                />
                <v-text-field
                  v-model="ruleTestInput"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  maxlength="512"
                  prepend-inner-icon="mdi-flask-outline"
                  :placeholder="t('mh.vpn.rules.testPlaceholder')"
                  class="mh-mono"
                  data-testid="vpn-rule-tester-input"
                />
              </div>

              <!-- Instant Rule Match Result Banner -->
              <div
                v-if="ruleTestResult"
                class="vpn-rule-test-result"
                :class="{ 'vpn-rule-test-result--warn': ruleTestResult.status === 'unsupported' }"
                data-testid="vpn-rule-tester-result"
              >
                <div v-if="ruleTestResult.status === 'unsupported'" class="d-flex align-center flex-wrap ga-2">
                  <v-icon size="16" color="warning">mdi-help-circle-outline</v-icon>
                  <span class="text-caption font-weight-semibold mh-mono">{{ ruleTestResult.query }}</span>
                  <v-icon size="14" class="text-medium-emphasis">mdi-arrow-right</v-icon>
                  <span class="vpn-rule-target-pill vpn-rule-target-pill--warn">
                    {{
                      ruleTestResult.reason === 'server_side_geoip'
                        ? t('mh.vpn.rules.testServerSideGeoip')
                        : t('mh.vpn.rules.testServerSideGeosite')
                    }}
                  </span>
                  <span v-if="ruleTestResult.rule" class="text-caption mh-mono text-medium-emphasis">
                    {{ ruleTestResult.rule.type }},{{ ruleTestResult.rule.payload }} → {{ ruleTestResult.rule.target }}
                  </span>
                  <span
                    v-if="ruleTestResult.fallbackTarget"
                    class="text-caption text-medium-emphasis"
                  >
                    {{ t('mh.vpn.rules.testFallbackHint', { target: ruleTestResult.fallbackTarget }) }}
                  </span>
                </div>
                <div v-else class="d-flex align-center flex-wrap ga-2">
                  <v-icon size="16" color="primary">mdi-target</v-icon>
                  <span class="text-caption font-weight-semibold mh-mono">{{ ruleTestResult.query }}</span>
                  <v-icon size="14" class="text-medium-emphasis">mdi-arrow-right</v-icon>
                  <span class="vpn-rule-target-pill" :class="ruleTargetClass(ruleTestResult.target)">
                    {{ ruleTestResult.target }}
                  </span>
                  <span v-if="ruleTestResult.rule" class="text-caption mh-mono text-medium-emphasis">
                    {{ ruleTestResult.rule.source === 'custom' ? t('mh.vpn.rules.sourceCustom') : t('mh.vpn.rules.sourceTemplate') }}
                    · {{ ruleTestResult.rule.type }},{{ ruleTestResult.rule.payload }}
                  </span>
                  <span v-else-if="ruleTestReasonLabel" class="text-caption text-medium-emphasis">
                    {{ ruleTestReasonLabel }}
                  </span>
                </div>
              </div>

              <!-- Collapsible Inline + Add Rule Composer -->
              <div
                v-if="showAddRuleForm"
                class="vpn-rule-add-drawer"
                data-testid="vpn-rules-add-form"
              >
                <div class="vpn-rule-add-grid">
                  <v-select
                    v-model="newCustomRuleType"
                    :items="CUSTOM_RULE_TYPE_ITEMS"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="t('mh.vpn.rules.colType')"
                    class="mh-mono"
                    data-testid="vpn-custom-rule-type-select"
                  />
                  <v-text-field
                    v-model="newCustomRule"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :disabled="newCustomRuleType === 'MATCH' || !canEditSelectedDevice"
                    :placeholder="newCustomRuleType === 'MATCH' ? '*' : t('mh.vpn.rules.addPayloadPlaceholder')"
                    class="mh-mono"
                    data-testid="vpn-custom-rule-input"
                    @update:model-value="customRuleError = null"
                    @keyup.enter="addCustomRule"
                  />
                  <v-combobox
                    v-model="newCustomRulePolicy"
                    :items="customRulePolicyOptions"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :disabled="!canEditSelectedDevice"
                    :label="t('mh.vpn.rules.colPolicy')"
                    data-testid="vpn-custom-rule-policy-select"
                  />
                  <v-btn
                    color="primary"
                    variant="tonal"
                    height="40"
                    prepend-icon="mdi-plus"
                    :disabled="!canSubmitCustomRule || !canEditSelectedDevice"
                    data-testid="vpn-custom-rule-submit-btn"
                    @click="addCustomRule"
                  >
                    {{ t('mh.vpn.rules.add') }}
                  </v-btn>
                </div>
                <div v-if="customRuleError" class="text-caption text-error mt-1" data-testid="vpn-custom-rule-error">
                  {{ customRuleError }}
                </div>
              </div>
            </div>

            <!-- Dense Scannable Yacd-meta Rules Table -->
            <v-table
              v-if="visibleRuleRows.length"
              density="compact"
              class="vpn-clean-table vpn-rules-dense-table"
              data-testid="vpn-rules-table"
            >
              <thead>
                <tr>
                  <th style="width: 56px" class="text-right">#</th>
                  <th style="width: 156px">{{ t('mh.vpn.rules.colType') }}</th>
                  <th>{{ t('mh.vpn.rules.colPayload') }}</th>
                  <th style="width: 1%">{{ t('mh.vpn.rules.colPolicy') }}</th>
                  <th style="width: 44px" />
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="(row, idx) in visibleRuleRows"
                  :key="`${row.source}:${idx}:${row.raw}`"
                  data-testid="vpn-rule-row"
                >
                  <td class="text-right mh-mono mh-tabular text-caption text-medium-emphasis">
                    {{ idx + 1 }}
                  </td>
                  <td class="text-no-wrap">
                    <span class="vpn-rule-type-badge mh-mono" :class="ruleTypeBadgeClass(row.type)">
                      {{ row.type }}
                    </span>
                  </td>
                  <td class="mh-mono text-caption vpn-rule-payload">
                    <div class="d-flex align-center flex-wrap ga-2">
                      <span class="text-high-emphasis">{{ row.payload }}</span>
                      <span v-if="row.noResolve" class="vpn-rule-flag-tag mh-mono">no-resolve</span>
                      <span
                        v-if="row.source === 'custom'"
                        class="vpn-subtle-tag vpn-subtle-tag--primary"
                        data-testid="vpn-rule-custom-badge"
                      >
                        {{ t('mh.vpn.rules.sourceCustom') }}
                      </span>
                    </div>
                  </td>
                  <td class="text-no-wrap">
                    <span class="vpn-rule-target-pill" :class="ruleTargetClass(row.target)">
                      {{ row.target }}
                    </span>
                  </td>
                  <td class="text-right">
                    <v-btn
                      v-if="row.source === 'custom'"
                      icon="mdi-delete-outline"
                      size="x-small"
                      variant="text"
                      color="error"
                      :disabled="!canEditSelectedDevice"
                      :aria-label="t('mh.vpn.rules.deleteRule')"
                      data-testid="vpn-custom-rule-delete-btn"
                      @click="removeCustomRule(row.raw)"
                    />
                  </td>
                </tr>
              </tbody>
            </v-table>
            <div v-else class="text-caption text-medium-emphasis py-8 text-center">
              {{ t('mh.vpn.rules.searchEmpty') }}
            </div>

            <div
              v-if="filteredRuleRows.length > ruleDisplayLimit"
              class="vpn-table-foot"
            >
              <span class="text-caption text-medium-emphasis mh-tabular">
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
          </template>

          <!-- SUB-TAB 2: RULE PROVIDERS -->
          <div
            v-else
            class="vpn-providers-body"
            data-testid="vpn-rule-providers-panel"
          >
            <div class="vpn-providers-toolbar">
              <v-text-field
                v-model="providerSearch"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                prepend-inner-icon="mdi-magnify"
                :placeholder="t('mh.vpn.rules.providersSearchPlaceholder')"
                class="vpn-providers-search"
                data-testid="vpn-rule-providers-search"
              />
              <span class="vpn-subtle-meta mh-tabular">
                {{
                  t('mh.vpn.rules.providersSummary', {
                    shown: filteredRuleProviders.length,
                    total: ruleProviders.length,
                  })
                }}
              </span>
            </div>

            <v-alert
              v-if="providerUpdateNotice"
              type="info"
              variant="tonal"
              density="compact"
              closable
              class="mb-3"
              data-testid="vpn-rule-providers-notice"
              @click:close="providerUpdateNotice = null"
            >
              {{ providerUpdateNotice }}
            </v-alert>

            <div
              v-if="filteredRuleProviders.length"
              class="vpn-providers-grid"
              data-testid="vpn-rule-providers-grid"
            >
              <div
                v-for="provider in filteredRuleProviders"
                :key="provider.name"
                class="vpn-provider-card"
                :data-provider-name="provider.name"
                data-testid="vpn-rule-provider-card"
              >
                <div class="vpn-provider-head">
                  <span class="vpn-provider-name mh-mono text-truncate" :title="provider.name">
                    {{ provider.name }}
                  </span>
                  <v-btn
                    icon="mdi-refresh"
                    size="x-small"
                    variant="text"
                    color="primary"
                    :loading="updatingProviders[provider.name] === true"
                    :disabled="updatingAllProviders"
                    :title="t('mh.vpn.rules.providersUpdateOne')"
                    :aria-label="`${t('mh.vpn.rules.providersUpdateOne')} ${provider.name}`"
                    :data-testid="`vpn-rule-provider-update-${provider.name}`"
                    @click="updateRuleProvider(provider.name)"
                  />
                </div>

                <div class="vpn-provider-badges">
                  <span class="vpn-provider-badge mh-mono" :class="providerBehaviorClass(provider.behavior)">
                    {{ provider.behavior }}
                  </span>
                  <span class="vpn-provider-badge vpn-provider-badge--vehicle mh-mono">
                    {{ provider.vehicle_type }}
                  </span>
                  <span v-if="provider.format" class="vpn-provider-badge vpn-provider-badge--format mh-mono">
                    {{ provider.format }}
                  </span>
                </div>

                <div class="vpn-provider-foot mh-tabular">
                  <span class="vpn-provider-count">
                    {{
                      provider.rule_count !== null
                        ? t('mh.vpn.rules.providerRuleCount', { count: provider.rule_count })
                        : t('mh.vpn.rules.providerCountUnknown')
                    }}
                  </span>
                  <span class="vpn-provider-updated text-truncate" :title="provider.updated_at || undefined">
                    {{
                      provider.updated_at
                        ? formatProviderUpdatedAt(provider.updated_at)
                        : t('mh.vpn.rules.providerUpdatedUnknown')
                    }}
                  </span>
                </div>
              </div>
            </div>

            <div
              v-else
              class="vpn-providers-empty"
              data-testid="vpn-rule-providers-empty"
            >
              <v-icon size="28" class="text-medium-emphasis mb-2">mdi-database-off-outline</v-icon>
              <div class="text-body-2 font-weight-medium">
                {{
                  ruleProviders.length > 0
                    ? t('mh.vpn.rules.providersSearchEmpty')
                    : t('mh.vpn.rules.providersEmptyTitle')
                }}
              </div>
              <div class="text-caption text-medium-emphasis mt-1">
                {{
                  ruleProviders.length > 0
                    ? t('mh.vpn.rules.searchEmpty')
                    : t('mh.vpn.rules.providersEmptyHint')
                }}
              </div>
            </div>
          </div>
        </section>
      </template>

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 5: SETTINGS — APPLE MACOS SYSTEM SETTINGS GROUPED INSET LIST
      ═══════════════════════════════════════════════════════════════════════ -->
      <template v-else-if="renderedActiveTab === 'settings'">
        <!-- REMOTE DEVICE SETTINGS (When a specific device is selected) -->
        <div v-if="isDeviceMode" class="vpn-settings-layout" data-testid="vpn-device-settings-layout">
          <section class="vpn-settings-shell" data-testid="vpn-device-settings-card">
            <!-- Clear Target Device Banner -->
            <div class="vpn-device-settings-banner mb-5" data-testid="vpn-device-settings-banner">
              <div class="min-width-0">
                <div class="d-flex align-center flex-wrap ga-2">
                  <v-icon size="18" color="primary" class="flex-shrink-0">
                    {{ selectedDeviceSupportsRouterMix ? 'mdi-router-wireless' : 'mdi-server-network-outline' }}
                  </v-icon>
                  <h2 class="vpn-card-title text-truncate">
                    {{ t('mh.vpn.device.settingsBannerTitle', { name: selectedDeviceDisplayName }) }}
                  </h2>
                  <span
                    class="mh-presence vpn-live-pill"
                    :class="selectedDeviceOnline ? 'mh-presence--online vpn-live-pill--online' : 'mh-presence--offline'"
                  >
                    <span class="mh-presence__dot" />
                    {{ selectedDeviceOnline ? t('mh.vpn.device.online') : t('mh.vpn.device.offline') }}
                  </span>
                  <v-chip
                    size="x-small"
                    variant="tonal"
                    :color="selectedDeviceConvergence.color"
                    class="mh-tabular"
                  >
                    {{ selectedDeviceConvergence.label }}
                  </v-chip>
                </div>
                <p class="vpn-card-hint mb-0 mt-1">
                  {{ t('mh.vpn.device.settingsBannerSub') }}
                </p>
              </div>
              <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
                <v-btn
                  size="small"
                  variant="outlined"
                  prepend-icon="mdi-account-circle-outline"
                  data-testid="vpn-device-settings-back-default-btn"
                  @click="onSelectTargetDevice('')"
                >
                  {{ t('mh.vpn.device.backToAccountDefault') }}
                </v-btn>
                <v-btn
                  color="primary"
                  size="small"
                  prepend-icon="mdi-send"
                  :loading="selectedDeviceSaving"
                  :disabled="!isSelectedDeviceHydrated"
                  data-testid="vpn-device-settings-save-btn"
                  @click="pushSelectedDeviceSettingsNow"
                >
                  {{ t('mh.vpn.device.pushNow') }}
                </v-btn>
              </div>
            </div>

            <v-alert
              v-if="selectedDeviceError"
              type="error"
              variant="tonal"
              density="compact"
              class="mb-4"
              data-testid="vpn-device-settings-error"
            >
              {{ selectedDeviceError }}
            </v-alert>

            <v-alert
              v-if="selectedDeviceLoadError && !isSelectedDeviceHydrated"
              type="error"
              variant="tonal"
              density="compact"
              class="mb-4"
              data-testid="vpn-device-settings-load-error"
            >
              <div class="d-flex align-center justify-space-between flex-wrap ga-2">
                <span>{{ t('mh.vpn.device.loadFailedHint') }}</span>
                <v-btn
                  size="x-small"
                  variant="tonal"
                  color="error"
                  prepend-icon="mdi-refresh"
                  :loading="selectedDeviceLoading"
                  data-testid="vpn-device-retry-load-btn"
                  @click="retryLoadSelectedDevice"
                >
                  {{ t('mh.vpn.device.retryLoad') }}
                </v-btn>
              </div>
            </v-alert>

            <div
              v-else-if="!isSelectedDeviceHydrated"
              class="d-flex align-center ga-2 text-caption text-medium-emphasis py-3"
              data-testid="vpn-device-settings-hydrating"
            >
              <v-progress-circular
                indeterminate
                :size="14"
                :width="2"
                color="primary"
              />
              <span>{{ t('mh.vpn.device.loadingState') }}</span>
            </div>

            <template v-if="selectedDeviceDraft">
              <!-- Group 1: Routing & Protection -->
              <div class="vpn-settings-group-block">
                <h3 class="vpn-settings-group-label">
                  {{ t('mh.vpn.device.settingsRoutingGroup') }}
                </h3>
                <div class="vpn-settings-group">
                  <!-- CN Direct Bypass -->
                  <div class="vpn-setting-row">
                    <div class="vpn-setting-copy">
                      <div class="vpn-setting-title">{{ t('mh.vpn.controls.cnBypass') }}</div>
                      <div class="vpn-setting-desc">{{ t('mh.vpn.settings.cnBypassDesc') }}</div>
                    </div>
                    <v-switch
                      :model-value="selectedDeviceDraft.cn_bypass"
                      color="primary"
                      density="compact"
                      hide-details
                      :disabled="!isSelectedDeviceHydrated"
                      class="flex-shrink-0"
                      :aria-label="t('mh.vpn.controls.cnBypass')"
                      data-testid="vpn-device-setting-cn-bypass"
                      @update:model-value="(val) => onSelectedDeviceSettingChange({ cn_bypass: Boolean(val) })"
                    />
                  </div>

                  <!-- AdBlock -->
                  <div class="vpn-setting-row">
                    <div class="vpn-setting-copy">
                      <div class="vpn-setting-title">{{ t('mh.vpn.controls.adblock') }}</div>
                      <div class="vpn-setting-desc">{{ t('mh.vpn.settings.adblockDesc') }}</div>
                    </div>
                    <v-switch
                      :model-value="selectedDeviceDraft.adblock_enabled"
                      color="primary"
                      density="compact"
                      hide-details
                      :disabled="!isSelectedDeviceHydrated"
                      class="flex-shrink-0"
                      :aria-label="t('mh.vpn.controls.adblock')"
                      data-testid="vpn-device-setting-adblock"
                      @update:model-value="(val) => onSelectedDeviceSettingChange({ adblock_enabled: Boolean(val) })"
                    />
                  </div>
                </div>
              </div>

              <!-- Group 2: Network & Gateway -->
              <div class="vpn-settings-group-block mt-5">
                <h3 class="vpn-settings-group-label">
                  {{ t('mh.vpn.device.settingsNetworkGroup') }}
                </h3>
                <div class="vpn-settings-group">
                  <!-- Allow LAN Proxy -->
                  <div class="vpn-setting-row">
                    <div class="vpn-setting-copy">
                      <div class="vpn-setting-title">{{ t('mh.vpn.gateway.allowLanProxy') }}</div>
                      <div class="vpn-setting-desc">{{ t('mh.vpn.device.allowLanProxyDesc') }}</div>
                    </div>
                    <v-switch
                      :model-value="selectedDeviceDraft.allow_lan_proxy"
                      color="primary"
                      density="compact"
                      hide-details
                      :disabled="!isSelectedDeviceHydrated"
                      class="flex-shrink-0"
                      :aria-label="t('mh.vpn.gateway.allowLanProxy')"
                      data-testid="vpn-device-setting-allow-lan-proxy"
                      @update:model-value="(val) => onSelectedDeviceSettingChange({ allow_lan_proxy: Boolean(val) })"
                    />
                  </div>

                  <!-- DNS Port -->
                  <div class="vpn-setting-row">
                    <div class="vpn-setting-copy">
                      <div class="vpn-setting-title">{{ t('mh.vpn.gateway.dnsPort') }}</div>
                      <div class="vpn-setting-desc">{{ t('mh.vpn.device.dnsPortDesc') }}</div>
                    </div>
                    <v-text-field
                      :model-value="selectedDeviceDraft.dns_port"
                      type="number"
                      min="1"
                      max="65535"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :disabled="!isSelectedDeviceHydrated"
                      class="vpn-setting-select mh-mono"
                      :aria-label="t('mh.vpn.gateway.dnsPort')"
                      data-testid="vpn-device-setting-dns-port"
                      @update:model-value="onSelectedDeviceDnsPortInput"
                      @blur="onSelectedDeviceDnsPortCommit"
                      @keyup.enter="onSelectedDeviceDnsPortCommit"
                    />
                  </div>

                  <!-- LAN Failure Policy (STRICTLY shown only when router_mix is active or supported) -->
                  <div
                    v-if="selectedDeviceShowLanFailPolicy"
                    class="vpn-setting-row"
                    data-testid="vpn-device-setting-lan-fail-policy-row"
                  >
                    <div class="vpn-setting-copy">
                      <div class="vpn-setting-title">{{ t('mh.vpn.gateway.lanFailPolicy') }}</div>
                      <div class="vpn-setting-desc">{{ t('mh.vpn.device.lanFailPolicyDesc') }}</div>
                    </div>
                    <v-select
                      :model-value="selectedDeviceDraft.lan_fail_policy"
                      :items="lanFailPolicyItems"
                      item-title="title"
                      item-value="value"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :disabled="!isSelectedDeviceHydrated"
                      class="vpn-setting-select"
                      :aria-label="t('mh.vpn.gateway.lanFailPolicy')"
                      data-testid="vpn-device-setting-lan-fail-policy"
                      @update:model-value="(val) => val && onSelectedDeviceSettingChange({ lan_fail_policy: String(val) as VpnLanFailPolicy })"
                    />
                  </div>
                </div>
              </div>

              <!-- Group 3: Allowed Exit Nodes (Non-disruptive per-device exit scope) -->
              <div
                class="vpn-settings-group-block mt-5"
                data-testid="vpn-device-settings-exit-scope-card"
              >
                <div class="d-flex align-center justify-space-between flex-wrap ga-2">
                  <div class="d-flex align-center flex-wrap ga-2">
                    <h3 class="vpn-settings-group-label">
                      {{ t('mh.vpn.device.exitScopeTitle') }}
                    </h3>
                    <v-chip
                      size="x-small"
                      variant="tonal"
                      :color="selectedDeviceExitScopeDraftIds.length ? 'primary' : 'default'"
                      class="mh-tabular"
                    >
                      {{ selectedDeviceExitScopeSummaryLabel }}
                    </v-chip>
                  </div>
                  <div class="d-flex align-center flex-wrap ga-2">
                    <v-btn
                      size="x-small"
                      variant="outlined"
                      prepend-icon="mdi-earth"
                      :disabled="
                        !isSelectedDeviceHydrated ||
                        selectedDeviceExitScopeSaving ||
                        (selectedDeviceSavedExitScopeIds.length === 0 && !selectedDeviceExitScopeDirty)
                      "
                      data-testid="vpn-device-settings-exit-scope-inherit-btn"
                      @click="inheritAllSelectedDeviceExits"
                    >
                      {{ t('mh.vpn.device.exitScopeInheritAll') }}
                    </v-btn>
                    <v-btn
                      size="x-small"
                      color="primary"
                      variant="flat"
                      prepend-icon="mdi-check"
                      :loading="selectedDeviceExitScopeSaving"
                      :disabled="!isSelectedDeviceHydrated || !selectedDeviceExitScopeDirty"
                      data-testid="vpn-device-settings-exit-scope-apply-btn"
                      @click="applySelectedDeviceExitScope()"
                    >
                      {{ t('mh.vpn.device.exitScopeApply') }}
                    </v-btn>
                  </div>
                </div>
                <div class="vpn-settings-group pa-4">
                  <p class="vpn-setting-desc mt-0 mb-3">
                    {{ t('mh.vpn.device.exitScopeSub') }}
                  </p>
                  <v-alert
                    v-if="selectedDeviceExitScopeError"
                    type="error"
                    variant="tonal"
                    density="compact"
                    class="mb-3"
                  >
                    {{ selectedDeviceExitScopeError }}
                  </v-alert>
                  <v-alert
                    v-else-if="selectedDeviceExitScopeNotice"
                    type="success"
                    variant="tonal"
                    density="compact"
                    class="mb-3"
                  >
                    {{ selectedDeviceExitScopeNotice }}
                  </v-alert>
                  <div
                    v-if="selectedDeviceSelectableExits.length || selectedDeviceStaleExitIds.length"
                    class="vpn-device-exit-chips"
                  >
                    <button
                      v-for="exit in selectedDeviceSelectableExits"
                      :key="exit.node_id"
                      type="button"
                      class="vpn-device-exit-chip"
                      :class="{ 'vpn-device-exit-chip--selected': isExitSelectedInDraft(exit.node_id) }"
                      :aria-pressed="isExitSelectedInDraft(exit.node_id)"
                      :disabled="!isSelectedDeviceHydrated || selectedDeviceExitScopeSaving"
                      :title="exit.display_name && exit.display_name !== exit.name ? `${exit.display_name} (${exit.name})` : exit.name"
                      :data-testid="`vpn-device-settings-exit-chip-${exit.node_id}`"
                      @click="toggleSelectedDeviceExitScope(exit.node_id)"
                    >
                      <span
                        class="vpn-device-dot"
                        :class="exit.online ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
                        aria-hidden="true"
                      />
                      <span class="vpn-device-exit-chip__name">{{ exit.display_name || exit.name }}</span>
                      <span
                        v-if="exit.region || exit.region_label"
                        class="vpn-device-exit-chip__region"
                      >
                        {{ regionLabelForCode(exit.region, exit.region_label) }}
                      </span>
                    </button>
                    <button
                      v-for="staleId in selectedDeviceStaleExitIds"
                      :key="`settings-stale-${staleId}`"
                      type="button"
                      class="vpn-device-exit-chip vpn-device-exit-chip--selected vpn-device-exit-chip--stale"
                      :aria-pressed="true"
                      :disabled="!isSelectedDeviceHydrated || selectedDeviceExitScopeSaving"
                      :title="t('mh.vpn.device.exitScopeUnavailableTip', { id: staleId })"
                      :data-testid="`vpn-device-settings-exit-stale-chip-${staleId}`"
                      @click="toggleSelectedDeviceExitScope(staleId)"
                    >
                      <span class="vpn-device-dot vpn-device-dot--offline" aria-hidden="true" />
                      <span class="vpn-device-exit-chip__name">
                        {{ t('mh.vpn.device.exitScopeUnavailable', { id: formatShortExitId(staleId) }) }}
                      </span>
                      <span class="vpn-device-exit-chip__remove" aria-hidden="true">×</span>
                    </button>
                  </div>
                  <div v-else class="text-body-2 text-medium-emphasis">
                    {{ t('mh.vpn.device.exitScopeNoExits') }}
                  </div>
                </div>
              </div>
            </template>
          </section>
        </div>

        <!-- ACCOUNT DEFAULT SETTINGS (Existing Pure Client Preferences + Router Gateways) -->
        <div v-else class="vpn-settings-layout">
          <!-- Pure Client Preferences (max-width: 820px) -->
          <section class="vpn-settings-shell" data-testid="vpn-settings-preferences-card">
            <div class="vpn-settings-section-head">
              <div>
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.profile.title') }}
                </h2>
                <p class="vpn-card-hint mb-0">
                  {{ t('mh.vpn.profile.subtitle') }}
                </p>
              </div>
              <v-btn
                color="primary"
                size="small"
                prepend-icon="mdi-content-save"
                :loading="vpnStore.savingProfile"
                data-testid="vpn-settings-save-btn"
                @click="onSaveProfileClick"
              >
                {{ t('mh.vpn.profile.saveBtn') }}
              </v-btn>
            </div>

            <!-- Group 1: Routing & Protection -->
            <div class="vpn-settings-group-block">
              <h3 class="vpn-settings-group-label">
                {{ t('mh.vpn.settings.groupRouting') }}
              </h3>
              <div class="vpn-settings-group">
                <!-- Row 1: IPv6 Policy -->
                <div class="vpn-setting-row">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.controls.ipv6Policy') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.ipv6Desc') }}</div>
                  </div>
                  <v-select
                    v-model="profileDraft.ipv6_policy"
                    :items="ipv6PolicyItems"
                    item-title="title"
                    item-value="value"
                    density="compact"
                    variant="outlined"
                    hide-details
                    class="vpn-setting-select"
                    :aria-label="t('mh.vpn.controls.ipv6Policy')"
                    @update:model-value="markDraftEdited"
                  />
                </div>

                <!-- Row 2: CN Direct Bypass -->
                <div class="vpn-setting-row">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.controls.cnBypass') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.cnBypassDesc') }}</div>
                  </div>
                  <v-switch
                    v-model="profileDraft.cn_bypass"
                    color="primary"
                    density="compact"
                    hide-details
                    class="flex-shrink-0"
                    :aria-label="t('mh.vpn.controls.cnBypass')"
                    @update:model-value="markDraftEdited"
                  />
                </div>

                <!-- Row 3: AdBlock -->
                <div class="vpn-setting-row">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.controls.adblock') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.adblockDesc') }}</div>
                  </div>
                  <v-switch
                    v-model="profileDraft.adblock_enabled"
                    color="primary"
                    density="compact"
                    hide-details
                    class="flex-shrink-0"
                    :aria-label="t('mh.vpn.controls.adblock')"
                    @update:model-value="markDraftEdited"
                  />
                </div>
              </div>
            </div>

            <!-- Group 2: Client Diagnostics & Core Defaults -->
            <div class="vpn-settings-group-block mt-5" data-testid="vpn-settings-diagnostics-card">
              <h3 class="vpn-settings-group-label">
                {{ t('mh.vpn.settings.groupDiagnostics') }}
              </h3>
              <div class="vpn-settings-group">
                <!-- Row 1: Unified Delay -->
                <div class="vpn-setting-row" data-testid="vpn-setting-unified-delay">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.settings.unifiedDelayTitle') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.unifiedDelayDesc') }}</div>
                  </div>
                  <span class="vpn-subtle-tag vpn-subtle-tag--primary flex-shrink-0">
                    {{ t('mh.vpn.settings.syncedDefaultBadge') }}
                  </span>
                </div>

                <!-- Row 2: TCP Concurrent -->
                <div class="vpn-setting-row" data-testid="vpn-setting-tcp-concurrent">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.settings.tcpConcurrentTitle') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.tcpConcurrentDesc') }}</div>
                  </div>
                  <span class="vpn-subtle-tag vpn-subtle-tag--primary flex-shrink-0">
                    {{ t('mh.vpn.settings.syncedDefaultBadge') }}
                  </span>
                </div>

                <!-- Row 3: DNS Fake-IP -->
                <div class="vpn-setting-row" data-testid="vpn-setting-dns-fakeip">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.settings.dnsFakeIpTitle') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.dnsFakeIpDesc') }}</div>
                  </div>
                  <span class="vpn-subtle-tag mh-mono flex-shrink-0">
                    {{ t('mh.vpn.settings.dnsFakeIpBadge') }}
                  </span>
                </div>

                <!-- Row 4: Core Engine Runtime Indicator -->
                <div class="vpn-setting-row" data-testid="vpn-setting-core-runtime">
                  <div class="vpn-setting-copy">
                    <div class="vpn-setting-title">{{ t('mh.vpn.settings.coreRuntimeTitle') }}</div>
                    <div class="vpn-setting-desc">{{ t('mh.vpn.settings.coreRuntimeDesc') }}</div>
                  </div>
                  <div class="d-flex align-center flex-wrap justify-end ga-2 flex-shrink-0">
                    <span
                      class="mh-presence mh-mono vpn-runtime-engine"
                      :class="vpnStore.coreInfo.installed ? 'mh-presence--online' : 'mh-presence--stale'"
                    >
                      <span class="mh-presence__dot" />
                      <span class="text-high-emphasis">{{ coreEngineBadgeLabel }}</span>
                    </span>
                    <span v-if="showTlsFallbackBadge" class="vpn-tls-pill">
                      <v-icon size="12">mdi-shield-sync-outline</v-icon>
                      <span>{{ t('mh.vpn.home.tlsFallbackBadge') }}</span>
                    </span>
                  </div>
                </div>
              </div>
            </div>
          </section>

          <!-- Router Gateways (Rendered ONLY when user actually has manageable gateways) -->
          <section
            v-if="vpnStore.manageableGateways.length > 0"
            class="vpn-surface mt-5"
            data-testid="vpn-settings-gateways-card"
          >
            <div class="vpn-card-head">
              <div class="d-flex align-center ga-2">
                <v-icon size="18" color="primary">mdi-router-wireless</v-icon>
                <h2 class="vpn-card-title">
                  {{ t('mh.vpn.tabs.gateways') }}
                </h2>
                <span class="vpn-count-badge mh-tabular">
                  {{ vpnStore.manageableGateways.length }}
                </span>
              </div>
            </div>
            <vpn-gateway-tab :tenant-id="tenantId" />
          </section>
        </div>
      </template>

      <!-- Admin tab is strictly separated into PersonalWeb Super-Admin Console above -->

      <!-- ═══════════════════════════════════════════════════════════════════════
           TAB 2: PROXIES — UNIQUE HOME OF ROUTING TEMPLATE + CLASH CARDS
           Lazy-mounted on first visit and kept mounted via v-show so switching
           tabs never destroys & rebuilds ~50 group cards.
      ═══════════════════════════════════════════════════════════════════════ -->
      <div
        v-if="proxiesTabVisited"
        v-show="!isMainTabSwitching && renderedActiveTab === 'proxies'"
        data-testid="vpn-proxies-tab-panel"
      >
        <div
          v-if="isDeviceMode"
          class="vpn-device-context-bar mb-3"
          data-testid="vpn-device-proxies-banner"
        >
          <div class="d-flex align-center flex-wrap ga-2 min-width-0">
            <span
              class="vpn-device-dot flex-shrink-0"
              :class="selectedDeviceOnline ? 'vpn-device-dot--online' : 'vpn-device-dot--offline'"
            />
            <span class="text-body-2 font-weight-medium text-truncate">
              {{ t('mh.vpn.device.proxiesBanner', { name: selectedDeviceDisplayName }) }}
            </span>
          </div>
          <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
            <span
              class="vpn-device-mode-pill mh-mono"
              :class="selectedDeviceIsRunning ? 'vpn-device-mode-pill--on' : 'vpn-device-mode-pill--off'"
            >
              {{ selectedDeviceStatusTag }}
            </span>
            <v-chip
              v-if="selectedDeviceSavedExitScopeIds.length > 0"
              size="x-small"
              variant="tonal"
              color="primary"
              class="mh-tabular"
              data-testid="vpn-device-proxies-scope-pill"
            >
              {{ t('mh.vpn.device.exitScopeScopedPill', { count: selectedDeviceSavedExitScopeIds.length }) }}
            </v-chip>
            <v-chip
              size="x-small"
              variant="tonal"
              :color="selectedDeviceConvergence.color"
              class="mh-tabular"
              data-testid="vpn-device-proxies-convergence-pill"
            >
              {{ selectedDeviceConvergence.label }}
            </v-chip>
          </div>
        </div>

        <v-alert
          v-if="isDeviceMode && selectedDeviceLoadError && !isSelectedDeviceHydrated"
          type="error"
          variant="tonal"
          density="compact"
          class="mb-3"
          data-testid="vpn-device-proxies-load-error"
        >
          <div class="d-flex align-center justify-space-between flex-wrap ga-2">
            <span>{{ t('mh.vpn.device.loadFailedHint') }}</span>
            <v-btn
              size="x-small"
              variant="tonal"
              color="error"
              prepend-icon="mdi-refresh"
              :loading="selectedDeviceLoading"
              data-testid="vpn-device-retry-load-btn"
              @click="retryLoadSelectedDevice"
            >
              {{ t('mh.vpn.device.retryLoad') }}
            </v-btn>
          </div>
        </v-alert>
        <div
          v-else-if="isDeviceMode && !isSelectedDeviceHydrated"
          class="d-flex align-center ga-2 text-caption text-medium-emphasis mb-3"
          data-testid="vpn-device-proxies-hydrating"
        >
          <v-progress-circular
            indeterminate
            :size="14"
            :width="2"
            color="primary"
          />
          <span>{{ t('mh.vpn.device.loadingState') }}</span>
        </div>

        <div
          :class="{ 'vpn-device-controls-disabled': isDeviceMode && !isSelectedDeviceHydrated }"
          :aria-disabled="isDeviceMode && !isSelectedDeviceHydrated ? 'true' : undefined"
          data-testid="vpn-device-proxies-guard"
        >
          <vpn-template-groups-card
            :key="tenantId"
            :topology="effectiveDeviceProxiesTopology"
            :preset="normalizedPreset"
            :template-payload="activeTemplatePayload"
            :templates="vpnStore.templates"
            :template-sha="activeTemplateShaShort"
            :show-sync="true"
            :show-probe="true"
            :probing="probingAll"
            :probe-disabled="!canTestAllProxies"
            :probe-hint="testAllDisabledReason"
            :group-selections="activeGroupSelections"
            :latencies-by-name="latenciesByOptionName"
            :testing-nodes="testingNodeMap"
            :sorting-frozen="sortingFrozen"
            :loading-template="vpnStore.loadingTemplate"
            @update:preset="onTemplatePresetChange"
            @update:group-selections="onGroupSelectionsChange"
            @sync-template="syncActiveTemplate"
            @probe="testAllProxies()"
            @probe-group="testAllProxies"
            @probe-node="testSingleProxy"
          />
        </div>
      </div>
    </template>
    </template>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, shallowRef, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  BUILTIN_NONE_TEMPLATE,
  DEFAULT_PROXY_PROBE_TIMEOUT_MS,
  DEFAULT_TEMPLATE_PRESET,
  GROUP_NODE_SELECT,
  IMPLAUSIBLE_DELAY_MS,
  NONE_TEMPLATE_PRESET,
  buildVisibleTemplateGroups,
  evaluateVpnRuleMatch,
  extractVpnRuleProviders,
  formatActivePathSummary,
  formatMultiplierBadge,
  formatProtocolLabel,
  formatRttMs,
  formatThroughputBps,
  formatTrafficBytes,
  isPresetProxyName,
  normalizeClientRegions,
  normalizeTemplatePreset,
  parseVpnRuleLine,
  proxyDelayTier,
  regionLabelForCode,
  sortTransitChains,
  validateVpnCustomRuleLine,
  vpnApi,
  type CustomRuleValidationErrorCode,
  type ParsedVpnRuleRow,
  type PutVpnGatewayConfigRequest,
  type PutVpnProfileRequest,
  type ResolvedTemplateGroup,
  type VpnCaps,
  type VpnGatewayMode,
  type VpnGatewayProbeAnswer,
  type VpnGatewayProbeItem,
  type VpnGatewayStatusResponse,
  type VpnLanFailPolicy,
  type VpnManageableGatewaySummary,
  type VpnRouteMode,
  type VpnRuleProviderDisplay,
  type VpnRuleProviderEntry,
  type VpnTemplatePayload,
  type VpnTemplateSummary,
  type VpnTopologyNode,
  type VpnTopologyPayload,
  type VpnUserProfileWire,
} from '@/api/vpn'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useVpnStore, type VpnDisplayedActivePath } from '@/stores/vpn'
import { isSuperAdminBuildEnabled } from '@/platform'
import { pairing } from '@/composables/useBrowserPairing'
import { useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import VpnTemplateGroupsCard from '@/views/vpn/VpnTemplateGroupsCard.vue'
import VpnGatewayTab from '@/views/vpn/VpnGatewayTab.vue'
import VpnAdminNodesTab from '@/views/vpn/VpnAdminNodesTab.vue'

defineOptions({ name: 'VpnView' })
import VpnAdminTransitTab from '@/views/vpn/VpnAdminTransitTab.vue'
import VpnAdminMatrixTab from '@/views/vpn/VpnAdminMatrixTab.vue'
import VpnSubscriptionsCard from '@/views/vpn/VpnSubscriptionsCard.vue'
import VpnDevicePanelsTab from '@/views/vpn/VpnDevicePanelsTab.vue'

type VpnMainTab = 'home' | 'proxies' | 'connections' | 'rules' | 'settings'
type VpnSuperAdminTab = 'matrix' | 'subscriptions' | 'policies' | 'devices'
type VpnAdminSubTab = 'nodes' | 'transit' | 'grants' | 'matrix' | 'templates' | 'subscriptions' | 'groups' | 'devices' | 'gateways'
type VpnRulesSubTab = 'rules' | 'providers'

const CUSTOM_RULE_TYPE_ITEMS = [
  'DOMAIN-SUFFIX',
  'DOMAIN',
  'DOMAIN-KEYWORD',
  'DOMAIN-GLOB',
  'DOMAIN-REGEX',
  'IP-CIDR',
  'IP-CIDR6',
  'GEOSITE',
  'GEOIP',
  'MATCH',
] as const

type CustomRuleTypeOption = (typeof CUSTOM_RULE_TYPE_ITEMS)[number]

const { t, te, locale } = useI18n()

function trOr(key: string, en: string, zh: string, params?: Record<string, unknown>): string {
  if (key && te(key)) return params ? t(key, params) : t(key)
  const raw = String(locale.value || '').toLowerCase().startsWith('zh') ? zh : en
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => (params[k] != null ? String(params[k]) : ''))
}
const route = useRoute()
const router = useRouter()
const authStore = useAuthStore()
const tenantStore = useTenantStore()
const vpnStore = useVpnStore()

const isSuperAdminConsole = computed(
  () => isSuperAdminBuildEnabled() && authStore.isSuperAdminWorkspace,
)
const superAdminTab = ref<VpnSuperAdminTab>('matrix')
const saMatrixSub = ref<'matrix' | 'nodes'>('matrix')
const saPoliciesSub = ref<'groups' | 'templates' | 'transit'>('groups')
const focusUserIdFromRoute = computed(() => {
  const raw = route.query?.user
  const first = Array.isArray(raw) ? raw[0] : raw
  return typeof first === 'string' && first.trim() ? first.trim() : null
})

function applyAdminQueryToSuperAdminTabs(raw: unknown) {
  const first = Array.isArray(raw) ? raw[0] : raw
  const val = String(first ?? '').trim().toLowerCase()
  if (!val) return
  if (val === 'nodes') {
    superAdminTab.value = 'matrix'
    saMatrixSub.value = 'nodes'
  } else if (val === 'matrix') {
    superAdminTab.value = 'matrix'
    saMatrixSub.value = 'matrix'
  } else if (val === 'subscriptions' || val === 'grants') {
    superAdminTab.value = 'subscriptions'
  } else if (val === 'groups') {
    superAdminTab.value = 'policies'
    saPoliciesSub.value = 'groups'
  } else if (val === 'templates') {
    superAdminTab.value = 'policies'
    saPoliciesSub.value = 'templates'
  } else if (val === 'transit') {
    superAdminTab.value = 'policies'
    saPoliciesSub.value = 'transit'
  } else if (val === 'devices' || val === 'gateways') {
    superAdminTab.value = 'devices'
  }
}

applyAdminQueryToSuperAdminTabs(route.query?.admin)

const { renderedTab: renderedSuperAdminTab, isSwitching: isSuperAdminTabSwitching } = useDeferredTab(
  superAdminTab,
  { trackWarm: false },
)
const { renderedTab: renderedSaMatrixSub, isSwitching: isSaMatrixSubSwitching } = useDeferredTab(
  saMatrixSub,
  { trackWarm: false },
)
const { renderedTab: renderedSaPoliciesSub, isSwitching: isSaPoliciesSubSwitching } = useDeferredTab(
  saPoliciesSub,
  { trackWarm: false },
)
const formatLoadingTabLabel = (label: string) =>
  String(locale.value || '').toLowerCase().startsWith('zh') ? `正在加载${label}…` : `Loading ${label}…`
const superAdminTabLoadingLabel = computed(() => {
  if (superAdminTab.value === 'subscriptions') {
    return formatLoadingTabLabel(t('mh.vpn.superAdmin.tabs.subscriptions'))
  }
  if (superAdminTab.value === 'policies') {
    return formatLoadingTabLabel(t('mh.vpn.superAdmin.tabs.policies'))
  }
  if (superAdminTab.value === 'devices') {
    return formatLoadingTabLabel(t('mh.vpn.superAdmin.tabs.devicePanels'))
  }
  return formatLoadingTabLabel(t('mh.vpn.superAdmin.tabs.matrixNodes'))
})
const saMatrixSubLoadingLabel = computed(() =>
  formatLoadingTabLabel(
    saMatrixSub.value === 'nodes'
      ? t('mh.vpn.tabs.adminNodes')
      : t('mh.vpn.superAdmin.sub.matrixLines'),
  ),
)
const saPoliciesSubLoadingLabel = computed(() => {
  if (saPoliciesSub.value === 'templates') {
    return formatLoadingTabLabel(t('mh.vpn.tabs.adminTemplates'))
  }
  if (saPoliciesSub.value === 'transit') {
    return formatLoadingTabLabel(t('mh.vpn.tabs.adminTransit'))
  }
  return formatLoadingTabLabel(t('mh.vpn.superAdmin.sub.groups'))
})

const tenantId = computed(
  () => (route.params.tenantId as string | undefined) || tenantStore.current?.id || '',
)

// ── Unified Target Device Switcher (Account Default vs Remote Device Control) ─
const DEFAULT_HEADLESS_PROXY_PORT = 7890
const DEVICE_POLL_INTERVAL_MS = 5000
const DEVICE_POLL_BACKOFF_INITIAL_MS = 10_000
const DEVICE_POLL_BACKOFF_MAX_MS = 30_000

interface DeviceControlDraft {
  agent_id: string
  enabled: boolean
  gateway_mode: VpnGatewayMode
  route_mode: VpnRouteMode
  template_preset: string
  group_selections: Record<string, string>
  custom_rules: string[]
  lan_fail_policy: VpnLanFailPolicy
  cn_bypass: boolean
  ipv6_redir: boolean
  adblock_enabled: boolean
  dns_port: number
  allow_lan_proxy: boolean
  entitlement_user_id: string
  desired_rev: number
  editSeq: number
}

type DeviceScalarPatch = Partial<
  Pick<
    DeviceControlDraft,
    | 'enabled'
    | 'gateway_mode'
    | 'route_mode'
    | 'template_preset'
    | 'lan_fail_policy'
    | 'cn_bypass'
    | 'ipv6_redir'
    | 'adblock_enabled'
    | 'dns_port'
    | 'allow_lan_proxy'
    | 'entitlement_user_id'
  >
>

interface DeviceConfigPatch extends DeviceScalarPatch {
  group_selections?: Record<string, string | undefined>
  custom_rules?: string[]
  custom_rules_ops?: Array<{ op: 'add' | 'remove'; rule: string }>
}

function mergeDevicePatch(base: DeviceConfigPatch, incoming: DeviceConfigPatch): DeviceConfigPatch {
  const merged: DeviceConfigPatch = {
    ...base,
    ...incoming,
  }
  if (base.group_selections || incoming.group_selections) {
    merged.group_selections = {
      ...(base.group_selections ?? {}),
      ...(incoming.group_selections ?? {}),
    }
  }
  if (incoming.custom_rules !== undefined) {
    merged.custom_rules = [...incoming.custom_rules]
    delete merged.custom_rules_ops
  } else if (base.custom_rules_ops || incoming.custom_rules_ops) {
    merged.custom_rules_ops = [
      ...(base.custom_rules_ops ?? []),
      ...(incoming.custom_rules_ops ?? []),
    ]
  }
  return merged
}

function applyDevicePatch(base: DeviceControlDraft, patch: DeviceConfigPatch): DeviceControlDraft {
  const next: DeviceControlDraft = {
    ...base,
    group_selections: { ...base.group_selections },
    custom_rules: [...base.custom_rules],
  }
  if (patch.enabled !== undefined) next.enabled = patch.enabled
  if (patch.gateway_mode !== undefined) next.gateway_mode = patch.gateway_mode
  if (patch.route_mode !== undefined) next.route_mode = patch.route_mode
  if (patch.template_preset !== undefined) {
    next.template_preset = normalizeTemplatePreset(patch.template_preset)
  }
  if (patch.lan_fail_policy !== undefined) next.lan_fail_policy = patch.lan_fail_policy
  if (patch.cn_bypass !== undefined) next.cn_bypass = patch.cn_bypass
  if (patch.ipv6_redir !== undefined) next.ipv6_redir = patch.ipv6_redir
  if (patch.adblock_enabled !== undefined) next.adblock_enabled = patch.adblock_enabled
  if (patch.dns_port !== undefined) {
    next.dns_port = Math.max(1, Math.min(65535, Math.round(Number(patch.dns_port) || 5353)))
  }
  if (patch.allow_lan_proxy !== undefined) next.allow_lan_proxy = patch.allow_lan_proxy
  if (patch.entitlement_user_id !== undefined) next.entitlement_user_id = patch.entitlement_user_id

  if (patch.group_selections) {
    for (const [k, v] of Object.entries(patch.group_selections)) {
      if (v === undefined) {
        delete next.group_selections[k]
      } else {
        next.group_selections[k] = v
      }
    }
  }
  if (patch.custom_rules !== undefined) {
    next.custom_rules = [...patch.custom_rules]
  } else if (patch.custom_rules_ops) {
    let rules = [...next.custom_rules]
    for (const item of patch.custom_rules_ops) {
      if (item.op === 'add') {
        if (!rules.includes(item.rule)) {
          rules = [item.rule, ...rules]
        }
      } else if (item.op === 'remove') {
        rules = rules.filter((r) => r !== item.rule)
      }
    }
    next.custom_rules = rules
  }
  return next
}

function parseValidListenPort(raw: unknown): number | null {
  if (typeof raw === 'number') {
    return Number.isInteger(raw) && raw >= 1 && raw <= 65535 ? raw : null
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (/^\d+$/.test(trimmed)) {
      const n = Number(trimmed)
      return Number.isSafeInteger(n) && n >= 1 && n <= 65535 ? n : null
    }
    const match = /:(\d+)$/.exec(trimmed)
    if (match) {
      const n = Number(match[1])
      return Number.isSafeInteger(n) && n >= 1 && n <= 65535 ? n : null
    }
  }
  return null
}

function nextDevicePollDelayMs(consecutiveErrors: number): number {
  if (consecutiveErrors <= 0) return DEVICE_POLL_INTERVAL_MS
  return Math.min(
    DEVICE_POLL_BACKOFF_MAX_MS,
    DEVICE_POLL_BACKOFF_INITIAL_MS * Math.pow(2, consecutiveErrors - 1),
  )
}

function queryDeviceFromRoute(): string {
  const raw = route.query?.device
  if (Array.isArray(raw)) {
    return typeof raw[0] === 'string' ? raw[0].trim() : ''
  }
  return typeof raw === 'string' ? raw.trim() : ''
}

const VPN_MAIN_TABS: readonly VpnMainTab[] = ['home', 'proxies', 'connections', 'rules', 'settings']
const VPN_ADMIN_SUBTABS: readonly VpnAdminSubTab[] = ['nodes', 'transit', 'grants', 'matrix', 'templates', 'subscriptions', 'groups', 'devices', 'gateways']

function queryTabFromRoute(): VpnMainTab | null {
  const raw = route.query?.tab
  const first = Array.isArray(raw) ? raw[0] : raw
  const val = (first ?? '').toString().trim().toLowerCase()
  return (VPN_MAIN_TABS as readonly string[]).includes(val) ? (val as VpnMainTab) : null
}

function queryAdminSubTabFromRoute(): VpnAdminSubTab | null {
  const raw = route.query?.admin
  const first = Array.isArray(raw) ? raw[0] : raw
  const val = (first ?? '').toString().trim().toLowerCase()
  return (VPN_ADMIN_SUBTABS as readonly string[]).includes(val) ? (val as VpnAdminSubTab) : null
}

function deviceSupportsRouterMix(
  gw: VpnGatewayStatusResponse | null | undefined,
  summary: VpnManageableGatewaySummary | null | undefined,
): boolean {
  const caps = gw?.live_caps as (VpnCaps & { router_mix?: boolean }) | null | undefined
  if (caps) {
    if (caps.router_mix === true) return true
    if (caps.router_mix === false) return false
    if (caps.gateway !== true) return false
    const modes = Array.isArray(caps.gateway_modes) ? caps.gateway_modes : []
    return modes.length === 0 || modes.some((m) => m.toLowerCase() === 'router_mix')
  }
  const summaryModes = summary?.gateway_modes ?? []
  return summaryModes.some((m) => m.toLowerCase() === 'router_mix')
}

function formatDeviceStatusTag(
  enabled: boolean,
  gatewayMode: VpnGatewayMode | string | null | undefined,
): { tag: string; isActive: boolean } {
  if (!enabled || !gatewayMode || gatewayMode === 'off') {
    return { tag: t('mh.vpn.device.statusOff'), isActive: false }
  }
  if (gatewayMode === 'proxy') {
    return { tag: t('mh.vpn.device.statusOnProxy'), isActive: true }
  }
  if (gatewayMode === 'tun') {
    return { tag: t('mh.vpn.device.statusOnTun'), isActive: true }
  }
  if (gatewayMode === 'router_mix') {
    return { tag: t('mh.vpn.device.statusOnRouter'), isActive: true }
  }
  return { tag: t('mh.vpn.device.statusOnProxy'), isActive: true }
}

const selectedDeviceId = ref<string>(queryDeviceFromRoute())
const hydratedDeviceIds = reactive(new Set<string>())
const deviceLoadErrorById = reactive<Record<string, string | null>>({})
const deviceDnsPortDirty = reactive<Record<string, boolean>>({})
const deviceDraftsById = reactive<Record<string, DeviceControlDraft>>({})
const deviceExitScopeDraftsById = reactive<Record<string, string[]>>({})
const deviceExitScopeDirtyById = reactive<Record<string, boolean>>({})
const deviceExitScopeSavingById = reactive<Record<string, boolean>>({})
const deviceExitScopeErrorById = reactive<Record<string, string | null>>({})
const deviceExitScopeNoticeById = reactive<Record<string, string | null>>({})
const devicePushInFlight = reactive<Record<string, boolean>>({})
const devicePushError = ref<string | null>(null)
const deviceSavedNotice = ref<string | null>(null)
const copyProxyEnvCopied = ref(false)
let copyProxyEnvTimer: ReturnType<typeof setTimeout> | null = null
let devicePollTimer: ReturnType<typeof setTimeout> | null = null
let devicePollGeneration = 0
let devicePollConsecutiveErrors = 0
let probeGeneration = 0
const deviceSaveSeqById = new Map<string, number>()
const pendingDevicePatches = new Map<string, DeviceConfigPatch>()
const pendingDeviceSaves = new Map<string, { gen: number; tenantId: string; seq: number }>()
const deviceActiveSaveLoopById = new Map<string, { gen: number; promise: Promise<void> }>()

const isDeviceMode = computed(() => Boolean(selectedDeviceId.value))
const isSelectedDeviceHydrated = computed(() =>
  Boolean(selectedDeviceId.value && hydratedDeviceIds.has(selectedDeviceId.value)),
)
const selectedDeviceLoadError = computed(() =>
  selectedDeviceId.value ? deviceLoadErrorById[selectedDeviceId.value] ?? null : null,
)
const canEditSelectedDevice = computed(
  () => !isDeviceMode.value || isSelectedDeviceHydrated.value,
)

const selectedDeviceSummary = computed<VpnManageableGatewaySummary | null>(() =>
  selectedDeviceId.value
    ? vpnStore.manageableGateways.find((g) => g.agent_id === selectedDeviceId.value) ?? null
    : null,
)

const selectedDeviceGateway = computed<VpnGatewayStatusResponse | null>(() =>
  selectedDeviceId.value ? vpnStore.gatewaysById[selectedDeviceId.value] ?? null : null,
)

const selectedDeviceDraft = computed<DeviceControlDraft | null>(() =>
  selectedDeviceId.value ? deviceDraftsById[selectedDeviceId.value] ?? null : null,
)

function normalizeExitScopeIds(raw: unknown): string[] {
  if (!Array.isArray(raw)) return []
  const out: string[] = []
  for (const item of raw) {
    const trimmed = String(item ?? '').trim()
    if (trimmed && !out.includes(trimmed)) {
      out.push(trimmed)
    }
  }
  return out
}

function sameExitScopeSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false
  const setB = new Set(b)
  for (const id of a) {
    if (!setB.has(id)) return false
  }
  return true
}

function formatShortExitId(id: string): string {
  const s = String(id ?? '').trim()
  return s.length > 10 ? `${s.slice(0, 8)}…` : s
}

const selectedDeviceSavedExitScopeIds = computed<string[]>(() => {
  if (!isDeviceMode.value) return []
  const gwIds = selectedDeviceGateway.value?.allowed_exit_node_ids
  if (Array.isArray(gwIds)) return normalizeExitScopeIds(gwIds)
  return normalizeExitScopeIds(selectedDeviceSummary.value?.allowed_exit_node_ids)
})

const selectedDeviceGrantExitIds = computed<string[]>(() => {
  if (!isDeviceMode.value) return []
  const gwGrant = selectedDeviceGateway.value?.grant_exit_node_ids
  if (Array.isArray(gwGrant)) return normalizeExitScopeIds(gwGrant)
  return normalizeExitScopeIds(selectedDeviceSummary.value?.grant_exit_node_ids)
})

const selectedDeviceSelectableExits = computed<VpnTopologyNode[]>(() => {
  const allExits = vpnStore.exits
  const grantIds = selectedDeviceGrantExitIds.value
  if (grantIds.length === 0) return allExits
  const grantSet = new Set(grantIds)
  return allExits.filter((e) => grantSet.has(e.node_id))
})

const selectedDeviceExitScopeDraftIds = computed<string[]>(() => {
  const aid = selectedDeviceId.value
  if (!aid) return []
  if (aid in deviceExitScopeDraftsById) {
    return deviceExitScopeDraftsById[aid]
  }
  return selectedDeviceSavedExitScopeIds.value
})

const selectedDeviceStaleExitIds = computed<string[]>(() => {
  const selectableSet = new Set(selectedDeviceSelectableExits.value.map((e) => e.node_id))
  return selectedDeviceExitScopeDraftIds.value.filter((id) => !selectableSet.has(id))
})

const selectedDeviceExitScopeDirty = computed(() =>
  Boolean(selectedDeviceId.value && deviceExitScopeDirtyById[selectedDeviceId.value]),
)

const selectedDeviceExitScopeSaving = computed(() =>
  Boolean(
    selectedDeviceId.value &&
      (deviceExitScopeSavingById[selectedDeviceId.value] ||
        vpnStore.savingDeviceExitScopeId === selectedDeviceId.value),
  ),
)

const selectedDeviceExitScopeError = computed(() =>
  selectedDeviceId.value ? deviceExitScopeErrorById[selectedDeviceId.value] ?? null : null,
)

const selectedDeviceExitScopeNotice = computed(() =>
  selectedDeviceId.value ? deviceExitScopeNoticeById[selectedDeviceId.value] ?? null : null,
)

const selectedDeviceExitScopeSummaryLabel = computed(() => {
  const count = selectedDeviceExitScopeDraftIds.value.length
  return count === 0
    ? t('mh.vpn.device.exitScopeAllBadge')
    : t('mh.vpn.device.exitScopeCountBadge', { count })
})

function sameShallowNumberMap(
  a: Record<string, number | null> | undefined,
  b: Record<string, number | null>,
): boolean {
  if (!a) return false
  const keysA = Object.keys(a)
  const keysB = Object.keys(b)
  if (keysA.length !== keysB.length) return false
  for (let i = 0; i < keysA.length; i++) {
    const k = keysA[i]
    if (!Object.prototype.hasOwnProperty.call(b, k) || a[k] !== b[k]) return false
  }
  return true
}

const effectiveDeviceProxiesTopology = computed<Pick<VpnTopologyPayload, 'exits' | 'regions'> | null>(
  (prev) => {
    if (!vpnStore.topology) return null
    const allExits = vpnStore.exits
    const allRegions = vpnStore.regions
    let nextExits = allExits
    let nextRegions = allRegions

    if (isDeviceMode.value) {
      const grantIds = selectedDeviceGrantExitIds.value
      const allowedIds = selectedDeviceSavedExitScopeIds.value
      if (grantIds.length > 0 || allowedIds.length > 0) {
        const grantSet = grantIds.length > 0 ? new Set(grantIds) : null
        const allowedSet = allowedIds.length > 0 ? new Set(allowedIds) : null
        const isEffectiveExit = (nodeId: string) =>
          (!grantSet || grantSet.has(nodeId)) && (!allowedSet || allowedSet.has(nodeId))
        nextExits = allExits.filter((e) => isEffectiveExit(e.node_id))
        const onlineById = new Map(nextExits.map((e) => [e.node_id, e.online]))
        nextRegions = allRegions
          .map((r) => {
            const nextExitIds = (r.exit_node_ids ?? []).filter((id) => isEffectiveExit(id))
            const onlineCount = nextExitIds.reduce(
              (acc, id) => acc + (onlineById.get(id) ? 1 : 0),
              0,
            )
            return {
              ...r,
              exit_node_ids: nextExitIds,
              online_count: onlineCount,
            }
          })
          .filter((r) => r.exit_node_ids.length > 0)
      }
    }

    if (
      prev &&
      prev.exits === nextExits &&
      prev.regions === nextRegions
    ) {
      return prev
    }
    if (
      prev &&
      prev.exits.length === nextExits.length &&
      prev.regions.length === nextRegions.length &&
      prev.exits.every((e, i) => e === nextExits[i]) &&
      prev.regions.every(
        (r, i) =>
          r.region === nextRegions[i].region &&
          r.label === nextRegions[i].label &&
          r.online_count === nextRegions[i].online_count &&
          r.exit_node_ids.length === nextRegions[i].exit_node_ids.length &&
          r.exit_node_ids.every((id, j) => id === nextRegions[i].exit_node_ids[j]),
      )
    ) {
      return prev
    }
    return {
      exits: nextExits,
      regions: nextRegions,
    }
  },
)

const selectedDeviceDisplayName = computed(
  () =>
    selectedDeviceGateway.value?.agent_name ||
    selectedDeviceSummary.value?.name ||
    selectedDeviceId.value,
)

const selectedDeviceOnline = computed(
  () => selectedDeviceGateway.value?.online ?? selectedDeviceSummary.value?.online ?? false,
)

const selectedDeviceIsRunning = computed(() => {
  const draft = selectedDeviceDraft.value
  if (draft) return draft.enabled && draft.gateway_mode !== 'off'
  const gw = selectedDeviceGateway.value
  if (gw) return gw.enabled && gw.gateway_mode !== 'off'
  const summary = selectedDeviceSummary.value
  return Boolean(summary?.enabled && summary.gateway_mode !== 'off')
})

const selectedDeviceSupportsRouterMix = computed(() =>
  deviceSupportsRouterMix(selectedDeviceGateway.value, selectedDeviceSummary.value),
)

const selectedDeviceShowLanFailPolicy = computed(
  () =>
    selectedDeviceSupportsRouterMix.value ||
    selectedDeviceDraft.value?.gateway_mode === 'router_mix' ||
    selectedDeviceGateway.value?.gateway_mode === 'router_mix',
)

const selectedDeviceLoading = computed(() =>
  Boolean(
    selectedDeviceId.value &&
      vpnStore.loadingGatewayId === selectedDeviceId.value &&
      !isSelectedDeviceHydrated.value,
  ),
)

const selectedDeviceProxyPortInfo = computed<{ port: number; isReported: boolean }>(() => {
  const gw = selectedDeviceGateway.value as
    | (VpnGatewayStatusResponse & { listen_port?: number | null; listen_addr?: string | null })
    | null
  const fromPort = parseValidListenPort(gw?.listen_port)
  if (fromPort !== null) return { port: fromPort, isReported: true }
  const fromAddr = parseValidListenPort(gw?.listen_addr)
  if (fromAddr !== null) return { port: fromAddr, isReported: true }
  return { port: DEFAULT_HEADLESS_PROXY_PORT, isReported: false }
})

const selectedDeviceProxyEnvCmd = computed(() => {
  const p = selectedDeviceProxyPortInfo.value.port
  return `export http_proxy=http://127.0.0.1:${p} https_proxy=http://127.0.0.1:${p} all_proxy=socks5h://127.0.0.1:${p}`
})

const selectedDeviceSaving = computed(() =>
  Boolean(
    selectedDeviceId.value &&
      (vpnStore.savingGatewayId === selectedDeviceId.value ||
        devicePushInFlight[selectedDeviceId.value]),
  ),
)

const selectedDeviceError = computed(
  () => devicePushError.value || selectedDeviceGateway.value?.apply_error || null,
)

const selectedDeviceStatusTag = computed(() => {
  const draft = selectedDeviceDraft.value
  if (draft) {
    return formatDeviceStatusTag(draft.enabled, draft.gateway_mode).tag
  }
  const gw = selectedDeviceGateway.value
  if (gw) {
    return formatDeviceStatusTag(gw.enabled, gw.gateway_mode).tag
  }
  const summary = selectedDeviceSummary.value
  return formatDeviceStatusTag(Boolean(summary?.enabled), summary?.gateway_mode).tag
})

const selectedDeviceConvergence = computed<{ color: string; label: string }>(() => {
  const gw = selectedDeviceGateway.value
  const summary = selectedDeviceSummary.value
  const applyState = gw?.apply_state ?? summary?.apply_state ?? 'pending'
  const desiredRev = gw?.desired_rev ?? summary?.desired_rev ?? 0
  const appliedRev = gw?.applied_rev ?? summary?.applied_rev ?? 0

  if (applyState === 'failed') {
    return { color: 'error', label: t('mh.vpn.device.failedState') }
  }
  if (desiredRev === 0 && !selectedDeviceIsRunning.value) {
    return { color: 'default', label: t('mh.vpn.device.idleState') }
  }
  if (applyState === 'applied' && appliedRev >= desiredRev) {
    return { color: 'success', label: t('mh.vpn.device.appliedRev') }
  }
  return {
    color: 'warning',
    label: t('mh.vpn.device.syncingRev', { applied: appliedRev, desired: desiredRev }),
  }
})

const selectedDeviceGatewayModeDesc = computed(() => {
  const mode = selectedDeviceDraft.value?.gateway_mode
  if (mode === 'tun') return t('mh.vpn.device.modeTunDesc')
  if (mode === 'router_mix') return t('mh.vpn.device.modeRouterMixDesc')
  return t('mh.vpn.device.modeProxyDesc')
})

const selectedDeviceThroughputText = computed(() => {
  const gw = selectedDeviceGateway.value
  const hasRx = typeof gw?.rx_bps === 'number' && Number.isFinite(gw.rx_bps)
  const hasTx = typeof gw?.tx_bps === 'number' && Number.isFinite(gw.tx_bps)
  if (!hasRx && !hasTx) return ''
  return `↓ ${formatThroughputBps(hasRx ? Math.max(0, gw!.rx_bps!) : 0)} · ↑ ${formatThroughputBps(hasTx ? Math.max(0, gw!.tx_bps!) : 0)}`
})

const selectedDeviceCoreLabel = computed(() => {
  const gw = selectedDeviceGateway.value
  const engineRaw = (gw?.core_engine ?? '').trim()
  const verRaw = (gw?.core_version ?? '').trim()
  if (!engineRaw && !verRaw) return ''
  return t('mh.vpn.settings.coreRuntimeTitle')
})

const targetDeviceItems = computed(() => {
  const items: Array<{
    value: string
    title: string
    isAccountDefault: boolean
    online: boolean
    isActive: boolean
    statusTag: string
  }> = [
    {
      value: '',
      title: t('mh.vpn.device.accountDefault'),
      isAccountDefault: true,
      online: true,
      isActive: false,
      statusTag: '',
    },
  ]
  for (const gw of vpnStore.manageableGateways) {
    const draft = deviceDraftsById[gw.agent_id]
    const live = vpnStore.gatewaysById[gw.agent_id]
    const online = live ? live.online : gw.online
    const enabled = draft ? draft.enabled : live ? live.enabled : gw.enabled
    const mode = draft ? draft.gateway_mode : live ? live.gateway_mode : gw.gateway_mode
    const status = formatDeviceStatusTag(enabled, mode)
    items.push({
      value: gw.agent_id,
      title: live?.agent_name || gw.name,
      isAccountDefault: false,
      online,
      isActive: status.isActive,
      statusTag: status.tag,
    })
  }
  return items
})

const lanFailPolicyItems = computed(() => [
  { value: 'availability_first', title: t('mh.vpn.gateway.failPolicy.availabilityFirst') },
  { value: 'strict_vpn', title: t('mh.vpn.gateway.failPolicy.strictVpn') },
])

// Personal VPN tabs (Admin console is strictly isolated to PersonalWeb Super-Admin workspace)
const initialRouteTab = queryTabFromRoute()
const activeTab = ref<VpnMainTab>(initialRouteTab ?? 'home')
const {
  renderedTab: renderedActiveTab,
  isSwitching: isMainTabSwitching,
  resetWarm: resetMainTab,
} = useDeferredTab(activeTab, { trackWarm: false })
const mainTabLoadingLabel = computed(() => {
  if (activeTab.value === 'proxies') return formatLoadingTabLabel(t('mh.vpn.tabs.proxies'))
  if (activeTab.value === 'connections') return formatLoadingTabLabel(t('mh.vpn.tabs.connections'))
  if (activeTab.value === 'rules') return formatLoadingTabLabel(t('mh.vpn.tabs.rules'))
  if (activeTab.value === 'settings') return formatLoadingTabLabel(t('mh.vpn.tabs.settings'))
  return formatLoadingTabLabel(t('mh.vpn.tabs.home'))
})
const proxiesTabVisited = ref(false)
watch(
  renderedActiveTab,
  (tab) => {
    if (tab === 'proxies') {
      proxiesTabVisited.value = true
    }
  },
  { immediate: true, flush: 'sync' },
)
const adminSubTab = ref<VpnAdminSubTab>(queryAdminSubTabFromRoute() ?? 'matrix')
const profileSavedNotice = ref<string | null>(null)
const probingAll = ref(false)
const testingNodeMap = shallowRef<Record<string, boolean>>({})
const liveNodeLatencies = shallowRef<Record<string, number | null>>({})
const activeBatchCount = ref(0)
const sortingFrozen = computed(() => activeBatchCount.value > 0)
const memberProbeEpochs = new Map<string, number>()

// Auto-clear admin caches when leaving PersonalWeb Super-Admin workspace
watch(
  isSuperAdminConsole,
  (sa) => {
    if (!sa) {
      resetAdminTemplateDraft()
      vpnStore.clearAdminState()
    } else if (tenantId.value) {
      void loadAll(tenantId.value, tenantGeneration)
    }
  },
)

const connectionSearch = ref('')
const connectionDisplayLimit = ref(100)
watch(connectionSearch, () => {
  connectionDisplayLimit.value = 100
})
const rulesSubTab = ref<VpnRulesSubTab>('rules')
const {
  renderedTab: renderedRulesSubTab,
  isSwitching: isRulesSubTabSwitching,
  resetWarm: resetRulesSubTab,
} = useDeferredTab(rulesSubTab, { trackWarm: false })
const rulesSubTabLoadingLabel = computed(() =>
  formatLoadingTabLabel(
    rulesSubTab.value === 'providers'
      ? t('mh.vpn.rules.tabProviders')
      : t('mh.vpn.rules.tabRules'),
  ),
)
const ruleSearch = ref('')
const ruleTestInput = ref('')
const showAddRuleForm = ref(false)
const newCustomRuleType = ref<CustomRuleTypeOption>('DOMAIN-SUFFIX')
const newCustomRule = ref('')
const newCustomRulePolicy = ref<string>('DIRECT')
const customRuleError = ref<string | null>(null)
const ruleDisplayLimit = ref(120)
const providerSearch = ref('')
const liveRuleProviders = shallowRef<Record<string, VpnRuleProviderEntry>>({})
const updatingProviders = reactive<Record<string, boolean>>({})
const updatingAllProviders = ref(false)
const providerUpdateNotice = ref<string | null>(null)

const adminTemplateNotice = ref<string | null>(null)
const adminTemplateDraft = reactive({
  id: DEFAULT_TEMPLATE_PRESET,
  name: 'Smart Groups',
  description: '',
  raw_yaml: '',
})

function resetAdminTemplateDraft() {
  adminTemplateDraft.id = DEFAULT_TEMPLATE_PRESET
  adminTemplateDraft.name = t('mh.vpn.preset.xboard')
  adminTemplateDraft.description = ''
  adminTemplateDraft.raw_yaml = ''
  adminTemplateNotice.value = null
}

const sparklineGradientId = `vpn-spark-${Math.random().toString(36).slice(2, 8)}`
const throughputSamples = shallowRef<number[]>([])
let lastThroughputSource: 'topology' | 'gateways' | 'paths' | 'entries' | 'none' = 'none'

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

const normalizedPreset = computed(() =>
  normalizeTemplatePreset(
    isDeviceMode.value
      ? selectedDeviceDraft.value?.template_preset ?? selectedDeviceGateway.value?.template_preset
      : profileDraft.template_preset,
  ),
)

const activeGroupSelections = computed<Record<string, string>>(() =>
  isDeviceMode.value
    ? selectedDeviceDraft.value?.group_selections ?? {}
    : profileDraft.group_selections,
)

const activeCustomRules = computed<string[]>(() =>
  isDeviceMode.value
    ? selectedDeviceDraft.value?.custom_rules ?? []
    : profileDraft.custom_rules,
)

const activeRouteMode = computed<VpnRouteMode>(() =>
  isDeviceMode.value
    ? selectedDeviceDraft.value?.route_mode ?? 'rule'
    : profileDraft.route_mode,
)

const activeAdblockEnabled = computed<boolean>(() =>
  isDeviceMode.value
    ? selectedDeviceDraft.value?.adblock_enabled ?? false
    : profileDraft.adblock_enabled,
)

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
      name: t('mh.vpn.preset.xboard'),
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
    if (a.id === NONE_TEMPLATE_PRESET) return -1
    if (b.id === NONE_TEMPLATE_PRESET) return 1
    if (a.id === DEFAULT_TEMPLATE_PRESET) return -1
    if (b.id === DEFAULT_TEMPLATE_PRESET) return 1
    return a.id.localeCompare(b.id)
  })
})

function templateCardLabel(tpl: VpnTemplateSummary): string {
  if (tpl.id === NONE_TEMPLATE_PRESET) return t('mh.vpn.preset.none')
  if (tpl.id === DEFAULT_TEMPLATE_PRESET) return t('mh.vpn.preset.xboard')
  return tpl.name || tpl.id
}

function selectTemplateForEdit(tpl: VpnTemplateSummary) {
  // Always clear raw_yaml when selecting a template so a previous template's YAML
  // can never be accidentally published under a different template ID.
  adminTemplateDraft.id = tpl.id
  adminTemplateDraft.name = templateCardLabel(tpl)
  adminTemplateDraft.description = tpl.description || ''
  adminTemplateDraft.raw_yaml = ''
  adminTemplateNotice.value = null
}

const activeTemplateDisplayName = computed(() => {
  if (normalizedPreset.value === NONE_TEMPLATE_PRESET) return t('mh.vpn.preset.none')
  if (normalizedPreset.value === DEFAULT_TEMPLATE_PRESET) return t('mh.vpn.preset.xboard')
  const card = templateCards.value.find((c) => c.id === normalizedPreset.value)
  return card?.name || activeTemplatePayload.value.name || t('mh.vpn.preset.xboard')
})

const activeTemplateShaShort = computed(() => {
  if (normalizedPreset.value === NONE_TEMPLATE_PRESET) return ''
  const sha =
    activeTemplatePayload.value.sha256 ||
    templateCards.value.find((c) => c.id === normalizedPreset.value)?.sha256 ||
    ''
  return sha && sha !== 'builtin-none' ? sha.slice(0, 8) : ''
})

const activeTemplateRuleCount = computed(() => {
  const card = templateCards.value.find((c) => c.id === normalizedPreset.value)
  return activeTemplatePayload.value.rules.length || card?.rule_count || 0
})

const routeModeTitle = computed(() => {
  if (activeRouteMode.value === 'global') return t('mh.vpn.home.modeGlobalDesc')
  if (activeRouteMode.value === 'direct') return t('mh.vpn.home.modeDirectDesc')
  return t('mh.vpn.home.modeRuleDesc')
})

const routeModeLabel = computed(() => {
  if (activeRouteMode.value === 'global') return t('mh.vpn.routeMode.global')
  if (activeRouteMode.value === 'direct') return t('mh.vpn.routeMode.direct')
  return t('mh.vpn.routeMode.rule')
})

const resolvedHomeGroups = computed<ResolvedTemplateGroup[]>(() =>
  buildVisibleTemplateGroups(
    effectiveDeviceProxiesTopology.value,
    activeTemplatePayload.value,
    activeGroupSelections.value,
  ),
)

const homeSelectableGroups = computed<ResolvedTemplateGroup[]>(() =>
  resolvedHomeGroups.value.filter((g) => g.editable && g.options.length > 0),
)

const quickSelectedGroupName = ref<string>(GROUP_NODE_SELECT)

watch(
  homeSelectableGroups,
  (groups) => {
    if (!groups.length) return
    if (!groups.some((g) => g.name === quickSelectedGroupName.value)) {
      const main = groups.find((g) => g.name === GROUP_NODE_SELECT)
      quickSelectedGroupName.value = main ? main.name : groups[0].name
    }
  },
  { immediate: true },
)

const quickActiveGroup = computed<ResolvedTemplateGroup | null>(
  () =>
    homeSelectableGroups.value.find((g) => g.name === quickSelectedGroupName.value) ??
    homeSelectableGroups.value[0] ??
    null,
)

const quickGroupItems = computed(() =>
  homeSelectableGroups.value.map((g) => ({
    title: g.name,
    value: g.name,
  })),
)

const quickNodeItems = computed(() => {
  const group = quickActiveGroup.value
  if (!group) return []
  return group.options.map((opt) => {
    const rtt = latenciesByOptionName.value[opt] ?? latenciesByOptionName.value[opt.replace(/^📍\s*/, '').trim()]
    const suffix = typeof rtt === 'number' && Number.isFinite(rtt) && rtt > 0 ? ` (${Math.round(rtt)} ms)` : ''
    return {
      title: `${opt}${suffix}`,
      value: opt,
    }
  })
})

const quickSelectedNodeValue = computed(() => quickActiveGroup.value?.selected ?? '')

function onQuickNodeSelect(member: string) {
  const group = quickActiveGroup.value
  if (!group || !group.editable || !member) return
  if (group.selected === member && profileDraft.group_selections[group.name] === member) return
  onGroupSelectionsChange({
    ...profileDraft.group_selections,
    [group.name]: member,
  })
}

const currentMainSelection = computed(() => {
  const mainGroup = resolvedHomeGroups.value.find((g) => g.name === GROUP_NODE_SELECT)
  return mainGroup?.selected || profileDraft.group_selections[GROUP_NODE_SELECT] || '♻️ 自动选择'
})

const primaryActivePath = computed<VpnDisplayedActivePath | null>(
  () => vpnStore.activePaths[0] ?? null,
)

// ── Website Quick Check (5-Tile Reachability Probe) ──────────────────────────
type SiteCheckId = 'apple' | 'github' | 'google' | 'youtube' | 'claude'
type SiteCheckStatus = 'idle' | 'checking' | 'ok' | 'timeout' | 'error'

const SITE_CHECK_TARGETS: readonly { id: SiteCheckId; name: string; icon: string; url: string }[] = [
  { id: 'apple', name: 'Apple', icon: 'mdi-apple', url: 'https://www.apple.com/library/test/success.html' },
  { id: 'github', name: 'GitHub', icon: 'mdi-github', url: 'https://github.com/favicon.ico' },
  { id: 'google', name: 'Google', icon: 'mdi-google', url: 'https://www.google.com/generate_204' },
  { id: 'youtube', name: 'YouTube', icon: 'mdi-youtube', url: 'https://www.youtube.com/favicon.ico' },
  { id: 'claude', name: 'Claude', icon: 'mdi-creation-outline', url: 'https://claude.ai/favicon.ico' },
]

function initialSiteCheckState(): Record<SiteCheckId, { status: SiteCheckStatus; ms: number | null }> {
  return {
    apple: { status: 'idle', ms: null },
    github: { status: 'idle', ms: null },
    google: { status: 'idle', ms: null },
    youtube: { status: 'idle', ms: null },
    claude: { status: 'idle', ms: null },
  }
}

const siteCheckState = reactive<Record<SiteCheckId, { status: SiteCheckStatus; ms: number | null }>>(
  initialSiteCheckState(),
)
const testingAllSites = ref(false)
const siteCheckControllers = new Map<SiteCheckId, AbortController>()
let siteCheckEpoch = 0

function resetSiteChecks() {
  siteCheckEpoch += 1
  for (const ctrl of siteCheckControllers.values()) {
    ctrl.abort()
  }
  siteCheckControllers.clear()
  testingAllSites.value = false
  const fresh = initialSiteCheckState()
  for (const key of Object.keys(fresh) as SiteCheckId[]) {
    siteCheckState[key] = fresh[key]
  }
}

async function testSiteReachability(id: SiteCheckId): Promise<void> {
  const target = SITE_CHECK_TARGETS.find((s) => s.id === id)
  if (!target) return
  const epoch = siteCheckEpoch
  siteCheckControllers.get(id)?.abort()
  const controller = new AbortController()
  siteCheckControllers.set(id, controller)
  siteCheckState[id] = { status: 'checking', ms: null }

  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now()
  let timedOut = false
  const timeoutHandle = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, 4500)

  try {
    if (typeof fetch !== 'function') {
      if (epoch === siteCheckEpoch && !isUnmounted) {
        siteCheckState[id] = { status: 'error', ms: null }
      }
      return
    }
    await fetch(target.url, {
      mode: 'no-cors',
      cache: 'no-store',
      signal: controller.signal,
    })
    const elapsed = Math.max(
      1,
      Math.round((typeof performance !== 'undefined' ? performance.now() : Date.now()) - startedAt),
    )
    if (epoch === siteCheckEpoch && !isUnmounted && siteCheckControllers.get(id) === controller) {
      siteCheckState[id] = { status: 'ok', ms: elapsed }
    }
  } catch {
    if (epoch === siteCheckEpoch && !isUnmounted && siteCheckControllers.get(id) === controller) {
      siteCheckState[id] = { status: timedOut ? 'timeout' : 'error', ms: null }
    }
  } finally {
    clearTimeout(timeoutHandle)
    if (siteCheckControllers.get(id) === controller) {
      siteCheckControllers.delete(id)
    }
  }
}

async function testAllSites(): Promise<void> {
  const epoch = siteCheckEpoch
  testingAllSites.value = true
  try {
    await Promise.all(SITE_CHECK_TARGETS.map((s) => testSiteReachability(s.id)))
  } finally {
    if (epoch === siteCheckEpoch && !isUnmounted) {
      testingAllSites.value = false
    }
  }
}

function siteLatencyClass(id: SiteCheckId): string {
  const st = siteCheckState[id]
  if (st.status === 'ok') return rttTierClass(st.ms)
  if (st.status === 'timeout' || st.status === 'error') return 'vpn-rtt--bad'
  return 'vpn-rtt--none'
}

function formatSiteStatus(id: SiteCheckId): string {
  const st = siteCheckState[id]
  if (st.status === 'checking') return t('mh.vpn.home.siteTestChecking')
  if (st.status === 'ok' && st.ms !== null) return `${st.ms} ms`
  if (st.status === 'timeout') return t('mh.vpn.home.siteTestTimeout')
  if (st.status === 'error') return t('mh.vpn.home.siteTestUnreachable')
  return t('mh.vpn.home.siteTestIdle')
}

const activeExitGeoSummary = computed(() => {
  const active = primaryActivePath.value
  const mainSel = currentMainSelection.value
  const strippedSel = mainSel.replace(/^📍\s*/, '').trim()

  // Resolve strictly from the active path or explicit exit selection — never fall back to an unrelated exit.
  const matchedExit =
    (active?.exit_node_id && vpnStore.exits.find((e) => e.node_id === active.exit_node_id)) ||
    (active?.target && vpnStore.exits.find((e) => e.name === active.target)) ||
    vpnStore.exits.find((e) => e.name === strippedSel || `📍 ${e.name}` === mainSel) ||
    null

  const matchedRegion = vpnStore.regions.find(
    (r) => regionLabelForCode(r.region, r.label) === mainSel,
  )

  let regionLabel: string
  if (matchedExit) {
    const reg = regionLabelForCode(matchedExit.region, matchedExit.region_label)
    regionLabel = `${reg} · ${matchedExit.name}`
  } else if (matchedRegion) {
    regionLabel = regionLabelForCode(matchedRegion.region, matchedRegion.label)
  } else if (mainSel.trim().toUpperCase() === 'DIRECT') {
    regionLabel = t('mh.vpn.path.direct')
  } else if (mainSel) {
    regionLabel = t('mh.vpn.home.exitSummaryPending', { target: mainSel })
  } else {
    regionLabel = '—'
  }

  const rttMs = active
    ? active.rtt_ms ?? (matchedExit ? latenciesByOptionName.value[matchedExit.name] ?? null : null)
    : matchedExit
      ? latenciesByOptionName.value[matchedExit.name] ?? null
      : matchedRegion
        ? latenciesByOptionName.value[mainSel] ?? null
        : null

  const routeText = active
    ? formatHomeActivePathLine(active)
    : t('mh.vpn.home.smartRouteIdle', {
        online: onlineExitCount.value,
        total: vpnStore.exits.length,
      })

  return {
    regionLabel,
    rttMs,
    routeText,
  }
})

const onlineExitCount = computed(() => vpnStore.exits.filter((e) => e.online).length)
const onlineEntryCount = computed(() => vpnStore.entryLoads.filter((e) => e.online).length)
const onlineAuthorizedEntryCount = computed(() => vpnStore.entries.filter((e) => e.online).length)

interface EntryZonePartition {
  zone: string
  label: string
  isClientZone: boolean
  onlineCount: number
  totalCount: number
  totalActiveFlows: number | null
  entries: typeof vpnStore.entryLoads
}

function zonePartitionDisplayLabel(zone: string): string {
  if (zone === 'OTHER') return t('mh.vpn.connections.zoneUnassigned')
  const regionDisplay = regionLabelForCode(zone, null)
  // Avoid generic `🌍 XX` duplication when code is not in exit presets (e.g. EU, CN)
  if (regionDisplay.startsWith('🌍 ')) {
    return t('mh.vpn.connections.zonePartitionLabel', { zone })
  }
  return regionDisplay
}

// Completely general zone partitioning across all regions (CN, HK, JP, SG, US, EU, etc. + Unassigned).
const entryLoadsByZone = computed<EntryZonePartition[]>(() => {
  const clientZone = vpnStore.clientRegionCode
  const buckets = new Map<string, typeof vpnStore.entryLoads>()
  for (const entry of vpnStore.entryLoads) {
    const zone = (entry.region || '').trim().toUpperCase() || 'OTHER'
    const list = buckets.get(zone) ?? []
    list.push(entry)
    buckets.set(zone, list)
  }

  const partitions: EntryZonePartition[] = []
  for (const [zone, entries] of buckets.entries()) {
    const onlineCount = entries.filter((e) => e.online).length
    const hasActiveFlowData = entries.some((e) => e.activeFlows !== null)
    const totalActiveFlows = hasActiveFlowData
      ? entries.reduce((sum, e) => sum + (e.activeFlows ?? 0), 0)
      : null
    partitions.push({
      zone,
      label: zonePartitionDisplayLabel(zone),
      isClientZone: Boolean(clientZone && zone !== 'OTHER' && zone === clientZone),
      onlineCount,
      totalCount: entries.length,
      totalActiveFlows,
      entries,
    })
  }

  return partitions.sort((a, b) => {
    if (a.zone === 'OTHER' && b.zone !== 'OTHER') return 1
    if (b.zone === 'OTHER' && a.zone !== 'OTHER') return -1
    if (a.isClientZone !== b.isClientZone) return a.isClientZone ? -1 : 1
    return a.zone.localeCompare(b.zone)
  })
})

const onlineManageableGateway = computed(
  () => vpnStore.manageableGateways.find((g) => g.online) ?? null,
)

const probeTargetGateway = computed<VpnManageableGatewaySummary | null>(() => {
  if (selectedDeviceId.value) {
    const summary = selectedDeviceSummary.value
    const gw = selectedDeviceGateway.value
    const online = gw ? gw.online : summary?.online ?? false
    if (!online) return null
    if (summary) {
      return { ...summary, online }
    }
    if (gw) {
      return {
        agent_id: gw.agent_id,
        name: gw.agent_name,
        online: gw.online,
        enabled: gw.enabled,
        gateway_mode: gw.gateway_mode,
        desired_rev: gw.desired_rev,
        applied_rev: gw.applied_rev,
        apply_state: gw.apply_state,
        firewall_backend: gw.live_caps?.firewall_backend ?? null,
        gateway_modes: gw.live_caps?.gateway_modes ?? [],
      }
    }
    return null
  }
  return onlineManageableGateway.value
})

const canTestAllProxies = computed(
  () =>
    vpnStore.exits.length > 0 &&
    probeTargetGateway.value !== null &&
    (!isDeviceMode.value || isSelectedDeviceHydrated.value),
)

const testAllDisabledReason = computed<string | null>(() => {
  if (!vpnStore.exits.length) return t('mh.vpn.groups.noExitsHint')
  if (!probeTargetGateway.value) {
    return isDeviceMode.value
      ? t('mh.vpn.device.probeOfflineHint')
      : t('mh.vpn.actions.probeNoGatewayHint')
  }
  return null
})

const scopedActivePaths = computed<VpnDisplayedActivePath[]>(() => {
  if (!selectedDeviceId.value) return vpnStore.activePaths
  const gw = selectedDeviceGateway.value
  if (!gw) return []
  return (gw.active_paths ?? []).map((p, idx) => ({
    key: `gw:${gw.agent_id}:${idx}:${p.group}:${p.target}`,
    sourceLabel: gw.agent_name,
    group: p.group,
    target: p.target,
    exit_node_id: p.exit_node_id ?? null,
    entry_node_id: p.entry_node_id ?? null,
    entry_name: p.entry_name ?? null,
    hop_names: p.hop_names ? [...p.hop_names] : undefined,
    chain_name: p.chain_name ?? null,
    transport: p.transport,
    rtt_ms: p.rtt_ms ?? null,
    healthy: p.healthy,
    traffic_class: p.traffic_class ?? null,
    tx_bps: p.tx_bps ?? null,
    rx_bps: p.rx_bps ?? null,
    tx_bytes: p.bytes_tx ?? p.tx_bytes ?? null,
    rx_bytes: p.bytes_rx ?? p.rx_bytes ?? null,
    active_flows: p.active_flows ?? null,
  }))
})

const selectedDeviceActivePaths = computed(() =>
  scopedActivePaths.value.map((p) => {
    const resolvedExit =
      p.exit_node_id && vpnStore.exits.some((e) => e.node_id === p.exit_node_id)
        ? resolveNodeName(p.exit_node_id)
        : p.target || (p.exit_node_id ? resolveNodeName(p.exit_node_id) : '—')
    const resolvedEntry = resolvePathEntryLabel(p)
    return {
      key: p.key,
      group: p.group || '',
      resolvedExit,
      resolvedEntry,
      transportLabel: formatProtocolLabel(p.transport),
      rtt_ms: p.rtt_ms ?? null,
      healthy: p.healthy,
    }
  }),
)

const scopedLiveConnections = computed(() => {
  if (!selectedDeviceId.value) return vpnStore.liveConnections
  const prefix = `gw:${selectedDeviceId.value}:`
  return vpnStore.liveConnections.filter((c) => c.key.startsWith(prefix))
})

const connectionsTabBadgeCount = computed(() => {
  if (selectedDeviceId.value) {
    const gw = selectedDeviceGateway.value
    const connCount = gw?.live_connections?.length ?? 0
    if (connCount > 0) return connCount
    return gw?.active_paths?.length ?? 0
  }
  const rawConnCount = vpnStore.liveConnectionsCount
  if (rawConnCount > 0) return rawConnCount
  const topo = vpnStore.topology
  let pathCount = (topo?.active_path ? 1 : 0) + (topo?.active_paths?.length ?? 0)
  for (const gw of Object.values(vpnStore.gatewaysById)) {
    pathCount += gw.active_paths?.length ?? 0
  }
  return pathCount
})

const coreEngineBadgeLabel = computed(() => {
  const info = vpnStore.coreInfo
  const base = t('mh.vpn.settings.coreRuntimeTitle')
  if (info.reported && !info.installed) {
    return `${base} · ${t('mh.vpn.home.coreNotInstalled')}`
  }
  return base
})

const showTlsFallbackBadge = computed(() => {
  if (vpnStore.coreInfo.tlsFallbackEnabled === false) return false
  return normalizedPreset.value !== NONE_TEMPLATE_PRESET
})

function ruleTargetClass(target: string): string {
  const upper = target.trim().toUpperCase()
  if (upper === 'DIRECT') return 'vpn-rule-target-pill--direct'
  if (upper === 'REJECT' || upper === 'REJECT-DROP') return 'vpn-rule-target-pill--reject'
  return ''
}

function ruleTypeBadgeClass(type: string): string {
  const upper = type.trim().toUpperCase()
  if (upper.startsWith('DOMAIN')) return 'vpn-rule-type--domain'
  if (upper === 'RULE-SET' || upper === 'GEOSITE') return 'vpn-rule-type--ruleset'
  if (upper.includes('IP-CIDR') || upper === 'GEOIP') return 'vpn-rule-type--ip'
  if (upper === 'PROCESS-NAME' || upper.includes('PORT') || upper === 'NETWORK') {
    return 'vpn-rule-type--process'
  }
  if (upper === 'MATCH' || upper === 'FINAL') return 'vpn-rule-type--match'
  if (upper === 'INVALID') return 'vpn-rule-type--invalid'
  return 'vpn-rule-type--default'
}

function providerBehaviorClass(behavior: string): string {
  const lower = behavior.trim().toLowerCase()
  if (lower === 'domain') return 'vpn-provider-badge--domain'
  if (lower === 'ipcidr') return 'vpn-provider-badge--ipcidr'
  if (lower === 'classical') return 'vpn-provider-badge--classical'
  return ''
}

function formatProviderUpdatedAt(raw: string): string {
  const d = new Date(raw)
  if (!Number.isNaN(d.getTime())) {
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    })
  }
  return raw
}

const BUILTIN_CLASH_CHAIN_TARGETS = new Set([
  'DIRECT',
  'REJECT',
  'REJECT-DROP',
  'PASS',
  'GLOBAL',
  'COMPATIBLE',
])

const userVisibleChainTokens = computed(() => {
  const allowed = new Set<string>()
  const add = (raw?: string | null) => {
    const s = (raw ?? '').trim()
    if (s) allowed.add(s.toLowerCase())
  }
  for (const builtin of BUILTIN_CLASH_CHAIN_TARGETS) add(builtin)
  for (const g of resolvedHomeGroups.value) add(g.name)
  for (const key of Object.keys(activeGroupSelections.value)) add(key)
  for (const row of allParsedRuleRows.value) {
    if (row.target && row.target !== '—') add(row.target)
  }
  for (const p of vpnStore.activePaths) add(p.group)
  for (const r of vpnStore.regions) {
    add(regionLabelForCode(r.region, r.label))
    add(r.label)
  }
  for (const e of vpnStore.exits) {
    add(e.name)
    add(`📍 ${e.name}`)
    add(regionLabelForCode(e.region, e.region_label))
  }
  return allowed
})

// Internal relay/transit identifiers strictly hidden from non-admin users (unless also a visible exit).
const nonAdminHiddenRelayTokens = computed(() => {
  const exitNames = new Set(vpnStore.exits.map((e) => e.name.trim().toLowerCase()))
  const hidden = new Set<string>()
  const addHidden = (raw?: string | null) => {
    const s = (raw ?? '').trim().toLowerCase()
    if (s && !exitNames.has(s)) hidden.add(s)
  }
  for (const entry of vpnStore.entries) {
    addHidden(entry.name)
    addHidden(entry.node_id)
  }
  for (const load of vpnStore.entryLoads) {
    addHidden(load.name)
    addHidden(load.node_id)
  }
  for (const path of vpnStore.activePaths) {
    addHidden(path.entry_name)
    addHidden(path.entry_node_id)
    addHidden(path.chain_name)
    for (const hop of path.hop_names ?? []) addHidden(hop)
  }
  for (const pol of vpnStore.topologyTransitPolicies) {
    for (const chain of pol.transit_chains ?? []) {
      addHidden(chain.name)
      for (const hopId of chain.hop_node_ids ?? []) {
        addHidden(hopId)
        addHidden(resolveNodeName(hopId))
      }
    }
  }
  return hidden
})

function sanitizeLiveConnectionChain(conn: { chain: string; chains: string[] }): string {
  if (isSuperAdminConsole.value) {
    return conn.chain || '—'
  }
  const rawSegments = conn.chains.length
    ? conn.chains
    : conn.chain && conn.chain !== '—'
      ? [conn.chain]
      : []
  const allowed = userVisibleChainTokens.value
  const hidden = nonAdminHiddenRelayTokens.value
  const kept: string[] = []
  for (const seg of rawSegments) {
    for (const part of seg.split(/\s*(?:→|->)\s*/)) {
      const token = part.trim()
      if (!token) continue
      const lower = token.toLowerCase()
      const strippedLower = token.replace(/^📍\s*/, '').trim().toLowerCase()
      if (hidden.has(lower) || hidden.has(strippedLower)) continue
      if (allowed.has(lower) || allowed.has(strippedLower)) {
        if (kept[kept.length - 1] !== token) {
          kept.push(token)
        }
      }
    }
  }
  return kept.length ? kept.join(' → ') : '—'
}

const displayedLiveConnections = computed(() =>
  scopedLiveConnections.value.map((c) => ({
    ...c,
    displayChain: sanitizeLiveConnectionChain(c),
  })),
)

const filteredLiveConnections = computed(() => {
  const q = (connectionSearch.value || '').trim().toLowerCase()
  if (!q) return displayedLiveConnections.value
  return displayedLiveConnections.value.filter(
    (c) =>
      c.hostPort.toLowerCase().includes(q) ||
      c.rule.toLowerCase().includes(q) ||
      c.displayChain.toLowerCase().includes(q) ||
      c.process.toLowerCase().includes(q) ||
      c.network.toLowerCase().includes(q) ||
      (c.sourceLabel ?? '').toLowerCase().includes(q),
  )
})

const visibleLiveConnections = computed(() =>
  filteredLiveConnections.value.slice(0, connectionDisplayLimit.value),
)

const liveConnectionsTotals = computed(() => {
  let upload = 0
  let download = 0
  for (const c of filteredLiveConnections.value) {
    upload += c.uploadBytes
    download += c.downloadBytes
  }
  return { upload, download }
})

function setLatencyAliases(
  map: Record<string, number | null>,
  rawTarget: string,
  value: number | null,
  opts: { onlyIfAbsent?: boolean } = {},
) {
  const cleaned = rawTarget.replace(/^proxy:/i, '').trim()
  if (!cleaned || isPresetProxyName(cleaned)) return
  const stripped = cleaned.replace(/^📍\s*/, '').trim()
  const resolved = resolveNodeName(stripped)
  const resolvedStripped = resolved.replace(/^📍\s*/, '').trim()

  const write = (key: string) => {
    if (!key) return
    if (opts.onlyIfAbsent && map[key] !== undefined) return
    map[key] = value
  }

  write(cleaned)
  if (stripped && stripped !== cleaned) {
    write(stripped)
  }
  if (resolvedStripped) {
    write(resolvedStripped)
    const isKnownExit =
      cleaned.startsWith('📍') ||
      exitByIdMap.value.has(stripped) ||
      exitByNameMap.value.has(resolvedStripped)
    if (isKnownExit) {
      write(`📍 ${resolvedStripped}`)
    }
  }
}

const latenciesByOptionName = computed<Record<string, number | null>>((prev) => {
  const map: Record<string, number | null> = {}
  if (selectedDeviceId.value) {
    const gw = selectedDeviceGateway.value
    for (const p of gw?.active_paths ?? []) {
      if (p.rtt_ms != null && Number.isFinite(p.rtt_ms)) {
        setLatencyAliases(map, p.target, p.rtt_ms)
        if (p.exit_node_id) {
          setLatencyAliases(map, p.exit_node_id, p.rtt_ms)
        }
        if (p.group && !isPresetProxyName(p.group)) {
          map[p.group] = p.rtt_ms
        }
      }
    }
    const probe = vpnStore.gatewayProbesById[selectedDeviceId.value]
    for (const item of probe?.results ?? []) {
      if (
        item.ok &&
        item.rtt_ms != null &&
        Number.isFinite(item.rtt_ms) &&
        item.rtt_ms > 0 &&
        item.rtt_ms <= IMPLAUSIBLE_DELAY_MS
      ) {
        setLatencyAliases(map, item.target_id, item.rtt_ms)
      } else if (!item.ok) {
        setLatencyAliases(map, item.target_id, null, { onlyIfAbsent: true })
      }
    }
  } else {
    for (const p of vpnStore.activePaths) {
      if (p.rtt_ms != null && Number.isFinite(p.rtt_ms)) {
        setLatencyAliases(map, p.target, p.rtt_ms)
        if (p.group && !isPresetProxyName(p.group)) {
          map[p.group] = p.rtt_ms
        }
      }
    }
    for (const probe of Object.values(vpnStore.gatewayProbesById)) {
      for (const item of probe.results ?? []) {
        if (
          item.ok &&
          item.rtt_ms != null &&
          Number.isFinite(item.rtt_ms) &&
          item.rtt_ms > 0 &&
          item.rtt_ms <= IMPLAUSIBLE_DELAY_MS
        ) {
          setLatencyAliases(map, item.target_id, item.rtt_ms)
        } else if (!item.ok) {
          setLatencyAliases(map, item.target_id, null, { onlyIfAbsent: true })
        }
      }
    }
  }
  for (const [key, val] of Object.entries(liveNodeLatencies.value)) {
    if (!isPresetProxyName(key)) {
      map[key] = val
    }
  }
  return sameShallowNumberMap(prev, map) ? prev! : map
})

const liveThroughput = computed<{
  hasLive: boolean
  source: 'topology' | 'gateways' | 'paths' | 'entries' | 'none'
  rxBps: number
  txBps: number
  totalBps: number
}>(() => {
  const topo = vpnStore.topology
  const topoHasRx = typeof topo?.rx_bps === 'number' && Number.isFinite(topo.rx_bps)
  const topoHasTx = typeof topo?.tx_bps === 'number' && Number.isFinite(topo.tx_bps)
  if (topoHasRx || topoHasTx) {
    const rxBps = topoHasRx ? Math.max(0, topo!.rx_bps!) : 0
    const txBps = topoHasTx ? Math.max(0, topo!.tx_bps!) : 0
    return { hasLive: true, source: 'topology', rxBps, txBps, totalBps: rxBps + txBps }
  }

  let gwRx = 0
  let gwTx = 0
  let gwLive = false
  for (const gw of Object.values(vpnStore.gatewaysById)) {
    if (typeof gw.rx_bps === 'number' && Number.isFinite(gw.rx_bps)) {
      gwRx += Math.max(0, gw.rx_bps)
      gwLive = true
    }
    if (typeof gw.tx_bps === 'number' && Number.isFinite(gw.tx_bps)) {
      gwTx += Math.max(0, gw.tx_bps)
      gwLive = true
    }
  }
  if (gwLive) {
    return { hasLive: true, source: 'gateways', rxBps: gwRx, txBps: gwTx, totalBps: gwRx + gwTx }
  }

  let pathRx = 0
  let pathTx = 0
  let pathLive = false
  for (const p of vpnStore.activePaths) {
    if (typeof p.rx_bps === 'number' && Number.isFinite(p.rx_bps)) {
      pathRx += Math.max(0, p.rx_bps)
      pathLive = true
    }
    if (typeof p.tx_bps === 'number' && Number.isFinite(p.tx_bps)) {
      pathTx += Math.max(0, p.tx_bps)
      pathLive = true
    }
  }
  if (pathLive) {
    return { hasLive: true, source: 'paths', rxBps: pathRx, txBps: pathTx, totalBps: pathRx + pathTx }
  }

  let entryRx = 0
  let entryTx = 0
  let entryLive = false
  for (const e of vpnStore.entryLoads) {
    if (typeof e.rxBps === 'number' && Number.isFinite(e.rxBps)) {
      entryRx += Math.max(0, e.rxBps)
      entryLive = true
    }
    if (typeof e.txBps === 'number' && Number.isFinite(e.txBps)) {
      entryTx += Math.max(0, e.txBps)
      entryLive = true
    }
  }
  if (entryLive) {
    return { hasLive: true, source: 'entries', rxBps: entryRx, txBps: entryTx, totalBps: entryRx + entryTx }
  }

  return { hasLive: false, source: 'none', rxBps: 0, txBps: 0, totalBps: 0 }
})

// Purely reactive throughput series strictly in bytes/sec (never mix cumulative bytes or flow counts!).
watch(
  liveThroughput,
  (tp) => {
    if (!tp.hasLive) {
      if (lastThroughputSource !== 'none') {
        lastThroughputSource = 'none'
        throughputSamples.value = []
      }
      return
    }
    if (lastThroughputSource !== tp.source) {
      lastThroughputSource = tp.source
      throughputSamples.value = [Math.max(0, tp.totalBps)]
      return
    }
    const next = [...throughputSamples.value, Math.max(0, tp.totalBps)]
    throughputSamples.value = next.slice(-16)
  },
  { immediate: true },
)

const sparklineGeometry = computed(() => {
  const width = 640
  const height = 72
  const padTop = 10
  const padBottom = 10
  const usableHeight = height - padTop - padBottom
  const series = throughputSamples.value

  // When only 0-1 samples exist, draw a calm utilization curve proportional to quota/activity.
  const points: { x: number; y: number }[] = []
  if (series.length >= 2) {
    const maxVal = Math.max(...series, 1)
    const minVal = Math.min(...series, 0)
    const span = Math.max(maxVal - minVal, 1)
    series.forEach((v, i) => {
      const x = (i / (series.length - 1)) * width
      const ratio = (v - minVal) / span
      const y = padTop + usableHeight * (1 - Math.max(0.08, Math.min(0.95, ratio)))
      points.push({ x: Number(x.toFixed(1)), y: Number(y.toFixed(1)) })
    })
  } else {
    const pct = quotaPercent.value !== null ? quotaPercent.value / 100 : onlineExitCount.value > 0 ? 0.25 : 0.1
    const baseY = Number((padTop + usableHeight * (1 - Math.max(0.1, Math.min(0.9, pct)))).toFixed(1))
    points.push({ x: 0, y: baseY }, { x: width, y: baseY })
  }

  const linePath = points
    .map((pt, idx) => `${idx === 0 ? 'M' : 'L'}${pt.x} ${pt.y}`)
    .join(' ')
  const areaPath = `${linePath} L${width} ${height} L0 ${height} Z`
  return {
    linePath,
    areaPath,
    lastPoint: points[points.length - 1] ?? null,
  }
})

const allParsedRuleRows = computed<ParsedVpnRuleRow[]>(() => {
  const rows: ParsedVpnRuleRow[] = []
  for (const line of activeCustomRules.value) {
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

const customRulePolicyOptions = computed<string[]>(() => {
  const seen = new Set<string>()
  const out: string[] = []
  const push = (val: string) => {
    if (val && !seen.has(val)) {
      seen.add(val)
      out.push(val)
    }
  }
  push('DIRECT')
  push('REJECT')
  push(GROUP_NODE_SELECT)
  for (const g of resolvedHomeGroups.value) {
    push(g.name)
  }
  return out
})

const canSubmitCustomRule = computed(() => {
  const policy = String(newCustomRulePolicy.value || '').trim()
  if (newCustomRuleType.value === 'MATCH') {
    return Boolean(policy)
  }
  return Boolean(newCustomRule.value.trim())
})

const mergedLiveRuleProviders = computed<Record<string, VpnRuleProviderEntry>>(() => {
  const merged: Record<string, VpnRuleProviderEntry> = {}
  const ingest = (raw?: Record<string, VpnRuleProviderEntry> | null) => {
    if (!raw || typeof raw !== 'object') return
    for (const [k, v] of Object.entries(raw)) {
      if (v && typeof v === 'object') {
        merged[k] = { ...merged[k], ...v }
      }
    }
  }
  if (selectedDeviceId.value) {
    ingest(selectedDeviceGateway.value?.rule_providers)
  } else {
    ingest(vpnStore.topology?.rule_providers)
    for (const gw of Object.values(vpnStore.gatewaysById)) {
      ingest(gw.rule_providers)
    }
  }
  ingest(liveRuleProviders.value)
  return merged
})

const ruleProviders = computed<VpnRuleProviderDisplay[]>(() =>
  extractVpnRuleProviders({
    live: mergedLiveRuleProviders.value,
    template:
      normalizedPreset.value === NONE_TEMPLATE_PRESET
        ? null
        : activeTemplatePayload.value.rule_providers ?? null,
    templateUpdatedAt: activeTemplatePayload.value.updated_at ?? null,
  }),
)

const filteredRuleProviders = computed<VpnRuleProviderDisplay[]>(() => {
  const q = (providerSearch.value || '').trim().toLowerCase()
  if (!q) return ruleProviders.value
  return ruleProviders.value.filter(
    (p) =>
      p.name.toLowerCase().includes(q) ||
      p.behavior.toLowerCase().includes(q) ||
      p.vehicle_type.toLowerCase().includes(q) ||
      (p.format ?? '').toLowerCase().includes(q),
  )
})

const ruleTestResult = computed(() =>
  evaluateVpnRuleMatch(
    ruleTestInput.value,
    activeCustomRules.value,
    activeTemplatePayload.value.rules,
    {
      routeMode: activeRouteMode.value,
      adblockEnabled: activeAdblockEnabled.value,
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

const activeIpv6PolicyLabel = computed(() => {
  const hit = ipv6PolicyItems.value.find((item) => item.value === profileDraft.ipv6_policy)
  return hit?.title || profileDraft.ipv6_policy
})

const usageSummary = computed(() => vpnStore.topology?.usage ?? null)

const usedQuotaKpi = computed(() => {
  const u = usageSummary.value
  if (!u) return t('mh.vpn.quota.unlimitedShort')
  const used = formatTrafficBytes(u.traffic_used_bytes)
  if (u.traffic_quota_bytes && u.traffic_quota_bytes > 0) {
    return `${used} / ${formatTrafficBytes(u.traffic_quota_bytes)}`
  }
  return `${used} / ∞`
})

const speedLimitKpi = computed(() => {
  const u = usageSummary.value
  if (u?.speed_limit_mbps && u.speed_limit_mbps > 0) {
    return `${u.speed_limit_mbps} Mbps`
  }
  return t('mh.vpn.quota.unlimitedShort')
})

const devicesKpi = computed(() => {
  const u = usageSummary.value
  if (!u) return '—'
  if (u.device_limit && u.device_limit > 0) {
    return `${u.active_devices} / ${u.device_limit}`
  }
  return String(u.active_devices)
})

function topologyNodeLabel(node: { name: string; display_name?: string | null }): string {
  return (node.display_name || '').trim() || node.name
}

const exitByIdMap = computed(() => {
  const map = new Map<string, VpnTopologyNode>()
  for (const e of vpnStore.exits) map.set(e.node_id, e)
  return map
})

const exitByNameMap = computed(() => {
  const map = new Map<string, VpnTopologyNode>()
  for (const e of vpnStore.exits) map.set(e.name, e)
  return map
})

const entryByIdMap = computed(() => {
  const map = new Map<string, VpnTopologyNode>()
  for (const e of vpnStore.entries) map.set(e.node_id, e)
  return map
})

const adminNodeByIdMap = computed(() => {
  const map = new Map<string, (typeof vpnStore.adminNodes)[number]>()
  for (const n of vpnStore.adminNodes) map.set(n.node_id, n)
  return map
})

function resolveNodeName(nodeId: string): string {
  const exit = exitByIdMap.value.get(nodeId)
  if (exit) return exit.name
  const entry = entryByIdMap.value.get(nodeId)
  if (entry) return entry.name
  const adminNode = adminNodeByIdMap.value.get(nodeId)
  if (adminNode) return adminNode.name
  return nodeId
}

function resolveNodeDisplayName(nodeId: string): string {
  const exit = exitByIdMap.value.get(nodeId)
  if (exit) return topologyNodeLabel(exit)
  const entry = entryByIdMap.value.get(nodeId)
  if (entry) return topologyNodeLabel(entry)
  const adminNode = adminNodeByIdMap.value.get(nodeId)
  if (adminNode) return topologyNodeLabel(adminNode)
  return nodeId
}

function resolvePathEntryLabel(path: VpnDisplayedActivePath): string {
  if (Array.isArray(path.hop_names) && path.hop_names.length) {
    return path.hop_names.join(' → ')
  }
  if (path.entry_name) return path.entry_name
  if (path.entry_node_id) return resolveNodeName(path.entry_node_id)
  return t('mh.vpn.path.direct')
}

function trafficClassMeta(raw?: string | null): { label: string; color: string; icon: string } {
  const key = (raw ?? '').trim().toLowerCase().replace(/-/g, '_')
  if (key === 'bulk' || key === 'download' || key === 'throughput') {
    return {
      label: t('mh.vpn.trafficClass.bulk'),
      color: 'secondary',
      icon: 'mdi-download-network-outline',
    }
  }
  if (key === 'realtime_udp' || key === 'udp' || key === 'realtime' || key === 'quic' || key === 'datagram') {
    return {
      label: t('mh.vpn.trafficClass.udp'),
      color: 'info',
      icon: 'mdi-broadcast',
    }
  }
  if (key === 'interactive' || key === 'low_latency' || key === 'latency') {
    return {
      label: t('mh.vpn.trafficClass.interactive'),
      color: 'primary',
      icon: 'mdi-lightning-bolt-outline',
    }
  }
  return {
    label: raw || t('mh.vpn.trafficClass.interactive'),
    color: 'primary',
    icon: 'mdi-lightning-bolt-outline',
  }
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

function formatConnectionPathSummary(path: VpnDisplayedActivePath): string {
  if (isSuperAdminConsole.value) {
    return formatActivePathLine(path)
  }
  const parts: string[] = []
  const exitNode =
    (path.exit_node_id && vpnStore.exits.find((e) => e.node_id === path.exit_node_id)) ||
    vpnStore.exits.find((e) => e.name === path.target) ||
    null
  const regionPrefix = exitNode ? `${regionLabelForCode(exitNode.region, exitNode.region_label)} · ` : ''
  parts.push(path.group ? `${path.group} → ${regionPrefix}${path.target}` : `${regionPrefix}${path.target}`)
  const proto = formatProtocolLabel(path.transport)
  if (proto) parts.push(proto)
  if (path.rtt_ms != null && Number.isFinite(path.rtt_ms)) {
    parts.push(formatRttMs(path.rtt_ms))
  }
  return parts.join(' · ')
}

function formatHomeActivePathLine(path: VpnDisplayedActivePath): string {
  if (isSuperAdminConsole.value) {
    return formatSmartChainBadge(path)
  }
  const exitNode =
    (path.exit_node_id && vpnStore.exits.find((e) => e.node_id === path.exit_node_id)) ||
    vpnStore.exits.find((e) => e.name === path.target) ||
    null
  const exitLabel = exitNode
    ? `${regionLabelForCode(exitNode.region, exitNode.region_label)} · ${exitNode.name}`
    : path.target
  const parts = [exitLabel]
  const proto = formatProtocolLabel(path.transport)
  if (proto) parts.push(proto)
  if (path.rtt_ms != null && Number.isFinite(path.rtt_ms)) {
    parts.push(formatRttMs(path.rtt_ms))
  }
  return parts.join(' · ')
}

function formatSmartChainBadge(path: VpnDisplayedActivePath): string {
  const zonePrefix = vpnStore.clientRegionCode
    ? `${t('mh.vpn.home.clientPrefix')} [${vpnStore.clientRegionCode}] → `
    : ''
  const hops =
    Array.isArray(path.hop_names) && path.hop_names.length
      ? [...path.hop_names, path.target].join(' → ')
      : path.entry_name
        ? `${path.entry_name} → ${path.target}`
        : path.entry_node_id
          ? `${resolveNodeName(path.entry_node_id)} → ${path.target}`
          : `${t('mh.vpn.path.direct')} → ${path.target}`
  const parts = [`${zonePrefix}${hops}`]
  const proto = formatProtocolLabel(path.transport)
  if (proto) parts.push(proto)
  if (path.rtt_ms != null && Number.isFinite(path.rtt_ms)) {
    parts.push(formatRttMs(path.rtt_ms))
  }
  return parts.join(' · ')
}

function rttTierClass(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms)) return 'vpn-rtt--none'
  return `vpn-rtt--${proxyDelayTier(ms)}`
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
      ? resolveNodeDisplayName(pol.target_exit_node_id)
      : t('mh.vpn.transit.exitSuffix')
    const fallbackToAuto = pol.fallback_to_auto === true
    sorted.forEach((chain, idx) => {
      out.push({
        key: `${pol.id}:${idx}:${chain.name}`,
        index: idx,
        name: chain.name || t('mh.vpn.transit.defaultChainName', { index: idx + 1 }),
        regions: normalizeClientRegions(chain.client_regions),
        pathText: [...chain.hop_node_ids.map(resolveNodeDisplayName), exitLabel].join(' → '),
        fallbackToAuto,
      })
    })
  }
  return out
})

const multipliedNodes = computed(() => {
  const seen = new Set<string>()
  const out = []
  const sourceNodes = isSuperAdminConsole.value
    ? [...vpnStore.exits, ...vpnStore.entries]
    : vpnStore.exits
  for (const n of sourceNodes) {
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
  if (isSuperAdminConsole.value && (!u || (!u.traffic_quota_bytes && !u.speed_limit_mbps && !u.device_limit))) {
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
const { isActive, onActivate, onDeactivate } = useViewActive()

let tenantGeneration = 0
let isUnmounted = false
let visibilityListenerAttached = false
let lastLoadedTenantId = ''
let dirtyTenantWhileInactive = false
let dirtyPairingWhileInactive = false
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
  throwOnError = false,
) {
  const norm = normalizeTemplatePreset(templateId)
  if (!tid || norm === NONE_TEMPLATE_PRESET || !isCurrentGeneration(gen, tid)) return
  if (throwOnError) {
    await vpnStore.fetchTemplate(tid, norm, { force })
  } else {
    await vpnStore.fetchTemplate(tid, norm, { force }).catch(() => {})
  }
}

function isCurrentProbeScope(gen: number, pinnedTenantId: string, pGen: number): boolean {
  return isCurrentGeneration(gen, pinnedTenantId) && pGen === probeGeneration
}

function snapshotDeviceFromGateway(
  gw: VpnGatewayStatusResponse,
  editSeq = 0,
): DeviceControlDraft {
  return {
    agent_id: gw.agent_id,
    enabled: Boolean(gw.enabled),
    gateway_mode: gw.gateway_mode || 'off',
    route_mode: gw.route_mode || 'rule',
    template_preset: normalizeTemplatePreset(gw.template_preset),
    group_selections: { ...(gw.group_selections || {}) },
    custom_rules: [...(gw.custom_rules || [])],
    lan_fail_policy: gw.lan_fail_policy || 'availability_first',
    cn_bypass: gw.cn_bypass !== false,
    ipv6_redir: Boolean(gw.ipv6_redir),
    adblock_enabled: Boolean(gw.adblock_enabled),
    dns_port: Math.max(1, Math.min(65535, Number(gw.dns_port) || 5353)),
    allow_lan_proxy: Boolean(gw.allow_lan_proxy),
    entitlement_user_id: gw.entitlement_user_id || vpnStore.topology?.user_id || '',
    desired_rev: typeof gw.desired_rev === 'number' ? gw.desired_rev : 0,
    editSeq,
  }
}

function hydrateDeviceDraft(gw: VpnGatewayStatusResponse, force = false) {
  // P2 #10: `force` applies ONLY to the general gateway settings draft; NEVER
  // clobber unsaved or in-flight exit-scope edits when saving/failing other settings.
  if (!deviceExitScopeDirtyById[gw.agent_id] && !deviceExitScopeSavingById[gw.agent_id]) {
    deviceExitScopeDraftsById[gw.agent_id] = normalizeExitScopeIds(gw.allowed_exit_node_ids)
    deviceExitScopeDirtyById[gw.agent_id] = false
  }
  const prev = deviceDraftsById[gw.agent_id]
  if (
    !force &&
    prev &&
    (devicePushInFlight[gw.agent_id] || pendingDeviceSaves.has(gw.agent_id))
  ) {
    return
  }
  const next = snapshotDeviceFromGateway(gw, prev?.editSeq ?? 0)
  if (prev && deviceDnsPortDirty[gw.agent_id]) {
    next.dns_port = prev.dns_port
  }
  deviceDraftsById[gw.agent_id] = next
}

function clearDevicePollTimer() {
  if (devicePollTimer !== null) {
    clearTimeout(devicePollTimer)
    devicePollTimer = null
  }
}

function shouldPollDevice(gw: VpnGatewayStatusResponse | null | undefined): boolean {
  if (!gw) return false
  const isPending =
    (gw.apply_state === 'pending' && gw.desired_rev > 0) ||
    gw.applied_rev < gw.desired_rev
  if (isPending) return true
  const isActive = gw.online && gw.enabled && gw.gateway_mode !== 'off'
  if (!isActive) return false
  // Steady-state live telemetry polling only runs on tabs that render live device state/connections.
  return (
    activeTab.value === 'home' ||
    activeTab.value === 'connections' ||
    activeTab.value === 'settings'
  )
}

function scheduleSelectedDevicePollIfNeeded(
  tid: string,
  agentId: string,
  gw: VpnGatewayStatusResponse | null | undefined,
  gen = tenantGeneration,
  delayMs = DEVICE_POLL_INTERVAL_MS,
) {
  clearDevicePollTimer()
  if (
    isUnmounted ||
    !isActive.value ||
    !tid ||
    !agentId ||
    !isCurrentGeneration(gen, tid) ||
    selectedDeviceId.value !== agentId ||
    !shouldPollDevice(gw)
  ) {
    return
  }
  if (typeof document !== 'undefined' && document.hidden) {
    return
  }
  const pollGen = ++devicePollGeneration
  devicePollTimer = setTimeout(async () => {
    devicePollTimer = null
    if (
      isUnmounted ||
      !isActive.value ||
      pollGen !== devicePollGeneration ||
      !isCurrentGeneration(gen, tid) ||
      selectedDeviceId.value !== agentId
    ) {
      return
    }
    if (typeof document !== 'undefined' && document.hidden) {
      return
    }
    try {
      const startMutGen = vpnStore.gatewayMutationGen[agentId] ?? 0
      const latest = await vpnStore.fetchGateway(tid, agentId)
      if (
        isUnmounted ||
        !isActive.value ||
        pollGen !== devicePollGeneration ||
        !isCurrentGeneration(gen, tid) ||
        selectedDeviceId.value !== agentId
      ) {
        return
      }
      devicePollConsecutiveErrors = 0
      // P2 #12: Ignore stale poll results whose generation predates a newer mutation.
      if ((vpnStore.gatewayMutationGen[agentId] ?? 0) !== startMutGen) {
        const authoritative = vpnStore.gatewaysById[agentId] ?? latest
        scheduleSelectedDevicePollIfNeeded(tid, agentId, authoritative, gen, DEVICE_POLL_INTERVAL_MS)
        return
      }
      hydrateDeviceDraft(latest)
      hydratedDeviceIds.add(agentId)
      delete deviceLoadErrorById[agentId]
      scheduleSelectedDevicePollIfNeeded(tid, agentId, latest, gen, DEVICE_POLL_INTERVAL_MS)
    } catch {
      if (
        isUnmounted ||
        !isActive.value ||
        pollGen !== devicePollGeneration ||
        !isCurrentGeneration(gen, tid) ||
        selectedDeviceId.value !== agentId
      ) {
        return
      }
      if (typeof document !== 'undefined' && document.hidden) {
        return
      }
      devicePollConsecutiveErrors += 1
      const backoffMs = nextDevicePollDelayMs(devicePollConsecutiveErrors)
      scheduleSelectedDevicePollIfNeeded(
        tid,
        agentId,
        vpnStore.gatewaysById[agentId] ?? gw,
        gen,
        backoffMs,
      )
    }
  }, delayMs)
}

function attachVisibilityListener() {
  if (visibilityListenerAttached || typeof document === 'undefined') return
  visibilityListenerAttached = true
  document.addEventListener('visibilitychange', onDocumentVisibilityChange)
}

function detachVisibilityListener() {
  if (!visibilityListenerAttached || typeof document === 'undefined') return
  visibilityListenerAttached = false
  document.removeEventListener('visibilitychange', onDocumentVisibilityChange)
}

function onDocumentVisibilityChange() {
  if (isUnmounted || !isActive.value || typeof document === 'undefined') return
  if (document.hidden) {
    clearDevicePollTimer()
    return
  }
  const tid = tenantId.value
  const aid = selectedDeviceId.value
  if (tid && aid) {
    devicePollConsecutiveErrors = 0
    scheduleSelectedDevicePollIfNeeded(tid, aid, vpnStore.gatewaysById[aid], tenantGeneration)
  }
}

async function loadSelectedDevice(
  tid: string,
  agentId: string,
  gen = tenantGeneration,
): Promise<void> {
  if (!tid || !agentId || !isCurrentGeneration(gen, tid)) return
  delete deviceLoadErrorById[agentId]
  try {
    const startMutGen = vpnStore.gatewayMutationGen[agentId] ?? 0
    const gw = await vpnStore.fetchGateway(tid, agentId)
    if (!isCurrentGeneration(gen, tid)) return
    const effectiveGw =
      (vpnStore.gatewayMutationGen[agentId] ?? 0) !== startMutGen
        ? vpnStore.gatewaysById[agentId] ?? gw
        : gw
    if ((vpnStore.gatewayMutationGen[agentId] ?? 0) === startMutGen || !hydratedDeviceIds.has(agentId)) {
      hydrateDeviceDraft(effectiveGw)
    }
    hydratedDeviceIds.add(agentId)
    delete deviceLoadErrorById[agentId]
    if (selectedDeviceId.value !== agentId) return
    devicePollConsecutiveErrors = 0
    const effectivePreset = deviceDraftsById[agentId]?.template_preset ?? effectiveGw.template_preset
    await ensureActiveTemplateLoaded(tid, effectivePreset, false, gen)
    if (!isCurrentGeneration(gen, tid) || selectedDeviceId.value !== agentId) return
    scheduleSelectedDevicePollIfNeeded(tid, agentId, effectiveGw, gen)
  } catch (err) {
    if (!isCurrentGeneration(gen, tid)) return
    hydratedDeviceIds.delete(agentId)
    deviceLoadErrorById[agentId] = err instanceof Error ? err.message : String(err)
  }
}

function retryLoadSelectedDevice() {
  const tid = tenantId.value
  const aid = selectedDeviceId.value
  if (!tid || !aid) return
  void loadSelectedDevice(tid, aid, tenantGeneration)
}

function syncDeviceQueryParam(agentId: string) {
  const current = queryDeviceFromRoute()
  if (current === agentId) return
  const nextQuery: Record<string, string | string[] | null | undefined> = {
    ...(route.query as Record<string, string | string[] | null | undefined>),
  }
  if (agentId) {
    nextQuery.device = agentId
  } else {
    delete nextQuery.device
  }
  void router.replace({ path: route.path, query: nextQuery }).catch(() => {})
}

function onSelectTargetDevice(nextAgentId: string) {
  const cleaned = nextAgentId.trim()
  if (selectedDeviceId.value === cleaned) return
  selectedDeviceId.value = cleaned
  syncDeviceQueryParam(cleaned)
}

function buildGatewayPutPayload(
  draft: DeviceControlDraft,
  expectedDesiredRev: number | null,
): PutVpnGatewayConfigRequest {
  return {
    expected_desired_rev: expectedDesiredRev,
    enabled: draft.enabled,
    gateway_mode: draft.gateway_mode,
    route_mode: draft.route_mode,
    template_preset: normalizeTemplatePreset(draft.template_preset),
    group_selections: { ...draft.group_selections },
    custom_rules: [...draft.custom_rules],
    lan_fail_policy: draft.lan_fail_policy,
    cn_bypass: draft.cn_bypass,
    ipv6_redir: draft.ipv6_redir,
    adblock_enabled: draft.adblock_enabled,
    dns_port: Math.max(1, Math.min(65535, Math.round(Number(draft.dns_port) || 5353))),
    allow_lan_proxy: draft.allow_lan_proxy,
    entitlement_user_id: draft.entitlement_user_id || null,
  }
}

async function saveDeviceConfig(agentId: string, patch: DeviceConfigPatch = {}): Promise<void> {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !agentId || !isCurrentGeneration(gen, pinnedTenantId)) return
  if (!hydratedDeviceIds.has(agentId)) return

  const prevPatch = pendingDevicePatches.get(agentId) ?? {}
  pendingDevicePatches.set(agentId, mergeDevicePatch(prevPatch, patch))
  const nextSeq = (deviceSaveSeqById.get(agentId) ?? 0) + 1
  deviceSaveSeqById.set(agentId, nextSeq)
  pendingDeviceSaves.set(agentId, { gen, tenantId: pinnedTenantId, seq: nextSeq })

  const activeLoop = deviceActiveSaveLoopById.get(agentId)
  if (activeLoop && activeLoop.gen === gen) {
    return activeLoop.promise
  }

  const runLoop = async () => {
    let passes = 0
    while (passes < 20) {
      const pending = pendingDeviceSaves.get(agentId)
      if (
        !pending ||
        pending.gen !== gen ||
        pending.tenantId !== pinnedTenantId ||
        !isCurrentGeneration(gen, pinnedTenantId) ||
        !hydratedDeviceIds.has(agentId)
      ) {
        break
      }
      passes += 1
      pendingDeviceSaves.delete(agentId)
      const attemptPatch = pendingDevicePatches.get(agentId) ?? {}
      pendingDevicePatches.delete(agentId)
      const attemptSaveSeq = deviceSaveSeqById.get(agentId) ?? 0
      const draft = deviceDraftsById[agentId]
      if (!draft) break
      const attemptEditSeq = draft.editSeq
      const currentGw = vpnStore.gatewaysById[agentId]
      let expectedRev: number | null =
        currentGw?.desired_rev ?? (draft.desired_rev > 0 ? draft.desired_rev : null)
      const baseSnapshot: DeviceControlDraft = currentGw
        ? snapshotDeviceFromGateway(currentGw, attemptEditSeq)
        : {
            ...draft,
            group_selections: { ...draft.group_selections },
            custom_rules: [...draft.custom_rules],
          }
      let intendedSnapshot: DeviceControlDraft = applyDevicePatch(baseSnapshot, attemptPatch)

      devicePushInFlight[agentId] = true
      if (selectedDeviceId.value === agentId) {
        devicePushError.value = null
        deviceSavedNotice.value = null
      }

      let terminalFailure = false
      try {
        for (let attempt = 0; attempt < 2; attempt++) {
          if (!isCurrentGeneration(gen, pinnedTenantId)) return
          if ((deviceSaveSeqById.get(agentId) ?? 0) !== attemptSaveSeq) {
            const newerPatch = pendingDevicePatches.get(agentId) ?? {}
            pendingDevicePatches.set(agentId, mergeDevicePatch(attemptPatch, newerPatch))
            pendingDeviceSaves.set(agentId, {
              gen,
              tenantId: pinnedTenantId,
              seq: deviceSaveSeqById.get(agentId) ?? attemptSaveSeq,
            })
            break
          }
          try {
            const payload = buildGatewayPutPayload(intendedSnapshot, expectedRev)
            const saved = await vpnStore.saveGatewayConfig(pinnedTenantId, agentId, payload)
            if (!isCurrentGeneration(gen, pinnedTenantId)) return
            const latestDraft = deviceDraftsById[agentId]
            if (
              latestDraft &&
              latestDraft.editSeq === attemptEditSeq &&
              (deviceSaveSeqById.get(agentId) ?? 0) === attemptSaveSeq
            ) {
              hydrateDeviceDraft(saved, true)
              if (selectedDeviceId.value === agentId) {
                devicePollConsecutiveErrors = 0
                deviceSavedNotice.value = t('mh.vpn.device.pushedNotice', { rev: saved.desired_rev })
                scheduleSelectedDevicePollIfNeeded(pinnedTenantId, agentId, saved, gen)
              }
            } else {
              const newerPatch = pendingDevicePatches.get(agentId)
              if (newerPatch) {
                const rebased = applyDevicePatch(
                  snapshotDeviceFromGateway(saved, latestDraft?.editSeq ?? attemptEditSeq),
                  newerPatch,
                )
                if (latestDraft && deviceDnsPortDirty[agentId]) {
                  rebased.dns_port = latestDraft.dns_port
                }
                deviceDraftsById[agentId] = rebased
              } else if (latestDraft) {
                latestDraft.desired_rev = saved.desired_rev
              }
              if ((deviceSaveSeqById.get(agentId) ?? 0) !== attemptSaveSeq) {
                pendingDeviceSaves.set(agentId, {
                  gen,
                  tenantId: pinnedTenantId,
                  seq: deviceSaveSeqById.get(agentId) ?? attemptSaveSeq,
                })
              }
            }
            break
          } catch (err) {
            if (!isCurrentGeneration(gen, pinnedTenantId)) return
            const status = (err as { status?: number } | null)?.status
            if (status === 409 && attempt === 0) {
              try {
                const fresh = await vpnStore.fetchGateway(pinnedTenantId, agentId)
                if (!isCurrentGeneration(gen, pinnedTenantId)) return
                expectedRev = fresh.desired_rev
                const latestDraft = deviceDraftsById[agentId]
                const freshBase = snapshotDeviceFromGateway(
                  fresh,
                  latestDraft?.editSeq ?? attemptEditSeq,
                )
                if ((deviceSaveSeqById.get(agentId) ?? 0) !== attemptSaveSeq) {
                  const newerPatch = pendingDevicePatches.get(agentId) ?? {}
                  const combinedPatch = mergeDevicePatch(attemptPatch, newerPatch)
                  pendingDevicePatches.set(agentId, combinedPatch)
                  pendingDeviceSaves.set(agentId, {
                    gen,
                    tenantId: pinnedTenantId,
                    seq: deviceSaveSeqById.get(agentId) ?? attemptSaveSeq,
                  })
                  const rebased = applyDevicePatch(freshBase, combinedPatch)
                  if (latestDraft && deviceDnsPortDirty[agentId]) {
                    rebased.dns_port = latestDraft.dns_port
                  }
                  deviceDraftsById[agentId] = rebased
                  break
                }
                intendedSnapshot = applyDevicePatch(freshBase, attemptPatch)
                const mergedDraft: DeviceControlDraft = {
                  ...intendedSnapshot,
                  group_selections: { ...intendedSnapshot.group_selections },
                  custom_rules: [...intendedSnapshot.custom_rules],
                }
                if (latestDraft && deviceDnsPortDirty[agentId]) {
                  mergedDraft.dns_port = latestDraft.dns_port
                }
                deviceDraftsById[agentId] = mergedDraft
                continue
              } catch (fetchErr) {
                err = fetchErr
              }
            }

            terminalFailure = true
            pendingDeviceSaves.delete(agentId)
            pendingDevicePatches.delete(agentId)
            delete deviceDnsPortDirty[agentId]
            const authoritativeGw = vpnStore.gatewaysById[agentId]
            if (authoritativeGw) {
              hydrateDeviceDraft(authoritativeGw, true)
            }
            if (selectedDeviceId.value === agentId) {
              const finalStatus = (err as { status?: number } | null)?.status
              devicePushError.value =
                finalStatus === 409
                  ? t('mh.vpn.device.conflictError')
                  : err instanceof Error
                    ? err.message
                    : String(err)
            }
            break
          }
        }
      } finally {
        if (isCurrentGeneration(gen, pinnedTenantId)) {
          devicePushInFlight[agentId] = false
        }
      }
      if (terminalFailure) {
        break
      }
    }
  }

  const promise = runLoop().finally(() => {
    const cur = deviceActiveSaveLoopById.get(agentId)
    if (cur?.promise === promise) {
      deviceActiveSaveLoopById.delete(agentId)
    }
  })
  deviceActiveSaveLoopById.set(agentId, { gen, promise })
  return promise
}

function mutateSelectedDeviceAndPush(patch: DeviceConfigPatch) {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid)) return
  const draft = deviceDraftsById[aid]
  if (!draft) return
  const next = applyDevicePatch(draft, patch)
  next.editSeq = draft.editSeq + 1
  deviceDraftsById[aid] = next
  void saveDeviceConfig(aid, patch).catch(() => {})
}

function onToggleSelectedDevicePower() {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid)) return
  const draft = deviceDraftsById[aid]
  if (!draft) return
  const currentlyRunning = draft.enabled && draft.gateway_mode !== 'off'
  if (currentlyRunning) {
    const patch: DeviceConfigPatch = { enabled: false }
    if (draft.gateway_mode === 'router_mix' && !selectedDeviceSupportsRouterMix.value) {
      patch.gateway_mode = 'off'
    }
    mutateSelectedDeviceAndPush(patch)
  } else {
    const patch: DeviceConfigPatch = { enabled: true }
    if (
      draft.gateway_mode === 'off' ||
      (draft.gateway_mode === 'router_mix' && !selectedDeviceSupportsRouterMix.value)
    ) {
      patch.gateway_mode = 'proxy'
    }
    mutateSelectedDeviceAndPush(patch)
  }
}

function onSelectedDeviceGatewayModeChange(mode: VpnGatewayMode) {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid)) return
  if (!selectedDeviceOnline.value) return
  if (mode === 'router_mix' && !selectedDeviceSupportsRouterMix.value) return
  const draft = deviceDraftsById[aid]
  if (!draft || draft.gateway_mode === mode) return
  mutateSelectedDeviceAndPush({ gateway_mode: mode })
}

function onSelectedDeviceSettingChange(
  patch: Partial<
    Pick<
      DeviceControlDraft,
      'cn_bypass' | 'adblock_enabled' | 'ipv6_redir' | 'allow_lan_proxy' | 'lan_fail_policy'
    >
  >,
) {
  mutateSelectedDeviceAndPush(patch)
}

function onSelectedDeviceDnsPortInput(raw: string | number) {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid)) return
  const draft = deviceDraftsById[aid]
  if (!draft) return
  deviceDnsPortDirty[aid] = true
  const parsed = Number(raw)
  if (raw !== '' && Number.isFinite(parsed)) {
    draft.dns_port = parsed
  }
}

function onSelectedDeviceDnsPortCommit() {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid)) return
  const draft = deviceDraftsById[aid]
  if (!draft) return
  const clamped = Math.max(1, Math.min(65535, Math.round(Number(draft.dns_port) || 5353)))
  const wasDirty = Boolean(deviceDnsPortDirty[aid])
  delete deviceDnsPortDirty[aid]
  if (!wasDirty && clamped === vpnStore.gatewaysById[aid]?.dns_port) {
    draft.dns_port = clamped
    return
  }
  mutateSelectedDeviceAndPush({ dns_port: clamped })
}

function pushSelectedDeviceSettingsNow() {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid)) return
  const draft = deviceDraftsById[aid]
  if (!draft) return
  const clamped = Math.max(1, Math.min(65535, Math.round(Number(draft.dns_port) || 5353)))
  delete deviceDnsPortDirty[aid]
  mutateSelectedDeviceAndPush({ dns_port: clamped })
}

function isExitSelectedInDraft(nodeId: string): boolean {
  return selectedDeviceExitScopeDraftIds.value.includes(nodeId)
}

function toggleSelectedDeviceExitScope(nodeId: string) {
  const aid = selectedDeviceId.value
  if (!aid || !hydratedDeviceIds.has(aid) || selectedDeviceExitScopeSaving.value) return
  const current =
    aid in deviceExitScopeDraftsById
      ? [...deviceExitScopeDraftsById[aid]]
      : [...selectedDeviceSavedExitScopeIds.value]
  const next = current.includes(nodeId)
    ? current.filter((id) => id !== nodeId)
    : [...current, nodeId]
  deviceExitScopeDraftsById[aid] = next
  deviceExitScopeDirtyById[aid] = !sameExitScopeSet(next, selectedDeviceSavedExitScopeIds.value)
  deviceExitScopeErrorById[aid] = null
  deviceExitScopeNoticeById[aid] = null
}

async function applySelectedDeviceExitScope(explicitIds?: string[]): Promise<void> {
  const tid = tenantId.value
  const aid = selectedDeviceId.value
  const gen = tenantGeneration
  if (!tid || !aid || !hydratedDeviceIds.has(aid) || deviceExitScopeSavingById[aid]) return
  const targetIds = normalizeExitScopeIds(
    explicitIds !== undefined
      ? explicitIds
      : aid in deviceExitScopeDraftsById
        ? deviceExitScopeDraftsById[aid]
        : selectedDeviceSavedExitScopeIds.value,
  )
  // P2 #11: Do NOT overwrite `deviceExitScopeDraftsById[aid]` before the PUT
  // succeeds so a failed Inherit All / Apply leaves the editor reflecting the
  // existing draft/server restriction cleanly.
  deviceExitScopeSavingById[aid] = true
  deviceExitScopeErrorById[aid] = null
  deviceExitScopeNoticeById[aid] = null
  try {
    const saved = await vpnStore.saveDeviceExitScope(tid, aid, targetIds)
    if (!isCurrentGeneration(gen, tid)) return
    const finalIds = normalizeExitScopeIds(
      Array.isArray(saved.allowed_exit_node_ids) ? saved.allowed_exit_node_ids : targetIds,
    )
    deviceExitScopeDraftsById[aid] = finalIds
    deviceExitScopeDirtyById[aid] = false
    deviceExitScopeNoticeById[aid] =
      finalIds.length === 0
        ? t('mh.vpn.device.exitScopeSavedInherit')
        : t('mh.vpn.device.exitScopeSavedCount', { count: finalIds.length })
  } catch (err) {
    if (!isCurrentGeneration(gen, tid)) return
    deviceExitScopeErrorById[aid] = err instanceof Error ? err.message : String(err)
  } finally {
    if (isCurrentGeneration(gen, tid)) {
      deviceExitScopeSavingById[aid] = false
    }
  }
}

function inheritAllSelectedDeviceExits() {
  void applySelectedDeviceExitScope([])
}

async function copyDeviceProxyEnv() {
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(selectedDeviceProxyEnvCmd.value)
    }
  } catch {
    // Ignore clipboard API denial in restricted contexts
  }
  copyProxyEnvCopied.value = true
  if (copyProxyEnvTimer !== null) {
    clearTimeout(copyProxyEnvTimer)
  }
  copyProxyEnvTimer = setTimeout(() => {
    copyProxyEnvTimer = null
    copyProxyEnvCopied.value = false
  }, 2000)
}

async function loadAll(
  tid: string,
  gen = tenantGeneration,
  opts: { recheckAdminGrant?: boolean } = {},
) {
  if (!tid || !isCurrentGeneration(gen, tid)) return
  const topo = await vpnStore.fetchTopology(tid)
  if (!topo || !isCurrentGeneration(gen, tid)) return
  hydrateProfile(topo.profile ?? null)

  // Validate deep-linked or retained selectedDeviceId against this tenant's manageable devices.
  const activeDev = selectedDeviceId.value
  let validDeviceId = ''
  if (activeDev) {
    if (topo.manageable_gateways.some((g) => g.agent_id === activeDev)) {
      validDeviceId = activeDev
    } else {
      selectedDeviceId.value = ''
      syncDeviceQueryParam('')
    }
  }

  await Promise.all([
    vpnStore.fetchTemplates(tid).catch(() => {}),
    vpnStore.fetchUserMatrix(tid, { silentUnsupported: true }).catch(() => {}),
    ensureActiveTemplateLoaded(tid, profileDraft.template_preset, false, gen),
    validDeviceId ? loadSelectedDevice(tid, validDeviceId, gen) : Promise.resolve(),
  ])
  if (!isCurrentGeneration(gen, tid)) return
  if (isSuperAdminConsole.value && vpnStore.isAdmin) {
    const allowLegacyRecheck = Boolean(opts.recheckAdminGrant && topo.can_manage_admin === undefined)
    if (vpnStore.canManageAdmin || allowLegacyRecheck) {
      await vpnStore.fetchAdminData(tid, { allowLegacyRecheck }).catch(() => {})
      if (!isCurrentGeneration(gen, tid)) return
      if (!vpnStore.isAdmin || !vpnStore.canManageAdmin) {
        vpnStore.clearAdminState()
      }
    } else {
      vpnStore.clearAdminState()
    }
  } else {
    // Non-PersonalWeb sessions (:443 personal web) NEVER call /vpn/admin/* endpoints.
    vpnStore.clearAdminState()
  }
}

async function refreshAll() {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  await loadAll(pinnedTenantId, gen, { recheckAdminGrant: true })
}

const PROXY_PROBE_CONCURRENCY = 6

function canonicalProbeTarget(raw: string): string {
  return raw.replace(/^proxy:/i, '').replace(/^📍\s*/, '').trim()
}

function testingAliasesFor(member: string): string[] {
  const cleaned = member.replace(/^proxy:/i, '').trim()
  if (!cleaned || isPresetProxyName(cleaned)) return []
  const stripped = cleaned.replace(/^📍\s*/, '').trim()
  const keys = new Set<string>([cleaned])
  if (stripped && stripped !== cleaned) keys.add(stripped)
  const matchedExit = exitByIdMap.value.get(stripped) ?? exitByNameMap.value.get(stripped)
  if (matchedExit) {
    keys.add(matchedExit.name)
    keys.add(`📍 ${matchedExit.name}`)
  } else if (cleaned.startsWith('📍') && stripped) {
    keys.add(`📍 ${stripped}`)
  }
  return [...keys]
}

function bumpMemberProbeEpoch(member: string): number {
  const key = canonicalProbeTarget(member)
  const next = (memberProbeEpochs.get(key) ?? 0) + 1
  memberProbeEpochs.set(key, next)
  return next
}

function isCurrentMemberEpoch(member: string, token: number): boolean {
  return memberProbeEpochs.get(canonicalProbeTarget(member)) === token
}

function isMemberCurrentlyTesting(member: string): boolean {
  return testingAliasesFor(member).some((key) => testingNodeMap.value[key] === true)
}

function markNodesTesting(members: string[], testing: boolean) {
  const cur = testingNodeMap.value
  let changed = false
  const next = { ...cur }
  for (const member of members) {
    for (const key of testingAliasesFor(member)) {
      if (testing) {
        if (next[key] !== true) {
          next[key] = true
          changed = true
        }
      } else if (Object.prototype.hasOwnProperty.call(next, key)) {
        delete next[key]
        changed = true
      }
    }
  }
  if (changed) {
    testingNodeMap.value = next
  }
}

function updateLiveLatency(rawTarget: string, value: number | null, opts: { onlyIfAbsent?: boolean } = {}) {
  const next = { ...liveNodeLatencies.value }
  setLatencyAliases(next, rawTarget, value, opts)
  liveNodeLatencies.value = next
}

function probeItemMatchesMember(item: VpnGatewayProbeItem, member: string): boolean {
  const itemRaw = (item.target_id || '').replace(/^proxy:/i, '').trim()
  const memberRaw = member.replace(/^proxy:/i, '').trim()
  if (!itemRaw || !memberRaw) return false
  if (itemRaw === memberRaw) return true
  const itemStripped = canonicalProbeTarget(itemRaw)
  const memberStripped = canonicalProbeTarget(memberRaw)
  if (itemStripped === memberStripped) return true
  const resolvedItem = canonicalProbeTarget(resolveNodeName(itemStripped))
  const resolvedMember = canonicalProbeTarget(resolveNodeName(memberStripped))
  return Boolean(resolvedItem && resolvedItem === resolvedMember)
}

function isTimeoutErrorText(err: string | null | undefined): boolean {
  if (!err) return false
  return /timeout|timed?\s*out|deadline/i.test(err)
}

function isMeasuredProbeItem(item: VpnGatewayProbeItem): boolean {
  return (
    item.ok &&
    typeof item.rtt_ms === 'number' &&
    Number.isFinite(item.rtt_ms) &&
    item.rtt_ms > 0 &&
    item.rtt_ms <= IMPLAUSIBLE_DELAY_MS
  )
}

function isTransientProbeTimeout(
  matchedItem: VpnGatewayProbeItem | null,
  answer: VpnGatewayProbeAnswer | null | undefined,
): boolean {
  if (!answer) return false
  if (matchedItem) {
    if (isMeasuredProbeItem(matchedItem)) return false
    if (matchedItem.error && !isTimeoutErrorText(matchedItem.error)) return false
    return true
  }
  return isTimeoutErrorText(answer.error)
}

function ingestProbeAnswer(
  member: string,
  answer: VpnGatewayProbeAnswer | null | undefined,
  matchedItem: VpnGatewayProbeItem | null,
) {
  const next = { ...liveNodeLatencies.value }
  const items = Array.isArray(answer?.results) ? answer.results : []

  // Gracefully ingest multi-item replies from older gateways/mocks as well as single-node replies.
  for (const item of items) {
    if (!item?.target_id) continue
    if (isMeasuredProbeItem(item)) {
      setLatencyAliases(next, item.target_id, item.rtt_ms as number)
    } else if (!item.ok) {
      const isSelf = probeItemMatchesMember(item, member)
      setLatencyAliases(next, item.target_id, null, { onlyIfAbsent: !isSelf })
    }
  }

  if (matchedItem) {
    setLatencyAliases(next, member, isMeasuredProbeItem(matchedItem) ? (matchedItem.rtt_ms as number) : null)
  } else {
    setLatencyAliases(next, member, null)
  }

  liveNodeLatencies.value = next
}

async function probeSingleMemberWithRetry(
  pinnedTenantId: string,
  agentId: string,
  member: string,
  gen: number,
  pGen: number,
  token: number,
  onRetry?: () => void,
): Promise<void> {
  const attempt = async (): Promise<VpnGatewayProbeAnswer | null> => {
    try {
      return await vpnStore.probeGateway(pinnedTenantId, agentId, {
        group_or_exits: [`proxy:${member}`],
        timeout_ms: DEFAULT_PROXY_PROBE_TIMEOUT_MS,
      })
    } catch {
      return null
    }
  }

  let answer = await attempt()
  if (!isCurrentProbeScope(gen, pinnedTenantId, pGen) || !isCurrentMemberEpoch(member, token)) return

  let items = Array.isArray(answer?.results) ? answer.results : []
  let matched = items.find((item) => probeItemMatchesMember(item, member)) ?? null

  // Exact Clash Verge Rev behavior: 1 silent retry on transient timeout, freeing its pool slot first.
  if (isTransientProbeTimeout(matched, answer)) {
    onRetry?.()
    answer = await attempt()
    if (!isCurrentProbeScope(gen, pinnedTenantId, pGen) || !isCurrentMemberEpoch(member, token)) return
    items = Array.isArray(answer?.results) ? answer.results : []
    matched = items.find((item) => probeItemMatchesMember(item, member)) ?? null
  }

  ingestProbeAnswer(member, answer, matched)
  markNodesTesting([member], false)
}

function collectProbeTargets(groupName?: string): string[] {
  const trimmedGroup = typeof groupName === 'string' ? groupName.trim() : ''
  const seen = new Set<string>()
  const targets: string[] = []
  const pushTarget = (opt: string) => {
    const cleaned = opt.trim()
    if (!cleaned || isPresetProxyName(cleaned) || seen.has(cleaned)) return
    seen.add(cleaned)
    targets.push(cleaned)
  }

  if (trimmedGroup) {
    const group = resolvedHomeGroups.value.find((g) => g.name === trimmedGroup)
    if (group) {
      for (const opt of group.options) {
        pushTarget(opt)
      }
    } else {
      pushTarget(trimmedGroup)
    }
    return targets
  }

  for (const group of resolvedHomeGroups.value) {
    for (const opt of group.options) {
      pushTarget(opt)
    }
  }
  if (!targets.length) {
    for (const exit of effectiveDeviceProxiesTopology.value?.exits ?? vpnStore.exits) {
      pushTarget(`📍 ${exit.name}`)
    }
  }
  return targets
}

async function testAllProxies(groupName?: string) {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  const pGen = probeGeneration
  const targetGw = probeTargetGateway.value
  if (!pinnedTenantId || !targetGw || !vpnStore.exits.length || !isCurrentProbeScope(gen, pinnedTenantId, pGen)) {
    return
  }

  const targets = collectProbeTargets(groupName)
  if (!targets.length) return

  probingAll.value = true
  activeBatchCount.value += 1

  const targetTokens = new Map<string, number>()
  for (const member of targets) {
    targetTokens.set(member, bumpMemberProbeEpoch(member))
  }
  // Immediately mark ALL target nodes as testing so every card shows an inline spinner right away.
  markNodesTesting(targets, true)

  const actualConcurrency = Math.min(PROXY_PROBE_CONCURRENCY, targets.length)
  let index = 0
  let detached = 0

  const worker = async (): Promise<void> => {
    if (!isCurrentProbeScope(gen, pinnedTenantId, pGen)) return
    const member = targets[index++]
    if (!member) return
    const token = targetTokens.get(member)!
    let next: Promise<void> | undefined

    try {
      await probeSingleMemberWithRetry(
        pinnedTenantId,
        targetGw.agent_id,
        member,
        gen,
        pGen,
        token,
        () => {
          if (!isCurrentProbeScope(gen, pinnedTenantId, pGen)) return
          if (detached >= actualConcurrency) return
          detached += 1
          next = worker()
        },
      )
    } catch {
      if (isCurrentProbeScope(gen, pinnedTenantId, pGen) && isCurrentMemberEpoch(member, token)) {
        updateLiveLatency(member, null)
        markNodesTesting([member], false)
      }
    }

    if (next) detached = Math.max(0, detached - 1)
    return next ?? worker()
  }

  const workers: Promise<void>[] = []
  for (let i = 0; i < actualConcurrency; i++) {
    workers.push(worker())
  }

  try {
    await Promise.all(workers)
  } finally {
    if (isCurrentProbeScope(gen, pinnedTenantId, pGen)) {
      activeBatchCount.value = Math.max(0, activeBatchCount.value - 1)
      if (activeBatchCount.value === 0) {
        probingAll.value = false
      }
    }
  }
}

async function testSingleProxy(_groupName: string, memberName: string) {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  const pGen = probeGeneration
  const targetGw = probeTargetGateway.value
  const member = (memberName ?? '').trim()
  if (
    !member ||
    isPresetProxyName(member) ||
    !pinnedTenantId ||
    !targetGw ||
    !isCurrentProbeScope(gen, pinnedTenantId, pGen) ||
    isMemberCurrentlyTesting(member)
  ) {
    return
  }

  const token = bumpMemberProbeEpoch(member)
  markNodesTesting([member], true)
  try {
    await probeSingleMemberWithRetry(pinnedTenantId, targetGw.agent_id, member, gen, pGen, token)
  } catch {
    if (isCurrentProbeScope(gen, pinnedTenantId, pGen) && isCurrentMemberEpoch(member, token)) {
      updateLiveLatency(member, null)
      markNodesTesting([member], false)
    }
  }
}

async function syncActiveTemplate(throwOnError = false) {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  if (throwOnError) {
    await vpnStore.fetchTemplates(pinnedTenantId)
  } else {
    await vpnStore.fetchTemplates(pinnedTenantId).catch(() => {})
  }
  if (!isCurrentGeneration(gen, pinnedTenantId)) return
  await ensureActiveTemplateLoaded(pinnedTenantId, normalizedPreset.value, true, gen, throwOnError)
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
  if (isDeviceMode.value) {
    const aid = selectedDeviceId.value
    if (!aid || !hydratedDeviceIds.has(aid)) return
    const draft = deviceDraftsById[aid]
    if (!draft || draft.route_mode === mode) return
    mutateSelectedDeviceAndPush({ route_mode: mode })
    return
  }
  if (profileDraft.route_mode === mode) return
  profileDraft.route_mode = mode
  markDraftEdited()
  void saveProfile().catch(() => {})
}

let deviceTemplatePresetSeq = 0

async function onTemplatePresetChange(nextId: string) {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !isCurrentGeneration(gen, pinnedTenantId)) return
  const norm = normalizeTemplatePreset(nextId)
  if (isDeviceMode.value) {
    const aid = selectedDeviceId.value
    if (!aid || !hydratedDeviceIds.has(aid)) return
    const draft = deviceDraftsById[aid]
    if (!draft) return
    const presetSeq = ++deviceTemplatePresetSeq
    draft.template_preset = norm
    draft.editSeq += 1
    if (norm !== NONE_TEMPLATE_PRESET) {
      await ensureActiveTemplateLoaded(pinnedTenantId, norm, false, gen)
      if (
        presetSeq !== deviceTemplatePresetSeq ||
        !isCurrentGeneration(gen, pinnedTenantId) ||
        selectedDeviceId.value !== aid ||
        !hydratedDeviceIds.has(aid)
      ) {
        return
      }
    }
    await saveDeviceConfig(aid, { template_preset: norm }).catch(() => {})
    return
  }
  const presetSeq = ++deviceTemplatePresetSeq
  profileDraft.template_preset = norm
  markDraftEdited()
  if (norm !== NONE_TEMPLATE_PRESET) {
    await ensureActiveTemplateLoaded(pinnedTenantId, norm, false, gen)
    if (presetSeq !== deviceTemplatePresetSeq || !isCurrentGeneration(gen, pinnedTenantId)) return
  }
  await saveProfile().catch(() => {})
}

function onGroupSelectionsChange(nextSelections: Record<string, string>) {
  if (isDeviceMode.value) {
    const aid = selectedDeviceId.value
    if (!aid || !hydratedDeviceIds.has(aid)) return
    const draft = deviceDraftsById[aid]
    if (!draft) return
    const groupPatch: Record<string, string | undefined> = {}
    const allKeys = new Set([
      ...Object.keys(draft.group_selections),
      ...Object.keys(nextSelections),
    ])
    for (const key of allKeys) {
      if (draft.group_selections[key] !== nextSelections[key]) {
        groupPatch[key] = nextSelections[key]
      }
    }
    if (Object.keys(groupPatch).length === 0) return
    mutateSelectedDeviceAndPush({ group_selections: groupPatch })
    return
  }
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

function buildSubmittedCustomRuleLine(): string {
  const rawInput = newCustomRule.value.trim()
  if (rawInput.includes(',')) {
    return rawInput
  }
  const type = newCustomRuleType.value.trim().toUpperCase() || 'DOMAIN-SUFFIX'
  const policy = String(newCustomRulePolicy.value || '').trim() || 'DIRECT'
  if (type === 'MATCH') {
    return `MATCH,${policy}`
  }
  return `${type},${rawInput},${policy}`
}

function addCustomRule() {
  if (isDeviceMode.value && (!selectedDeviceId.value || !hydratedDeviceIds.has(selectedDeviceId.value))) {
    return
  }
  const candidate = buildSubmittedCustomRuleLine()
  const existingRules = activeCustomRules.value
  const validation = validateVpnCustomRuleLine(candidate, existingRules.length)
  if (!validation.ok) {
    customRuleError.value = formatCustomRuleError(validation.code, validation.detail)
    return
  }
  customRuleError.value = null
  if (isDeviceMode.value) {
    if (!existingRules.includes(validation.normalized)) {
      mutateSelectedDeviceAndPush({
        custom_rules_ops: [{ op: 'add', rule: validation.normalized }],
      })
    }
    newCustomRule.value = ''
    return
  }
  if (!profileDraft.custom_rules.includes(validation.normalized)) {
    profileDraft.custom_rules = [validation.normalized, ...profileDraft.custom_rules]
    markDraftEdited()
    void saveProfile().catch(() => {})
  }
  newCustomRule.value = ''
}

function removeCustomRule(raw: string) {
  if (isDeviceMode.value) {
    if (!selectedDeviceId.value || !hydratedDeviceIds.has(selectedDeviceId.value)) return
    mutateSelectedDeviceAndPush({
      custom_rules_ops: [{ op: 'remove', rule: raw }],
    })
    return
  }
  profileDraft.custom_rules = profileDraft.custom_rules.filter((r) => r !== raw)
  markDraftEdited()
  void saveProfile().catch(() => {})
}

function applyProviderUpdatePayload(
  name: string,
  payload: VpnRuleProviderEntry | { providers?: Record<string, VpnRuleProviderEntry> | VpnRuleProviderEntry[]; rule_providers?: Record<string, VpnRuleProviderEntry> | VpnRuleProviderEntry[] } | void,
) {
  const nowIso = new Date().toISOString()
  const next = { ...liveRuleProviders.value }
  if (payload && typeof payload === 'object') {
    const mapOrArr =
      ('providers' in payload ? payload.providers : undefined) ??
      ('rule_providers' in payload ? payload.rule_providers : undefined)
    if (mapOrArr) {
      const entries: [string, VpnRuleProviderEntry][] = Array.isArray(mapOrArr)
        ? mapOrArr.map((item, idx) => [String(item?.name || `${name}-${idx}`), item])
        : Object.entries(mapOrArr)
      for (const [k, v] of entries) {
        if (v && typeof v === 'object') {
          next[k] = { ...next[k], ...v, updated_at: v.updated_at ?? v.updatedAt ?? nowIso }
        }
      }
      liveRuleProviders.value = next
      return
    }
    const single = payload as VpnRuleProviderEntry
    next[name] = {
      ...next[name],
      ...single,
      name: single.name || name,
      updated_at: single.updated_at ?? single.updatedAt ?? nowIso,
    }
    liveRuleProviders.value = next
    return
  }
  next[name] = {
    ...next[name],
    name,
    updated_at: nowIso,
  }
  liveRuleProviders.value = next
}

async function updateRuleProvider(name: string) {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !name || !isCurrentGeneration(gen, pinnedTenantId)) return
  if (updatingProviders[name]) return
  const targetGw = probeTargetGateway.value
  if (!targetGw) {
    providerUpdateNotice.value = isDeviceMode.value
      ? t('mh.vpn.device.probeOfflineHint')
      : t('mh.vpn.rules.providersNoRuntimeHint')
    return
  }
  updatingProviders[name] = true
  providerUpdateNotice.value = null
  try {
    const res = await vpnApi.updateGatewayRuleProvider(pinnedTenantId, targetGw.agent_id, name)
    if (!isCurrentGeneration(gen, pinnedTenantId)) return
    applyProviderUpdatePayload(name, res)
    providerUpdateNotice.value = t('mh.vpn.rules.providersUpdatedOne', { name })
  } catch (err) {
    if (!isCurrentGeneration(gen, pinnedTenantId)) return
    const status = (err as { status?: number } | null)?.status
    if (status === 404 || status === 405 || status === 501) {
      try {
        await syncActiveTemplate(true)
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        providerUpdateNotice.value = t('mh.vpn.rules.providersFallbackSynced')
      } catch (syncErr) {
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        providerUpdateNotice.value = syncErr instanceof Error ? syncErr.message : String(syncErr)
      }
    } else {
      providerUpdateNotice.value = err instanceof Error ? err.message : String(err)
    }
  } finally {
    if (isCurrentGeneration(gen, pinnedTenantId)) {
      updatingProviders[name] = false
    }
  }
}

async function updateAllRuleProviders() {
  const pinnedTenantId = tenantId.value
  const gen = tenantGeneration
  if (!pinnedTenantId || !ruleProviders.value.length || !isCurrentGeneration(gen, pinnedTenantId)) {
    return
  }
  const targetGw = probeTargetGateway.value
  if (!targetGw) {
    providerUpdateNotice.value = isDeviceMode.value
      ? t('mh.vpn.device.probeOfflineHint')
      : t('mh.vpn.rules.providersNoRuntimeHint')
    return
  }
  updatingAllProviders.value = true
  providerUpdateNotice.value = null
  let fallbackUnsupported = false
  let updatedCount = 0
  let failedCount = 0
  let firstError = ''
  const names = ruleProviders.value.map((p) => p.name)
  try {
    for (const name of names) {
      if (!isCurrentGeneration(gen, pinnedTenantId)) return
      updatingProviders[name] = true
      try {
        const res = await vpnApi.updateGatewayRuleProvider(pinnedTenantId, targetGw.agent_id, name)
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        applyProviderUpdatePayload(name, res)
        updatedCount += 1
      } catch (err) {
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        const status = (err as { status?: number } | null)?.status
        if (status === 404 || status === 405 || status === 501) {
          fallbackUnsupported = true
          break
        }
        failedCount += 1
        if (!firstError) {
          firstError = err instanceof Error ? err.message : String(err)
        }
      } finally {
        if (isCurrentGeneration(gen, pinnedTenantId)) {
          updatingProviders[name] = false
        }
      }
    }
    if (!isCurrentGeneration(gen, pinnedTenantId)) return
    if (fallbackUnsupported) {
      try {
        await syncActiveTemplate(true)
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        providerUpdateNotice.value = t('mh.vpn.rules.providersFallbackSynced')
      } catch (syncErr) {
        if (!isCurrentGeneration(gen, pinnedTenantId)) return
        providerUpdateNotice.value = syncErr instanceof Error ? syncErr.message : String(syncErr)
      }
    } else if (failedCount > 0 && updatedCount === 0) {
      providerUpdateNotice.value = firstError || t('mh.vpn.rules.providersUpdatedAll', { count: 0 })
    } else if (failedCount > 0) {
      providerUpdateNotice.value = `${t('mh.vpn.rules.providersUpdatedAll', { count: updatedCount })} (${failedCount} failed${firstError ? `: ${firstError}` : ''})`
    } else {
      providerUpdateNotice.value = t('mh.vpn.rules.providersUpdatedAll', { count: updatedCount })
    }
  } finally {
    if (isCurrentGeneration(gen, pinnedTenantId)) {
      for (const name of names) {
        updatingProviders[name] = false
      }
      updatingAllProviders.value = false
    }
  }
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
            if (status !== 409 && draftEditSeq === attemptEditSeq && loadedProfileBaseline.value) {
              applyFieldsToProfileDraft(loadedProfileBaseline.value)
            }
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

watch(activeTab, () => {
  if (!isActive.value) return
  const tid = tenantId.value
  const aid = selectedDeviceId.value
  if (!tid || !aid) return
  scheduleSelectedDevicePollIfNeeded(tid, aid, vpnStore.gatewaysById[aid], tenantGeneration)
})

watch(selectedDeviceId, (aid) => {
  probeGeneration += 1
  devicePollGeneration += 1
  devicePollConsecutiveErrors = 0
  clearDevicePollTimer()
  connectionDisplayLimit.value = 100
  for (const key of Object.keys(deviceDnsPortDirty)) {
    delete deviceDnsPortDirty[key]
  }
  probingAll.value = false
  activeBatchCount.value = 0
  testingNodeMap.value = {}
  liveNodeLatencies.value = {}
  memberProbeEpochs.clear()
  devicePushError.value = null
  deviceSavedNotice.value = null
  customRuleError.value = null
  copyProxyEnvCopied.value = false
  if (!aid || !isActive.value) return
  const tid = tenantId.value
  if (!tid) return
  // Wait for topology validation if topology for this tenant hasn't arrived yet; loadAll() will hydrate it.
  if (vpnStore.activeTenantId !== tid || !vpnStore.topology) return
  void loadSelectedDevice(tid, aid, tenantGeneration)
})

function syncDeviceFromRoute() {
  const fromQuery = queryDeviceFromRoute()
  if (fromQuery === selectedDeviceId.value) return
  if (
    !fromQuery ||
    !vpnStore.topology ||
    vpnStore.manageableGateways.some((g) => g.agent_id === fromQuery)
  ) {
    selectedDeviceId.value = fromQuery
  } else {
    selectedDeviceId.value = ''
  }
}

function syncAdminFromRoute(raw: unknown) {
  const sub = queryAdminSubTabFromRoute()
  if (sub && sub !== adminSubTab.value) {
    adminSubTab.value = sub
  }
  applyAdminQueryToSuperAdminTabs(raw)
}

function syncTabFromRoute() {
  const qTab = queryTabFromRoute()
  if (qTab) {
    activeTab.value = qTab
  }
}

watch(
  () => route.query?.device,
  () => {
    if (!isActive.value) return
    syncDeviceFromRoute()
  },
)

watch(
  () => route.query?.admin,
  (raw) => {
    if (!isActive.value) return
    syncAdminFromRoute(raw)
  },
)

watch(
  () => route.query?.tab,
  () => {
    if (!isActive.value) return
    syncTabFromRoute()
  },
)

watch(
  () => pairing.generation,
  (nextGen, prevGen) => {
    if (nextGen === prevGen) return
    if (!isActive.value) {
      dirtyPairingWhileInactive = true
      return
    }
    if (!tenantId.value) return
    dirtyPairingWhileInactive = false
    void loadAll(tenantId.value, tenantGeneration, { recheckAdminGrant: true })
  },
)

function resetAndLoadTenant(tid: string) {
  lastLoadedTenantId = tid
  dirtyTenantWhileInactive = false
  dirtyPairingWhileInactive = false
  tenantGeneration += 1
  probeGeneration += 1
  devicePollGeneration += 1
  devicePollConsecutiveErrors = 0
  clearDevicePollTimer()
  draftEditSeq = 0
  saveSeq = 0
  pendingSaveTarget = null
  deviceSaveSeqById.clear()
  pendingDevicePatches.clear()
  pendingDeviceSaves.clear()
  deviceActiveSaveLoopById.clear()
  hydratedDeviceIds.clear()
  for (const key of Object.keys(deviceLoadErrorById)) {
    delete deviceLoadErrorById[key]
  }
  for (const key of Object.keys(deviceDnsPortDirty)) {
    delete deviceDnsPortDirty[key]
  }
  for (const key of Object.keys(deviceDraftsById)) {
    delete deviceDraftsById[key]
  }
  for (const key of Object.keys(deviceExitScopeDraftsById)) {
    delete deviceExitScopeDraftsById[key]
  }
  for (const key of Object.keys(deviceExitScopeDirtyById)) {
    delete deviceExitScopeDirtyById[key]
  }
  for (const key of Object.keys(deviceExitScopeSavingById)) {
    delete deviceExitScopeSavingById[key]
  }
  for (const key of Object.keys(deviceExitScopeErrorById)) {
    delete deviceExitScopeErrorById[key]
  }
  for (const key of Object.keys(deviceExitScopeNoticeById)) {
    delete deviceExitScopeNoticeById[key]
  }
  for (const key of Object.keys(devicePushInFlight)) {
    delete devicePushInFlight[key]
  }
  devicePushError.value = null
  deviceSavedNotice.value = null
  copyProxyEnvCopied.value = false
  selectedDeviceId.value = queryDeviceFromRoute()
  probingAll.value = false
  activeBatchCount.value = 0
  testingNodeMap.value = {}
  liveNodeLatencies.value = {}
  memberProbeEpochs.clear()
  profileSavedNotice.value = null
  customRuleError.value = null
  connectionSearch.value = ''
  connectionDisplayLimit.value = 100
  rulesSubTab.value = 'rules'
  showAddRuleForm.value = false
  newCustomRuleType.value = 'DOMAIN-SUFFIX'
  newCustomRule.value = ''
  newCustomRulePolicy.value = 'DIRECT'
  providerSearch.value = ''
  liveRuleProviders.value = {}
  updatingAllProviders.value = false
  providerUpdateNotice.value = null
  for (const key of Object.keys(updatingProviders)) {
    delete updatingProviders[key]
  }
  quickSelectedGroupName.value = GROUP_NODE_SELECT
  resetMainTab()
  resetRulesSubTab()
  proxiesTabVisited.value = renderedActiveTab.value === 'proxies'
  throughputSamples.value = []
  lastThroughputSource = 'none'
  resetSiteChecks()
  resetAdminTemplateDraft()
  resetProfileDraftToDefaults()
  if (tid) {
    void loadAll(tid, tenantGeneration)
  } else {
    vpnStore.reset()
  }
}

watch(
  tenantId,
  (tid) => {
    if (!isActive.value) {
      if (tid !== lastLoadedTenantId) dirtyTenantWhileInactive = true
      return
    }
    resetAndLoadTenant(tid)
  },
  { immediate: true },
)

onMounted(() => {
  attachVisibilityListener()
})

onDeactivate(() => {
  clearDevicePollTimer()
  detachVisibilityListener()
})

onActivate(() => {
  attachVisibilityListener()
  syncDeviceFromRoute()
  syncAdminFromRoute(route.query?.admin)
  syncTabFromRoute()
  const tid = tenantId.value
  if (tid !== lastLoadedTenantId || (dirtyTenantWhileInactive && !tid)) {
    resetAndLoadTenant(tid)
    return
  }
  dirtyTenantWhileInactive = false
  if (dirtyPairingWhileInactive && tid) {
    dirtyPairingWhileInactive = false
    void loadAll(tid, tenantGeneration, { recheckAdminGrant: true })
    return
  }
  const aid = selectedDeviceId.value
  if (tid && aid) {
    devicePollConsecutiveErrors = 0
    scheduleSelectedDevicePollIfNeeded(tid, aid, vpnStore.gatewaysById[aid], tenantGeneration)
  }
})

onUnmounted(() => {
  isUnmounted = true
  tenantGeneration += 1
  probeGeneration += 1
  devicePollGeneration += 1
  pendingSaveTarget = null
  pendingDeviceSaves.clear()
  pendingDevicePatches.clear()
  clearDevicePollTimer()
  if (copyProxyEnvTimer !== null) {
    clearTimeout(copyProxyEnvTimer)
    copyProxyEnvTimer = null
  }
  detachVisibilityListener()
  resetSiteChecks()
})
</script>

<style scoped>
/* ── 2-Tier Native MeshHarbor Header ── */
.vpn-header {
  display: flex;
  flex-direction: column;
  gap: 12px;
}

.vpn-header-row {
  display: flex;
  align-items: flex-end;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px 16px;
}

.vpn-title-block {
  min-width: 0;
}

.vpn-page-title {
  margin: 0;
}

.vpn-page-subtitle {
  margin: 4px 0 0;
  font-size: 0.84rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  line-height: 1.4;
}

.vpn-header-actions {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.vpn-live-pill {
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.74rem;
  font-weight: 500;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
}

.vpn-live-pill--online {
  border-color: rgba(var(--v-theme-success), 0.28);
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
}

.vpn-zone-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.73rem;
  font-weight: 500;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-zone-pill--active {
  border-color: rgba(var(--v-theme-primary), 0.28);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.vpn-tabs-bar {
  border-bottom: 1px solid var(--mh-hairline);
}

.vpn-module-tabs {
  margin-bottom: -1px;
}

.vpn-tab-count {
  margin-left: 6px;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 0.7rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.07);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

/* ── Shared Apple Sequoia Surfaces ── */
.vpn-surface {
  border: 1px solid var(--mh-hairline);
  border-radius: var(--mh-radius-lg, 14px);
  padding: 18px 20px;
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  min-width: 0;
}

.vpn-surface--table {
  padding: 0;
  overflow: hidden;
}

.vpn-card-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  margin-bottom: 14px;
}

.vpn-card-title {
  margin: 0;
  font-size: 0.9375rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  line-height: 1.3;
}

.vpn-card-hint {
  margin: -8px 0 14px;
  font-size: 0.8rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  line-height: 1.4;
}

.vpn-count-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 8px;
  border-radius: 6px;
  font-size: 0.74rem;
  font-weight: 600;
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-subtle-meta {
  font-size: 0.75rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-subtle-tag {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 6px;
  font-size: 0.72rem;
  font-weight: 500;
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), 0.82);
}

.vpn-subtle-tag--primary {
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.vpn-subtle-tag--warn {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

/* ── Home Layout: Clash Verge Rev 3-Row Grid ── */
.vpn-home-layout {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.vpn-home-row-2 {
  display: grid;
  grid-template-columns: 1fr;
  gap: 16px;
}

@media (min-width: 960px) {
  .vpn-home-row-2 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.vpn-bento-card {
  display: flex;
  flex-direction: column;
}

.vpn-mode-card {
  box-shadow: inset 3px 0 0 rgba(var(--v-theme-on-surface), 0.16), var(--mh-card-shadow);
}

.vpn-mode-card--online {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-success)), var(--mh-card-shadow);
}

.vpn-inline-status {
  font-size: 0.74rem;
}

.vpn-hero-selection {
  font-size: 1.18rem;
  font-weight: 600;
  letter-spacing: -0.015em;
  line-height: 1.25;
}

.vpn-rtt-pill {
  font-size: 0.78rem;
  font-weight: 600;
}

.vpn-quick-selector-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
}

@media (min-width: 560px) {
  .vpn-quick-selector-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.vpn-card-foot-core {
  margin-top: auto;
  padding: 12px 0 0;
  border-top: 1px solid var(--mh-hairline);
  border-bottom: none;
}

/* ── Card 2: Proxy Mode & Core Runtime ── */
.vpn-mode-segment-block {
  margin-bottom: 12px;
}

.vpn-mode-segmented-full {
  width: 100%;
  display: flex;
}

.vpn-mode-desc {
  margin: 7px 0 0;
  font-size: 0.78rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  line-height: 1.35;
}

.vpn-runtime-list {
  display: flex;
  flex-direction: column;
  margin-top: auto;
  border-top: 1px solid var(--mh-hairline);
}

.vpn-runtime-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px 12px;
  padding: 8px 0;
  border-bottom: 1px solid var(--mh-hairline);
}

.vpn-runtime-row:last-child {
  border-bottom: none;
  padding-bottom: 0;
}

.vpn-runtime-row-key {
  font-size: 0.76rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  flex-shrink: 0;
}

.vpn-runtime-row-val {
  font-size: 0.8rem;
  font-weight: 500;
  min-width: 0;
}

.vpn-runtime-policy-inline {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  justify-content: flex-end;
  gap: 6px 10px;
}

/* ── Row 2: Full-Width Traffic, Sparkline & 6-Tile KPI Grid ── */
.vpn-traffic-full-card {
  display: flex;
  flex-direction: column;
}

.vpn-sparkline-canvas {
  height: 56px;
  margin-bottom: 12px;
  color: rgb(var(--v-theme-primary));
}

.vpn-sparkline-canvas--wide {
  height: 70px;
  margin-bottom: 14px;
}

.vpn-sparkline-svg {
  width: 100%;
  height: 100%;
  display: block;
}

.vpn-kpi-6-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px 16px;
  margin-bottom: 14px;
}

@media (min-width: 680px) {
  .vpn-kpi-6-grid {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
}

@media (min-width: 1120px) {
  .vpn-kpi-6-grid {
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 0;
  }

  .vpn-kpi-tile {
    padding-inline: 14px;
    border-inline-end: 1px solid var(--mh-hairline);
  }

  .vpn-kpi-tile:first-child {
    padding-inline-start: 0;
  }

  .vpn-kpi-tile:last-child {
    padding-inline-end: 0;
    border-inline-end: none;
  }
}

.vpn-kpi-tile {
  min-width: 0;
}

.vpn-metric-label {
  font-size: 0.74rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  margin-bottom: 2px;
}

.vpn-metric-value {
  font-size: 0.94rem;
  font-weight: 600;
  letter-spacing: -0.01em;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.vpn-card-foot {
  margin-top: auto;
  padding-top: 12px;
  border-top: 1px solid var(--mh-hairline);
}

.vpn-multiplier-tag {
  font-size: 0.72rem;
  font-weight: 600;
  padding: 1px 7px;
  border-radius: 6px;
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

/* ── Row 3: Website Quick Check & Exit Overview (Full-Width 2-Column Split) ── */
.vpn-site-geo-split {
  display: grid;
  grid-template-columns: 1fr;
  gap: 16px;
}

@media (min-width: 900px) {
  .vpn-site-geo-split {
    grid-template-columns: minmax(0, 1.45fr) minmax(0, 1fr);
    gap: 0;
  }

  .vpn-site-panel {
    padding-inline-end: 20px;
    border-inline-end: 1px solid var(--mh-hairline);
  }

  .vpn-exit-geo-panel {
    padding-inline-start: 20px;
  }
}

.vpn-site-panel,
.vpn-exit-geo-panel {
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.vpn-site-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(116px, 1fr));
  gap: 8px;
}

.vpn-site-tile {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  justify-content: space-between;
  gap: 6px;
  padding: 9px 11px;
  border-radius: var(--mh-radius, 10px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: inherit;
  cursor: pointer;
  text-align: left;
  transition: border-color 140ms ease, background-color 140ms ease, box-shadow 140ms ease;
}

.vpn-site-tile:hover {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
  box-shadow: var(--mh-card-shadow-hover);
}

.vpn-site-tile:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.vpn-site-tile--checking {
  border-color: rgba(var(--v-theme-primary), 0.35);
}

.vpn-site-tile-head {
  display: flex;
  align-items: center;
  gap: 6px;
  width: 100%;
  min-width: 0;
}

.vpn-site-icon {
  color: rgba(var(--v-theme-on-surface), 0.72);
  flex-shrink: 0;
}

.vpn-site-name {
  font-size: 0.8rem;
  font-weight: 600;
}

.vpn-site-latency {
  font-size: 0.74rem;
  font-weight: 600;
}

.vpn-site-note {
  display: flex;
  align-items: flex-start;
  gap: 6px;
  margin: 10px 0 0;
  font-size: 0.73rem;
  line-height: 1.4;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

@media (max-width: 899.98px) {
  .vpn-exit-geo-panel {
    padding-top: 14px;
    border-top: 1px solid var(--mh-hairline);
  }
}

.vpn-exit-geo-heading {
  font-size: 0.78rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.85);
}

.vpn-exit-geo-rows {
  display: flex;
  flex-direction: column;
  gap: 7px;
}

.vpn-exit-geo-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-width: 0;
}

/* ── Admin Connections: Zone Partitioned Entry Load Balancing ── */
.vpn-zone-partitions {
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.vpn-entry-zone-group {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding-top: 12px;
  border-top: 1px solid var(--mh-hairline);
}

.vpn-entry-zone-group:first-child {
  padding-top: 0;
  border-top: none;
}

.vpn-entry-zone-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.vpn-zone-code-tag {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 28px;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 0.7rem;
  font-weight: 600;
  border: 1px solid var(--mh-hairline);
  background: rgba(var(--v-theme-on-surface), 0.04);
  color: rgba(var(--v-theme-on-surface), 0.82);
}

.vpn-entry-zone-title {
  font-size: 0.84rem;
  font-weight: 600;
}

.vpn-entry-region {
  font-size: 0.7rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-load-track {
  flex: 1 1 auto;
  height: 4px;
  border-radius: 999px;
  background: rgba(var(--v-theme-on-surface), 0.08);
  overflow: hidden;
}

.vpn-load-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
  background: rgb(var(--v-theme-primary));
}

.vpn-template-link {
  display: inline-flex;
  align-items: center;
  gap: 3px;
  padding: 2px 4px;
  border: none;
  border-radius: 6px;
  background: transparent;
  color: rgb(var(--v-theme-primary));
  font-size: 0.8rem;
  font-weight: 500;
  cursor: pointer;
  transition: background-color 140ms ease;
}

.vpn-template-link:hover {
  background: rgba(var(--v-theme-primary), 0.08);
}

.vpn-template-link:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.vpn-runtime-engine {
  font-size: 0.78rem;
  font-weight: 600;
  white-space: normal;
  word-break: break-word;
}

.vpn-tls-pill {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1px 7px;
  border-radius: 6px;
  font-size: 0.72rem;
  font-weight: 500;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.vpn-protection-item {
  font-size: 0.76rem;
  gap: 5px;
}

/* ── Connections Tab ── */
.vpn-section-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  padding: 14px 18px;
  border-bottom: 1px solid var(--mh-hairline);
}

.vpn-conn-search-input {
  width: 260px;
  max-width: 100%;
}

.vpn-clean-table {
  border-radius: 0;
}

.vpn-proto-tag {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 0.68rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.07);
  color: rgba(var(--v-theme-on-surface), 0.78);
}

.vpn-proto-tag--udp {
  background: rgba(var(--v-theme-info), 0.12);
  color: rgb(var(--v-theme-info));
}

.vpn-entry-load-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(230px, 1fr));
  gap: 10px;
}

.vpn-load-card {
  display: flex;
  flex-direction: column;
  gap: 7px;
  padding: 11px 13px 11px 15px;
  border-radius: var(--mh-radius, 10px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  min-width: 0;
}

.vpn-load-card--online {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-success)), var(--mh-tile-shadow);
}

.vpn-load-card--offline {
  box-shadow: inset 3px 0 0 rgba(var(--v-theme-on-surface), 0.2), var(--mh-tile-shadow);
  opacity: 0.78;
}

.vpn-path-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.vpn-path-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 16px;
  padding: 11px 14px 11px 16px;
  border-radius: var(--mh-radius, 10px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
}

.vpn-path-row--healthy {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-success)), var(--mh-tile-shadow);
}

.vpn-path-row--degraded {
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-error)), var(--mh-tile-shadow);
}

.vpn-path-meta {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 4px 6px;
  font-size: 0.74rem;
  color: rgba(var(--v-theme-on-surface), 0.76);
}

.vpn-meta-sep {
  opacity: 0.45;
}

.vpn-tc-tag {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 6px;
  font-size: 0.72rem;
  font-weight: 500;
}

.vpn-tc-tag--primary {
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.vpn-tc-tag--secondary {
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), 0.85);
}

.vpn-tc-tag--info {
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.vpn-presence--error {
  color: rgb(var(--v-theme-error));
}

.vpn-presence--error .mh-presence__dot {
  background: rgb(var(--v-theme-error));
}

.vpn-conn-rtt {
  font-size: 0.8rem;
  font-weight: 600;
}

.vpn-rtt--good {
  color: rgb(var(--v-theme-success));
}

.vpn-rtt--mid {
  color: rgb(var(--v-theme-info));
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

/* ── Rules Tab (ShellCrash / Yacd-meta 2-Tab Style) ── */
.vpn-rules-subhead {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.vpn-subtab-count {
  margin-left: 6px;
  padding: 0 6px;
  border-radius: 999px;
  font-size: 0.68rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.08);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-rules-controls {
  display: flex;
  flex-direction: column;
  gap: 10px;
  padding: 12px 16px;
  border-bottom: 1px solid var(--mh-hairline);
}

.vpn-rules-toolbar {
  display: grid;
  grid-template-columns: 1fr;
  gap: 10px;
}

@media (min-width: 720px) {
  .vpn-rules-toolbar {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
}

.vpn-rule-add-drawer {
  padding: 10px 12px;
  border-radius: 9px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.vpn-rule-add-grid {
  display: grid;
  grid-template-columns: 1fr;
  gap: 8px;
  align-items: center;
}

@media (min-width: 820px) {
  .vpn-rule-add-grid {
    grid-template-columns: 170px minmax(0, 1.4fr) 190px auto;
  }
}

.vpn-rule-type-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 5px;
  font-size: 0.69rem;
  font-weight: 600;
  letter-spacing: 0.01em;
}

.vpn-rule-type--domain {
  background: rgba(var(--v-theme-primary), 0.11);
  color: rgb(var(--v-theme-primary));
}

.vpn-rule-type--ruleset {
  background: rgba(124, 58, 237, 0.12);
  color: #7c3aed;
}

.vpn-rule-type--ip {
  background: rgba(var(--v-theme-info), 0.12);
  color: rgb(var(--v-theme-info));
}

.vpn-rule-type--process {
  background: rgba(var(--v-theme-warning), 0.14);
  color: rgb(var(--v-theme-warning));
}

.vpn-rule-type--match,
.vpn-rule-type--default {
  background: rgba(var(--v-theme-on-surface), 0.07);
  color: rgba(var(--v-theme-on-surface), 0.78);
}

.vpn-rule-type--invalid {
  background: rgba(var(--v-theme-error), 0.12);
  color: rgb(var(--v-theme-error));
}

.vpn-rule-flag-tag {
  padding: 0 5px;
  border-radius: 4px;
  font-size: 0.66rem;
  border: 1px solid var(--mh-hairline);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-rules-dense-table :deep(td),
.vpn-rules-dense-table :deep(th) {
  height: 36px !important;
  padding-inline: 12px !important;
}

.vpn-providers-body {
  padding: 14px 16px 16px;
}

.vpn-providers-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  margin-bottom: 12px;
}

.vpn-providers-search {
  width: 280px;
  max-width: 100%;
}

.vpn-providers-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 10px;
}

.vpn-provider-card {
  display: flex;
  flex-direction: column;
  gap: 8px;
  padding: 11px 13px;
  border-radius: var(--mh-radius, 12px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  min-width: 0;
}

.vpn-provider-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

.vpn-provider-name {
  font-size: 0.84rem;
  font-weight: 600;
}

.vpn-provider-badges {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.vpn-provider-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 5px;
  font-size: 0.69rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), 0.78);
}

.vpn-provider-badge--domain {
  background: rgba(var(--v-theme-primary), 0.11);
  color: rgb(var(--v-theme-primary));
}

.vpn-provider-badge--ipcidr {
  background: rgba(var(--v-theme-info), 0.12);
  color: rgb(var(--v-theme-info));
}

.vpn-provider-badge--classical {
  background: rgba(var(--v-theme-warning), 0.14);
  color: rgb(var(--v-theme-warning));
}

.vpn-provider-badge--vehicle {
  background: rgba(var(--v-theme-success), 0.11);
  color: rgb(var(--v-theme-success));
}

.vpn-provider-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding-top: 6px;
  border-top: 1px solid var(--mh-hairline);
  font-size: 0.72rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-provider-count {
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.84);
}

.vpn-providers-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  padding: 36px 16px;
  border-radius: 10px;
  border: 1px dashed var(--mh-hairline);
}

.vpn-rule-test-result {
  padding: 9px 12px 9px 14px;
  border-radius: 8px;
  border: 1px solid var(--mh-hairline);
  background: rgba(var(--v-theme-primary), 0.04);
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-primary));
}

.vpn-rule-test-result--warn {
  background: rgba(var(--v-theme-warning), 0.06);
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-warning));
}

.vpn-rule-payload {
  word-break: break-all;
}

.vpn-rule-target-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 6px;
  font-size: 0.75rem;
  font-weight: 500;
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), 0.88);
}

.vpn-rule-target-pill--direct {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
}

.vpn-rule-target-pill--reject {
  background: var(--mh-tonal-error-bg);
  color: var(--mh-error-ink);
}

.vpn-rule-target-pill--warn {
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

.vpn-table-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 10px 18px;
  border-top: 1px solid var(--mh-hairline);
}

/* ── Settings Tab: Apple macOS System Settings Grouped Inset List ── */
.vpn-settings-layout {
  display: flex;
  flex-direction: column;
}

.vpn-settings-shell {
  max-width: 820px;
  width: 100%;
}

.vpn-settings-section-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px;
  margin-bottom: 14px;
}

.vpn-settings-group-block {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.vpn-settings-group-label {
  margin: 0 0 0 4px;
  font-size: 0.78rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  letter-spacing: 0.01em;
}

.vpn-settings-group {
  border: 1px solid var(--mh-hairline);
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}

.vpn-setting-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  min-height: 60px;
  padding: 12px 18px;
  border-bottom: 1px solid var(--mh-hairline-subtle);
}

.vpn-setting-row:last-child {
  border-bottom: none;
}

.vpn-setting-copy {
  min-width: 0;
  flex: 1 1 auto;
}

.vpn-setting-title {
  font-size: 0.875rem;
  font-weight: 500;
  line-height: 1.3;
}

.vpn-setting-desc {
  margin-top: 2px;
  font-size: 0.78rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  line-height: 1.35;
}

.vpn-setting-select {
  width: 190px;
  max-width: 100%;
  flex: 0 0 auto;
}

@media (max-width: 599.98px) {
  .vpn-setting-row {
    flex-wrap: wrap;
  }

  .vpn-setting-select {
    width: 100%;
  }

  .vpn-conn-search-input {
    width: 100%;
  }
}

/* ── Admin Tab ── */
.vpn-admin-head {
  padding-bottom: 14px;
  border-bottom: 1px solid var(--mh-hairline);
}

.vpn-template-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
  gap: 10px;
}

.vpn-template-card {
  text-align: left;
  padding: 13px 15px;
  border-radius: var(--mh-radius, 12px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: inherit;
}

.vpn-template-card--active {
  border-color: rgba(var(--v-theme-primary), 0.45);
  background: var(--mh-tonal-primary-bg);
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-primary)), var(--mh-tile-shadow);
}

.vpn-admin-editor-wrap {
  padding-top: 16px;
  border-top: 1px solid var(--mh-hairline);
}

.min-width-0 {
  min-width: 0;
}

/* ── Unified Target Device Switcher & Remote Control Surface ── */
.vpn-device-switcher-wrap {
  min-width: 240px;
  max-width: 340px;
}

.vpn-device-switcher :deep(.v-field) {
  border-radius: 10px;
  font-size: 0.82rem;
}

.vpn-device-selection {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  width: 100%;
  min-width: 0;
}

.vpn-device-selection-name {
  font-size: 0.82rem;
  font-weight: 600;
}

.vpn-device-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  display: inline-block;
  flex-shrink: 0;
}

.vpn-device-dot--online {
  background: rgb(var(--v-theme-success));
  box-shadow: 0 0 0 2px rgba(var(--v-theme-success), 0.2);
}

.vpn-device-dot--offline {
  background: rgba(var(--v-theme-on-surface), 0.34);
}

.vpn-device-mode-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 6px;
  font-size: 0.66rem;
  font-weight: 600;
  letter-spacing: 0.02em;
  white-space: nowrap;
}

.vpn-device-mode-pill--on {
  background: var(--mh-tonal-success-bg);
  color: var(--mh-success-ink);
}

.vpn-device-mode-pill--off {
  background: var(--mh-tonal-neutral-bg);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-device-hero-card {
  display: flex;
  flex-direction: column;
}

.vpn-device-hero-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  margin-bottom: 16px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--mh-hairline);
}

.vpn-device-hero-name {
  margin: 0;
  font-size: 1.05rem;
  font-weight: 600;
  letter-spacing: -0.015em;
  line-height: 1.25;
}

.vpn-device-control-block {
  display: flex;
  flex-direction: column;
  padding: 12px 14px;
  border-radius: var(--mh-radius, 12px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.vpn-device-control-label {
  font-size: 0.78rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.84);
}

.vpn-device-env-strip {
  padding: 12px 14px;
  border-radius: var(--mh-radius, 12px);
  border: 1px solid var(--mh-hairline);
  background: var(--mh-surface-subtle);
}

.vpn-device-env-code {
  display: block;
  font-size: 0.74rem;
  line-height: 1.5;
  color: rgba(var(--v-theme-on-surface), 0.84);
  word-break: break-all;
  user-select: all;
}

.vpn-device-context-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  padding: 9px 14px;
  border-radius: var(--mh-radius, 12px);
  border: 1px solid rgba(var(--v-theme-primary), 0.24);
  background: var(--mh-tonal-primary-bg);
}

.vpn-device-settings-banner {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 12px 16px;
  padding: 14px 16px;
  border-radius: var(--mh-radius-lg, 14px);
  border: 1px solid rgba(var(--v-theme-primary), 0.26);
  background: var(--mh-tonal-primary-bg);
}

.vpn-device-controls-disabled {
  opacity: 0.55;
  pointer-events: none;
  user-select: none;
}

.vpn-device-exit-scope-card {
  display: flex;
  flex-direction: column;
}

.vpn-device-exit-chips {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.vpn-device-exit-chip {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 6px 12px;
  border-radius: 999px;
  border: 1px solid var(--mh-hairline);
  background: var(--mh-tile-bg);
  box-shadow: var(--mh-tile-shadow);
  color: rgba(var(--v-theme-on-surface), 0.88);
  font-size: 0.78rem;
  font-weight: 500;
  line-height: 1.2;
  cursor: pointer;
  transition:
    border-color 140ms ease,
    background-color 140ms ease,
    color 140ms ease;
}

.vpn-device-exit-chip:hover:not(:disabled) {
  border-color: var(--mh-border-hover);
  background: var(--mh-tile-hover);
}

.vpn-device-exit-chip--selected {
  border-color: rgba(var(--v-theme-primary), 0.5);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
}

.vpn-device-exit-chip:disabled {
  opacity: 0.55;
  cursor: not-allowed;
}

.vpn-device-exit-chip__region {
  font-size: 0.72rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-device-exit-chip--selected .vpn-device-exit-chip__region {
  color: var(--mh-primary-ink);
  opacity: 0.85;
}

.vpn-device-exit-chip--stale {
  border-color: rgba(var(--v-theme-warning), 0.55);
  background: var(--mh-tonal-warning-bg);
  color: var(--mh-warning-ink);
}

.vpn-device-exit-chip__remove {
  font-weight: 700;
  line-height: 1;
  opacity: 0.85;
}

@media (max-width: 599.98px) {
  .vpn-device-switcher-wrap {
    width: 100%;
    max-width: none;
  }
}

@media (prefers-reduced-motion: reduce) {
  .vpn-template-link {
    transition: none;
  }
}
</style>
