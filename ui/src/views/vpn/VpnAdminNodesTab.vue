<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="vpn-admin-nodes-shell">
    <v-card variant="outlined">
      <v-card-text class="pa-4">
        <!-- Header Row -->
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
          <div>
            <div class="d-flex align-center ga-2">
              <span class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.admin.nodesTitle') }}
              </span>
              <span class="vpn-nodes-count-pill mh-tabular" data-testid="vpn-admin-nodes-count">
                {{
                  filteredNodes.length === vpnStore.adminNodes.length
                    ? vpnStore.adminNodes.length
                    : `${filteredNodes.length} / ${vpnStore.adminNodes.length}`
                }}
              </span>
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.admin.nodesSub') }}
            </div>
          </div>
          <v-btn
            size="small"
            variant="outlined"
            prepend-icon="mdi-refresh"
            :loading="vpnStore.loadingAdmin"
            @click="vpnStore.fetchAdminData(tenantId)"
          >
            {{ t('common.refresh') }}
          </v-btn>
        </div>

        <!-- Master Toolbar: Search + Role Filter Chips + Card/List View Toggle -->
        <div v-if="vpnStore.adminNodes.length" class="vpn-nodes-toolbar mb-3">
          <div class="vpn-nodes-toolbar-left">
            <v-text-field
              v-model="nodeSearch"
              density="compact"
              variant="outlined"
              hide-details
              clearable
              prepend-inner-icon="mdi-magnify"
              :placeholder="t('mh.vpn.admin.nodesSearchPlaceholder')"
              class="vpn-nodes-search"
              data-testid="vpn-admin-nodes-search"
            />

            <div
              class="vpn-role-filter-row"
              role="group"
              :aria-label="t('mh.vpn.admin.role')"
              data-testid="vpn-admin-nodes-role-filter"
            >
              <button
                v-for="chip in roleFilterChips"
                :key="chip.value"
                type="button"
                class="vpn-role-chip"
                :class="{ 'vpn-role-chip--active': roleFilter === chip.value }"
                :aria-pressed="roleFilter === chip.value"
                :data-testid="`vpn-admin-nodes-filter-${chip.value}`"
                @click="roleFilter = chip.value"
              >
                <span>{{ chip.label }}</span>
                <span class="vpn-role-chip-count mh-tabular">{{ chip.count }}</span>
              </button>
            </div>
          </div>

          <v-btn-toggle
            v-model="viewMode"
            mandatory
            density="compact"
            variant="outlined"
            divided
            class="mh-segmented flex-shrink-0"
            :aria-label="t('mh.vpn.admin.viewModeLabel')"
            data-testid="vpn-admin-nodes-view-toggle"
          >
            <v-btn
              value="card"
              size="small"
              prepend-icon="mdi-view-grid-outline"
              data-testid="vpn-admin-nodes-view-card"
            >
              {{ t('mh.vpn.admin.viewCard') }}
            </v-btn>
            <v-btn
              value="list"
              size="small"
              prepend-icon="mdi-format-list-bulleted"
              data-testid="vpn-admin-nodes-view-list"
            >
              {{ t('mh.vpn.admin.viewList') }}
            </v-btn>
          </v-btn-toggle>
        </div>

        <!-- Empty States -->
        <v-alert
          v-if="!vpnStore.adminNodes.length && !vpnStore.loadingAdmin"
          type="info"
          variant="tonal"
          density="compact"
        >
          {{ t('mh.vpn.admin.noNodes') }}
        </v-alert>

        <div
          v-else-if="vpnStore.adminNodes.length && !filteredNodes.length"
          class="text-caption text-medium-emphasis py-6 text-center"
          data-testid="vpn-admin-nodes-filter-empty"
        >
          {{ t('mh.vpn.admin.nodesFilterEmpty') }}
        </div>

        <!-- COMPACT MASTER VIEW 1: CARD GRID (Zero inline inputs) -->
        <div
          v-else-if="viewMode === 'card'"
          class="vpn-master-card-grid"
          data-testid="vpn-admin-nodes-grid"
        >
          <div
            v-for="node in filteredNodes"
            :key="node.node_id"
            role="button"
            tabindex="0"
            class="vpn-master-card"
            :class="{
              'vpn-master-card--active': selectedNodeId === node.node_id,
              'vpn-master-card--exhausted': node.carrier_usage?.hard_exhausted,
            }"
            :data-testid="`vpn-admin-node-card-${node.node_id}`"
            @click="openNodeDrawer(node.node_id)"
            @keydown.enter.prevent="openNodeDrawer(node.node_id)"
            @keydown.space.prevent="openNodeDrawer(node.node_id)"
          >
            <div class="vpn-master-card-top">
              <div class="d-flex align-center ga-2 min-width-0">
                <v-icon size="9" :color="node.online ? 'success' : 'grey'" class="flex-shrink-0">
                  mdi-circle
                </v-icon>
                <span class="vpn-master-name text-truncate" :title="nodeNameTooltip(node)">
                  {{ nodeDisplayName(node) }}
                </span>
              </div>

              <div class="d-flex align-center ga-1 flex-shrink-0">
                <span class="vpn-priority-pill mh-mono mh-tabular">
                  {{ t('mh.vpn.admin.capacity.priorityChip', { priority: displayPriority(node) }) }}
                </span>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="roleColor(node.vpn_role)"
                  class="flex-shrink-0"
                >
                  {{ roleShortLabel(node.vpn_role) }}
                </v-chip>
                <v-icon size="16" class="text-medium-emphasis vpn-master-chevron">
                  mdi-chevron-right
                </v-icon>
              </div>
            </div>

            <div class="vpn-master-card-bottom">
              <div class="d-flex align-center ga-1 min-width-0">
                <span class="vpn-region-pill text-truncate" :title="nodeRegionSummary(node)">
                  {{ nodeRegionSummary(node) }}
                </span>
                <span
                  v-if="formatMultiplierBadge(node.vpn_traffic_multiplier)"
                  class="vpn-mult-pill mh-mono mh-tabular"
                >
                  {{ formatMultiplierBadge(node.vpn_traffic_multiplier) }}
                </span>
              </div>

              <div class="vpn-master-quota-block">
                <span
                  class="vpn-master-quota-label mh-tabular text-truncate"
                  :class="usageBriefClass(node.carrier_usage)"
                  :title="formatMasterQuotaLabel(node)"
                >
                  {{ formatMasterQuotaLabel(node) }}
                </span>
                <div
                  v-if="masterQuotaPct(node) !== null"
                  class="vpn-mini-progress-track"
                  aria-hidden="true"
                >
                  <span
                    class="vpn-mini-progress-fill"
                    :class="`vpn-mini-progress-fill--${usageStatusColor(node.carrier_usage)}`"
                    :style="{ width: `${masterQuotaPct(node)}%` }"
                  />
                </div>
              </div>
            </div>
          </div>
        </div>

        <!-- COMPACT MASTER VIEW 2: DENSE LIST ROWS (Zero inline inputs) -->
        <div
          v-else
          class="vpn-master-list"
          data-testid="vpn-admin-nodes-list"
        >
          <div
            v-for="node in filteredNodes"
            :key="node.node_id"
            role="button"
            tabindex="0"
            class="vpn-master-row"
            :class="{
              'vpn-master-row--active': selectedNodeId === node.node_id,
              'vpn-master-row--exhausted': node.carrier_usage?.hard_exhausted,
            }"
            :data-testid="`vpn-admin-node-card-${node.node_id}`"
            @click="openNodeDrawer(node.node_id)"
            @keydown.enter.prevent="openNodeDrawer(node.node_id)"
            @keydown.space.prevent="openNodeDrawer(node.node_id)"
          >
            <div class="vpn-master-row-identity min-width-0">
              <v-icon size="9" :color="node.online ? 'success' : 'grey'" class="flex-shrink-0">
                mdi-circle
              </v-icon>
              <span class="vpn-master-name text-truncate" :title="nodeNameTooltip(node)">
                {{ nodeDisplayName(node) }}
              </span>
              <span
                v-if="nodeDistinctRawName(node)"
                class="vpn-master-ip mh-mono text-truncate d-none d-md-inline"
                :title="node.name"
              >
                {{ node.name }}
              </span>
              <span class="vpn-master-ip mh-mono text-truncate d-none d-sm-inline">
                {{ node.overlay_ip }}
              </span>
            </div>

            <div class="vpn-master-row-meta">
              <v-chip
                size="x-small"
                variant="tonal"
                :color="roleColor(node.vpn_role)"
                class="flex-shrink-0"
              >
                {{ roleShortLabel(node.vpn_role) }}
              </v-chip>

              <span class="vpn-region-pill text-truncate">
                {{ nodeRegionSummary(node) }}
              </span>

              <div class="vpn-master-quota-block vpn-master-quota-block--row">
                <span
                  class="vpn-master-quota-label mh-tabular text-truncate"
                  :class="usageBriefClass(node.carrier_usage)"
                >
                  {{ formatMasterQuotaLabel(node) }}
                </span>
                <div
                  v-if="masterQuotaPct(node) !== null"
                  class="vpn-mini-progress-track"
                  aria-hidden="true"
                >
                  <span
                    class="vpn-mini-progress-fill"
                    :class="`vpn-mini-progress-fill--${usageStatusColor(node.carrier_usage)}`"
                    :style="{ width: `${masterQuotaPct(node)}%` }"
                  />
                </div>
              </div>

              <span class="vpn-priority-pill mh-mono mh-tabular">
                {{ t('mh.vpn.admin.capacity.priorityChip', { priority: displayPriority(node) }) }}
              </span>

              <v-icon size="16" class="text-medium-emphasis vpn-master-chevron flex-shrink-0">
                mdi-chevron-right
              </v-icon>
            </div>
          </div>
        </div>
      </v-card-text>
    </v-card>

    <!-- SLIDE-OVER DETAIL DRAWER -->
    <div
      v-if="selectedNode"
      class="vpn-node-drawer-backdrop"
      data-testid="vpn-admin-node-drawer-backdrop"
      @click.self="closeNodeDrawer"
    >
      <aside
        class="vpn-node-drawer"
        role="dialog"
        aria-modal="true"
        :aria-label="nodeDisplayName(selectedNode)"
        :data-node-id="selectedNode.node_id"
        data-testid="vpn-admin-node-drawer"
      >
        <!-- Sticky Drawer Header -->
        <header class="vpn-drawer-head">
          <div class="min-width-0">
            <div class="d-flex align-center flex-wrap ga-2">
              <v-icon size="10" :color="selectedNode.online ? 'success' : 'grey'">mdi-circle</v-icon>
              <h3 class="vpn-drawer-title text-truncate">
                {{ nodeDisplayName(selectedNode) }}
              </h3>
              <v-chip size="x-small" variant="tonal" :color="roleColor(draftFor(selectedNode).vpn_role)">
                {{ roleLabel(draftFor(selectedNode).vpn_role) }}
              </v-chip>
              <v-chip
                v-if="selectedNode.carrier_usage?.hard_exhausted"
                size="x-small"
                variant="tonal"
                color="error"
                :data-testid="`vpn-admin-node-header-status-${selectedNode.node_id}`"
              >
                {{ t('mh.vpn.admin.capacity.statusHardExhausted', { pct: effectiveHardPct(selectedNode) }) }}
              </v-chip>
              <v-chip
                v-else-if="selectedNode.carrier_usage?.soft_throttled"
                size="x-small"
                variant="tonal"
                color="warning"
                :data-testid="`vpn-admin-node-header-status-${selectedNode.node_id}`"
              >
                {{ t('mh.vpn.admin.capacity.statusSoftThrottled', { pct: effectiveSoftPct(selectedNode) }) }}
              </v-chip>
            </div>
            <div class="d-flex align-center flex-wrap ga-2 mt-1 text-caption text-medium-emphasis mh-mono">
              <span v-if="nodeDistinctRawName(selectedNode)">
                {{ selectedNode.name }} ·
              </span>
              <span>{{ selectedNode.overlay_ip }}</span>
              <v-chip v-if="selectedNode.has_reality_key" size="x-small" variant="outlined" color="success">
                REALITY key
              </v-chip>
              <v-chip v-if="selectedNode.has_ss2022_psk" size="x-small" variant="outlined" color="success">
                SS2022 PSK
              </v-chip>
              <v-chip v-if="selectedNode.has_hysteria2_obfs" size="x-small" variant="outlined" color="success">
                Hy2 obfs
              </v-chip>
            </div>
          </div>

          <v-btn
            icon="mdi-close"
            size="small"
            variant="text"
            :aria-label="t('common.close')"
            data-testid="vpn-admin-node-drawer-close"
            @click="closeNodeDrawer"
          />
        </header>

        <!-- Scrollable Drawer Body -->
        <div class="vpn-drawer-body">
          <v-alert
            v-if="validationErrors[selectedNode.node_id]"
            type="error"
            variant="tonal"
            density="compact"
            class="mb-4"
            :data-testid="`vpn-admin-node-error-${selectedNode.node_id}`"
          >
            {{ validationErrors[selectedNode.node_id] }}
          </v-alert>

          <!-- Section 1: Role, Region/Zone & Public Ingress -->
          <section class="vpn-drawer-section">
            <div class="vpn-capacity-subhead mb-2">
              {{ t('mh.vpn.admin.drawerRoleSection') }}
            </div>
            <v-row dense>
              <v-col cols="12" sm="6">
                <v-select
                  v-model="draftFor(selectedNode).vpn_role"
                  :label="t('mh.vpn.admin.role')"
                  :items="roleItems"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-role-${selectedNode.node_id}`"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-combobox
                  v-model="draftFor(selectedNode).vpn_region"
                  :label="t('mh.vpn.admin.regionCode')"
                  :items="regionCodeItems"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  :data-testid="`vpn-admin-node-region-${selectedNode.node_id}`"
                  @update:model-value="(val) => onRegionSelected(selectedNode!, val)"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="draftFor(selectedNode).vpn_region_label"
                  :label="t('mh.vpn.admin.regionLabel')"
                  placeholder="🇯🇵 日本"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="draftFor(selectedNode).vpn_public_host"
                  :label="t('mh.vpn.admin.publicHost')"
                  placeholder="jp1.example.com"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6">
                <v-text-field
                  v-model.number="draftFor(selectedNode).vpn_flow_port"
                  type="number"
                  min="1"
                  max="65535"
                  :label="t('mh.vpn.admin.flowPort')"
                  placeholder="18443"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
              <v-col cols="6">
                <v-text-field
                  v-model.number="draftFor(selectedNode).vpn_traffic_multiplier"
                  type="number"
                  min="0"
                  max="100"
                  step="0.1"
                  :label="t('mh.vpn.admin.trafficMultiplier')"
                  placeholder="1.0"
                  density="compact"
                  variant="outlined"
                  hide-details
                />
              </v-col>
            </v-row>

            <div class="mt-3">
              <div class="text-caption font-weight-medium text-medium-emphasis mb-1">
                {{ t('mh.vpn.admin.protocols') }}
              </div>
              <div class="d-flex align-center flex-wrap ga-3">
                <v-checkbox
                  v-for="proto in VPN_PROTOCOLS"
                  :key="proto.id"
                  :model-value="draftFor(selectedNode).enabled_protocols.includes(proto.id)"
                  :label="proto.label"
                  density="compact"
                  hide-details
                  color="primary"
                  @update:model-value="(checked) => toggleProtocol(selectedNode!, proto.id, Boolean(checked))"
                />
              </div>
            </div>
          </section>

          <!-- Section 2: Live Carrier Usage & Calibration -->
          <section
            v-if="selectedNode.carrier_usage"
            class="vpn-drawer-section"
            :data-testid="`vpn-admin-node-usage-${selectedNode.node_id}`"
          >
            <div class="vpn-capacity-subhead mb-2">
              {{ t('mh.vpn.admin.capacity.sectionTitle') }}
            </div>
            <div class="vpn-usage-strip">
              <div class="vpn-usage-top">
                <div class="d-flex align-center flex-wrap ga-2">
                  <v-chip
                    size="x-small"
                    variant="tonal"
                    :color="usageStatusColor(selectedNode.carrier_usage)"
                    :data-testid="`vpn-admin-node-usage-badge-${selectedNode.node_id}`"
                  >
                    {{ usageStatusLabel(selectedNode) }}
                  </v-chip>
                  <span class="text-body-2 font-weight-semibold mh-tabular">
                    {{ formatCarrierUsagePrimary(selectedNode.carrier_usage) }}
                  </span>
                  <span
                    v-if="typeof selectedNode.carrier_usage.days_remaining === 'number'"
                    class="text-caption text-medium-emphasis mh-tabular"
                  >
                    · {{ t('mh.vpn.admin.capacity.daysRemaining', { days: selectedNode.carrier_usage.days_remaining }) }}
                  </span>
                </div>

                <div class="d-flex align-center flex-wrap ga-2 text-caption text-medium-emphasis mh-mono mh-tabular">
                  <span>
                    {{
                      t('mh.vpn.admin.capacity.rawTxRx', {
                        tx: formatTrafficBytes(selectedNode.carrier_usage.used_tx_bytes),
                        rx: formatTrafficBytes(selectedNode.carrier_usage.used_rx_bytes),
                      })
                    }}
                  </span>
                  <span v-if="selectedNode.carrier_usage.calibrated_offset_bytes !== 0">
                    ·
                    {{
                      t('mh.vpn.admin.capacity.calibratedOffset', {
                        offset: formatSignedBytes(selectedNode.carrier_usage.calibrated_offset_bytes),
                      })
                    }}
                  </span>
                </div>
              </div>

              <v-progress-linear
                v-if="usageProgressPct(selectedNode.carrier_usage) !== null"
                :model-value="usageProgressPct(selectedNode.carrier_usage)!"
                :color="usageStatusColor(selectedNode.carrier_usage)"
                height="6"
                rounded
                class="mt-2"
              />

              <div class="vpn-calibrate-row mt-3">
                <v-text-field
                  v-model="calibrateInputGb[selectedNode.node_id]"
                  type="number"
                  min="0"
                  step="0.1"
                  density="compact"
                  variant="outlined"
                  hide-details
                  suffix="GB"
                  :label="t('mh.vpn.admin.capacity.calibrateLabel')"
                  :placeholder="t('mh.vpn.admin.capacity.calibratePlaceholder')"
                  class="vpn-calibrate-input mh-tabular"
                  :data-testid="`vpn-admin-node-calibrate-input-${selectedNode.node_id}`"
                  @update:model-value="calibrateErrors[selectedNode!.node_id] = null"
                  @keyup.enter="applyCalibration(selectedNode)"
                />
                <v-btn
                  size="small"
                  color="primary"
                  variant="tonal"
                  :loading="vpnStore.calibratingAdminNodeId === selectedNode.node_id"
                  :disabled="!hasCalibrationInput(selectedNode.node_id)"
                  :data-testid="`vpn-admin-node-calibrate-apply-${selectedNode.node_id}`"
                  @click="applyCalibration(selectedNode)"
                >
                  {{ t('mh.vpn.admin.capacity.calibrateApply') }}
                </v-btn>
                <v-btn
                  size="small"
                  variant="outlined"
                  color="warning"
                  prepend-icon="mdi-restart"
                  :loading="vpnStore.calibratingAdminNodeId === selectedNode.node_id"
                  :data-testid="`vpn-admin-node-calibrate-reset-${selectedNode.node_id}`"
                  @click="resetCalibration(selectedNode)"
                >
                  {{ t('mh.vpn.admin.capacity.calibrateReset') }}
                </v-btn>
                <span
                  v-if="calibrateErrors[selectedNode.node_id]"
                  class="text-caption text-error"
                >
                  {{ calibrateErrors[selectedNode.node_id] }}
                </span>
              </div>
            </div>
          </section>

          <!-- Section 3: Scheduling Priority & Hardware Capacity -->
          <section class="vpn-drawer-section" :data-testid="`vpn-admin-node-capacity-panel-${selectedNode.node_id}`">
            <div class="vpn-capacity-subhead mb-2">
              {{ t('mh.vpn.admin.capacity.schedulingGroup') }}
            </div>
            <v-row dense>
              <v-col cols="6" sm="4">
                <v-text-field
                  v-model="draftFor(selectedNode).priority"
                  type="number"
                  min="0"
                  max="100"
                  step="1"
                  :label="t('mh.vpn.admin.capacity.priority')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-priority-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="12" sm="8">
                <v-select
                  v-model="draftFor(selectedNode).traffic_policy"
                  :label="t('mh.vpn.admin.capacity.trafficPolicy')"
                  :items="trafficPolicyItems"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-policy-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="4">
                <v-text-field
                  v-model="draftFor(selectedNode).cpu_cores"
                  type="number"
                  min="1"
                  max="512"
                  step="1"
                  :label="t('mh.vpn.admin.capacity.cpuCores')"
                  :placeholder="t('mh.vpn.admin.capacity.autoPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-cpu-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="4">
                <v-text-field
                  v-model="draftFor(selectedNode).memory_mb"
                  type="number"
                  min="128"
                  max="4194304"
                  step="128"
                  :label="t('mh.vpn.admin.capacity.memoryMb')"
                  :placeholder="t('mh.vpn.admin.capacity.autoPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-ram-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="4">
                <v-text-field
                  v-model="draftFor(selectedNode).max_bandwidth_mbps"
                  type="number"
                  min="1"
                  max="100000"
                  step="10"
                  :label="t('mh.vpn.admin.capacity.maxBandwidthMbps')"
                  :placeholder="t('mh.vpn.admin.capacity.unlimitedPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-bw-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
            </v-row>
          </section>

          <!-- Section 4: Carrier Monthly Quota & Billing -->
          <section class="vpn-drawer-section">
            <div class="vpn-capacity-subhead mb-2">
              {{ t('mh.vpn.admin.capacity.quotaGroup') }}
            </div>
            <v-row dense>
              <v-col cols="12" sm="5">
                <v-text-field
                  v-model="draftFor(selectedNode).monthly_quota_gb"
                  type="number"
                  min="0"
                  step="1"
                  :label="t('mh.vpn.admin.capacity.monthlyQuotaGb')"
                  :placeholder="t('mh.vpn.admin.capacity.unlimitedPlaceholder')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-quota-gb-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="12" sm="7">
                <v-select
                  v-model="draftFor(selectedNode).billing_mode"
                  :label="t('mh.vpn.admin.capacity.billingMode')"
                  :items="billingModeItems"
                  item-title="title"
                  item-value="value"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-billing-mode-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="4">
                <v-text-field
                  v-model="draftFor(selectedNode).quota_reset_day"
                  type="number"
                  min="1"
                  max="28"
                  step="1"
                  :label="t('mh.vpn.admin.capacity.resetDay')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-reset-day-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="4">
                <v-text-field
                  v-model="draftFor(selectedNode).soft_limit_pct"
                  type="number"
                  min="1"
                  max="99"
                  step="1"
                  :label="t('mh.vpn.admin.capacity.softLimitPct')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-soft-limit-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
              <v-col cols="4">
                <v-text-field
                  v-model="draftFor(selectedNode).hard_limit_pct"
                  type="number"
                  min="2"
                  max="100"
                  step="1"
                  :label="t('mh.vpn.admin.capacity.hardLimitPct')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  :data-testid="`vpn-admin-node-hard-limit-${selectedNode.node_id}`"
                  @update:model-value="clearNodeError(selectedNode!.node_id)"
                />
              </v-col>
            </v-row>
          </section>
        </div>

        <!-- Sticky Drawer Footer -->
        <footer class="vpn-drawer-foot">
          <v-btn
            size="small"
            variant="outlined"
            prepend-icon="mdi-undo"
            :disabled="vpnStore.savingAdminNodeId === selectedNode.node_id"
            :data-testid="`vpn-admin-node-reset-${selectedNode.node_id}`"
            @click="resetNodeDraft(selectedNode)"
          >
            {{ t('mh.vpn.admin.drawerResetBtn') }}
          </v-btn>

          <div class="d-flex align-center ga-2">
            <v-btn
              size="small"
              variant="text"
              @click="closeNodeDrawer"
            >
              {{ t('common.close') }}
            </v-btn>
            <v-btn
              size="small"
              color="primary"
              variant="flat"
              prepend-icon="mdi-content-save"
              :loading="vpnStore.savingAdminNodeId === selectedNode.node_id"
              :data-testid="`vpn-admin-node-save-${selectedNode.node_id}`"
              @click="saveNode(selectedNode)"
            >
              {{ t('common.save') }}
            </v-btn>
          </div>
        </footer>
      </aside>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onActivated, onDeactivated, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BYTES_PER_GB,
  DEFAULT_VPN_NODE_HARD_LIMIT_PCT,
  DEFAULT_VPN_NODE_PRIORITY,
  DEFAULT_VPN_NODE_SOFT_LIMIT_PCT,
  MIN_VPN_NODE_MONTHLY_QUOTA_BYTES,
  VPN_PROTOCOLS,
  VPN_REGION_PRESETS,
  formatMultiplierBadge,
  formatTrafficBytes,
  regionLabelForCode,
  type CarrierBillingMode,
  type UpdateAdminVpnNodeRequest,
  type VpnAdminNodeView,
  type VpnCarrierUsageSummary,
  type VpnIngressEndpointSpec,
  type VpnNodeCapacity,
  type VpnNodeRole,
  type VpnTrafficPolicy,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

type NumericField = number | string | null
type RoleFilter = 'all' | VpnNodeRole
type ViewMode = 'card' | 'list'

interface NodeDraft {
  vpn_role: VpnNodeRole
  vpn_region: string
  vpn_region_label: string
  vpn_public_host: string
  vpn_flow_port: number | null
  vpn_traffic_multiplier: number
  enabled_protocols: string[]
  vpn_endpoints: VpnIngressEndpointSpec[]
  priority: NumericField
  cpu_cores: NumericField
  memory_mb: NumericField
  max_bandwidth_mbps: NumericField
  billing_mode: CarrierBillingMode
  monthly_quota_gb: NumericField
  quota_reset_day: NumericField
  soft_limit_pct: NumericField
  hard_limit_pct: NumericField
  traffic_policy: VpnTrafficPolicy
}

const props = defineProps<{
  tenantId: string
}>()

const { t } = useI18n()
const vpnStore = useVpnStore()

const nodeSearch = ref('')
const roleFilter = ref<RoleFilter>('all')
const viewMode = ref<ViewMode>('card')
const selectedNodeId = ref<string | null>(null)

const drafts = reactive<Record<string, NodeDraft>>({})
const validationErrors = reactive<Record<string, string | null>>({})
const calibrateInputGb = reactive<Record<string, string>>({})
const calibrateErrors = reactive<Record<string, string | null>>({})

const selectedNode = computed<VpnAdminNodeView | null>(() => {
  if (!selectedNodeId.value) return null
  return vpnStore.adminNodes.find((n) => n.node_id === selectedNodeId.value) ?? null
})

const roleItems = computed(() => [
  { value: 'none', title: t('mh.vpn.role.none') },
  { value: 'exit', title: t('mh.vpn.role.exit') },
  { value: 'entry', title: t('mh.vpn.role.entry') },
  { value: 'both', title: t('mh.vpn.role.both') },
])

const roleFilterChips = computed<{ value: RoleFilter; label: string; count: number }[]>(() => {
  const nodes = vpnStore.adminNodes
  return [
    { value: 'all', label: t('mh.vpn.admin.filterAll'), count: nodes.length },
    { value: 'entry', label: t('mh.vpn.admin.filterEntry'), count: nodes.filter((n) => n.vpn_role === 'entry').length },
    { value: 'exit', label: t('mh.vpn.admin.filterExit'), count: nodes.filter((n) => n.vpn_role === 'exit').length },
    { value: 'both', label: t('mh.vpn.admin.filterBoth'), count: nodes.filter((n) => n.vpn_role === 'both').length },
    { value: 'none', label: t('mh.vpn.admin.filterOff'), count: nodes.filter((n) => n.vpn_role === 'none').length },
  ]
})

const filteredNodes = computed<VpnAdminNodeView[]>(() => {
  const q = (nodeSearch.value || '').trim().toLowerCase()
  const rf = roleFilter.value
  return vpnStore.adminNodes.filter((node) => {
    if (rf !== 'all' && (node.vpn_role || 'none') !== rf) return false
    if (!q) return true
    return (
      nodeDisplayName(node).toLowerCase().includes(q) ||
      node.name.toLowerCase().includes(q) ||
      (node.overlay_ip || '').toLowerCase().includes(q) ||
      (node.vpn_region || '').toLowerCase().includes(q) ||
      (node.vpn_region_label || '').toLowerCase().includes(q) ||
      (node.vpn_public_host || '').toLowerCase().includes(q)
    )
  })
})

const trafficPolicyItems = computed<{ value: VpnTrafficPolicy; title: string }[]>(() => [
  { value: 'all', title: t('mh.vpn.admin.capacity.policy.all') },
  { value: 'interactive_only', title: t('mh.vpn.admin.capacity.policy.interactive_only') },
  { value: 'bulk_preferred', title: t('mh.vpn.admin.capacity.policy.bulk_preferred') },
])

const billingModeItems = computed<{ value: CarrierBillingMode; title: string }[]>(() => [
  { value: 'bidirectional_2x', title: t('mh.vpn.admin.capacity.billing.bidirectional_2x') },
  { value: 'egress_only', title: t('mh.vpn.admin.capacity.billing.egress_only') },
  { value: 'ingress_only', title: t('mh.vpn.admin.capacity.billing.ingress_only') },
  { value: 'max_direction', title: t('mh.vpn.admin.capacity.billing.max_direction') },
  { value: 'single_leg_egress', title: t('mh.vpn.admin.capacity.billing.single_leg_egress') },
  { value: 'single_leg_bidirectional', title: t('mh.vpn.admin.capacity.billing.single_leg_bidirectional') },
])

const regionCodeItems = VPN_REGION_PRESETS.map((r) => r.code)

function nodeDisplayName(node: VpnAdminNodeView): string {
  const display = (node.display_name ?? '').trim()
  return display || node.name
}

function nodeDistinctRawName(node: VpnAdminNodeView): string | null {
  const display = (node.display_name ?? '').trim()
  return display && display !== node.name ? node.name : null
}

function nodeNameTooltip(node: VpnAdminNodeView): string {
  const raw = nodeDistinctRawName(node)
  return raw ? `${nodeDisplayName(node)} (${raw})` : nodeDisplayName(node)
}

function nodeRegionSummary(node: VpnAdminNodeView): string {
  if (node.vpn_region_label?.trim()) return node.vpn_region_label.trim()
  if (node.vpn_region?.trim()) return regionLabelForCode(node.vpn_region, null)
  return '—'
}

function bytesToDisplayGb(bytes: number | null | undefined): number | null {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) return null
  return Math.round((bytes / BYTES_PER_GB) * 100) / 100
}

function makeDraft(node: VpnAdminNodeView): NodeDraft {
  const cc = node.carrier_config ?? null
  return {
    vpn_role: node.vpn_role || 'none',
    vpn_region: node.vpn_region || '',
    vpn_region_label: node.vpn_region_label || '',
    vpn_public_host: node.vpn_public_host || '',
    vpn_flow_port: node.vpn_flow_port ?? null,
    vpn_traffic_multiplier:
      typeof node.vpn_traffic_multiplier === 'number' && Number.isFinite(node.vpn_traffic_multiplier)
        ? node.vpn_traffic_multiplier
        : 1.0,
    enabled_protocols: [...(node.enabled_protocols || [])],
    vpn_endpoints: (node.vpn_endpoints || []).map((e) => ({ ...e })),
    priority:
      typeof cc?.priority === 'number' && Number.isFinite(cc.priority)
        ? cc.priority
        : DEFAULT_VPN_NODE_PRIORITY,
    cpu_cores: cc?.cpu_cores ?? null,
    memory_mb: cc?.memory_mb ?? null,
    max_bandwidth_mbps: cc?.max_bandwidth_mbps ?? null,
    billing_mode: cc?.billing_mode ?? 'bidirectional_2x',
    monthly_quota_gb: bytesToDisplayGb(cc?.monthly_quota_bytes),
    quota_reset_day:
      typeof cc?.quota_reset_day === 'number' && Number.isFinite(cc.quota_reset_day)
        ? cc.quota_reset_day
        : 1,
    soft_limit_pct:
      typeof cc?.soft_limit_pct === 'number' && Number.isFinite(cc.soft_limit_pct)
        ? cc.soft_limit_pct
        : DEFAULT_VPN_NODE_SOFT_LIMIT_PCT,
    hard_limit_pct:
      typeof cc?.hard_limit_pct === 'number' && Number.isFinite(cc.hard_limit_pct)
        ? cc.hard_limit_pct
        : DEFAULT_VPN_NODE_HARD_LIMIT_PCT,
    traffic_policy: cc?.traffic_policy ?? 'all',
  }
}

const lastSyncedDraftJsonById: Record<string, string> = {}

function isNodeDraftDirty(nodeId: string): boolean {
  const cur = drafts[nodeId]
  const base = lastSyncedDraftJsonById[nodeId]
  if (!cur || !base) return false
  return JSON.stringify(cur) !== base
}

function confirmDiscardIfDirty(nodeId: string | null): boolean {
  if (!nodeId || !isNodeDraftDirty(nodeId)) return true
  if (typeof window !== 'undefined' && typeof window.confirm === 'function') {
    const ok = window.confirm(t('mh.vpn.admin.unsavedConfirm'))
    if (!ok) return false
  }
  const serverNode = vpnStore.adminNodes.find((n) => n.node_id === nodeId)
  if (serverNode) {
    resetNodeDraft(serverNode)
  }
  return true
}

function draftFor(node: VpnAdminNodeView): NodeDraft {
  if (!drafts[node.node_id]) {
    const fresh = makeDraft(node)
    drafts[node.node_id] = fresh
    lastSyncedDraftJsonById[node.node_id] = JSON.stringify(fresh)
  }
  return drafts[node.node_id]
}

function resetNodeDraft(node: VpnAdminNodeView) {
  const fresh = makeDraft(node)
  drafts[node.node_id] = fresh
  lastSyncedDraftJsonById[node.node_id] = JSON.stringify(fresh)
  validationErrors[node.node_id] = null
  calibrateErrors[node.node_id] = null
}

function openNodeDrawer(nodeId: string) {
  if (selectedNodeId.value && selectedNodeId.value !== nodeId) {
    if (!confirmDiscardIfDirty(selectedNodeId.value)) return
  }
  selectedNodeId.value = nodeId
  clearNodeError(nodeId)
}

function closeNodeDrawer() {
  if (!confirmDiscardIfDirty(selectedNodeId.value)) return
  selectedNodeId.value = null
}

let keydownAttached = false

function attachKeydown() {
  if (keydownAttached) return
  keydownAttached = true
  window.addEventListener('keydown', onGlobalKeydown)
}

function detachKeydown() {
  if (!keydownAttached) return
  keydownAttached = false
  window.removeEventListener('keydown', onGlobalKeydown)
}

function onGlobalKeydown(e: KeyboardEvent) {
  if (e.key === 'Escape' && selectedNodeId.value) {
    closeNodeDrawer()
  }
}

onMounted(() => {
  attachKeydown()
})

onActivated(() => {
  attachKeydown()
})

onDeactivated(() => {
  detachKeydown()
})

onUnmounted(() => {
  detachKeydown()
})

watch(
  () => props.tenantId,
  () => {
    selectedNodeId.value = null
    nodeSearch.value = ''
    roleFilter.value = 'all'
    for (const key of Object.keys(drafts)) delete drafts[key]
    for (const key of Object.keys(lastSyncedDraftJsonById)) delete lastSyncedDraftJsonById[key]
  },
)

watch(
  () => vpnStore.adminNodes,
  (nodes) => {
    for (const node of nodes) {
      const fresh = makeDraft(node)
      const freshJson = JSON.stringify(fresh)
      if (!drafts[node.node_id] || !isNodeDraftDirty(node.node_id)) {
        drafts[node.node_id] = fresh
      }
      lastSyncedDraftJsonById[node.node_id] = freshJson
    }
    if (selectedNodeId.value && !nodes.some((n) => n.node_id === selectedNodeId.value)) {
      selectedNodeId.value = null
    }
  },
  { immediate: true },
)

function clearNodeError(nodeId: string) {
  validationErrors[nodeId] = null
}

function roleColor(role: VpnNodeRole): string {
  switch (role) {
    case 'both':
      return 'primary'
    case 'exit':
      return 'success'
    case 'entry':
      return 'info'
    default:
      return 'default'
  }
}

function roleLabel(role: VpnNodeRole): string {
  return t(`mh.vpn.role.${role}`)
}

function roleShortLabel(role: VpnNodeRole): string {
  switch (role) {
    case 'entry':
      return t('mh.vpn.admin.filterEntry')
    case 'exit':
      return t('mh.vpn.admin.filterExit')
    case 'both':
      return t('mh.vpn.admin.filterBoth')
    default:
      return t('mh.vpn.admin.filterOff')
  }
}

function effectiveSoftPct(node: VpnAdminNodeView): number {
  const raw = node.carrier_config?.soft_limit_pct
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : DEFAULT_VPN_NODE_SOFT_LIMIT_PCT
}

function effectiveHardPct(node: VpnAdminNodeView): number {
  const raw = node.carrier_config?.hard_limit_pct
  return typeof raw === 'number' && Number.isFinite(raw) ? raw : DEFAULT_VPN_NODE_HARD_LIMIT_PCT
}

function displayPriority(node: VpnAdminNodeView): number {
  const raw = node.carrier_config?.priority
  if (typeof raw === 'number' && Number.isFinite(raw)) return Math.round(raw)
  return DEFAULT_VPN_NODE_PRIORITY
}

function rawUsagePct(usage: VpnCarrierUsageSummary | null | undefined): number | null {
  if (!usage) return null
  if (typeof usage.used_pct === 'number' && Number.isFinite(usage.used_pct)) {
    return Math.max(0, usage.used_pct)
  }
  if (usage.monthly_quota_bytes && usage.monthly_quota_bytes > 0) {
    return Math.max(0, (usage.used_bytes_billed / usage.monthly_quota_bytes) * 100)
  }
  return null
}

function usageProgressPct(usage: VpnCarrierUsageSummary | null | undefined): number | null {
  const pct = rawUsagePct(usage)
  if (pct === null) return null
  return Math.min(100, Math.max(0, Math.round(pct * 10) / 10))
}

function masterQuotaPct(node: VpnAdminNodeView): number | null {
  if (node.carrier_usage) {
    return usageProgressPct(node.carrier_usage)
  }
  return null
}

function formatPctNumber(pct: number): string {
  return pct.toFixed(1).replace(/\.0$/, '')
}

function usageStatusColor(usage: VpnCarrierUsageSummary | null | undefined): string {
  if (usage?.hard_exhausted) return 'error'
  if (usage?.soft_throttled) return 'warning'
  return 'success'
}

function usageStatusLabel(node: VpnAdminNodeView): string {
  if (node.carrier_usage?.hard_exhausted) {
    return t('mh.vpn.admin.capacity.statusHardExhausted', { pct: effectiveHardPct(node) })
  }
  if (node.carrier_usage?.soft_throttled) {
    return t('mh.vpn.admin.capacity.statusSoftThrottled', { pct: effectiveSoftPct(node) })
  }
  return t('mh.vpn.admin.capacity.statusNormal')
}

function usageBriefClass(usage: VpnCarrierUsageSummary | null | undefined): string {
  if (usage?.hard_exhausted) return 'text-error font-weight-semibold'
  if (usage?.soft_throttled) return 'text-warning font-weight-semibold'
  return 'text-medium-emphasis'
}

function formatCarrierUsagePrimary(usage: VpnCarrierUsageSummary): string {
  const used = formatTrafficBytes(usage.used_bytes_billed)
  const pct = rawUsagePct(usage)
  if (usage.monthly_quota_bytes && usage.monthly_quota_bytes > 0 && pct !== null) {
    return t('mh.vpn.admin.capacity.usageOf', {
      used,
      quota: formatTrafficBytes(usage.monthly_quota_bytes),
      pct: formatPctNumber(pct),
    })
  }
  return t('mh.vpn.admin.capacity.usageUnlimited', { used })
}

function formatMasterQuotaLabel(node: VpnAdminNodeView): string {
  const u = node.carrier_usage
  if (u) {
    const used = formatTrafficBytes(u.used_bytes_billed)
    if (u.monthly_quota_bytes && u.monthly_quota_bytes > 0) {
      return `${used} / ${formatTrafficBytes(u.monthly_quota_bytes)}`
    }
    return `${used} / ${t('mh.vpn.admin.capacity.unlimitedPlaceholder')}`
  }
  const quotaBytes = node.carrier_config?.monthly_quota_bytes
  if (quotaBytes && quotaBytes > 0) {
    return `0 B / ${formatTrafficBytes(quotaBytes)}`
  }
  return t('mh.vpn.admin.capacity.unlimitedPlaceholder')
}

function formatSignedBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes === 0) return '0 B'
  const sign = bytes > 0 ? '+' : '-'
  return `${sign}${formatTrafficBytes(Math.abs(bytes))}`
}

function isBlank(raw: NumericField | undefined): boolean {
  return raw === null || raw === undefined || String(raw).trim() === ''
}

function parseStrictInt(raw: NumericField | undefined): number | null {
  if (isBlank(raw)) return null
  const n = Number(String(raw).trim())
  if (!Number.isFinite(n) || !Number.isInteger(n)) return null
  return n
}

function validateAndBuildCarrierConfig(
  draft: NodeDraft,
): { ok: true; value: VpnNodeCapacity } | { ok: false; error: string } {
  const priority = parseStrictInt(draft.priority)
  if (priority === null || priority < 0 || priority > 100) {
    return { ok: false, error: t('mh.vpn.admin.capacity.validation.priorityRange') }
  }

  let cpuCores: number | null = null
  if (!isBlank(draft.cpu_cores)) {
    const parsed = parseStrictInt(draft.cpu_cores)
    if (parsed === null || parsed < 1 || parsed > 512) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.cpuCoresRange') }
    }
    cpuCores = parsed
  }

  let memoryMb: number | null = null
  if (!isBlank(draft.memory_mb)) {
    const parsed = parseStrictInt(draft.memory_mb)
    if (parsed === null || parsed < 128 || parsed > 4_194_304) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.memoryMbRange') }
    }
    memoryMb = parsed
  }

  let maxBandwidthMbps: number | null = null
  if (!isBlank(draft.max_bandwidth_mbps)) {
    const parsed = parseStrictInt(draft.max_bandwidth_mbps)
    if (parsed === null || parsed < 1 || parsed > 100_000) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.maxBandwidthRange') }
    }
    maxBandwidthMbps = parsed
  }

  let monthlyQuotaBytes: number | null = null
  if (!isBlank(draft.monthly_quota_gb)) {
    const gb = Number(String(draft.monthly_quota_gb).trim())
    if (!Number.isFinite(gb) || gb < 0) {
      return { ok: false, error: t('mh.vpn.admin.capacity.validation.monthlyQuotaMin') }
    }
    if (gb > 0) {
      const bytes = Math.round(gb * BYTES_PER_GB)
      if (!Number.isSafeInteger(bytes) || bytes < MIN_VPN_NODE_MONTHLY_QUOTA_BYTES) {
        return { ok: false, error: t('mh.vpn.admin.capacity.validation.monthlyQuotaMin') }
      }
      monthlyQuotaBytes = bytes
    }
  }

  const resetDay = parseStrictInt(draft.quota_reset_day)
  if (resetDay === null || resetDay < 1 || resetDay > 28) {
    return { ok: false, error: t('mh.vpn.admin.capacity.validation.resetDayRange') }
  }

  const softPct = parseStrictInt(draft.soft_limit_pct)
  const hardPct = parseStrictInt(draft.hard_limit_pct)
  if (
    softPct === null ||
    hardPct === null ||
    softPct < 1 ||
    softPct > 99 ||
    hardPct <= softPct ||
    hardPct > 100
  ) {
    return { ok: false, error: t('mh.vpn.admin.capacity.validation.softHardRange') }
  }

  return {
    ok: true,
    value: {
      priority,
      cpu_cores: cpuCores,
      memory_mb: memoryMb,
      max_bandwidth_mbps: maxBandwidthMbps,
      billing_mode: draft.billing_mode,
      monthly_quota_bytes: monthlyQuotaBytes,
      quota_reset_day: resetDay,
      soft_limit_pct: softPct,
      hard_limit_pct: hardPct,
      traffic_policy: draft.traffic_policy,
    },
  }
}

function hasCalibrationInput(nodeId: string): boolean {
  return String(calibrateInputGb[nodeId] ?? '').trim().length > 0
}

async function applyCalibration(node: VpnAdminNodeView) {
  const raw = String(calibrateInputGb[node.node_id] ?? '').trim()
  const gb = Number(raw)
  if (!raw || !Number.isFinite(gb) || gb < 0) {
    calibrateErrors[node.node_id] = t('mh.vpn.admin.capacity.validation.calibrateNonNeg')
    return
  }
  const usedBytes = Math.round(gb * BYTES_PER_GB)
  if (!Number.isSafeInteger(usedBytes) || usedBytes < 0) {
    calibrateErrors[node.node_id] = t('mh.vpn.admin.capacity.validation.calibrateNonNeg')
    return
  }
  calibrateErrors[node.node_id] = null
  await vpnStore.calibrateNodeQuota(props.tenantId, node.node_id, {
    used_bytes_billed: usedBytes,
  })
  calibrateInputGb[node.node_id] = ''
}

async function resetCalibration(node: VpnAdminNodeView) {
  calibrateErrors[node.node_id] = null
  await vpnStore.calibrateNodeQuota(props.tenantId, node.node_id, {
    reset: true,
  })
  calibrateInputGb[node.node_id] = ''
}

function onRegionSelected(node: VpnAdminNodeView, raw: unknown) {
  const code = String(raw || '').trim().toUpperCase()
  const draft = draftFor(node)
  draft.vpn_region = code
  const preset = VPN_REGION_PRESETS.find((r) => r.code === code)
  if (preset && !draft.vpn_region_label.trim()) {
    draft.vpn_region_label = preset.label
  }
}

function toggleProtocol(node: VpnAdminNodeView, protoId: string, enabled: boolean) {
  const draft = draftFor(node)
  if (enabled) {
    if (!draft.enabled_protocols.includes(protoId)) {
      draft.enabled_protocols.push(protoId)
    }
    if (!draft.vpn_endpoints.some((e) => e.protocol === protoId)) {
      const def = VPN_PROTOCOLS.find((p) => p.id === protoId)
      draft.vpn_endpoints.push({
        protocol: protoId,
        port: def?.defaultPort ?? 443,
      })
    }
  } else {
    draft.enabled_protocols = draft.enabled_protocols.filter((p) => p !== protoId)
    draft.vpn_endpoints = draft.vpn_endpoints.filter((e) => e.protocol !== protoId)
  }
}

async function saveNode(node: VpnAdminNodeView) {
  const draft = draftFor(node)
  const capResult = validateAndBuildCarrierConfig(draft)
  if (!capResult.ok) {
    validationErrors[node.node_id] = capResult.error
    return
  }
  validationErrors[node.node_id] = null

  const flowPort =
    draft.vpn_flow_port && Number(draft.vpn_flow_port) > 0
      ? Math.min(65535, Math.floor(Number(draft.vpn_flow_port)))
      : null
  const rawMult = Number(draft.vpn_traffic_multiplier)
  const mult = Number.isFinite(rawMult) ? Math.max(0, Math.min(100, rawMult)) : 1.0
  const payload: UpdateAdminVpnNodeRequest = {
    vpn_role: draft.vpn_role,
    vpn_region: draft.vpn_region.trim() || null,
    vpn_region_label: draft.vpn_region_label.trim() || null,
    vpn_public_host: draft.vpn_public_host.trim() || null,
    vpn_flow_port: flowPort,
    vpn_traffic_multiplier: mult,
    enabled_protocols: [...draft.enabled_protocols],
    vpn_endpoints: draft.vpn_endpoints.map((ep) => ({
      protocol: ep.protocol,
      port: Math.max(1, Math.min(65535, Number(ep.port) || 443)),
      ...(ep.public_key ? { public_key: ep.public_key } : {}),
      ...(ep.short_id ? { short_id: ep.short_id } : {}),
      ...(ep.sni ? { sni: ep.sni } : {}),
      ...(ep.obfs ? { obfs: ep.obfs } : {}),
      ...(ep.cipher ? { cipher: ep.cipher } : {}),
    })),
    carrier_config: capResult.value,
  }
  const saved = await vpnStore.saveAdminNode(props.tenantId, node.node_id, payload)
  if (saved) {
    resetNodeDraft(saved)
  } else {
    const latest = vpnStore.adminNodes.find((n) => n.node_id === node.node_id)
    if (latest) resetNodeDraft(latest)
  }
}
</script>

<style scoped>
.vpn-nodes-count-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.07);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-nodes-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 12px;
}

.vpn-nodes-toolbar-left {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px 10px;
  min-width: 0;
  flex: 1 1 auto;
}

.vpn-nodes-search {
  width: 240px;
  max-width: 100%;
}

.vpn-role-filter-row {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 5px;
}

.vpn-role-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 10px;
  border-radius: 999px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.14));
  background: transparent;
  color: rgba(var(--v-theme-on-surface), 0.78);
  font-size: 0.75rem;
  font-weight: 500;
  cursor: pointer;
  transition: border-color 120ms ease, background-color 120ms ease, color 120ms ease;
}

.vpn-role-chip:hover {
  border-color: rgba(var(--v-theme-primary), 0.45);
}

.vpn-role-chip--active {
  border-color: rgba(var(--v-theme-primary), 0.48);
  background: rgba(var(--v-theme-primary), 0.11);
  color: rgb(var(--v-theme-primary));
  font-weight: 600;
}

.vpn-role-chip-count {
  font-size: 0.69rem;
  opacity: 0.75;
}

/* ── Compact Master Card Grid (~68–76px per server) ── */
.vpn-master-card-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(290px, 1fr));
  gap: 10px;
}

.vpn-master-card {
  display: flex;
  flex-direction: column;
  justify-content: space-between;
  min-height: 68px;
  gap: 8px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgb(var(--v-theme-surface));
  cursor: pointer;
  transition: border-color 130ms ease, background-color 130ms ease, box-shadow 130ms ease;
}

.vpn-master-card:hover,
.vpn-master-row:hover {
  border-color: rgba(var(--v-theme-primary), 0.45);
  background: rgba(var(--v-theme-primary), 0.025);
}

.vpn-master-card--active,
.vpn-master-row--active {
  border-color: rgba(var(--v-theme-primary), 0.55);
  background: rgba(var(--v-theme-primary), 0.06);
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-primary));
}

.vpn-master-card--exhausted,
.vpn-master-row--exhausted {
  border-color: rgba(var(--v-theme-error), 0.35);
}

.vpn-master-card:focus-visible,
.vpn-master-row:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.vpn-master-card-top,
.vpn-master-card-bottom {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  min-width: 0;
}

/* ── Compact Master List Rows (~56–64px per server) ── */
.vpn-master-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  border-radius: 10px;
  overflow: hidden;
}

.vpn-master-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  min-height: 54px;
  padding: 9px 14px;
  background: rgb(var(--v-theme-surface));
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  cursor: pointer;
  transition: background-color 120ms ease;
}

.vpn-master-row:last-child {
  border-bottom: none;
}

.vpn-master-row-identity {
  display: flex;
  align-items: center;
  gap: 8px;
  flex: 1 1 200px;
}

.vpn-master-row-meta {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px 10px;
  flex-shrink: 0;
}

.vpn-master-name {
  font-size: 0.875rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.vpn-master-ip {
  font-size: 0.72rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-region-pill {
  display: inline-flex;
  align-items: center;
  max-width: 120px;
  padding: 1px 7px;
  border-radius: 6px;
  font-size: 0.72rem;
  font-weight: 500;
  background: rgba(var(--v-theme-on-surface), 0.055);
  color: rgba(var(--v-theme-on-surface), 0.8);
}

.vpn-priority-pill {
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 0.7rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-mult-pill {
  padding: 1px 5px;
  border-radius: 5px;
  font-size: 0.68rem;
  font-weight: 600;
  background: rgba(var(--v-theme-warning), 0.14);
  color: rgb(var(--v-theme-warning));
}

.vpn-master-quota-block {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: 3px;
  min-width: 108px;
  max-width: 165px;
}

.vpn-master-quota-block--row {
  min-width: 130px;
}

.vpn-master-quota-label {
  font-size: 0.73rem;
  line-height: 1.2;
}

.vpn-mini-progress-track {
  width: 100%;
  height: 4px;
  border-radius: 999px;
  background: rgba(var(--v-theme-on-surface), 0.09);
  overflow: hidden;
}

.vpn-mini-progress-fill {
  display: block;
  height: 100%;
  border-radius: 999px;
}

.vpn-mini-progress-fill--success {
  background: rgb(var(--v-theme-success));
}

.vpn-mini-progress-fill--warning {
  background: rgb(var(--v-theme-warning));
}

.vpn-mini-progress-fill--error {
  background: rgb(var(--v-theme-error));
}

.vpn-master-chevron {
  opacity: 0.65;
}

/* ── Slide-Over Detail Drawer ── */
.vpn-node-drawer-backdrop {
  position: fixed;
  inset: 0;
  z-index: 2400;
  display: flex;
  justify-content: flex-end;
  background: rgba(0, 0, 0, 0.34);
  backdrop-filter: blur(2px);
}

.vpn-node-drawer {
  width: min(580px, 96vw);
  height: 100%;
  display: flex;
  flex-direction: column;
  background: rgb(var(--v-theme-surface));
  border-left: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.14));
  box-shadow: -12px 0 36px rgba(0, 0, 0, 0.22);
}

.vpn-drawer-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 20px 14px;
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
}

.vpn-drawer-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 600;
  letter-spacing: -0.015em;
}

.vpn-drawer-body {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: 16px 20px 20px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}

.vpn-drawer-section {
  padding-bottom: 16px;
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.08));
}

.vpn-drawer-section:last-child {
  padding-bottom: 0;
  border-bottom: none;
}

.vpn-drawer-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 20px;
  border-top: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  background: rgb(var(--v-theme-surface));
}

.vpn-usage-strip {
  padding: 11px 13px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  background: rgba(var(--v-theme-on-surface), 0.018);
}

.vpn-usage-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 6px 12px;
}

.vpn-calibrate-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 8px;
}

.vpn-calibrate-input {
  max-width: 190px;
  min-width: 145px;
}

.vpn-capacity-subhead {
  font-size: 0.74rem;
  font-weight: 600;
  letter-spacing: 0.01em;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.min-width-0 {
  min-width: 0;
}

@media (max-width: 599.98px) {
  .vpn-nodes-search {
    width: 100%;
  }
}

@media (prefers-reduced-motion: reduce) {
  .vpn-role-chip,
  .vpn-master-card,
  .vpn-master-row {
    transition: none;
  }
}
</style>
