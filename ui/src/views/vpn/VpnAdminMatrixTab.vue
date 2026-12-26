<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="vpn-matrix-shell" data-testid="vpn-admin-matrix-tab">
    <!-- Top Section Toolbar -->
    <div class="vpn-matrix-toolbar mb-4">
      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn-toggle
          v-if="visibleSections.length > 1"
          v-model="activeSection"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          data-testid="vpn-matrix-section-tabs"
        >
          <v-btn v-if="visibleSections.includes('matrix')" value="matrix" size="small" data-testid="vpn-matrix-sub-grid">
            {{ trOr('mh.vpn.matrix.tabGrid', '2D Matrix', '二维线路矩阵') }}
          </v-btn>
          <v-btn v-if="visibleSections.includes('nodes')" value="nodes" size="small" data-testid="vpn-matrix-sub-nodes">
            {{ trOr('mh.vpn.matrix.tabNodes', 'Lines & Exits', '入口专线与落地') }}
          </v-btn>
          <v-btn v-if="visibleSections.includes('groups')" value="groups" size="small" data-testid="vpn-matrix-sub-groups">
            {{ trOr('mh.vpn.matrix.tabGroups', 'Permission Groups', '权限分组') }}
            <span class="vpn-matrix-pill-count mh-tabular ml-1">{{ vpnStore.adminGroups.length }}</span>
          </v-btn>
          <v-btn v-if="visibleSections.includes('subscriptions')" value="subscriptions" size="small" data-testid="vpn-matrix-sub-subscriptions">
            {{ trOr('mh.vpn.matrix.tabSubs', 'Subscriptions & Usage', '订阅与流量') }}
            <span class="vpn-matrix-pill-count mh-tabular ml-1">{{ mergedAccounts.length }}</span>
          </v-btn>
        </v-btn-toggle>
      </div>

      <div class="d-flex align-center flex-wrap ga-2">
        <v-chip
          v-if="matrixDirty"
          size="x-small"
          color="warning"
          variant="tonal"
          data-testid="vpn-matrix-dirty-chip"
        >
          {{ trOr('mh.vpn.matrix.unsaved', 'Unsaved matrix changes', '矩阵有未保存更改') }}
        </v-chip>
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="refreshing"
          data-testid="vpn-matrix-refresh-btn"
          @click="loadAllMatrixData"
        >
          {{ trOr('common.refresh', 'Refresh', '刷新') }}
        </v-btn>
        <v-btn
          v-if="activeSection === 'matrix' || activeSection === 'nodes'"
          size="small"
          color="primary"
          variant="flat"
          prepend-icon="mdi-content-save"
          :loading="vpnStore.savingAdminMatrix"
          :disabled="!matrixDirty"
          data-testid="vpn-matrix-save-btn"
          @click="persistMatrix"
        >
          {{ trOr('mh.vpn.matrix.saveMatrix', 'Save Matrix', '保存矩阵') }}
        </v-btn>
      </div>
    </div>

    <v-alert
      v-if="notice"
      type="success"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="vpn-matrix-notice"
      @click:close="notice = null"
    >
      {{ notice }}
    </v-alert>

    <v-alert
      v-if="localError"
      type="error"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="vpn-matrix-error"
      @click:close="localError = null"
    >
      {{ localError }}
    </v-alert>

    <!-- ═══════════════════════════════════════════════════════════════════
         SECTION 1: 2D INGRESS LINE × EXIT NODE MATRIX GRID
    ═══════════════════════════════════════════════════════════════════ -->
    <div v-if="activeSection === 'matrix'" data-testid="vpn-matrix-section-grid">
      <v-card variant="outlined" class="mb-4">
        <v-card-text class="pa-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-1 font-weight-semibold">
                {{ trOr('mh.vpn.matrix.gridTitle', 'Ingress Line × Exit Node Matrix', '入口专线 × 落地节点矩阵') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{
                  trOr(
                    'mh.vpn.matrix.gridSub',
                    'Toggle each Ingress × Exit cell and tune billing multiplier, traffic class, port, and protocols. Underlay transit is managed separately.',
                    '开启或关闭每个入口 × 落地单元，并配置倍率、流量类型、端口与协议；底层中转链路自动解耦调度。',
                  )
                }}
              </div>
            </div>
            <div class="d-flex align-center flex-wrap ga-2">
              <v-chip
                v-if="fabricStatusMeta"
                size="x-small"
                variant="tonal"
                :color="fabricStatusMeta.color"
                :title="fabricStatusMeta.tooltip"
                class="mh-tabular"
                data-testid="vpn-matrix-fabric-status"
              >
                {{ fabricStatusMeta.label }}
              </v-chip>
              <v-chip size="x-small" variant="tonal" class="mh-tabular">
                {{ enabledCellCount }} / {{ matrixDraft.lines.length * matrixDraft.exits.length }}
                {{ trOr('mh.vpn.matrix.cellsEnabled', 'active cells', '个已启用单元') }}
              </v-chip>
            </div>
          </div>

          <v-alert
            v-if="!matrixDraft.lines.length || !matrixDraft.exits.length"
            type="info"
            variant="tonal"
            density="compact"
            data-testid="vpn-matrix-empty-alert"
          >
            {{
              trOr(
                'mh.vpn.matrix.gridEmpty',
                'Add at least one Ingress Line and one Exit Node in "Lines & Exits" to configure matrix cells.',
                '请先在“入口专线与落地”中添加至少一条入口专线和一个落地节点，再配置二维矩阵单元。',
              )
            }}
          </v-alert>

          <div v-else class="vpn-matrix-table-wrap">
            <table class="vpn-matrix-table" data-testid="vpn-matrix-grid-table">
              <thead>
                <tr>
                  <th class="vpn-matrix-corner">
                    {{ trOr('mh.vpn.matrix.lineExitCorner', 'Ingress Line \\ Exit Node', '入口专线 \\ 落地节点') }}
                  </th>
                  <th v-for="exitItem in matrixDraft.exits" :key="exitItem.id" class="vpn-matrix-col-head">
                    <div class="d-flex flex-column ga-1">
                      <div class="d-flex align-center ga-1">
                        <span
                          class="vpn-matrix-dot"
                          :class="exitItem.online !== false && exitItem.enabled ? 'vpn-matrix-dot--ok' : 'vpn-matrix-dot--off'"
                        />
                        <span class="font-weight-semibold text-truncate">{{ exitItem.name }}</span>
                      </div>
                      <div class="d-flex align-center flex-wrap ga-1 text-caption text-medium-emphasis">
                        <span v-if="exitItem.region || exitItem.city">
                          {{ [exitItem.region, exitItem.city].filter(Boolean).join(' · ') }}
                        </span>
                        <span
                          class="vpn-ip-fresh-badge mh-mono"
                          :class="`vpn-ip-fresh-badge--${exitIpFreshness(exitItem)}`"
                          :data-testid="`vpn-matrix-col-ip-${exitItem.id}`"
                        >
                          {{ exitItem.verified_outbound_ip || trOr('mh.vpn.matrix.ipUnverified', 'Unverified', '未校验') }}
                        </span>
                      </div>
                    </div>
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="line in matrixDraft.lines" :key="line.id">
                  <th class="vpn-matrix-row-head">
                    <div class="d-flex flex-column ga-0.5">
                      <div class="d-flex align-center ga-1">
                        <span
                          class="vpn-matrix-dot"
                          :class="line.online !== false && line.enabled ? 'vpn-matrix-dot--ok' : 'vpn-matrix-dot--off'"
                        />
                        <span class="font-weight-semibold">{{ line.name }}</span>
                      </div>
                      <span class="text-caption text-medium-emphasis mh-mono">
                        {{ line.public_host || line.node_id }}
                      </span>
                      <span class="text-caption text-medium-emphasis mh-tabular">
                        {{ trOr('mh.vpn.matrix.defaultMult', 'Default', '默认') }} {{ formatMultiplierPpm(line.default_multiplier_ppm) }}
                      </span>
                    </div>
                  </th>
                  <td
                    v-for="exitItem in matrixDraft.exits"
                    :key="`${line.id}:${exitItem.id}`"
                    class="vpn-matrix-cell"
                    :class="{
                      'vpn-matrix-cell--enabled': findCell(line.id, exitItem.id)?.enabled,
                      'vpn-matrix-cell--selected':
                        selectedCellKey === cellKey(line.id, exitItem.id),
                    }"
                    :data-testid="`vpn-matrix-cell-${line.id}-${exitItem.id}`"
                    @click="selectCellForInspect(line, exitItem)"
                  >
                    <div class="d-flex align-center justify-space-between ga-2 mb-1">
                      <button
                        type="button"
                        role="switch"
                        class="vpn-apple-switch"
                        :class="{ 'vpn-apple-switch--on': Boolean(findCell(line.id, exitItem.id)?.enabled) }"
                        :aria-checked="Boolean(findCell(line.id, exitItem.id)?.enabled)"
                        :aria-label="`${line.name} × ${exitItem.name}`"
                        :data-testid="`vpn-matrix-cell-toggle-${line.id}-${exitItem.id}`"
                        @click.stop="toggleCellEnabled(line, exitItem)"
                      >
                        <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                      </button>
                      <span
                        v-if="findCell(line.id, exitItem.id)?.enabled"
                        class="vpn-matrix-mult-pill mh-mono mh-tabular"
                      >
                        {{ formatMultiplierPpm(findCell(line.id, exitItem.id)?.multiplier_ppm) }}
                      </span>
                    </div>

                    <div v-if="findCell(line.id, exitItem.id)?.enabled" class="vpn-matrix-cell-meta">
                      <span class="vpn-matrix-tag">
                        {{
                          findCell(line.id, exitItem.id)?.traffic_class === 'bulk'
                            ? trOr('mh.vpn.matrix.classBulk', 'Bulk', '大流量')
                            : trOr('mh.vpn.matrix.classInteractive', 'Interactive', '交互优先')
                        }}
                      </span>
                      <span
                        v-if="findCell(line.id, exitItem.id)?.public_port"
                        class="vpn-matrix-tag mh-mono"
                      >
                        :{{ findCell(line.id, exitItem.id)?.public_port }}
                      </span>
                      <span
                        v-for="proto in findCell(line.id, exitItem.id)?.protocols ?? []"
                        :key="proto"
                        class="vpn-matrix-tag vpn-matrix-tag--proto mh-mono"
                      >
                        {{ protocolShortLabel(proto) }}
                      </span>
                    </div>
                    <div v-else class="text-caption text-medium-emphasis">
                      {{ trOr('mh.vpn.matrix.cellOff', 'Disabled', '未启用') }}
                    </div>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </v-card-text>
      </v-card>

      <!-- Selected Cell Inspector (Multiplier, Traffic Class, Public Port, Protocols) -->
      <v-card
        v-if="inspectedCell"
        variant="outlined"
        class="vpn-matrix-inspector"
        data-testid="vpn-matrix-cell-inspector"
      >
        <v-card-text class="pa-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div class="d-flex align-center flex-wrap ga-2">
              <v-icon size="18" color="primary">mdi-tune-variant</v-icon>
              <span class="text-subtitle-2 font-weight-semibold">
                {{ inspectedCellTitle }}
              </span>
              <span class="text-caption text-medium-emphasis mh-mono">
                {{ inspectedCell.id }}
              </span>
            </div>
            <div class="d-flex align-center ga-2">
              <span class="text-caption text-medium-emphasis">
                {{ trOr('mh.vpn.matrix.cellEnabledLabel', 'Enabled', '启用单元') }}
              </span>
              <button
                type="button"
                role="switch"
                class="vpn-apple-switch"
                :class="{ 'vpn-apple-switch--on': inspectedCell.enabled }"
                :aria-checked="inspectedCell.enabled"
                data-testid="vpn-matrix-inspector-enabled"
                @click="onInspectorToggleEnabled"
              >
                <span class="vpn-apple-switch-thumb" aria-hidden="true" />
              </button>
            </div>
          </div>

          <v-row dense>
            <!-- Traffic Class -->
            <v-col cols="12" sm="4">
              <div class="vpn-field-label mb-1">
                {{ trOr('mh.vpn.matrix.trafficClass', 'Traffic Class', '流量等级') }}
              </div>
              <v-btn-toggle
                :model-value="inspectedCell.traffic_class"
                mandatory
                density="compact"
                variant="outlined"
                divided
                class="mh-segmented w-100"
                data-testid="vpn-matrix-inspector-class"
                @update:model-value="(val) => val && updateInspectedCell({ traffic_class: String(val) as 'interactive' | 'bulk' })"
              >
                <v-btn value="interactive" size="small" class="flex-grow-1">
                  {{ trOr('mh.vpn.matrix.classInteractive', 'Interactive', '交互优先') }}
                </v-btn>
                <v-btn value="bulk" size="small" class="flex-grow-1">
                  {{ trOr('mh.vpn.matrix.classBulk', 'Bulk', '大流量') }}
                </v-btn>
              </v-btn-toggle>
            </v-col>

            <!-- Billing Multiplier Presets + Custom -->
            <v-col cols="12" sm="4">
              <div class="vpn-field-label mb-1">
                {{ trOr('mh.vpn.matrix.multiplier', 'Billing Multiplier', '流量倍率') }}
              </div>
              <div class="d-flex align-center flex-wrap ga-1">
                <button
                  v-for="preset in VPN_MULTIPLIER_PRESETS"
                  :key="preset.ppm"
                  type="button"
                  class="vpn-preset-chip mh-mono"
                  :class="{ 'vpn-preset-chip--active': inspectedCell.multiplier_ppm === preset.ppm }"
                  :data-testid="`vpn-matrix-mult-${preset.label}`"
                  @click="updateInspectedCell({ multiplier_ppm: preset.ppm })"
                >
                  {{ preset.label }}
                </button>
                <v-text-field
                  :model-value="inspectedCell.multiplier_ppm / 1_000_000"
                  type="number"
                  step="0.1"
                  min="0.1"
                  max="20"
                  density="compact"
                  variant="outlined"
                  hide-details
                  class="vpn-mult-input mh-mono"
                  data-testid="vpn-matrix-inspector-mult"
                  @update:model-value="onCustomMultiplierInput"
                />
              </div>
            </v-col>

            <!-- Public Port -->
            <v-col cols="12" sm="4">
              <div class="vpn-field-label mb-1">
                {{ trOr('mh.vpn.matrix.publicPort', 'Public Port', '公网端口') }}
              </div>
              <v-text-field
                :model-value="inspectedCell.public_port ?? ''"
                type="number"
                min="1"
                max="65535"
                density="compact"
                variant="outlined"
                hide-details
                :placeholder="trOr('mh.vpn.matrix.autoPort', 'Auto / Shared', '自动分配')"
                class="mh-mono"
                data-testid="vpn-matrix-inspector-port"
                @update:model-value="onInspectorPortInput"
              />
            </v-col>

            <!-- Protocols (SS2022 / VLESS-Reality styled switches; preserves any legacy protocol on existing cells) -->
            <v-col cols="12" class="mt-2">
              <div class="vpn-field-label mb-1">
                {{ trOr('mh.vpn.matrix.protocols', 'Client Access Protocols', '接入协议') }}
              </div>
              <div class="d-flex align-center flex-wrap ga-3">
                <div
                  v-for="proto in inspectorProtocolChoices"
                  :key="proto.id"
                  class="vpn-proto-switch-tile"
                >
                  <button
                    type="button"
                    role="switch"
                    class="vpn-apple-switch"
                    :class="{ 'vpn-apple-switch--on': inspectedCell.protocols.includes(proto.id) }"
                    :aria-checked="inspectedCell.protocols.includes(proto.id)"
                    :data-testid="`vpn-matrix-proto-${proto.id}`"
                    @click="toggleInspectedProtocol(proto.id)"
                  >
                    <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                  </button>
                  <span class="text-body-2 font-weight-medium mh-mono">{{ proto.label }}</span>
                </div>
              </div>
            </v-col>
          </v-row>
        </v-card-text>
      </v-card>
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════
         SECTION 2: INGRESS LINES & EXIT NODES MANAGEMENT
    ═══════════════════════════════════════════════════════════════════ -->
    <div v-else-if="activeSection === 'nodes'" data-testid="vpn-matrix-section-nodes">
      <v-row dense>
        <!-- Ingress Lines Card -->
        <v-col cols="12" lg="6">
          <v-card variant="outlined" class="h-100">
            <v-card-text class="pa-4">
              <div class="d-flex align-center justify-space-between ga-2 mb-3">
                <div>
                  <div class="text-subtitle-1 font-weight-semibold">
                    {{ trOr('mh.vpn.matrix.linesTitle', 'Ingress Lines', '入口专线 (Lines)') }}
                  </div>
                  <div class="text-caption text-medium-emphasis">
                    {{ trOr('mh.vpn.matrix.linesSub', 'Ingress node, public hostname, and default billing multiplier.', '配置入口节点、公网域名与默认流量倍率。') }}
                  </div>
                </div>
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  prepend-icon="mdi-plus"
                  data-testid="vpn-matrix-add-line-btn"
                  @click="showAddLine = !showAddLine"
                >
                  {{ trOr('mh.vpn.matrix.addLine', 'Add Line', '新增专线') }}
                </v-btn>
              </div>

              <div v-if="showAddLine" class="vpn-inline-form mb-3" data-testid="vpn-matrix-add-line-form">
                <v-row dense>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newLine.name"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :label="trOr('mh.vpn.matrix.lineName', 'Line Name', '专线名称')"
                      data-testid="vpn-matrix-new-line-name"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newLine.node_id"
                      density="compact"
                      variant="outlined"
                      hide-details
                      class="mh-mono"
                      :label="trOr('mh.vpn.matrix.ingressNodeId', 'Ingress Node ID', '入口节点 ID')"
                      data-testid="vpn-matrix-new-line-node"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newLine.public_host"
                      density="compact"
                      variant="outlined"
                      hide-details
                      class="mh-mono"
                      :label="trOr('mh.vpn.matrix.publicHost', 'Public Host', '公网接入域名/IP')"
                      data-testid="vpn-matrix-new-line-host"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-select
                      v-model="newLine.default_multiplier_ppm"
                      :items="multiplierSelectItems"
                      item-title="title"
                      item-value="value"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :label="trOr('mh.vpn.matrix.defaultMult', 'Default Multiplier', '默认倍率')"
                    />
                  </v-col>
                </v-row>
                <div class="d-flex justify-end ga-2 mt-2">
                  <v-btn size="x-small" variant="text" @click="showAddLine = false">
                    {{ trOr('common.cancel', 'Cancel', '取消') }}
                  </v-btn>
                  <v-btn
                    size="x-small"
                    color="primary"
                    variant="flat"
                    data-testid="vpn-matrix-confirm-line-btn"
                    @click="addLine"
                  >
                    {{ trOr('mh.vpn.matrix.confirmAdd', 'Add', '添加') }}
                  </v-btn>
                </div>
              </div>

              <div v-if="matrixDraft.lines.length" class="d-flex flex-column ga-2">
                <div
                  v-for="line in matrixDraft.lines"
                  :key="line.id"
                  class="vpn-entity-row"
                  :data-testid="`vpn-matrix-line-row-${line.id}`"
                >
                  <div class="min-width-0">
                    <div class="d-flex align-center flex-wrap ga-2">
                      <span class="font-weight-semibold text-body-2">{{ line.name }}</span>
                      <span class="vpn-matrix-mult-pill mh-mono">{{ formatMultiplierPpm(line.default_multiplier_ppm) }}</span>
                    </div>
                    <div class="text-caption text-medium-emphasis mh-mono text-truncate">
                      {{ line.public_host }} · {{ line.node_id }}
                    </div>
                  </div>
                  <div class="d-flex align-center ga-2 flex-shrink-0">
                    <button
                      type="button"
                      role="switch"
                      class="vpn-apple-switch"
                      :class="{ 'vpn-apple-switch--on': line.enabled }"
                      :aria-checked="line.enabled"
                      :data-testid="`vpn-matrix-line-switch-${line.id}`"
                      @click="toggleLineEnabled(line.id)"
                    >
                      <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                    </button>
                    <v-btn
                      icon="mdi-delete-outline"
                      size="x-small"
                      variant="text"
                      color="error"
                      :data-testid="`vpn-matrix-line-delete-${line.id}`"
                      @click="removeLine(line.id)"
                    />
                  </div>
                </div>
              </div>
              <div v-else class="text-caption text-medium-emphasis py-4 text-center">
                {{ trOr('mh.vpn.matrix.noLines', 'No ingress lines configured.', '暂无入口专线。') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>

        <!-- Exit Nodes Card -->
        <v-col cols="12" lg="6">
          <v-card variant="outlined" class="h-100">
            <v-card-text class="pa-4">
              <div class="d-flex align-center justify-space-between ga-2 mb-3">
                <div>
                  <div class="text-subtitle-1 font-weight-semibold">
                    {{ trOr('mh.vpn.matrix.exitsTitle', 'Exit Nodes', '落地节点 (Exits)') }}
                  </div>
                  <div class="text-caption text-medium-emphasis">
                    {{ trOr('mh.vpn.matrix.exitsSub', 'Region, city label, and live verified outbound IP freshness.', '配置落地地区、城市与出站 IP 实时校验状态。') }}
                  </div>
                </div>
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  prepend-icon="mdi-plus"
                  data-testid="vpn-matrix-add-exit-btn"
                  @click="showAddExit = !showAddExit"
                >
                  {{ trOr('mh.vpn.matrix.addExit', 'Add Exit', '新增落地') }}
                </v-btn>
              </div>

              <div v-if="showAddExit" class="vpn-inline-form mb-3" data-testid="vpn-matrix-add-exit-form">
                <v-row dense>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newExit.name"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :label="trOr('mh.vpn.matrix.exitName', 'Exit Name', '落地名称')"
                      data-testid="vpn-matrix-new-exit-name"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newExit.node_id"
                      density="compact"
                      variant="outlined"
                      hide-details
                      class="mh-mono"
                      :label="trOr('mh.vpn.matrix.exitNodeId', 'Exit Node ID', '落地节点 ID')"
                      data-testid="vpn-matrix-new-exit-node"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newExit.region"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :label="trOr('mh.vpn.matrix.region', 'Region (e.g. JP)', '国家/地区代码')"
                    />
                  </v-col>
                  <v-col cols="12" sm="6">
                    <v-text-field
                      v-model="newExit.city"
                      density="compact"
                      variant="outlined"
                      hide-details
                      :label="trOr('mh.vpn.matrix.city', 'City (e.g. Tokyo)', '城市')"
                    />
                  </v-col>
                </v-row>
                <div class="d-flex justify-end ga-2 mt-2">
                  <v-btn size="x-small" variant="text" @click="showAddExit = false">
                    {{ trOr('common.cancel', 'Cancel', '取消') }}
                  </v-btn>
                  <v-btn
                    size="x-small"
                    color="primary"
                    variant="flat"
                    data-testid="vpn-matrix-confirm-exit-btn"
                    @click="addExit"
                  >
                    {{ trOr('mh.vpn.matrix.confirmAdd', 'Add', '添加') }}
                  </v-btn>
                </div>
              </div>

              <div v-if="matrixDraft.exits.length" class="d-flex flex-column ga-2">
                <div
                  v-for="exitItem in matrixDraft.exits"
                  :key="exitItem.id"
                  class="vpn-entity-row"
                  :data-testid="`vpn-matrix-exit-row-${exitItem.id}`"
                >
                  <div class="min-width-0">
                    <div class="d-flex align-center flex-wrap ga-2">
                      <span class="font-weight-semibold text-body-2">{{ exitItem.name }}</span>
                      <span v-if="exitItem.region || exitItem.city" class="vpn-matrix-tag">
                        {{ [exitItem.region, exitItem.city].filter(Boolean).join(' · ') }}
                      </span>
                      <span
                        class="vpn-ip-fresh-badge mh-mono"
                        :class="`vpn-ip-fresh-badge--${exitIpFreshness(exitItem)}`"
                        :data-testid="`vpn-matrix-exit-ip-${exitItem.id}`"
                      >
                        <span class="vpn-ip-fresh-dot" aria-hidden="true" />
                        <span>
                          {{ exitItem.verified_outbound_ip || trOr('mh.vpn.matrix.ipUnverified', 'Unverified', '未校验') }}
                        </span>
                        <span class="vpn-ip-fresh-state">
                          ({{ freshnessLabel(exitIpFreshness(exitItem)) }})
                        </span>
                      </span>
                    </div>
                    <div class="text-caption text-medium-emphasis mh-mono text-truncate">
                      {{ exitItem.node_id }}
                    </div>
                  </div>
                  <div class="d-flex align-center ga-2 flex-shrink-0">
                    <button
                      type="button"
                      role="switch"
                      class="vpn-apple-switch"
                      :class="{ 'vpn-apple-switch--on': exitItem.enabled }"
                      :aria-checked="exitItem.enabled"
                      :data-testid="`vpn-matrix-exit-switch-${exitItem.id}`"
                      @click="toggleExitEnabled(exitItem.id)"
                    >
                      <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                    </button>
                    <v-btn
                      icon="mdi-delete-outline"
                      size="x-small"
                      variant="text"
                      color="error"
                      :data-testid="`vpn-matrix-exit-delete-${exitItem.id}`"
                      @click="removeExit(exitItem.id)"
                    />
                  </div>
                </div>
              </div>
              <div v-else class="text-caption text-medium-emphasis py-4 text-center">
                {{ trOr('mh.vpn.matrix.noExits', 'No exit nodes configured.', '暂无落地节点。') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════
         SECTION 3: PERMISSION GROUPS (Explicit Cell Checklist + Default Caps)
    ═══════════════════════════════════════════════════════════════════ -->
    <div v-else-if="activeSection === 'groups'" data-testid="vpn-matrix-section-groups">
      <v-row dense>
        <v-col cols="12" md="5">
          <v-card variant="outlined" class="h-100">
            <v-card-text class="pa-4">
              <div class="d-flex align-center justify-space-between ga-2 mb-3">
                <span class="text-subtitle-1 font-weight-semibold">
                  {{ trOr('mh.vpn.matrix.groupsTitle', 'Permission Groups', '权限分组') }}
                </span>
                <v-btn
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  prepend-icon="mdi-plus"
                  data-testid="vpn-group-new-btn"
                  @click="startNewGroup"
                >
                  {{ trOr('mh.vpn.matrix.newGroup', 'New Group', '新建分组') }}
                </v-btn>
              </div>

              <div v-if="vpnStore.adminGroups.length" class="d-flex flex-column ga-2">
                <div
                  v-for="grp in vpnStore.adminGroups"
                  :key="grp.id"
                  role="button"
                  tabindex="0"
                  class="vpn-entity-row vpn-entity-row--clickable"
                  :class="{ 'vpn-entity-row--selected': groupDraft.id === grp.id }"
                  :data-testid="`vpn-group-row-${grp.id}`"
                  @click="editGroup(grp)"
                  @keydown.enter.prevent="editGroup(grp)"
                >
                  <div class="min-width-0">
                    <div class="font-weight-semibold text-body-2">{{ grp.name }}</div>
                    <div class="text-caption text-medium-emphasis mh-tabular">
                      {{ grp.ordered_cell_ids.length }}
                      {{ trOr('mh.vpn.matrix.cellsWord', 'cells', '条线路单元') }}
                      <template v-if="grp.default_traffic_quota_bytes">
                        · {{ formatTrafficBytes(grp.default_traffic_quota_bytes) }}
                      </template>
                      <template v-if="grp.default_speed_limit_mbps">
                        · {{ grp.default_speed_limit_mbps }} Mbps
                      </template>
                    </div>
                  </div>
                  <v-btn
                    icon="mdi-delete-outline"
                    size="x-small"
                    variant="text"
                    color="error"
                    :loading="vpnStore.deletingAdminGroupId === grp.id"
                    :data-testid="`vpn-group-delete-${grp.id}`"
                    @click.stop="removeGroup(grp.id)"
                  />
                </div>
              </div>
              <div v-else class="text-caption text-medium-emphasis py-6 text-center">
                {{ trOr('mh.vpn.matrix.noGroups', 'No permission groups created yet.', '暂未创建权限分组。') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>

        <v-col cols="12" md="7">
          <v-card variant="outlined" data-testid="vpn-group-editor-card">
            <v-card-text class="pa-4">
              <div class="d-flex align-center justify-space-between ga-2 mb-3">
                <span class="text-subtitle-2 font-weight-semibold">
                  {{
                    groupDraft.id
                      ? trOr('mh.vpn.matrix.editGroup', 'Edit Permission Group', '编辑权限分组')
                      : trOr('mh.vpn.matrix.createGroup', 'Create Permission Group', '新建权限分组')
                  }}
                </span>
                <v-btn
                  size="small"
                  color="primary"
                  variant="flat"
                  prepend-icon="mdi-content-save"
                  :loading="Boolean(vpnStore.savingAdminGroupId)"
                  :disabled="!groupDraft.name.trim()"
                  data-testid="vpn-group-save-btn"
                  @click="persistGroup"
                >
                  {{ trOr('common.save', 'Save', '保存') }}
                </v-btn>
              </div>

              <v-row dense class="mb-3">
                <v-col cols="12" sm="6">
                  <v-text-field
                    v-model="groupDraft.name"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.matrix.groupName', 'Group Name', '分组名称')"
                    data-testid="vpn-group-name-input"
                  />
                </v-col>
                <v-col cols="12" sm="6">
                  <v-text-field
                    v-model="groupDraft.description"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.matrix.groupDesc', 'Description', '备注说明')"
                  />
                </v-col>
                <v-col cols="12" sm="4">
                  <v-text-field
                    v-model.number="groupDraft.default_quota_gb"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.matrix.defaultQuotaGb', 'Default Quota (GiB)', '默认月配额 (GiB)')"
                    data-testid="vpn-group-quota-input"
                  />
                </v-col>
                <v-col cols="12" sm="4">
                  <v-text-field
                    v-model.number="groupDraft.default_speed_limit_mbps"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.matrix.defaultSpeed', 'Speed Cap (Mbps)', '默认限速 (Mbps)')"
                    data-testid="vpn-group-speed-input"
                  />
                </v-col>
                <v-col cols="12" sm="4">
                  <v-text-field
                    v-model.number="groupDraft.default_device_limit"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.matrix.defaultDevices', 'Device Limit', '默认设备上限')"
                    data-testid="vpn-group-devices-input"
                  />
                </v-col>
              </v-row>

              <!-- Explicit Cell Checklist (Styled Switches) -->
              <div class="d-flex align-center justify-space-between ga-2 mb-2">
                <span class="vpn-field-label">
                  {{ trOr('mh.vpn.matrix.groupCellsLabel', 'Assigned Ingress × Exit Cells', '包含的入口 × 落地单元') }}
                  ({{ groupDraft.ordered_cell_ids.length }})
                </span>
                <div class="d-flex ga-1">
                  <v-btn size="x-small" variant="text" @click="selectAllGroupCells">
                    {{ trOr('mh.vpn.grants.selectAll', 'Select All', '全选') }}
                  </v-btn>
                  <v-btn size="x-small" variant="text" @click="groupDraft.ordered_cell_ids = []">
                    {{ trOr('mh.vpn.grants.clear', 'Clear', '清空') }}
                  </v-btn>
                </div>
              </div>

              <div v-if="enabledCellsList.length" class="vpn-group-cells-grid">
                <div
                  v-for="cell in enabledCellsList"
                  :key="cell.id"
                  class="vpn-group-cell-item"
                >
                  <button
                    type="button"
                    role="switch"
                    class="vpn-apple-switch"
                    :class="{ 'vpn-apple-switch--on': groupDraft.ordered_cell_ids.includes(cell.id) }"
                    :aria-checked="groupDraft.ordered_cell_ids.includes(cell.id)"
                    :data-testid="`vpn-group-cell-switch-${cell.id}`"
                    @click="toggleGroupCell(cell.id)"
                  >
                    <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                  </button>
                  <div class="min-width-0">
                    <div class="text-body-2 font-weight-medium text-truncate">
                      {{ cellDisplayLabel(cell) }}
                    </div>
                    <div class="text-caption text-medium-emphasis mh-mono">
                      {{ formatMultiplierPpm(cell.multiplier_ppm) }} · {{ cell.traffic_class }}
                    </div>
                  </div>
                </div>
              </div>
              <div v-else class="text-caption text-medium-emphasis py-3">
                {{ trOr('mh.vpn.matrix.noEnabledCells', 'Enable at least one cell in the 2D Matrix first.', '请先在二维矩阵中启用至少一个线路单元。') }}
              </div>
            </v-card-text>
          </v-card>
        </v-col>
      </v-row>
    </div>

    <!-- ═══════════════════════════════════════════════════════════════════
         SECTION 4: ACCOUNTS, LIMITS, SUBSCRIPTIONS & LIVE USAGE BY USER × LINE
    ═══════════════════════════════════════════════════════════════════ -->
    <div v-else data-testid="vpn-matrix-section-subscriptions">
      <v-card variant="outlined" class="mb-4">
        <v-card-text class="pa-4">
          <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-subtitle-1 font-weight-semibold">
                {{ trOr('mh.vpn.matrix.subsTitle', 'Account Subscriptions & Quotas', '账号订阅、限额与密钥管理') }}
              </div>
              <div class="text-caption text-medium-emphasis">
                {{ trOr('mh.vpn.matrix.subsSub', 'Assign permission groups, limits, copy multi-format links, or rotate tokens.', '为账号分配权限分组与限额、复制多格式订阅链接或一键轮换订阅密钥。') }}
              </div>
            </div>
            <v-text-field
              v-model="subSearch"
              density="compact"
              variant="outlined"
              hide-details
              clearable
              prepend-inner-icon="mdi-magnify"
              :placeholder="trOr('mh.vpn.grants.searchPlaceholder', 'Search accounts…', '搜索账号…')"
              class="vpn-sub-search"
              data-testid="vpn-admin-sub-search"
            />
          </div>

          <div v-if="!filteredAccounts.length" class="text-caption text-medium-emphasis py-5 text-center">
            {{ trOr('mh.vpn.matrix.noSubs', 'No subscription accounts found.', '暂无可管理的订阅账号。') }}
          </div>

          <div v-else class="d-flex flex-column ga-3">
            <div
              v-for="sub in filteredAccounts"
              :key="sub.user_id"
              class="vpn-admin-sub-card"
              :data-testid="`vpn-admin-sub-card-${sub.user_id}`"
            >
              <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-2">
                <div class="d-flex align-center flex-wrap ga-2 min-width-0">
                  <span class="font-weight-semibold text-body-2">
                    {{ sub.display_name || sub.username || sub.email || sub.user_id }}
                  </span>
                  <span v-if="sub.email" class="text-caption text-medium-emphasis">{{ sub.email }}</span>
                  <v-chip
                    size="x-small"
                    variant="tonal"
                    :color="subDraftFor(sub).suspended ? 'error' : 'success'"
                  >
                    {{
                      subDraftFor(sub).suspended
                        ? trOr('mh.vpn.subs.statusSuspended', 'Suspended', '已停用')
                        : trOr('mh.vpn.subs.statusActive', 'Active', '正常')
                    }}
                  </v-chip>
                  <span class="text-caption text-medium-emphasis mh-mono mh-tabular">
                    {{ formatTrafficBytes(sub.traffic_used_bytes || 0) }}
                    <template v-if="sub.traffic_quota_bytes">
                      / {{ formatTrafficBytes(sub.traffic_quota_bytes) }}
                    </template>
                  </span>
                </div>

                <div class="d-flex align-center flex-wrap ga-2">
                  <div class="d-flex align-center ga-1">
                    <span class="text-caption text-medium-emphasis">
                      {{ trOr('mh.vpn.grants.allowDirect', 'Direct Exit', '允许直连落地') }}
                    </span>
                    <button
                      type="button"
                      role="switch"
                      class="vpn-apple-switch"
                      :class="{ 'vpn-apple-switch--on': subDraftFor(sub).allow_direct_exit }"
                      :aria-checked="subDraftFor(sub).allow_direct_exit"
                      :data-testid="`vpn-admin-sub-direct-${sub.user_id}`"
                      @click="subDraftFor(sub).allow_direct_exit = !subDraftFor(sub).allow_direct_exit"
                    >
                      <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                    </button>
                  </div>
                  <div class="d-flex align-center ga-1">
                    <span class="text-caption text-medium-emphasis">
                      {{ trOr('mh.vpn.grants.suspended', 'Suspend', '停用') }}
                    </span>
                    <button
                      type="button"
                      role="switch"
                      class="vpn-apple-switch vpn-apple-switch--danger"
                      :class="{ 'vpn-apple-switch--on': subDraftFor(sub).suspended }"
                      :aria-checked="subDraftFor(sub).suspended"
                      :data-testid="`vpn-admin-sub-suspend-${sub.user_id}`"
                      @click="subDraftFor(sub).suspended = !subDraftFor(sub).suspended"
                    >
                      <span class="vpn-apple-switch-thumb" aria-hidden="true" />
                    </button>
                  </div>
                  <v-btn
                    size="x-small"
                    variant="outlined"
                    prepend-icon="mdi-restart"
                    :loading="vpnStore.resettingGrantUserId === sub.user_id"
                    :data-testid="`vpn-admin-sub-reset-traffic-${sub.user_id}`"
                    @click="resetSubTraffic(sub.user_id)"
                  >
                    {{ trOr('mh.vpn.grants.resetTraffic', 'Reset Traffic', '清零流量') }}
                  </v-btn>
                  <v-btn
                    size="x-small"
                    variant="outlined"
                    color="warning"
                    prepend-icon="mdi-key-change"
                    :loading="vpnStore.rotatingSubscriptionUserId === sub.user_id"
                    :data-testid="`vpn-admin-sub-rotate-${sub.user_id}`"
                    @click="rotateToken(sub.user_id)"
                  >
                    {{ trOr('mh.vpn.matrix.rotateToken', 'Rotate Token', '轮换密钥') }}
                  </v-btn>
                  <v-btn
                    size="x-small"
                    color="primary"
                    variant="flat"
                    prepend-icon="mdi-content-save"
                    :loading="vpnStore.savingAdminSubscriptionUserId === sub.user_id"
                    :data-testid="`vpn-admin-sub-save-${sub.user_id}`"
                    @click="saveSub(sub)"
                  >
                    {{ trOr('common.save', 'Save', '保存') }}
                  </v-btn>
                </div>
              </div>

              <!-- Group Assignment Pills (role="switch") -->
              <div v-if="vpnStore.adminGroups.length" class="d-flex align-center flex-wrap ga-2 mb-2">
                <span class="text-caption text-medium-emphasis">
                  {{ trOr('mh.vpn.matrix.assignGroups', 'Groups:', '分组：') }}
                </span>
                <button
                  v-for="grp in vpnStore.adminGroups"
                  :key="grp.id"
                  type="button"
                  role="switch"
                  class="vpn-preset-chip"
                  :class="{ 'vpn-preset-chip--active': subDraftFor(sub).group_ids.includes(grp.id) }"
                  :aria-checked="subDraftFor(sub).group_ids.includes(grp.id)"
                  :data-testid="`vpn-admin-sub-grp-${sub.user_id}-${grp.id}`"
                  @click="toggleSubGroup(sub, grp.id)"
                >
                  {{ grp.name }}
                </button>
              </div>

              <!-- Quota / Speed / Device / Reset Day / Expiry -->
              <v-row dense class="mb-2">
                <v-col cols="6" sm="2">
                  <v-text-field
                    v-model.number="subDraftFor(sub).traffic_quota_gb"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.matrix.quotaGb', 'Quota (GiB)', '配额 (GiB)')"
                  />
                </v-col>
                <v-col cols="6" sm="2">
                  <v-text-field
                    v-model.number="subDraftFor(sub).traffic_reset_day"
                    type="number"
                    min="1"
                    max="28"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.grants.resetDay', 'Reset Day', '重置日')"
                  />
                </v-col>
                <v-col cols="6" sm="2">
                  <v-text-field
                    v-model.number="subDraftFor(sub).speed_limit_mbps"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.grants.speedLimitMbps', 'Speed (Mbps)', '限速 (Mbps)')"
                  />
                </v-col>
                <v-col cols="6" sm="2">
                  <v-text-field
                    v-model.number="subDraftFor(sub).device_limit"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :label="trOr('mh.vpn.grants.deviceLimit', 'Device / IP Limit', '设备/IP 上限')"
                  />
                </v-col>
                <v-col cols="6" sm="2">
                  <v-text-field
                    v-model="subDraftFor(sub).max_concurrent_flows"
                    type="number"
                    min="0"
                    density="compact"
                    variant="outlined"
                    hide-details
                    :placeholder="trOr('mh.vpn.grants.maxFlowsPlaceholder', '256 · 0=∞', '默认256 · 0不限')"
                    :label="trOr('mh.vpn.grants.maxFlows', 'Max Flows', '最大并发流')"
                    :data-testid="`vpn-admin-sub-max-flows-${sub.user_id}`"
                    @update:model-value="subDraftFlowsTouched[sub.user_id] = true"
                  />
                </v-col>
                <v-col cols="12" sm="2">
                  <v-text-field
                    v-model="subDraftFor(sub).expires_at_date"
                    type="date"
                    density="compact"
                    variant="outlined"
                    hide-details
                    clearable
                    :label="trOr('mh.vpn.grants.expiresAt', 'Expires', '到期日')"
                  />
                </v-col>
              </v-row>

              <!-- Copy Multi-Format Subscription URLs -->
              <div class="d-flex align-center flex-wrap ga-1">
                <span class="text-caption text-medium-emphasis mr-1">
                  {{ trOr('mh.vpn.matrix.subLinks', 'Subscription URLs:', '订阅链接：') }}
                </span>
                <v-btn
                  v-for="fmt in ADMIN_SUB_FORMATS"
                  :key="fmt.key"
                  size="x-small"
                  :variant="copiedAdminSubKey === `${sub.user_id}:${fmt.key}` ? 'tonal' : 'outlined'"
                  :color="copiedAdminSubKey === `${sub.user_id}:${fmt.key}` ? 'success' : undefined"
                  :disabled="!sub.sub_urls?.[fmt.key]"
                  :data-testid="`vpn-admin-sub-copy-${sub.user_id}-${fmt.key}`"
                  @click="copyAdminSubUrl(sub, fmt.key)"
                >
                  {{ copiedAdminSubKey === `${sub.user_id}:${fmt.key}` ? trOr('mh.vpn.subs.copied', 'Copied', '已复制') : fmt.label }}
                </v-btn>
              </div>
            </div>
          </div>
        </v-card-text>
      </v-card>

      <!-- Live Usage Summary by User × Line -->
      <v-card variant="outlined" data-testid="vpn-matrix-usage-card">
        <v-card-text class="pa-4">
          <div class="d-flex align-center justify-space-between ga-2 mb-3">
            <span class="text-subtitle-1 font-weight-semibold">
              {{ trOr('mh.vpn.matrix.usageTitle', 'Live Usage by User × Ingress Line', '按用户 × 入口专线实时流量统计') }}
            </span>
            <v-chip size="x-small" variant="tonal" class="mh-tabular">
              {{ vpnStore.adminUsageSummary.length }}
            </v-chip>
          </div>

          <div v-if="vpnStore.adminUsageSummary.length" class="vpn-matrix-table-wrap">
            <table class="vpn-usage-table" data-testid="vpn-matrix-usage-table">
              <thead>
                <tr>
                  <th>{{ trOr('mh.vpn.matrix.colUser', 'Account', '账号') }}</th>
                  <th>{{ trOr('mh.vpn.matrix.colLine', 'Ingress Line', '入口专线') }}</th>
                  <th class="text-right">{{ trOr('mh.vpn.matrix.colRaw', 'Raw Traffic', '原始流量') }}</th>
                  <th class="text-right">{{ trOr('mh.vpn.matrix.colMult', 'Multiplier', '倍率') }}</th>
                  <th class="text-right">{{ trOr('mh.vpn.matrix.colBilled', 'Billed Traffic', '计费流量') }}</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="(row, idx) in vpnStore.adminUsageSummary"
                  :key="`${row.user_id}:${row.line_id}:${idx}`"
                >
                  <td>{{ row.display_name || row.username || row.user_id }}</td>
                  <td class="mh-mono">{{ row.line_name || row.line_id }}</td>
                  <td class="text-right mh-mono mh-tabular">{{ formatTrafficBytes(row.raw_bytes) }}</td>
                  <td class="text-right mh-mono mh-tabular">{{ formatMultiplierPpm(row.multiplier_ppm) }}</td>
                  <td class="text-right font-weight-semibold mh-mono mh-tabular">
                    {{ formatTrafficBytes(row.billed_bytes) }}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div v-else class="text-caption text-medium-emphasis py-4 text-center">
            {{ trOr('mh.vpn.matrix.noUsage', 'No traffic recorded for the current billing cycle yet.', '当前计费周期暂无已记录流量。') }}
          </div>
        </v-card-text>
      </v-card>
    </div>
  </div>
</template>

<script setup lang="ts">
import { computed, onMounted, onUnmounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BYTES_PER_GB,
  VPN_MATRIX_PROTOCOLS,
  VPN_MULTIPLIER_PRESETS,
  classifyVerifiedIpFreshness,
  formatMultiplierPpm,
  formatTrafficBytes,
  type SaveAdminSubscriptionRequest,
  type VerifiedIpFreshness,
  type VpnAdminMatrixPayload,
  type VpnCell,
  type VpnExit,
  type VpnLine,
  type VpnPermissionGroup,
  type VpnSubscriptionFormat,
  type VpnSubscriptionRecord,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

type MatrixSubSection = 'matrix' | 'nodes' | 'groups' | 'subscriptions'

const ALL_MATRIX_SECTIONS: readonly MatrixSubSection[] = ['matrix', 'nodes', 'groups', 'subscriptions']

const props = withDefaults(
  defineProps<{
    tenantId: string
    nowMs?: number
    initialSection?: MatrixSubSection
    allowedSections?: readonly MatrixSubSection[]
    focusUserId?: string | null
  }>(),
  {
    nowMs: undefined,
    initialSection: undefined,
    allowedSections: undefined,
    focusUserId: null,
  },
)

const visibleSections = computed<readonly MatrixSubSection[]>(() =>
  props.allowedSections && props.allowedSections.length > 0
    ? props.allowedSections
    : ALL_MATRIX_SECTIONS,
)

const ADMIN_SUB_FORMATS: readonly { key: VpnSubscriptionFormat; label: string }[] = [
  { key: 'clash', label: 'Clash' },
  { key: 'shadowrocket', label: 'Shadowrocket' },
  { key: 'v2ray', label: 'V2Ray' },
  { key: 'singbox', label: 'sing-box' },
  { key: 'native', label: 'Native' },
]

const { t, te, locale } = useI18n()
const vpnStore = useVpnStore()

const activeSection = ref<MatrixSubSection>(
  props.initialSection && visibleSections.value.includes(props.initialSection)
    ? props.initialSection
    : visibleSections.value[0] ?? 'matrix',
)

watch(
  () => [props.initialSection, visibleSections.value] as const,
  ([init, allowed]) => {
    if (init && allowed.includes(init)) {
      activeSection.value = init
    } else if (!allowed.includes(activeSection.value)) {
      activeSection.value = allowed[0] ?? 'matrix'
    }
  },
)
const refreshing = ref(false)
const matrixDirty = ref(false)
const notice = ref<string | null>(null)
const localError = ref<string | null>(null)

const matrixDraft = reactive<{
  lines: VpnLine[]
  exits: VpnExit[]
  cells: VpnCell[]
  revision: number
}>({
  lines: [],
  exits: [],
  cells: [],
  revision: 0,
})

const selectedCellKey = ref<string | null>(null)
const showAddLine = ref(false)
const showAddExit = ref(false)

const newLine = reactive({
  name: '',
  node_id: '',
  public_host: '',
  default_multiplier_ppm: 1_000_000,
})

const newExit = reactive({
  name: '',
  node_id: '',
  region: '',
  city: '',
})

const groupDraft = reactive<{
  id: string
  name: string
  description: string
  ordered_cell_ids: string[]
  default_quota_gb: number | null
  default_speed_limit_mbps: number | null
  default_device_limit: number | null
  default_traffic_reset_day: number
}>({
  id: '',
  name: '',
  description: '',
  ordered_cell_ids: [],
  default_quota_gb: null,
  default_speed_limit_mbps: null,
  default_device_limit: null,
  default_traffic_reset_day: 1,
})

interface SubEditDraft {
  group_ids: string[]
  suspended: boolean
  allow_direct_exit: boolean
  traffic_quota_gb: number | null
  traffic_reset_day: number
  speed_limit_mbps: number | null
  device_limit: number | null
  max_concurrent_flows: number | string | null
  expires_at_date: string
}

const subDrafts = reactive<Record<string, SubEditDraft>>({})
const subDraftBaselines: Record<string, string> = {}
const subDraftIsPlaceholder: Record<string, boolean> = {}
const subDraftGroupsTouched: Record<string, boolean> = {}
const subDraftFlowsTouched: Record<string, boolean> = {}
const subSearch = ref('')
const copiedAdminSubKey = ref<string | null>(null)
let copyTimer: ReturnType<typeof setTimeout> | null = null

function trOr(key: string, en: string, zh: string, params?: Record<string, unknown>): string {
  if (key && te(key)) return params ? t(key, params) : t(key)
  const raw = String(locale.value || '').toLowerCase().startsWith('zh') ? zh : en
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => (params[k] != null ? String(params[k]) : ''))
}

const multiplierSelectItems = computed(() =>
  VPN_MULTIPLIER_PRESETS.map((p) => ({ title: p.label, value: p.ppm })),
)

function cellKey(lineId: string, exitId: string): string {
  return `${lineId}::${exitId}`
}

function hydrateMatrixDraft() {
  matrixDraft.lines = vpnStore.adminMatrix.lines.map((l) => ({ ...l }))
  matrixDraft.exits = vpnStore.adminMatrix.exits.map((e) => ({ ...e }))
  matrixDraft.cells = vpnStore.adminMatrix.cells.map((c) => ({
    ...c,
    protocols: [...(c.protocols ?? [])],
  }))
  matrixDraft.revision = vpnStore.adminMatrix.revision ?? 0
  matrixDirty.value = false
}

watch(
  () => vpnStore.adminMatrix,
  () => {
    if (!matrixDirty.value) {
      hydrateMatrixDraft()
    }
  },
  { immediate: true, deep: true },
)

function findCell(lineId: string, exitId: string): VpnCell | undefined {
  return matrixDraft.cells.find((c) => c.line_id === lineId && c.exit_id === exitId)
}

function ensureCell(line: VpnLine, exitItem: VpnExit): VpnCell {
  const existing = findCell(line.id, exitItem.id)
  if (existing) return existing
  const created: VpnCell = {
    id: `cell-${line.id}-${exitItem.id}`,
    line_id: line.id,
    exit_id: exitItem.id,
    traffic_class: 'interactive',
    multiplier_ppm: line.default_multiplier_ppm || 1_000_000,
    protocols: ['ss2022', 'vless-reality'],
    public_port: null,
    enabled: false,
  }
  matrixDraft.cells.push(created)
  return created
}

function toggleCellEnabled(line: VpnLine, exitItem: VpnExit) {
  const cell = ensureCell(line, exitItem)
  cell.enabled = !cell.enabled
  selectedCellKey.value = cellKey(line.id, exitItem.id)
  matrixDirty.value = true
}

function selectCellForInspect(line: VpnLine, exitItem: VpnExit) {
  ensureCell(line, exitItem)
  selectedCellKey.value = cellKey(line.id, exitItem.id)
}

const inspectedCell = computed<VpnCell | null>(() => {
  if (!selectedCellKey.value) return null
  const [lineId, exitId] = selectedCellKey.value.split('::')
  if (!lineId || !exitId) return null
  return findCell(lineId, exitId) ?? null
})

const inspectedCellTitle = computed(() => {
  if (!inspectedCell.value) return ''
  const line = matrixDraft.lines.find((l) => l.id === inspectedCell.value?.line_id)
  const exitItem = matrixDraft.exits.find((e) => e.id === inspectedCell.value?.exit_id)
  return `${line?.name ?? inspectedCell.value.line_id} × ${exitItem?.name ?? inspectedCell.value.exit_id}`
})

function updateInspectedCell(patch: Partial<VpnCell>) {
  if (!inspectedCell.value) return
  Object.assign(inspectedCell.value, patch)
  matrixDirty.value = true
}

function onInspectorToggleEnabled() {
  if (!inspectedCell.value) return
  inspectedCell.value.enabled = !inspectedCell.value.enabled
  matrixDirty.value = true
}

function onCustomMultiplierInput(raw: string | number) {
  const factor = Number(raw)
  if (!Number.isFinite(factor) || factor <= 0) return
  updateInspectedCell({ multiplier_ppm: Math.round(factor * 1_000_000) })
}

function onInspectorPortInput(raw: string | number) {
  const s = String(raw ?? '').trim()
  if (!s) {
    updateInspectedCell({ public_port: null })
    return
  }
  const n = Math.floor(Number(s))
  if (Number.isFinite(n) && n >= 1 && n <= 65535) {
    updateInspectedCell({ public_port: n })
  }
}

function toggleInspectedProtocol(protoId: string) {
  if (!inspectedCell.value) return
  const cur = inspectedCell.value.protocols ?? []
  const next = cur.includes(protoId) ? cur.filter((p) => p !== protoId) : [...cur, protoId]
  updateInspectedCell({ protocols: next })
}

const enabledCellsList = computed(() => matrixDraft.cells.filter((c) => c.enabled))
const enabledCellCount = computed(() => enabledCellsList.value.length)

const inspectorProtocolChoices = computed(() => {
  const choices: { id: string; label: string }[] = VPN_MATRIX_PROTOCOLS.map((p) => ({
    id: p.id,
    label: p.label,
  }))
  const known = new Set(choices.map((c) => c.id))
  for (const proto of inspectedCell.value?.protocols ?? []) {
    if (!known.has(proto)) {
      choices.push({ id: proto, label: protocolShortLabel(proto) })
      known.add(proto)
    }
  }
  return choices
})

const fabricStatusMeta = computed<{ color: string; label: string; tooltip: string } | null>(() => {
  const fs = vpnStore.adminMatrix.fabric_status
  if (!fs) return null
  if (!fs.configured) {
    return {
      color: 'default',
      label: trOr(
        'mh.vpn.matrix.fabricUnconfigured',
        'HarborFabric: Not Configured',
        'HarborFabric：未配置控制器',
      ),
      tooltip: trOr(
        'mh.vpn.matrix.fabricUnconfiguredTip',
        'Set HARBOR_FABRIC_CONTROLLER_URL to auto-reconcile Entry -> Exit edges.',
        '配置 HARBOR_FABRIC_CONTROLLER_URL 后将自动同步入口到落地转发链路。',
      ),
    }
  }
  if (fs.last_error) {
    return {
      color: 'error',
      label: trOr(
        'mh.vpn.matrix.fabricError',
        'HarborFabric: Reconcile Error ({converged}/{edges})',
        'HarborFabric：同步异常 ({converged}/{edges})',
        { converged: fs.converged_paths, edges: fs.edges_count },
      ),
      tooltip: fs.last_error,
    }
  }
  return {
    color: fs.converged_paths >= fs.edges_count ? 'success' : 'warning',
    label: trOr(
      'mh.vpn.matrix.fabricConverged',
      'HarborFabric: rev {rev} · {converged}/{edges} paths',
      'HarborFabric：版本 {rev} · {converged}/{edges} 链路收敛',
      { rev: fs.applied_revision, converged: fs.converged_paths, edges: fs.edges_count },
    ),
    tooltip: `${fs.business_id} · rev ${fs.applied_revision}`,
  }
})

function protocolShortLabel(proto: string): string {
  const key = proto.toLowerCase()
  if (key === 'vless-reality' || key === 'vless_reality') return 'VLESS-Reality'
  if (key === 'vless-reality-vision' || key === 'vless_reality_vision') return 'VLESS-Vision'
  if (key === 'ss2022') return 'SS2022'
  return proto
}

function cellDisplayLabel(cell: VpnCell): string {
  const line = matrixDraft.lines.find((l) => l.id === cell.line_id)
  const exitItem = matrixDraft.exits.find((e) => e.id === cell.exit_id)
  return `${line?.name ?? cell.line_id} × ${exitItem?.name ?? cell.exit_id}`
}

function exitIpFreshness(exitItem: VpnExit): VerifiedIpFreshness {
  return classifyVerifiedIpFreshness(
    exitItem.verified_outbound_ip,
    exitItem.verified_ip_at_ms,
    props.nowMs ?? Date.now(),
  )
}

function freshnessLabel(state: VerifiedIpFreshness): string {
  if (state === 'fresh') return trOr('mh.vpn.matrix.ipFresh', 'Fresh', '新鲜')
  if (state === 'stale') return trOr('mh.vpn.matrix.ipStale', 'Stale', '陈旧')
  return trOr('mh.vpn.matrix.ipUnverified', 'Unverified', '未校验')
}

function addLine() {
  const name = newLine.name.trim()
  const host = newLine.public_host.trim()
  const nodeId = newLine.node_id.trim() || `node-${Date.now().toString(36)}`
  if (!name || !host) {
    localError.value = trOr('mh.vpn.matrix.lineRequired', 'Line name and public host are required.', '请填写专线名称与公网地址。')
    return
  }
  localError.value = null
  matrixDraft.lines.push({
    id: `line-${Date.now().toString(36)}`,
    name,
    node_id: nodeId,
    public_host: host,
    default_multiplier_ppm: newLine.default_multiplier_ppm || 1_000_000,
    enabled: true,
    online: true,
  })
  newLine.name = ''
  newLine.node_id = ''
  newLine.public_host = ''
  newLine.default_multiplier_ppm = 1_000_000
  showAddLine.value = false
  matrixDirty.value = true
}

function toggleLineEnabled(lineId: string) {
  const target = matrixDraft.lines.find((l) => l.id === lineId)
  if (!target) return
  target.enabled = !target.enabled
  matrixDirty.value = true
}

function removeLine(lineId: string) {
  matrixDraft.lines = matrixDraft.lines.filter((l) => l.id !== lineId)
  matrixDraft.cells = matrixDraft.cells.filter((c) => c.line_id !== lineId)
  matrixDirty.value = true
}

function addExit() {
  const name = newExit.name.trim()
  const nodeId = newExit.node_id.trim() || `exit-${Date.now().toString(36)}`
  if (!name) {
    localError.value = trOr('mh.vpn.matrix.exitRequired', 'Exit name is required.', '请填写落地节点名称。')
    return
  }
  localError.value = null
  matrixDraft.exits.push({
    id: `exit-${Date.now().toString(36)}`,
    name,
    node_id: nodeId,
    region: newExit.region.trim().toUpperCase() || null,
    city: newExit.city.trim() || null,
    verified_outbound_ip: null,
    verified_ip_at_ms: null,
    enabled: true,
    online: true,
  })
  newExit.name = ''
  newExit.node_id = ''
  newExit.region = ''
  newExit.city = ''
  showAddExit.value = false
  matrixDirty.value = true
}

function toggleExitEnabled(exitId: string) {
  const target = matrixDraft.exits.find((e) => e.id === exitId)
  if (!target) return
  target.enabled = !target.enabled
  matrixDirty.value = true
}

function removeExit(exitId: string) {
  matrixDraft.exits = matrixDraft.exits.filter((e) => e.id !== exitId)
  matrixDraft.cells = matrixDraft.cells.filter((c) => c.exit_id !== exitId)
  matrixDirty.value = true
}

async function persistMatrix() {
  localError.value = null
  notice.value = null
  try {
    const payload: VpnAdminMatrixPayload = {
      lines: matrixDraft.lines.map((l) => ({ ...l })),
      exits: matrixDraft.exits.map((e) => ({ ...e })),
      cells: matrixDraft.cells.map((c) => ({ ...c, protocols: [...c.protocols] })),
      expected_revision: matrixDraft.revision,
    }
    await vpnStore.saveAdminMatrix(props.tenantId, payload)
    hydrateMatrixDraft()
    notice.value = trOr('mh.vpn.matrix.savedNotice', 'Matrix saved.', '二维线路矩阵已保存。')
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  }
}

function startNewGroup() {
  groupDraft.id = ''
  groupDraft.name = ''
  groupDraft.description = ''
  groupDraft.ordered_cell_ids = []
  groupDraft.default_quota_gb = null
  groupDraft.default_speed_limit_mbps = null
  groupDraft.default_device_limit = null
  groupDraft.default_traffic_reset_day = 1
}

function editGroup(grp: VpnPermissionGroup) {
  groupDraft.id = grp.id
  groupDraft.name = grp.name
  groupDraft.description = grp.description ?? ''
  groupDraft.ordered_cell_ids = [...(grp.ordered_cell_ids ?? [])]
  groupDraft.default_quota_gb =
    grp.default_traffic_quota_bytes && grp.default_traffic_quota_bytes > 0
      ? Math.round((grp.default_traffic_quota_bytes / BYTES_PER_GB) * 10) / 10
      : null
  groupDraft.default_speed_limit_mbps = grp.default_speed_limit_mbps ?? null
  groupDraft.default_device_limit = grp.default_device_limit ?? null
  groupDraft.default_traffic_reset_day = grp.default_traffic_reset_day ?? 1
}

function toggleGroupCell(cellId: string) {
  if (groupDraft.ordered_cell_ids.includes(cellId)) {
    groupDraft.ordered_cell_ids = groupDraft.ordered_cell_ids.filter((id) => id !== cellId)
  } else {
    groupDraft.ordered_cell_ids = [...groupDraft.ordered_cell_ids, cellId]
  }
}

function selectAllGroupCells() {
  groupDraft.ordered_cell_ids = enabledCellsList.value.map((c) => c.id)
}

async function persistGroup() {
  if (!groupDraft.name.trim()) return
  localError.value = null
  notice.value = null
  const quotaGb = Number(groupDraft.default_quota_gb)
  const quotaBytes =
    groupDraft.default_quota_gb != null && Number.isFinite(quotaGb) && quotaGb > 0
      ? Math.round(quotaGb * BYTES_PER_GB)
      : null
  const payload: VpnPermissionGroup = {
    id: groupDraft.id || `grp-${Date.now().toString(36)}`,
    name: groupDraft.name.trim(),
    description: groupDraft.description.trim() || null,
    ordered_cell_ids: [...groupDraft.ordered_cell_ids],
    default_traffic_quota_bytes: quotaBytes,
    default_speed_limit_mbps:
      groupDraft.default_speed_limit_mbps && groupDraft.default_speed_limit_mbps > 0
        ? Math.floor(groupDraft.default_speed_limit_mbps)
        : null,
    default_device_limit:
      groupDraft.default_device_limit && groupDraft.default_device_limit > 0
        ? Math.floor(groupDraft.default_device_limit)
        : null,
    default_traffic_reset_day: Math.max(1, Math.min(28, Math.floor(groupDraft.default_traffic_reset_day || 1))),
  }
  try {
    const saved = await vpnStore.saveAdminGroup(props.tenantId, payload)
    editGroup(saved)
    notice.value = trOr('mh.vpn.matrix.groupSaved', 'Permission group saved.', '权限分组已保存。')
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  }
}

async function removeGroup(groupId: string) {
  localError.value = null
  notice.value = null
  try {
    await vpnStore.deleteAdminGroup(props.tenantId, groupId)
    if (groupDraft.id === groupId) {
      startNewGroup()
    }
    notice.value = trOr('mh.vpn.matrix.groupDeleted', 'Permission group deleted.', '权限分组已删除。')
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  }
}

const mergedAccounts = computed<VpnSubscriptionRecord[]>(() => {
  const grantsById = new Map(vpnStore.adminGrants.map((g) => [g.user_id, g]))
  const byId = new Map<string, VpnSubscriptionRecord>()
  for (const sub of vpnStore.adminSubscriptions) {
    const g = grantsById.get(sub.user_id)
    byId.set(sub.user_id, {
      ...sub,
      allow_direct_exit:
        sub.allow_direct_exit !== undefined
          ? Boolean(sub.allow_direct_exit)
          : Boolean(g?.allow_direct_exit),
      configured_max_concurrent_flows:
        sub.configured_max_concurrent_flows !== undefined
          ? sub.configured_max_concurrent_flows
          : g
            ? (g.max_concurrent_flows ?? null)
            : undefined,
      max_concurrent_flows:
        sub.configured_max_concurrent_flows !== undefined
          ? sub.configured_max_concurrent_flows
          : g
            ? (g.max_concurrent_flows ?? null)
            : (sub.max_concurrent_flows ?? null),
    })
  }
  for (const m of vpnStore.adminGrants) {
    if (!byId.has(m.user_id)) {
      byId.set(m.user_id, {
        user_id: m.user_id,
        username: m.username,
        display_name: m.display_name,
        email: m.email,
        group_ids: [],
        suspended: Boolean(m.suspended),
        allow_direct_exit: Boolean(m.allow_direct_exit),
        expires_at_ms: m.expires_at_ms ?? null,
        traffic_quota_bytes: m.traffic_quota_bytes ?? null,
        traffic_used_bytes: m.traffic_used_bytes ?? 0,
        traffic_reset_day: m.traffic_reset_day ?? 1,
        speed_limit_mbps: m.speed_limit_mbps ?? null,
        device_limit: m.device_limit ?? null,
        configured_max_concurrent_flows: m.max_concurrent_flows ?? null,
        max_concurrent_flows: m.max_concurrent_flows ?? null,
        active_devices: m.active_devices ?? 0,
        sub_urls: {},
      })
    }
  }
  return [...byId.values()]
})

const filteredAccounts = computed(() => {
  const q = subSearch.value.trim().toLowerCase()
  if (!q) return mergedAccounts.value
  return mergedAccounts.value.filter((a) =>
    [a.display_name, a.username, a.email, a.user_id]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
      .includes(q),
  )
})

function msToDate(ms?: number | null): string {
  if (!ms || ms <= 0) return ''
  try {
    return new Date(ms).toISOString().slice(0, 10)
  } catch {
    return ''
  }
}

function dateToMs(raw?: string | null): number | null {
  const s = String(raw ?? '').trim()
  if (!s) return null
  const ms = Date.parse(`${s}T23:59:59Z`)
  return Number.isFinite(ms) && ms > 0 ? ms : null
}

function buildSubEditDraft(sub: VpnSubscriptionRecord): SubEditDraft {
  return {
    group_ids: [...(sub.group_ids ?? [])],
    suspended: Boolean(sub.suspended),
    allow_direct_exit: Boolean(sub.allow_direct_exit),
    traffic_quota_gb:
      sub.traffic_quota_bytes && sub.traffic_quota_bytes > 0
        ? Math.round((sub.traffic_quota_bytes / BYTES_PER_GB) * 10) / 10
        : null,
    traffic_reset_day: sub.traffic_reset_day || 1,
    speed_limit_mbps: sub.speed_limit_mbps ?? null,
    device_limit: sub.device_limit ?? null,
    max_concurrent_flows: (() => {
      const raw =
        sub.configured_max_concurrent_flows !== undefined
          ? sub.configured_max_concurrent_flows
          : sub.max_concurrent_flows
      return raw === 0 || (typeof raw === 'number' && raw > 0) ? raw : ''
    })(),
    expires_at_date: msToDate(sub.expires_at_ms),
  }
}

function subDraftFor(sub: VpnSubscriptionRecord): SubEditDraft {
  if (!subDrafts[sub.user_id]) {
    const draft = buildSubEditDraft(sub)
    subDrafts[sub.user_id] = draft
    subDraftBaselines[sub.user_id] = JSON.stringify(draft)
    subDraftIsPlaceholder[sub.user_id] = !vpnStore.adminSubscriptions.some(
      (s) => s.user_id === sub.user_id,
    )
  }
  return subDrafts[sub.user_id]
}

function toggleSubGroup(sub: VpnSubscriptionRecord, groupId: string) {
  const d = subDraftFor(sub)
  subDraftGroupsTouched[sub.user_id] = true
  if (d.group_ids.includes(groupId)) {
    d.group_ids = d.group_ids.filter((id) => id !== groupId)
  } else {
    d.group_ids = [...d.group_ids, groupId]
  }
}

async function saveSub(sub: VpnSubscriptionRecord) {
  const d = subDraftFor(sub)
  localError.value = null
  notice.value = null
  const quotaGb = Number(d.traffic_quota_gb)
  const rawFlows = d.max_concurrent_flows
  let maxFlows: number | null = null
  if (rawFlows !== null && rawFlows !== undefined && String(rawFlows).trim() !== '') {
    const parsedFlows = Number(rawFlows)
    if (Number.isFinite(parsedFlows) && parsedFlows >= 0) {
      maxFlows = Math.floor(parsedFlows)
    }
  }
  const req: SaveAdminSubscriptionRequest = {
    group_ids: [...d.group_ids],
    suspended: Boolean(d.suspended),
    allow_direct_exit: Boolean(d.allow_direct_exit),
    expires_at_ms: dateToMs(d.expires_at_date),
    traffic_quota_bytes:
      d.traffic_quota_gb != null && Number.isFinite(quotaGb) && quotaGb > 0
        ? Math.round(quotaGb * BYTES_PER_GB)
        : null,
    traffic_reset_day: Math.max(1, Math.min(28, Math.floor(d.traffic_reset_day || 1))),
    speed_limit_mbps:
      d.speed_limit_mbps && d.speed_limit_mbps > 0 ? Math.floor(d.speed_limit_mbps) : null,
    device_limit: d.device_limit && d.device_limit > 0 ? Math.floor(d.device_limit) : null,
  }
  // Preserve explicit `0` (unlimited) and avoid wiping an unknown server-stored
  // limit when saving unrelated subscription fields unless configured or edited.
  if (subDraftFlowsTouched[sub.user_id] || sub.configured_max_concurrent_flows !== undefined) {
    req.max_concurrent_flows = maxFlows
  }
  try {
    const saved = await vpnStore.saveAdminSubscription(props.tenantId, sub.user_id, req)
    delete subDrafts[sub.user_id]
    delete subDraftBaselines[sub.user_id]
    delete subDraftIsPlaceholder[sub.user_id]
    delete subDraftGroupsTouched[sub.user_id]
    delete subDraftFlowsTouched[sub.user_id]
    subDraftFor(saved)
    notice.value = trOr('mh.vpn.matrix.subSaved', 'Subscription updated.', '订阅配置已更新。')
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  }
}

async function resetSubTraffic(userId: string) {
  localError.value = null
  notice.value = null
  try {
    await vpnStore.resetAdminGrantTraffic(props.tenantId, userId)
    await vpnStore.fetchAdminSubscriptions(props.tenantId)
    notice.value = trOr('mh.vpn.grants.trafficResetDone', 'Monthly traffic usage reset to zero.', '本月流量已清零。')
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  }
}

async function rotateToken(userId: string) {
  localError.value = null
  notice.value = null
  try {
    await vpnStore.rotateSubscriptionToken(props.tenantId, userId)
    notice.value = trOr('mh.vpn.matrix.tokenRotated', 'Subscription token rotated.', '订阅密钥已轮换生效。')
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  }
}

async function copyAdminSubUrl(sub: VpnSubscriptionRecord, fmt: VpnSubscriptionFormat) {
  const url = sub.sub_urls?.[fmt]
  if (!url) return
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(url)
    } else {
      throw new Error('Clipboard unavailable')
    }
    if (copyTimer) clearTimeout(copyTimer)
    copiedAdminSubKey.value = `${sub.user_id}:${fmt}`
    copyTimer = setTimeout(() => {
      copiedAdminSubKey.value = null
      copyTimer = null
    }, 1800)
  } catch {
    localError.value = trOr('mh.vpn.subs.copyFailed', 'Could not copy subscription URL.', '无法复制订阅链接。')
  }
}

async function loadAllMatrixData() {
  if (!props.tenantId) return
  refreshing.value = true
  localError.value = null
  try {
    await Promise.all([
      vpnStore.fetchAdminMatrix(props.tenantId, { silentUnsupported: true }),
      vpnStore.fetchAdminGroups(props.tenantId, { silentUnsupported: true }),
      vpnStore.fetchAdminSubscriptions(props.tenantId, { silentUnsupported: true }),
      vpnStore.fetchAdminUsageSummary(props.tenantId, { silentUnsupported: true }),
    ])
    hydrateMatrixDraft()
  } catch (err) {
    localError.value = err instanceof Error ? err.message : String(err)
  } finally {
    refreshing.value = false
  }
}

watch(
  () => vpnStore.adminSubscriptions,
  (subs) => {
    for (const s of subs) {
      const existing = subDrafts[s.user_id]
      if (!existing) {
        subDraftFor(s)
        continue
      }
      const isClean = JSON.stringify(existing) === subDraftBaselines[s.user_id]
      if (isClean) {
        delete subDrafts[s.user_id]
        delete subDraftBaselines[s.user_id]
        delete subDraftIsPlaceholder[s.user_id]
        delete subDraftGroupsTouched[s.user_id]
        subDraftFor(s)
      } else if (subDraftIsPlaceholder[s.user_id]) {
        // Account was rendered from adminGrants placeholder before real subscriptions loaded:
        // preserve any user quota/speed/device edits and only backfill groups if group selection
        // was NEVER manually modified by the admin!
        if (!subDraftGroupsTouched[s.user_id] && existing.group_ids.length === 0 && (s.group_ids?.length ?? 0) > 0) {
          existing.group_ids = [...s.group_ids]
        }
        subDraftIsPlaceholder[s.user_id] = false
      }
    }
  },
)

watch(
  () => props.focusUserId,
  (uid) => {
    if (uid && uid.trim()) {
      subSearch.value = uid.trim()
    }
  },
  { immediate: true },
)

onMounted(() => {
  void loadAllMatrixData()
})

watch(
  () => props.tenantId,
  (tid) => {
    if (tid) void loadAllMatrixData()
  },
)

onUnmounted(() => {
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = null
  }
})
</script>

<style scoped>
.vpn-matrix-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.vpn-matrix-pill-count {
  font-size: 0.7rem;
  opacity: 0.78;
}

.vpn-matrix-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.vpn-matrix-table {
  width: 100%;
  border-collapse: separate;
  border-spacing: 0;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  border-radius: 10px;
  overflow: hidden;
}

.vpn-matrix-table th,
.vpn-matrix-table td {
  padding: 10px 12px;
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  border-right: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  vertical-align: top;
  text-align: left;
}

.vpn-matrix-table th:last-child,
.vpn-matrix-table td:last-child {
  border-right: none;
}

.vpn-matrix-table tbody tr:last-child th,
.vpn-matrix-table tbody tr:last-child td {
  border-bottom: none;
}

.vpn-matrix-corner,
.vpn-matrix-col-head {
  background: rgba(var(--v-theme-on-surface), 0.03);
  min-width: 165px;
}

.vpn-matrix-row-head {
  background: rgba(var(--v-theme-on-surface), 0.02);
  min-width: 185px;
  font-weight: 500;
}

.vpn-matrix-cell {
  min-width: 165px;
  cursor: pointer;
  transition: background-color 120ms ease, box-shadow 120ms ease;
}

.vpn-matrix-cell:hover {
  background: rgba(var(--v-theme-primary), 0.04);
}

.vpn-matrix-cell--enabled {
  background: rgba(var(--v-theme-primary), 0.05);
}

.vpn-matrix-cell--selected {
  box-shadow: inset 0 0 0 2px rgb(var(--v-theme-primary));
}

.vpn-matrix-cell-meta {
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}

.vpn-matrix-tag {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 6px;
  font-size: 0.69rem;
  font-weight: 500;
  background: rgba(var(--v-theme-on-surface), 0.07);
}

.vpn-matrix-tag--proto {
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
}

.vpn-matrix-mult-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.7rem;
  font-weight: 600;
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
}

.vpn-matrix-dot {
  width: 7px;
  height: 7px;
  border-radius: 999px;
  flex-shrink: 0;
}

.vpn-matrix-dot--ok {
  background: rgb(var(--v-theme-success));
}

.vpn-matrix-dot--off {
  background: rgba(var(--v-theme-on-surface), 0.35);
}

.vpn-ip-fresh-badge {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 1px 7px;
  border-radius: 999px;
  font-size: 0.69rem;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.14));
}

.vpn-ip-fresh-badge--fresh {
  border-color: rgba(var(--v-theme-success), 0.38);
  background: rgba(var(--v-theme-success), 0.1);
  color: rgb(var(--v-theme-success));
}

.vpn-ip-fresh-badge--stale {
  border-color: rgba(var(--v-theme-warning), 0.42);
  background: rgba(var(--v-theme-warning), 0.1);
  color: rgb(var(--v-theme-warning));
}

.vpn-ip-fresh-badge--unverified {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-ip-fresh-dot {
  width: 6px;
  height: 6px;
  border-radius: 999px;
  background: currentColor;
}

.vpn-ip-fresh-state {
  opacity: 0.85;
}

.vpn-field-label {
  font-size: 0.74rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.75);
}

.vpn-preset-chip {
  display: inline-flex;
  align-items: center;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.16));
  background: rgb(var(--v-theme-surface));
  color: rgb(var(--v-theme-on-surface));
  font-size: 0.75rem;
  font-weight: 500;
  cursor: pointer;
}

.vpn-preset-chip--active {
  border-color: rgba(var(--v-theme-primary), 0.5);
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
  font-weight: 600;
}

.vpn-mult-input {
  max-width: 84px;
}

.vpn-proto-switch-tile {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  padding: 6px 10px;
  border-radius: 9px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgba(var(--v-theme-on-surface), 0.02);
}

.vpn-inline-form {
  padding: 12px;
  border-radius: 10px;
  border: 1px dashed rgba(var(--v-theme-primary), 0.36);
  background: rgba(var(--v-theme-primary), 0.03);
}

.vpn-entity-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgb(var(--v-theme-surface));
}

.vpn-entity-row--clickable {
  cursor: pointer;
}

.vpn-entity-row--selected {
  border-color: rgba(var(--v-theme-primary), 0.5);
  background: rgba(var(--v-theme-primary), 0.05);
}

.vpn-group-cells-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(220px, 1fr));
  gap: 8px;
}

.vpn-group-cell-item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border-radius: 9px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgba(var(--v-theme-on-surface), 0.02);
}

.vpn-admin-sub-card {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgba(var(--v-theme-on-surface), 0.02);
}

.vpn-sub-search {
  max-width: 280px;
  min-width: 200px;
}

.vpn-usage-table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.84rem;
}

.vpn-usage-table th,
.vpn-usage-table td {
  padding: 8px 10px;
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
}

.vpn-usage-table th {
  font-size: 0.74rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
  text-align: left;
}

/* Styled Apple Switch (role="switch", zero raw checkbox) */
.vpn-apple-switch {
  position: relative;
  display: inline-flex;
  align-items: center;
  width: 36px;
  height: 20px;
  padding: 2px;
  border: none;
  border-radius: 999px;
  background: rgba(var(--v-theme-on-surface), 0.24);
  cursor: pointer;
  transition: background-color 150ms ease;
  flex-shrink: 0;
}

.vpn-apple-switch:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: 2px;
}

.vpn-apple-switch--on {
  background: rgb(var(--v-theme-primary));
}

.vpn-apple-switch--danger.vpn-apple-switch--on {
  background: rgb(var(--v-theme-error));
}

.vpn-apple-switch-thumb {
  width: 16px;
  height: 16px;
  border-radius: 999px;
  background: #ffffff;
  box-shadow: 0 1px 2px rgba(0, 0, 0, 0.25);
  transform: translateX(0);
  transition: transform 150ms ease;
}

.vpn-apple-switch--on .vpn-apple-switch-thumb {
  transform: translateX(16px);
}

.min-width-0 {
  min-width: 0;
}
</style>
