<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <div class="vpn-admin-grants-shell">
    <v-card variant="outlined">
      <v-card-text class="pa-4">
        <!-- Header Row -->
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
          <div>
            <div class="d-flex align-center ga-2">
              <span class="text-subtitle-1 font-weight-semibold">
                {{ t('mh.vpn.grants.title') }}
              </span>
              <span class="vpn-grants-count-pill mh-tabular" data-testid="vpn-admin-grants-count">
                {{
                  filteredMembers.length === vpnStore.adminGrants.length
                    ? vpnStore.adminGrants.length
                    : `${filteredMembers.length} / ${vpnStore.adminGrants.length}`
                }}
              </span>
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ t('mh.vpn.grants.subtitle') }}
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

        <!-- Master Toolbar: Search + Filter Pills -->
        <div v-if="vpnStore.adminGrants.length" class="vpn-grants-toolbar mb-3">
          <v-text-field
            v-model="searchQuery"
            density="compact"
            variant="outlined"
            hide-details
            clearable
            prepend-inner-icon="mdi-magnify"
            :placeholder="trOr('mh.vpn.grants.searchPlaceholder', 'Search accounts by name or email…', '按名称或邮箱搜索账号…')"
            class="vpn-grants-search"
            data-testid="vpn-admin-grants-search"
          />

          <div
            class="vpn-grants-filter-row"
            role="group"
            :aria-label="trOr('mh.vpn.grants.filterAria', 'Filter accounts', '筛选账号')"
            data-testid="vpn-admin-grants-filter"
          >
            <button
              v-for="pill in filterPills"
              :key="pill.value"
              type="button"
              class="vpn-filter-chip"
              :class="{ 'vpn-filter-chip--active': statusFilter === pill.value }"
              :aria-pressed="statusFilter === pill.value"
              :data-testid="`vpn-admin-grants-filter-${pill.value}`"
              @click="statusFilter = pill.value"
            >
              <span>{{ pill.label }}</span>
              <span class="vpn-filter-chip-count mh-tabular">{{ pill.count }}</span>
            </button>
          </div>
        </div>

        <!-- Empty States -->
        <v-alert
          v-if="!vpnStore.adminGrants.length && !vpnStore.loadingAdmin"
          type="info"
          variant="tonal"
          density="compact"
        >
          {{ t('mh.vpn.grants.empty') }}
        </v-alert>

        <div
          v-else-if="vpnStore.adminGrants.length && !filteredMembers.length"
          class="text-caption text-medium-emphasis py-6 text-center"
          data-testid="vpn-admin-grants-filter-empty"
        >
          {{ trOr('mh.vpn.grants.searchEmpty', 'No accounts match the current filter.', '没有符合当前筛选条件的账号。') }}
        </div>

        <!-- Compact Scannable Account Rows (Zero inline forms / zero raw checkboxes) -->
        <div v-else class="vpn-grants-list" data-testid="vpn-admin-grants-list">
          <div
            v-for="member in filteredMembers"
            :key="member.user_id"
            :role="member.is_admin ? undefined : 'button'"
            :tabindex="member.is_admin ? undefined : 0"
            class="vpn-grant-row"
            :class="{
              'vpn-grant-row--clickable': !member.is_admin,
              'vpn-grant-row--active': activeUserId === member.user_id && drawerOpen,
              'vpn-grant-row--suspended': draftFor(member).suspended,
            }"
            :data-testid="`vpn-admin-grant-row-${member.user_id}`"
            @click="!member.is_admin && openGrantDrawer(member.user_id)"
            @keydown.enter.self.prevent="!member.is_admin && openGrantDrawer(member.user_id)"
            @keydown.space.self.prevent="!member.is_admin && openGrantDrawer(member.user_id)"
          >
            <!-- Left: Monogram Avatar + Name / Email + Role / Status Pills -->
            <div class="vpn-grant-left min-width-0">
              <div
                class="vpn-grant-avatar"
                :class="{ 'vpn-grant-avatar--admin': member.is_admin }"
                aria-hidden="true"
              >
                {{ memberInitial(member) }}
              </div>
              <div class="vpn-grant-identity min-width-0">
                <div class="d-flex align-center flex-wrap ga-1">
                  <span class="vpn-grant-name text-truncate">
                    {{ memberDisplayName(member) }}
                  </span>
                  <v-chip
                    v-if="member.is_admin"
                    size="x-small"
                    color="success"
                    variant="tonal"
                    prepend-icon="mdi-shield-crown-outline"
                  >
                    {{ t('mh.vpn.grants.adminAllAccess') }}
                  </v-chip>
                  <v-chip size="x-small" variant="outlined" class="mh-mono">
                    rev {{ member.credential_rev }}
                  </v-chip>
                  <v-chip
                    v-if="member.quota_exceeded"
                    size="x-small"
                    color="error"
                    variant="tonal"
                  >
                    {{ t('mh.vpn.quota.exceeded') }}
                  </v-chip>
                  <v-chip
                    v-if="draftFor(member).suspended"
                    size="x-small"
                    color="warning"
                    variant="tonal"
                  >
                    {{ t('mh.vpn.quota.suspended') }}
                  </v-chip>
                  <span
                    v-if="!member.is_admin && isDirty(member.user_id)"
                    class="vpn-grant-dirty-dot"
                    :title="trOr('mh.vpn.grants.unsaved', 'Unsaved changes', '有未保存的更改')"
                  />
                </div>
                <div class="d-flex align-center flex-wrap ga-2 mt-0.5">
                  <span v-if="member.email" class="text-caption text-medium-emphasis text-truncate">
                    {{ member.email }}
                  </span>
                  <span class="vpn-grant-meta-pill mh-mono mh-tabular">
                    {{ formatMemberUsage(member) }}
                  </span>
                  <span class="vpn-grant-meta-pill mh-mono mh-tabular">
                    {{ formatMemberDevices(member) }}
                  </span>
                </div>
              </div>
            </div>

            <!-- Middle: Scannable Exits / Entries / Direct Summary Chips -->
            <div class="vpn-grant-summary min-width-0">
              <span v-if="member.is_admin" class="text-caption text-medium-emphasis">
                {{ t('mh.vpn.grants.adminNote') }}
              </span>
              <template v-else>
                <span
                  class="vpn-summary-chip text-truncate"
                  :class="exitSummary(member).empty ? 'vpn-summary-chip--empty' : 'vpn-summary-chip--active'"
                  :title="exitSummary(member).tooltip"
                >
                  {{ exitSummary(member).text }}
                </span>
                <span
                  class="vpn-summary-chip text-truncate"
                  :class="entrySummary(member).empty ? 'vpn-summary-chip--empty' : 'vpn-summary-chip--active'"
                  :title="entrySummary(member).tooltip"
                >
                  {{ entrySummary(member).text }}
                </span>
                <span
                  v-if="draftFor(member).allow_direct_exit"
                  class="vpn-summary-chip vpn-summary-chip--direct"
                >
                  {{ trOr('mh.vpn.grants.directExitPill', 'Direct Exit', '允许直连') }}
                </span>
              </template>
            </div>

            <!-- Right: Reset Traffic (Admin) or Manage Button (Member) -->
            <div class="vpn-grant-actions">
              <v-btn
                v-if="member.is_admin"
                size="small"
                variant="outlined"
                prepend-icon="mdi-restart"
                :loading="vpnStore.resettingGrantUserId === member.user_id"
                :data-testid="`vpn-admin-grant-reset-${member.user_id}`"
                @click.stop="resetTraffic(member)"
              >
                {{ t('mh.vpn.grants.resetTraffic') }}
              </v-btn>
              <v-btn
                v-else
                size="small"
                variant="tonal"
                append-icon="mdi-chevron-right"
                :data-testid="`vpn-admin-grant-manage-${member.user_id}`"
                @click.stop="openGrantDrawer(member.user_id)"
              >
                {{ trOr('mh.vpn.grants.manage', 'Manage', '管理权限') }}
              </v-btn>
            </div>
          </div>
        </div>
      </v-card-text>
    </v-card>

    <!-- Slide-Over Detail Drawer for Selected Member -->
    <v-navigation-drawer
      v-model="drawerOpen"
      location="right"
      temporary
      :width="520"
      class="vpn-grant-drawer"
      data-testid="vpn-admin-grant-drawer"
    >
      <div v-if="activeMember && activeDraft" class="vpn-grant-drawer-shell">
        <!-- Sticky Drawer Header -->
        <header class="vpn-grant-drawer-head">
          <div class="d-flex align-center ga-3 min-width-0">
            <div class="vpn-grant-avatar vpn-grant-avatar--lg" aria-hidden="true">
              {{ memberInitial(activeMember) }}
            </div>
            <div class="min-width-0">
              <div class="d-flex align-center flex-wrap ga-2">
                <h3 class="vpn-grant-drawer-title text-truncate">
                  {{ memberDisplayName(activeMember) }}
                </h3>
                <v-chip size="x-small" variant="outlined" class="mh-mono">
                  rev {{ activeMember.credential_rev }}
                </v-chip>
              </div>
              <div v-if="activeMember.email" class="text-caption text-medium-emphasis text-truncate">
                {{ activeMember.email }}
              </div>
            </div>
          </div>
          <v-btn
            icon="mdi-close"
            size="small"
            variant="text"
            :aria-label="t('common.close')"
            @click="closeGrantDrawer"
          />
        </header>

        <!-- Scrollable Drawer Body -->
        <div class="vpn-grant-drawer-body">
          <!-- Section 1: Allowed Exit Nodes (Tactile Pill Chips) -->
          <section class="vpn-grant-section">
            <div class="vpn-grant-sec-head">
              <div class="d-flex align-center ga-2">
                <span class="vpn-grant-sec-title">
                  {{ t('mh.vpn.grants.allowedExits') }}
                </span>
                <v-chip size="x-small" variant="tonal" class="mh-mono mh-tabular">
                  {{ selectedExitCount }} / {{ exitNodes.length }}
                </v-chip>
              </div>
              <div class="d-flex align-center ga-1">
                <v-btn
                  size="x-small"
                  variant="text"
                  :disabled="!exitNodes.length || selectedExitCount === exitNodes.length"
                  @click="selectAllExits(activeMember)"
                >
                  {{ trOr('mh.vpn.grants.selectAll', 'Select All', '全选') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  variant="text"
                  :disabled="!activeDraft.allowed_exit_node_ids.length"
                  @click="clearAllExits(activeMember)"
                >
                  {{ trOr('mh.vpn.grants.clear', 'Clear', '清空') }}
                </v-btn>
              </div>
            </div>

            <div v-if="!exitNodes.length" class="text-caption text-medium-emphasis">
              {{ trOr('mh.vpn.grants.noExitsAvail', 'No exit nodes configured yet.', '暂未配置落地节点。') }}
            </div>
            <div v-else class="vpn-chip-grid">
              <v-chip
                v-for="node in exitNodes"
                :key="node.node_id"
                size="small"
                :color="isExitSelected(activeDraft, node.node_id) ? 'primary' : undefined"
                :variant="isExitSelected(activeDraft, node.node_id) ? 'tonal' : 'outlined'"
                class="vpn-pick-pill"
                :class="{ 'vpn-pick-pill--selected': isExitSelected(activeDraft, node.node_id) }"
                :title="nodeTooltip(node)"
                role="checkbox"
                :aria-checked="isExitSelected(activeDraft, node.node_id)"
                @click="toggleExit(activeMember, node.node_id)"
              >
                <v-icon
                  size="8"
                  :color="node.online ? 'success' : 'grey'"
                  class="mr-1"
                >
                  mdi-circle
                </v-icon>
                <span>{{ nodePillLabel(node) }}</span>
                <v-icon
                  v-if="isExitSelected(activeDraft, node.node_id)"
                  size="14"
                  class="ml-1"
                >
                  mdi-check
                </v-icon>
              </v-chip>
            </div>
          </section>

          <!-- Section 2: Allowed Entry Nodes + Allow Direct Exit Switch -->
          <section class="vpn-grant-section">
            <div class="vpn-grant-sec-head">
              <div class="d-flex align-center ga-2">
                <span class="vpn-grant-sec-title">
                  {{ t('mh.vpn.grants.allowedEntries') }}
                </span>
                <v-chip size="x-small" variant="tonal" class="mh-mono mh-tabular">
                  {{ selectedEntryCount }} / {{ entryNodes.length }}
                </v-chip>
              </div>
              <div class="d-flex align-center ga-1">
                <v-btn
                  size="x-small"
                  variant="text"
                  :disabled="!entryNodes.length || selectedEntryCount === entryNodes.length"
                  @click="selectAllEntries(activeMember)"
                >
                  {{ trOr('mh.vpn.grants.selectAll', 'Select All', '全选') }}
                </v-btn>
                <v-btn
                  size="x-small"
                  variant="text"
                  :disabled="!activeDraft.allowed_entry_node_ids.length"
                  @click="clearAllEntries(activeMember)"
                >
                  {{ trOr('mh.vpn.grants.clear', 'Clear', '清空') }}
                </v-btn>
              </div>
            </div>

            <div v-if="!entryNodes.length" class="text-caption text-medium-emphasis">
              {{ trOr('mh.vpn.grants.noEntriesAvail', 'No entry nodes configured yet.', '暂未配置入口节点。') }}
            </div>
            <div v-else class="vpn-chip-grid">
              <v-chip
                v-for="node in entryNodes"
                :key="node.node_id"
                size="small"
                :color="isEntrySelected(activeDraft, node.node_id) ? 'primary' : undefined"
                :variant="isEntrySelected(activeDraft, node.node_id) ? 'tonal' : 'outlined'"
                class="vpn-pick-pill"
                :class="{ 'vpn-pick-pill--selected': isEntrySelected(activeDraft, node.node_id) }"
                :title="nodeTooltip(node)"
                role="checkbox"
                :aria-checked="isEntrySelected(activeDraft, node.node_id)"
                @click="toggleEntry(activeMember, node.node_id)"
              >
                <v-icon
                  size="8"
                  :color="node.online ? 'success' : 'grey'"
                  class="mr-1"
                >
                  mdi-circle
                </v-icon>
                <span>{{ nodePillLabel(node) }}</span>
                <v-icon
                  v-if="isEntrySelected(activeDraft, node.node_id)"
                  size="14"
                  class="ml-1"
                >
                  mdi-check
                </v-icon>
              </v-chip>
            </div>

            <div class="vpn-grant-switch-row mt-3 pt-3">
              <div class="min-width-0">
                <div class="text-body-2 font-weight-medium">
                  {{ t('mh.vpn.grants.allowDirect') }}
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{
                    trOr(
                      'mh.vpn.grants.allowDirectDesc',
                      'Allow client devices to connect directly to exit nodes without an entry relay.',
                      '允许客户端设备跳过入口中转，直接连接落地节点。',
                    )
                  }}
                </div>
              </div>
              <v-switch
                v-model="activeDraft.allow_direct_exit"
                color="primary"
                density="compact"
                inset
                hide-details
                class="flex-shrink-0"
                @update:model-value="markDirty(activeMember.user_id)"
              />
            </div>
          </section>

          <!-- Section 3: Quota & Limits -->
          <section class="vpn-grant-section">
            <div class="vpn-grant-sec-head mb-2">
              <span class="vpn-grant-sec-title">
                {{ trOr('mh.vpn.grants.quotaSection', 'Quota & Limits', '流量与速率限制') }}
              </span>
              <span class="text-caption text-medium-emphasis mh-mono mh-tabular">
                {{ formatMemberUsage(activeMember) }}
              </span>
            </div>

            <v-row dense>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="activeDraft.speed_limit_mbps"
                  type="number"
                  min="0"
                  :label="t('mh.vpn.grants.speedLimitMbps')"
                  :placeholder="t('mh.vpn.quota.unlimitedShort')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  @update:model-value="markDirty(activeMember.user_id)"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="activeDraft.traffic_quota_gb"
                  type="number"
                  min="0"
                  step="1"
                  :label="t('mh.vpn.grants.trafficQuotaGb')"
                  :placeholder="t('mh.vpn.quota.unlimitedShort')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  data-testid="vpn-admin-grant-quota-input"
                  @update:model-value="onQuotaEdited(activeMember.user_id)"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="activeDraft.device_limit"
                  type="number"
                  min="0"
                  :label="t('mh.vpn.grants.deviceLimit')"
                  :placeholder="t('mh.vpn.quota.unlimitedShort')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  data-testid="vpn-admin-grant-device-limit-input"
                  @update:model-value="markDirty(activeMember.user_id)"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="activeDraft.traffic_reset_day"
                  type="number"
                  min="1"
                  max="28"
                  :label="t('mh.vpn.grants.resetDay')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  @update:model-value="markDirty(activeMember.user_id)"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model.number="activeDraft.max_concurrent_flows"
                  type="number"
                  min="0"
                  :label="t('mh.vpn.grants.maxFlows')"
                  :placeholder="trOr('mh.vpn.grants.maxFlowsPlaceholder', 'Default (256) · 0 = Unlimited', '默认 (256) · 0 = 不限')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  data-testid="vpn-admin-grant-max-flows-input"
                  @update:model-value="onFlowsEdited(activeMember.user_id)"
                />
              </v-col>
              <v-col cols="12" sm="6">
                <v-text-field
                  v-model="activeDraft.expires_at_date"
                  type="date"
                  :label="t('mh.vpn.grants.expiresAt')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  data-testid="vpn-admin-grant-expires-input"
                  @update:model-value="onExpiresEdited(activeMember.user_id)"
                />
              </v-col>
            </v-row>

            <div class="vpn-grant-switch-row mt-3 pt-3">
              <div class="min-width-0">
                <div class="text-body-2 font-weight-medium">
                  {{ t('mh.vpn.grants.suspended') }}
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{
                    trOr(
                      'mh.vpn.grants.suspendedDesc',
                      'Immediately block this account from connecting to VPN nodes.',
                      '立即阻止此账号连接所有 VPN 节点。',
                    )
                  }}
                </div>
              </div>
              <v-switch
                v-model="activeDraft.suspended"
                color="error"
                density="compact"
                inset
                hide-details
                class="flex-shrink-0"
                @update:model-value="markDirty(activeMember.user_id)"
              />
            </div>
          </section>

          <!-- Section 4: Permission Groups & Multi-Format Subscription -->
          <section
            v-if="vpnStore.adminGroups.length || activeSubscriptionRecord"
            class="vpn-grant-section"
            data-testid="vpn-admin-grant-subscription-section"
          >
            <div class="vpn-grant-sec-head">
              <div class="d-flex align-center ga-2">
                <span class="vpn-grant-sec-title">
                  {{ trOr('mh.vpn.grants.subSection', 'Permission Groups & Subscription', '权限分组与多格式订阅') }}
                </span>
                <v-chip
                  v-if="activeSubscriptionRecord?.sub_token_rev != null"
                  size="x-small"
                  variant="outlined"
                  class="mh-mono"
                >
                  tok rev {{ activeSubscriptionRecord.sub_token_rev }}
                </v-chip>
              </div>
              <v-btn
                size="x-small"
                variant="outlined"
                color="warning"
                prepend-icon="mdi-key-change"
                :loading="vpnStore.rotatingSubscriptionUserId === activeMember.user_id"
                data-testid="vpn-admin-grant-rotate-token-btn"
                @click="rotateMemberSubToken(activeMember.user_id)"
              >
                {{ trOr('mh.vpn.matrix.rotateToken', 'Rotate Token', '轮换密钥') }}
              </v-btn>
            </div>

            <div v-if="vpnStore.adminGroups.length" class="mb-3">
              <div class="text-caption text-medium-emphasis mb-2">
                {{ trOr('mh.vpn.grants.assignGroupsHint', 'Assigned matrix permission groups:', '已分配矩阵权限分组：') }}
              </div>
              <div class="vpn-chip-grid">
                <button
                  v-for="grp in vpnStore.adminGroups"
                  :key="grp.id"
                  type="button"
                  role="switch"
                  class="vpn-filter-chip"
                  :class="{ 'vpn-filter-chip--active': activeDraft.group_ids.includes(grp.id) }"
                  :aria-checked="activeDraft.group_ids.includes(grp.id)"
                  :data-testid="`vpn-admin-grant-group-${grp.id}`"
                  @click="toggleMemberGroup(activeMember, grp.id)"
                >
                  <span>{{ grp.name }}</span>
                  <span class="vpn-filter-chip-count mh-tabular">{{ grp.ordered_cell_ids.length }}</span>
                </button>
              </div>
            </div>

            <div v-if="activeSubscriptionRecord" class="d-flex align-center flex-wrap ga-1">
              <span class="text-caption text-medium-emphasis mr-1">
                {{ trOr('mh.vpn.matrix.subLinks', 'Subscription URLs:', '订阅链接：') }}
              </span>
              <v-btn
                v-for="fmt in GRANT_SUB_FORMATS"
                :key="fmt.key"
                size="x-small"
                :variant="copiedSubFmt === fmt.key ? 'tonal' : 'outlined'"
                :color="copiedSubFmt === fmt.key ? 'success' : undefined"
                :disabled="!activeSubscriptionRecord.sub_urls?.[fmt.key]"
                :data-testid="`vpn-admin-grant-sub-copy-${fmt.key}`"
                @click="copyMemberSubUrl(fmt.key)"
              >
                {{ copiedSubFmt === fmt.key ? trOr('mh.vpn.subs.copied', 'Copied', '已复制') : fmt.label }}
              </v-btn>
            </div>
          </section>
        </div>

        <!-- Sticky Drawer Footer -->
        <footer class="vpn-grant-drawer-foot">
          <v-btn
            size="small"
            variant="outlined"
            color="warning"
            prepend-icon="mdi-restart"
            :loading="vpnStore.resettingGrantUserId === activeMember.user_id"
            :disabled="vpnStore.savingAdminGrantUserId === activeMember.user_id"
            @click="resetTraffic(activeMember)"
          >
            {{ t('mh.vpn.grants.resetTraffic') }}
          </v-btn>
          <div class="d-flex align-center ga-2">
            <v-btn
              size="small"
              variant="text"
              :disabled="vpnStore.savingAdminGrantUserId === activeMember.user_id"
              @click="closeGrantDrawer"
            >
              {{ t('common.cancel') }}
            </v-btn>
            <v-btn
              size="small"
              color="primary"
              variant="flat"
              prepend-icon="mdi-content-save"
              :loading="vpnStore.savingAdminGrantUserId === activeMember.user_id"
              data-testid="vpn-admin-grant-save-btn"
              @click="saveGrant(activeMember)"
            >
              {{ t('mh.vpn.grants.saveRevoke') }}
            </v-btn>
          </div>
        </footer>
      </div>
    </v-navigation-drawer>
  </div>
</template>

<script setup lang="ts">
import { computed, onUnmounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  BYTES_PER_GB,
  formatTrafficBytes,
  type UpdateAdminVpnGrantRequest,
  type VpnAdminMemberGrantView,
  type VpnAdminNodeView,
  type VpnSubscriptionFormat,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

type GrantsFilterMode = 'all' | 'configured' | 'unconfigured'

const GRANT_SUB_FORMATS: readonly { key: Exclude<VpnSubscriptionFormat, 'native'>; label: string }[] = [
  { key: 'clash', label: 'Clash' },
  { key: 'shadowrocket', label: 'Shadowrocket' },
  { key: 'v2ray', label: 'V2Ray' },
  { key: 'singbox', label: 'sing-box' },
]

interface GrantDraft {
  allowed_exit_node_ids: string[]
  allowed_entry_node_ids: string[]
  group_ids: string[]
  groups_edited: boolean
  allow_direct_exit: boolean
  speed_limit_mbps: number | null
  traffic_quota_gb: number | null
  traffic_reset_day: number
  device_limit: number | null
  max_concurrent_flows: number | null
  expires_at_date: string | null
  suspended: boolean
  raw_traffic_quota_bytes: number | null
  raw_expires_at_ms: number | null
  raw_max_concurrent_flows: number | null
  quota_edited: boolean
  expires_edited: boolean
  flows_edited: boolean
}

const props = defineProps<{
  tenantId: string
}>()

const { t, te, locale } = useI18n()
const vpnStore = useVpnStore()
const drafts = reactive<Record<string, GrantDraft>>({})
const dirtyMap = reactive<Record<string, boolean>>({})
const draftRevById = reactive<Record<string, number>>({})

const searchQuery = ref('')
const statusFilter = ref<GrantsFilterMode>('all')
const activeUserId = ref<string | null>(null)
const drawerOpen = ref(false)
const copiedSubFmt = ref<string | null>(null)
let copiedSubTimer: ReturnType<typeof setTimeout> | null = null

function trOr(key: string, en: string, zh: string, params?: Record<string, unknown>): string {
  if (key && te(key)) return params ? t(key, params) : t(key)
  const raw = String(locale.value || '').toLowerCase().startsWith('zh') ? zh : en
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => (params[k] != null ? String(params[k]) : ''))
}

function nodeDisplayName(node: VpnAdminNodeView): string {
  const disp = typeof node.display_name === 'string' ? node.display_name.trim() : ''
  const raw = typeof node.name === 'string' ? node.name.trim() : ''
  return disp || raw || node.node_id
}

function countryCodeToFlag(code: string): string {
  if (!/^[A-Z]{2}$/.test(code)) return ''
  return String.fromCodePoint(0x1f1e6 + code.charCodeAt(0) - 65, 0x1f1e6 + code.charCodeAt(1) - 65)
}

function nodePillLabel(node: VpnAdminNodeView): string {
  const label = nodeDisplayName(node)
  if (/^[\u{1F1E6}-\u{1F1FF}]{2}/u.test(label)) return label
  const reg = String(node.vpn_region || '').trim().toUpperCase()
  const cc = /^[A-Z]{2}$/.test(reg) ? reg : /^[A-Z]{2}[-_]/.test(reg) ? reg.slice(0, 2) : ''
  const flag = cc ? countryCodeToFlag(cc) : ''
  return flag ? `${flag} ${label}` : label
}

function nodeTooltip(node: VpnAdminNodeView): string {
  const disp = nodeDisplayName(node)
  const raw = typeof node.name === 'string' ? node.name.trim() : ''
  return raw && raw !== disp ? `${disp} (${raw})` : disp
}

const nodeById = computed(() => {
  const map = new Map<string, VpnAdminNodeView>()
  for (const n of vpnStore.adminNodes) {
    map.set(n.node_id, n)
  }
  return map
})

const exitNodes = computed(() =>
  vpnStore.adminNodes.filter((n) => n.vpn_role === 'exit' || n.vpn_role === 'both'),
)

const entryNodes = computed(() =>
  vpnStore.adminNodes.filter((n) => n.vpn_role === 'entry' || n.vpn_role === 'both'),
)

function msToDateInput(ms: number | null | undefined): string {
  if (!ms || ms <= 0) return ''
  try {
    return new Date(ms).toISOString().slice(0, 10)
  } catch {
    return ''
  }
}

function dateInputToMs(raw: string | null | undefined): number | null {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed) return null
  const ms = Date.parse(`${trimmed}T23:59:59Z`)
  return Number.isFinite(ms) && ms > 0 ? ms : null
}

function makeDraft(m: VpnAdminMemberGrantView): GrantDraft {
  const rawQuota =
    typeof m.traffic_quota_bytes === 'number' &&
    Number.isFinite(m.traffic_quota_bytes) &&
    m.traffic_quota_bytes > 0
      ? m.traffic_quota_bytes
      : null
  const rawExpires =
    typeof m.expires_at_ms === 'number' &&
    Number.isFinite(m.expires_at_ms) &&
    m.expires_at_ms > 0
      ? m.expires_at_ms
      : null
  const rawMaxFlows =
    typeof m.max_concurrent_flows === 'number' &&
    Number.isFinite(m.max_concurrent_flows) &&
    m.max_concurrent_flows >= 0
      ? Math.floor(m.max_concurrent_flows)
      : null
  const subRecord = vpnStore.adminSubscriptions.find((s) => s.user_id === m.user_id)
  return {
    allowed_exit_node_ids: [...(m.allowed_exit_node_ids || [])],
    allowed_entry_node_ids: [...(m.allowed_entry_node_ids || [])],
    group_ids: [...(subRecord?.group_ids || [])],
    groups_edited: false,
    allow_direct_exit: Boolean(m.allow_direct_exit),
    speed_limit_mbps: m.speed_limit_mbps ?? null,
    traffic_quota_gb:
      rawQuota !== null
        ? Math.round((rawQuota / BYTES_PER_GB) * 10) / 10
        : null,
    traffic_reset_day: m.traffic_reset_day ? Math.max(1, Math.min(28, m.traffic_reset_day)) : 1,
    device_limit: m.device_limit ?? null,
    max_concurrent_flows: rawMaxFlows,
    expires_at_date: msToDateInput(rawExpires),
    suspended: Boolean(m.suspended),
    raw_traffic_quota_bytes: rawQuota,
    raw_expires_at_ms: rawExpires,
    raw_max_concurrent_flows: rawMaxFlows,
    quota_edited: false,
    expires_edited: false,
    flows_edited: false,
  }
}

function draftFor(m: VpnAdminMemberGrantView): GrantDraft {
  if (!drafts[m.user_id]) {
    drafts[m.user_id] = makeDraft(m)
  }
  return drafts[m.user_id]
}

function markDirty(userId: string) {
  dirtyMap[userId] = true
  draftRevById[userId] = (draftRevById[userId] ?? 0) + 1
}

function onQuotaEdited(userId: string) {
  if (drafts[userId]) {
    drafts[userId].quota_edited = true
  }
  markDirty(userId)
}

function onExpiresEdited(userId: string) {
  if (drafts[userId]) {
    drafts[userId].expires_edited = true
  }
  markDirty(userId)
}

function onFlowsEdited(userId: string) {
  if (drafts[userId]) {
    drafts[userId].flows_edited = true
  }
  markDirty(userId)
}

function isDirty(userId: string): boolean {
  return Boolean(dirtyMap[userId])
}

function isMemberConfigured(m: VpnAdminMemberGrantView): boolean {
  if (m.is_admin) return true
  const d = drafts[m.user_id]
  const exits = d ? d.allowed_exit_node_ids : m.allowed_exit_node_ids || []
  const entries = d ? d.allowed_entry_node_ids : m.allowed_entry_node_ids || []
  return exits.length > 0 || entries.length > 0 || (m.credential_rev || 0) > 0
}

const filterPills = computed(() => {
  const all = vpnStore.adminGrants.length
  const configured = vpnStore.adminGrants.filter((m) => isMemberConfigured(m)).length
  const unconfigured = Math.max(0, all - configured)
  return [
    {
      value: 'all' as GrantsFilterMode,
      label: trOr('mh.vpn.grants.filterAll', 'All', '全部'),
      count: all,
    },
    {
      value: 'configured' as GrantsFilterMode,
      label: trOr('mh.vpn.grants.filterConfigured', 'Configured', '已配置'),
      count: configured,
    },
    {
      value: 'unconfigured' as GrantsFilterMode,
      label: trOr('mh.vpn.grants.filterUnconfigured', 'Unconfigured', '未配置'),
      count: unconfigured,
    },
  ]
})

const filteredMembers = computed(() => {
  const q = (searchQuery.value || '').trim().toLowerCase()
  return vpnStore.adminGrants.filter((m) => {
    if (statusFilter.value === 'configured' && !isMemberConfigured(m)) return false
    if (statusFilter.value === 'unconfigured' && isMemberConfigured(m)) return false
    if (!q) return true
    const hay = [m.display_name, m.username, m.email, m.user_id]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(q)
  })
})

const activeMember = computed(() => {
  if (!activeUserId.value) return null
  return vpnStore.adminGrants.find((m) => m.user_id === activeUserId.value && !m.is_admin) || null
})

const activeDraft = computed(() => (activeMember.value ? draftFor(activeMember.value) : null))

const activeSubscriptionRecord = computed(() => {
  if (!activeMember.value) return null
  return vpnStore.adminSubscriptions.find((s) => s.user_id === activeMember.value?.user_id) ?? null
})

const selectedExitCount = computed(() => {
  if (!activeDraft.value) return 0
  return exitNodes.value.filter((n) => activeDraft.value!.allowed_exit_node_ids.includes(n.node_id))
    .length
})

const selectedEntryCount = computed(() => {
  if (!activeDraft.value) return 0
  return entryNodes.value.filter((n) => activeDraft.value!.allowed_entry_node_ids.includes(n.node_id))
    .length
})

watch(
  () => vpnStore.adminGrants,
  (list) => {
    const aliveIds = new Set(list.map((m) => m.user_id))
    for (const m of list) {
      if (!dirtyMap[m.user_id]) {
        drafts[m.user_id] = makeDraft(m)
      }
    }
    if (activeUserId.value && !aliveIds.has(activeUserId.value)) {
      drawerOpen.value = false
      activeUserId.value = null
    }
  },
  { immediate: true },
)

watch(drawerOpen, (open) => {
  if (!open) {
    activeUserId.value = null
  }
})

function openGrantDrawer(userId: string) {
  const target = vpnStore.adminGrants.find((m) => m.user_id === userId)
  if (!target || target.is_admin) return
  draftFor(target)
  activeUserId.value = userId
  drawerOpen.value = true
}

function closeGrantDrawer() {
  drawerOpen.value = false
  activeUserId.value = null
}

function memberDisplayName(m: VpnAdminMemberGrantView): string {
  return m.display_name || m.username || m.email || m.user_id
}

function memberInitial(m: VpnAdminMemberGrantView): string {
  const src = memberDisplayName(m).trim()
  if (!src) return '?'
  return (Array.from(src)[0] || '?').toUpperCase()
}

function formatNodeSummary(
  ids: string[],
  countKey: string,
  countEn: string,
  countZh: string,
  emptyKey: string,
  emptyEn: string,
  emptyZh: string,
): { empty: boolean; text: string; tooltip: string } {
  if (!ids.length) {
    const label = trOr(emptyKey, emptyEn, emptyZh)
    return { empty: true, text: label, tooltip: label }
  }
  const names = ids.map((id) => {
    const hit = nodeById.value.get(id)
    return hit ? nodeDisplayName(hit) : id
  })
  const countLabel = trOr(countKey, countEn, countZh, { count: ids.length })
  const head = names.slice(0, 2).join(', ')
  const tail = names.length > 2 ? ` +${names.length - 2}` : ''
  return {
    empty: false,
    text: `${countLabel} · ${head}${tail}`,
    tooltip: `${countLabel}: ${names.join(', ')}`,
  }
}

function exitSummary(m: VpnAdminMemberGrantView) {
  return formatNodeSummary(
    draftFor(m).allowed_exit_node_ids,
    'mh.vpn.grants.exitsCount',
    '{count} Exits',
    '{count} 个落地',
    'mh.vpn.grants.noExits',
    'No Exits',
    '无落地',
  )
}

function entrySummary(m: VpnAdminMemberGrantView) {
  return formatNodeSummary(
    draftFor(m).allowed_entry_node_ids,
    'mh.vpn.grants.entriesCount',
    '{count} Entries',
    '{count} 个入口',
    'mh.vpn.grants.noEntries',
    'No Entries',
    '无入口',
  )
}

function isExitSelected(draft: GrantDraft, nodeId: string): boolean {
  return draft.allowed_exit_node_ids.includes(nodeId)
}

function isEntrySelected(draft: GrantDraft, nodeId: string): boolean {
  return draft.allowed_entry_node_ids.includes(nodeId)
}

function toggleExit(member: VpnAdminMemberGrantView, nodeId: string) {
  const draft = draftFor(member)
  if (draft.allowed_exit_node_ids.includes(nodeId)) {
    draft.allowed_exit_node_ids = draft.allowed_exit_node_ids.filter((id) => id !== nodeId)
  } else {
    draft.allowed_exit_node_ids = [...draft.allowed_exit_node_ids, nodeId]
  }
  markDirty(member.user_id)
}

function selectAllExits(member: VpnAdminMemberGrantView) {
  draftFor(member).allowed_exit_node_ids = exitNodes.value.map((n) => n.node_id)
  markDirty(member.user_id)
}

function clearAllExits(member: VpnAdminMemberGrantView) {
  draftFor(member).allowed_exit_node_ids = []
  markDirty(member.user_id)
}

function toggleEntry(member: VpnAdminMemberGrantView, nodeId: string) {
  const draft = draftFor(member)
  if (draft.allowed_entry_node_ids.includes(nodeId)) {
    draft.allowed_entry_node_ids = draft.allowed_entry_node_ids.filter((id) => id !== nodeId)
  } else {
    draft.allowed_entry_node_ids = [...draft.allowed_entry_node_ids, nodeId]
  }
  markDirty(member.user_id)
}

function selectAllEntries(member: VpnAdminMemberGrantView) {
  draftFor(member).allowed_entry_node_ids = entryNodes.value.map((n) => n.node_id)
  markDirty(member.user_id)
}

function toggleMemberGroup(member: VpnAdminMemberGrantView, groupId: string) {
  const draft = draftFor(member)
  if (draft.group_ids.includes(groupId)) {
    draft.group_ids = draft.group_ids.filter((id) => id !== groupId)
  } else {
    draft.group_ids = [...draft.group_ids, groupId]
  }
  draft.groups_edited = true
  markDirty(member.user_id)
}

async function rotateMemberSubToken(userId: string) {
  await vpnStore.rotateSubscriptionToken(props.tenantId, userId)
}

async function copyMemberSubUrl(fmt: Exclude<VpnSubscriptionFormat, 'native'>) {
  const url = activeSubscriptionRecord.value?.sub_urls?.[fmt]
  if (!url) return
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(url)
      if (copiedSubTimer) clearTimeout(copiedSubTimer)
      copiedSubFmt.value = fmt
      copiedSubTimer = setTimeout(() => {
        copiedSubFmt.value = null
        copiedSubTimer = null
      }, 1800)
    }
  } catch {
    /* ignore clipboard failure */
  }
}

function clearAllEntries(member: VpnAdminMemberGrantView) {
  draftFor(member).allowed_entry_node_ids = []
  markDirty(member.user_id)
}

function formatMemberUsage(m: VpnAdminMemberGrantView): string {
  const used = formatTrafficBytes(m.traffic_used_bytes ?? 0)
  if (m.traffic_quota_bytes && m.traffic_quota_bytes > 0) {
    return `${used} / ${formatTrafficBytes(m.traffic_quota_bytes)}`
  }
  return `${used} / ${t('mh.vpn.quota.unlimitedShort')}`
}

function formatMemberDevices(m: VpnAdminMemberGrantView): string {
  const active = m.active_devices ?? 0
  if (m.device_limit && m.device_limit > 0) {
    return t('mh.vpn.quota.devicesOf', { active, limit: m.device_limit })
  }
  return t('mh.vpn.quota.devicesActive', { active })
}

function positiveIntOrNull(raw: unknown): number | null {
  if (raw === '' || raw === null || raw === undefined) return null
  if (typeof raw === 'string' && raw.trim() === '') return null
  const n = Math.floor(Number(raw))
  return Number.isFinite(n) && n > 0 ? n : null
}

function nonNegIntOrNull(raw: unknown): number | null {
  if (raw === '' || raw === null || raw === undefined) return null
  if (typeof raw === 'string' && raw.trim() === '') return null
  const n = Math.floor(Number(raw))
  return Number.isFinite(n) && n >= 0 ? n : null
}

async function saveGrant(member: VpnAdminMemberGrantView) {
  const userId = member.user_id
  const draft = draftFor(member)
  const startRev = draftRevById[userId] ?? 0
  const quotaBytes = draft.quota_edited
    ? (() => {
        const quotaGb = Number(draft.traffic_quota_gb)
        return draft.traffic_quota_gb !== null &&
          String(draft.traffic_quota_gb).trim() !== '' &&
          Number.isFinite(quotaGb) &&
          quotaGb > 0
          ? Math.round(quotaGb * BYTES_PER_GB)
          : null
      })()
    : draft.raw_traffic_quota_bytes
  const maxConcurrentFlows = draft.flows_edited
    ? nonNegIntOrNull(draft.max_concurrent_flows)
    : draft.raw_max_concurrent_flows
  const expiresAtMs = draft.expires_edited
    ? dateInputToMs(draft.expires_at_date)
    : draft.raw_expires_at_ms
  const resetDay = Math.max(1, Math.min(28, Math.floor(Number(draft.traffic_reset_day) || 1)))
  const payload: UpdateAdminVpnGrantRequest = {
    allowed_exit_node_ids: [...draft.allowed_exit_node_ids],
    allowed_entry_node_ids: [...draft.allowed_entry_node_ids],
    allow_direct_exit: draft.allow_direct_exit,
    speed_limit_mbps: positiveIntOrNull(draft.speed_limit_mbps),
    traffic_quota_bytes: quotaBytes,
    traffic_reset_day: resetDay,
    device_limit: positiveIntOrNull(draft.device_limit),
    max_concurrent_flows: maxConcurrentFlows,
    expires_at_ms: expiresAtMs,
    suspended: Boolean(draft.suspended),
  }
  const saved = await vpnStore.saveAdminGrant(props.tenantId, userId, payload)
  if (draft.groups_edited) {
    await vpnStore.saveAdminSubscription(props.tenantId, userId, {
      group_ids: [...draft.group_ids],
      suspended: Boolean(draft.suspended),
      expires_at_ms: expiresAtMs,
      traffic_quota_bytes: quotaBytes,
      traffic_reset_day: resetDay,
      speed_limit_mbps: positiveIntOrNull(draft.speed_limit_mbps),
      device_limit: positiveIntOrNull(draft.device_limit),
    })
  }
  if ((draftRevById[userId] ?? 0) === startRev) {
    dirtyMap[userId] = false
    drafts[userId] = makeDraft(saved)
    if (activeUserId.value === userId) {
      closeGrantDrawer()
    }
  } else if (drafts[userId]) {
    const cur = drafts[userId]
    if (!cur.quota_edited) {
      cur.raw_traffic_quota_bytes =
        typeof saved.traffic_quota_bytes === 'number' &&
        Number.isFinite(saved.traffic_quota_bytes) &&
        saved.traffic_quota_bytes > 0
          ? saved.traffic_quota_bytes
          : null
    }
    if (!cur.expires_edited) {
      cur.raw_expires_at_ms =
        typeof saved.expires_at_ms === 'number' &&
        Number.isFinite(saved.expires_at_ms) &&
        saved.expires_at_ms > 0
          ? saved.expires_at_ms
          : null
    }
    if (!cur.flows_edited) {
      cur.raw_max_concurrent_flows =
        typeof saved.max_concurrent_flows === 'number' &&
        Number.isFinite(saved.max_concurrent_flows) &&
        saved.max_concurrent_flows >= 0
          ? Math.floor(saved.max_concurrent_flows)
          : null
    }
  }
}

async function resetTraffic(member: VpnAdminMemberGrantView) {
  await vpnStore.resetAdminGrantTraffic(props.tenantId, member.user_id)
}

onUnmounted(() => {
  if (copiedSubTimer) {
    clearTimeout(copiedSubTimer)
    copiedSubTimer = null
  }
})
</script>

<style scoped>
.vpn-grants-count-pill {
  display: inline-flex;
  align-items: center;
  padding: 1px 8px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-grants-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.vpn-grants-search {
  flex: 1 1 220px;
  max-width: 340px;
  min-width: 180px;
}

.vpn-grants-filter-row {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.vpn-filter-chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 4px 10px;
  border-radius: 999px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.14));
  background: rgb(var(--v-theme-surface));
  color: rgba(var(--v-theme-on-surface), 0.82);
  font-size: 0.75rem;
  font-weight: 500;
  cursor: pointer;
  transition: border-color 120ms ease, background-color 120ms ease, color 120ms ease;
}

.vpn-filter-chip:hover {
  border-color: rgba(var(--v-theme-primary), 0.45);
}

.vpn-filter-chip--active {
  border-color: rgba(var(--v-theme-primary), 0.48);
  background: rgba(var(--v-theme-primary), 0.11);
  color: rgb(var(--v-theme-primary));
  font-weight: 600;
}

.vpn-filter-chip-count {
  font-size: 0.69rem;
  opacity: 0.75;
}

.vpn-grants-list {
  display: flex;
  flex-direction: column;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  border-radius: 10px;
  overflow: hidden;
}

.vpn-grant-row {
  display: grid;
  grid-template-columns: minmax(220px, 1.2fr) minmax(200px, 1.4fr) auto;
  align-items: center;
  gap: 10px 14px;
  padding: 11px 14px;
  background: rgb(var(--v-theme-surface));
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  transition: background-color 120ms ease;
}

.vpn-grant-row:last-child {
  border-bottom: none;
}

.vpn-grant-row--clickable {
  cursor: pointer;
}

.vpn-grant-row--clickable:hover {
  background: rgba(var(--v-theme-primary), 0.03);
}

.vpn-grant-row--active {
  background: rgba(var(--v-theme-primary), 0.06);
  box-shadow: inset 3px 0 0 rgb(var(--v-theme-primary));
}

.vpn-grant-row:focus-visible {
  outline: 2px solid rgb(var(--v-theme-primary));
  outline-offset: -2px;
}

.vpn-grant-left {
  display: flex;
  align-items: center;
  gap: 10px;
}

.vpn-grant-avatar {
  width: 34px;
  height: 34px;
  border-radius: 999px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  font-size: 0.82rem;
  font-weight: 700;
  flex-shrink: 0;
  background: rgba(var(--v-theme-on-surface), 0.07);
  color: rgb(var(--v-theme-on-surface));
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
}

.vpn-grant-avatar--admin {
  background: rgba(var(--v-theme-success), 0.14);
  color: rgb(var(--v-theme-success));
  border-color: rgba(var(--v-theme-success), 0.3);
}

.vpn-grant-avatar--lg {
  width: 38px;
  height: 38px;
  font-size: 0.9rem;
  background: rgba(var(--v-theme-primary), 0.12);
  color: rgb(var(--v-theme-primary));
  border-color: rgba(var(--v-theme-primary), 0.3);
}

.vpn-grant-identity {
  display: flex;
  flex-direction: column;
}

.vpn-grant-name {
  font-size: 0.875rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.vpn-grant-meta-pill {
  font-size: 0.71rem;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-grant-dirty-dot {
  display: inline-block;
  width: 7px;
  height: 7px;
  border-radius: 999px;
  background: rgb(var(--v-theme-warning));
}

.vpn-grant-summary {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.vpn-summary-chip {
  display: inline-flex;
  align-items: center;
  max-width: 240px;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 500;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.14));
  background: rgba(var(--v-theme-on-surface), 0.04);
  color: rgb(var(--v-theme-on-surface));
}

.vpn-summary-chip--active {
  border-color: rgba(var(--v-theme-primary), 0.32);
  background: rgba(var(--v-theme-primary), 0.1);
  color: rgb(var(--v-theme-primary));
}

.vpn-summary-chip--empty {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-summary-chip--direct {
  border-color: rgba(var(--v-theme-success), 0.32);
  background: rgba(var(--v-theme-success), 0.1);
  color: rgb(var(--v-theme-success));
}

.vpn-grant-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  gap: 6px;
}

/* Slide-Over Drawer Layout */
.vpn-grant-drawer-shell {
  height: 100%;
  display: flex;
  flex-direction: column;
}

.vpn-grant-drawer-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 16px 20px 14px;
  border-bottom: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  flex-shrink: 0;
}

.vpn-grant-drawer-title {
  margin: 0;
  font-size: 1rem;
  font-weight: 600;
  letter-spacing: -0.015em;
}

.vpn-grant-drawer-body {
  flex: 1 1 auto;
  overflow-y: auto;
  padding: 16px 20px 20px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.vpn-grant-section {
  padding: 13px 14px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  background: rgba(var(--v-theme-on-surface), 0.02);
}

.vpn-grant-sec-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
  margin-bottom: 10px;
}

.vpn-grant-sec-title {
  font-size: 0.8rem;
  font-weight: 600;
  color: rgb(var(--v-theme-on-surface));
}

.vpn-chip-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 7px;
}

.vpn-pick-pill {
  cursor: pointer;
  transition: transform 100ms ease, border-color 120ms ease, background-color 120ms ease;
}

.vpn-pick-pill:active {
  transform: scale(0.98);
}

.vpn-pick-pill--selected {
  font-weight: 600;
}

.vpn-grant-switch-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  border-top: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
}

.vpn-grant-drawer-foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 12px 20px;
  border-top: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.1));
  background: rgb(var(--v-theme-surface));
  flex-shrink: 0;
}

.min-width-0 {
  min-width: 0;
}

@media (max-width: 840px) {
  .vpn-grant-row {
    grid-template-columns: 1fr auto;
  }
  .vpn-grant-summary {
    grid-column: 1 / -1;
  }
}

@media (max-width: 599.98px) {
  .vpn-grants-search {
    max-width: none;
    width: 100%;
  }
}

@media (prefers-reduced-motion: reduce) {
  .vpn-filter-chip,
  .vpn-grant-row,
  .vpn-pick-pill {
    transition: none;
  }
}
</style>
