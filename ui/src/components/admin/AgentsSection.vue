<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-card>
    <!-- No title text: the hosting view's h1 already says "Devices"
         (consistent with /rooms and /analytics) — the bar holds actions only. -->
    <v-card-title class="d-flex align-center">
      <v-spacer />
      <v-btn
        prepend-icon="mdi-update"
        variant="tonal"
        size="small"
        class="mr-2 d-none d-sm-inline-flex"
        :disabled="agentStore.agents.length === 0"
        @click="updateAllDialogOpen = true"
      >
        {{ $t('mh.dev.updateAll') }}
      </v-btn>
      <!-- The phone fallback (docs/ui.md: a toolbar item hidden below sm
           keeps a way in): the same action, icon-only. -->
      <v-btn
        icon="mdi-update"
        variant="tonal"
        size="small"
        density="comfortable"
        class="mr-2 d-sm-none"
        :disabled="agentStore.agents.length === 0"
        :aria-label="$t('mh.dev.updateAll')"
        :title="$t('mh.dev.updateAll')"
        @click="updateAllDialogOpen = true"
      />
      <!-- ONE enroll entry point for both kinds, at every width. -->
      <v-menu>
        <template #activator="{ props: menuProps }">
          <v-btn
            v-bind="menuProps"
            data-tour="enroll-button"
            prepend-icon="mdi-key-plus"
            append-icon="mdi-menu-down"
            color="primary"
            variant="flat"
            size="small"
          >
            {{ $t('mh.dev.enroll') }}
          </v-btn>
        </template>
        <v-list density="compact">
          <v-list-item prepend-icon="mdi-monitor" :title="$t('mh.dev.enrollDevice')" @click="openEnrollDialog" />
          <v-list-item prepend-icon="mdi-lan-pending" :title="$t('mh.dev.enrollTunnel')" @click="openTunnelEnrollDialog" />
        </v-list>
      </v-menu>
    </v-card-title>

    <v-card-text>
      <v-alert
        v-if="agentStore.error"
        type="error"
        variant="tonal"
        closable
        @click:close="agentStore.error = null"
        class="mb-4"
      >
        {{ agentStore.error }}
      </v-alert>

      <!-- S1a — forced-update feedback (delivered / offline counts). -->
      <v-alert
        v-if="updateNotice"
        type="info"
        variant="tonal"
        closable
        @click:close="updateNotice = null"
        class="mb-4"
      >
        {{ updateNotice }}
      </v-alert>

      <!-- ONE toolbar for the grid and the cards: the same search, the same
           kind filter and the same count at every width. Phones used to get
           none of it (an unsearchable list of every device, then a separate
           tunnel-clients table). -->
      <div class="d-flex align-center mb-2 flex-wrap" :class="{ 'ga-2': mobile }">
        <v-text-field
          v-model="gridSearch"
          data-tour="device-search"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-magnify"
          :placeholder="$t('mh.dev.searchPlaceholder')"
          :class="mobile ? 'device-search--full' : undefined"
          :style="mobile ? undefined : 'max-width: 340px'"
          :aria-label="$t('mh.dev.searchAria')"
        />
        <!-- Kind filter. Default = devices WITHOUT tunnel clients — the
             remote-desktop fleet is what this page is about day-to-day;
             tunnels are one radio away. Server-side (`kind` param). -->
        <v-btn-toggle
          v-model="gridKind"
          mandatory
          density="compact"
          variant="outlined"
          divided
          class="mh-segmented"
          :class="mobile ? 'flex-grow-0' : 'ml-4 flex-grow-0'"
          :aria-label="$t('mh.dev.kindAria')"
        >
          <v-btn value="agent" size="small">{{ $t('mh.dev.kindDevices') }}</v-btn>
          <v-btn value="tunnel_client" size="small">{{ $t('mh.dev.kindTunnels') }}</v-btn>
          <v-btn value="both" size="small">{{ $t('mh.dev.kindBoth') }}</v-btn>
        </v-btn-toggle>
        <!-- Account filter — visible for platform admins (cross-account view)
             and multi-owner fleets. Mirrored to `?owner=`. -->
        <v-autocomplete
          v-if="showOwnerFilter"
          v-model="gridOwner"
          :items="ownerFilterItems"
          item-title="title"
          item-value="value"
          density="compact"
          variant="outlined"
          hide-details
          clearable
          prepend-inner-icon="mdi-account-filter-outline"
          data-testid="device-owner-filter"
          :label="trOr('mh.dev.ownerFilter.label', 'Account', '所属账号')"
          :aria-label="trOr('mh.dev.ownerFilter.aria', 'Filter by account', '按账号筛选设备')"
          :class="mobile ? 'device-search--full' : 'ml-3'"
          :style="mobile ? undefined : 'min-width: 220px; max-width: 300px'"
          @click:clear="gridOwner = null"
        />
        <!-- Tier 2: Compact "More Filters" popover (Apple-clean, uncluttered toolbar). -->
        <v-menu v-model="moreFiltersOpen" :close-on-content-click="false" location="bottom start">
          <template #activator="{ props: filterMenuProps }">
            <v-btn
              v-bind="filterMenuProps"
              size="small"
              :variant="activeFilterCount > 0 ? 'tonal' : 'outlined'"
              :color="activeFilterCount > 0 ? 'primary' : undefined"
              prepend-icon="mdi-filter-variant"
              :class="mobile ? '' : 'ml-3'"
              data-testid="device-more-filters-btn"
            >
              {{
                activeFilterCount > 0
                  ? trOr('mh.dev.filters.moreCount', 'Filters ({n})', '筛选 ({n})', { n: activeFilterCount })
                  : trOr('mh.dev.filters.more', 'Filters', '更多筛选')
              }}
            </v-btn>
          </template>
          <v-card class="device-filters-popover pa-4" min-width="320" max-width="400" elevation="8" data-testid="device-more-filters-panel">
            <div class="d-flex align-center mb-3">
              <span class="text-subtitle-2 font-weight-medium">
                {{ trOr('mh.dev.filters.sectionCommon', 'General', '常用筛选') }}
              </span>
              <v-spacer />
              <v-btn
                v-if="activeFilterCount > 0"
                size="x-small"
                variant="text"
                color="primary"
                data-testid="device-popover-reset-btn"
                @click="resetAllFilters"
              >
                {{ trOr('mh.dev.filters.reset', 'Reset', '重置') }}
              </v-btn>
            </div>
            <div class="d-flex flex-column ga-3">
              <v-select
                v-model="gridPresence"
                :items="presenceOptions"
                item-title="title"
                item-value="value"
                :label="trOr('mh.dev.filters.presenceLabel', 'Presence', '在线状态')"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                data-testid="filter-select-presence"
              />
              <v-select
                v-model="gridAccess"
                :items="accessOptions"
                item-title="title"
                item-value="value"
                :label="trOr('mh.dev.filters.accessLabel', 'Access', '归属类型')"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                data-testid="filter-select-access"
              />
              <v-select
                v-model="gridOs"
                :items="osFilterOptions"
                item-title="title"
                item-value="value"
                :label="trOr('mh.dev.filters.osLabel', 'Operating System', '操作系统')"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                data-testid="filter-select-os"
              />
              <v-combobox
                v-model="gridTagDraft"
                :items="tagFilterSuggestions"
                :label="trOr('mh.dev.filters.tagLabel', 'Tags', '标签')"
                :placeholder="trOr('mh.dev.filters.tagPlaceholder', 'Select or type tags', '选择或输入标签')"
                density="compact"
                variant="outlined"
                hide-details
                clearable
                data-testid="filter-select-tag"
              />
            </div>

            <template v-if="mayManageAgents">
              <v-divider class="my-3" />
              <div class="text-subtitle-2 font-weight-medium mb-3">
                {{ trOr('mh.dev.filters.sectionAdmin', 'Fleet & Admin', '车队与管理') }}
              </div>
              <div class="d-flex flex-column ga-3">
                <v-select
                  v-if="isPlatformAdminActive"
                  v-model="gridScope"
                  :items="scopeOptions"
                  item-title="title"
                  item-value="value"
                  :label="trOr('mh.dev.filters.scopeLabel', 'Scope', '可见范围')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  data-testid="filter-select-scope"
                />
                <v-select
                  v-model="gridRole"
                  :items="roleOptions"
                  item-title="title"
                  item-value="value"
                  :label="trOr('mh.dev.filters.roleLabel', 'Node Role', '节点角色')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  data-testid="filter-select-role"
                />
                <v-select
                  v-model="gridVersionState"
                  :items="versionStateOptions"
                  item-title="title"
                  item-value="value"
                  :label="trOr('mh.dev.filters.versionStateLabel', 'Version Health', '版本状态')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  data-testid="filter-select-version-state"
                />
                <v-select
                  v-if="countryFilterOptions.length > 0 || gridCountry"
                  v-model="gridCountry"
                  :items="countryFilterOptions"
                  item-title="title"
                  item-value="value"
                  :label="trOr('mh.dev.filters.countryLabel', 'Region / Country', '地区 / 国家')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  data-testid="filter-select-country"
                />
                <v-select
                  v-if="zoneFilterOptions.length > 0 || gridZone"
                  v-model="gridZone"
                  :items="zoneFilterOptions"
                  item-title="title"
                  item-value="value"
                  :label="trOr('mh.dev.filters.zoneLabel', 'Network Zone', '逻辑区域')"
                  density="compact"
                  variant="outlined"
                  hide-details
                  clearable
                  data-testid="filter-select-zone"
                />
              </div>
            </template>
          </v-card>
        </v-menu>
        <v-btn
          v-if="activeFilterCount > 0"
          size="small"
          variant="text"
          color="primary"
          prepend-icon="mdi-close-circle-outline"
          class="ml-1"
          data-testid="device-filters-reset-btn"
          @click="resetAllFilters"
        >
          {{ trOr('mh.dev.filters.reset', 'Reset', '重置') }}
        </v-btn>
        <v-spacer />
        <span class="text-caption text-medium-emphasis mr-2">
          {{ gridKind === 'tunnel_client' ? $t('mh.dev.countTunnels', { n: visibleGridTotal }, visibleGridTotal) : $t('mh.dev.countDevices', { n: visibleGridTotal }, visibleGridTotal) }}
        </span>
        <!-- Columns are a grid concept; the cards have none. -->
        <v-btn
          v-if="!mobile"
          icon="mdi-cog-outline"
          size="small"
          variant="text"
          :color="colsCustomized ? 'primary' : undefined"
          :title="$t('mh.dev.configureColumns')"
          :aria-label="$t('mh.dev.configureColumns')"
          @click="colDialogOpen = true"
        />
      </div>

      <!-- Tier 1: Quick Facet Chips bar — compact, Apple-clean, wraps gracefully. -->
      <div
        class="device-quick-facets d-flex align-center flex-wrap ga-2 mb-3"
        role="toolbar"
        :aria-label="trOr('mh.dev.filters.quickAria', 'Quick device filters', '快速设备筛选')"
        data-testid="device-quick-facets"
      >
        <v-chip
          size="small"
          :variant="isAllQuickChipActive ? 'flat' : 'tonal'"
          :color="isAllQuickChipActive ? 'primary' : undefined"
          class="device-facet-chip"
          data-testid="facet-chip-all"
          @click="clearQuickFacets"
        >
          {{ trOr('mh.dev.filters.all', 'All', '全部') }}
          <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.total }}</span>
        </v-chip>
        <v-chip
          size="small"
          :variant="gridPresence === 'online' ? 'flat' : 'tonal'"
          :color="gridPresence === 'online' ? 'success' : undefined"
          class="device-facet-chip"
          data-testid="facet-chip-online"
          @click="togglePresenceChip('online')"
        >
          <span class="mh-presence__dot mh-presence--online mr-1" aria-hidden="true" />
          {{ trOr('mh.dev.filters.online', 'Online', '在线') }}
          <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.online }}</span>
        </v-chip>
        <v-chip
          size="small"
          :variant="gridPresence === 'unhealthy' ? 'flat' : 'tonal'"
          :color="gridPresence === 'unhealthy' ? 'warning' : undefined"
          class="device-facet-chip"
          data-testid="facet-chip-unhealthy"
          @click="togglePresenceChip('unhealthy')"
        >
          {{ trOr('mh.dev.filters.unhealthy', 'Stale / Offline', '异常 / 离线') }}
          <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.stale + deviceStore.facets.offline }}</span>
        </v-chip>
        <v-chip
          size="small"
          :variant="gridAccess === 'owned' ? 'flat' : 'tonal'"
          :color="gridAccess === 'owned' ? 'primary' : undefined"
          class="device-facet-chip"
          data-testid="facet-chip-owned"
          @click="toggleAccessChip('owned')"
        >
          {{ trOr('mh.dev.filters.owned', 'Owned', '自有') }}
          <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.owned }}</span>
        </v-chip>
        <v-chip
          v-if="isPlatformAdminActive"
          size="small"
          :variant="gridAccess === 'guest' ? 'flat' : 'tonal'"
          :color="gridAccess === 'guest' ? 'warning' : ((guestFacetCount ?? 0) > 0 ? 'warning' : undefined)"
          prepend-icon="mdi-badge-account-outline"
          class="device-facet-chip"
          data-testid="facet-chip-guest"
          @click="toggleAccessChip('guest')"
        >
          {{ trOr('mh.dev.filters.guestQuick', 'Guest', '访客设备') }}
          <span v-if="guestFacetCount !== null" class="device-facet-count ml-1">{{ guestFacetCount }}</span>
        </v-chip>
        <v-chip
          size="small"
          :variant="gridAccess === 'invited' ? 'flat' : 'tonal'"
          :color="gridAccess === 'invited' ? 'primary' : undefined"
          class="device-facet-chip"
          data-testid="facet-chip-invited"
          @click="toggleAccessChip('invited')"
        >
          {{ trOr('mh.dev.filters.invited', 'Invited', '受邀') }}
          <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.invited }}</span>
        </v-chip>
        <v-chip
          v-if="(deviceStore.facets?.ephemeral ?? 0) > 0 || gridAccess === 'ephemeral'"
          size="small"
          :variant="gridAccess === 'ephemeral' ? 'flat' : 'tonal'"
          :color="gridAccess === 'ephemeral' ? 'warning' : undefined"
          class="device-facet-chip"
          data-testid="facet-chip-ephemeral"
          @click="toggleAccessChip('ephemeral')"
        >
          {{ trOr('mh.dev.filters.ephemeral', 'Ephemeral', '临时') }}
          <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.ephemeral }}</span>
        </v-chip>

        <template v-if="mayManageAgents">
          <v-divider vertical class="mx-1 my-1 d-none d-sm-inline-flex" />
          <v-chip
            v-if="showManagementQuickChip"
            size="small"
            :variant="gridRole === 'management' ? 'flat' : 'tonal'"
            :color="gridRole === 'management' ? 'primary' : undefined"
            prepend-icon="mdi-shield-crown-outline"
            class="device-facet-chip"
            data-testid="facet-chip-management"
            @click="toggleRoleChip('management')"
          >
            {{ trOr('mh.dev.filters.managementQuick', 'Manager', '管理设备') }}
            <span v-if="managementFacetCount !== null" class="device-facet-count ml-1">{{ managementFacetCount }}</span>
          </v-chip>
          <v-chip
            size="small"
            :variant="gridVersionState === 'outdated' ? 'flat' : 'tonal'"
            :color="gridVersionState === 'outdated' ? 'warning' : ((deviceStore.facets?.outdated ?? 0) > 0 ? 'warning' : undefined)"
            prepend-icon="mdi-update"
            class="device-facet-chip"
            data-testid="facet-chip-outdated"
            @click="toggleVersionStateChip('outdated')"
          >
            {{ trOr('mh.dev.filters.outdated', 'Outdated', '待更新') }}
            <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.outdated }}</span>
          </v-chip>
          <v-chip
            size="small"
            :variant="gridRole === 'vpn' ? 'flat' : 'tonal'"
            :color="gridRole === 'vpn' ? 'primary' : undefined"
            prepend-icon="mdi-shield-lock-outline"
            class="device-facet-chip"
            data-testid="facet-chip-vpn"
            @click="toggleRoleChip('vpn')"
          >
            {{ trOr('mh.dev.filters.vpn', 'VPN', 'VPN') }}
            <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.vpn_nodes }}</span>
          </v-chip>
          <v-chip
            size="small"
            :variant="gridRole === 'gpu' ? 'flat' : 'tonal'"
            :color="gridRole === 'gpu' ? 'info' : undefined"
            prepend-icon="mdi-expansion-card"
            class="device-facet-chip"
            data-testid="facet-chip-gpu"
            @click="toggleRoleChip('gpu')"
          >
            {{ trOr('mh.dev.filters.gpu', 'GPU', 'GPU') }}
            <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.gpu_servers }}</span>
          </v-chip>
          <v-chip
            size="small"
            :variant="gridRole === 'relay' ? 'flat' : 'tonal'"
            :color="gridRole === 'relay' ? 'info' : undefined"
            prepend-icon="mdi-swap-horizontal-circle-outline"
            class="device-facet-chip"
            data-testid="facet-chip-relay"
            @click="toggleRoleChip('relay')"
          >
            {{ trOr('mh.dev.filters.relay', 'Relay', '转发节点') }}
            <span v-if="deviceStore.facets" class="device-facet-count ml-1">{{ deviceStore.facets.relay_nodes }}</span>
          </v-chip>
        </template>
      </div>

      <!-- Admin Batch Actions floating/inline selection bar -->
      <v-sheet
        v-if="mayManageAgents && selectedDeviceIds.length > 0"
        rounded="lg"
        border
        class="device-batch-bar d-flex align-center flex-wrap ga-2 px-3 py-2 mb-3"
        data-testid="device-batch-bar"
      >
        <v-chip size="small" color="primary" variant="flat" class="font-weight-medium">
          {{ trOr('mh.dev.batch.selected', '{n} selected', '已选 {n} 台', { n: selectedDeviceIds.length }) }}
        </v-chip>
        <v-btn
          size="small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-update"
          :loading="batchBusy === 'update'"
          :disabled="selectedOnlineAgents.length === 0 || batchBusy !== null"
          data-testid="batch-update-btn"
          @click="runBatchUpdate"
        >
          {{ trOr('mh.dev.batch.updateSelected', 'Update Selected', '批量更新') }}
          <span v-if="selectedOnlineAgents.length > 0" class="ml-1">({{ selectedOnlineAgents.length }})</span>
        </v-btn>
        <v-btn
          size="small"
          variant="tonal"
          prepend-icon="mdi-tag-multiple-outline"
          :disabled="batchBusy !== null"
          data-testid="batch-tags-btn"
          @click="openBatchTagsDialog"
        >
          {{ trOr('mh.dev.batch.editTags', 'Edit Tags', '编辑标签') }}
        </v-btn>
        <v-btn
          size="small"
          variant="tonal"
          color="error"
          prepend-icon="mdi-link-off"
          :disabled="selectedInvitedRows.length === 0 || batchBusy !== null"
          data-testid="batch-revoke-invites-btn"
          @click="batchRevokeDialogOpen = true"
        >
          {{ trOr('mh.dev.batch.revokeInvites', 'Revoke Selected Invites', '撤销选中邀请') }}
          <span v-if="selectedInvitedRows.length > 0" class="ml-1">({{ selectedInvitedRows.length }})</span>
        </v-btn>
        <v-spacer />
        <v-btn
          size="small"
          variant="text"
          :disabled="batchBusy !== null"
          data-testid="batch-clear-btn"
          @click="selectedDeviceIds = []"
        >
          {{ trOr('mh.dev.batch.clear', 'Clear selection', '取消选择') }}
        </v-btn>
      </v-sheet>

      <!-- Desktop / landscape tablet (≥ md): the UNIFIED server-driven grid —
           agents + tunnel clients in ONE v-data-table-server. Search / sort /
           pagination run on the SERVER (GET /tenant/{tid}/device — q matches
           across the overlay join incl. IP + MagicDNS), and column
           visibility/order are per-user (useGridColumns → localStorage).
           The grid rows are the lean DeviceRow feed; rich agent-only cells
           (consent, codecs, the action menu) look the full Agent up from
           agentStore by id. Action column stays LEFTMOST so it never falls
           off the right edge (field bug 2026-05-01). Below md the SAME rows
           render as cards further down. -->
      <template v-if="!mobile">
        <v-data-table-server
          data-tour="device-grid"
          v-model="selectedDeviceIds"
          v-model:page="gridPage"
          v-model:items-per-page="gridPerPage"
          :show-select="mayManageAgents"
          :headers="effectiveHeaders"
          :items="visibleGridItems"
          :items-length="visibleGridTotal"
          :loading="showTableLoading"
          :items-per-page-options="[10, 25, 50, 100]"
          density="compact"
          class="agents-table"
          item-value="id"
          :row-props="presenceRowProps"
          @update:options="onGridOptions"
        >
          <template #item.actions="{ item }">
            <div class="agents-actions-col d-flex align-center">
              <v-btn
                v-if="item.kind === 'agent'"
                icon="mdi-remote-desktop"
                size="small"
                variant="text"
                color="primary"
                :disabled="!item.is_online"
                :to="{ name: 'agent-remote', params: { tenantId: rowTenantId(item), agentId: item.id } }"
                :aria-label="$t('mh.dev.connectTo', { name: deviceLabel(item) })"
              />
              <v-btn
                v-if="canOpenDeviceVpnPanel(item)"
                icon="mdi-shield-lock-outline"
                size="small"
                variant="text"
                color="primary"
                :to="{ name: 'device-vpn', params: { tenantId: rowTenantId(item), agentId: item.id } }"
                :aria-label="$t('mh.devMenu.vpnPanelFor', { name: deviceLabel(item) })"
                :title="$t('mh.devMenu.vpnPanel')"
                :data-testid="`device-vpn-btn-${item.id}`"
              />
              <DeviceActionsMenu
                :row="item"
                :agent="agentFor(item)"
                :client="clientFor(item)"
                :node="nodeFor(item)"
                :can-manage-agents="mayManageAgents"
                :can-toggle-management="canToggleManagement(item)"
                :can-open-vpn-panel="canOpenDeviceVpnPanel(item)"
                :can-power-control="canPowerControl(item)"
                :network-mounted="caps.has('network')"
                :update-busy="updateBusy === item.id"
                :update-blocked="updateBlockedText(agentFor(item))"
                @action="(a: DeviceAction) => onDeviceAction(item, a)"
              />
            </div>
          </template>
          <template #item.name="{ item }">
            <div class="d-flex align-center">
              <span
                class="mh-presence__dot mr-2"
                :class="`mh-presence--${item.presence}`"
                :title="rowPresenceTitle(item)"
                aria-hidden="true"
              />
              <span class="font-weight-medium">{{ deviceLabel(item) }}</span>
              <v-btn
                v-if="deviceCopyName(item)"
                :icon="copiedAgentId === `name:${item.id}` ? 'mdi-check' : 'mdi-content-copy'"
                size="x-small"
                variant="text"
                density="compact"
                :color="copiedAgentId === `name:${item.id}` ? 'success' : undefined"
                class="ml-1 device-loc-copy"
                data-testid="device-copy-name-btn"
                @click.stop="copyAgentId(deviceCopyName(item), `name:${item.id}`)"
                :aria-label="$t('mh.dev.copyNameFor', { name: deviceCopyName(item) })"
                :title="copiedAgentId === `name:${item.id}` ? $t('mh.dev.copied') : $t('mh.dev.copyNameTip', { name: deviceCopyName(item) })"
              />
              <DeviceNameSyncStatus v-if="item.kind === 'agent' && item.name_sync" :sync="item.name_sync" class="ml-2" />
              <FactChip
                v-if="item.is_guest"
                size="x-small"
                color="warning"
                variant="tonal"
                class="ml-2 device-guest-badge"
                prepend-icon="mdi-badge-account-outline"
                data-testid="device-guest-badge"
                :explain="$t('mh.dev.guestBadgeTitle')"
              >
                {{ $t('mh.dev.guestBadge') }}
              </FactChip>
              <FactChip
                v-if="item.kind === 'agent' && rowTier(item) === 'management'"
                size="x-small"
                color="primary"
                variant="tonal"
                class="ml-2 device-manager-badge"
                prepend-icon="mdi-shield-crown-outline"
                data-testid="device-manager-badge"
                data-tier="management"
                :explain="trOr('mh.mgmtDevices.tierDesc.management', 'Trusted control device that manages your standard and invited/shared devices one-way.', '可单向管理您的普通设备与邀请/分享设备，同时受保护不被反向控制。')"
              >
                {{ trOr('mh.mgmtDevices.tier.management', 'Management', '管理') }}
              </FactChip>
              <FactChip
                v-else-if="item.kind === 'agent' && rowTier(item) === 'invited'"
                size="x-small"
                color="info"
                variant="tonal"
                class="ml-2 device-tier-badge"
                prepend-icon="mdi-account-arrow-right-outline"
                data-testid="device-tier-badge"
                data-tier="invited"
                :explain="trOr('mh.mgmtDevices.tierDesc.invited', 'External device joined through a temporary invitation or device share.', '通过临时邀请或设备分享接入的外部设备，无法反向控制您的管理设备。')"
              >
                {{ trOr('mh.mgmtDevices.tier.invited', 'Invited · Shared', '邀请·分享') }}
              </FactChip>
              <FactChip
                v-else-if="item.kind === 'agent'"
                size="x-small"
                variant="tonal"
                class="ml-2 device-tier-badge"
                data-testid="device-tier-badge"
                data-tier="standard"
                :explain="trOr('mh.mgmtDevices.tierDesc.standard', 'Standard personal device managed one-way by your Management Devices.', '您的常规个人设备，由管理设备单向管理，不能反向控制管理设备。')"
              >
                {{ trOr('mh.mgmtDevices.tier.standard', 'Standard', '普通') }}
              </FactChip>
              <!-- FR-51 — the vanishing must never be a surprise: this device
                   removes itself (reaped after silence; immediately on a clean
                   stop), and a later enrollment is a NEW device. -->
              <FactChip
                v-if="item.ephemeral"
                size="x-small"
                color="warning"
                variant="tonal"
                class="ml-2"
                prepend-icon="mdi-clock-fast"
                :explain="$t('mh.dev.ephemeralTitle')"
              >
                {{ $t('mh.dev.ephemeral') }}
              </FactChip>
              <InviteWindowChip v-if="item.invite" :window="item.invite" class="ml-2" />
              <v-chip
                v-if="rowZone(item).hasZone"
                size="x-small"
                :color="zoneChipColor(rowZone(item))"
                variant="tonal"
                class="ml-2"
                :prepend-icon="zoneChipIcon(rowZone(item))"
                :title="formatZoneTooltip(rowZone(item), $t)"
                data-testid="device-zone-chip"
                :data-zone-pinned="rowZone(item).pinned ? 'true' : 'false'"
                :data-zone-source="rowZone(item).zoneSource || undefined"
                @click="mayAssignZoneFor(item) && agentFor(item) ? openZoneDialog(item, agentFor(item)!) : undefined"
              >
                {{ formatZoneChipLabel(rowZone(item), $t) }}
              </v-chip>
              <v-chip
                v-if="isAdmin && relayEntryFor(item)"
                size="x-small"
                color="info"
                variant="tonal"
                class="ml-2"
                prepend-icon="mdi-swap-horizontal-circle-outline"
                :title="$t('mh.dev.relayBadgeTitle')"
                data-testid="device-relay-chip"
                @click="agentFor(item) ? openPeerRelayPolicy(agentFor(item)!) : undefined"
              >
                {{ relayEntryFor(item)!.serving ? $t('mh.dev.relayServingBadge') : $t('mh.dev.relayBadge') }}
              </v-chip>
              <v-chip
                v-if="item.kind === 'agent' && isGpuServer(item)"
                size="x-small"
                color="info"
                variant="tonal"
                class="ml-2"
                prepend-icon="mdi-expansion-card"
                :to="`/tenant/${rowTenantId(item)}/gpu?host=${item.id}`"
                data-testid="device-gpu-chip"
              >
                {{ $t('mh.dev.gpuBadge') }}
              </v-chip>
              <v-chip
                v-else-if="item.kind === 'agent' && mayManageAgents && gpuDetectedHint(item)"
                size="x-small"
                color="secondary"
                variant="outlined"
                class="ml-2"
                prepend-icon="mdi-expansion-card-variant"
                :title="$t('mh.dev.gpuHintTitle')"
                data-testid="device-gpu-hint-chip"
                @click="agentFor(item) ? toggleGpuServer(agentFor(item)!) : undefined"
              >
                {{ gpuDetectedHint(item) }}
              </v-chip>
            </div>
            <div class="text-caption text-medium-emphasis d-flex align-center flex-nowrap">
              <!-- The machine-reported title collapses away by default once a
                   display name is set (column-picker checkbox; the remote
                   page reads the same preference). -->
              <span v-if="secondaryDeviceName(item, hideNameWhenDisplay)" class="mr-1">{{ item.name }} ·</span>
              <span class="agent-id-preview mh-mono" :title="$t('mh.dev.deviceIdTitle', { id: item.id })">
                id: {{ shortId(item.id) }}
              </span>
              <v-btn
                :icon="copiedAgentId === item.id ? 'mdi-check' : 'mdi-content-copy'"
                size="x-small"
                variant="text"
                density="compact"
                :color="copiedAgentId === item.id ? 'success' : undefined"
                class="ml-1 device-loc-copy"
                @click="copyAgentId(item.id)"
                :aria-label="$t('mh.dev.copyIdFor', { name: deviceLabel(item) })"
                :title="copiedAgentId === item.id ? $t('mh.dev.copied') : $t('mh.dev.copyId')"
              />
              <span class="mx-1">·</span>
              <span class="mh-mono" :title="`${$t('mh.dev.machineId')}: ${item.machine_id}`">{{ shortId(item.machine_id) }}</span>
              <template v-if="item.version">
                <span class="mx-1">·</span>
                <span
                  class="device-version-badge mh-mono"
                  :class="{ 'is-outdated': item.is_outdated }"
                  data-testid="device-version-badge"
                >v{{ formatDisplayVersion(item.version) }}</span>
              </template>
              <!-- FR-27 — the companion's own version, and only when it
                   DISAGREES with the daemon's. Shown at all because the two
                   update by different mechanisms on every platform, so
                   "Update all" moving the daemon says nothing about the
                   desktop; hidden when they match because a second identical
                   number on every row is noise, and the whole point of the
                   field is the disagreement. -->
              <span
                v-if="companionSkew(item)"
                class="companion-skew ml-1"
                :title="$t('mh.dev.skewTitleLong', { desktop: companionSkew(item), daemon: formatDisplayVersion(item.version) })"
              >
                · {{ $t('mh.dev.desktopVersion', { v: companionSkew(item) }) }}
              </span>
              <!-- FR-100 P1a — the device's own key, as a person reads it, so
                   what a browser pins can be checked against this list. Absent
                   until the device sends one. -->
              <span
                v-if="item.kind === 'agent' && agentFor(item)?.peer_auth_fingerprint"
                class="ml-1 text-mono"
                :title="$t('mh.dev.keyFingerprintTitle', { fp: agentFor(item)!.peer_auth_fingerprint })"
              >
                · {{ $t('mh.dev.keyShort') }} {{ agentFor(item)!.peer_auth_fingerprint!.slice(0, 9) }}…
              </span>
            </div>
          </template>
          <template #item.owner="{ item }">
            <div class="device-owner-cell" data-testid="device-owner-cell">
              <div class="d-flex align-center flex-nowrap ga-1">
                <span class="text-body-2 font-weight-medium">{{ ownerPrimaryLabel(item) }}</span>
                <v-chip
                  v-if="isSharedToSelectedOwner(item)"
                  size="x-small"
                  variant="tonal"
                  color="info"
                  prepend-icon="mdi-share-variant-outline"
                  data-testid="device-shared-badge"
                >
                  {{ trOr('mh.dev.sharedBadge', 'Shared', '已共享') }}
                </v-chip>
                <v-chip
                  v-if="isForeignTenantRow(item) && item.tenant_name"
                  size="x-small"
                  variant="tonal"
                  color="secondary"
                  data-testid="device-tenant-badge"
                >
                  {{ item.tenant_name }}
                </v-chip>
              </div>
              <div v-if="ownerEmailSubtext(item)" class="text-caption text-medium-emphasis">
                {{ ownerEmailSubtext(item) }}
              </div>
            </div>
          </template>
          <template #item.kind="{ item }">
            <span class="text-body-2 text-medium-emphasis">
              {{ item.kind === 'agent' ? $t('mh.dev.kindDevice') : $t('mh.dev.kindTunnel') }}
            </span>
          </template>
          <template #item.status="{ item }">
            <!-- FR-120 P1 — the status reads on a tap: a `title` reaches a mouse only. -->
            <FactChip
              plain
              class="mh-presence"
              :class="`mh-presence--${item.presence}`"
              :explain="rowPresenceTitle(item)"
            >
              <span class="mh-presence__dot" aria-hidden="true" />{{ rowStatusLabel(item) }}
            </FactChip>
            <!-- FR-103 — only when the device's credential needs someone. -->
            <FactChip
              v-if="item.kind === 'agent' && agentFor(item) && credentialChip(agentFor(item)!.token_expires_at)"
              size="x-small"
              variant="tonal"
              class="mt-1"
              prepend-icon="mdi-key-alert"
              :color="credentialChip(agentFor(item)!.token_expires_at)!.color"
              :explain="credentialChip(agentFor(item)!.token_expires_at)!.tooltip"
            >
              {{ credentialChip(agentFor(item)!.token_expires_at)!.text }}
            </FactChip>
            <!-- FR-106 — only when an online device has not installed a
                 release that has been out for a day. -->
            <FactChip
              v-if="item.kind === 'agent' && agentFor(item) && stallChip(agentFor(item)!)"
              size="x-small"
              variant="tonal"
              class="mt-1"
              prepend-icon="mdi-update"
              :color="stallChip(agentFor(item)!)!.color"
              :explain="stallChip(agentFor(item)!)!.tooltip"
              data-testid="agent-update-stall-chip"
            >
              {{ stallChip(agentFor(item)!)!.text }}
            </FactChip>
            <v-chip
              v-if="item.kind === 'agent' && agentFor(item) && remoteConfigChip(agentFor(item)!)"
              size="x-small"
              variant="tonal"
              class="mt-1"
              :color="remoteConfigChip(agentFor(item)!)!.color"
              :prepend-icon="remoteConfigChip(agentFor(item)!)!.icon"
              :title="remoteConfigChip(agentFor(item)!)!.tooltip"
              @click="openRemoteConfig(agentFor(item)!)"
            >
              {{ remoteConfigChip(agentFor(item)!)!.text }}
            </v-chip>
            <FactChip
              v-if="item.kind === 'agent' && agentFor(item) && keyRotationChip(agentFor(item)!)"
              size="x-small"
              variant="tonal"
              class="mt-1"
              :color="keyRotationChip(agentFor(item)!)!.color"
              :prepend-icon="keyRotationChip(agentFor(item)!)!.icon"
              :explain="keyRotationChip(agentFor(item)!)!.tooltip"
            >
              {{ keyRotationChip(agentFor(item)!)!.text }}
            </FactChip>
          </template>
          <template #item.os="{ item }">
            <span class="d-inline-flex align-center ga-1 text-body-2 text-no-wrap">
              <v-icon size="16" class="text-medium-emphasis">{{ osIcon(item.os as any) }}</v-icon>{{ osName(item.os) }}
            </span>
          </template>
          <template #item.location="{ item }">
            <div v-if="rowLocation(item).hasAny" class="device-loc-cell" data-testid="device-location-cell">
              <div class="device-loc-primary">
                <span v-if="rowLocation(item).countryCode" class="geo-code-pill">
                  {{ rowLocation(item).countryCode }}
                </span>
                <span class="text-caption font-weight-medium">
                  {{ rowLocation(item).locationText || '—' }}
                </span>
              </div>
              <div
                v-if="rowLocation(item).physicalIp"
                class="device-loc-ip text-caption text-medium-emphasis text-mono"
                data-testid="device-physical-ip"
              >
                <span class="text-sans mr-1">{{ $t('mh.dev.physicalEgress') }}:</span>
                <span>{{ rowLocation(item).physicalIp }}</span>
                <v-btn
                  :icon="copiedAgentId === rowLocation(item).physicalIp ? 'mdi-check' : 'mdi-content-copy'"
                  size="x-small"
                  variant="text"
                  density="compact"
                  :color="copiedAgentId === rowLocation(item).physicalIp ? 'success' : undefined"
                  class="ml-1 device-loc-copy"
                  :aria-label="$t('mh.dev.copyIpFor', { name: deviceLabel(item) })"
                  :title="copiedAgentId === rowLocation(item).physicalIp ? $t('mh.dev.copied') : $t('mh.dev.copyIp')"
                  @click="copyAgentId(rowLocation(item).physicalIp)"
                />
              </div>
              <div class="device-loc-ip text-caption text-medium-emphasis text-mono" data-testid="device-current-ip">
                <span v-if="rowLocation(item).physicalIp" class="text-sans mr-1">{{ $t('mh.dev.currentEgress') }}:</span>
                <span>{{ rowLocation(item).publicIp || '—' }}</span>
                <v-chip
                  v-if="rowLocation(item).defaultRouteVpn"
                  size="x-small"
                  color="info"
                  variant="tonal"
                  class="ml-1"
                >
                  {{ $t('mh.dev.vpnDefaultRoute') }}
                </v-chip>
                <v-btn
                  v-if="rowLocation(item).publicIp"
                  :icon="copiedAgentId === rowLocation(item).publicIp ? 'mdi-check' : 'mdi-content-copy'"
                  size="x-small"
                  variant="text"
                  density="compact"
                  :color="copiedAgentId === rowLocation(item).publicIp ? 'success' : undefined"
                  class="ml-1 device-loc-copy"
                  :aria-label="$t('mh.dev.copyIpFor', { name: deviceLabel(item) })"
                  :title="copiedAgentId === rowLocation(item).publicIp ? $t('mh.dev.copied') : $t('mh.dev.copyIp')"
                  @click="copyAgentId(rowLocation(item).publicIp)"
                />
              </div>
            </div>
            <span v-else class="text-caption text-medium-emphasis" data-testid="device-location-empty">—</span>
          </template>
          <template #item.overlay_ip="{ item }">
            <template v-if="item.overlay_ip">
              <div class="text-caption text-mono">{{ item.overlay_ip }}</div>
              <div
                class="text-caption text-medium-emphasis text-mono"
                :title="deriveOverlayV6(item.overlay_ip) ?? undefined"
              >
                {{ deriveOverlayV6(item.overlay_ip) }}
              </div>
              <!-- FR-40 — the node's public key, so a rotation is visible as a
                   changed key rather than trusted from a chip. -->
              <div
                v-if="item.overlay_public_key"
                class="text-caption text-medium-emphasis text-mono"
                :title="$t('mh.dev.overlayKeyTitle', { epoch: item.overlay_key_epoch ?? 0, key: item.overlay_public_key })"
              >
                {{ $t('mh.dev.keyShort') }} {{ item.overlay_public_key.slice(0, 10) }}… · e{{ item.overlay_key_epoch ?? 0 }}
              </div>
            </template>
            <span v-else class="text-caption text-medium-emphasis">—</span>
          </template>
          <template #item.magic_dns="{ item }">
            <div v-if="item.magic_dns_fqdn" class="d-flex align-center">
              <span class="text-caption text-mono">{{ item.magic_dns_fqdn }}</span>
              <v-btn
                :icon="copiedAgentId === item.magic_dns_fqdn ? 'mdi-check' : 'mdi-content-copy'"
                size="x-small"
                variant="text"
                class="ml-1"
                @click="copyAgentId(item.magic_dns_fqdn!)"
                :aria-label="$t('mh.dev.copyDnsFor', { name: deviceLabel(item) })"
              />
            </div>
            <span v-else-if="item.magic_dns_name" class="text-caption text-mono" :title="$t('mh.dev.noDnsDomain')">
              {{ item.magic_dns_name }}
            </span>
            <span v-else class="text-caption text-medium-emphasis">—</span>
          </template>
          <template #item.tags="{ item }">
            <div v-if="item.tags?.length" class="d-flex flex-nowrap ga-1">
              <v-chip v-for="t in item.tags.slice(0, 3)" :key="t" size="x-small" variant="tonal">
                {{ t }}
              </v-chip>
              <FactChip
                v-if="item.tags.length > 3"
                size="x-small"
                variant="tonal"
                :explain="item.tags.slice(3).join(', ')"
              >
                +{{ item.tags.length - 3 }}
              </FactChip>
            </div>
            <span v-else class="text-caption text-medium-emphasis">—</span>
          </template>
          <template #item.consent="{ item }">
            <!-- Compact, scannable access-policy badge; clicking opens the calm
                 right-hand DeviceSettingsDrawer with full access, 2FA, and mesh controls. -->
            <template v-if="item.kind === 'agent' && agentFor(item)">
              <v-chip
                size="small"
                :color="consentChipColor(agentFor(item)!)"
                variant="tonal"
                :prepend-icon="consentChipIcon(agentFor(item)!)"
                :title="consentSummary(agentFor(item)!)"
                :aria-label="$t('mh.devDrawer.openSettingsAria', { name: deviceLabel(item) })"
                :data-testid="`consent-chip-${item.id}`"
                @click="openSettingsDrawer(item)"
              >
                {{ consentBadgeLabel(agentFor(item)!) }}
                <v-icon
                  v-if="twoFactorOn(agentFor(item)!.capabilities)"
                  icon="mdi-shield-check"
                  size="14"
                  color="success"
                  class="ml-1"
                  :data-testid="`consent-2fa-icon-${item.id}`"
                />
              </v-chip>
            </template>
            <span v-else class="text-caption text-medium-emphasis">—</span>
          </template>
          <template #item.codecs="{ item }">
            <template v-if="item.kind === 'agent' && agentFor(item)">
              <div v-if="codecChips(agentFor(item)!).length === 0" class="text-caption text-medium-emphasis">—</div>
              <div v-else-if="lgAndDown" class="d-flex flex-nowrap ga-1 align-center">
                <FactChip
                  size="x-small"
                  :color="codecChips(agentFor(item)!)[0].color"
                  variant="tonal"
                  :explain="codecChips(agentFor(item)!).map(c => c.tooltip).join(', ')"
                >
                  {{ codecChips(agentFor(item)!)[0].label }}
                </FactChip>
                <FactChip
                  v-if="codecChips(agentFor(item)!).length > 1"
                  size="x-small"
                  variant="tonal"
                  :explain="codecChips(agentFor(item)!).slice(1).map(c => c.tooltip).join(', ')"
                >
                  +{{ codecChips(agentFor(item)!).length - 1 }}
                </FactChip>
              </div>
              <div v-else class="d-flex flex-nowrap ga-1">
                <FactChip
                  v-for="codec in codecChips(agentFor(item)!)"
                  :key="codec.label"
                  size="x-small"
                  :color="codec.color"
                  variant="tonal"
                  :explain="codec.tooltip"
                >
                  {{ codec.label }}
                </FactChip>
              </div>
              <!-- A device the OS has muzzled looks identical to a healthy one
                   until you connect and get a black screen, because macOS
                   reports success either way. Say it here instead. -->
              <div v-if="permissionWarnings(agentFor(item)!).length" class="d-flex flex-nowrap ga-1 mt-1">
                <FactChip
                  v-for="w in permissionWarnings(agentFor(item)!)"
                  :key="w.label"
                  size="x-small"
                  color="warning"
                  variant="tonal"
                  :explain="w.tooltip"
                >
                  {{ w.label }}
                </FactChip>
              </div>
            </template>
            <span v-else class="text-caption text-medium-emphasis">—</span>
          </template>
          <template #item.last_seen_at="{ item }">
            <span class="text-caption" :title="fmtDate(item.last_seen_at)">{{ fmtRelative(item.last_seen_at) }}</span>
          </template>
          <template #no-data>
            <div class="text-center pa-8 text-medium-emphasis">
              <template v-if="gridSearch">
                {{ $t('mh.dev.noMatch', { q: gridSearch }) }}
              </template>
              <template v-else-if="activeFilterCount > 0">
                <p class="mb-2">{{ trOr('mh.dev.noMatchFilters', 'No devices match the active filters.', '没有符合当前筛选条件的设备。') }}</p>
                <v-btn size="small" variant="tonal" color="primary" @click="resetAllFilters">
                  {{ trOr('mh.dev.filters.reset', 'Reset', '重置') }}
                </v-btn>
              </template>
              <template v-else-if="gridOwner">
                {{ trOr('mh.dev.noMatchOwner', 'No devices belong to this account.', '该账号下暂无设备。') }}
              </template>
              <template v-else>
                <v-icon size="48" color="grey-lighten-1" class="mb-2">mdi-desktop-classic</v-icon>
                <p class="mb-1">{{ $t('mh.dev.noneYet') }}</p>
                <p class="text-body-2">
                  {{ $t('mh.dev.noneHint') }}
                </p>
                <!-- Link to static docs from the empty state. -->
                <v-btn
                  size="small"
                  variant="text"
                  color="primary"
                  prepend-icon="mdi-book-open-page-variant-outline"
                  :href="appPath('/docs/')"
                  target="_blank"
                  rel="noopener noreferrer"
                  class="mt-2"
                >
                  {{ $t('mh.layout.docs') }}
                </v-btn>
              </template>
            </div>
          </template>
        </v-data-table-server>
      </template>

      <!-- Phone and portrait tablet (< md): the SAME server rows as the grid,
           as cards — the same search, kind filter, pagination and action menu,
           so a device is never named or offered differently by width. A card
           shows what identifies the device and what needs a person; its access
           policy and its technical details open on demand. (It used to list
           every device, unpaged, each card ~500 px tall with all six policy
           controls open, the machine's name where the grid shows the display
           name, and a separate 7-column tunnel-clients table below.) -->
      <div v-else data-tour="device-grid" class="device-cards">
        <div
          v-if="deviceStore.loading && deviceStore.items.length === 0"
          class="d-flex justify-center pa-8"
        >
          <v-progress-circular indeterminate />
        </div>
        <div
          v-else-if="deviceStore.items.length === 0"
          class="text-center pa-4 pa-md-6 pa-lg-8 text-medium-emphasis"
        >
          <template v-if="gridSearch">
            {{ $t('mh.dev.noMatch', { q: gridSearch }) }}
          </template>
          <template v-else-if="activeFilterCount > 0">
            <p class="mb-2">{{ trOr('mh.dev.noMatchFilters', 'No devices match the active filters.', '没有符合当前筛选条件的设备。') }}</p>
            <v-btn size="small" variant="tonal" color="primary" @click="resetAllFilters">
              {{ trOr('mh.dev.filters.reset', 'Reset', '重置') }}
            </v-btn>
          </template>
          <template v-else-if="gridOwner">
            {{ trOr('mh.dev.noMatchOwner', 'No devices belong to this account.', '该账号下暂无设备。') }}
          </template>
          <template v-else>
            <v-icon size="64" color="grey-lighten-1" class="mb-2">mdi-desktop-classic</v-icon>
            <p class="mb-2">{{ $t('mh.dev.noneYet') }}</p>
            <p class="text-body-2">
              {{ $t('mh.dev.noneHint') }}
            </p>
            <v-btn
              size="small"
              variant="text"
              color="primary"
              prepend-icon="mdi-book-open-page-variant-outline"
              :href="appPath('/docs/')"
              target="_blank"
              rel="noopener noreferrer"
              class="mt-2"
            >
              {{ $t('mh.layout.docs') }}
            </v-btn>
          </template>
        </div>
        <v-row v-else dense>
          <v-col
            v-for="item in visibleGridItems"
            :key="`${item.kind}:${item.id}`"
            cols="12"
            sm="6"
          >
            <v-card
              variant="outlined"
              class="device-card h-100 d-flex flex-column"
              :class="`mh-row--${item.presence}`"
              :data-testid="`device-card-${item.id}`"
            >
              <!-- Who it is: the name a person knows it by, then what the
                   machine calls itself (unless hidden), OS, version, last seen.
                   FR-120 P4 — on a phone the card starts as this one line (the
                   name, the OS, the status, one action) and its head opens the
                   rest: ten open cards were 3.7× the desktop grid. -->
              <div
                class="d-flex ga-2 pa-3"
                :class="xs ? ['align-center', isCardOpen(item) ? 'pb-2' : 'py-1'] : ['align-start', 'pb-2']"
              >
                <component
                  :is="xs ? 'button' : 'div'"
                  :type="xs ? 'button' : undefined"
                  :aria-expanded="xs ? isCardOpen(item) : undefined"
                  :class="xs ? 'stack-toggle device-card__toggle' : 'd-flex align-start ga-2 flex-grow-1 device-card__toggle'"
                  :data-testid="xs ? `device-card-toggle-${item.id}` : undefined"
                  @click="xs && toggleCard(item)"
                >
                  <div class="flex-grow-1 device-card__head">
                    <div class="font-weight-medium text-break">
                      {{ deviceLabel(item) }}
                      <v-btn
                        v-if="!xs && deviceCopyName(item)"
                        :icon="copiedAgentId === `name:${item.id}` ? 'mdi-check' : 'mdi-content-copy'"
                        size="x-small"
                        variant="text"
                        density="compact"
                        :color="copiedAgentId === `name:${item.id}` ? 'success' : undefined"
                        class="ml-1 device-loc-copy"
                        data-testid="device-copy-name-btn"
                        @click.stop="copyAgentId(deviceCopyName(item), `name:${item.id}`)"
                        :aria-label="$t('mh.dev.copyNameFor', { name: deviceCopyName(item) })"
                        :title="copiedAgentId === `name:${item.id}` ? $t('mh.dev.copied') : $t('mh.dev.copyNameTip', { name: deviceCopyName(item) })"
                      />
                      <InviteWindowChip v-if="item.invite" :window="item.invite" class="ml-1" />
                      <v-icon
                        v-if="xs && !isCardOpen(item)"
                        size="x-small"
                        :icon="osIcon(item.os)"
                        class="ml-1"
                        role="img"
                        :aria-label="osName(item.os)"
                      />
                    </div>
                    <DeviceNameSyncStatus
                      v-if="(!xs || isCardOpen(item)) && item.kind === 'agent' && item.name_sync"
                      :sync="item.name_sync"
                    />
                    <div v-if="!xs || isCardOpen(item)" class="text-caption text-medium-emphasis text-break">
                      <span v-if="secondaryDeviceName(item, hideNameWhenDisplay)">{{ item.name }} · </span>
                      <v-icon size="x-small" :icon="osIcon(item.os)" class="mr-1" />{{ osName(item.os) }}
                      <template v-if="item.version">
                        <span class="mx-1">·</span>
                        <span
                          class="device-version-badge mh-mono"
                          :class="{ 'is-outdated': item.is_outdated }"
                          data-testid="device-version-badge"
                        >v{{ formatDisplayVersion(item.version) }}</span>
                      </template>
                      <span :title="fmtDate(item.last_seen_at)"> · {{ fmtRelative(item.last_seen_at) }}</span>
                    </div>
                  </div>
                  <v-icon v-if="xs" size="small" class="flex-shrink-0" aria-hidden="true">
                    {{ isCardOpen(item) ? 'mdi-chevron-up' : 'mdi-chevron-down' }}
                  </v-icon>
                </component>
                <FactChip
                  plain
                  class="mh-presence flex-shrink-0"
                  :class="[`mh-presence--${item.presence}`, { 'mt-1': !xs }]"
                  :explain="rowPresenceTitle(item)"
                >
                  <span class="mh-presence__dot" aria-hidden="true" />{{ rowStatusLabel(item) }}
                </FactChip>
                <!-- The one action of a closed card: Connect for a device (its
                     status chip says why when it is disabled), the menu for a
                     tunnel client. An open card has both, in its actions. -->
                <template v-if="xs && !isCardOpen(item)">
                  <v-btn
                    v-if="item.kind === 'agent'"
                    icon="mdi-remote-desktop"
                    size="small"
                    variant="text"
                    color="primary"
                    class="flex-shrink-0"
                    :disabled="!item.is_online"
                    :to="{ name: 'agent-remote', params: { tenantId: rowTenantId(item), agentId: item.id } }"
                    :aria-label="$t('mh.dev.connectTo', { name: deviceLabel(item) })"
                  />
                  <DeviceActionsMenu
                    v-else
                    :row="item"
                    :agent="agentFor(item)"
                    :client="clientFor(item)"
                    :node="nodeFor(item)"
                    :can-manage-agents="mayManageAgents"
                    :can-power-control="canPowerControl(item)"
                    :network-mounted="caps.has('network')"
                    :update-busy="updateBusy === item.id"
                    :update-blocked="updateBlockedText(agentFor(item))"
                    @action="(a: DeviceAction) => onDeviceAction(item, a)"
                  />
                </template>
              </div>
              <!-- What needs a person, and the device's own labels: the chips
                   the grid shows (docs/ui.md "needs a person"), never a chip
                   that is only a fact. -->
              <div v-if="cardHasChips(item) && (!xs || isCardOpen(item))" class="d-flex flex-wrap ga-1 px-3 pb-2">
                <FactChip
                  v-if="item.is_guest"
                  size="x-small"
                  color="warning"
                  variant="tonal"
                  class="device-guest-badge"
                  prepend-icon="mdi-badge-account-outline"
                  data-testid="device-guest-badge"
                  :explain="$t('mh.dev.guestBadgeTitle')"
                >
                  {{ $t('mh.dev.guestBadge') }}
                </FactChip>
                <FactChip
                  v-if="item.kind === 'agent' && rowTier(item) === 'management'"
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  class="device-manager-badge"
                  prepend-icon="mdi-shield-crown-outline"
                  data-testid="device-manager-badge"
                  data-tier="management"
                  :explain="trOr('mh.mgmtDevices.tierDesc.management', 'Trusted control device that manages your standard and invited/shared devices one-way.', '可单向管理您的普通设备与邀请/分享设备，同时受保护不被反向控制。')"
                >
                  {{ trOr('mh.mgmtDevices.tier.management', 'Management', '管理') }}
                </FactChip>
                <FactChip
                  v-else-if="item.kind === 'agent' && rowTier(item) === 'invited'"
                  size="x-small"
                  color="info"
                  variant="tonal"
                  class="device-tier-badge"
                  prepend-icon="mdi-account-arrow-right-outline"
                  data-testid="device-tier-badge"
                  data-tier="invited"
                  :explain="trOr('mh.mgmtDevices.tierDesc.invited', 'External device joined through a temporary invitation or device share.', '通过临时邀请或设备分享接入的外部设备，无法反向控制您的管理设备。')"
                >
                  {{ trOr('mh.mgmtDevices.tier.invited', 'Invited · Shared', '邀请·分享') }}
                </FactChip>
                <FactChip
                  v-else-if="item.kind === 'agent'"
                  size="x-small"
                  variant="tonal"
                  class="device-tier-badge"
                  data-testid="device-tier-badge"
                  data-tier="standard"
                  :explain="trOr('mh.mgmtDevices.tierDesc.standard', 'Standard personal device managed one-way by your Management Devices.', '您的常规个人设备，由管理设备单向管理，不能反向控制管理设备。')"
                >
                  {{ trOr('mh.mgmtDevices.tier.standard', 'Standard', '普通') }}
                </FactChip>
                <v-chip
                  v-if="showOwnerFilter && item.owner_user_id"
                  size="x-small"
                  variant="tonal"
                  color="primary"
                  prepend-icon="mdi-account-outline"
                  data-testid="card-owner-chip"
                >
                  {{ ownerPrimaryLabel(item) }}
                </v-chip>
                <v-chip
                  v-if="isSharedToSelectedOwner(item)"
                  size="x-small"
                  variant="tonal"
                  color="info"
                  prepend-icon="mdi-share-variant-outline"
                  data-testid="card-shared-badge"
                >
                  {{ trOr('mh.dev.sharedBadge', 'Shared', '已共享') }}
                </v-chip>
                <v-chip
                  v-if="isForeignTenantRow(item) && item.tenant_name"
                  size="x-small"
                  variant="tonal"
                  color="secondary"
                  data-testid="card-tenant-badge"
                >
                  {{ item.tenant_name }}
                </v-chip>
                <v-chip
                  v-if="item.kind === 'tunnel_client'"
                  size="x-small"
                  variant="tonal"
                  color="secondary"
                >
                  {{ $t('mh.dev.kindTunnel') }}
                </v-chip>
                <!-- FR-51 — the vanishing must never be a surprise. -->
                <!-- FR-120 P1 — every chip here opens its meaning on a tap
                     (FactChip), but Device configuration's, whose tap opens
                     the dialog that explains it. -->
                <FactChip
                  v-if="item.ephemeral"
                  size="x-small"
                  color="warning"
                  variant="tonal"
                  prepend-icon="mdi-clock-fast"
                  :explain="$t('mh.dev.ephemeralTitle')"
                >
                  {{ $t('mh.dev.ephemeral') }}
                </FactChip>
                <v-chip
                  v-if="rowZone(item).hasZone"
                  size="x-small"
                  :color="zoneChipColor(rowZone(item))"
                  variant="tonal"
                  :prepend-icon="zoneChipIcon(rowZone(item))"
                  :title="formatZoneTooltip(rowZone(item), $t)"
                  data-testid="device-zone-chip"
                  :data-zone-pinned="rowZone(item).pinned ? 'true' : 'false'"
                  :data-zone-source="rowZone(item).zoneSource || undefined"
                  @click="mayAssignZoneFor(item) && agentFor(item) ? openZoneDialog(item, agentFor(item)!) : undefined"
                >
                  {{ formatZoneChipLabel(rowZone(item), $t) }}
                </v-chip>
                <v-chip
                  v-if="isAdmin && relayEntryFor(item)"
                  size="x-small"
                  color="info"
                  variant="tonal"
                  prepend-icon="mdi-swap-horizontal-circle-outline"
                  :title="$t('mh.dev.relayBadgeTitle')"
                  data-testid="device-relay-chip"
                  @click="agentFor(item) ? openPeerRelayPolicy(agentFor(item)!) : undefined"
                >
                  {{ relayEntryFor(item)!.serving ? $t('mh.dev.relayServingBadge') : $t('mh.dev.relayBadge') }}
                </v-chip>
                <template v-if="agentFor(item)">
                  <!-- FR-103 — only when the device's credential needs someone. -->
                  <FactChip
                    v-if="credentialChip(agentFor(item)!.token_expires_at)"
                    size="x-small"
                    variant="tonal"
                    prepend-icon="mdi-key-alert"
                    :color="credentialChip(agentFor(item)!.token_expires_at)!.color"
                    :explain="credentialChip(agentFor(item)!.token_expires_at)!.tooltip"
                  >
                    {{ credentialChip(agentFor(item)!.token_expires_at)!.text }}
                  </FactChip>
                  <!-- FR-106 — the same chip as the table view's. -->
                  <FactChip
                    v-if="stallChip(agentFor(item)!)"
                    size="x-small"
                    variant="tonal"
                    prepend-icon="mdi-update"
                    :color="stallChip(agentFor(item)!)!.color"
                    :explain="stallChip(agentFor(item)!)!.tooltip"
                    data-testid="agent-update-stall-chip"
                  >
                    {{ stallChip(agentFor(item)!)!.text }}
                  </FactChip>
                  <v-chip
                    v-if="remoteConfigChip(agentFor(item)!)"
                    size="x-small"
                    variant="tonal"
                    :color="remoteConfigChip(agentFor(item)!)!.color"
                    :prepend-icon="remoteConfigChip(agentFor(item)!)!.icon"
                    :title="remoteConfigChip(agentFor(item)!)!.tooltip"
                    @click="openRemoteConfig(agentFor(item)!)"
                  >
                    {{ remoteConfigChip(agentFor(item)!)!.text }}
                  </v-chip>
                  <FactChip
                    v-if="keyRotationChip(agentFor(item)!)"
                    size="x-small"
                    variant="tonal"
                    :color="keyRotationChip(agentFor(item)!)!.color"
                    :prepend-icon="keyRotationChip(agentFor(item)!)!.icon"
                    :explain="keyRotationChip(agentFor(item)!)!.tooltip"
                  >
                    {{ keyRotationChip(agentFor(item)!)!.text }}
                  </FactChip>
                  <!-- FR-27 — only when the companion disagrees with the
                       daemon: the desktop is running code the daemon has
                       moved past. -->
                  <FactChip
                    v-if="companionSkew(item)"
                    size="x-small"
                    color="warning"
                    variant="tonal"
                    :explain="$t('mh.dev.skewTitle', { desktop: companionSkew(item), daemon: formatDisplayVersion(item.version) })"
                  >
                    {{ $t('mh.dev.desktopVersion', { v: companionSkew(item) }) }}
                  </FactChip>
                  <!-- FR-92 P5b — keep busy, only while it is ON: the device's
                       claim, shown as such; off or unknown shows nothing. -->
                  <FactChip
                    v-if="agentFor(item)!.keep_busy?.on"
                    size="x-small"
                    color="info"
                    variant="tonal"
                    prepend-icon="mdi-cursor-default-gesture-outline"
                    :explain="keepBusyBriefTitle(agentFor(item)!.keep_busy)"
                    data-testid="agent-keep-busy-chip"
                  >
                    {{ $t('mh.dev.keepBusy') }} · {{ agentFor(item)!.keep_busy!.phase }}
                  </FactChip>
                  <!-- A device the OS has muzzled looks identical to a healthy
                       one until you connect and get a black screen. -->
                  <FactChip
                    v-for="w in permissionWarnings(agentFor(item)!)"
                    :key="w.label"
                    size="x-small"
                    color="warning"
                    variant="tonal"
                    :explain="w.tooltip"
                  >
                    {{ w.label }}
                  </FactChip>
                </template>
                <v-chip
                  v-for="t in (item.tags ?? []).slice(0, 3)"
                  :key="`tag-${t}`"
                  size="x-small"
                  variant="outlined"
                  prepend-icon="mdi-tag-outline"
                >
                  {{ t }}
                </v-chip>
                <FactChip
                  v-if="(item.tags?.length ?? 0) > 3"
                  size="x-small"
                  variant="outlined"
                  :explain="(item.tags ?? []).slice(3).join(', ')"
                >
                  +{{ (item.tags?.length ?? 0) - 3 }}
                </FactChip>
              </div>
              <!-- On demand: the policy (six controls that used to be open on
                   every card) and the technical facts. Each title says what is
                   inside, so a collapsed card still answers "how is this set?". -->
              <v-expansion-panels
                v-if="!xs || isCardOpen(item)"
                variant="accordion"
                multiple
                flat
                tile
                class="device-card__panels mt-auto"
              >
                <v-expansion-panel v-if="agentFor(item)" value="access">
                  <v-expansion-panel-title>
                    <div class="device-card__panel-title">
                      <span class="text-body-2 font-weight-medium flex-shrink-0">
                        <v-icon size="small" class="mr-1">mdi-shield-account-outline</v-icon>{{ $t('mh.dev.access') }}
                      </span>
                      <span class="text-caption text-medium-emphasis device-card__panel-summary">
                        {{ policySummary(agentFor(item)!.access_policy, isOwnedByMe(agentFor(item)!)).join(' · ') }}
                      </span>
                    </div>
                  </v-expansion-panel-title>
                  <v-expansion-panel-text>
                    <DeviceAccessPolicyFields
                      :agent="agentFor(item)!"
                      :busy="consentBusy === item.id"
                      :owned-by-me="isOwnedByMe(agentFor(item)!)"
                      variant="outlined"
                      @consent="(m: ConsentMode) => onConsentModeChange(agentFor(item)!, m)"
                      @prompt-owner="(v: boolean) => onPromptOwnerChange(agentFor(item)!, v)"
                      @input-mode="(m: 'free' | 'exclusive') => onInputModeChange(agentFor(item)!, m)"
                      @idle-minutes="(m: number) => onIdleMinutesChange(agentFor(item)!, m)"
                      @lock-on-end="(l: LockOnEnd) => onLockOnEndChange(agentFor(item)!, l)"
                      @rc-overlay="(v: boolean) => onRcOverlayChange(agentFor(item)!, v)"
                    />
                  </v-expansion-panel-text>
                </v-expansion-panel>
                <v-expansion-panel value="details">
                  <v-expansion-panel-title>
                    <div class="device-card__panel-title">
                      <span class="text-body-2 font-weight-medium flex-shrink-0">
                        <v-icon size="small" class="mr-1">mdi-information-outline</v-icon>{{ $t('mh.dev.details') }}
                      </span>
                      <span class="text-caption text-medium-emphasis device-card__panel-summary">
                        {{ item.overlay_ip || $t('mh.dev.noOverlay') }}
                      </span>
                    </div>
                  </v-expansion-panel-title>
                  <v-expansion-panel-text>
                    <dl class="device-card__facts text-caption">
                      <template v-if="showOwnerFilter && item.owner_user_id">
                        <dt>{{ trOr('mh.dev.col.owner', 'Account', '所属账号') }}</dt>
                        <dd>
                          {{ ownerPrimaryLabel(item) }}
                          <span v-if="ownerEmailSubtext(item)" class="text-medium-emphasis">
                            ({{ ownerEmailSubtext(item) }})
                          </span>
                          <span v-if="isForeignTenantRow(item) && item.tenant_name" class="text-medium-emphasis">
                            · {{ item.tenant_name }}
                          </span>
                        </dd>
                      </template>
                      <template v-if="rowLocation(item).hasAny">
                        <dt>{{ $t('mh.dev.col.location') }}</dt>
                        <dd>
                          <div class="d-flex align-center flex-wrap ga-1">
                            <span v-if="rowLocation(item).countryCode" class="geo-code-pill">
                              {{ rowLocation(item).countryCode }}
                            </span>
                            <span>{{ rowLocation(item).locationText || '—' }}</span>
                          </div>
                        </dd>
                        <template v-if="rowLocation(item).physicalIp || rowLocation(item).publicIp">
                          <dt>{{ $t('mh.dev.physicalEgress') }}</dt>
                          <dd class="text-mono text-medium-emphasis" data-testid="card-physical-ip">
                            {{ rowLocation(item).physicalIp || '—' }}
                          </dd>
                          <dt>{{ $t('mh.dev.currentEgress') }}</dt>
                          <dd class="text-mono text-medium-emphasis" data-testid="card-current-ip">
                            {{ rowLocation(item).publicIp || '—' }}
                            <v-chip
                              v-if="rowLocation(item).defaultRouteVpn"
                              size="x-small"
                              color="info"
                              variant="tonal"
                              class="ml-1"
                            >
                              {{ $t('mh.dev.vpnDefaultRoute') }}
                            </v-chip>
                          </dd>
                        </template>
                      </template>
                      <template v-if="item.overlay_ip">
                        <dt>{{ $t('mh.dev.col.overlay') }}</dt>
                        <dd class="text-mono">
                          {{ item.overlay_ip }}<br />{{ deriveOverlayV6(item.overlay_ip) }}
                        </dd>
                      </template>
                      <template v-if="item.magic_dns_fqdn || item.magic_dns_name">
                        <dt>MagicDNS</dt>
                        <dd class="text-mono">
                          {{ item.magic_dns_fqdn || item.magic_dns_name }}
                          <v-btn
                            v-if="item.magic_dns_fqdn"
                            :icon="copiedAgentId === item.magic_dns_fqdn ? 'mdi-check' : 'mdi-content-copy'"
                            size="x-small"
                            variant="text"
                            density="comfortable"
                            :aria-label="$t('mh.dev.copyDnsFor', { name: deviceLabel(item) })"
                            @click="copyAgentId(item.magic_dns_fqdn!)"
                          />
                        </dd>
                      </template>
                      <!-- FR-40 — the node's public key, so a rotation is
                           visible as a changed key rather than trusted from a
                           chip. -->
                      <template v-if="item.overlay_public_key">
                        <dt>{{ $t('mh.dev.overlayKey') }}</dt>
                        <dd class="text-mono">
                          {{ item.overlay_public_key.slice(0, 10) }}… · {{ $t('mh.dev.epoch', { n: item.overlay_key_epoch ?? 0 }) }}
                        </dd>
                      </template>
                      <dt>{{ $t('mh.dev.deviceId') }}</dt>
                      <dd class="text-mono">
                        {{ shortId(item.id) }}
                        <v-btn
                          :icon="copiedAgentId === item.id ? 'mdi-check' : 'mdi-content-copy'"
                          size="x-small"
                          variant="text"
                          density="comfortable"
                          :color="copiedAgentId === item.id ? 'success' : undefined"
                          :aria-label="$t('mh.dev.copyIdFor', { name: deviceLabel(item) })"
                          @click="copyAgentId(item.id)"
                        />
                      </dd>
                      <dt>{{ $t('mh.dev.machineId') }}</dt>
                      <dd class="text-mono">{{ shortId(item.machine_id) }}</dd>
                      <!-- FR-100 P1a — the device's own key, as a person reads
                           it, so what a browser pins can be checked here. -->
                      <template v-if="agentFor(item)?.peer_auth_fingerprint">
                        <dt>{{ $t('mh.dev.deviceKey') }}</dt>
                        <dd class="text-mono">{{ agentFor(item)!.peer_auth_fingerprint }}</dd>
                      </template>
                      <template v-if="agentFor(item) && codecChips(agentFor(item)!).length > 0">
                        <dt>{{ $t('mh.dev.col.codecs') }}</dt>
                        <dd class="d-flex flex-wrap ga-1">
                          <FactChip
                            v-for="codec in codecChips(agentFor(item)!)"
                            :key="codec.label"
                            size="x-small"
                            :color="codec.color"
                            variant="tonal"
                            :explain="codec.tooltip"
                          >
                            {{ codec.label }}
                          </FactChip>
                        </dd>
                      </template>
                      <dt>{{ $t('mh.dev.col.lastSeen') }}</dt>
                      <dd>{{ fmtDate(item.last_seen_at) }}</dd>
                    </dl>
                  </v-expansion-panel-text>
                </v-expansion-panel>
              </v-expansion-panels>
              <v-card-actions v-if="!xs || isCardOpen(item)" class="px-3 pt-1 pb-2">
                <v-btn
                  v-if="item.kind === 'agent'"
                  size="small"
                  variant="tonal"
                  color="primary"
                  prepend-icon="mdi-remote-desktop"
                  :disabled="!item.is_online"
                  :to="{ name: 'agent-remote', params: { tenantId: rowTenantId(item), agentId: item.id } }"
                  :aria-label="$t('mh.dev.connectTo', { name: deviceLabel(item) })"
                  class="flex-grow-1"
                >
                  {{ $t('mh.dev.connect') }}
                </v-btn>
                <v-btn
                  v-if="canOpenDeviceVpnPanel(item)"
                  size="small"
                  variant="outlined"
                  prepend-icon="mdi-shield-lock-outline"
                  :to="{ name: 'device-vpn', params: { tenantId: rowTenantId(item), agentId: item.id } }"
                  :aria-label="$t('mh.devMenu.vpnPanelFor', { name: deviceLabel(item) })"
                  :data-testid="`device-card-vpn-btn-${item.id}`"
                >
                  {{ $t('mh.devMenu.vpnPanel') }}
                </v-btn>
                <v-spacer v-else-if="item.kind !== 'agent'" />
                <DeviceActionsMenu
                  :row="item"
                  :agent="agentFor(item)"
                  :client="clientFor(item)"
                  :node="nodeFor(item)"
                  :can-manage-agents="mayManageAgents"
                  :can-toggle-management="canToggleManagement(item)"
                  :can-open-vpn-panel="canOpenDeviceVpnPanel(item)"
                  :can-power-control="canPowerControl(item)"
                  :network-mounted="caps.has('network')"
                  :update-busy="updateBusy === item.id"
                  :update-blocked="updateBlockedText(agentFor(item))"
                  @action="(a: DeviceAction) => onDeviceAction(item, a)"
                />
              </v-card-actions>
            </v-card>
          </v-col>
        </v-row>
        <div
          v-if="deviceStore.totalPages > 1"
          class="d-flex flex-column align-center mt-3"
        >
          <v-pagination
            v-model="gridPage"
            :length="deviceStore.totalPages"
            :total-visible="xs ? 3 : 5"
            density="comfortable"
            size="small"
          />
          <span class="text-caption text-medium-emphasis">{{ pageRangeText }}</span>
        </div>
      </div>
    </v-card-text>
  </v-card>

  <!-- S4 — unified enrollment dialog (token + per-OS install commands
       derived from this origin; template map vitest-locked). -->
  <EnrollmentDialog
    :model-value="enrollDialogOpen"
    kind="agent"
    :token="enrollToken?.enrollment_token ?? null"
    :expires-in="enrollToken?.expires_in ?? null"
    :loading="enrollLoading"
    :error="enrollError"
    :anchor="enrollToken?.anchor === true"
    :gpu-server="enrollToken?.gpu_server === true"
    @update:model-value="(v: boolean) => { if (!v) closeEnrollDialog() }"
    @update:anchor="reissueEnrollToken"
    @update:gpu-server="reissueEnrollTokenGpu"
  />

  <!-- Tunnel-client enrollment (folded from /network/tunnel-clients) -->
  <EnrollmentDialog
    :model-value="tunnelEnrollDialogOpen"
    kind="tunnel"
    :token="tunnelEnrollToken?.enrollment_token ?? null"
    :expires-in="tunnelEnrollToken?.expires_in ?? null"
    :loading="tunnelEnrollLoading"
    :error="tunnelEnrollError"
    @update:model-value="(v: boolean) => { if (!v) closeTunnelEnrollDialog() }"
  />

  <!-- Per-user column visibility + order for the unified grid. -->
  <GridColumnPickerDialog
    v-model="colDialogOpen"
    :entries="colEntries"
    @toggle="colToggle"
    @reorder="colReorder"
    @reset="colReset"
  >
    <template #append>
      <v-divider class="my-1" />
      <v-checkbox-btn
        v-model="hideNameWhenDisplay"
        density="compact"
        class="px-2"
        :label="$t('mh.dev.hideName')"
      />
    </template>
  </GridColumnPickerDialog>

  <!-- Name / display-name / tags (both kinds; rename propagates to MagicDNS). -->
  <DeviceEditDialog
    v-model="editDialogOpen"
    :tenant-id="editTargetTenantId"
    :device="editTarget"
    @saved="onDeviceSaved"
  />

  <!-- Overlay eviction (lifted from MachinesSection; shared by devices and
       tunnel clients — the confirm copy branches on will_rejoin). -->
  <!-- FR-120 P3 — this dialog and the three below with real content (update
       all, delete, routes) are full screen on a phone with their
       own close; a question that names the device wraps, because the name is
       the one thing to read before confirming. -->
  <v-dialog v-model="evictDialogOpen" max-width="540" scrollable :fullscreen="fullscreen">
    <v-card>
      <v-card-title class="d-flex align-center ga-2">
        <span class="text-wrap" style="min-width: 0">
          {{ evictTarget?.will_rejoin
            ? $t('mh.dev.evict.titleRejoin', { name: nodeLabel(evictTarget) })
            : $t('mh.dev.evict.titleRemove', { name: nodeLabel(evictTarget) }) }}
        </span>
        <v-spacer />
        <v-btn icon="mdi-close" size="small" variant="text" :aria-label="$t('common.close')" @click="evictDialogOpen = false" />
      </v-card-title>
      <v-card-text>
        <ul class="text-body-2 mb-3 ps-4">
          <li>
            <i18n-t keypath="mh.dev.evict.leaves" tag="span">
              <template #ip><span class="text-mono">{{ evictTarget?.overlay_ip }}</span></template>
            </i18n-t>
          </li>
          <li>
            <i18n-t keypath="mh.dev.evict.released" tag="span">
              <template #different><strong>{{ $t('mh.dev.different') }}</strong></template>
            </i18n-t>
          </li>
          <li v-if="evictTarget?.will_rejoin">
            <i18n-t keypath="mh.dev.evict.rejoins" tag="span">
              <template #name><strong>{{ nodeLabel(evictTarget) }}</strong></template>
              <template #different><strong>{{ $t('mh.dev.different') }}</strong></template>
            </i18n-t>
          </li>
          <li v-else>
            {{ $t('mh.dev.evict.gone') }}
          </li>
        </ul>
        <v-alert type="warning" variant="tonal" density="compact" class="mb-0">
          <i18n-t keypath="mh.dev.evict.pinned" tag="span">
            <template #cfg><code>overlay_exit_node = "{{ evictTarget?.name }}"</code></template>
          </i18n-t>
        </v-alert>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="evictDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn color="error" variant="flat" :loading="evicting" @click="performEvict">
          {{ evictTarget?.will_rejoin ? $t('mh.dev.evict.doRejoin') : $t('mh.dev.evict.doRemove') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Tunnel-client delete confirmation (folded from TunnelClientsSection) -->
  <v-dialog v-model="tunnelDeleteDialogOpen" max-width="480">
    <v-card>
      <v-card-title>{{ $t('mh.dev.tunnelDelete.title') }}</v-card-title>
      <v-card-text>
        <p class="font-weight-medium mb-2">{{ deviceLabel(tunnelDeleteTarget) }}</p>
        <p class="text-body-2">
          {{ $t('mh.dev.tunnelDelete.body') }}
        </p>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="tunnelDeleteDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn
          color="error"
          variant="flat"
          :loading="tunnelDeleting"
          @click="performTunnelDelete"
        >
          {{ $t('mh.dev.tunnelDelete.do') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Crash reports modal -->
  <AgentCrashesDialog
    v-model="crashesDialogOpen"
    :tenant-id="rowTenantId(crashesTarget)"
    :agent-id="crashesTarget?.id ?? ''"
    :agent-name="deviceLabel(crashesTarget)"
  />

  <!-- Logs viewer modal (centralized agent-log upload, rc.58/rc.59) -->
  <AgentLogsDialog
    v-model="logsDialogOpen"
    :tenant-id="rowTenantId(logsTarget)"
    :agent-id="logsTarget?.id ?? ''"
    :agent-name="deviceLabel(logsTarget)"
  />

  <!-- Fleet RPC — run a command on the device, and edit the policy that
       decides whether anyone may. Both are guarded by `v-if` on the target
       so a null agent can never reach a dialog that assumes one. -->
  <DeviceConsoleDialog
    v-if="consoleTarget"
    v-model="consoleDialogOpen"
    :tenant-id="rowTenantId(consoleTarget)"
    :agent="consoleTarget"
  />
  <ExecPolicyDialog
    v-if="execPolicyTarget"
    v-model="execPolicyDialogOpen"
    :tenant-id="rowTenantId(execPolicyTarget)"
    :agent="execPolicyTarget"
  />
  <SshPolicyDialog
    v-if="sshPolicyTarget"
    v-model="sshPolicyDialogOpen"
    :tenant-id="rowTenantId(sshPolicyTarget)"
    :agent="sshPolicyTarget"
  />
  <SshSessionsDialog
    v-if="sshSessionsTarget"
    v-model="sshSessionsDialogOpen"
    :tenant-id="rowTenantId(sshSessionsTarget)"
    :agent="sshSessionsTarget"
  />
  <!-- Calm right-hand device settings drawer (access policy, 2FA, SSH/exec
       policies, mesh/network controls, remote config, and ownership). -->
  <DeviceSettingsDrawer
    v-if="settingsAgent"
    v-model="settingsDrawerOpen"
    :tenant-id="rowTenantId(settingsAgent ?? settingsRow)"
    :agent="settingsAgent"
    :row="settingsRow"
    :node="settingsNode"
    :zone="settingsZone"
    :relay-entry="settingsRelayEntry"
    :owner-name="settingsOwnerName"
    :network-mounted="caps.has('network')"
    :can-manage-agents="mayManageAgents"
    :can-assign-zone="settingsRow ? mayAssignZoneFor(settingsRow) : mayManageAgents"
    :is-admin="isAdmin"
    :consent-busy="consentBusy === settingsAgent.id"
    :owned-by-me="isOwnedByMe(settingsAgent)"
    :rotate-key-busy="rotateKeyBusy === settingsAgent.id"
    @consent="(m: ConsentMode) => settingsAgent && onConsentModeChange(settingsAgent, m)"
    @prompt-owner="(v: boolean) => settingsAgent && onPromptOwnerChange(settingsAgent, v)"
    @input-mode="(m: 'free' | 'exclusive') => settingsAgent && onInputModeChange(settingsAgent, m)"
    @idle-minutes="(m: number) => settingsAgent && onIdleMinutesChange(settingsAgent, m)"
    @lock-on-end="(l: LockOnEnd) => settingsAgent && onLockOnEndChange(settingsAgent, l)"
    @rc-overlay="(v: boolean) => settingsAgent && onRcOverlayChange(settingsAgent, v)"
    @two-factor="settingsAgent && openTwoFactor(settingsAgent)"
    @ssh-policy="settingsAgent && openSshPolicy(settingsAgent)"
    @exec-policy="settingsAgent && openExecPolicy(settingsAgent)"
    @zone-assignment="settingsAgent && mayManageAgents && openZoneDialog(settingsRow, settingsAgent)"
    @peer-relay-policy="settingsAgent && isAdmin && openPeerRelayPolicy(settingsAgent)"
    @routes="settingsAgent && openRoutes(settingsAgent)"
    @rotate-key="settingsAgent && openRotateKey(settingsAgent)"
    @evict="settingsNode && confirmEvict(settingsNode, rowTenantId(settingsAgent ?? settingsRow))"
    @remote-config="settingsAgent && openRemoteConfig(settingsAgent)"
    @reassign="settingsAgent && mayManageAgents && openReassign(settingsAgent)"
  />

  <!-- FR-129 — the device answers each step; the dialog writes its state into
       the agent row itself, so the drawer and the viewers read it at once. -->
  <TwoFactorDialog
    v-if="twoFactorTarget"
    v-model="twoFactorDialogOpen"
    :tenant-id="rowTenantId(twoFactorTarget)"
    :agent="twoFactorTarget"
  />
  <RemoteConfigDialog
    v-if="remoteConfigTarget"
    v-model="remoteConfigDialogOpen"
    :tenant-id="rowTenantId(remoteConfigTarget)"
    :agent="remoteConfigTarget"
    @saved="agentStore.fetchAgents(tenantId); fetchGrid()"
  />
  <DeviceZoneDialog
    v-if="zoneDialogTarget"
    v-model="zoneDialogOpen"
    :tenant-id="rowTenantId(zoneDialogTarget ?? zoneDialogRow)"
    :agent="zoneDialogTarget"
    :row="zoneDialogRow"
  />
  <PeerRelayPolicyDialog
    v-if="isAdmin && peerRelayTarget"
    v-model="peerRelayDialogOpen"
    :tenant-id="rowTenantId(peerRelayTarget)"
    :agent="peerRelayTarget"
  />

  <!-- FR-40 — rotate-overlay-key confirmation -->
  <v-dialog v-model="rotateKeyDialogOpen" max-width="520">
    <v-card>
      <!-- FR-120 P3 — the question names the device: it wraps, never clips. -->
      <v-card-title class="text-wrap">{{ $t('mh.dev.rotate.title', { name: deviceLabel(rotateKeyTarget) }) }}</v-card-title>
      <v-card-text>
        <i18n-t keypath="mh.dev.rotate.body" tag="span">
          <template #onDevice><strong>{{ $t('mh.dev.rotate.onDevice') }}</strong></template>
        </i18n-t>
        <br /><br />
        {{ $t('mh.dev.rotate.disruptive') }}
        <template v-if="rotateKeyTarget && !rotateKeyTarget.is_online">
          <br /><br />
          {{ $t('mh.dev.rotate.offline') }}
        </template>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="rotateKeyDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn
          color="warning"
          variant="flat"
          :loading="rotateKeyBusy !== null"
          @click="doRotateKey"
        >
          {{ $t('mh.dev.rotate.do') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- S1a — Update-all confirmation -->
  <v-dialog v-model="updateAllDialogOpen" max-width="480" scrollable :fullscreen="fullscreen">
    <v-card>
      <v-card-title class="d-flex align-center ga-2">
        <span class="text-wrap" style="min-width: 0">{{ $t('mh.dev.upd.title') }}</span>
        <v-spacer />
        <v-btn icon="mdi-close" size="small" variant="text" :aria-label="$t('common.close')" @click="updateAllDialogOpen = false" />
      </v-card-title>
      <v-card-text>
        {{ $t('mh.dev.upd.body', { total: agentStore.agents.length, online: agentStore.agents.filter((a) => a.is_online).length }) }}
        <div v-if="wontUpdateHere.length > 0" class="mt-3">
          {{ $t('mh.dev.upd.wont', { n: wontUpdateHere.length }) }}
          <ul class="ml-4">
            <li v-for="x in wontUpdateHere" :key="x.a.id">
              <strong>{{ deviceLabel(x.a) }}</strong> — {{ refusalShort(x.code) }}
            </li>
          </ul>
        </div>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="updateAllDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn color="primary" variant="flat" @click="doUpdateAll" :loading="updatingAll">
          {{ $t('mh.dev.updateAll') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Delete confirmation -->
  <v-dialog v-model="deleteDialogOpen" max-width="540" scrollable :fullscreen="fullscreen">
    <v-card>
      <v-card-title class="d-flex align-center ga-2">
        <span class="text-wrap" style="min-width: 0">{{ $t('mh.dev.del.title') }}</span>
        <v-spacer />
        <v-btn icon="mdi-close" size="small" variant="text" :aria-label="$t('common.close')" @click="deleteDialogOpen = false" />
      </v-card-title>
      <v-card-text>
        <p class="font-weight-medium mb-3">{{ deviceLabel(deleteTarget) }}</p>
        <ul class="text-body-2 mb-3 ps-4">
          <li>
            {{ $t('mh.dev.del.evicted') }}
          </li>
          <li>
            <i18n-t keypath="mh.dev.evict.released" tag="span">
              <template #different><strong>{{ $t('mh.dev.different') }}</strong></template>
            </i18n-t>
          </li>
          <li>
            <i18n-t keypath="mh.dev.del.stays" tag="span">
              <template #fresh><strong>{{ $t('mh.dev.del.fresh') }}</strong></template>
            </i18n-t>
          </li>
        </ul>
        <v-alert type="warning" variant="tonal" density="compact" class="mb-0">
          <i18n-t keypath="mh.dev.del.pinned" tag="span">
            <template #cfg><code>overlay_exit_node = "{{ deleteTarget?.name }}"</code></template>
          </i18n-t>
        </v-alert>
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="deleteDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn color="error" variant="flat" @click="performDelete" :loading="deleting">
          {{ $t('mh.dev.del.do') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Reassign device owner (MANAGE_AGENTS) -->
  <v-dialog v-model="reassignDialogOpen" max-width="440">
    <v-card>
      <v-card-title>{{ $t('mh.dev.owner.title') }}</v-card-title>
      <v-card-text>
        <p class="text-body-2 mb-3">
          <i18n-t keypath="mh.dev.owner.body" tag="span">
            <template #name><strong>{{ deviceLabel(reassignTarget) }}</strong></template>
          </i18n-t>
        </p>
        <v-select
          v-model="reassignOwnerId"
          :items="memberSelectItems"
          :label="$t('mh.dev.owner.new')"
          density="compact"
          variant="outlined"
          hide-details
        />
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="reassignDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn
          color="primary"
          variant="flat"
          :loading="reassignBusy"
          :disabled="!reassignOwnerId || reassignOwnerId === reassignTarget?.owner_user_id"
          @click="confirmReassign"
        >
          {{ $t('mh.dev.owner.do') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Subnet routes (mesh subnet-router, Phase 2 — MANAGE_AGENTS) -->
  <v-dialog v-model="routesDialogOpen" max-width="560" scrollable :fullscreen="fullscreen">
    <v-card>
      <v-card-title class="d-flex align-center ga-2">
        <span class="text-wrap" style="min-width: 0">{{ $t('mh.dev.routes.title') }}</span>
        <v-spacer />
        <v-btn icon="mdi-close" size="small" variant="text" :aria-label="$t('common.close')" @click="routesDialogOpen = false" />
      </v-card-title>
      <v-card-text>
        <p class="text-body-2 mb-3">
          <i18n-t keypath="mh.dev.routes.body" tag="span">
            <template #name><strong>{{ deviceLabel(routesTarget) }}</strong></template>
            <template #cmd><code>mh socks5</code></template>
            <template #acl><strong>{{ $t('mh.tp.title') }}</strong></template>
          </i18n-t>
        </p>

        <div v-if="routesDraft.length" class="d-flex flex-wrap ga-2 mb-3">
          <v-chip
            v-for="cidr in routesDraft"
            :key="cidr"
            closable
            size="small"
            variant="tonal"
            color="primary"
            prepend-icon="mdi-ip-network-outline"
            @click:close="removeRoute(cidr)"
          >
            {{ cidr }}
          </v-chip>
        </div>
        <p v-else class="text-body-2 text-medium-emphasis mb-3">
          {{ $t('mh.dev.routes.none') }}
        </p>

        <div v-if="advertisedSuggestions.length" class="mb-3">
          <p class="text-caption text-medium-emphasis mb-1">
            {{ $t('mh.dev.routes.advertised') }}
          </p>
          <div class="d-flex flex-wrap ga-2">
            <v-chip
              v-for="cidr in advertisedSuggestions"
              :key="cidr"
              size="small"
              variant="outlined"
              color="primary"
              prepend-icon="mdi-lan-pending"
              append-icon="mdi-plus"
              @click="approveAdvertised(cidr)"
              :aria-label="$t('mh.dev.routes.approve', { cidr })"
            >
              {{ cidr }}
            </v-chip>
          </div>
        </div>

        <v-text-field
          v-model="routeInput"
          :label="$t('mh.dev.routes.add')"
          placeholder="10.66.24.0/24"
          density="compact"
          variant="outlined"
          :error-messages="routeInputError ? [routeInputError] : []"
          append-inner-icon="mdi-plus"
          :hint="$t('mh.dev.routes.hint')"
          persistent-hint
          @click:append-inner="addRoute"
          @keyup.enter="addRoute"
        />
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="routesDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn color="primary" variant="flat" :loading="routesBusy" @click="saveRoutes">
          {{ $t('common.save') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Admin Batch Edit Tags dialog -->
  <v-dialog v-model="batchTagsDialogOpen" max-width="460" :fullscreen="fullscreen">
    <v-card data-testid="batch-tags-dialog">
      <v-card-title class="d-flex align-center">
        <span>{{ trOr('mh.dev.batch.tagsTitle', 'Batch Edit Tags ({n} devices)', '批量编辑标签（{n} 台设备）', { n: selectedRows.length }) }}</span>
        <v-spacer />
        <v-btn icon="mdi-close" size="small" variant="text" :aria-label="$t('common.close')" @click="batchTagsDialogOpen = false" />
      </v-card-title>
      <v-card-text class="d-flex flex-column ga-3">
        <v-combobox
          v-model="batchTagsToAdd"
          :items="tagFilterSuggestions"
          multiple
          chips
          closable-chips
          density="compact"
          variant="outlined"
          :label="trOr('mh.dev.batch.tagsAddLabel', 'Add tags', '添加标签')"
          :hint="trOr('mh.dev.batch.tagsAddHint', 'Press Enter to add tags to every selected device', '按回车添加要追加到所选设备的标签')"
          persistent-hint
          data-testid="batch-tags-add-input"
        />
        <v-combobox
          v-model="batchTagsToRemove"
          :items="selectedExistingTags"
          multiple
          chips
          closable-chips
          density="compact"
          variant="outlined"
          :label="trOr('mh.dev.batch.tagsRemoveLabel', 'Remove tags', '移除标签')"
          :hint="trOr('mh.dev.batch.tagsRemoveHint', 'Select tags to remove from selected devices', '选择要从所选设备移除的标签')"
          persistent-hint
          data-testid="batch-tags-remove-input"
        />
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="batchTagsDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn
          color="primary"
          variant="flat"
          :loading="batchBusy === 'tags'"
          :disabled="batchTagsToAdd.length === 0 && batchTagsToRemove.length === 0"
          data-testid="batch-tags-apply-btn"
          @click="applyBatchTags"
        >
          {{ trOr('mh.dev.batch.tagsApply', 'Apply Tags', '应用标签') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- Admin Batch Revoke Invites confirmation dialog -->
  <v-dialog v-model="batchRevokeDialogOpen" max-width="440">
    <v-card data-testid="batch-revoke-dialog">
      <v-card-title>{{ trOr('mh.dev.batch.revokeTitle', 'Revoke Selected Invites', '撤销选中邀请') }}</v-card-title>
      <v-card-text>
        {{ trOr('mh.dev.batch.revokeConfirm', 'Revoke active invitations for {n} invited devices? They will immediately lose access to this organization.', '确定撤销 {n} 台受邀设备的有效邀请吗？撤销后将立即移除其访问权限。', { n: selectedInvitedRows.length }) }}
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" @click="batchRevokeDialogOpen = false">{{ $t('common.cancel') }}</v-btn>
        <v-btn
          color="error"
          variant="flat"
          :loading="batchBusy === 'revoke'"
          data-testid="batch-revoke-confirm-btn"
          @click="confirmBatchRevokeInvites"
        >
          {{ trOr('mh.dev.batch.revokeConfirmBtn', 'Revoke Invites', '确认撤销') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>

  <!-- M16 Safe Power Action confirmation dialog (Owner or Super-Admin only) -->
  <v-dialog v-model="powerConfirmDialogOpen" max-width="440">
    <v-card v-if="powerConfirmTarget" data-testid="device-power-confirm-dialog">
      <v-card-title>{{ tr('mh.power.confirmTitle') }}</v-card-title>
      <v-card-text>
        {{
          tr('mh.power.confirmBody', {
            action: tr(`mh.power.${powerConfirmTarget.action}`),
            name: deviceLabel(powerConfirmTarget.row),
          })
        }}
      </v-card-text>
      <v-card-actions>
        <v-spacer />
        <v-btn variant="text" :disabled="powerBusy" @click="powerConfirmDialogOpen = false">
          {{ $t('common.cancel') }}
        </v-btn>
        <v-btn
          :color="powerConfirmTarget.action === 'reboot' ? 'error' : 'warning'"
          variant="flat"
          :loading="powerBusy"
          data-testid="device-power-confirm-btn"
          @click="executePowerAction"
        >
          {{ tr('mh.power.confirmBtn') }}
        </v-btn>
      </v-card-actions>
    </v-card>
  </v-dialog>
</template>

<script setup lang="ts">
import { ref, computed, nextTick, onMounted, onUnmounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'
import { useSnackbar } from '@/composables/useSnackbar'
import { useViewActive } from '@/composables/useKeepAliveState'
import { useDelayedBusy } from '@/composables/useAsyncResource'
import { useDisplay } from 'vuetify'
import {
  useAgentStore,
  type Agent,
  type ConsentMode,
  type EnrollmentToken,
  type LockOnEnd,
} from '@/stores/agents'
import { codecChips, permissionWarnings } from './agentCodecChips'
import { keepBusyBriefTitle } from '@/composables/keepBusy'
import { appPath } from '@/utils/deployment'
import { formatDisplayVersion } from '@/utils/format'
import { credentialChip } from '@/utils/credentialExpiry'
import { updateStallChip } from '@/utils/updateStall'
import { refusalShort, updateRefusal } from '@/utils/updateRefusal'
import AgentCrashesDialog from './AgentCrashesDialog.vue'
import AgentLogsDialog from './AgentLogsDialog.vue'
import DeviceConsoleDialog from './DeviceConsoleDialog.vue'
import ExecPolicyDialog from './ExecPolicyDialog.vue'
import SshPolicyDialog from './SshPolicyDialog.vue'
import SshSessionsDialog from './SshSessionsDialog.vue'
import TwoFactorDialog from './TwoFactorDialog.vue'
import { useCapabilitiesStore } from '@/stores/capabilities'
import RemoteConfigDialog from './RemoteConfigDialog.vue'
import DeviceZoneDialog from './DeviceZoneDialog.vue'
import PeerRelayPolicyDialog from './PeerRelayPolicyDialog.vue'
import EnrollmentDialog from '@/components/enroll/EnrollmentDialog.vue'
import {
  useOverlayRoutesStore,
  deriveOverlayV6,
  type OverlayNode,
} from '@/stores/overlayRoutes'
import {
  useTunnelClientStore,
  type TunnelClient,
  type TunnelEnrollmentToken,
} from '@/stores/tunnelClients'
import {
  useDeviceStore,
  type DeviceAccessFilter,
  type DeviceOsFilter,
  type DeviceOwnerFacet,
  type DevicePresenceFilter,
  type DeviceRoleFilter,
  type DeviceRow,
  type DeviceVersionStateFilter,
} from '@/stores/devices'
import { api } from '@/api/client'
import { getPlatformAdapter, type DevicePowerAction } from '@/platform'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { usePeerRelaysStore, type RelayDeviceView } from '@/stores/peerRelays'
import { useNetworkZonesStore } from '@/stores/networkZones'
import {
  formatDeviceLocation,
  formatDeviceZone,
  formatZoneChipLabel,
  formatZoneTooltip,
  zoneChipColor,
  zoneChipIcon,
} from '@/utils/deviceLocation'
import { canManageAgents, canManageRelays } from '@/utils/permissions'
import { useGridColumns } from '@/composables/useGridColumns'
import { useResponsiveDialog } from '@/composables/useResponsiveDialog'
import { useOpenRows } from '@/composables/useOpenRows'
import {
  deviceLabel,
  secondaryDeviceName,
  useHideDeviceName,
} from '@/composables/useHideDeviceName'
import GridColumnPickerDialog from '@/components/common/GridColumnPickerDialog.vue'
import DeviceEditDialog, { type EditableDevice } from '@/components/admin/DeviceEditDialog.vue'
import DeviceNameSyncStatus from '@/components/admin/DeviceNameSyncStatus.vue'
import { sameNameSyncSnapshot, type NameSync } from '@/utils/nameSync'
import { usePolling } from '@/composables/usePolling'
import { pairing } from '@/composables/useBrowserPairing'
import DeviceActionsMenu, { type DeviceAction } from './DeviceActionsMenu.vue'
import DeviceSettingsDrawer from './DeviceSettingsDrawer.vue'
import DeviceAccessPolicyFields from './DeviceAccessPolicyFields.vue'
import { policySummary } from './devicePolicy'
import { twoFactorOn } from '@/utils/twoFactor'
import FactChip from '@/components/common/FactChip.vue'
import InviteWindowChip from '@/components/admin/InviteWindowChip.vue'
import {
  bumpManagementReadEpoch,
  getManagementDevices,
  putManagementDevices,
  resolveDeviceTier,
  runSerializedManagementMutation,
  type DeviceTier,
} from '@/api/managementDevices'
import { localizeApiError } from '@/utils/localizedApiError'

const props = defineProps<{ tenantId: string }>()

const agentStore = useAgentStore()
const overlayStore = useOverlayRoutesStore()
const tunnelClientStore = useTunnelClientStore()
const deviceStore = useDeviceStore()
// FR-69 P9 — the overlay-key rotation, the SSH policy and the peer-relay
// policy are the network module's routes; a `remote` profile has no network
// module, and a menu item that leads to a 404 is worse than none.
const caps = useCapabilitiesStore()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const peerRelayStore = usePeerRelaysStore()
const networkZonesStore = useNetworkZonesStore()
// Default `/tenant/:tid/devices` is ALWAYS own-only (`scope=own`), even when
// signed into a superadmin account — cross-account & Guest browsing lives in
// the dedicated Superadmin console (`/tenant/:tid/superadmin`).
const isPlatformAdmin = computed(() => false)
const isPlatformAdminActive = computed(() => false)
const guestFilterConfirmedDisallowed = computed(() => true)
const mayManageAgents = computed(() =>
  auth.isSuperAdminWorkspace || canManageAgents(tenantStore.myPermissions, tenantStore.isOwner),
)
const isAdmin = computed(() =>
  auth.isSuperAdminWorkspace || canManageRelays(tenantStore.myPermissions, tenantStore.isOwner),
)
function currentAccountIdentity(): string | null {
  const uid = auth.user?.id?.trim()
  return uid || null
}

function isVerifiedOwnedRow(row: DeviceRow): boolean {
  if (row.is_guest) return false
  const uid = currentAccountIdentity()
  if (!uid) return false
  if (row.tenant_id && row.tenant_id !== props.tenantId) return false
  const ownerId = row.owner_user_id?.trim() ?? ''
  return Boolean(ownerId && ownerId === uid)
}

const pinnedManagementDeviceIds = ref<Set<string>>(new Set())
let managementMutationSeq = 0

function rowTier(row: DeviceRow): DeviceTier {
  return resolveDeviceTier(row)
}
function isPinnedManagementRow(row: DeviceRow): boolean {
  return Boolean(row.is_pinned || pinnedManagementDeviceIds.value.has(row.id))
}
function canToggleManagement(row: DeviceRow): boolean {
  if (row.kind !== 'agent') return false
  if (row.is_guest || row.ephemeral || rowTier(row) === 'invited') return false
  if (!isVerifiedOwnedRow(row)) return false
  if (isPinnedManagementRow(row)) return false
  return Boolean(tenantStore.isOwner || mayManageAgents.value)
}
async function toggleManagementDevice(row: DeviceRow) {
  if (!canToggleManagement(row)) return
  // Capture tenant & active account identity BEFORE GET so tenant/account switches
  // during any await abort cleanly and never submit Tenant A's IDs to Tenant B.
  const targetTenantId = props.tenantId
  const startAccount = currentAccountIdentity()
  if (!targetTenantId || !startAccount) return
  if (row.tenant_id && row.tenant_id !== targetTenantId) return

  const isSameContext = () =>
    !agentsSectionDisposed &&
    props.tenantId === targetTenantId &&
    currentAccountIdentity() === startAccount

  return runSerializedManagementMutation(targetTenantId, async () => {
    if (!isSameContext()) return
    try {
      const snap = await getManagementDevices(targetTenantId)
      if (!isSameContext()) return

      const pinnedSet = new Set(snap.pinned_device_ids ?? [])
      for (const item of snap.devices ?? []) {
        if (item.is_pinned) pinnedSet.add(item.id)
      }
      pinnedManagementDeviceIds.value = pinnedSet

      const nextIds = new Set(snap.management_device_ids)
      for (const pinnedId of pinnedSet) {
        nextIds.add(pinnedId)
      }
      const currentlyEnabled = nextIds.has(row.id)
      // Never attempt to remove a pinned management device.
      if (currentlyEnabled && pinnedSet.has(row.id)) {
        snackbar.showError(
          trOr('mh.mgmtDevices.pinnedReadOnlyHint', 'Pinned by server policy', '已由服务端固定为管理设备'),
        )
        return
      }
      if (currentlyEnabled) nextIds.delete(row.id)
      else nextIds.add(row.id)

      // Validate captured tenant + account identity immediately before PUT and
      // invalidate any earlier in-flight reads across ALL views/stores.
      if (!isSameContext()) return
      const mutSeq = ++managementMutationSeq
      bumpManagementReadEpoch()
      deviceStore.invalidateInFlightFetches()

      const updated = await putManagementDevices(targetTenantId, Array.from(nextIds))
      bumpManagementReadEpoch()
      deviceStore.invalidateInFlightFetches()
      if (!isSameContext()) return

      const updatedPinned = new Set(updated.pinned_device_ids ?? [])
      for (const item of updated.devices ?? []) {
        if (item.is_pinned) updatedPinned.add(item.id)
      }
      pinnedManagementDeviceIds.value = updatedPinned

      const confirmedMgmt = updated.management_device_ids.includes(row.id)
      const updatedItem = updated.devices?.find((d) => d.id === row.id)
      const confirmedTier: DeviceTier = updatedItem
        ? resolveDeviceTier(updatedItem)
        : confirmedMgmt
          ? 'management'
          : row.invite
            ? 'invited'
            : 'standard'
      deviceStore.patchRow({
        id: row.id,
        is_management_device: confirmedMgmt,
        is_pinned: updatedPinned.has(row.id),
        device_tier: confirmedTier,
      })
      if (deviceStore.facets && typeof deviceStore.facets.management_devices === 'number') {
        deviceStore.facets.management_devices = updated.management_device_ids.length
      }
      const cached = agentFor(row)
      if (cached) {
        cached.is_management_device = confirmedMgmt
        cached.device_tier = confirmedTier
      }
      snackbar.showSuccess(
        confirmedMgmt
          ? trOr('mh.mgmtDevices.enabledNotice', '{name} is now a Management Device.', '已将 {name} 设为管理设备。', { name: deviceLabel(row) })
          : trOr('mh.mgmtDevices.disabledNotice', '{name} is no longer a Management Device.', '已取消 {name} 的管理设备设置。', { name: deviceLabel(row) }),
      )
      if (mutSeq === managementMutationSeq) {
        gridResyncWantedVersion += 1
        void fetchGrid()
      }
    } catch (e) {
      if (!isSameContext()) return
      snackbar.showError(
        localizeApiError(e, (k, p) => (p ? tr(k, p) : tr(k)), 'mh.mgmtDevices.saveFailed'),
      )
    }
  })
}
function canOpenDeviceVpnPanel(row: DeviceRow): boolean {
  if (row.kind !== 'agent' || !caps.has('network')) {
    return false
  }
  if (row.is_guest || row.ephemeral) {
    return false
  }
  return isVerifiedOwnedRow(row)
}
function canPowerControl(row: DeviceRow): boolean {
  if (row.kind !== 'agent') return false
  if (row.is_guest || row.ephemeral) return false
  return isVerifiedOwnedRow(row)
}
function rowTenantId(target?: { tenant_id?: string | null } | null): string {
  return target?.tenant_id || props.tenantId
}
// Declared before the grid state below — gridKind's initializer reads
// route.query.
const route = useRoute()
const router = useRouter()
// `tr`, not `t`: the template already uses `t` for a tag.
const { t: tr, te, locale } = useI18n()
function trOr(
  key: string,
  enFallback: string,
  zhFallback: string,
  params?: Record<string, unknown>,
): string {
  if (te(key)) return params ? tr(key, params) : tr(key)
  const raw = String(locale.value).toLowerCase().startsWith('zh') ? zhFallback : enFallback
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => String(params[k] ?? ''))
}
const snackbar = useSnackbar()

// ── Unified server-driven grid state ─────────────────────────────
const gridSearch = ref('')
const gridPage = ref(1)
// Default 50 so multi-region fleets (20+ devices) display on a single page;
// the footer still offers 10/25/50/100.
const gridPerPage = ref(50)
const gridSort = ref<string | undefined>(undefined)
const gridDir = ref<'asc' | 'desc' | undefined>(undefined)
/** Kind radio: devices-only by default — 'both' widens to tunnel clients.
 *  Mirrored to/from the `?type=` querystring (device | tunnel | both) so the
 *  dashboard's Tunnels tile can land here pre-filtered and the URL stays
 *  shareable. */
const gridKind = ref<'agent' | 'tunnel_client' | 'both'>(kindFromQuery(route.query.type))
/** Owner account filter (platform-admin cross-account view + multi-owner fleets).
 *  Mirrored to/from `?owner=` (and Super-Admin `?user_id=`) so the filtered view is shareable. */
const initialGuestScope =
  route.query.account_scope === 'guest_only' || route.query.user_id === '__guest__'
const gridOwner = ref<string | null>(
  initialGuestScope ? null : ownerFromQuery(route.query.owner ?? route.query.user_id),
)
/** Two-tier multi-dimensional filters — all mirrored bidirectionally with URL query params. */
const gridPresence = ref<DevicePresenceFilter | null>(presenceFromQuery(route.query.presence))
const gridAccess = ref<DeviceAccessFilter | null>(
  initialGuestScope ? 'guest' : accessFromQuery(route.query.access),
)
const focusedAgentId = ref<string | null>(strFromQuery(route.query.agent_id))
const powerConfirmDialogOpen = ref(false)
const powerConfirmTarget = ref<{ row: DeviceRow; action: DevicePowerAction } | null>(null)
const powerBusy = ref(false)
const gridOs = ref<DeviceOsFilter | null>(osFromQuery(route.query.os))
const gridRole = ref<DeviceRoleFilter | null>(roleFromQuery(route.query.role))
const gridVersionState = ref<DeviceVersionStateFilter | null>(versionStateFromQuery(route.query.version_state))
const gridCountry = ref<string | null>(strFromQuery(route.query.country)?.toUpperCase() ?? null)
const gridZone = ref<string | null>(strFromQuery(route.query.zone))
const gridTag = ref<string | null>(strFromQuery(route.query.tag))
const gridScope = ref<'own' | 'tenant'>(scopeFromQuery(route.query.scope))
const moreFiltersOpen = ref(false)
const colDialogOpen = ref(false)

/** Admin multi-select batch action state. */
const selectedDeviceIds = ref<string[]>([])
const batchBusy = ref<null | 'update' | 'tags' | 'revoke'>(null)
const batchTagsDialogOpen = ref(false)
const batchTagsToAdd = ref<string[]>([])
const batchTagsToRemove = ref<string[]>([])
const batchRevokeDialogOpen = ref(false)

function strFromQuery(v: unknown): string | null {
  return typeof v === 'string' && v.trim() ? v.trim() : null
}
function kindFromQuery(v: unknown): 'agent' | 'tunnel_client' | 'both' {
  return v === 'tunnel' ? 'tunnel_client' : v === 'both' ? 'both' : 'agent'
}
function ownerFromQuery(v: unknown): string | null {
  return strFromQuery(v)
}
function presenceFromQuery(v: unknown): DevicePresenceFilter | null {
  const s = strFromQuery(v)?.toLowerCase()
  return s === 'online' || s === 'stale' || s === 'offline' || s === 'unhealthy' ? s : null
}
function accessFromQuery(v: unknown): DeviceAccessFilter | null {
  const s = strFromQuery(v)?.toLowerCase()
  return s === 'owned' || s === 'guest' || s === 'invited' || s === 'ephemeral' ? s : null
}
function osFromQuery(v: unknown): DeviceOsFilter | null {
  const s = strFromQuery(v)?.toLowerCase()
  return s === 'linux' || s === 'windows' || s === 'macos' || s === 'android' || s === 'ios' ? s : null
}
function roleFromQuery(v: unknown): DeviceRoleFilter | null {
  const s = strFromQuery(v)?.toLowerCase()
  return s === 'vpn_exit' ||
    s === 'vpn_entry' ||
    s === 'vpn' ||
    s === 'relay' ||
    s === 'gpu' ||
    s === 'overlay' ||
    s === 'no_overlay' ||
    s === 'management'
    ? s
    : null
}
function versionStateFromQuery(v: unknown): DeviceVersionStateFilter | null {
  const s = strFromQuery(v)?.toLowerCase()
  return s === 'outdated' || s === 'current' ? s : null
}
function scopeFromQuery(v: unknown): 'own' | 'tenant' {
  return strFromQuery(v)?.toLowerCase() === 'tenant' ? 'tenant' : 'own'
}

const gridTagDraft = computed<string | null>({
  get: () => gridTag.value,
  set: (val) => {
    gridTag.value = typeof val === 'string' && val.trim() ? val.trim() : null
  },
})

const isAllQuickChipActive = computed(
  () =>
    !gridPresence.value &&
    !gridAccess.value &&
    !gridRole.value &&
    !gridVersionState.value,
)

const activeFilterCount = computed(() => {
  let n = 0
  if (gridPresence.value) n += 1
  if (gridAccess.value) n += 1
  if (gridOs.value) n += 1
  if (gridRole.value) n += 1
  if (gridVersionState.value) n += 1
  if (gridCountry.value) n += 1
  if (gridZone.value) n += 1
  if (gridTag.value) n += 1
  if (gridOwner.value) n += 1
  if (isPlatformAdminActive.value && gridScope.value === 'tenant') n += 1
  return n
})

function togglePresenceChip(val: DevicePresenceFilter) {
  gridPresence.value = gridPresence.value === val ? null : val
}
function toggleAccessChip(val: DeviceAccessFilter) {
  const next = gridAccess.value === val ? null : val
  gridAccess.value = next
  if (next === 'guest' && gridOwner.value) {
    gridOwner.value = null
  }
}
function toggleRoleChip(val: DeviceRoleFilter) {
  gridRole.value = gridRole.value === val ? null : val
}
function toggleVersionStateChip(val: DeviceVersionStateFilter) {
  gridVersionState.value = gridVersionState.value === val ? null : val
}
function clearQuickFacets() {
  gridPresence.value = null
  gridAccess.value = null
  gridRole.value = null
  gridVersionState.value = null
}
function resetAllFilters() {
  gridPresence.value = null
  gridAccess.value = null
  gridOs.value = null
  gridRole.value = null
  gridVersionState.value = null
  gridCountry.value = null
  gridZone.value = null
  gridTag.value = null
  gridOwner.value = null
  gridScope.value = 'own'
}

const guestFacetCount = computed<number | null>(() => {
  const f = deviceStore.facets
  if (!f) return null
  if (typeof f.guest === 'number') return f.guest
  if (Array.isArray(f.access)) {
    const bucket = f.access.find((b) => b.value.toLowerCase() === 'guest')
    return bucket ? bucket.count : 0
  }
  return null
})

const managementFacetCount = computed<number | null>(() => {
  const f = deviceStore.facets
  if (!f) return null
  if (typeof f.management_devices === 'number') return f.management_devices
  return null
})

const showManagementQuickChip = computed(
  () =>
    mayManageAgents.value ||
    (managementFacetCount.value ?? 0) > 0 ||
    gridRole.value === 'management',
)

const presenceOptions = computed(() => [
  { title: trOr('mh.dev.filters.online', 'Online', '在线'), value: 'online' },
  { title: trOr('mh.dev.filters.stale', 'Stale', '失联'), value: 'stale' },
  { title: trOr('mh.dev.filters.offline', 'Offline', '离线'), value: 'offline' },
  { title: trOr('mh.dev.filters.unhealthy', 'Stale / Offline', '异常 / 离线'), value: 'unhealthy' },
])
const accessOptions = computed(() => {
  const items: Array<{ title: string; value: DeviceAccessFilter }> = [
    { title: trOr('mh.dev.filters.owned', 'Owned', '自有'), value: 'owned' },
  ]
  if (isPlatformAdminActive.value) {
    const guestLabel = trOr('mh.dev.filters.guest', 'Guest', '访客设备')
    items.push({
      title: guestFacetCount.value !== null ? `${guestLabel} (${guestFacetCount.value})` : guestLabel,
      value: 'guest',
    })
  }
  items.push(
    { title: trOr('mh.dev.filters.invited', 'Invited', '受邀'), value: 'invited' },
    { title: trOr('mh.dev.filters.ephemeral', 'Ephemeral', '临时'), value: 'ephemeral' },
  )
  return items
})
const osFilterOptions = computed(() => {
  const counts = new Map((deviceStore.facets?.os_counts ?? []).map((b) => [b.value.toLowerCase(), b.count]))
  const allOs: DeviceOsFilter[] = ['linux', 'windows', 'macos', 'android', 'ios']
  return allOs.map((code) => {
    const c = counts.get(code)
    const label = osName(code)
    return { title: c != null ? `${label} · ${c}` : label, value: code }
  })
})
const tagFilterSuggestions = computed(() =>
  (deviceStore.facets?.tag_counts ?? []).map((b) => b.value),
)
const scopeOptions = computed(() => [
  { title: trOr('mh.dev.filters.scopeAll', 'All Accounts', '全部账号'), value: 'all' },
  { title: trOr('mh.dev.filters.scopeTenant', 'Current Organization', '当前组织'), value: 'tenant' },
])
const roleOptions = computed(() => {
  const mgmtLabel = trOr('mh.dev.filters.management', 'Management Device', '管理设备')
  return [
    { title: trOr('mh.dev.filters.vpnExit', 'VPN Exit', 'VPN 出口'), value: 'vpn_exit' },
    { title: trOr('mh.dev.filters.vpnEntry', 'VPN Entry', 'VPN 入口'), value: 'vpn_entry' },
    { title: trOr('mh.dev.filters.vpnAny', 'Any VPN', '任意 VPN 节点'), value: 'vpn' },
    { title: trOr('mh.dev.filters.relay', 'Relay', '转发节点'), value: 'relay' },
    { title: trOr('mh.dev.filters.gpuServer', 'GPU Server', 'GPU 服务器'), value: 'gpu' },
    { title: trOr('mh.dev.filters.overlay', 'Has Overlay', '已入网'), value: 'overlay' },
    { title: trOr('mh.dev.filters.noOverlay', 'No Overlay', '未入网'), value: 'no_overlay' },
    {
      title: managementFacetCount.value !== null ? `${mgmtLabel} (${managementFacetCount.value})` : mgmtLabel,
      value: 'management',
    },
  ]
})
const versionStateOptions = computed(() => [
  { title: trOr('mh.dev.filters.outdated', 'Outdated', '待更新'), value: 'outdated' },
  { title: trOr('mh.dev.filters.current', 'Up to date', '最新版本'), value: 'current' },
])
const countryFilterOptions = computed(() => {
  const items = (deviceStore.facets?.country_counts ?? []).map((b) => ({
    title: b.label ? `${b.value} · ${b.label} (${b.count})` : `${b.value} (${b.count})`,
    value: b.value,
  }))
  if (gridCountry.value && !items.some((i) => i.value === gridCountry.value)) {
    items.push({ title: gridCountry.value, value: gridCountry.value })
  }
  return items
})
const zoneFilterOptions = computed(() => {
  const items = (deviceStore.facets?.zone_counts ?? []).map((b) => ({
    title: b.label ? `${b.label} (${b.count})` : `${b.value} (${b.count})`,
    value: b.value,
  }))
  if (gridZone.value && !items.some((i) => i.value === gridZone.value)) {
    items.push({ title: gridZone.value, value: gridZone.value })
  }
  return items
})

// Bidirectional URL query sync (replace, not push — a filter flip is not a history entry).
const { isActive, onActivate, onDeactivate } = useViewActive()
const showTableLoading = useDelayedBusy(() => deviceStore.loading)
let syncingFiltersFromRoute = false
function applyFiltersFromRouteQuery(q: Record<string, unknown>): boolean {
  syncingFiltersFromRoute = true
  let gridFilterChanged = false
  const k = kindFromQuery(q.type)
  if (k !== gridKind.value) {
    gridKind.value = k
    gridFilterChanged = true
  }
  const guestScopeFromBar = q.account_scope === 'guest_only' || q.user_id === '__guest__'
  const own = guestScopeFromBar ? null : ownerFromQuery(q.owner ?? q.user_id)
  if (own !== gridOwner.value) {
    gridOwner.value = own
    gridFilterChanged = true
  }
  const pres = presenceFromQuery(q.presence)
  if (pres !== gridPresence.value) {
    gridPresence.value = pres
    gridFilterChanged = true
  }
  const acc = guestScopeFromBar ? 'guest' : accessFromQuery(q.access)
  if (acc !== gridAccess.value) {
    gridAccess.value = acc
    gridFilterChanged = true
  }
  const focused = strFromQuery(q.agent_id)
  if (focused !== focusedAgentId.value) focusedAgentId.value = focused
  const os = osFromQuery(q.os)
  if (os !== gridOs.value) {
    gridOs.value = os
    gridFilterChanged = true
  }
  const role = roleFromQuery(q.role)
  if (role !== gridRole.value) {
    gridRole.value = role
    gridFilterChanged = true
  }
  const vs = versionStateFromQuery(q.version_state)
  if (vs !== gridVersionState.value) {
    gridVersionState.value = vs
    gridFilterChanged = true
  }
  const cc = strFromQuery(q.country)?.toUpperCase() ?? null
  if (cc !== gridCountry.value) {
    gridCountry.value = cc
    gridFilterChanged = true
  }
  const zn = strFromQuery(q.zone)
  if (zn !== gridZone.value) {
    gridZone.value = zn
    gridFilterChanged = true
  }
  const tg = strFromQuery(q.tag)
  if (tg !== gridTag.value) {
    gridTag.value = tg
    gridFilterChanged = true
  }
  const sc = scopeFromQuery(q.scope)
  if (sc !== gridScope.value) {
    gridScope.value = sc
    gridFilterChanged = true
  }
  nextTick(() => {
    syncingFiltersFromRoute = false
  })
  return gridFilterChanged
}
watch(
  () => route.query,
  (q) => {
    if (!isActive.value) return
    applyFiltersFromRouteQuery(q as Record<string, unknown>)
  },
)

watch(gridKind, (k) => {
  if (syncingFiltersFromRoute || !isActive.value) return
  const wanted = k === 'tunnel_client' ? 'tunnel' : k === 'both' ? 'both' : undefined
  if ((route.query.type ?? undefined) !== wanted) {
    router.replace({ query: { ...route.query, type: wanted } })
  }
})

watch(
  [
    gridOwner,
    gridPresence,
    gridAccess,
    gridOs,
    gridRole,
    gridVersionState,
    gridCountry,
    gridZone,
    gridTag,
    gridScope,
  ],
  ([owner, , access], [prevOwner, , prevAccess]) => {
    if (!isActive.value) return
    if (!syncingFiltersFromRoute) {
      if (access === 'guest' && prevAccess !== 'guest' && owner) {
        gridOwner.value = null
        return
      }
      if (owner && owner !== prevOwner && access === 'guest') {
        gridAccess.value = null
        return
      }
    }
    selectedDeviceIds.value = []
    if (!syncingFiltersFromRoute) {
      const nextQuery: Record<string, unknown> = { ...route.query }
      const pairs: Array<[string, string | undefined]> = [
        ['owner', gridOwner.value || undefined],
        ['presence', gridPresence.value || undefined],
        ['access', gridAccess.value || undefined],
        ['os', gridOs.value || undefined],
        ['role', gridRole.value || undefined],
        ['version_state', gridVersionState.value || undefined],
        ['country', gridCountry.value || undefined],
        ['zone', gridZone.value || undefined],
        ['tag', gridTag.value || undefined],
        ['scope', isPlatformAdminActive.value && gridScope.value === 'tenant' ? 'tenant' : undefined],
      ]
      if (isPlatformAdminActive.value) {
        pairs.push(['user_id', gridAccess.value === 'guest' ? undefined : gridOwner.value || undefined])
        pairs.push(['account_scope', gridAccess.value === 'guest' ? 'guest_only' : undefined])
      }
      let changed = false
      for (const [k, v] of pairs) {
        if ((route.query[k] ?? undefined) !== v) {
          changed = true
        }
        if (v === undefined) delete nextQuery[k]
        else nextQuery[k] = v
      }
      if (changed) {
        router.replace({ query: nextQuery as Record<string, string> })
      }
    }
    if (gridPage.value !== 1) gridPage.value = 1
    else fetchGrid()
  },
)

watch(
  [isPlatformAdmin, () => auth.platformActive, () => pairing.generation],
  ([admin, active, gen], [prevAdmin, prevActive, prevGen]) => {
    if ((admin && !prevAdmin) || (active && !prevActive) || gen !== prevGen) {
      deviceStore.platformAdminActive = null
    }
  },
  { flush: 'sync' },
)

watch(guestFilterConfirmedDisallowed, (disallowed) => {
  if (disallowed && gridAccess.value === 'guest') {
    gridAccess.value = null
  }
})

const visibleGridItems = computed<DeviceRow[]>(() =>
  deviceStore.items.filter((row) => isVerifiedOwnedRow(row)),
)

// Preserve the server-wide total consistently across pages so pagination never
// fluctuates or hides subsequent pages when a rogue row is excluded client-side.
const visibleGridTotal = computed(() => deviceStore.total)

// Keep selected IDs restricted to rows currently visible on the active page.
watch(
  visibleGridItems,
  (rows) => {
    if (selectedDeviceIds.value.length === 0) return
    const valid = new Set(rows.map((r) => r.id))
    const pruned = selectedDeviceIds.value.filter((id) => valid.has(id))
    if (pruned.length !== selectedDeviceIds.value.length) {
      selectedDeviceIds.value = pruned
    }
  },
)

const selectedRows = computed<DeviceRow[]>(() => {
  const wanted = new Set(selectedDeviceIds.value)
  return visibleGridItems.value.filter((r) => wanted.has(r.id))
})
const selectedOnlineAgents = computed<DeviceRow[]>(() =>
  selectedRows.value.filter((r) => r.kind === 'agent' && r.is_online),
)
const selectedInvitedRows = computed<DeviceRow[]>(() =>
  selectedRows.value.filter((r) => Boolean(r.invite)),
)
const selectedExistingTags = computed<string[]>(() => {
  const set = new Set<string>()
  for (const r of selectedRows.value) {
    for (const tag of r.tags ?? []) {
      if (tag.trim()) set.add(tag.trim())
    }
  }
  return Array.from(set).sort((a, b) => a.localeCompare(b))
})

async function runBatchUpdate() {
  const targets = selectedOnlineAgents.value
  if (targets.length === 0) {
    snackbar.showError(trOr('mh.dev.batch.updateNoneOnline', 'No selected agents are currently online.', '选中的设备中没有在线客户端。'))
    return
  }
  batchBusy.value = 'update'
  try {
    let okCount = 0
    const failedIds: string[] = []
    for (const row of targets) {
      try {
        const delivered = await agentStore.triggerUpdate(rowTenantId(row), row.id)
        if (delivered) okCount += 1
        else failedIds.push(row.id)
      } catch {
        failedIds.push(row.id)
      }
    }
    const updateMsg = trOr(
      'mh.dev.batch.updateDone',
      'Triggered update on {ok} of {total} online agents.',
      '已向 {ok}/{total} 台在线设备下发更新。',
      { ok: okCount, total: targets.length },
    )
    if (okCount === 0) {
      snackbar.showError(updateMsg)
    } else if (failedIds.length > 0) {
      snackbar.showSnackbar(updateMsg, 'warning', 5000)
    } else {
      snackbar.showSuccess(updateMsg)
    }
    selectedDeviceIds.value = failedIds
    await fetchGrid()
  } finally {
    batchBusy.value = null
  }
}

function openBatchTagsDialog() {
  batchTagsToAdd.value = []
  batchTagsToRemove.value = []
  batchTagsDialogOpen.value = true
}

async function applyBatchTags() {
  const toAdd = batchTagsToAdd.value.map((t) => String(t).trim()).filter(Boolean)
  const toRemoveLower = new Set(batchTagsToRemove.value.map((t) => String(t).trim().toLowerCase()).filter(Boolean))
  if (toAdd.length === 0 && toRemoveLower.size === 0) return
  batchBusy.value = 'tags'
  try {
    let okCount = 0
    const failedIds: string[] = []
    const rows = selectedRows.value
    for (const row of rows) {
      const existing = (row.tags ?? []).filter((t) => !toRemoveLower.has(t.trim().toLowerCase()))
      const lowerSet = new Set(existing.map((t) => t.trim().toLowerCase()))
      const nextTags = [...existing]
      for (const add of toAdd) {
        if (!lowerSet.has(add.toLowerCase())) {
          lowerSet.add(add.toLowerCase())
          nextTags.push(add)
        }
      }
      try {
        const tid = rowTenantId(row)
        if (row.kind === 'agent') {
          await agentStore.updateDevice(tid, row.id, { tags: nextTags })
        } else {
          await tunnelClientStore.updateClient(tid, row.id, { tags: nextTags })
        }
        deviceStore.patchRow({ id: row.id, tags: nextTags })
        okCount += 1
      } catch {
        failedIds.push(row.id)
      }
    }
    batchTagsDialogOpen.value = false
    selectedDeviceIds.value = failedIds
    const tagsMsg = trOr(
      'mh.dev.batch.tagsDone',
      'Updated tags on {ok} devices.',
      '已更新 {ok} 台设备的标签。',
      { ok: okCount },
    )
    if (okCount === 0) {
      snackbar.showError(tagsMsg)
    } else if (failedIds.length > 0) {
      snackbar.showSnackbar(
        trOr(
          'mh.dev.batch.tagsPartial',
          'Updated tags on {ok} devices ({failed} failed).',
          '已更新 {ok} 台设备的标签（{failed} 台失败）。',
          { ok: okCount, failed: failedIds.length },
        ),
        'warning',
        5000,
      )
    } else {
      snackbar.showSuccess(tagsMsg)
    }
    await fetchGrid()
  } finally {
    batchBusy.value = null
  }
}

async function confirmBatchRevokeInvites() {
  const invited = selectedInvitedRows.value
  if (invited.length === 0) {
    batchRevokeDialogOpen.value = false
    return
  }
  batchBusy.value = 'revoke'
  try {
    const byTenant = new Map<string, Set<string>>()
    for (const row of invited) {
      const tid = rowTenantId(row)
      if (!byTenant.has(tid)) byTenant.set(tid, new Set())
      byTenant.get(tid)!.add(row.id)
    }
    let revokedCount = 0
    for (const [tid, agentIds] of byTenant.entries()) {
      const resp = await api.get<{
        items?: Array<{ id: string; agent_id?: string | null; state?: string }>
      }>(`/tenant/${tid}/device-invite`)
      const matching = (resp.items ?? []).filter(
        (inv) => inv.state !== 'ended' && inv.agent_id && agentIds.has(inv.agent_id),
      )
      for (const inv of matching) {
        await api.delete(`/tenant/${tid}/device-invite/${inv.id}`)
        revokedCount += 1
      }
    }
    batchRevokeDialogOpen.value = false
    selectedDeviceIds.value = []
    if (revokedCount > 0) {
      snackbar.showSuccess(
        trOr(
          'mh.dev.batch.revokeDone',
          'Revoked {n} active device invitations.',
          '已撤销 {n} 条有效设备邀请。',
          { n: revokedCount },
        ),
      )
    } else {
      snackbar.showError(
        trOr(
          'mh.dev.batch.revokeNoneFound',
          'No active invitations found for the selected devices.',
          '未找到所选设备对应的有效邀请。',
        ),
      )
    }
    await fetchGrid()
  } catch (e) {
    snackbar.showError((e as Error).message)
  } finally {
    batchBusy.value = null
  }
}

const showOwnerFilter = computed(() => false)

function formatOwnerFacetTitle(o: DeviceOwnerFacet): string {
  const name = o.display_name?.trim() || o.username?.trim() || shortId(o.user_id)
  const email = o.email?.trim()
  const identity = email && email !== name ? `${name} (${email})` : name
  return `${identity} · ${o.count}`
}

const ownerFilterItems = computed(() => {
  const allLabel = trOr('mh.dev.ownerFilter.all', 'All accounts', '全部账号')
  // Prefer server-computed unfiltered unique total when available so shared devices
  // counted under multiple accounts are never double-counted in "All accounts".
  const totalDevices = !gridOwner.value
    ? (deviceStore.facets?.total ?? deviceStore.owners.reduce((sum, o) => sum + o.count, 0))
    : null
  const allTitle = totalDevices !== null && totalDevices > 0 ? `${allLabel} · ${totalDevices}` : allLabel
  const items: Array<{ title: string; value: string | null }> = [
    { title: allTitle, value: null },
    ...deviceStore.owners.map((o) => ({
      title: formatOwnerFacetTitle(o),
      value: o.user_id,
    })),
  ]
  if (gridOwner.value && !items.some((i) => i.value === gridOwner.value)) {
    items.push({ title: `${shortId(gridOwner.value)} · 0`, value: gridOwner.value })
  }
  return items
})

function isSharedToSelectedOwner(row: DeviceRow): boolean {
  return Boolean(
    gridOwner.value &&
      row.owner_user_id !== gridOwner.value &&
      row.shared_with_user_ids?.includes(gridOwner.value),
  )
}

function ownerPrimaryLabel(row: DeviceRow): string {
  if (row.is_guest) return tr('mh.dev.guestBadge')
  if (row.owner_display_name?.trim()) return row.owner_display_name.trim()
  if (row.owner_email?.trim()) return row.owner_email.trim()
  if (row.owner_username?.trim()) return row.owner_username.trim()
  const m = agentStore.membersForTenant(rowTenantId(row)).find((x) => x.user_id === row.owner_user_id)
  if (m) return m.display_name || m.nickname || m.user_id
  if (row.owner_user_id) return shortId(row.owner_user_id)
  return '—'
}

function ownerEmailSubtext(row: DeviceRow): string | null {
  const primary = ownerPrimaryLabel(row)
  const email = row.owner_email?.trim()
  return email && email !== primary ? email : null
}

function isForeignTenantRow(row: DeviceRow): boolean {
  return Boolean(row.tenant_id && row.tenant_id !== props.tenantId)
}

/** Column-picker extra: collapse the Name cell to the display name alone
 *  when one is set (default ON — the machine-reported title is noise once
 *  someone has named the device). Per user+org, like the column prefs, and
 *  shared with the remote-control page's header. */
const hideNameWhenDisplay = useHideDeviceName(() => `${auth.user?.id ?? 'anon'}:${props.tenantId}`)

const deviceHeaders = computed(() => [
  // Leftmost on purpose — see the template comment (field bug 2026-05-01).
  { title: tr('mh.dev.col.actions'), key: 'actions', sortable: false, width: 96 },
  { title: tr('mh.dev.col.name'), key: 'name', sortable: true },
  ...(showOwnerFilter.value
    ? [{ title: trOr('mh.dev.col.owner', 'Account', '所属账号'), key: 'owner', sortable: false }]
    : []),
  { title: tr('mh.dev.col.kind'), key: 'kind', sortable: true },
  { title: tr('mh.dev.col.status'), key: 'status', sortable: true },
  { title: tr('mh.mine.col.os'), key: 'os', sortable: true },
  { title: tr('mh.dev.col.location'), key: 'location', sortable: false },
  { title: tr('mh.dev.col.overlay'), key: 'overlay_ip', sortable: true },
  { title: 'MagicDNS', key: 'magic_dns', sortable: true },
  { title: tr('mh.dev.col.tags'), key: 'tags', sortable: false },
  { title: tr('mh.dev.col.consent'), key: 'consent', sortable: false },
  { title: tr('mh.dev.col.codecs'), key: 'codecs', sortable: false },
  { title: tr('mh.dev.col.lastSeen'), key: 'last_seen_at', sortable: true },
])
const {
  effectiveHeaders,
  entries: colEntries,
  toggle: colToggle,
  reorder: colReorder,
  reset: colReset,
  customized: colsCustomized,
} = useGridColumns({
  headers: deviceHeaders,
  gridId: 'devices',
  scope: () => `${auth.user?.id ?? 'anon'}:${props.tenantId}`,
})

// P1-23: Sticky reconciliation across tab hide, WS reconnect, presence
// transitions, and concurrent in-flight fetches. Every event that may make
// filtered membership, counts, or facets stale bumps `gridResyncWantedVersion`;
// `gridResyncCompletedVersion` advances ONLY when a full `fetchGrid()` finishes
// cleanly for the same tenant + query.
let gridResyncWantedVersion = 0
let gridResyncCompletedVersion = 0
let activeGridFetches = 0
let agentsSectionDisposed = false
let globalListenersAttached = false
let dirtyTenantWhileInactive = false
let gridPresenceDebounceTimer: ReturnType<typeof setTimeout> | null = null

function isHiddenOrInactive(): boolean {
  return !isActive.value || (typeof document !== 'undefined' && document.hidden)
}

function attachGlobalListeners() {
  if (globalListenersAttached) return
  globalListenersAttached = true
  window.addEventListener('ws:reconnected', onAgentsWsReconnected)
  document.addEventListener('visibilitychange', onAgentsVisibilityChange)
}

function detachGlobalListeners() {
  if (!globalListenersAttached) return
  globalListenersAttached = false
  window.removeEventListener('ws:reconnected', onAgentsWsReconnected)
  document.removeEventListener('visibilitychange', onAgentsVisibilityChange)
}

function currentGridQueryKey(): string {
  return JSON.stringify([
    props.tenantId,
    gridPage.value,
    gridPerPage.value,
    gridSearch.value || '',
    gridSort.value || '',
    gridDir.value || '',
    gridKind.value,
    gridOwner.value || '',
    isPlatformAdminActive.value ? gridScope.value : '',
    gridPresence.value || '',
    gridAccess.value || '',
    gridOs.value || '',
    gridRole.value || '',
    gridVersionState.value || '',
    gridCountry.value || '',
    gridZone.value || '',
    gridTag.value || '',
  ])
}

function clearGridPresenceDebounce() {
  if (gridPresenceDebounceTimer !== null) {
    clearTimeout(gridPresenceDebounceTimer)
    gridPresenceDebounceTimer = null
  }
}

async function fetchGrid(): Promise<boolean> {
  if (agentsSectionDisposed) return false
  const tenantAtStart = props.tenantId
  if (!tenantAtStart) return false
  clearGridPresenceDebounce()
  const queryKeyAtStart = currentGridQueryKey()
  const reconcileVersionAtStart = gridResyncWantedVersion
  const mutationSeqAtStart = managementMutationSeq
  activeGridFetches += 1
  try {
    const committed = await deviceStore.fetchDevices(tenantAtStart, {
      page: gridPage.value,
      perPage: gridPerPage.value,
      q: gridSearch.value || undefined,
      sort: gridSort.value,
      dir: gridDir.value,
      kind: gridKind.value === 'both' ? undefined : gridKind.value,
      ownerUserId: gridOwner.value || undefined,
      scope: 'own',
      presence: gridPresence.value || undefined,
      access: gridAccess.value === 'guest' ? undefined : (gridAccess.value || undefined),
      os: gridOs.value || undefined,
      role: gridRole.value || undefined,
      versionState: gridVersionState.value || undefined,
      country: gridCountry.value || undefined,
      zone: gridZone.value || undefined,
      tag: gridTag.value || undefined,
    })
    if (
      committed &&
      !agentsSectionDisposed &&
      props.tenantId === tenantAtStart &&
      currentGridQueryKey() === queryKeyAtStart &&
      managementMutationSeq === mutationSeqAtStart
    ) {
      gridResyncCompletedVersion = Math.max(
        gridResyncCompletedVersion,
        reconcileVersionAtStart,
      )
    }
    return committed
  } catch {
    return false
  } finally {
    activeGridFetches = Math.max(0, activeGridFetches - 1)
    // If a reconnect, visibility change, or presence update arrived WHILE this
    // fetch was in flight, drain one follow-up reconciliation now (unless hidden
    // or unmounted, in which case the sticky flag flushes on return to visible).
    if (
      !agentsSectionDisposed &&
      activeGridFetches === 0 &&
      gridResyncWantedVersion > reconcileVersionAtStart &&
      gridResyncWantedVersion > gridResyncCompletedVersion &&
      !isHiddenOrInactive() &&
      props.tenantId === tenantAtStart
    ) {
      void fetchGrid()
    }
  }
}

// WebSocket is the live path; polling recovers dropped name-sync ACKs and
// retries any sticky reconciliation that failed transiently. Idle when clean.
function hasPendingNameSync(): boolean {
  return deviceStore.items.some((row) => row.name_sync?.state === 'pending')
}
function hasPendingGridReconcile(): boolean {
  return gridResyncWantedVersion > gridResyncCompletedVersion
}
usePolling(async () => {
  if (activeGridFetches === 0 && (hasPendingNameSync() || hasPendingGridReconcile())) {
    await fetchGrid()
  }
}, 5000, { immediate: false })

function onAgentsWsReconnected() {
  if (agentsSectionDisposed) return
  gridResyncWantedVersion += 1
  if (isHiddenOrInactive()) return
  if (activeGridFetches === 0) void fetchGrid()
}

function onAgentsVisibilityChange() {
  if (agentsSectionDisposed || !isActive.value || typeof document === 'undefined') return
  if (document.hidden) {
    // Hidden tabs can miss filtered membership/facet changes while WS patches
    // rows in place — keep reconciliation sticky until a visible full refresh.
    gridResyncWantedVersion += 1
    clearGridPresenceDebounce()
    return
  }
  if (hasPendingGridReconcile()) {
    if (activeGridFetches === 0) {
      void fetchGrid()
    } else {
      // Ensure the active in-flight fetch drains one follow-up reconcile.
      gridResyncWantedVersion += 1
    }
    return
  }
  if (hasPendingNameSync() && activeGridFetches === 0) {
    void fetchGrid()
  }
}

watch(
  () => deviceStore.presenceDirtySeq,
  () => {
    if (agentsSectionDisposed) return
    gridResyncWantedVersion += 1
    if (isHiddenOrInactive()) return
    if (activeGridFetches > 0) return
    clearGridPresenceDebounce()
    gridPresenceDebounceTimer = setTimeout(() => {
      gridPresenceDebounceTimer = null
      if (
        !agentsSectionDisposed &&
        activeGridFetches === 0 &&
        hasPendingGridReconcile() &&
        !isHiddenOrInactive()
      ) {
        void fetchGrid()
      }
    }, 250)
  },
)

onDeactivate(() => {
  clearGridPresenceDebounce()
  if (gridSearchTimer) {
    clearTimeout(gridSearchTimer)
    gridSearchTimer = undefined
  }
  detachGlobalListeners()
})

onActivate(() => {
  attachGlobalListeners()
  const filterChanged = applyFiltersFromRouteQuery(route.query as Record<string, unknown>)
  if (dirtyTenantWhileInactive && props.tenantId) {
    dirtyTenantWhileInactive = false
    agentStore.fetchAgents(props.tenantId)
    agentStore.fetchTenantMembers(props.tenantId)
    loadNetworkStores(props.tenantId)
    if (!filterChanged) {
      if (gridPage.value !== 1) gridPage.value = 1
      else void fetchGrid()
    }
    return
  }
  if (
    !filterChanged &&
    hasPendingGridReconcile() &&
    activeGridFetches === 0 &&
    !(typeof document !== 'undefined' && document.hidden)
  ) {
    void fetchGrid()
  }
})

onUnmounted(() => {
  agentsSectionDisposed = true
  clearGridPresenceDebounce()
  if (gridSearchTimer) {
    clearTimeout(gridSearchTimer)
    gridSearchTimer = undefined
  }
  detachGlobalListeners()
  if (copiedAgentIdTimer !== null) {
    clearTimeout(copiedAgentIdTimer)
    copiedAgentIdTimer = null
  }
})

watch(gridKind, () => {
  if (gridPage.value !== 1) gridPage.value = 1 // options handler fetches
  else fetchGrid()
})

/** v-data-table-server fires this once on mount too — it is the grid's ONLY
 *  fetch trigger for page/sort changes (a separate onMounted fetch would
 *  double-load). */
function onGridOptions(opts: {
  page: number
  itemsPerPage: number
  sortBy: Array<{ key: string; order: 'asc' | 'desc' }>
}) {
  gridPage.value = opts.page
  gridPerPage.value = opts.itemsPerPage
  gridSort.value = opts.sortBy[0]?.key
  gridDir.value = opts.sortBy[0]?.order
  fetchGrid()
}

let gridSearchTimer: ReturnType<typeof setTimeout> | undefined
watch(gridSearch, () => {
  if (gridSearchTimer) {
    clearTimeout(gridSearchTimer)
    gridSearchTimer = undefined
  }
  if (!isActive.value) return
  gridSearchTimer = setTimeout(() => {
    gridSearchTimer = undefined
    if (!isActive.value || agentsSectionDisposed) return
    // Back to page 1: if the page actually changes, the options handler
    // fetches; when already there, fetch directly.
    if (gridPage.value !== 1) gridPage.value = 1
    else fetchGrid()
  }, 300)
})

// Rich agent-only cells (consent selects, codec chips, the action menu)
// need the FULL Agent — the grid rows are the lean DeviceRow feed.
const agentById = computed(() => {
  const m = new Map<string, Agent>()
  for (const a of agentStore.agents) m.set(a.id, a)
  return m
})
function agentFor(row: DeviceRow): Agent | undefined {
  return row.kind === 'agent' ? agentById.value.get(row.id) : undefined
}

function rowLocation(row: DeviceRow) {
  return formatDeviceLocation(row, agentFor(row))
}

function rowZone(row: DeviceRow) {
  const a = agentFor(row)
  const id = row.effective_zone_id || a?.effective_zone_id || row.pinned_zone_id || a?.pinned_zone_id
  return formatDeviceZone(row, a, networkZonesStore.zoneById(id)?.name ?? null)
}

function relayEntryFor(row: DeviceRow): RelayDeviceView | undefined {
  if (row.kind !== 'agent') return undefined
  const entry = peerRelayStore.relayForAgent(row.id)
  if (entry) return entry
  const a = agentFor(row)
  if (a?.peer_relay_policy?.serve) {
    return {
      id: a.id,
      name: a.name,
      status: a.status,
      serving: Boolean(a.capabilities?.rpc?.includes('relay-server')),
      static_endpoints: a.peer_relay_policy.static_endpoints ?? [],
      approved_backbone_edges: a.peer_relay_policy.approved_backbone_edges ?? [],
    }
  }
  return undefined
}

/** FR-106 — the "not updating" chip for a device, or `null`. Online is the
 *  reachability truth the presence column renders (`is_online`, patched live
 *  by `applyPresence`). */
function stallChip(a: Agent) {
  return updateStallChip(a.agent_version, a.is_online, a.os, agentStore.releases)
}

/** FR-27 — the companion version to display, or `''` when there is nothing
 *  worth saying.
 *
 *  Returns a value ONLY when the companion disagrees with the daemon, because
 *  agreement is the expected state and rendering it on every row would bury
 *  the one case an operator needs to see. Absent (`undefined`) is deliberately
 *  silent rather than rendered as "unknown": it covers a pre-FR-27 agent, a
 *  host with no companion, and a failed probe alike, and guessing between them
 *  in a table cell would be worse than saying nothing. */
function companionSkew(row: DeviceRow): string {
  const cv = agentFor(row)?.companion_version
  return cv && cv !== row.version ? formatDisplayVersion(cv) : ''
}
const clientById = computed(() => {
  const m = new Map<string, TunnelClient>()
  for (const c of tunnelClientStore.clients) m.set(c.id, c)
  return m
})
function clientFor(row: DeviceRow): TunnelClient | undefined {
  return row.kind === 'tunnel_client' ? clientById.value.get(row.id) : undefined
}
/** The row's overlay node, joined on the wire's FK (never on the name). */
function nodeFor(row: DeviceRow): OverlayNode | undefined {
  return row.kind === 'agent' ? nodeForAgent(row.id) : nodeForTunnelClient(row.id)
}

// FR-124 — only MANAGE_AGENTS changes a device's zone, never its owner: a
// zone is the admin's boundary (the server refuses an owner with 403 too).
function mayAssignZoneFor(_row: DeviceRow): boolean {
  return mayManageAgents.value
}

async function ensureAgentFor(row: DeviceRow): Promise<Agent | undefined> {
  if (row.kind !== 'agent') return undefined
  const cached = agentFor(row)
  if (cached) return cached
  try {
    return await agentStore.fetchAgent(rowTenantId(row), row.id)
  } catch {
    return undefined
  }
}

/** The one place a menu pick becomes the settings drawer, a dialog, or a
 *  request — the grid and the cards render the same `DeviceActionsMenu`, so
 *  they cannot offer different things for the same device. */
async function triggerWol(row: DeviceRow) {
  if (!canPowerControl(row)) return
  const sendWol = getPlatformAdapter().ops.sendWol
  if (!sendWol) {
    snackbar.showError(tr('mh.power.wolFailed'))
    return
  }
  try {
    const res = await sendWol(rowTenantId(row), row.id)
    snackbar.showSuccess(
      res.relay_name
        ? tr('mh.power.wolSentVia', { relay: res.relay_name })
        : tr('mh.power.wolSent'),
    )
  } catch (e) {
    snackbar.showError((e as Error).message || tr('mh.power.wolFailed'))
  }
}

async function executePowerAction() {
  const target = powerConfirmTarget.value
  if (!target || powerBusy.value || !canPowerControl(target.row)) return
  const sendPower = getPlatformAdapter().ops.sendPower
  if (!sendPower) {
    snackbar.showError(tr('mh.power.powerFailed'))
    return
  }
  powerBusy.value = true
  try {
    await sendPower(
      rowTenantId(target.row),
      target.row.id,
      target.action,
      true,
    )
    powerConfirmDialogOpen.value = false
    powerConfirmTarget.value = null
    snackbar.showSuccess(tr('mh.power.powerSent', { action: tr(`mh.power.${target.action}`) }))
  } catch (e) {
    snackbar.showError((e as Error).message || tr('mh.power.powerFailed'))
  } finally {
    powerBusy.value = false
  }
}

async function onDeviceAction(row: DeviceRow, action: DeviceAction) {
  const node = nodeFor(row)
  switch (action) {
    case 'settings': return void openSettingsDrawer(row)
    case 'edit': return openEdit(row)
    case 'vpn-panel':
      return canOpenDeviceVpnPanel(row)
        ? void router.push({
            name: 'device-vpn',
            params: { tenantId: rowTenantId(row), agentId: row.id },
          })
        : undefined
    case 'expose-service':
      return caps.has('network')
        ? void router.push({
            name: 'public-ingress',
            params: { tenantId: rowTenantId(row) },
            query: { device: row.id, new: '1' },
          })
        : undefined
    case 'wol':
      return void triggerWol(row)
    case 'power-lock':
    case 'power-sleep':
    case 'power-reboot': {
      if (!canPowerControl(row)) return
      const powerAction: DevicePowerAction =
        action === 'power-lock' ? 'lock' : action === 'power-sleep' ? 'sleep' : 'reboot'
      powerConfirmTarget.value = { row, action: powerAction }
      powerConfirmDialogOpen.value = true
      return
    }
    case 'evict': return node ? confirmEvict(node, rowTenantId(row)) : undefined
    case 'delete-tunnel': {
      const c = clientFor(row)
      return c ? confirmTunnelDelete(c) : undefined
    }
  }
  const a = await ensureAgentFor(row)
  if (!a) return
  switch (action) {
    case 'update': return void triggerUpdate(a)
    case 'crashes': return openCrashes(a)
    case 'logs': return openLogs(a)
    case 'console': return openConsole(a)
    case 'ssh-sessions': return caps.has('network') ? openSshSessions(a) : undefined
    case 'ssh-policy': return mayManageAgents.value && caps.has('network') ? openSshPolicy(a) : undefined
    case 'exec-policy': return mayManageAgents.value ? openExecPolicy(a) : undefined
    case 'remote-config': return mayManageAgents.value ? openRemoteConfig(a) : undefined
    case 'toggle-gpu-server': return mayManageAgents.value ? void toggleGpuServer(a) : undefined
    case 'toggle-management': return canToggleManagement(row) ? void toggleManagementDevice(row) : undefined
    case 'delete': return confirmDelete(a)
  }
}

/** Whether a card has any chip to show — an empty chip row would only add
 *  padding. Mirrors the chip row's own conditions. */
function cardHasChips(row: DeviceRow): boolean {
  if (
    row.kind === 'agent' ||
    row.is_guest ||
    row.is_management_device ||
    (showOwnerFilter.value && !!row.owner_user_id) ||
    (isForeignTenantRow(row) && !!row.tenant_name) ||
    row.kind === 'tunnel_client' ||
    row.ephemeral ||
    rowZone(row).hasZone ||
    (isAdmin.value && !!relayEntryFor(row)) ||
    (row.tags?.length ?? 0) > 0
  ) {
    return true
  }
  const a = agentFor(row)
  if (!a) return false
  return !!(
    credentialChip(a.token_expires_at) ||
    stallChip(a) ||
    remoteConfigChip(a) ||
    keyRotationChip(a) ||
    companionSkew(row) ||
    a.keep_busy?.on ||
    permissionWarnings(a).length > 0
  )
}

/** "11–20 of 22" under the cards' pager. */
const pageRangeText = computed(() => {
  const total = deviceStore.total
  if (total === 0) return ''
  const first = (gridPage.value - 1) * gridPerPage.value + 1
  const last = Math.min(gridPage.value * gridPerPage.value, total)
  return tr('mh.dev.pageRange', { first, last, total })
})

// Row-level presence rendering (DeviceRow carries presence directly).
function rowPresenceTitle(r: DeviceRow): string {
  if (r.kind === 'tunnel_client')
    return r.is_online ? tr('mh.dev.presence.onlineStored') : tr('mh.dev.presence.offlineStored')
  return r.presence === 'online'
    ? tr('mh.dev.presence.onlineTitle')
    : r.presence === 'stale'
      ? tr('mh.dev.presence.staleTitle')
      : tr('mh.dev.presence.offline')
}
function rowStatusLabel(r: DeviceRow): string {
  return tr(`mh.dev.presence.${r.presence}`)
}
/** The row's left edge carries its presence (the flat theme's one signature). */
function presenceRowProps({ item }: { item: DeviceRow }) {
  return {
    class:
      focusedAgentId.value && item.id === focusedAgentId.value
        ? `mh-row--${item.presence} mh-row--focused`
        : `mh-row--${item.presence}`,
  }
}
/** An OS as people write it, not as the wire spells it. */
function osName(os: string): string {
  const names: Record<string, string> = { linux: 'Linux', macos: 'macOS', windows: 'Windows', android: 'Android', ios: 'iOS' }
  return names[os?.toLowerCase?.()] ?? os
}

// ── Edit name & tags ─────────────────────────────────────────────
const editDialogOpen = ref(false)
const editTarget = ref<EditableDevice | null>(null)
const editTargetTenantId = ref(props.tenantId)
function openEdit(row: DeviceRow) {
  editTargetTenantId.value = rowTenantId(row)
  editTarget.value = {
    kind: row.kind,
    id: row.id,
    name: row.name,
    display_name: row.display_name,
    tags: row.tags,
    name_sync: row.name_sync,
  }
  editDialogOpen.value = true
}
function onDeviceSaved(result: {
  id: string
  name: string
  display_name?: string
  tags: string[]
  dnsRenamed?: boolean
  dnsName?: string
  nameSync?: NameSync
  nameSyncUnverified?: boolean
  nameSyncBefore?: NameSync
}) {
  const row = deviceStore.items.find(row => row.id === result.id)
  const unverifiedSave = result.nameSyncUnverified && sameNameSyncSnapshot(row?.name_sync, result.nameSyncBefore)
  deviceStore.patchRow({
    id: result.id,
    name: result.name,
    display_name: result.display_name,
    tags: result.tags,
    ...(result.nameSync ? { name_sync: result.nameSync } : {}),
    ...(result.dnsName ? { magic_dns_name: result.dnsName } : {}),
  }, unverifiedSave)
  // Refetch so sort/search reflect the new values server-side.
  fetchGrid()
}

// ── Unified-devices join (2026-08-04): overlay node per device row. The
// wire's agent_id / tunnel_client_id FKs are the join key — the node NAME
// is a lossy, de-duplicated DNS label and must not be used for this.
const nodesByAgentId = computed(() => {
  const m = new Map<string, OverlayNode>()
  for (const n of overlayStore.nodes) if (n.agent_id) m.set(n.agent_id, n)
  return m
})
const nodesByTunnelClientId = computed(() => {
  const m = new Map<string, OverlayNode>()
  for (const n of overlayStore.nodes) if (n.tunnel_client_id) m.set(n.tunnel_client_id, n)
  return m
})
function nodeForAgent(agentId: string): OverlayNode | undefined {
  return nodesByAgentId.value.get(agentId)
}
function nodeForTunnelClient(tcId: string): OverlayNode | undefined {
  return nodesByTunnelClientId.value.get(tcId)
}
/** A node by the name a person knows its device by. `node.name` is a lossy
 *  DNS label, so the device is found on the wire's FK; the label is only the
 *  fallback (a node whose device is gone). */
function nodeLabel(n: OverlayNode | null | undefined): string {
  if (!n) return ''
  const agent = n.agent_id ? agentById.value.get(n.agent_id) : undefined
  const client = n.tunnel_client_id ? clientById.value.get(n.tunnel_client_id) : undefined
  return deviceLabel(agent ?? client ?? n)
}

// ── Overlay eviction (lifted from MachinesSection) ───────────────
const evictDialogOpen = ref(false)
const evictTarget = ref<OverlayNode | null>(null)
const evictTargetTenantId = ref(props.tenantId)
const evicting = ref(false)
function confirmEvict(node: OverlayNode, tid = props.tenantId) {
  evictTargetTenantId.value = tid
  evictTarget.value = node
  evictDialogOpen.value = true
}
async function performEvict() {
  if (!evictTarget.value) return
  evicting.value = true
  try {
    const tid = evictTargetTenantId.value
    await overlayStore.evictNode(tid, evictTarget.value.id)
    evictDialogOpen.value = false
    evictTarget.value = null
    await overlayStore.fetchNodes(props.tenantId)
    fetchGrid()
  } finally {
    evicting.value = false
  }
}

// ── Tunnel clients (folded from TunnelClientsSection) ────────────
const tunnelEnrollDialogOpen = ref(false)
const tunnelEnrollToken = ref<TunnelEnrollmentToken | null>(null)
const tunnelEnrollLoading = ref(false)
const tunnelEnrollError = ref<string | null>(null)
async function openTunnelEnrollDialog() {
  tunnelEnrollDialogOpen.value = true
  tunnelEnrollLoading.value = true
  tunnelEnrollToken.value = null
  tunnelEnrollError.value = null
  try {
    tunnelEnrollToken.value = await tunnelClientStore.issueEnrollmentToken(props.tenantId)
  } catch (e) {
    tunnelEnrollError.value = (e as Error).message
  } finally {
    tunnelEnrollLoading.value = false
  }
}
function closeTunnelEnrollDialog() {
  tunnelEnrollDialogOpen.value = false
  tunnelEnrollToken.value = null
  tunnelEnrollError.value = null
  // A freshly-enrolled client shows up on the next fetch.
  tunnelClientStore.fetchTunnelClients(props.tenantId)
}

const tunnelDeleteDialogOpen = ref(false)
const tunnelDeleteTarget = ref<TunnelClient | null>(null)
const tunnelDeleting = ref(false)
function confirmTunnelDelete(c: TunnelClient) {
  tunnelDeleteTarget.value = c
  tunnelDeleteDialogOpen.value = true
}
async function performTunnelDelete() {
  if (!tunnelDeleteTarget.value) return
  tunnelDeleting.value = true
  try {
    await tunnelClientStore.deleteTunnelClient(
      rowTenantId(tunnelDeleteTarget.value),
      tunnelDeleteTarget.value.id,
    )
    tunnelDeleteDialogOpen.value = false
    tunnelDeleteTarget.value = null
    await Promise.all([
      tunnelClientStore.fetchTunnelClients(props.tenantId),
      overlayStore.fetchNodes(props.tenantId),
    ])
    fetchGrid()
  } finally {
    tunnelDeleting.value = false
  }
}

// ── Device settings drawer (calm right-hand sheet for policy, 2FA, mesh, ownership) ──
const settingsDrawerOpen = ref(false)
const settingsAgentId = ref<string | null>(null)
const settingsAgent = computed(() =>
  settingsAgentId.value ? agentById.value.get(settingsAgentId.value) ?? null : null,
)
const settingsRow = computed(() =>
  settingsAgentId.value
    ? deviceStore.items.find((r) => r.kind === 'agent' && r.id === settingsAgentId.value) ?? null
    : null,
)
const settingsNode = computed(() =>
  settingsAgentId.value ? nodeForAgent(settingsAgentId.value) : undefined,
)
const settingsZone = computed(() => {
  if (settingsRow.value) return rowZone(settingsRow.value)
  if (!settingsAgent.value) return null
  const a = settingsAgent.value
  const id = a.effective_zone_id || a.pinned_zone_id
  return formatDeviceZone(a, a, networkZonesStore.zoneById(id)?.name ?? null)
})
const settingsRelayEntry = computed(() =>
  settingsRow.value ? relayEntryFor(settingsRow.value) : undefined,
)
const settingsOwnerName = computed(() => {
  if (settingsRow.value) {
    const label =
      settingsRow.value.owner_display_name?.trim() ||
      settingsRow.value.owner_email?.trim() ||
      settingsRow.value.owner_username?.trim()
    if (label) return label
  }
  const ownerId = settingsAgent.value?.owner_user_id
  if (!ownerId) return undefined
  const tid = settingsRow.value
    ? rowTenantId(settingsRow.value)
    : settingsAgent.value?.tenant_id || props.tenantId
  const m = agentStore.membersForTenant(tid).find((x) => x.user_id === ownerId)
  return m ? (m.display_name || m.nickname || m.user_id) : undefined
})

async function openSettingsDrawer(row: DeviceRow) {
  if (row.kind !== 'agent') return
  const a = await ensureAgentFor(row)
  if (!a) return
  settingsAgentId.value = row.id
  settingsDrawerOpen.value = true
}

// The access-policy writes. The controls and their choices live in
// `DeviceAccessPolicyFields` / `devicePolicy.ts` (rendered inside
// `DeviceSettingsDrawer` on desktop and in the mobile card's Access panel);
// each change lands here as one full-policy PUT.
// Agent id whose consent mode is mid-update (disables + spins its selects).
const consentBusy = ref<string | null>(null)

function consentBadgeLabel(a: Agent): string {
  const parts = policySummary(a.access_policy, isOwnedByMe(a))
  const primary = parts[0] ?? '—'
  const extraCount = parts.length - 1
  return extraCount > 0 ? `${primary} +${extraCount}` : primary
}

function consentChipColor(a: Agent): string | undefined {
  switch (a.access_policy?.consent_mode ?? 'prompt') {
    case 'auto': return 'info'
    case 'email':
    case 'push':
    case 'prompt_then_email': return 'primary'
    default: return undefined
  }
}

function consentChipIcon(a: Agent): string {
  switch (a.access_policy?.consent_mode ?? 'prompt') {
    case 'auto': return 'mdi-check-circle-outline'
    case 'email': return 'mdi-email-check-outline'
    case 'push': return 'mdi-bell-check-outline'
    case 'prompt_then_email': return 'mdi-account-alert-outline'
    default: return 'mdi-account-check-outline'
  }
}

/** Full policy summary shown in the consent chip tooltip (and incl. 2FA when active). */
function consentSummary(a: Agent): string {
  const parts = policySummary(a.access_policy, isOwnedByMe(a))
  if (twoFactorOn(a.capabilities)) parts.push(tr('mh.devMenu.twoFactor'))
  return parts.join(' · ')
}
async function onConsentModeChange(a: Agent, mode: ConsentMode) {
  if ((a.access_policy.consent_mode ?? 'prompt') === mode) return
  consentBusy.value = a.id
  try {
    await agentStore.updateAccessPolicy(rowTenantId(a), a.id, {
      ...a.access_policy,
      consent_mode: mode,
    })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    consentBusy.value = null
  }
}

/** FR-27 — do I own this device? Controlling your own device skips consent
 *  server-side, so the mode select above is inert for these rows unless
 *  `prompt_owner` is on. Only the owner sees the toggle: for anyone else the
 *  mode already applies, and an always-visible row explaining someone else's
 *  exemption would be noise. */
function isOwnedByMe(a: Agent): boolean {
  return !!auth.user?.id && a.owner_user_id === auth.user.id
}

async function onPromptOwnerChange(a: Agent, prompt_owner: boolean) {
  if ((a.access_policy.prompt_owner ?? false) === prompt_owner) return
  consentBusy.value = a.id
  try {
    await agentStore.updateAccessPolicy(rowTenantId(a), a.id, {
      ...a.access_policy,
      prompt_owner,
    })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    consentBusy.value = null
  }
}

async function onInputModeChange(a: Agent, mode: 'free' | 'exclusive') {
  if ((a.access_policy.input_mode ?? 'free') === mode) return
  consentBusy.value = a.id
  try {
    await agentStore.updateAccessPolicy(rowTenantId(a), a.id, {
      ...a.access_policy,
      input_mode: mode,
    })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    consentBusy.value = null
  }
}

// FR-101 P4b-2b — `0` from the select is "none of its own" (stored as null),
// so the organization's limit alone applies.
async function onIdleMinutesChange(a: Agent, minutes: number) {
  const next = minutes > 0 ? minutes : null
  if ((a.access_policy.auto_terminate_idle_minutes ?? null) === next) return
  consentBusy.value = a.id
  try {
    await agentStore.updateAccessPolicy(rowTenantId(a), a.id, {
      ...a.access_policy,
      auto_terminate_idle_minutes: next,
    })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    consentBusy.value = null
  }
}

// FR-99 P3b — `never` from the select asks nothing (stored as null), so the
// device owner's own setting alone applies.
async function onLockOnEndChange(a: Agent, lock: LockOnEnd) {
  const next = lock === 'never' ? null : lock
  if ((a.access_policy.lock_on_end ?? null) === next) return
  consentBusy.value = a.id
  try {
    await agentStore.updateAccessPolicy(rowTenantId(a), a.id, {
      ...a.access_policy,
      lock_on_end: next,
    })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    consentBusy.value = null
  }
}

async function onRcOverlayChange(a: Agent, rc_overlay: boolean) {
  if ((a.access_policy.rc_overlay ?? false) === rc_overlay) return
  consentBusy.value = a.id
  try {
    await agentStore.updateAccessPolicy(rowTenantId(a), a.id, {
      ...a.access_policy,
      rc_overlay,
    })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    consentBusy.value = null
  }
}

// `mobile` is below md (< 960 px): phones and portrait tablets get the cards
// (one column on a phone, two from sm), wider screens the grid. `lgAndDown`
// (≤1280) drives the codec-chip rollup so mid-width viewports don't blow past
// the Actions column.
const { smAndDown: mobile, xs, lgAndDown } = useDisplay()
// FR-120 P3 — the page's dialogs of substance cover the screen below 600 px.
const { fullscreen } = useResponsiveDialog()
// FR-120 P4 — on a phone a card is one line until its head is tapped: the
// name, the OS, the status and one action (D2). Keyed by kind as well as id,
// as the cards are (an agent and a tunnel client never share a key).
const { isOpen: isCardOpenKey, toggle: toggleCardKey } = useOpenRows<string>()
const isCardOpen = (item: DeviceRow) => isCardOpenKey(`${item.kind}:${item.id}`)
const toggleCard = (item: DeviceRow) => toggleCardKey(`${item.kind}:${item.id}`)

// The cards have no v-data-table-server to fire @update:options, so below md a
// page change fetches here. Guarded by `mobile`: on the grid the table's
// options event is the one fetch per change, and a second one would
// double-load.
watch(gridPage, () => {
  if (mobile.value) fetchGrid()
})

const enrollDialogOpen = ref(false)
const enrollLoading = ref(false)
const enrollToken = ref<EnrollmentToken | null>(null)
const enrollError = ref<string | null>(null)

// Per-row copy-feedback for the agent-id copy button. Holds the id
// of the last-copied agent for 2 s so the row's mdi-content-copy
// icon swaps to mdi-check (and back) without us having to thread
// state through each row.
const copiedAgentId = ref<string | null>(null)
let copiedAgentIdTimer: ReturnType<typeof setTimeout> | null = null

const deleteDialogOpen = ref(false)
const deleteTarget = ref<Agent | null>(null)
const deleting = ref(false)

// S1a — operator-forced self-update. Per-row busy id + a transient
// notice rendered in the info alert at the top of the card.
const updateBusy = ref<string | null>(null)
const updateNotice = ref<string | null>(null)
const updateAllDialogOpen = ref(false)
const updatingAll = ref(false)

// FR-40 — overlay-key rotation (docs/fr/FR-40-overlay-key-rotation.md)
const rotateKeyDialogOpen = ref(false)
const rotateKeyTarget = ref<Agent | null>(null)
const rotateKeyBusy = ref<string | null>(null)

function openRotateKey(a: Agent) {
  rotateKeyTarget.value = a
  rotateKeyDialogOpen.value = true
}

async function doRotateKey() {
  const a = rotateKeyTarget.value
  if (!a) return
  rotateKeyBusy.value = a.id
  try {
    const res = await agentStore.rotateOverlayKey(rowTenantId(a), a.id)
    updateNotice.value = res.delivered
      ? tr('mh.dev.rotate.ordered', { name: deviceLabel(a) })
      : tr('mh.dev.rotate.queuedOffline', { name: deviceLabel(a) })
    rotateKeyDialogOpen.value = false
    await agentStore.fetchAgents(props.tenantId)
    fetchGrid()
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    rotateKeyBusy.value = null
  }
}

/** One chip per resolved state. The states are the SERVER's resolution
 *  (`key_rotation_view`) — the client only names them. */
function keyRotationChip(
  a: Agent,
): { color: string; icon: string; text: string; tooltip: string } | null {
  const kr = a.key_rotation
  if (!kr) return null
  switch (kr.state) {
    case 'queued':
      return {
        color: 'info',
        icon: 'mdi-key-chain',
        text: tr('mh.dev.kr.queued'),
        tooltip: tr('mh.dev.kr.queuedTip'),
      }
    case 'delivered':
      return {
        color: 'info',
        icon: 'mdi-key-chain',
        text: tr('mh.dev.kr.rotating'),
        tooltip: tr('mh.dev.kr.deliveredTip'),
      }
    case 'rotating':
      return {
        color: 'info',
        icon: 'mdi-key-chain',
        text: tr('mh.dev.kr.rotating'),
        tooltip: tr('mh.dev.kr.rotatingTip'),
      }
    case 'rotated':
      return {
        color: 'success',
        icon: 'mdi-key-change',
        text: tr('mh.dev.kr.rotated', { epoch: kr.report?.key_epoch ?? '?' }),
        tooltip: tr('mh.dev.kr.rotatedTip', { at: kr.report?.reported_at ?? '' }),
      }
    case 'reported_not_joined':
      return {
        color: 'error',
        icon: 'mdi-key-alert',
        text: tr('mh.dev.kr.notJoined'),
        tooltip:
          tr('mh.dev.kr.notJoinedTip'),
      }
    case 'refused':
      return {
        color: 'warning',
        icon: 'mdi-hand-back-left-outline',
        text: tr('mh.dev.kr.refused', { outcome: kr.report?.outcome ?? 'refused' }),
        tooltip: kr.report?.detail ?? tr('mh.dev.kr.refusedTip'),
      }
    case 'failed':
      return {
        color: 'error',
        icon: 'mdi-alert-circle-outline',
        text: tr('mh.dev.kr.failed'),
        tooltip:
          kr.report?.detail ??
          tr('mh.dev.kr.failedTip'),
      }
    case 'unsupported':
      return {
        color: 'grey',
        icon: 'mdi-update',
        text: tr('mh.dev.kr.old'),
        tooltip:
          tr('mh.dev.kr.oldTip'),
      }
    default:
      return null
  }
}

async function triggerUpdate(a: Agent) {
  updateBusy.value = a.id
  try {
    const delivered = await agentStore.triggerUpdate(rowTenantId(a), a.id)
    updateNotice.value = delivered
      ? tr('mh.dev.upd.pushed', { name: deviceLabel(a) })
      : tr('mh.dev.upd.offline', { name: deviceLabel(a) })
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    updateBusy.value = null
  }
}

// FR-67 P7 — devices that will not act on an update ordered from here, from
// their hellos: named in the dialog BEFORE the click, and greyed out on their
// own "Update now". The server refuses those pushes anyway (the source of
// truth); this only stops the dashboard promising what will not happen.
const wontUpdateHere = computed(() =>
  agentStore.agents
    .map((a) => ({ a, code: updateRefusal(a.capabilities) }))
    .filter((x) => x.code !== null),
)

function updateBlockedText(a: Agent | undefined | null): string | undefined {
  const code = updateRefusal(a?.capabilities)
  return code ? refusalShort(code) : undefined
}

async function doUpdateAll() {
  updatingAll.value = true
  try {
    const res = await agentStore.triggerUpdateAll(props.tenantId)
    const names = new Map(agentStore.agents.map((a) => [a.id, deviceLabel(a)]))
    const skipped = res.results.filter((r) => r.refused_code)
    let notice = tr('mh.dev.upd.pushedAll', { delivered: res.delivered, requested: res.requested })
    if (skipped.length > 0) {
      notice +=
        ' ' +
        tr('mh.dev.upd.skipped', {
          n: skipped.length,
          list: skipped
            .map((r) => `${names.get(r.agent_id) ?? r.agent_id} (${refusalShort(r.refused_code)})`)
            .join(', '),
        })
    }
    updateNotice.value = notice
    updateAllDialogOpen.value = false
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    updatingAll.value = false
  }
}

// Crash-reports modal state (Task 9 Phase 3). Re-fetches on open via
// the dialog's own watcher; no caching here.
const crashesDialogOpen = ref(false)
const crashesTarget = ref<Agent | null>(null)

function openCrashes(a: Agent) {
  crashesTarget.value = a
  crashesDialogOpen.value = true
}

// Logs-viewer modal state (rc.74). Same no-cache, fetch-on-open
// pattern as the crashes dialog — the AgentLogsDialog refetches the
// recent uploaded log batches each time it opens.
const logsDialogOpen = ref(false)
const logsTarget = ref<Agent | null>(null)

function openLogs(a: Agent) {
  logsTarget.value = a
  logsDialogOpen.value = true
}

// Fleet RPC — the device console and its policy editor. Same fetch-on-open
// pattern as the dialogs above; the console additionally reads the ORG
// kill-switch so it can explain a refusal before the operator types anything.
const consoleDialogOpen = ref(false)
const consoleTarget = ref<Agent | null>(null)

function openConsole(a: Agent) {
  consoleTarget.value = a
  consoleDialogOpen.value = true
}

const execPolicyDialogOpen = ref(false)
const execPolicyTarget = ref<Agent | null>(null)

function openExecPolicy(a: Agent) {
  execPolicyTarget.value = a
  execPolicyDialogOpen.value = true
}

const sshPolicyDialogOpen = ref(false)
const sshPolicyTarget = ref<Agent | null>(null)

function openSshPolicy(a: Agent) {
  sshPolicyTarget.value = a
  sshPolicyDialogOpen.value = true
}

const sshSessionsDialogOpen = ref(false)
const sshSessionsTarget = ref<Agent | null>(null)

function openSshSessions(a: Agent) {
  sshSessionsTarget.value = a
  sshSessionsDialogOpen.value = true
}

const twoFactorDialogOpen = ref(false)
const twoFactorTarget = ref<Agent | null>(null)

function openTwoFactor(a: Agent) {
  twoFactorTarget.value = a
  twoFactorDialogOpen.value = true
}

const remoteConfigDialogOpen = ref(false)
const remoteConfigTarget = ref<Agent | null>(null)

function openRemoteConfig(a: Agent) {
  remoteConfigTarget.value = a
  remoteConfigDialogOpen.value = true
}

const zoneDialogOpen = ref(false)
const zoneDialogTarget = ref<Agent | null>(null)
const zoneDialogRow = ref<DeviceRow | null>(null)

function openZoneDialog(row: DeviceRow | null, a: Agent) {
  zoneDialogRow.value = row
  zoneDialogTarget.value = a
  zoneDialogOpen.value = true
}

const peerRelayDialogOpen = ref(false)
const peerRelayTarget = ref<Agent | null>(null)

function openPeerRelayPolicy(a: Agent) {
  peerRelayTarget.value = a
  peerRelayDialogOpen.value = true
}

/** The row badge for a device with a pending / refused / failed config
 *  request. `null` for `applied` and for devices nobody is managing — a
 *  steady-state chip on every row is noise that trains people to stop reading
 *  the row, and the states worth interrupting for are the ones that need
 *  someone to do something. */
function remoteConfigChip(
  a: Agent,
): { color: string; icon: string; text: string; tooltip: string } | null {
  const state = a.remote_config?.state
  switch (state) {
    case 'needs_restart':
      return {
        color: 'warning',
        icon: 'mdi-restart-alert',
        text: tr('mh.dev.rc.restart'),
        tooltip: tr('mh.dev.rc.restartTip'),
      }
    case 'refused':
      return {
        color: 'warning',
        icon: 'mdi-hand-back-left-outline',
        text: tr('mh.dev.rc.refused'),
        tooltip:
          a.remote_config?.report?.outcome === 'not_primary'
            ? tr('mh.dev.rc.notPrimary')
            : tr('mh.dev.rc.notOptedIn'),
      }
    case 'failed':
      return {
        color: 'error',
        icon: 'mdi-alert-circle-outline',
        text: tr('mh.dev.rc.failed'),
        tooltip: a.remote_config?.report?.detail ?? tr('mh.dev.rc.failedTip'),
      }
    case 'pending':
      return {
        color: 'info',
        icon: 'mdi-clock-outline',
        text: tr('mh.dev.rc.pending'),
        tooltip: tr('mh.dev.rc.pendingTip'),
      }
    case 'reports_unsupported':
    case 'push_unsupported':
      return {
        color: 'grey',
        icon: 'mdi-update',
        text: tr('mh.dev.rc.old'),
        tooltip:
          state === 'push_unsupported'
            ? tr('mh.dev.rc.oldPush')
            : tr('mh.dev.rc.oldReport'),
      }
    default:
      return null
  }
}

function osIcon(os: string) {
  switch (os?.toLowerCase?.()) {
    case 'linux': return 'mdi-linux'
    case 'macos': return 'mdi-apple'
    case 'windows': return 'mdi-microsoft-windows'
    case 'android': return 'mdi-android'
    case 'ios': return 'mdi-apple-ios'
    default: return 'mdi-desktop-classic'
  }
}

function fmtDate(iso: string): string {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString(String(locale.value))
  } catch {
    return iso
  }
}

function fmtRelative(iso: string): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const diff = Date.now() - d.getTime()
  if (diff < 0) return tr('mh.ago.now')
  const mins = Math.floor(diff / 60000)
  if (mins < 1) return tr('mh.ago.now')
  if (mins < 60) return tr('mh.ago.m', { n: mins })
  const hours = Math.floor(mins / 60)
  if (hours < 24) return tr('mh.ago.h', { n: hours })
  const days = Math.floor(hours / 24)
  if (days < 30) return tr('mh.ago.d', { n: days })
  const months = Math.floor(days / 30)
  if (months < 12) return tr('mh.ago.mo', { n: months })
  return tr('mh.ago.y', { n: Math.floor(months / 12) })
}

// FR-12 — `/devices?enroll=1` opens this dialog, so a tutorial step can land
// on the real thing instead of describing a button. The param is stripped
// immediately: opening MINTS a single-use enrollment token, and a bookmarked
// or refreshed URL must not keep minting them.
watch(
  () => route.query.enroll,
  (v) => {
    if (!v) return
    const { enroll: _dropped, ...rest } = route.query
    void router.replace({ query: rest })
    void openEnrollDialog()
  },
  { immediate: true },
)

// Bound as a click handler, so it takes no argument: Vue would pass the event.
async function openEnrollDialog() {
  enrollDialogOpen.value = true
  await mintEnrollToken(false, false)
}

/** FR-104 — the dialog's "also anchor" box: a new token, with or without the
 *  anchor claim. The one shown before stays valid until its own expiry. */
function reissueEnrollToken(anchor: boolean) {
  void mintEnrollToken(anchor, enrollToken.value?.gpu_server === true)
}

/** FR-139 — toggle the gpu_server claim on a fresh enrollment token. */
function reissueEnrollTokenGpu(gpuServer: boolean) {
  void mintEnrollToken(enrollToken.value?.anchor === true, gpuServer)
}

async function mintEnrollToken(anchor: boolean, gpuServer = false) {
  enrollLoading.value = true
  enrollToken.value = null
  enrollError.value = null
  try {
    enrollToken.value = await agentStore.issueEnrollmentToken(props.tenantId, {
      anchor,
      gpu_server: gpuServer,
    })
  } catch (e) {
    enrollError.value = (e as Error).message
  } finally {
    enrollLoading.value = false
  }
}

function isGpuServer(row: DeviceRow): boolean {
  return Boolean(row.gpu_server || agentFor(row)?.gpu_server)
}

function gpuDetectedHint(row: DeviceRow): string | null {
  const inv = row.gpu_inventory ?? agentFor(row)?.gpu_inventory
  if (!inv?.gpus?.length) return null
  const model = inv.gpus[0]?.name || 'GPU'
  return tr('mh.dev.gpuDetectedHint', { count: inv.gpus.length, model })
}

async function toggleGpuServer(agent: Agent) {
  const next = !agent.gpu_server
  try {
    await agentStore.setGpuServer(rowTenantId(agent), agent.id, next)
    deviceStore.patchRow({ id: agent.id, gpu_server: next })
  } catch (e) {
    snackbar.showError((e as Error).message)
  }
}

function closeEnrollDialog() {
  enrollDialogOpen.value = false
  enrollToken.value = null
}

/**
 * Copy an agent's hex ObjectId to the clipboard so the operator can
 * paste it into `mh forward --agent <hex>` (or any other
 * CLI / API call that needs the agent identifier).
 *
 * Surfaces transient success state via [`copiedAgentId`] for 2 s —
 * the row's copy button swaps to mdi-check during that window.
 *
 * Best-effort: a clipboard-write failure is logged but otherwise
 * silently swallowed; the operator can fall back to copying from
 * the tooltip (the full id is rendered in the row's `title`
 * attribute, so a long-hover surfaces it natively).
 */
function deviceCopyName(item: DeviceRow): string {
  return (item.name || '').trim() || (item.display_name || '').trim()
}

async function copyAgentId(value: string, key = value) {
  if (!value) return
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value)
    } else if (typeof document !== 'undefined' && document.body && typeof document.execCommand === 'function') {
      const ta = document.createElement('textarea')
      ta.value = value
      ta.setAttribute('readonly', '')
      ta.style.position = 'fixed'
      ta.style.opacity = '0'
      document.body.appendChild(ta)
      ta.select()
      const ok = document.execCommand('copy')
      ta.remove()
      if (!ok) throw new Error('execCommand copy failed')
    } else {
      return
    }
    copiedAgentId.value = key
    if (copiedAgentIdTimer !== null) {
      clearTimeout(copiedAgentIdTimer)
    }
    copiedAgentIdTimer = setTimeout(() => {
      copiedAgentId.value = null
      copiedAgentIdTimer = null
    }, 2000)
  } catch (err) {
    console.warn('copyAgentId: clipboard write failed', err)
  }
}

/**
 * Truncate a hex id to a 6-char prefix + ellipsis for inline display.
 * The full id is always available via the cell's `title` attribute
 * (long-press / hover tooltip) and the Copy button puts the full
 * value on the clipboard. Inline truncation keeps the Agents table
 * from blowing past the Actions column on mid-width viewports.
 */
function shortId(id: string): string {
  if (!id) return '—'
  if (id.length <= 8) return id
  return `${id.slice(0, 6)}…`
}

function confirmDelete(a: Agent) {
  deleteTarget.value = a
  deleteDialogOpen.value = true
}

async function performDelete() {
  if (!deleteTarget.value) return
  deleting.value = true
  const tidAtStart = props.tenantId
  try {
    const deletedId = deleteTarget.value.id
    await agentStore.deleteAgent(rowTenantId(deleteTarget.value), deletedId)
    if (settingsAgentId.value === deletedId) {
      settingsDrawerOpen.value = false
      settingsAgentId.value = null
    }
    deleteDialogOpen.value = false
    deleteTarget.value = null
    if (!agentsSectionDisposed && props.tenantId === tidAtStart) {
      void fetchGrid()
      void agentStore.fetchAgents(tidAtStart)
    }
  } finally {
    deleting.value = false
  }
}

// Owner reassignment (MANAGE_AGENTS). Resolve owner_user_id → a name via the
// tenant members, and pick a new owner from that list.
const reassignDialogOpen = ref(false)
const reassignTarget = ref<Agent | null>(null)
const reassignOwnerId = ref<string>('')
const reassignBusy = ref(false)
const memberSelectItems = computed(() => {
  const tid = reassignTarget.value ? rowTenantId(reassignTarget.value) : props.tenantId
  return agentStore.membersForTenant(tid).map((m) => ({
    title: m.display_name || m.nickname || m.user_id,
    value: m.user_id,
  }))
})
function openReassign(a: Agent) {
  reassignTarget.value = a
  reassignOwnerId.value = a.owner_user_id
  void agentStore.fetchTenantMembers(rowTenantId(a))
  reassignDialogOpen.value = true
}
async function confirmReassign() {
  if (!reassignTarget.value || !reassignOwnerId.value) return
  reassignBusy.value = true
  try {
    await agentStore.updateOwner(
      rowTenantId(reassignTarget.value),
      reassignTarget.value.id,
      reassignOwnerId.value,
    )
    reassignDialogOpen.value = false
    fetchGrid()
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    reassignBusy.value = false
  }
}

// Subnet routes (mesh subnet-router, Phase 2 — MANAGE_AGENTS). Edit the agent's
// advertised route CIDRs; the mesh longest-prefix-matches a LAN target IP
// against these. The draft is applied atomically on Save via a full-replace PUT.
const routesDialogOpen = ref(false)
const routesTarget = ref<Agent | null>(null)
const routesDraft = ref<string[]>([])
const routeInput = ref('')
const routeInputError = ref<string | null>(null)
const routesBusy = ref(false)

function openRoutes(a: Agent) {
  routesTarget.value = a
  routesDraft.value = [...(a.routes ?? [])]
  routeInput.value = ''
  routeInputError.value = null
  routesDialogOpen.value = true
}

/**
 * Validate a CIDR and return its canonical network form — IPv4 host bits are
 * masked to the network address, so `10.66.24.53/24` → `10.66.24.0/24`.
 * Returns null for anything that isn't valid CIDR notation: a bare IP (no
 * prefix), a bad octet, or an out-of-range prefix. IPv6 is validated loosely
 * and returned as-typed; the server canonicalizes authoritatively (both ends
 * share the same `ipnet` semantics). Mirrors `normalize_routes` in the API.
 */
function canonicalizeCidr(raw: string): string | null {
  const t = raw.trim()
  const m = t.match(/^([^/]+)\/(\d{1,3})$/)
  if (!m) return null
  const addr = m[1]!
  const prefix = Number(m[2])
  if (addr.includes(':')) {
    // IPv6 — loose check; the server has the authoritative parser.
    if (prefix < 0 || prefix > 128 || !/^[0-9a-fA-F:]+$/.test(addr)) return null
    return `${addr}/${prefix}`
  }
  const octets = addr.split('.')
  if (octets.length !== 4) return null
  if (!octets.every((o) => /^\d{1,3}$/.test(o) && Number(o) <= 255)) return null
  if (prefix < 0 || prefix > 32) return null
  const nums = octets.map((o) => Number(o))
  const bits = ((nums[0]! << 24) | (nums[1]! << 16) | (nums[2]! << 8) | nums[3]!) >>> 0
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  const net = (bits & mask) >>> 0
  const masked = [(net >>> 24) & 255, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join('.')
  return `${masked}/${prefix}`
}

function addRoute() {
  const canonical = canonicalizeCidr(routeInput.value)
  if (!canonical) {
    routeInputError.value = tr('mh.dev.routes.invalid')
    return
  }
  if (!routesDraft.value.includes(canonical)) {
    routesDraft.value.push(canonical)
  }
  routeInput.value = ''
  routeInputError.value = null
}

function removeRoute(cidr: string) {
  routesDraft.value = routesDraft.value.filter((r) => r !== cidr)
}

/** Advertised routes the agent proposed that aren't already in the draft —
 *  canonicalized + deduped so they compare cleanly against approved routes.
 *  Approving one moves it into the routes draft (and it drops off this list). */
const advertisedSuggestions = computed<string[]>(() => {
  const adv = routesTarget.value?.advertised_routes ?? []
  const seen = new Set(routesDraft.value)
  const out: string[] = []
  for (const raw of adv) {
    const c = canonicalizeCidr(raw)
    if (c && !seen.has(c) && !out.includes(c)) out.push(c)
  }
  return out
})

/** Approve an advertised CIDR (already canonical from `advertisedSuggestions`)
 *  into the routes draft; Save then persists it to the agent's approved routes. */
function approveAdvertised(cidr: string) {
  if (!routesDraft.value.includes(cidr)) {
    routesDraft.value.push(cidr)
  }
}

async function saveRoutes() {
  if (!routesTarget.value) return
  routesBusy.value = true
  try {
    await agentStore.updateRoutes(
      rowTenantId(routesTarget.value),
      routesTarget.value.id,
      routesDraft.value,
    )
    routesDialogOpen.value = false
  } catch (e) {
    agentStore.error = (e as Error).message
  } finally {
    routesBusy.value = false
  }
}

/** The two network-owned stores, loaded only where the server mounts `network`.
 *
 *  ⚠️ The TEMPLATE has always been gated (`v-if="caps.has('network')"`), but
 *  these fetches were not — so on a `remote` profile the devices page fired
 *  `/tenant/{id}/tunnel-client` and `/tenant/{id}/overlay-node` at a server
 *  that correctly does not mount them, collecting four 404s and four console
 *  errors on every visit. The server was right; the client was asking for
 *  doors it had already decided not to draw. FR-69 P9's rule is that the SPA
 *  gates on `/api/capabilities` — that has to cover what it FETCHES, not only
 *  what it renders. (Found by the FR-75 profile matrix, #1447.) */
function loadNetworkStores(tid: string) {
  if (!caps.has('network')) return
  overlayStore.fetchNodes(tid)
  tunnelClientStore.fetchTunnelClients(tid)
  void peerRelayStore.fetchSettings(tid)
  void networkZonesStore.fetchZones(tid)
}

onMounted(() => {
  attachGlobalListeners()
  if (guestFilterConfirmedDisallowed.value && gridAccess.value === 'guest') {
    gridAccess.value = null
  }
  // The GRID's own fetch fires from @update:options on mount; the cards have
  // no such event, so below md the first page is fetched here.
  if (mobile.value) fetchGrid()
  // The rich per-device stores the action menus and the cards' agent-only
  // fields read. Always own-only on the default Devices page.
  agentStore.fetchAgents(props.tenantId, { scope: 'own' })
  agentStore.fetchTenantMembers(props.tenantId)
  loadNetworkStores(props.tenantId)
  // FR-106 — the release list the "not updating" chip reads (cached 30 min).
  agentStore.fetchReleases()
})

watch(
  [() => auth.isSuperAdminWorkspace, () => pairing.generation],
  ([superAdmin, gen], [prevSuperAdmin, prevGen]) => {
    if (agentsSectionDisposed || !props.tenantId) return
    const superAdminChanged = superAdmin !== prevSuperAdmin
    const pairingChanged = gen !== prevGen
    if (!superAdminChanged && !pairingChanged) return
    gridScope.value = 'own'
    if (gridAccess.value === 'guest') {
      gridAccess.value = null
    }
    void agentStore.fetchAgents(props.tenantId, { scope: 'own' })
    void fetchGrid()
  },
)

watch(() => auth.user?.id ?? '', () => {
  pinnedManagementDeviceIds.value = new Set()
})

watch(() => props.tenantId, (tid) => {
  settingsDrawerOpen.value = false
  settingsAgentId.value = null
  pinnedManagementDeviceIds.value = new Set()
  if (tid) {
    gridSearch.value = ''
    selectedDeviceIds.value = []
    if (!isActive.value) {
      dirtyTenantWhileInactive = true
      gridResyncWantedVersion += 1
      return
    }
    dirtyTenantWhileInactive = false
    agentStore.fetchAgents(tid, { scope: 'own' })
    agentStore.fetchTenantMembers(tid)
    loadNetworkStores(tid)
    // Reset the grid to a clean first page for the new org.
    if (gridPage.value !== 1) gridPage.value = 1
    else fetchGrid()
  }
})
</script>

<style scoped>
/* Action column: keep it leftmost AND narrow so mid-width viewports never
   push it off-screen. Two icon buttons fit in ~96px. */
.agents-table :deep(th.agents-actions-col),
.agents-table :deep(td.agents-actions-col) {
  width: 96px;
  min-width: 96px;
  white-space: nowrap;
}

/* Never squeeze the columns into the viewport — every cell keeps its
   natural width and the WRAPPER scrolls horizontally.
   (House rule: wide tables scroll in their own container.) */
.agents-table :deep(.v-table__wrapper) {
  overflow-x: auto;
}
.agents-table :deep(table) {
  width: max-content;
  min-width: 100%;
}
.agents-table :deep(th),
.agents-table :deep(td) {
  white-space: nowrap;
}

/* FR-27 — the companion-version skew note. Warning-toned so it reads as
   "something here is behind", not as a second neutral fact next to the
   daemon version. */
/* The phone/tablet cards. Panel titles are one line — the policy summary
   truncates rather than pushing every card a line taller. */
.device-search--full {
  flex: 1 1 100%;
}
.device-card__head {
  min-width: 0;
}
.device-card__panels :deep(.v-expansion-panel-title) {
  min-height: 44px;
  padding: 8px 12px;
}
.device-card__panels :deep(.v-expansion-panel-title--active) {
  min-height: 44px;
}
.device-card__panels :deep(.v-expansion-panel-text__wrapper) {
  padding: 4px 12px 12px;
}
.device-card__panels :deep(.v-expansion-panel) {
  border-top: thin solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.device-card__panel-title {
  display: flex;
  align-items: baseline;
  gap: 8px;
  min-width: 0;
  overflow: hidden;
}
.device-card__panel-summary {
  min-width: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.device-card__facts {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr);
  column-gap: 12px;
  row-gap: 4px;
  margin: 0;
}
.device-card__facts dt {
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}
.device-card__facts dd {
  margin: 0;
  min-width: 0;
  overflow-wrap: anywhere;
}

.companion-skew {
  color: rgb(var(--v-theme-warning));
}

.device-version-badge {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 600;
  line-height: 1.3;
  letter-spacing: 0.01em;
  color: rgb(var(--v-theme-primary));
  background: rgba(var(--v-theme-primary), 0.14);
  border: 1px solid rgba(var(--v-theme-primary), 0.28);
  flex-shrink: 0;
  white-space: nowrap;
}
.device-version-badge.is-outdated {
  color: rgb(var(--v-theme-warning));
  background: rgba(var(--v-theme-warning), 0.16);
  border-color: rgba(var(--v-theme-warning), 0.34);
}
.device-guest-badge {
  font-weight: 600;
  letter-spacing: 0.01em;
  border: 1px solid rgba(var(--v-theme-warning), 0.34);
}
.device-manager-badge {
  font-weight: 600;
  letter-spacing: 0.01em;
  border: 1px solid rgba(var(--v-theme-primary), 0.28);
}

.device-owner-cell {
  display: flex;
  flex-direction: column;
  gap: 1px;
  line-height: 1.25;
}
.device-loc-cell {
  display: flex;
  flex-direction: column;
  gap: 2px;
  line-height: 1.25;
}
.device-loc-primary {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.device-loc-ip {
  display: inline-flex;
  align-items: center;
  line-height: 1.2;
}
.device-loc-copy {
  height: 18px !important;
  width: 18px !important;
}
.geo-code-pill {
  display: inline-block;
  padding: 0 5px;
  border-radius: 4px;
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 10px;
  font-weight: 600;
  line-height: 16px;
  letter-spacing: 0.4px;
  background: rgba(var(--v-theme-on-surface), 0.07);
  border: 1px solid rgba(var(--v-theme-on-surface), 0.14);
}
.device-quick-facets {
  min-height: 28px;
}
.device-facet-chip {
  font-weight: 500;
  cursor: pointer;
}
.device-facet-count {
  font-variant-numeric: tabular-nums;
  opacity: 0.78;
  font-size: 11px;
}
.device-batch-bar {
  background: rgba(var(--v-theme-primary), 0.06);
  border-color: rgba(var(--v-theme-primary), 0.24) !important;
}
.device-filters-popover {
  border: 1px solid rgba(var(--v-border-color), var(--v-border-opacity));
}
.agents-table :deep(tr.mh-row--focused) {
  background: rgba(var(--v-theme-primary), 0.1) !important;
}
</style>
