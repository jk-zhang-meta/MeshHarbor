<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<!--
  Dedicated Web UI Superadmin Console (`超管页面`).
  Accessible ANYTIME logged into a platform superadmin account (`auth.user?.is_platform_admin === true`),
  on BOTH normal `:443` browser logins AND PersonalWeb `:57006`.
  Queries `GET /api/tenant/{tid}/device?scope=all|others|guests&owner=...` into isolated local state
  so default own-only Devices views are never polluted.
-->
<template>
  <v-container fluid class="pa-3 pa-md-5 superadmin-view" data-testid="superadmin-view">
    <!-- Page Header -->
    <div class="d-flex align-start justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-w-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <h1 class="text-h5 text-md-h4 mb-0">{{ t('mh.superadmin.title') }}</h1>
          <v-chip
            size="x-small"
            color="primary"
            variant="tonal"
            prepend-icon="mdi-shield-crown-outline"
            data-testid="superadmin-role-badge"
          >
            {{ t('mh.superadmin.badge') }}
          </v-chip>
        </div>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.superadmin.subtitle') }}
        </p>
      </div>
      <div class="d-flex align-center flex-wrap ga-2">
        <v-btn
          size="small"
          variant="outlined"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="superadmin-refresh-btn"
          @click="refreshAll()"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          size="small"
          variant="tonal"
          color="primary"
          prepend-icon="mdi-console-network-outline"
          :disabled="loading || onlineSshTargets.length === 0"
          data-testid="superadmin-open-ssh-btn"
          @click="openHeaderSsh()"
        >
          {{ t('mh.sshDrawer.openBtn') }}
        </v-btn>
      </div>
    </div>

    <!-- 4-KPI Summary Strip (Apple Sequoia Grouped Inset Cards) -->
    <div class="sa-kpi-grid mb-4" data-testid="superadmin-kpi-grid">
      <button
        type="button"
        class="sa-kpi-card"
        :class="{ 'is-selected': activeScope === 'all' }"
        data-testid="sa-kpi-all"
        @click="selectScope('all')"
      >
        <div class="sa-kpi-label">{{ t('mh.superadmin.kpi.all') }}</div>
        <div class="sa-kpi-value mh-tabular">{{ tabCounts.all }}</div>
        <div class="sa-kpi-sub text-caption text-medium-emphasis">
          {{ t('mh.superadmin.kpi.onlineCount', { n: summaryOnlineCount }) }}
        </div>
      </button>

      <button
        type="button"
        class="sa-kpi-card"
        :class="{ 'is-selected': activeScope === 'others' }"
        data-testid="sa-kpi-others"
        @click="selectScope('others')"
      >
        <div class="sa-kpi-label">{{ t('mh.superadmin.kpi.others') }}</div>
        <div class="sa-kpi-value mh-tabular">{{ tabCounts.others }}</div>
        <div class="sa-kpi-sub text-caption text-medium-emphasis">
          {{ t('mh.superadmin.kpi.accountsCount', { n: otherAccountsCount }) }}
        </div>
      </button>

      <button
        type="button"
        class="sa-kpi-card"
        :class="{ 'is-selected': activeScope === 'guests' }"
        data-testid="sa-kpi-guests"
        @click="selectScope('guests')"
      >
        <div class="sa-kpi-label">{{ t('mh.superadmin.kpi.guests') }}</div>
        <div class="sa-kpi-value mh-tabular">{{ tabCounts.guests }}</div>
        <div class="sa-kpi-sub text-caption text-medium-emphasis">
          {{ t('mh.superadmin.kpi.guestsHint') }}
        </div>
      </button>

      <div class="sa-kpi-card sa-kpi-card--static" data-testid="sa-kpi-filtered">
        <div class="sa-kpi-label">{{ t('mh.superadmin.kpi.matching') }}</div>
        <div class="sa-kpi-value mh-tabular">{{ total }}</div>
        <div class="sa-kpi-sub text-caption text-medium-emphasis">
          {{ t('mh.superadmin.kpi.onlineInView', { n: visibleOnlineCount }) }}
        </div>
      </div>
    </div>

    <v-alert
      v-if="notice"
      type="info"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="superadmin-notice"
      @click:close="notice = ''"
    >
      {{ notice }}
    </v-alert>

    <v-alert
      v-if="error"
      type="error"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="superadmin-error"
      @click:close="error = ''"
    >
      {{ error }}
    </v-alert>

    <!-- Main Grouped Surface: Category Tabs + Filters + Fleet Table/Cards -->
    <v-card variant="outlined" class="sa-main-card">
      <div class="sa-toolbar pa-3 pa-md-4">
        <!-- Category Tabs: 全部 / 其他账号 / 未登录 Guest -->
        <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-3">
          <v-btn-toggle
            :model-value="activeScope"
            mandatory
            density="compact"
            variant="outlined"
            divided
            class="mh-segmented"
            data-testid="superadmin-category-tabs"
            @update:model-value="(val) => selectScope(val as SuperadminScope)"
          >
            <v-btn value="all" size="small" data-testid="superadmin-tab-all">
              {{ t('mh.superadmin.tabs.all') }}
              <span class="sa-tab-count ml-1 mh-tabular">{{ tabCounts.all }}</span>
            </v-btn>
            <v-btn value="others" size="small" data-testid="superadmin-tab-others">
              {{ t('mh.superadmin.tabs.others') }}
              <span class="sa-tab-count ml-1 mh-tabular">{{ tabCounts.others }}</span>
            </v-btn>
            <v-btn value="guests" size="small" data-testid="superadmin-tab-guests">
              {{ t('mh.superadmin.tabs.guests') }}
              <span class="sa-tab-count ml-1 mh-tabular">{{ tabCounts.guests }}</span>
            </v-btn>
          </v-btn-toggle>

          <!-- Presence Segmented Toggle -->
          <v-btn-toggle
            v-model="presenceFilter"
            mandatory
            density="compact"
            variant="outlined"
            divided
            class="mh-segmented"
            data-testid="superadmin-presence-toggle"
          >
            <v-btn value="all" size="small" data-testid="sa-presence-all">
              {{ t('mh.superadmin.presence.all') }}
            </v-btn>
            <v-btn value="online" size="small" data-testid="sa-presence-online">
              {{ t('mh.superadmin.presence.online') }}
            </v-btn>
            <v-btn value="offline" size="small" data-testid="sa-presence-offline">
              {{ t('mh.superadmin.presence.offline') }}
            </v-btn>
          </v-btn-toggle>
        </div>

        <!-- Search + Per-Account Selector + OS Filter -->
        <div class="d-flex align-center flex-wrap ga-2">
          <v-text-field
            v-model="searchInput"
            density="compact"
            variant="outlined"
            hide-details
            clearable
            prepend-inner-icon="mdi-magnify"
            :placeholder="t('mh.superadmin.searchPlaceholder')"
            class="sa-search-field"
            data-testid="superadmin-search"
          />

          <v-autocomplete
            v-if="activeScope !== 'guests'"
            v-model="selectedOwner"
            :items="ownerItems"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            clearable
            prepend-inner-icon="mdi-account-outline"
            :label="t('mh.superadmin.accountFilterLabel')"
            class="sa-owner-select"
            data-testid="superadmin-owner-select"
            @click:clear="selectedOwner = null"
          />

          <v-select
            v-model="osFilter"
            :items="osItems"
            item-title="title"
            item-value="value"
            density="compact"
            variant="outlined"
            hide-details
            clearable
            prepend-inner-icon="mdi-laptop"
            :label="t('mh.superadmin.osFilterLabel')"
            class="sa-os-select"
            data-testid="superadmin-os-select"
          />

          <v-btn
            v-if="hasActiveFilters"
            size="small"
            variant="text"
            color="primary"
            prepend-icon="mdi-filter-off-outline"
            data-testid="superadmin-reset-filters"
            @click="resetFilters"
          >
            {{ t('mh.dev.filters.reset') }}
          </v-btn>
        </div>
      </div>

      <v-divider />
      <v-progress-linear v-if="loading" color="primary" indeterminate height="2" />

      <!-- Empty State -->
      <div
        v-if="!loading && rows.length === 0"
        class="pa-8 text-center"
        data-testid="superadmin-empty"
      >
        <v-icon size="36" class="text-medium-emphasis mb-2">mdi-monitor-off</v-icon>
        <div class="text-body-1 font-weight-medium">
          {{ emptyTitle }}
        </div>
        <div class="text-body-2 text-medium-emphasis mt-1">
          {{ t('mh.superadmin.emptyHint') }}
        </div>
      </div>

      <!-- Desktop Table (>= md) -->
      <div v-else-if="!mobile" class="sa-table-wrap">
        <v-table density="comfortable" class="sa-table" data-testid="superadmin-device-table">
          <thead>
            <tr>
              <th class="sa-col-actions">{{ t('mh.superadmin.col.actions') }}</th>
              <th>{{ t('mh.superadmin.col.device') }}</th>
              <th>{{ t('mh.superadmin.col.account') }}</th>
              <th>{{ t('mh.superadmin.col.status') }}</th>
              <th>{{ t('mh.superadmin.col.system') }}</th>
              <th>{{ t('mh.superadmin.col.network') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="item in rows"
              :key="`${item.kind}:${item.id}`"
              :data-testid="`sa-device-row-${item.id}`"
              :data-is-guest="item.is_guest ? 'true' : 'false'"
            >
              <!-- 1-Click Direct Actions: Remote Control, SSH, Exec, Manage -->
              <td class="sa-col-actions">
                <div class="d-flex align-center ga-1">
                  <v-btn
                    v-if="item.kind === 'agent'"
                    icon="mdi-remote-desktop"
                    size="small"
                    variant="tonal"
                    color="primary"
                    density="comfortable"
                    :disabled="loading || !item.is_online"
                    :to="loading ? undefined : { name: 'agent-remote', params: { tenantId: rowTenantId(item), agentId: item.id } }"
                    :title="t('mh.superadmin.action.remoteControl')"
                    :aria-label="`${t('mh.superadmin.action.remoteControl')} — ${deviceDisplayName(item)}`"
                    :data-testid="`sa-action-rc-${item.id}`"
                  />
                  <v-btn
                    v-if="item.kind === 'agent'"
                    icon="mdi-console-network-outline"
                    size="small"
                    variant="text"
                    density="comfortable"
                    :disabled="loading || !item.is_online"
                    :title="t('mh.superadmin.action.ssh')"
                    :aria-label="`${t('mh.superadmin.action.ssh')} — ${deviceDisplayName(item)}`"
                    :data-testid="`sa-action-ssh-${item.id}`"
                    @click="openSshForRow(item)"
                  />
                  <v-btn
                    v-if="item.kind === 'agent'"
                    icon="mdi-console"
                    size="small"
                    variant="text"
                    density="comfortable"
                    :disabled="loading || !item.is_online"
                    :loading="execLoadingAgentId === item.id"
                    :title="t('mh.superadmin.action.exec')"
                    :aria-label="`${t('mh.superadmin.action.exec')} — ${deviceDisplayName(item)}`"
                    :data-testid="`sa-action-exec-${item.id}`"
                    @click="openExecForRow(item)"
                  />
                  <v-btn
                    v-if="item.kind === 'agent'"
                    icon="mdi-tune"
                    size="small"
                    variant="text"
                    density="comfortable"
                    :disabled="loading"
                    :title="t('mh.superadmin.action.manage')"
                    :aria-label="`${t('mh.superadmin.action.manage')} — ${deviceDisplayName(item)}`"
                    :data-testid="`sa-action-manage-${item.id}`"
                    @click="openManageForRow(item)"
                  />
                </div>
              </td>

              <!-- Device Name + Tier / Guest Badges -->
              <td>
                <div class="d-flex align-center flex-wrap ga-1 py-1">
                  <span
                    class="mh-presence__dot mr-1"
                    :class="`mh-presence--${item.presence}`"
                    aria-hidden="true"
                  />
                  <span class="font-weight-medium text-body-2">{{ deviceDisplayName(item) }}</span>
                  <v-chip
                    v-if="item.is_guest"
                    size="x-small"
                    color="warning"
                    variant="tonal"
                    prepend-icon="mdi-badge-account-outline"
                    data-testid="sa-guest-badge"
                  >
                    {{ t('mh.superadmin.guestBadge') }}
                  </v-chip>
                  <v-chip
                    v-else-if="item.kind === 'agent'"
                    size="x-small"
                    variant="tonal"
                    :color="tierColor(item)"
                    :prepend-icon="tierIcon(item)"
                    :data-testid="`sa-tier-badge-${item.id}`"
                  >
                    {{ t(`mh.mgmtDevices.tier.${resolveDeviceTier(item)}`) }}
                  </v-chip>
                  <v-chip
                    v-if="item.gpu_server"
                    size="x-small"
                    color="info"
                    variant="tonal"
                    prepend-icon="mdi-expansion-card"
                  >
                    GPU
                  </v-chip>
                </div>
                <div
                  v-if="item.display_name && item.display_name !== item.name"
                  class="text-caption text-medium-emphasis mh-mono"
                >
                  {{ item.name }}
                </div>
              </td>

              <!-- Owner Account / Guest -->
              <td>
                <template v-if="item.is_guest">
                  <span class="text-body-2 text-medium-emphasis">
                    {{ t('mh.superadmin.guestAccountLabel') }}
                  </span>
                </template>
                <template v-else>
                  <div class="d-flex align-center flex-wrap ga-1">
                    <span class="text-body-2 font-weight-medium">{{ ownerLabel(item) }}</span>
                    <v-chip
                      v-if="item.owner_user_id && item.owner_user_id === auth.user?.id"
                      size="x-small"
                      variant="outlined"
                    >
                      {{ t('mh.accounts.badge.you') }}
                    </v-chip>
                  </div>
                  <div
                    v-if="ownerSubtext(item)"
                    class="text-caption text-medium-emphasis"
                  >
                    {{ ownerSubtext(item) }}
                  </div>
                </template>
              </td>

              <!-- Presence / Status -->
              <td>
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="item.presence === 'online' ? 'success' : item.presence === 'stale' ? 'warning' : undefined"
                >
                  {{ t(`mh.dev.presence.${item.presence}`) }}
                </v-chip>
              </td>

              <!-- OS + Version -->
              <td>
                <div class="d-flex align-center ga-1 text-body-2">
                  <v-icon size="16" class="text-medium-emphasis">{{ osIcon(item.os) }}</v-icon>
                  <span>{{ osLabel(item.os) }}</span>
                </div>
                <div v-if="item.version" class="text-caption text-medium-emphasis mh-mono">
                  v{{ formatDisplayVersion(item.version) }}
                </div>
              </td>

              <!-- Overlay IP / Public Location -->
              <td>
                <div v-if="item.overlay_ip" class="text-body-2 mh-mono">
                  {{ item.overlay_ip }}
                </div>
                <div class="text-caption text-medium-emphasis">
                  {{ networkSubtext(item) }}
                </div>
              </td>
            </tr>
          </tbody>
        </v-table>
      </div>

      <!-- Narrow / Mobile Card List (< md) -->
      <div v-else class="pa-3 d-flex flex-column ga-3" data-testid="superadmin-device-cards">
        <v-card
          v-for="item in rows"
          :key="`${item.kind}:${item.id}`"
          variant="outlined"
          class="pa-3 sa-mobile-card"
          :data-testid="`sa-device-row-${item.id}`"
        >
          <div class="d-flex align-center justify-space-between ga-2 mb-2">
            <div class="d-flex align-center ga-2 min-w-0">
              <span
                class="mh-presence__dot flex-shrink-0"
                :class="`mh-presence--${item.presence}`"
                aria-hidden="true"
              />
              <span class="font-weight-semibold text-body-2 text-truncate">
                {{ deviceDisplayName(item) }}
              </span>
            </div>
            <v-chip
              v-if="item.is_guest"
              size="x-small"
              color="warning"
              variant="tonal"
              data-testid="sa-guest-badge"
            >
              {{ t('mh.superadmin.guestBadge') }}
            </v-chip>
            <v-chip
              v-else-if="item.kind === 'agent'"
              size="x-small"
              variant="tonal"
              :color="tierColor(item)"
            >
              {{ t(`mh.mgmtDevices.tier.${resolveDeviceTier(item)}`) }}
            </v-chip>
          </div>
          <div class="text-caption text-medium-emphasis mb-3">
            {{ item.is_guest ? t('mh.superadmin.guestAccountLabel') : ownerLabel(item) }}
            · {{ osLabel(item.os) }}
            <template v-if="item.version"> · v{{ formatDisplayVersion(item.version) }}</template>
            <template v-if="item.overlay_ip"> · <span class="mh-mono">{{ item.overlay_ip }}</span></template>
          </div>
          <div v-if="item.kind === 'agent'" class="d-flex align-center flex-wrap ga-2">
            <v-btn
              size="x-small"
              variant="tonal"
              color="primary"
              prepend-icon="mdi-remote-desktop"
              :disabled="loading || !item.is_online"
              :to="loading ? undefined : { name: 'agent-remote', params: { tenantId: rowTenantId(item), agentId: item.id } }"
              :data-testid="`sa-action-rc-${item.id}`"
            >
              {{ t('mh.superadmin.action.remoteControl') }}
            </v-btn>
            <v-btn
              size="x-small"
              variant="outlined"
              prepend-icon="mdi-console-network-outline"
              :disabled="loading || !item.is_online"
              :data-testid="`sa-action-ssh-${item.id}`"
              @click="openSshForRow(item)"
            >
              {{ t('mh.superadmin.action.ssh') }}
            </v-btn>
            <v-btn
              size="x-small"
              variant="outlined"
              prepend-icon="mdi-console"
              :disabled="loading || !item.is_online"
              :loading="execLoadingAgentId === item.id"
              :data-testid="`sa-action-exec-${item.id}`"
              @click="openExecForRow(item)"
            >
              {{ t('mh.superadmin.action.exec') }}
            </v-btn>
            <v-btn
              size="x-small"
              variant="outlined"
              prepend-icon="mdi-tune"
              :disabled="loading"
              :data-testid="`sa-action-manage-${item.id}`"
              @click="openManageForRow(item)"
            >
              {{ t('mh.superadmin.action.manage') }}
            </v-btn>
          </div>
        </v-card>
      </div>

      <!-- Pagination Footer -->
      <div
        v-if="totalPages > 1"
        class="d-flex align-center justify-space-between flex-wrap ga-2 pa-3 sa-pager"
      >
        <span class="text-caption text-medium-emphasis mh-tabular">
          {{ t('mh.dev.pageRange', { first: pageFirst, last: pageLast, total }) }}
        </span>
        <v-pagination
          v-model="page"
          :length="totalPages"
          density="compact"
          :total-visible="5"
        />
      </div>
    </v-card>

    <!-- 1-Click SSH Terminal Drawer -->
    <SshTerminalDrawer
      v-if="sshDrawerOpen && sshTenantId"
      v-model="sshDrawerOpen"
      :tenant-id="sshTenantId"
      :targets="sshDrawerTargets"
      :initial-host-id="sshBatchIds[0] ?? null"
      :batch-target-ids="sshBatchIds"
    />

    <!-- 1-Click Exec Console Dialog (atomic tenantId + agent binding) -->
    <DeviceConsoleDialog
      v-if="execDialogOpen && execTarget"
      :model-value="execDialogOpen"
      :tenant-id="execTarget.tenantId"
      :agent="execTarget.agent"
      @update:model-value="onExecDialogModelValue"
    />

    <!-- 1-Click Manage Device Hub Drawer -->
    <DeviceHubDrawer
      v-if="hubOpen"
      v-model="hubOpen"
      :tenant-id="hubDevice?.tenantId || tenantId"
      :device="hubDevice"
      @open-ssh="(aid) => openSshFromHub(aid)"
      @upgrade="runUpgrade"
    />
  </v-container>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useDisplay } from 'vuetify'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { resolveDeviceTier } from '@/api/managementDevices'
import DeviceConsoleDialog from '@/components/admin/DeviceConsoleDialog.vue'
import DeviceHubDrawer, { type DeviceHubTarget } from '@/components/devices/DeviceHubDrawer.vue'
import SshTerminalDrawer from '@/components/ssh/SshTerminalDrawer.vue'
import { getPlatformAdapter } from '@/platform'
import type { Agent } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import type {
  DeviceListFacets,
  DeviceListResponse,
  DeviceOsFilter,
  DeviceOwnerFacet,
  DeviceRow,
} from '@/stores/devices'
import { useTenantStore } from '@/stores/tenant'
import { classifyDeviceClass, normalizeDeviceTag } from '@/utils/deviceTags'
import { formatDisplayVersion } from '@/utils/format'
import { localizeApiError } from '@/utils/localizedApiError'

type SuperadminScope = 'all' | 'others' | 'guests'
type PresenceMode = 'all' | 'online' | 'offline'

defineOptions({ name: 'SuperadminView' })

const { t } = useI18n()
const { mobile } = useDisplay()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const tenantStore = useTenantStore()

const tenantId = computed(() => String(route.params.tenantId || tenantStore.current?.id || ''))
const activeUserId = computed(() => auth.user?.id?.trim() || null)
const isAuthorizedSuperadmin = computed(() =>
  Boolean(auth.isAuthenticated && activeUserId.value && auth.isPlatformAdmin),
)

function parseScope(raw: unknown): SuperadminScope {
  if (raw === 'others' || raw === 'guests') return raw
  return 'all'
}
function parsePresence(raw: unknown): PresenceMode {
  if (raw === 'online' || raw === 'offline') return raw
  return 'all'
}
function parseStr(raw: unknown): string | null {
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

const activeScope = ref<SuperadminScope>(parseScope(route.query.tab ?? route.query.scope))
const presenceFilter = ref<PresenceMode>(parsePresence(route.query.presence))
const selectedOwner = ref<string | null>(
  (() => {
    if (activeScope.value === 'guests') return null
    const parsed = parseStr(route.query.owner ?? route.query.owner_user_id ?? route.query.user_id)
    if (activeScope.value === 'others' && parsed && parsed === auth.user?.id?.trim()) return null
    return parsed
  })(),
)
const osFilter = ref<DeviceOsFilter | null>(
  (() => {
    const v = parseStr(route.query.os)?.toLowerCase()
    return v === 'linux' || v === 'windows' || v === 'macos' || v === 'android' || v === 'ios'
      ? v
      : null
  })(),
)
const searchInput = ref<string | null>(parseStr(route.query.q) ?? '')
const debouncedSearch = ref<string>((searchInput.value ?? '').trim())

const page = ref(1)
const perPage = 50
const rows = ref<DeviceRow[]>([])
const total = ref(0)
const totalPages = ref(1)
const facets = ref<DeviceListFacets | null>(null)
const knownOwners = ref<DeviceOwnerFacet[]>([])
const tabCounts = ref<{ all: number; others: number; guests: number }>({
  all: 0,
  others: 0,
  guests: 0,
})
const summaryOnlineCount = ref(0)
const loading = ref(false)
const error = ref('')
const notice = ref('')

// Action dialogs / drawers
const sshDrawerOpen = ref(false)
const sshTenantId = ref('')
const sshBatchIds = ref<string[]>([])
const execDialogOpen = ref(false)
const execTarget = ref<{ tenantId: string; agent: Agent } | null>(null)
const execLoadingAgentId = ref<string | null>(null)
const hubOpen = ref(false)
const hubDevice = ref<DeviceHubTarget | null>(null)

let fetchSeq = 0
let summarySeq = 0
let execReqSeq = 0
let viewDisposed = false
let skipNextPageWatch = false
let searchTimer: ReturnType<typeof setTimeout> | null = null

watch(searchInput, (val) => {
  if (searchTimer !== null) clearTimeout(searchTimer)
  searchTimer = setTimeout(() => {
    searchTimer = null
    debouncedSearch.value = (val ?? '').trim()
  }, 180)
})

function onExecDialogModelValue(open: boolean) {
  execDialogOpen.value = open
  if (!open) {
    execReqSeq += 1
    execTarget.value = null
    execLoadingAgentId.value = null
  }
}

const hasActiveFilters = computed(() =>
  Boolean(
    debouncedSearch.value ||
      selectedOwner.value ||
      presenceFilter.value !== 'all' ||
      osFilter.value,
  ),
)

const visibleOnlineCount = computed(() => rows.value.filter((r) => r.is_online).length)

const otherAccountsCount = computed(() => {
  const myId = auth.user?.id
  return knownOwners.value.filter((o) => !myId || o.user_id !== myId).length
})

const ownerItems = computed(() => {
  const myId = auth.user?.id
  const list = knownOwners.value.filter((o) =>
    activeScope.value === 'others' ? !myId || o.user_id !== myId : true,
  )
  const items = list.map((o) => {
    const primary = o.display_name?.trim() || o.username?.trim() || o.email?.trim() || o.user_id.slice(-6)
    const email = o.email?.trim()
    const label = email && email !== primary ? `${primary} (${email})` : primary
    return {
      title: `${label} · ${o.count}`,
      value: o.user_id,
    }
  })
  if (selectedOwner.value && !items.some((i) => i.value === selectedOwner.value)) {
    items.push({ title: selectedOwner.value.slice(-6), value: selectedOwner.value })
  }
  return items
})

const osItems = computed(() => [
  { title: 'macOS', value: 'macos' },
  { title: 'Windows', value: 'windows' },
  { title: 'Linux', value: 'linux' },
  { title: 'Android', value: 'android' },
  { title: 'iOS', value: 'ios' },
])

const emptyTitle = computed(() => {
  if (hasActiveFilters.value) return t('mh.superadmin.emptyFiltered')
  if (activeScope.value === 'guests') return t('mh.superadmin.emptyGuests')
  if (activeScope.value === 'others') return t('mh.superadmin.emptyOthers')
  return t('mh.superadmin.emptyAll')
})

const pageFirst = computed(() => (total.value === 0 ? 0 : (page.value - 1) * perPage + 1))
const pageLast = computed(() => Math.min(page.value * perPage, total.value))

function rowTenantId(row: DeviceRow): string {
  return row.tenant_id || tenantId.value
}

function toHubTarget(row: DeviceRow): DeviceHubTarget {
  const tags = Array.isArray(row.tags) ? row.tags.map(normalizeDeviceTag) : []
  return {
    id: row.id,
    name: deviceDisplayName(row),
    tenantId: rowTenantId(row),
    online: Boolean(row.is_online || row.presence === 'online'),
    tags,
    deviceClass: classifyDeviceClass({
      os: row.os,
      tags,
      has_gpu: row.gpu_server,
      name: deviceDisplayName(row),
    }),
    canPowerControl: true,
    ownerLabel: row.is_guest ? t('mh.superadmin.guestBadge') : ownerLabel(row),
  }
}

const sshTargets = computed<DeviceHubTarget[]>(() =>
  rows.value.filter((r) => r.kind === 'agent').map(toHubTarget),
)

const sshDrawerTargets = computed<DeviceHubTarget[]>(() => {
  const list = [...sshTargets.value]
  if (hubDevice.value && !list.some((d) => d.id === hubDevice.value!.id)) {
    list.unshift(hubDevice.value)
  }
  return list
})

const onlineSshTargets = computed(() => sshTargets.value.filter((d) => d.online))

function deviceDisplayName(row: DeviceRow): string {
  return row.display_name?.trim() || row.name
}

function ownerLabel(row: DeviceRow): string {
  if (row.owner_display_name?.trim()) return row.owner_display_name.trim()
  if (row.owner_email?.trim()) return row.owner_email.trim()
  if (row.owner_username?.trim()) return row.owner_username.trim()
  if (row.owner_user_id) return row.owner_user_id.slice(-8)
  return '—'
}

function ownerSubtext(row: DeviceRow): string {
  const primary = ownerLabel(row)
  const parts: string[] = []
  if (row.owner_email?.trim() && row.owner_email.trim() !== primary) {
    parts.push(row.owner_email.trim())
  }
  if (row.tenant_name?.trim() && row.tenant_id && row.tenant_id !== tenantId.value) {
    parts.push(row.tenant_name.trim())
  }
  return parts.join(' · ')
}

function networkSubtext(row: DeviceRow): string {
  const parts: string[] = []
  if (row.public_ip) parts.push(row.public_ip)
  if (row.city && row.country_code) parts.push(`${row.city}, ${row.country_code}`)
  else if (row.country_code) parts.push(row.country_code)
  return parts.join(' · ') || '—'
}

function tierColor(row: DeviceRow): string | undefined {
  const tier = resolveDeviceTier(row)
  if (tier === 'management') return 'primary'
  if (tier === 'invited') return 'info'
  return undefined
}

function tierIcon(row: DeviceRow): string {
  const tier = resolveDeviceTier(row)
  if (tier === 'management') return 'mdi-shield-crown-outline'
  if (tier === 'invited') return 'mdi-account-arrow-right-outline'
  return 'mdi-laptop'
}

function osIcon(os?: string): string {
  switch ((os ?? '').toLowerCase()) {
    case 'macos':
    case 'darwin':
      return 'mdi-apple'
    case 'windows':
      return 'mdi-microsoft-windows'
    case 'linux':
      return 'mdi-linux'
    case 'android':
      return 'mdi-android'
    case 'ios':
      return 'mdi-cellphone'
    default:
      return 'mdi-laptop'
  }
}

function osLabel(os?: string): string {
  const map: Record<string, string> = {
    macos: 'macOS',
    darwin: 'macOS',
    windows: 'Windows',
    linux: 'Linux',
    android: 'Android',
    ios: 'iOS',
  }
  return map[(os ?? '').toLowerCase()] ?? os ?? '—'
}

function sortOwnerFacets(list: DeviceOwnerFacet[]): DeviceOwnerFacet[] {
  const map = new Map<string, DeviceOwnerFacet>()
  for (const o of list) {
    if (o.user_id) map.set(o.user_id, o)
  }
  return Array.from(map.values()).sort((a, b) => b.count - a.count)
}

function replaceOwners(incoming?: DeviceOwnerFacet[]) {
  if (!Array.isArray(incoming)) return
  knownOwners.value = sortOwnerFacets(incoming)
}

function updateOwnersFromScope(scope: SuperadminScope, incoming?: DeviceOwnerFacet[]) {
  if (!Array.isArray(incoming)) return
  if (scope === 'all') {
    knownOwners.value = sortOwnerFacets(incoming)
    return
  }
  if (scope === 'others') {
    const myId = activeUserId.value
    const retainedSelf = myId ? knownOwners.value.filter((o) => o.user_id === myId) : []
    knownOwners.value = sortOwnerFacets([...retainedSelf, ...incoming])
  }
}

function clearTableRowsForPendingQuery() {
  rows.value = []
  total.value = 0
  totalPages.value = 1
  facets.value = null
}

function closeActionDialogs() {
  execReqSeq += 1
  sshDrawerOpen.value = false
  sshTenantId.value = ''
  sshBatchIds.value = []
  execDialogOpen.value = false
  execTarget.value = null
  execLoadingAgentId.value = null
  hubOpen.value = false
  hubDevice.value = null
}

function clearPrivilegedState() {
  fetchSeq += 1
  summarySeq += 1
  if (searchTimer !== null) {
    clearTimeout(searchTimer)
    searchTimer = null
  }
  clearTableRowsForPendingQuery()
  knownOwners.value = []
  tabCounts.value = { all: 0, others: 0, guests: 0 }
  summaryOnlineCount.value = 0
  loading.value = false
  error.value = ''
  notice.value = ''
  closeActionDialogs()
}

function redirectAwayFromSuperadmin() {
  const tid = tenantId.value
  if (!auth.isAuthenticated || !auth.user) {
    void router.replace({ name: 'login' }).catch(() => {})
    return
  }
  if (tid) {
    void router.replace({ name: 'devices', params: { tenantId: tid } }).catch(() => {})
  } else {
    void router.replace({ name: 'my-devices' }).catch(() => {})
  }
}

function extractGuestFacetCount(f?: DeviceListFacets | null): number | null {
  if (!f) return null
  if (typeof f.guest === 'number') return f.guest
  const bucket = f.access?.find((b) => b.value.toLowerCase() === 'guest')
  return bucket ? bucket.count : null
}

function buildDeviceUrl(
  tid: string,
  opts: {
    scope: SuperadminScope
    page?: number
    perPage?: number
    owner?: string | null
    presence?: PresenceMode
    os?: DeviceOsFilter | null
    q?: string
  },
): string {
  const params = new URLSearchParams()
  params.set('scope', opts.scope)
  params.set('page', String(opts.page ?? 1))
  params.set('per_page', String(opts.perPage ?? perPage))
  if (opts.owner && opts.scope !== 'guests') {
    params.set('owner', opts.owner)
    params.set('owner_user_id', opts.owner)
  }
  if (opts.presence === 'online') params.set('presence', 'online')
  else if (opts.presence === 'offline') params.set('presence', 'unhealthy')
  if (opts.os) params.set('os', opts.os)
  if (opts.q?.trim()) params.set('q', opts.q.trim())
  return `/tenant/${encodeURIComponent(tid)}/device?${params.toString()}`
}

async function fetchSummaryCounts(tid: string) {
  if (!isAuthorizedSuperadmin.value || viewDisposed) return
  const startUserId = activeUserId.value
  const seq = ++summarySeq
  const [allRes, othersRes, guestsRes] = await Promise.allSettled([
    api.get<DeviceListResponse>(buildDeviceUrl(tid, { scope: 'all', page: 1, perPage: 1 })),
    api.get<DeviceListResponse>(buildDeviceUrl(tid, { scope: 'others', page: 1, perPage: 1 })),
    api.get<DeviceListResponse>(buildDeviceUrl(tid, { scope: 'guests', page: 1, perPage: 1 })),
  ])
  if (
    viewDisposed ||
    seq !== summarySeq ||
    tid !== tenantId.value ||
    !isAuthorizedSuperadmin.value ||
    activeUserId.value !== startUserId
  ) {
    return
  }
  if (allRes.status === 'fulfilled') {
    tabCounts.value.all = allRes.value.facets?.total ?? allRes.value.total
    summaryOnlineCount.value = allRes.value.facets?.online ?? summaryOnlineCount.value
    replaceOwners(allRes.value.owners)
    const guestFromFacet = extractGuestFacetCount(allRes.value.facets)
    if (guestFromFacet !== null && guestsRes.status !== 'fulfilled') {
      tabCounts.value.guests = guestFromFacet
    }
  }
  if (othersRes.status === 'fulfilled') {
    tabCounts.value.others = othersRes.value.total
    if (allRes.status !== 'fulfilled') {
      updateOwnersFromScope('others', othersRes.value.owners)
    }
  }
  if (guestsRes.status === 'fulfilled') {
    tabCounts.value.guests = guestsRes.value.total
  }
}

async function fetchDevices() {
  const tid = tenantId.value
  if (!tid || !isAuthorizedSuperadmin.value || viewDisposed) return
  const startUserId = activeUserId.value
  const scopeAtStart = activeScope.value
  const hadActiveFilters = hasActiveFilters.value
  const seq = ++fetchSeq
  loading.value = true
  error.value = ''
  const isCurrent = () =>
    !viewDisposed &&
    seq === fetchSeq &&
    tid === tenantId.value &&
    isAuthorizedSuperadmin.value &&
    activeUserId.value === startUserId
  try {
    const res = await api.get<DeviceListResponse>(
      buildDeviceUrl(tid, {
        scope: scopeAtStart,
        page: page.value,
        perPage,
        owner: selectedOwner.value,
        presence: presenceFilter.value,
        os: osFilter.value,
        q: debouncedSearch.value,
      }),
    )
    if (!isCurrent()) return
    rows.value = Array.isArray(res.items) ? res.items : []
    total.value = res.total ?? rows.value.length
    totalPages.value = Math.max(1, res.total_pages ?? 1)
    facets.value = res.facets ?? null

    if (!hadActiveFilters) {
      updateOwnersFromScope(scopeAtStart, res.owners)
      tabCounts.value[scopeAtStart] = res.total ?? rows.value.length
      if (scopeAtStart === 'all' && res.facets) {
        summaryOnlineCount.value = res.facets.online
        const guestCount = extractGuestFacetCount(res.facets)
        if (guestCount !== null) tabCounts.value.guests = guestCount
      }
    }
  } catch (e) {
    if (!isCurrent()) return
    // Fail closed: never retain stale rows/actions from a previous filter after a failed fetch.
    clearTableRowsForPendingQuery()
    error.value = localizeApiError(e, t, 'mh.superadmin.loadFailed')
  } finally {
    if (seq === fetchSeq) loading.value = false
  }
}

function syncQuery() {
  const query: Record<string, string> = {}
  if (activeScope.value !== 'all') query.tab = activeScope.value
  if (selectedOwner.value && activeScope.value !== 'guests') query.owner = selectedOwner.value
  if (presenceFilter.value !== 'all') query.presence = presenceFilter.value
  if (osFilter.value) query.os = osFilter.value
  if (debouncedSearch.value) query.q = debouncedSearch.value
  void router.replace({ query })
}

function selectScope(next: SuperadminScope) {
  if (activeScope.value === next) return
  activeScope.value = next
  if (next === 'guests') {
    selectedOwner.value = null
  } else if (next === 'others' && activeUserId.value && selectedOwner.value === activeUserId.value) {
    selectedOwner.value = null
  }
}

function resetFilters() {
  if (searchTimer !== null) {
    clearTimeout(searchTimer)
    searchTimer = null
  }
  searchInput.value = ''
  debouncedSearch.value = ''
  selectedOwner.value = null
  presenceFilter.value = 'all'
  osFilter.value = null
}

function refreshAll() {
  const tid = tenantId.value
  if (!tid || !isAuthorizedSuperadmin.value) return
  void fetchSummaryCounts(tid)
  void fetchDevices()
}

function resolveTargetTenantId(agentId?: string, explicitTenant?: string | null): string {
  const cleanExplicit = explicitTenant?.trim()
  if (cleanExplicit) return cleanExplicit
  if (agentId) {
    if (hubDevice.value?.id === agentId && hubDevice.value.tenantId?.trim()) {
      return hubDevice.value.tenantId.trim()
    }
    const matchedRow = rows.value.find((r) => r.id === agentId)
    if (matchedRow?.tenant_id?.trim()) return matchedRow.tenant_id.trim()
  }
  return tenantId.value
}

function openSshDrawer(batchIds: string[], targetTenant?: string | null) {
  if (loading.value || !isAuthorizedSuperadmin.value || batchIds.length === 0) return
  const resolvedTenant = resolveTargetTenantId(batchIds[0], targetTenant)
  if (!resolvedTenant) return
  sshTenantId.value = resolvedTenant
  sshBatchIds.value = batchIds
  sshDrawerOpen.value = true
}

function openHeaderSsh() {
  if (loading.value || !isAuthorizedSuperadmin.value) return
  const first = onlineSshTargets.value[0]
  if (!first) return
  openSshDrawer([first.id], first.tenantId || tenantId.value)
}

function openSshForRow(row: DeviceRow) {
  if (loading.value || !isAuthorizedSuperadmin.value) return
  openSshDrawer([row.id], rowTenantId(row))
}

function openSshFromHub(agentId: string) {
  if (loading.value || !isAuthorizedSuperadmin.value) return
  const targetTenant = resolveTargetTenantId(
    agentId,
    hubDevice.value?.id === agentId ? hubDevice.value.tenantId : null,
  )
  openSshDrawer([agentId], targetTenant)
}

async function openExecForRow(row: DeviceRow) {
  if (loading.value || !isAuthorizedSuperadmin.value) return
  const tid = rowTenantId(row)
  const expectedAgentId = row.id
  const startUserId = activeUserId.value
  if (!tid || !expectedAgentId || !startUserId) return

  const reqSeq = ++execReqSeq
  execLoadingAgentId.value = expectedAgentId
  execDialogOpen.value = false
  execTarget.value = null
  error.value = ''

  const isCurrentExec = () =>
    !viewDisposed &&
    reqSeq === execReqSeq &&
    isAuthorizedSuperadmin.value &&
    activeUserId.value === startUserId

  try {
    const resolved = await api.get<Agent>(
      `/tenant/${encodeURIComponent(tid)}/agent/${encodeURIComponent(expectedAgentId)}`,
    )
    if (!isCurrentExec()) return
    // Fail closed if the server response is missing or does not match (tenantId, agentId).
    const resolvedTenantId = resolved?.tenant_id?.trim() || tid
    if (!resolved || resolved.id !== expectedAgentId || resolvedTenantId !== tid) {
      error.value = t('mh.superadmin.execLoadFailed')
      return
    }
    execTarget.value = { tenantId: resolvedTenantId, agent: resolved }
    execDialogOpen.value = true
  } catch (e) {
    if (!isCurrentExec()) return
    execTarget.value = null
    execDialogOpen.value = false
    error.value = localizeApiError(e, t, 'mh.superadmin.execLoadFailed', {
      forbiddenKey: 'mh.superadmin.execForbidden',
    })
  } finally {
    if (reqSeq === execReqSeq) {
      execLoadingAgentId.value = null
    }
  }
}

function openManageForRow(row: DeviceRow) {
  if (loading.value || !isAuthorizedSuperadmin.value) return
  hubDevice.value = toHubTarget(row)
  hubOpen.value = true
}

async function runUpgrade(agentId: string) {
  if (loading.value || !isAuthorizedSuperadmin.value) return
  const startUserId = activeUserId.value
  const tid = resolveTargetTenantId(
    agentId,
    hubDevice.value?.id === agentId ? hubDevice.value.tenantId : null,
  )
  if (!tid || !startUserId) return
  try {
    const res = await getPlatformAdapter().ops.batchUpgradeAgents(tid, [agentId])
    if (viewDisposed || !isAuthorizedSuperadmin.value || activeUserId.value !== startUserId) {
      return
    }
    notice.value = t('mh.deviceTags.batchUpgradeResult', {
      delivered: res.delivered,
      requested: res.requested,
    })
  } catch (e) {
    if (viewDisposed || !isAuthorizedSuperadmin.value || activeUserId.value !== startUserId) {
      return
    }
    error.value = localizeApiError(e, t, 'mh.superadmin.upgradeFailed')
  }
}

function onAuthBoundaryEvent() {
  clearPrivilegedState()
  if (!isAuthorizedSuperadmin.value) {
    redirectAwayFromSuperadmin()
  }
}

watch(
  [activeScope, selectedOwner, presenceFilter, osFilter, debouncedSearch],
  () => {
    if (!isAuthorizedSuperadmin.value) return
    closeActionDialogs()
    clearTableRowsForPendingQuery()
    if (page.value !== 1) {
      skipNextPageWatch = true
      page.value = 1
    }
    syncQuery()
    void fetchDevices()
  },
)

watch(page, () => {
  if (skipNextPageWatch) {
    skipNextPageWatch = false
    return
  }
  if (!isAuthorizedSuperadmin.value) return
  closeActionDialogs()
  clearTableRowsForPendingQuery()
  void fetchDevices()
})

watch(
  [() => auth.isAuthenticated, () => auth.isPlatformAdmin, activeUserId],
  ([authed, isAdmin, uid], [, , prevUid]) => {
    if (!authed || !isAdmin || !uid) {
      clearPrivilegedState()
      redirectAwayFromSuperadmin()
      return
    }
    if (uid !== prevUid) {
      clearPrivilegedState()
      const ownerChanged = selectedOwner.value !== null
      if (ownerChanged) {
        selectedOwner.value = null
      }
      if (page.value !== 1) {
        skipNextPageWatch = true
        page.value = 1
      }
      if (tenantId.value) {
        void fetchSummaryCounts(tenantId.value)
        if (!ownerChanged) {
          void fetchDevices()
        }
      }
    }
  },
)

watch(tenantId, (tid) => {
  clearPrivilegedState()
  if (page.value !== 1) {
    skipNextPageWatch = true
    page.value = 1
  }
  if (!isAuthorizedSuperadmin.value) {
    redirectAwayFromSuperadmin()
    return
  }
  if (tid) {
    void fetchSummaryCounts(tid)
    void fetchDevices()
  }
})

onMounted(() => {
  if (typeof window !== 'undefined') {
    window.addEventListener('mh:account-cleared', onAuthBoundaryEvent)
    window.addEventListener('mh:session-ended', onAuthBoundaryEvent)
  }
  if (!isAuthorizedSuperadmin.value) {
    clearPrivilegedState()
    redirectAwayFromSuperadmin()
    return
  }
  if (tenantId.value) {
    void fetchSummaryCounts(tenantId.value)
    void fetchDevices()
  }
})

onBeforeUnmount(() => {
  viewDisposed = true
  clearPrivilegedState()
  if (typeof window !== 'undefined') {
    window.removeEventListener('mh:account-cleared', onAuthBoundaryEvent)
    window.removeEventListener('mh:session-ended', onAuthBoundaryEvent)
  }
})
</script>

<style scoped>
.superadmin-view {
  max-width: 1600px;
}

.sa-kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
  gap: 12px;
}

.sa-kpi-card {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  text-align: left;
  padding: 14px 16px;
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  cursor: pointer;
  transition:
    border-color 140ms ease-out,
    background-color 140ms ease-out,
    box-shadow 140ms ease-out;
}

.sa-kpi-card:hover {
  border-color: var(--mh-border-hover);
  box-shadow: var(--mh-card-shadow-hover);
}

.sa-kpi-card.is-selected {
  border-color: rgb(var(--v-theme-primary));
  background: var(--mh-tonal-primary-bg);
}

.sa-kpi-card--static {
  cursor: default;
}

.sa-kpi-card--static:hover {
  border-color: var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
}

.sa-kpi-label {
  font-size: 12px;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.66);
}

.sa-kpi-value {
  font-size: 26px;
  font-weight: 650;
  line-height: 1.25;
  margin-top: 4px;
  color: rgb(var(--v-theme-on-surface));
}

.sa-kpi-sub {
  margin-top: 2px;
}

.sa-main-card {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border-color: var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}

.sa-tab-count {
  opacity: 0.78;
  font-size: 11px;
}

.sa-search-field {
  min-width: 220px;
  flex: 1 1 260px;
  max-width: 380px;
}

.sa-owner-select {
  min-width: 210px;
  flex: 0 1 280px;
}

.sa-os-select {
  min-width: 150px;
  max-width: 200px;
}

.sa-table-wrap {
  width: 100%;
  overflow-x: auto;
}

.sa-table {
  min-width: 780px;
  background: transparent;
}

.sa-col-actions {
  width: 164px;
  min-width: 164px;
  white-space: nowrap;
}

.sa-mobile-card {
  border-radius: var(--mh-radius, 12px);
  background: var(--mh-tile-bg);
  border-color: var(--mh-hairline);
  box-shadow: var(--mh-tile-shadow);
}

.sa-pager {
  border-top: 1px solid var(--mh-hairline-subtle);
}

@media (prefers-reduced-motion: reduce) {
  .sa-kpi-card {
    transition: none;
  }
}
</style>
