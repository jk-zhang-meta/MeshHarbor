<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 platform-accounts-view" data-testid="platform-accounts-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div>
        <h1 class="text-h5 text-md-h4">{{ t('mh.accounts.title') }}</h1>
        <p class="text-body-2 text-medium-emphasis mt-1 mb-0">
          {{ t('mh.accounts.subtitle') }}
        </p>
      </div>
      <div class="d-flex align-center ga-2 flex-wrap">
        <v-btn
          variant="outlined"
          size="small"
          prepend-icon="mdi-refresh"
          :loading="loading"
          data-testid="accounts-refresh-btn"
          @click="loadAccounts"
        >
          {{ t('common.refresh') }}
        </v-btn>
        <v-btn
          color="primary"
          variant="flat"
          size="small"
          prepend-icon="mdi-account-plus-outline"
          data-testid="accounts-create-btn"
          @click="openCreateDialog"
        >
          {{ t('mh.accounts.createBtn') }}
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
      data-testid="accounts-notice"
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
      data-testid="accounts-error"
      @click:close="error = ''"
    >
      {{ error }}
    </v-alert>

    <!-- Search & Status Filter Bar -->
    <div class="d-flex align-center flex-wrap ga-3 mb-4">
      <v-text-field
        v-model="search"
        density="compact"
        variant="outlined"
        hide-details
        clearable
        prepend-inner-icon="mdi-magnify"
        :placeholder="t('mh.accounts.searchPlaceholder')"
        style="min-width: 240px; max-width: 360px"
        data-testid="accounts-search"
      />
      <v-chip-group v-model="statusFilter" mandatory selected-class="text-primary" data-testid="accounts-status-filter">
        <v-chip value="all" size="small" variant="outlined" data-testid="accounts-filter-all">
          {{ t('mh.accounts.filter.all') }} ({{ accounts.length }})
        </v-chip>
        <v-chip
          value="pending"
          size="small"
          variant="outlined"
          :color="pendingCount > 0 ? 'warning' : undefined"
          data-testid="accounts-filter-pending"
        >
          {{ t('mh.accounts.filter.pending') }} ({{ pendingCount }})
        </v-chip>
        <v-chip value="approved" size="small" variant="outlined" data-testid="accounts-filter-approved">
          {{ t('mh.accounts.filter.approved') }} ({{ approvedCount }})
        </v-chip>
        <v-chip value="suspended" size="small" variant="outlined" data-testid="accounts-filter-suspended">
          {{ t('mh.accounts.filter.suspended') }} ({{ suspendedCount }})
        </v-chip>
        <v-chip value="rejected" size="small" variant="outlined" data-testid="accounts-filter-rejected">
          {{ t('mh.accounts.filter.rejected') }} ({{ rejectedCount }})
        </v-chip>
      </v-chip-group>
    </div>

    <v-card variant="outlined">
      <v-progress-linear v-if="showLoadingBar" indeterminate color="primary" />
      <v-table density="comfortable" data-testid="accounts-table">
        <thead>
          <tr>
            <th>{{ t('mh.accounts.col.account') }}</th>
            <th>{{ t('mh.accounts.col.status') }}</th>
            <th>{{ t('mh.accounts.col.devices') }}</th>
            <th>{{ t('mh.accounts.col.vpnSub') }}</th>
            <th>{{ t('mh.accounts.col.created') }}</th>
            <th class="text-right">{{ t('mh.accounts.col.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="acc in filteredAccounts"
            :key="acc.user_id"
            :data-testid="`account-row-${acc.user_id}`"
          >
            <td>
              <div class="d-flex align-center ga-3 py-2">
                <v-avatar size="32" :color="acc.is_platform_admin ? 'primary' : 'surface-variant'">
                  <span class="text-caption font-weight-semibold">{{ accountInitial(acc) }}</span>
                </v-avatar>
                <div class="min-width-0">
                  <div class="d-flex align-center ga-1 flex-wrap">
                    <span class="font-weight-medium text-body-2">{{ acc.display_name || acc.username }}</span>
                    <v-chip v-if="acc.is_platform_admin" size="x-small" color="primary" variant="tonal">
                      {{ t('mh.accounts.badge.superAdmin') }}
                    </v-chip>
                    <v-chip v-if="acc.user_id === auth.user?.id" size="x-small" variant="outlined">
                      {{ t('mh.accounts.badge.you') }}
                    </v-chip>
                  </div>
                  <div class="text-caption text-medium-emphasis">
                    {{ acc.email }} · @{{ acc.username }}
                  </div>
                </div>
              </div>
            </td>
            <td>
              <v-chip size="x-small" variant="tonal" :color="statusColor(acc)" :data-testid="`account-status-${acc.user_id}`">
                {{ statusLabel(acc) }}
              </v-chip>
            </td>
            <td class="mh-tabular">
              {{ acc.device_count }}
            </td>
            <td>
              <div class="d-flex align-center ga-2 flex-wrap">
                <v-chip
                  size="x-small"
                  variant="tonal"
                  :color="vpnBadgeColor(acc)"
                >
                  {{ vpnBadgeLabel(acc) }}
                </v-chip>
                <span v-if="acc.vpn_subscription" class="text-caption text-medium-emphasis mh-tabular">
                  {{ formatBytes(acc.vpn_subscription.traffic_used_bytes) }}
                  <template v-if="acc.vpn_subscription.traffic_quota_bytes">
                    / {{ formatBytes(acc.vpn_subscription.traffic_quota_bytes) }}
                  </template>
                </span>
              </div>
            </td>
            <td class="text-caption text-medium-emphasis mh-tabular">
              {{ formatDate(acc.created_at) }}
            </td>
            <td class="text-right">
              <div class="d-flex align-center justify-end ga-1 flex-wrap">
                <template v-if="isPendingState(acc) && canManageAccount(acc)">
                  <v-btn
                    size="x-small"
                    color="primary"
                    variant="tonal"
                    prepend-icon="mdi-check"
                    :loading="busyUserId === acc.user_id"
                    :data-testid="`account-approve-${acc.user_id}`"
                    @click="reviewAccount(acc, 'approved')"
                  >
                    {{ t('mh.accounts.action.approve') }}
                  </v-btn>
                  <v-btn
                    size="x-small"
                    color="error"
                    variant="text"
                    prepend-icon="mdi-close"
                    :loading="busyUserId === acc.user_id"
                    :data-testid="`account-reject-${acc.user_id}`"
                    @click="reviewAccount(acc, 'rejected')"
                  >
                    {{ t('mh.accounts.action.reject') }}
                  </v-btn>
                </template>
                <v-btn
                  v-if="vpnTenantId"
                  size="x-small"
                  variant="tonal"
                  color="primary"
                  prepend-icon="mdi-shield-lock-outline"
                  :data-testid="`account-vpn-link-${acc.user_id}`"
                  :to="{
                    name: 'vpn',
                    params: { tenantId: vpnTenantId },
                    query: { admin: 'subscriptions', user: acc.user_id, user_id: acc.user_id },
                  }"
                >
                  {{ t('mh.accounts.action.vpnSub') }}
                </v-btn>
                <!-- 3-Axis By-Account Quick Jump across all features (?user_id=...) -->
                <v-menu v-if="vpnTenantId">
                  <template #activator="{ props: jumpProps }">
                    <v-btn
                      v-bind="jumpProps"
                      size="x-small"
                      variant="outlined"
                      prepend-icon="mdi-open-in-new"
                      :data-testid="`account-jump-menu-${acc.user_id}`"
                    >
                      {{ t('mh.accounts.action.inspectAccount') }}
                    </v-btn>
                  </template>
                  <v-list density="compact" min-width="210">
                    <v-list-item
                      prepend-icon="mdi-monitor-multiple"
                      :title="t('mh.nav.devices')"
                      :to="{ path: `/tenant/${vpnTenantId}/superadmin`, query: { owner: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-shield-lock-outline"
                      :title="t('nav.vpn')"
                      :to="{ path: `/tenant/${vpnTenantId}/vpn`, query: { admin: 'subscriptions', user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-router-wireless"
                      :title="t('mh.vpn.superAdmin.tabs.devicePanels')"
                      :data-testid="`account-jump-vpn-devices-${acc.user_id}`"
                      :to="{ path: `/tenant/${vpnTenantId}/vpn`, query: { admin: 'devices', user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-expansion-card"
                      :title="t('nav.gpuServers')"
                      :to="{ path: `/tenant/${vpnTenantId}/gpu`, query: { user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-radar"
                      :title="t('mh.monitoring.title')"
                      :to="{ path: `/tenant/${vpnTenantId}/monitoring/live`, query: { user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-web"
                      :title="t('mh.nav.publicIngress')"
                      :to="{ path: `/tenant/${vpnTenantId}/public-ingress`, query: { user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-share-variant-outline"
                      :title="t('mh.nav.sharing')"
                      :to="{ path: `/tenant/${vpnTenantId}/sharing`, query: { user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-transit-connection-variant"
                      :title="t('mh.forwards.title')"
                      :to="{ path: `/tenant/${vpnTenantId}/public-ingress`, query: { tab: 'forwards', user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-send-circle-outline"
                      :title="t('mh.quickDrop.title')"
                      :to="{ path: `/tenant/${vpnTenantId}/quickdrop`, query: { user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-clipboard-text-multiple-outline"
                      :title="t('mh.clipboard.title')"
                      :to="{ path: `/tenant/${vpnTenantId}/clipboard`, query: { user_id: acc.user_id } }"
                    />
                    <v-list-item
                      prepend-icon="mdi-bell-alert-outline"
                      :title="t('mh.alerts.title')"
                      :to="{ path: `/tenant/${vpnTenantId}/monitoring/alerts`, query: { user_id: acc.user_id } }"
                    />
                  </v-list>
                </v-menu>
                <v-menu v-if="canManageAccount(acc)">
                  <template #activator="{ props: menuProps }">
                    <v-btn
                      v-bind="menuProps"
                      icon="mdi-dots-vertical"
                      size="x-small"
                      variant="text"
                      :aria-label="t('mh.accounts.action.more')"
                      :data-testid="`account-menu-${acc.user_id}`"
                    />
                  </template>
                  <v-list density="compact" min-width="190">
                    <v-list-item
                      v-if="!acc.email_verified"
                      prepend-icon="mdi-email-fast-outline"
                      :title="t('mh.accounts.action.resendActivation')"
                      :data-testid="`account-resend-activation-${acc.user_id}`"
                      @click="resendActivation(acc)"
                    />
                    <v-list-item
                      prepend-icon="mdi-lock-reset"
                      :title="t('mh.accounts.action.resetPassword')"
                      :data-testid="`account-reset-pw-${acc.user_id}`"
                      @click="openResetPassword(acc)"
                    />
                    <v-list-item
                      v-if="acc.approval_state !== 'suspended'"
                      prepend-icon="mdi-account-off-outline"
                      :title="t('mh.accounts.action.suspend')"
                      :data-testid="`account-suspend-${acc.user_id}`"
                      @click="reviewAccount(acc, 'suspended')"
                    />
                    <v-list-item
                      v-if="acc.approval_state === 'suspended' || acc.approval_state === 'rejected'"
                      prepend-icon="mdi-account-check-outline"
                      :title="t('mh.accounts.action.enable')"
                      :data-testid="`account-enable-${acc.user_id}`"
                      @click="reviewAccount(acc, 'approved')"
                    />
                    <v-divider class="my-1" />
                    <v-list-item
                      prepend-icon="mdi-delete-outline"
                      base-color="error"
                      :title="t('mh.accounts.action.delete')"
                      :data-testid="`account-delete-${acc.user_id}`"
                      @click="openDeleteDialog(acc)"
                    />
                  </v-list>
                </v-menu>
              </div>
            </td>
          </tr>
          <tr v-if="!loading && filteredAccounts.length === 0">
            <td colspan="6" class="text-center py-6 text-medium-emphasis">
              {{ t('mh.accounts.empty') }}
            </td>
          </tr>
        </tbody>
      </v-table>
    </v-card>

    <!-- Create Account Dialog -->
    <v-dialog v-model="createOpen" max-width="460">
      <v-card data-testid="create-account-dialog">
        <v-card-title>{{ t('mh.accounts.createDialog.title') }}</v-card-title>
        <v-card-text>
          <p class="text-body-2 text-medium-emphasis mb-4">
            {{ t('mh.accounts.createDialog.hint') }}
          </p>
          <v-text-field
            v-model="createForm.email"
            :label="t('mh.accounts.createDialog.email')"
            type="email"
            variant="outlined"
            density="comfortable"
            class="mb-3"
            data-testid="create-account-email"
          />
          <v-text-field
            v-model="createForm.display_name"
            :label="t('mh.accounts.createDialog.displayName')"
            variant="outlined"
            density="comfortable"
            class="mb-3"
            data-testid="create-account-name"
          />
          <v-text-field
            v-model="createForm.password"
            :label="t('mh.accounts.createDialog.password')"
            type="password"
            variant="outlined"
            density="comfortable"
            :hint="t('mh.accounts.createDialog.passwordHint')"
            persistent-hint
            data-testid="create-account-password"
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" :disabled="saving" @click="createOpen = false">
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            color="primary"
            variant="flat"
            :loading="saving"
            :disabled="!canSubmitCreate"
            data-testid="create-account-submit"
            @click="submitCreateAccount"
          >
            {{ t('mh.accounts.createDialog.submit') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Reset Password Dialog -->
    <v-dialog v-model="resetPwOpen" max-width="440">
      <v-card v-if="targetAccount" data-testid="reset-password-dialog">
        <v-card-title>{{ t('mh.accounts.resetPwDialog.title') }}</v-card-title>
        <v-card-text>
          <p class="text-body-2 text-medium-emphasis mb-4">
            {{ t('mh.accounts.resetPwDialog.subtitle', { email: targetAccount.email }) }}
          </p>
          <v-text-field
            v-model="newPassword"
            :label="t('mh.accounts.resetPwDialog.newPassword')"
            type="password"
            variant="outlined"
            density="comfortable"
            :hint="t('mh.accounts.createDialog.passwordHint')"
            persistent-hint
            data-testid="reset-password-input"
          />
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" :disabled="saving" @click="resetPwOpen = false">
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            color="primary"
            variant="flat"
            :loading="saving"
            :disabled="newPassword.length < 8"
            data-testid="reset-password-submit"
            @click="submitResetPassword"
          >
            {{ t('mh.accounts.resetPwDialog.submit') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>

    <!-- Delete Account Confirmation Dialog -->
    <v-dialog v-model="deleteOpen" max-width="440">
      <v-card v-if="targetAccount" data-testid="delete-account-dialog">
        <v-card-title>{{ t('mh.accounts.deleteDialog.title') }}</v-card-title>
        <v-card-text>
          <p class="text-body-2">
            {{ t('mh.accounts.deleteDialog.body', { email: targetAccount.email }) }}
          </p>
        </v-card-text>
        <v-card-actions>
          <v-spacer />
          <v-btn variant="text" :disabled="saving" @click="deleteOpen = false">
            {{ t('common.cancel') }}
          </v-btn>
          <v-btn
            color="error"
            variant="flat"
            :loading="saving"
            data-testid="delete-account-confirm"
            @click="submitDeleteAccount"
          >
            {{ t('mh.accounts.action.delete') }}
          </v-btn>
        </v-card-actions>
      </v-card>
    </v-dialog>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  platformAccountsApi,
  type PlatformAccountItem,
} from '@/api/platformAccounts'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useViewActive } from '@/composables/useKeepAliveState'
import { useDelayedBusy } from '@/composables/useAsyncResource'

defineOptions({ name: 'PlatformAccountsView' })

type ReviewTargetState = 'approved' | 'rejected' | 'suspended'

const { t, locale } = useI18n()
const route = useRoute()
const auth = useAuthStore()
const tenantStore = useTenantStore()
const { isActive, onActivate, onDeactivate } = useViewActive()
let hasBeenDeactivated = false

const accounts = ref<PlatformAccountItem[]>([])
const loading = ref(false)
const showLoadingBar = useDelayedBusy(loading)
const saving = ref(false)
const busyUserId = ref<string | null>(null)
const error = ref('')
const notice = ref('')
const search = ref<string | null>('')
const statusFilter = ref<'all' | 'pending' | 'approved' | 'suspended' | 'rejected'>('all')

const createOpen = ref(false)
const createForm = reactive({ email: '', display_name: '', password: '' })
const resetPwOpen = ref(false)
const deleteOpen = ref(false)
const targetAccount = ref<PlatformAccountItem | null>(null)
const newPassword = ref('')

const vpnTenantId = computed(
  () =>
    auth.platformAccess?.tenant_id ||
    String(route.params.tenantId || '') ||
    tenantStore.current?.id ||
    tenantStore.tenants[0]?.id ||
    '',
)

function isPendingState(acc: PlatformAccountItem): boolean {
  return acc.approval_state === 'pending' || acc.approval_state === 'legacy_unreviewed'
}

function canManageAccount(acc: PlatformAccountItem): boolean {
  if (typeof acc.can_manage === 'boolean') return acc.can_manage
  return !acc.is_platform_admin && acc.user_id !== auth.user?.id
}

const pendingCount = computed(() => accounts.value.filter(isPendingState).length)
const approvedCount = computed(() => accounts.value.filter((a) => a.approval_state === 'approved').length)
const suspendedCount = computed(() => accounts.value.filter((a) => a.approval_state === 'suspended').length)
const rejectedCount = computed(() => accounts.value.filter((a) => a.approval_state === 'rejected').length)

const filteredAccounts = computed(() => {
  const q = (search.value ?? '').trim().toLowerCase()
  return accounts.value.filter((acc) => {
    if (statusFilter.value === 'pending' && !isPendingState(acc)) return false
    if (
      statusFilter.value !== 'all' &&
      statusFilter.value !== 'pending' &&
      acc.approval_state !== statusFilter.value
    ) {
      return false
    }
    if (!q) return true
    return (
      acc.email.toLowerCase().includes(q) ||
      acc.username.toLowerCase().includes(q) ||
      (acc.display_name || '').toLowerCase().includes(q)
    )
  })
})

const canSubmitCreate = computed(
  () => createForm.email.trim().includes('@') && createForm.password.length >= 8,
)

function accountInitial(acc: PlatformAccountItem): string {
  const label = (acc.display_name || acc.username || acc.email || '?').trim()
  return label.charAt(0).toUpperCase()
}

function statusColor(acc: PlatformAccountItem): string {
  switch (acc.approval_state) {
    case 'approved':
      return 'success'
    case 'pending':
    case 'legacy_unreviewed':
      return 'warning'
    case 'suspended':
      return 'error'
    case 'rejected':
      return 'default'
    default:
      return 'default'
  }
}

function statusLabel(acc: PlatformAccountItem): string {
  switch (acc.approval_state) {
    case 'approved':
      return t('mh.accounts.status.approved')
    case 'pending':
    case 'legacy_unreviewed':
      return t('mh.accounts.status.pending')
    case 'suspended':
      return t('mh.accounts.status.suspended')
    case 'rejected':
      return t('mh.accounts.status.rejected')
    default:
      return acc.approval_state
  }
}

function resolveVpnStatus(acc: PlatformAccountItem): string {
  const sub = acc.vpn_subscription
  if (!sub) return 'unconfigured'
  if (sub.effective_status) return sub.effective_status
  if (!sub.has_subscription) return 'unconfigured'
  if (sub.suspended) return 'suspended'
  if (sub.expires_at_ms && sub.expires_at_ms > 0 && sub.expires_at_ms <= Date.now()) return 'expired'
  if (sub.traffic_quota_bytes && sub.traffic_quota_bytes > 0 && sub.traffic_used_bytes >= sub.traffic_quota_bytes) {
    return 'quota_exceeded'
  }
  return 'active'
}

function vpnBadgeColor(acc: PlatformAccountItem): string {
  switch (resolveVpnStatus(acc)) {
    case 'active':
      return 'success'
    case 'suspended':
      return 'error'
    case 'expired':
    case 'quota_exceeded':
      return 'warning'
    default:
      return 'default'
  }
}

function vpnBadgeLabel(acc: PlatformAccountItem): string {
  switch (resolveVpnStatus(acc)) {
    case 'active':
      return t('mh.accounts.vpn.active')
    case 'suspended':
      return t('mh.accounts.vpn.suspended')
    case 'expired':
      return t('mh.accounts.vpn.expired')
    case 'quota_exceeded':
      return t('mh.accounts.vpn.quotaExceeded')
    default:
      return t('mh.accounts.vpn.unconfigured')
  }
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let v = bytes
  let idx = 0
  while (v >= 1024 && idx < units.length - 1) {
    v /= 1024
    idx += 1
  }
  return `${v >= 100 || idx === 0 ? Math.round(v) : v.toFixed(1)} ${units[idx]}`
}

function formatDate(iso: string): string {
  if (!iso) return '—'
  const ts = Date.parse(iso)
  if (!Number.isFinite(ts)) return iso
  return new Date(ts).toLocaleDateString(locale.value)
}

async function loadAccounts() {
  loading.value = true
  error.value = ''
  try {
    const res = await platformAccountsApi.list()
    accounts.value = Array.isArray(res.items) ? res.items : []
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.accounts.err.load')
  } finally {
    loading.value = false
  }
}

function openCreateDialog() {
  createForm.email = ''
  createForm.display_name = ''
  createForm.password = ''
  error.value = ''
  createOpen.value = true
}

async function submitCreateAccount() {
  if (!canSubmitCreate.value || saving.value) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const created = await platformAccountsApi.create({
      email: createForm.email.trim(),
      display_name: createForm.display_name.trim() || undefined,
      password: createForm.password,
    })
    createOpen.value = false
    notice.value = t('mh.accounts.notice.created', { email: created.email })
    await loadAccounts()
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.accounts.err.create')
  } finally {
    saving.value = false
  }
}

async function reviewAccount(acc: PlatformAccountItem, state: ReviewTargetState) {
  busyUserId.value = acc.user_id
  error.value = ''
  notice.value = ''
  try {
    await platformAccountsApi.review(acc.user_id, state, acc.approval_revision)
    const noticeKey =
      state === 'approved'
        ? 'mh.accounts.notice.approve'
        : state === 'rejected'
          ? 'mh.accounts.notice.reject'
          : 'mh.accounts.notice.suspend'
    notice.value = t(noticeKey, { email: acc.email })
    await loadAccounts()
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.accounts.err.action')
  } finally {
    busyUserId.value = null
  }
}

function openResetPassword(acc: PlatformAccountItem) {
  targetAccount.value = acc
  newPassword.value = ''
  error.value = ''
  resetPwOpen.value = true
}

async function resendActivation(acc: PlatformAccountItem) {
  busyUserId.value = acc.user_id
  error.value = ''
  notice.value = ''
  try {
    await platformAccountsApi.resendActivation(acc.user_id)
    notice.value = t('mh.accounts.notice.activationSent', { email: acc.email })
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.accounts.err.action')
  } finally {
    busyUserId.value = null
  }
}

async function submitResetPassword() {
  if (!targetAccount.value || newPassword.value.length < 8 || saving.value) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const email = targetAccount.value.email
    await platformAccountsApi.resetPassword(targetAccount.value.user_id, newPassword.value)
    resetPwOpen.value = false
    notice.value = t('mh.accounts.notice.passwordReset', { email })
    targetAccount.value = null
    newPassword.value = ''
    await loadAccounts()
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.accounts.err.action')
  } finally {
    saving.value = false
  }
}

function openDeleteDialog(acc: PlatformAccountItem) {
  targetAccount.value = acc
  error.value = ''
  deleteOpen.value = true
}

async function submitDeleteAccount() {
  if (!targetAccount.value || saving.value) return
  saving.value = true
  error.value = ''
  notice.value = ''
  try {
    const email = targetAccount.value.email
    await platformAccountsApi.deleteAccount(targetAccount.value.user_id)
    deleteOpen.value = false
    targetAccount.value = null
    notice.value = t('mh.accounts.notice.deleted', { email })
    await loadAccounts()
  } catch (e) {
    error.value = e instanceof Error ? e.message : t('mh.accounts.err.action')
  } finally {
    saving.value = false
  }
}

function syncStatusFilterFromRoute() {
  const val = String(route.query.status || '')
  if (val === 'pending' || val === 'approved' || val === 'suspended' || val === 'rejected' || val === 'all') {
    statusFilter.value = val
  }
}

watch(
  () => route.query.status,
  () => {
    if (!isActive.value) return
    syncStatusFilterFromRoute()
  },
  { immediate: true },
)

onDeactivate(() => {
  hasBeenDeactivated = true
})

onActivate(() => {
  if (!hasBeenDeactivated) return
  syncStatusFilterFromRoute()
  void loadAccounts()
})

onMounted(() => {
  void loadAccounts()
})
</script>
