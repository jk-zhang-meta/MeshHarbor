<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <section class="vpn-surface vpn-subs-shell" data-testid="vpn-subscriptions-card">
    <!-- Card Header -->
    <div class="vpn-subs-head">
      <div class="d-flex align-center flex-wrap ga-2 min-width-0">
        <v-icon size="18" color="primary" class="flex-shrink-0">mdi-rss-box</v-icon>
        <h2 class="vpn-subs-title">
          {{ trOr('mh.vpn.subs.title', 'Subscriptions & Profiles', '订阅与配置') }}
        </h2>
        <v-chip
          size="x-small"
          variant="tonal"
          :color="isAutoActive ? 'primary' : 'secondary'"
          data-testid="vpn-sub-active-profile-chip"
        >
          {{ activeProfileDisplayName }}
        </v-chip>
        <v-chip
          v-if="reconcileStatusMeta"
          size="x-small"
          variant="tonal"
          :color="reconcileStatusMeta.color"
          class="mh-tabular"
          data-testid="vpn-sub-reconcile-status"
        >
          {{ reconcileStatusMeta.label }}
        </v-chip>
      </div>
      <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
        <v-btn
          size="x-small"
          variant="outlined"
          prepend-icon="mdi-sync"
          :loading="vpnStore.loadingUserMatrix || syncing"
          data-testid="vpn-sub-sync-btn"
          @click="syncNow"
        >
          {{ trOr('mh.vpn.subs.syncNow', 'Sync Now', '立即同步') }}
        </v-btn>
        <v-btn
          size="x-small"
          variant="tonal"
          color="primary"
          :prepend-icon="showAddForm ? 'mdi-close' : 'mdi-plus'"
          data-testid="vpn-sub-add-toggle"
          @click="toggleAddForm"
        >
          {{
            showAddForm
              ? trOr('common.cancel', 'Cancel', '取消')
              : trOr('mh.vpn.subs.addExternal', 'Add Subscription', '导入外部订阅')
          }}
        </v-btn>
      </div>
    </div>

    <v-alert
      v-if="actionError"
      type="error"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="vpn-sub-error-alert"
      @click:close="actionError = null"
    >
      {{ actionError }}
    </v-alert>

    <v-alert
      v-if="actionNotice"
      type="success"
      variant="tonal"
      density="compact"
      closable
      class="mb-3"
      data-testid="vpn-sub-notice-alert"
      @click:close="actionNotice = null"
    >
      {{ actionNotice }}
    </v-alert>

    <!-- PINNED TOP CARD: Auto-Synced Admin Subscription -->
    <div
      class="vpn-sub-auto-card"
      :class="{ 'vpn-sub-auto-card--active': isAutoActive }"
      data-testid="vpn-sub-auto-card"
    >
      <div class="vpn-sub-auto-top">
        <div class="d-flex align-center flex-wrap ga-2 min-width-0">
          <span class="vpn-sub-auto-name">
            {{ trOr('mh.vpn.subs.autoTitle', 'Admin Assigned (Auto)', '管理员下发订阅（自动同步）') }}
          </span>
          <v-chip
            size="x-small"
            variant="tonal"
            :color="autoStatusMeta.color"
            data-testid="vpn-sub-status-badge"
          >
            {{ autoStatusMeta.label }}
          </v-chip>
          <span
            class="vpn-sub-meta-pill mh-tabular"
            data-testid="vpn-sub-cell-count"
          >
            {{
              trOr(
                'mh.vpn.subs.assignedCells',
                '{count} Assigned Cells',
                '已分配 {count} 条线路单元',
                { count: assignedCellCount },
              )
            }}
          </span>
        </div>

        <v-btn
          size="x-small"
          :color="isAutoActive ? 'success' : 'primary'"
          :variant="isAutoActive ? 'tonal' : 'outlined'"
          :prepend-icon="isAutoActive ? 'mdi-check-circle-outline' : 'mdi-radiobox-blank'"
          :loading="vpnStore.savingCustomSubscriptions && switchingProfileId === 'auto'"
          :disabled="isAutoActive"
          data-testid="vpn-sub-profile-auto"
          @click="selectProfile('auto')"
        >
          {{
            isAutoActive
              ? trOr('mh.vpn.subs.activeProfile', 'Active', '当前使用')
              : trOr('mh.vpn.subs.useProfile', 'Use Profile', '切换使用')
          }}
        </v-btn>
      </div>

      <!-- Monthly Quota Bar + Reset Day + Expiry -->
      <div class="vpn-sub-quota-block">
        <div class="d-flex align-center justify-space-between flex-wrap ga-2 text-caption mh-tabular">
          <span class="font-weight-medium" data-testid="vpn-sub-quota-text">
            {{ quotaSummaryLabel }}
          </span>
          <div class="d-flex align-center flex-wrap ga-3 text-medium-emphasis">
            <span data-testid="vpn-sub-reset-day">
              {{
                trOr(
                  'mh.vpn.subs.resetDay',
                  'Resets on day {day}',
                  '每月 {day} 日重置',
                  { day: resetDay },
                )
              }}
            </span>
            <span data-testid="vpn-sub-expiry">
              {{ expiryLabel }}
            </span>
            <span v-if="speedCapLabel" class="mh-mono">
              {{ speedCapLabel }}
            </span>
          </div>
        </div>
        <v-progress-linear
          v-if="quotaPercent !== null"
          :model-value="quotaPercent"
          :color="quotaBarColor"
          height="6"
          rounded
          class="mt-2"
          data-testid="vpn-sub-quota-progress"
        />
      </div>

      <!-- 1-Click Copy Multi-Format Subscription URLs -->
      <div class="vpn-sub-links-row" data-testid="vpn-sub-copy-bar">
        <span class="vpn-sub-links-label">
          {{ trOr('mh.vpn.subs.copyUrlLabel', 'Copy Subscription URL:', '一键复制订阅链接：') }}
        </span>
        <div class="vpn-sub-links-pills">
          <v-btn
            v-for="fmt in SUBSCRIPTION_FORMATS"
            :key="fmt.key"
            size="x-small"
            :variant="copiedFormat === fmt.key ? 'tonal' : 'outlined'"
            :color="copiedFormat === fmt.key ? 'success' : undefined"
            :prepend-icon="copiedFormat === fmt.key ? 'mdi-check' : 'mdi-content-copy'"
            :disabled="!subscriptionUrlFor(fmt.key)"
            :title="subscriptionUrlFor(fmt.key) || trOr('mh.vpn.subs.urlUnavailable', 'Not available yet', '暂未生成')"
            :data-testid="`vpn-sub-copy-${fmt.key}`"
            @click="copySubscriptionFormat(fmt.key)"
          >
            {{ copiedFormat === fmt.key ? trOr('mh.vpn.subs.copied', 'Copied', '已复制') : fmt.label }}
          </v-btn>
        </div>
      </div>
    </div>

    <!-- INLINE ADD CUSTOM SUBSCRIPTION FORM (Clash Verge Parity) -->
    <div
      v-if="showAddForm"
      class="vpn-sub-add-panel mt-3"
      data-testid="vpn-sub-add-form"
    >
      <div class="text-caption font-weight-semibold mb-2">
        {{ trOr('mh.vpn.subs.addFormTitle', 'Import External Subscription URL', '导入外部 Clash / 通用订阅链接') }}
      </div>
      <v-row dense>
        <v-col cols="12" sm="4">
          <v-text-field
            v-model="newProfileName"
            density="compact"
            variant="outlined"
            hide-details
            :label="trOr('mh.vpn.subs.profileName', 'Profile Name', '配置名称')"
            :placeholder="trOr('mh.vpn.subs.profileNamePlaceholder', 'e.g. Airport Backup', '例如 备用机场订阅')"
            data-testid="vpn-sub-add-name"
          />
        </v-col>
        <v-col cols="12" sm="6">
          <v-text-field
            v-model="newProfileUrl"
            density="compact"
            variant="outlined"
            hide-details
            class="mh-mono"
            :label="trOr('mh.vpn.subs.profileUrl', 'Subscription URL', '订阅地址 (HTTPS)')"
            placeholder="https://example.com/sub?token=..."
            data-testid="vpn-sub-add-url"
            @keydown.enter.prevent="addCustomProfile"
          />
        </v-col>
        <v-col cols="12" sm="2" class="d-flex align-center">
          <v-btn
            block
            size="small"
            color="primary"
            variant="flat"
            :loading="vpnStore.savingCustomSubscriptions && addingProfile"
            data-testid="vpn-sub-add-submit"
            @click="addCustomProfile"
          >
            {{ trOr('mh.vpn.subs.importBtn', 'Import', '导入') }}
          </v-btn>
        </v-col>
      </v-row>
    </div>

    <!-- CUSTOM EXTERNAL SUBSCRIPTION PROFILES LIST -->
    <div class="vpn-sub-custom-section mt-3">
      <div class="d-flex align-center justify-space-between ga-2 mb-2">
        <span class="vpn-sub-section-label">
          {{ trOr('mh.vpn.subs.externalProfiles', 'Custom External Subscriptions', '自定义外部订阅') }}
        </span>
        <span class="vpn-sub-meta-pill mh-tabular" data-testid="vpn-sub-custom-count">
          {{ vpnStore.customSubscriptions.length }}
        </span>
      </div>

      <div
        v-if="vpnStore.customSubscriptions.length"
        class="vpn-sub-profile-list"
        data-testid="vpn-sub-custom-list"
      >
        <div
          v-for="item in vpnStore.customSubscriptions"
          :key="item.id"
          class="vpn-sub-profile-row"
          :class="{
            'vpn-sub-profile-row--active': vpnStore.activeSubscriptionProfileId === item.id,
            'vpn-sub-profile-row--disabled': !item.enabled,
          }"
          :data-testid="`vpn-sub-custom-row-${item.id}`"
        >
          <div class="min-width-0 flex-grow-1">
            <div class="d-flex align-center flex-wrap ga-2">
              <span class="vpn-sub-profile-name text-truncate">{{ item.name }}</span>
              <v-chip
                v-if="vpnStore.activeSubscriptionProfileId === item.id"
                size="x-small"
                color="success"
                variant="tonal"
              >
                {{ trOr('mh.vpn.subs.activeProfile', 'Active', '当前使用') }}
              </v-chip>
              <span v-if="item.updated_at_ms" class="text-caption text-medium-emphasis mh-tabular">
                {{ formatUpdatedTime(item.updated_at_ms) }}
              </span>
            </div>
            <div class="text-caption text-medium-emphasis mh-mono text-truncate mt-0.5" :title="item.url">
              {{ item.url }}
            </div>
          </div>

          <div class="d-flex align-center flex-wrap ga-2 flex-shrink-0">
            <!-- Styled Apple Switch (role="switch") -->
            <button
              type="button"
              role="switch"
              class="vpn-apple-switch"
              :class="{ 'vpn-apple-switch--on': item.enabled }"
              :aria-checked="item.enabled"
              :aria-label="trOr('mh.vpn.subs.toggleEnabled', 'Toggle profile enabled', '启用或停用此订阅')"
              :disabled="vpnStore.savingCustomSubscriptions"
              :data-testid="`vpn-sub-toggle-${item.id}`"
              @click="toggleCustomEnabled(item.id)"
            >
              <span class="vpn-apple-switch-thumb" aria-hidden="true" />
            </button>

            <v-btn
              size="x-small"
              :color="vpnStore.activeSubscriptionProfileId === item.id ? 'success' : 'primary'"
              :variant="vpnStore.activeSubscriptionProfileId === item.id ? 'tonal' : 'outlined'"
              :disabled="!item.enabled || vpnStore.activeSubscriptionProfileId === item.id || vpnStore.savingCustomSubscriptions"
              :data-testid="`vpn-sub-activate-${item.id}`"
              @click="selectProfile(item.id)"
            >
              {{
                vpnStore.activeSubscriptionProfileId === item.id
                  ? trOr('mh.vpn.subs.activeProfile', 'Active', '当前使用')
                  : trOr('mh.vpn.subs.useProfile', 'Use', '使用')
              }}
            </v-btn>

            <v-btn
              icon="mdi-refresh"
              size="x-small"
              variant="text"
              :aria-label="trOr('mh.vpn.subs.refreshProfile', 'Refresh subscription', '刷新订阅')"
              :disabled="vpnStore.savingCustomSubscriptions"
              :data-testid="`vpn-sub-refresh-${item.id}`"
              @click="refreshCustomProfile(item.id)"
            />

            <v-btn
              icon="mdi-delete-outline"
              size="x-small"
              variant="text"
              color="error"
              :aria-label="trOr('mh.vpn.subs.removeProfile', 'Remove subscription', '删除订阅')"
              :disabled="vpnStore.savingCustomSubscriptions"
              :data-testid="`vpn-sub-remove-${item.id}`"
              @click="removeCustomProfile(item.id)"
            />
          </div>
        </div>
      </div>

      <div
        v-else
        class="vpn-sub-empty text-caption text-medium-emphasis"
        data-testid="vpn-sub-custom-empty"
      >
        {{
          trOr(
            'mh.vpn.subs.externalEmpty',
            'No external subscriptions added yet. Import a Clash / V2Ray / sing-box link to switch profiles anytime.',
            '暂未导入外部订阅。可随时导入 Clash / V2Ray / sing-box 订阅链接并一键切换配置。',
          )
        }}
      </div>
    </div>
  </section>
</template>

<script setup lang="ts">
import { computed, onUnmounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import {
  formatTrafficBytes,
  validateCustomSubscriptionUrl,
  type VpnCustomSubscriptionProfile,
  type VpnSubscriptionFormat,
} from '@/api/vpn'
import { useVpnStore } from '@/stores/vpn'

const props = defineProps<{
  tenantId: string
}>()

const emit = defineEmits<{
  (e: 'synced'): void
}>()

const SUBSCRIPTION_FORMATS: readonly { key: Exclude<VpnSubscriptionFormat, 'native'>; label: string }[] = [
  { key: 'clash', label: 'Clash / Mihomo' },
  { key: 'shadowrocket', label: 'Shadowrocket' },
  { key: 'v2ray', label: 'V2Ray' },
  { key: 'singbox', label: 'sing-box' },
]

const { t, te, locale } = useI18n()
const vpnStore = useVpnStore()

const showAddForm = ref(false)
const newProfileName = ref('')
const newProfileUrl = ref('')
const syncing = ref(false)
const addingProfile = ref(false)
const switchingProfileId = ref<string | null>(null)
const copiedFormat = ref<string | null>(null)
const actionError = ref<string | null>(null)
const actionNotice = ref<string | null>(null)
let copyTimer: ReturnType<typeof setTimeout> | null = null

function trOr(key: string, en: string, zh: string, params?: Record<string, unknown>): string {
  if (key && te(key)) return params ? t(key, params) : t(key)
  const raw = String(locale.value || '').toLowerCase().startsWith('zh') ? zh : en
  if (!params) return raw
  return raw.replace(/\{(\w+)\}/g, (_, k: string) => (params[k] != null ? String(params[k]) : ''))
}

const subscription = computed(() => vpnStore.userSubscription)
const limits = computed(() => vpnStore.userLimits)
const isAutoActive = computed(() => (vpnStore.activeSubscriptionProfileId || 'auto') === 'auto')

const activeProfileDisplayName = computed(() => {
  if (isAutoActive.value) {
    return trOr('mh.vpn.subs.autoShort', 'Admin Assigned (Auto)', '管理员订阅 (自动)')
  }
  const found = vpnStore.customSubscriptions.find(
    (p) => p.id === vpnStore.activeSubscriptionProfileId,
  )
  return found ? found.name : trOr('mh.vpn.subs.autoShort', 'Admin Assigned (Auto)', '管理员订阅 (自动)')
})

const reconcileStatusMeta = computed<{ color: string; label: string } | null>(() => {
  const gateways = vpnStore.manageableGateways ?? []
  const failedGw = gateways.find((g) => g.enabled && g.apply_state === 'failed')
  if (failedGw) {
    return {
      color: 'error',
      label: trOr('mh.vpn.subs.daemonFailed', 'Daemon Sync Failed', '端侧同步失败'),
    }
  }
  const pendingGw = gateways.find(
    (g) => g.enabled && (g.apply_state === 'pending' || g.applied_rev < g.desired_rev),
  )
  if (pendingGw) {
    return {
      color: 'warning',
      label: trOr('mh.vpn.subs.daemonPending', 'Syncing to Daemon…', '正在同步至端侧…'),
    }
  }
  const rev = vpnStore.subscriptionProfilesRevision || vpnStore.userMatrix?.revision || 0
  const appliedGw = gateways.find((g) => g.enabled && g.apply_state === 'applied')
  if (appliedGw) {
    return {
      color: 'success',
      label:
        rev > 0
          ? trOr('mh.vpn.subs.daemonAppliedRev', 'Synced · rev {rev}', '已同步 · 版本 {rev}', {
              rev,
            })
          : trOr('mh.vpn.subs.daemonApplied', 'Daemon Applied', '端侧已生效'),
    }
  }
  if (rev > 0) {
    return {
      color: 'info',
      label: trOr('mh.vpn.subs.profileRev', 'rev {rev}', '版本 {rev}', { rev }),
    }
  }
  return null
})

const assignedCellCount = computed(() => {
  if (vpnStore.userMatrix && Array.isArray(vpnStore.userMatrix.cells)) {
    return vpnStore.userAssignedCells.length
  }
  return vpnStore.exits.length
})

const effectiveExpiresAtMs = computed<number | null>(
  () => limits.value?.expires_at_ms ?? subscription.value?.expires_at_ms ?? null,
)

const isRevoked = computed(() => limits.value?.denial_reason === 'revoked')

const isSuspended = computed(() =>
  Boolean(
    limits.value?.suspended ||
      limits.value?.denial_reason === 'suspended' ||
      subscription.value?.suspended,
  ),
)

const isExpired = computed(() => {
  if (limits.value?.denial_reason === 'expired') return true
  const exp = effectiveExpiresAtMs.value
  return typeof exp === 'number' && Number.isFinite(exp) && exp > 0 && exp < Date.now()
})

const effectiveTrafficQuotaBytes = computed<number | null>(
  () => limits.value?.traffic_quota_bytes ?? subscription.value?.traffic_quota_bytes ?? null,
)

const effectiveTrafficUsedBytes = computed<number>(
  () => limits.value?.traffic_used_bytes ?? subscription.value?.traffic_used_bytes ?? 0,
)

const isQuotaExceeded = computed(() => {
  if (limits.value?.denial_reason === 'quota_exceeded') return true
  if (vpnStore.topology?.usage?.quota_exceeded) return true
  const quota = effectiveTrafficQuotaBytes.value
  return Boolean(quota && quota > 0 && effectiveTrafficUsedBytes.value >= quota)
})

const autoStatusMeta = computed(() => {
  if (isRevoked.value) {
    return {
      color: 'error',
      label: trOr('mh.vpn.subs.statusRevoked', 'Revoked', '已吊销'),
    }
  }
  if (isSuspended.value) {
    return {
      color: 'error',
      label: trOr('mh.vpn.subs.statusSuspended', 'Suspended', '已停用'),
    }
  }
  if (isExpired.value) {
    return {
      color: 'warning',
      label: trOr('mh.vpn.subs.statusExpired', 'Expired', '已过期'),
    }
  }
  if (isQuotaExceeded.value) {
    return {
      color: 'error',
      label: trOr('mh.vpn.subs.statusQuotaExceeded', 'Quota Exceeded', '流量已用尽'),
    }
  }
  return {
    color: 'success',
    label: trOr('mh.vpn.subs.statusActive', 'Active', '正常生效'),
  }
})

const quotaSummaryLabel = computed(() => {
  const used = formatTrafficBytes(effectiveTrafficUsedBytes.value)
  const quota = effectiveTrafficQuotaBytes.value
  if (quota && quota > 0) {
    return `${used} / ${formatTrafficBytes(quota)}`
  }
  return `${used} / ${trOr('mh.vpn.quota.unlimitedShort', 'Unlimited', '不限流量')}`
})

const quotaPercent = computed<number | null>(() => {
  const quota = effectiveTrafficQuotaBytes.value
  if (!quota || quota <= 0) return null
  const pct = Math.round((effectiveTrafficUsedBytes.value / quota) * 100)
  return Math.max(0, Math.min(100, pct))
})

const quotaBarColor = computed(() => {
  if (quotaPercent.value === null) return 'primary'
  if (quotaPercent.value >= 95) return 'error'
  if (quotaPercent.value >= 80) return 'warning'
  return 'primary'
})

const resetDay = computed(() => {
  const day = limits.value?.traffic_reset_day ?? subscription.value?.traffic_reset_day
  return typeof day === 'number' && day >= 1 && day <= 28 ? day : 1
})

const expiryLabel = computed(() => {
  const exp = effectiveExpiresAtMs.value
  if (!exp || exp <= 0) {
    return trOr('mh.vpn.subs.neverExpires', 'No expiry', '长期有效')
  }
  try {
    const iso = new Date(exp).toISOString().slice(0, 10)
    return trOr('mh.vpn.subs.expiresOn', 'Expires {date}', '到期 {date}', { date: iso })
  } catch {
    return trOr('mh.vpn.subs.neverExpires', 'No expiry', '长期有效')
  }
})

const speedCapLabel = computed(() => {
  const cap = limits.value?.speed_limit_mbps ?? subscription.value?.speed_limit_mbps
  return cap && cap > 0 ? `${cap} Mbps` : null
})

function subscriptionUrlFor(fmt: Exclude<VpnSubscriptionFormat, 'native'>): string | null {
  const rawUrls =
    vpnStore.userMatrix?.subscription?.urls ??
    subscription.value?.urls ??
    subscription.value?.sub_urls
  const url = rawUrls?.[fmt]
  return url && url.trim() ? url.trim() : null
}

function formatUpdatedTime(ms: number): string {
  try {
    return new Date(ms).toISOString().slice(0, 16).replace('T', ' ')
  } catch {
    return ''
  }
}

function toggleAddForm() {
  showAddForm.value = !showAddForm.value
  actionError.value = null
}

async function copySubscriptionFormat(fmt: Exclude<VpnSubscriptionFormat, 'native'>) {
  const url = subscriptionUrlFor(fmt)
  if (!url) return
  actionError.value = null
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(url)
    } else {
      throw new Error('Clipboard API unavailable')
    }
    if (copyTimer) clearTimeout(copyTimer)
    copiedFormat.value = fmt
    copyTimer = setTimeout(() => {
      copiedFormat.value = null
      copyTimer = null
    }, 1800)
  } catch {
    actionError.value = trOr('mh.vpn.subs.copyFailed', 'Could not copy subscription URL.', '无法复制订阅链接。')
  }
}

async function syncNow() {
  if (!props.tenantId) return
  syncing.value = true
  actionError.value = null
  actionNotice.value = null
  try {
    const [matrix] = await Promise.all([
      vpnStore.fetchUserMatrix(props.tenantId),
      vpnStore.fetchTopology(props.tenantId).catch(() => null),
    ])
    emit('synced')
    const rev = matrix?.profiles?.revision ?? matrix?.revision ?? vpnStore.subscriptionProfilesRevision
    actionNotice.value =
      rev > 0
        ? trOr(
            'mh.vpn.subs.syncedNoticeRev',
            'Subscription synced (rev {rev}).',
            '订阅已同步最新配置（版本 {rev}）。',
            { rev },
          )
        : trOr('mh.vpn.subs.syncedNotice', 'Subscription synced.', '订阅已同步最新配置。')
  } catch (err) {
    actionError.value = err instanceof Error ? err.message : String(err)
  } finally {
    syncing.value = false
  }
}

async function persistProfiles(nextActiveId: string, nextProfiles: VpnCustomSubscriptionProfile[]) {
  actionError.value = null
  actionNotice.value = null
  if (!vpnStore.userMatrixLoaded) {
    actionError.value = trOr(
      'mh.vpn.subs.notHydrated',
      'Subscription profiles have not finished loading yet. Refresh and try again.',
      '订阅列表尚未加载完成，请先刷新后重试。',
    )
    return
  }
  try {
    await vpnStore.saveCustomSubscriptions(props.tenantId, {
      active_subscription_id: nextActiveId,
      custom_subscriptions: nextProfiles,
      expected_revision: vpnStore.subscriptionProfilesRevision,
    })
    emit('synced')
  } catch (err) {
    actionError.value = err instanceof Error ? err.message : String(err)
  }
}

async function selectProfile(profileId: string) {
  switchingProfileId.value = profileId
  try {
    await persistProfiles(profileId, [...vpnStore.customSubscriptions])
  } finally {
    switchingProfileId.value = null
  }
}

async function addCustomProfile() {
  const validUrl = validateCustomSubscriptionUrl(newProfileUrl.value)
  if (!validUrl) {
    actionError.value = trOr(
      'mh.vpn.subs.invalidUrl',
      'Enter a valid HTTP or HTTPS subscription URL.',
      '请输入有效的 HTTP 或 HTTPS 订阅链接。',
    )
    return
  }
  let name = newProfileName.value.trim()
  if (!name) {
    try {
      name = new URL(validUrl).hostname
    } catch {
      name = 'Custom Profile'
    }
  }
  const id = `sub-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
  const nextProfile: VpnCustomSubscriptionProfile = {
    id,
    name,
    url: validUrl,
    updated_at_ms: Date.now(),
    enabled: true,
  }
  addingProfile.value = true
  try {
    const nextProfiles = [...vpnStore.customSubscriptions, nextProfile]
    await persistProfiles(vpnStore.activeSubscriptionProfileId || 'auto', nextProfiles)
    if (!actionError.value) {
      newProfileName.value = ''
      newProfileUrl.value = ''
      showAddForm.value = false
      actionNotice.value = trOr('mh.vpn.subs.addedNotice', 'Subscription imported.', '外部订阅已导入。')
    }
  } finally {
    addingProfile.value = false
  }
}

async function toggleCustomEnabled(profileId: string) {
  const nextProfiles = vpnStore.customSubscriptions.map((p) =>
    p.id === profileId ? { ...p, enabled: !p.enabled } : p,
  )
  const target = nextProfiles.find((p) => p.id === profileId)
  const nextActive =
    target && !target.enabled && vpnStore.activeSubscriptionProfileId === profileId
      ? 'auto'
      : vpnStore.activeSubscriptionProfileId || 'auto'
  await persistProfiles(nextActive, nextProfiles)
}

async function refreshCustomProfile(_profileId: string) {
  await syncNow()
}

async function removeCustomProfile(profileId: string) {
  const nextProfiles = vpnStore.customSubscriptions.filter((p) => p.id !== profileId)
  const nextActive =
    vpnStore.activeSubscriptionProfileId === profileId
      ? 'auto'
      : vpnStore.activeSubscriptionProfileId || 'auto'
  await persistProfiles(nextActive, nextProfiles)
}

onUnmounted(() => {
  if (copyTimer) {
    clearTimeout(copyTimer)
    copyTimer = null
  }
})
</script>

<style scoped>
.vpn-subs-shell {
  padding: 16px 18px;
}

.vpn-subs-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
  margin-bottom: 12px;
}

.vpn-subs-title {
  margin: 0;
  font-size: 0.96rem;
  font-weight: 600;
  letter-spacing: -0.015em;
}

.vpn-sub-auto-card {
  padding: 14px 16px;
  border-radius: 12px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgba(var(--v-theme-on-surface), 0.02);
  display: flex;
  flex-direction: column;
  gap: 12px;
  transition: border-color 140ms ease, background-color 140ms ease;
}

.vpn-sub-auto-card--active {
  border-color: rgba(var(--v-theme-primary), 0.42);
  background: rgba(var(--v-theme-primary), 0.04);
}

.vpn-sub-auto-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.vpn-sub-auto-name {
  font-size: 0.9rem;
  font-weight: 600;
  letter-spacing: -0.01em;
}

.vpn-sub-meta-pill {
  display: inline-flex;
  align-items: center;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 0.72rem;
  font-weight: 500;
  background: rgba(var(--v-theme-on-surface), 0.06);
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-sub-quota-block {
  padding: 10px 12px;
  border-radius: 9px;
  background: rgb(var(--v-theme-surface));
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.08));
}

.vpn-sub-links-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px 12px;
}

.vpn-sub-links-label {
  font-size: 0.76rem;
  font-weight: 500;
  color: rgba(var(--v-theme-on-surface), var(--v-medium-emphasis-opacity));
}

.vpn-sub-links-pills {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: 6px;
}

.vpn-sub-add-panel {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px dashed rgba(var(--v-theme-primary), 0.38);
  background: rgba(var(--v-theme-primary), 0.03);
}

.vpn-sub-section-label {
  font-size: 0.78rem;
  font-weight: 600;
  color: rgba(var(--v-theme-on-surface), 0.78);
}

.vpn-sub-profile-list {
  display: flex;
  flex-direction: column;
  gap: 8px;
}

.vpn-sub-profile-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 14px;
  padding: 10px 12px;
  border-radius: 10px;
  border: 1px solid var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.12));
  background: rgb(var(--v-theme-surface));
  transition: border-color 140ms ease, background-color 140ms ease;
}

.vpn-sub-profile-row--active {
  border-color: rgba(var(--v-theme-success), 0.45);
  background: rgba(var(--v-theme-success), 0.04);
}

.vpn-sub-profile-row--disabled {
  opacity: 0.62;
}

.vpn-sub-profile-name {
  font-size: 0.86rem;
  font-weight: 600;
}

.vpn-sub-empty {
  padding: 12px 14px;
  border-radius: 10px;
  border: 1px dashed var(--mh-hairline, rgba(var(--v-theme-on-surface), 0.14));
  text-align: center;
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

.vpn-apple-switch:disabled {
  opacity: 0.5;
  cursor: not-allowed;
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
