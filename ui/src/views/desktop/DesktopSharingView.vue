<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 dshr-root" data-testid="desktop-sharing-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <span class="dshr-header-icon" aria-hidden="true">
            <SfIcon name="sharing" :size="17" />
          </span>
          <h1 class="text-h5 font-weight-semibold mb-0">{{ t('mh.sharing.title') }}</h1>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ t('mh.sharing.subtitle') }}
        </p>
      </div>
      <v-btn size="small" variant="outlined" prepend-icon="mdi-refresh" :loading="loading" @click="loadAll({ force: true })">
        {{ t('common.refresh') }}
      </v-btn>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <v-tabs v-model="tab" color="primary" density="compact" class="dshr-tabs mb-4">
      <v-tab value="received" prepend-icon="mdi-inbox-arrow-down-outline">
        {{ tr('他人分享给我', 'Shared With Me') }} ({{ received.length }})
      </v-tab>
      <v-tab value="sent" prepend-icon="mdi-share-variant-outline">
        {{ tr('我分享的设备', 'Shared By Me') }} ({{ sent.length }})
      </v-tab>
      <v-tab value="invitations" prepend-icon="mdi-key-variant">
        {{ tr('临时邀请码', 'Invitations') }} ({{ invitations.length }})
      </v-tab>
    </v-tabs>

    <v-card v-if="isTabSwitching" variant="outlined" class="dshr-card">
      <DesktopPageLoadingShell compact :loading-label="tabLoadingLabel" />
    </v-card>

    <!-- Tab 1: Received Shares -->
    <v-card v-else-if="renderedTab === 'received'" variant="outlined" class="dshr-card">
      <v-table v-if="received.length > 0" density="comfortable">
        <thead>
          <tr>
            <th>{{ tr('设备', 'Device') }}</th>
            <th>{{ tr('分享者', 'Owner') }}</th>
            <th>{{ tr('状态', 'Status') }}</th>
            <th class="text-right">{{ t('common.actions') }}</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in received" :key="s.id">
            <td class="font-weight-medium">{{ s.device_display_name || s.device_name || s.device_id }}</td>
            <td class="text-caption">{{ s.owner_username || s.owner_user_id || '—' }}</td>
            <td>
              <v-chip size="x-small" variant="tonal" :color="s.revoked_at_ms ? 'default' : 'success'">
                {{ s.revoked_at_ms ? tr('已撤销', 'Revoked') : tr('有效', 'Active') }}
              </v-chip>
            </td>
            <td class="text-right">
              <v-btn
                size="x-small"
                color="primary"
                variant="tonal"
                :disabled="Boolean(s.revoked_at_ms)"
                @click="openSharedRemote(s.id)"
              >
                {{ tr('远程连接', 'Connect') }}
              </v-btn>
            </td>
          </tr>
        </tbody>
      </v-table>
      <DesktopPageLoadingShell
        v-else-if="!initialResolved && !error"
        compact
        :loading-label="tr('正在加载收到的设备分享…', 'Loading shared devices…')"
      />
      <div v-else class="text-caption text-medium-emphasis text-center py-8">
        {{ tr('暂无收到的设备分享', 'No shared devices received yet.') }}
      </div>
    </v-card>

    <!-- Tab 2: Sent Shares + Quick Share Form -->
    <div v-else-if="renderedTab === 'sent'" class="d-flex flex-column ga-4">
      <v-card variant="outlined" class="pa-4 pa-md-5 dshr-card">
        <div class="text-subtitle-2 font-weight-semibold mb-3">
          {{ tr('分享我的一台设备', 'Share One of My Devices') }}
        </div>
        <v-row dense>
          <v-col cols="12" sm="4">
            <v-select
              v-model="shareForm.deviceId"
              :items="ownedItems"
              item-title="title"
              item-value="value"
              density="compact"
              variant="outlined"
              hide-details
              :label="tr('选择设备', 'Device')"
            />
          </v-col>
          <v-col cols="12" sm="4">
            <v-text-field
              v-model="shareForm.recipient"
              density="compact"
              variant="outlined"
              hide-details
              :label="tr('接收方邮箱或用户名', 'Recipient email or username')"
            />
          </v-col>
          <v-col cols="12" sm="4" class="d-flex align-center ga-2">
            <v-checkbox v-model="shareForm.desktopView" density="compact" hide-details :label="tr('观看', 'View')" />
            <v-checkbox v-model="shareForm.desktopControl" density="compact" hide-details :label="tr('控制', 'Control')" />
            <v-btn
              size="small"
              color="primary"
              variant="flat"
              class="ml-auto"
              :loading="saving"
              :disabled="!shareForm.deviceId || !shareForm.recipient.trim()"
              @click="createShare"
            >
              {{ tr('创建分享', 'Share') }}
            </v-btn>
          </v-col>
        </v-row>
      </v-card>

      <v-card variant="outlined" class="dshr-card">
        <v-table v-if="sent.length > 0" density="comfortable">
          <thead>
            <tr>
              <th>{{ tr('设备', 'Device') }}</th>
              <th>{{ tr('接收者', 'Recipient') }}</th>
              <th>{{ tr('状态', 'Status') }}</th>
              <th class="text-right">{{ t('common.actions') }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in sent" :key="s.id">
              <td class="font-weight-medium">{{ s.device_display_name || s.device_name || s.device_id }}</td>
              <td class="text-caption">{{ s.recipient_username || s.recipient_user_id || '—' }}</td>
              <td>
                <v-chip size="x-small" variant="tonal" :color="s.revoked_at_ms ? 'default' : 'success'">
                  {{ s.revoked_at_ms ? tr('已撤销', 'Revoked') : tr('有效', 'Active') }}
                </v-chip>
              </td>
              <td class="text-right">
                <v-btn
                  v-if="!s.revoked_at_ms"
                  size="x-small"
                  color="error"
                  variant="text"
                  @click="revokeShare(s)"
                >
                  {{ tr('撤销', 'Revoke') }}
                </v-btn>
              </td>
            </tr>
          </tbody>
        </v-table>
        <div v-else class="text-caption text-medium-emphasis text-center py-8">
          {{ tr('暂无发出的设备分享', 'No outgoing shares yet.') }}
        </div>
      </v-card>
    </div>

    <!-- Tab 3: Temporary Invitations Held by This Device -->
    <v-card v-else variant="outlined" class="pa-4 pa-md-5 dshr-card">
      <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
        <div class="text-subtitle-2 font-weight-semibold">
          {{ tr('本机当前持有的临时协助授权', 'Active Temporary Invitations on This Device') }}
        </div>
        <v-btn size="x-small" color="primary" variant="tonal" to="/onboarding?focus=join">
          {{ tr('输入邀请码加入', 'Join With Code') }}
        </v-btn>
      </div>
      <v-list v-if="invitations.length > 0" density="compact" class="dshr-list pa-0">
        <v-list-item v-for="inv in invitations" :key="inv.id" class="dshr-list-item">
          <v-list-item-title class="text-body-2 font-weight-medium">
            {{ inv.org_name || inv.id }}
          </v-list-item-title>
          <v-list-item-subtitle class="text-caption">
            {{ inv.features || '—' }}
          </v-list-item-subtitle>
          <template #append>
            <v-btn size="x-small" color="error" variant="text" @click="leaveInvite(inv.id)">
              {{ tr('退出授权', 'Leave') }}
            </v-btn>
          </template>
        </v-list-item>
      </v-list>
      <div v-else class="text-caption text-medium-emphasis text-center py-6">
        {{ tr('本机当前未加入任何临时邀请', 'No active temporary invitations held on this device.') }}
      </div>
    </v-card>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { fetchSwr, getCachedResource, invalidateSwrPrefix } from '@/composables/useAsyncResource'
import { scheduleAfterPaint, useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import { invokeDesktop, useDesktopContext } from '@/composables/useDesktopContext'
import SfIcon from '@/components/common/SfIcon.vue'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import {
  normalizeDesktopInvitations,
  type NormalizedDesktopInvitation,
  type RawDesktopInvitationsPayload,
} from '@/utils/desktopInvitations'

defineOptions({ name: 'DesktopSharingView' })

const SHARING_SWR_STALE_MS = 12_000
const KEY_RECEIVED = 'desktop:sharing:received'
const KEY_SENT = 'desktop:sharing:sent'
const KEY_OWNED = 'desktop:sharing:owned'
const KEY_INVITES = 'desktop:sharing:invites'

interface DesktopShareRow {
  id: string
  device_id: string
  device_name?: string
  device_display_name?: string
  owner_user_id?: string
  owner_username?: string
  recipient_user_id?: string
  recipient_username?: string
  revoked_at_ms?: number | null
  revision?: number
}

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const { isActive, onActivate, onDeactivate } = useViewActive()
const { contextEpoch } = useDesktopContext()

const tab = ref<'received' | 'sent' | 'invitations'>('received')
const { renderedTab, isSwitching: isTabSwitching, resetWarm: resetTabState } = useDeferredTab(tab, {
  trackWarm: false,
})
const tabLoadingLabel = computed(() => {
  if (tab.value === 'sent') return tr('正在加载我分享的设备…', 'Loading outgoing shares…')
  if (tab.value === 'invitations') return tr('正在加载临时邀请码…', 'Loading temporary invitations…')
  return tr('正在加载收到的设备分享…', 'Loading shared devices…')
})
const loading = ref(false)
const saving = ref(false)
const notice = ref('')
const error = ref('')

const received = ref<DesktopShareRow[]>([])
const sent = ref<DesktopShareRow[]>([])
const owned = ref<Array<{ id: string; name: string; display_name?: string }>>([])
const invitations = ref<NormalizedDesktopInvitation[]>([])

const shareForm = reactive({
  deviceId: '',
  recipient: '',
  desktopView: true,
  desktopControl: false,
})

let loadSeq = 0
let dirty = false
let hasBeenDeactivated = false
let cancelActivateRefresh: (() => void) | null = null

function cancelPendingActivateRefresh() {
  if (cancelActivateRefresh) {
    cancelActivateRefresh()
    cancelActivateRefresh = null
  }
}

function hydrateFromCache(): boolean {
  const rx = getCachedResource<{ items?: DesktopShareRow[] }>(KEY_RECEIVED)
  const tx = getCachedResource<{ items?: DesktopShareRow[] }>(KEY_SENT)
  const ow = getCachedResource<{ items?: Array<{ id: string; name: string; display_name?: string }> }>(KEY_OWNED)
  const inv = getCachedResource<RawDesktopInvitationsPayload | null>(KEY_INVITES)
  if (rx) received.value = rx.items ?? []
  if (tx) sent.value = tx.items ?? []
  if (ow) owned.value = ow.items ?? []
  if (inv) invitations.value = normalizeDesktopInvitations(inv)
  return Boolean(rx || tx || ow || inv)
}

const initialResolved = ref(hydrateFromCache())

function resetForAccountChange() {
  loadSeq += 1
  resetTabState()
  invalidateSwrPrefix('desktop:sharing:')
  received.value = []
  sent.value = []
  owned.value = []
  invitations.value = []
  initialResolved.value = false
  shareForm.deviceId = ''
  shareForm.recipient = ''
  shareForm.desktopView = true
  shareForm.desktopControl = false
  notice.value = ''
  error.value = ''
  loading.value = false
  saving.value = false
}

const ownedItems = computed(() =>
  owned.value.map((d) => ({ value: d.id, title: d.display_name || d.name || d.id })),
)

async function loadAll(opts: { force?: boolean; silent?: boolean } = {}) {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loadSeq
  const force = opts.force ?? false
  const silent = opts.silent ?? false
  if (!silent) loading.value = true
  if (!silent) error.value = ''
  const swrOpts = { staleTimeMs: SHARING_SWR_STALE_MS, force }
  const [rx, tx, ow, inv] = await Promise.allSettled([
    fetchSwr(KEY_RECEIVED, () => invokeDesktop<{ items?: DesktopShareRow[] }>('cmd_received_device_shares'), swrOpts),
    fetchSwr(KEY_SENT, () => invokeDesktop<{ items?: DesktopShareRow[] }>('cmd_sent_device_shares'), swrOpts),
    fetchSwr(
      KEY_OWNED,
      () => invokeDesktop<{ items?: Array<{ id: string; name: string; display_name?: string }> }>('cmd_owned_account_devices'),
      swrOpts,
    ),
    fetchSwr(
      KEY_INVITES,
      () => invokeDesktop<RawDesktopInvitationsPayload | null>('cmd_invitations'),
      swrOpts,
    ),
  ])
  if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
  if (rx.status === 'fulfilled') received.value = rx.value?.items ?? []
  if (tx.status === 'fulfilled') sent.value = tx.value?.items ?? []
  if (ow.status === 'fulfilled') owned.value = ow.value?.items ?? []
  if (inv.status === 'fulfilled') invitations.value = normalizeDesktopInvitations(inv.value)
  initialResolved.value = true
  dirty = false
  loading.value = false
}

async function openSharedRemote(shareId: string) {
  const startEpoch = contextEpoch.value
  try {
    await invokeDesktop('cmd_open_shared_remote', { shareId })
  } catch (e) {
    if (contextEpoch.value === startEpoch) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  }
}

async function createShare() {
  const startEpoch = contextEpoch.value
  saving.value = true
  error.value = ''
  try {
    await invokeDesktop('cmd_create_device_share', {
      deviceId: shareForm.deviceId,
      recipient: shareForm.recipient.trim(),
      desktopView: shareForm.desktopView,
      desktopControl: shareForm.desktopView && shareForm.desktopControl,
      files: false,
      expiresInSecs: 86400,
      permanent: false,
    })
    if (contextEpoch.value !== startEpoch) return
    shareForm.recipient = ''
    notice.value = tr('设备分享已创建', 'Device share created')
    invalidateSwrPrefix('desktop:sharing:')
    await loadAll({ force: true, silent: true })
  } catch (e) {
    if (contextEpoch.value === startEpoch) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (contextEpoch.value === startEpoch) {
      saving.value = false
    }
  }
}

async function revokeShare(s: DesktopShareRow) {
  const startEpoch = contextEpoch.value
  try {
    await invokeDesktop('cmd_revoke_device_share', {
      shareId: s.id,
      expectedRevision: s.revision ?? 1,
    })
    if (contextEpoch.value !== startEpoch) return
    notice.value = tr('已立即撤销分享权限', 'Share revoked immediately')
    invalidateSwrPrefix('desktop:sharing:')
    await loadAll({ force: true, silent: true })
  } catch (e) {
    if (contextEpoch.value === startEpoch) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  }
}

async function leaveInvite(inviteId: string) {
  const cleanId = inviteId.trim()
  if (!cleanId) return
  const startEpoch = contextEpoch.value
  try {
    await invokeDesktop('cmd_leave', { inviteId: cleanId })
    if (contextEpoch.value !== startEpoch) return
    notice.value = tr('已退出临时协助授权', 'Left temporary invitation')
    invalidateSwrPrefix('desktop:sharing:')
    await loadAll({ force: true, silent: true })
  } catch (e) {
    if (contextEpoch.value === startEpoch) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  }
}

watch(contextEpoch, () => {
  resetForAccountChange()
  if (isActive.value) {
    dirty = false
    void loadAll({ force: true })
  } else {
    dirty = true
  }
})

onActivate(() => {
  if (isTabSwitching.value) resetTabState()
  if (!hasBeenDeactivated) return
  const force = dirty
  dirty = false
  cancelPendingActivateRefresh()
  // Retain mounted lists for Frame 1; hydrate SWR cache and revalidate after paint.
  cancelActivateRefresh = scheduleAfterPaint(() => {
    cancelActivateRefresh = null
    if (!isActive.value) return
    if (hydrateFromCache()) initialResolved.value = true
    void loadAll({ force, silent: true })
  })
})

onDeactivate(() => {
  hasBeenDeactivated = true
  cancelPendingActivateRefresh()
})

onMounted(() => {
  const warm = initialResolved.value || hydrateFromCache()
  if (warm) initialResolved.value = true
  void loadAll({ silent: warm })
})

onBeforeUnmount(() => {
  cancelPendingActivateRefresh()
})
</script>

<style scoped>
.dshr-root {
  max-width: 1120px;
}

.dshr-header-icon {
  width: 30px;
  height: 30px;
  border-radius: 8px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  flex-shrink: 0;
}

.dshr-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.dshr-card {
  border-radius: 14px;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}

.dshr-list {
  background: transparent !important;
  border: 1px solid var(--mh-hairline);
  border-radius: 11px;
  overflow: hidden;
}

.dshr-list-item {
  border-bottom: 1px solid var(--mh-hairline-subtle);
  padding-block: 8px !important;
  transition: background-color 120ms ease;
}

.dshr-list-item:last-child {
  border-bottom: none;
}

.dshr-list-item:hover {
  background: var(--mh-tile-hover);
}
</style>
