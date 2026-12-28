<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<template>
  <v-container :fluid="embedded" :class="{ 'pa-0': embedded }">
    <h1 v-if="!embedded" class="text-h5 mb-3">{{ $t('mh.shares.title') }}</h1>
    <v-tabs v-model="direction" color="primary" density="comfortable" show-arrows class="shares-tabs mb-3">
      <v-tab value="received" data-testid="share-received-tab">{{ $t('mh.shares.tabReceived') }}</v-tab>
      <v-tab value="sent">{{ $t('mh.shares.tabSent') }}</v-tab>
    </v-tabs>
    <p class="text-body-2 mb-2">{{ $t('mh.shares.intro') }}</p>
    <p class="text-body-2 mb-3" data-testid="share-one-way">{{ $t('mh.shares.oneWay') }}</p>
    <v-alert v-if="error" type="error" class="mb-3">{{ error }}</v-alert>
    <v-alert v-if="unconfirmed" type="warning" class="mb-3" data-testid="share-ssh-unconfirmed"
      closable @click:close="unconfirmed = false">{{ $t('mh.shares.unconfirmed') }}</v-alert>
    <v-expansion-panels v-model="panel" class="mb-4"><v-expansion-panel value="share" :title="$t('mh.shares.formTitle')"><v-expansion-panel-text>
      <v-form @submit.prevent="create">
        <v-select data-testid="share-device-id" v-model="deviceId" :items="ownedChoices" :loading="ownedLoading" :label="$t('mh.shares.device')" :no-data-text="$t('mh.shares.noOwned')" required />
        <v-text-field data-testid="share-recipient-id" v-model="recipientId" :label="$t('mh.shares.recipient')" :hint="$t('mh.shares.recipientHint')" persistent-hint autocomplete="off" required />
        <div class="d-flex flex-wrap align-center ga-2 mt-2">
          <v-checkbox data-testid="share-ssh-permission" v-model="ssh" :label="$t('mh.shares.permSsh')" hide-details />
          <v-btn data-testid="share-ssh-only" type="button" variant="tonal" color="primary" class="text-none"
            @click="selectSshOnly">{{ $t('mh.shares.sshOnly') }}</v-btn>
        </div>
        <p class="text-body-2 mb-3">{{ $t('mh.shares.sshOnlyHint') }}</p>
        <!-- The account for SSH and, on Linux/macOS, file transfers. -->
        <v-text-field v-if="needsAccount" data-testid="share-ssh-account" v-model="sshAccount" :label="ssh ? $t('mh.shares.sshAccount') : $t('mh.shares.filesAccount')" :hint="ssh ? (files && unixDevice ? $t('mh.shares.sshFilesAccountHint') : $t('mh.shares.sshAccountHint')) : $t('mh.shares.filesAccountHint')" persistent-hint autocomplete="off" class="mb-2" />
        <p v-if="ssh" class="text-body-2 mb-2" data-testid="share-ssh-scope">{{ $t('mh.shares.sshScope') }}</p>
        <v-alert v-if="ssh && sshAccount.trim() === 'root'" type="warning" variant="tonal"
          class="mb-3" data-testid="share-root-warning">{{ $t('mh.shares.sshRootWarning') }}</v-alert>
        <!-- The device's own login accounts, asked of the device itself; or a new one it creates. -->
        <div v-if="needsAccount && deviceId" class="mb-3" data-testid="share-ssh-accounts">
          <v-progress-linear v-if="showAccountsLoadingBar" indeterminate class="mb-1" />
          <div v-if="accounts.length" class="d-flex flex-wrap align-center ga-1">
            <span class="text-caption mr-1">{{ $t('mh.shares.acct.existing') }}</span>
            <v-chip v-for="a in accounts" :key="a.name" size="small" :color="sshAccount.trim() === a.name ? 'primary' : undefined" :data-testid="`share-ssh-account-${a.name}`" @click="sshAccount = a.name">
              {{ a.name }}<span v-if="a.admin" class="ml-1 text-caption">({{ $t('mh.shares.acct.admin') }})</span>
            </v-chip>
          </div>
          <p v-else-if="!accountsLoading && !accountsError" class="text-caption">{{ $t('mh.shares.acct.none') }}</p>
          <v-alert v-if="accountsError" type="info" variant="tonal" density="compact" class="mt-1" data-testid="share-ssh-accounts-error">{{ $t('mh.shares.acct.unavailable', { reason: accountsError }) }}</v-alert>
          <v-alert v-if="accountNotice" type="success" variant="tonal" density="compact" class="mt-1" data-testid="share-ssh-account-created">{{ accountNotice }}</v-alert>
          <div class="d-flex flex-wrap align-center ga-2 mt-2">
            <v-text-field v-model="newAccount" data-testid="share-new-account" :label="$t('mh.shares.acct.newName')" density="compact" hide-details autocomplete="off" style="max-width: 240px" />
            <v-checkbox v-model="newAdmin" data-testid="share-new-account-admin" :label="$t('mh.shares.acct.newAdmin')" density="compact" hide-details />
            <v-btn data-testid="share-new-account-create" variant="tonal" size="small" :loading="creatingAccount" @click="createAccount">{{ $t('mh.shares.acct.create') }}</v-btn>
          </div>
          <p class="text-caption mt-1">{{ $t('mh.shares.acct.note') }}</p>
        </div>
        <v-checkbox data-testid="share-desktop-permission" v-model="desktopView" :label="$t('mh.shares.permView')" /><v-checkbox v-model="desktopControl" :disabled="!desktopView" :label="$t('mh.shares.permControl')" />
        <v-checkbox data-testid="share-files-permission" v-model="files" :label="$t('mh.shares.permFiles')" />
        <div class="d-flex flex-wrap ga-2">
          <v-text-field v-if="unit !== 'permanent'" v-model.number="amount" data-testid="share-amount" :label="$t('mh.shares.duration')" type="number" min="1" style="max-width: 200px" />
          <v-select v-model="unit" data-testid="share-unit" :items="unitItems" :label="$t('mh.shares.unit.label')" style="max-width: 200px" />
        </div>
        <div v-if="ssh" class="mb-4">
          <v-checkbox v-model="authorizeRecipient" data-testid="share-authorize-ssh-recipient" hide-details
            autocomplete="off" :aria-describedby="authorizationHintId"
            :disabled="!!authorizationBlock || saving" :label="$t('mh.shares.authorizeRecipient')" />
          <div :id="authorizationHintId" class="text-body-2">
            <p v-if="authorizationBlock" class="mb-1" role="status">{{ authorizationBlock }}</p>
            {{ $t('mh.shares.authorizeHint') }}
          </div>
        </div>
        <div class="mb-4">
          <v-checkbox v-model="trustedShare" data-testid="share-trusted-share" hide-details
            autocomplete="off" :disabled="saving" :label="$t('mh.shares.trustedShare')" />
          <p class="text-body-2 mt-1">{{ $t('mh.shares.trustedShareHint') }}</p>
          <v-alert v-if="trustedShare" type="warning" variant="tonal" density="compact" class="mt-2" data-testid="share-trusted-warning">
            {{ $t('mh.shares.trustedShareWarning') }}
          </v-alert>
        </div>
        <v-alert type="info" variant="tonal" class="mb-3">{{ $t('mh.shares.formNote') }}</v-alert>
        <v-alert type="warning" variant="tonal" class="mb-3" data-testid="share-manager-warning">
          {{ $t('mh.shares.managerWarning') }}
        </v-alert>
        <v-btn data-testid="share-create" type="submit" color="primary" :loading="saving">{{ $t('mh.shares.create') }}</v-btn>
      </v-form>
    </v-expansion-panel-text></v-expansion-panel></v-expansion-panels>
    <v-btn class="my-3" :loading="loading" @click="load">{{ $t('common.refresh') }}</v-btn>
    <div v-if="isDirectionSwitching" class="shares-table-surface">
      <DesktopPageLoadingShell
        compact
        :loading-label="directionLoadingLabel"
        test-id="device-shares-tab-loading"
      />
    </div>
    <template v-else>
      <div class="shares-table-surface">
        <v-progress-linear v-if="showLoadingBar" indeterminate />
        <v-table><thead><tr><th>{{ $t('mh.shares.col.device') }}</th><th>{{ $t('mh.shares.col.parties') }}</th><th>{{ $t('mh.shares.col.services') }}</th><th>{{ $t('mh.shares.col.created') }}</th><th>{{ $t('mh.shares.col.expires') }}</th><th>{{ $t('mh.shares.col.state') }}</th><th>{{ $t('mh.shares.col.revoked') }}</th><th>{{ $t('mh.shares.col.actions') }}</th></tr></thead><tbody>
          <tr v-for="s in items" :key="s.id"><td>
            {{ shareDeviceTitle(s) }}
            <v-chip v-if="renderedDirection === 'received' && shareLive(s, now)" size="x-small" variant="tonal" class="ml-1" data-testid="shared-external-device">
              {{ $t('mh.shares.external') }}
            </v-chip>
            <v-chip v-if="s.gpu_server" size="x-small" color="info" variant="tonal" prepend-icon="mdi-expansion-card" class="ml-1">{{ s.gpu_summary ? $t('mh.shares.gpuFree', { free: s.gpu_summary.gpu_free, total: s.gpu_summary.gpu_total }) : $t('mh.shares.gpuBadge') }}</v-chip><br v-if="s.device_display_name || s.device_name || (s.gpu_inventory && s.gpu_inventory.gpus.length)" /><small v-if="s.gpu_inventory && s.gpu_inventory.gpus.length" class="text-medium-emphasis d-block">{{ s.gpu_inventory.gpus.length }}× {{ s.gpu_inventory.gpus[0]?.name || 'GPU' }}</small><small v-if="s.device_display_name || s.device_name"><code>{{ s.device_id }}</code></small></td><td>{{ s.owner_username ?? s.owner_user_id }} → {{ s.recipient_username ?? s.recipient_user_id }}</td>
          <td>
            {{ serviceLabel(s) }}
            <small v-if="s.permissions.ssh && s.ssh_recipient_authorized === true" class="d-block" data-testid="share-ssh-authorized">
              {{ shareLive(s, now) ? $t('mh.shares.sshAuthorized') : $t('mh.shares.sshAuthorizationEnded') }}
            </small>
            <small v-if="s.trusted_share === true" class="d-block text-warning" data-testid="share-trusted-badge">
              {{ $t('mh.shares.trustedShareBadge') }}
            </small>
          </td>
          <td>{{ s.created_at_ms === undefined ? $t('mh.shares.notReported') : fmtTs(s.created_at_ms) }}</td><td>{{ sharePermanent(s.expires_at_ms) ? $t('mh.shares.permanent') : fmtTs(s.expires_at_ms) }}</td><td :data-testid="'share-state-' + s.id">{{ recordStateLabel(shareRecordState(s, now)) }}<br /><small>{{ $t('mh.shares.grantRevision', { id: s.id, revision: s.revision }) }}</small></td><td>{{ s.revoked_at_ms === null ? '—' : fmtTs(s.revoked_at_ms) }}</td><td>
            <v-btn v-if="renderedDirection === 'received'" size="small" :disabled="!shareLive(s, now) || !sharedRemotePermissions(s.permissions)" :to="nativeDesktop ? undefined : { name: 'shared-remote', params: { shareId: s.id } }" :href="nativeDesktop ? sharedRemoteUrl(s) : undefined" :target="nativeDesktop ? '_blank' : undefined" :rel="nativeDesktop ? 'noopener noreferrer' : undefined">{{ $t('mh.shares.openRemote') }}</v-btn>
            <v-btn v-if="renderedDirection === 'received' && s.permissions.ssh" size="small" class="ml-2" data-testid="shared-ssh-open" :data-share-id="s.id" :disabled="!shareLive(s, now)" @click="openSsh(s)">{{ $t('mh.shares.openSsh') }}</v-btn>
            <v-btn v-if="renderedDirection === 'sent' && s.revoked_at_ms === null" size="small" color="error" :disabled="saving" @click="pendingRevoke = s">{{ $t('mh.shares.revoke') }}</v-btn>
            <span v-if="s.revoked_at_ms !== null">{{ $t('mh.shares.revoked') }}</span>
          </td></tr>
          <tr v-if="!loading && !items.length"><td colspan="8">{{ $t('mh.shares.empty') }}</td></tr>
        </tbody></v-table>
      </div>
      <p class="text-body-2 mt-2">{{ $t('mh.shares.listNote', { total }) }}</p>
      <v-pagination v-model="page" :length="Math.max(1, Math.ceil(total / 20))" :disabled="loading" />
    </template>
    <v-dialog :model-value="sshShare !== null" max-width="760" @update:model-value="v => { if (!v) closeSsh() }">
      <v-card data-testid="shared-ssh-instructions">
        <v-card-title>{{ $t('mh.shares.ssh.title') }}</v-card-title>
        <v-card-text>
          <v-alert type="info" variant="tonal" class="mb-3">{{ $t('mh.shares.ssh.intro') }}</v-alert>
          <v-progress-linear v-if="sshLoading" indeterminate data-testid="shared-ssh-loading" />
          <v-alert v-if="sshError" type="error" data-testid="shared-ssh-error">{{ sshError }}</v-alert>
          <template v-if="sshDevice">
            <p data-testid="shared-ssh-device">{{ $t('mh.shares.ssh.device', { name: sshDevice.name, id: sshDevice.id }) }}</p>
            <p v-if="sshDevice.account" class="mt-1" data-testid="shared-ssh-account-info">{{ $t('mh.shares.ssh.account', { account: sshDevice.account }) }}</p>
            <p class="mt-2">{{ $t('mh.shares.ssh.hostKey') }}</p>
            <pre class="text-wrap" data-testid="shared-ssh-host-key">{{ sshDevice.host_pubkey }}</pre>
            <p class="mt-3">{{ $t('mh.shares.ssh.run') }}</p>
            <pre class="text-wrap" data-testid="shared-ssh-command">mh ssh {{ sshShare?.id }}</pre>
            <v-alert type="warning" variant="tonal" class="mt-3">{{ $t('mh.shares.ssh.warning') }}</v-alert>
            <p class="mt-2">{{ $t('mh.shares.ssh.scope') }}</p>
          </template>
        </v-card-text>
        <v-card-actions><v-spacer /><v-btn data-testid="shared-ssh-close" @click="closeSsh">{{ $t('common.close') }}</v-btn></v-card-actions>
      </v-card>
    </v-dialog>
    <v-dialog :model-value="pendingRevoke !== null" max-width="480" @update:model-value="v => { if (!v && !saving) pendingRevoke = null }"><v-card><v-card-title>{{ $t('mh.shares.revokeTitle') }}</v-card-title><v-card-text>{{ $t('mh.shares.revokeBody') }}</v-card-text><v-card-actions><v-spacer /><v-btn :disabled="saving" @click="pendingRevoke = null">{{ $t('common.cancel') }}</v-btn><v-btn color="error" :loading="saving" @click="revoke">{{ $t('mh.shares.revoke') }}</v-btn></v-card-actions></v-card></v-dialog>
  </v-container>
</template>
<script setup lang="ts">
import { computed, ref, useId, watch, onBeforeUnmount } from 'vue'
import { useRoute } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { api } from '@/api/client'
import { deviceLabel } from '@/composables/useHideDeviceName'
import { useVisibleClock } from '@/composables/useVisibleClock'
import { useDeferredTab, useViewActive } from '@/composables/useKeepAliveState'
import { useDelayedBusy } from '@/composables/useAsyncResource'
import DesktopPageLoadingShell from '@/components/desktop/DesktopPageLoadingShell.vue'
import { isSuperAdminBuildEnabled } from '@/platform'
import { useAgentStore } from '@/stores/agents'
import { useAuthStore } from '@/stores/auth'
import { appOrigin } from '@/utils/deployment'
import { sharedRemotePermissions, shareLive, shareRecordState, shareLifetime, sharePermanent, SHARE_UNITS, type DeviceShare, type ShareUnit } from '@/utils/deviceShare'
defineProps<{ embedded?: boolean }>()
const auth = useAuthStore(), route = useRoute(), { t, te, locale } = useI18n()
const { isActive, onActivate } = useViewActive()
const isSuperAdmin = computed(() => isSuperAdminBuildEnabled() && auth.isSuperAdminWorkspace)
const scopeUserId = computed<string | null>(() => {
  if (route.query.account_scope === 'guest_only' || route.query.user_id === '__guest__') {
    return '__guest__'
  }
  const raw = route.query.user_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
})
const scopeAgentId = computed<string | null>(() => {
  const raw = route.query.agent_id ?? route.query.device_id
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
})
function fmtTs(ms: number) { return new Date(ms).toLocaleString(String(locale.value)) }
function shareDeviceTitle(share: DeviceShare) {
  return deviceLabel({ display_name: share.device_display_name, name: share.device_name }) || share.device_id
}
function deviceStatusLabel(status: string) { const key = `mh.shares.deviceStatus.${status}`; return te(key) ? t(key) : status }
const nativeDesktop = computed(() => route.query.desktop === '1')
function sharedRemoteUrl(share: DeviceShare) { return `${appOrigin(window.location.origin).replace(/\/$/, '')}/device-shares/${encodeURIComponent(share.id)}/remote` }
// Choosing "Invite another account" starts a new outgoing share. Native
// shortcuts still open the requested history without expanding the form.
const startSharing = route.query.invite === 'account' && !route.query.direction
const direction = ref<'received' | 'sent'>(
  startSharing || route.query.direction === 'sent' ? 'sent' : 'received',
)
const { renderedTab: renderedDirection, isSwitching: isDirectionSwitching } = useDeferredTab(
  direction,
  { trackWarm: false },
)
const directionLoadingLabel = computed(() => {
  const label =
    direction.value === 'sent' ? t('mh.shares.tabSent') : t('mh.shares.tabReceived')
  return String(locale.value).startsWith('zh') ? `正在加载${label}…` : `Loading ${label}…`
})
const page = ref(1), total = ref(0)
const items = ref<DeviceShare[]>([]), loading = ref(false), saving = ref(false), error = ref('')
const showLoadingBar = useDelayedBusy(loading)
const now = useVisibleClock(1000, () => items.value.length > 0)
const deviceId = ref(''), recipientId = ref(''), amount = ref(1), unit = ref<ShareUnit>('days'), desktopView = ref(true), desktopControl = ref(false), files = ref(false), ssh = ref(false), sshAccount = ref('')
// A recipient's file transfers never run as root/SYSTEM: on a Linux/macOS device they run as a
// chosen account, exactly as SSH does; a Windows device runs them as its own (per-user) user.
// An OS the listing did not report is treated as Linux/macOS — the server decides in the end.
const unitItems = computed(() => SHARE_UNITS.map(u => ({ value: u, title: t(`mh.shares.unit.${u}`) })))
const unixDevice = computed(() => {
  const os = owned.value.find(d => d.id === deviceId.value)?.os
  return os !== 'windows' && os !== 'android' && os !== 'ios'
})
const needsAccount = computed(() => ssh.value || (files.value && unixDevice.value))
// The server's rule for a share account (a portable POSIX user name), checked here to answer early.
const SHARE_ACCOUNT = /^[a-z_][a-z0-9_-]{0,31}$/
interface LocalAccount { name: string; uid: number; admin: boolean }
const accounts = ref<LocalAccount[]>([]), accountsLoading = ref(false), accountsError = ref(''), accountNotice = ref('')
const showAccountsLoadingBar = useDelayedBusy(accountsLoading)
const newAccount = ref(''), newAdmin = ref(false), creatingAccount = ref(false)
let accountsGeneration = 0
/** Ask the device itself for its login accounts, for the device just chosen. */
async function loadAccounts() {
  const id = deviceId.value, attempt = ++accountsGeneration
  accounts.value = []; accountsError.value = ''; accountNotice.value = ''; accountsLoading.value = false
  if (!needsAccount.value || !OBJECT_ID.test(id ?? '')) return
  accountsLoading.value = true
  try {
    const r = await api.get<{ accounts?: LocalAccount[] }>(`/account/devices/${encodeURIComponent(id)}/local-accounts`)
    if (alive && attempt === accountsGeneration) accounts.value = r?.accounts ?? []
  } catch (e) { if (alive && attempt === accountsGeneration) accountsError.value = (e as Error).message }
  finally { if (alive && attempt === accountsGeneration) accountsLoading.value = false }
}
/** Have the device create an account — with or without the right to become root — and pick it. */
async function createAccount() {
  const name = newAccount.value.trim(), id = deviceId.value
  if (name === 'root' || !SHARE_ACCOUNT.test(name)) { accountsError.value = t('mh.shares.sshAccountInvalid'); return }
  if (creatingAccount.value || !OBJECT_ID.test(id ?? '')) return
  const attempt = ++accountsGeneration
  creatingAccount.value = true; accountsError.value = ''; accountNotice.value = ''
  try {
    const r = await api.post<{ accounts?: LocalAccount[] }>(`/account/devices/${encodeURIComponent(id)}/local-accounts`, { name, admin: newAdmin.value })
    if (!alive || attempt !== accountsGeneration) return
    accounts.value = r?.accounts ?? []; sshAccount.value = name; newAccount.value = ''; newAdmin.value = false
    accountNotice.value = t('mh.shares.acct.created', { name })
  } catch (e) { if (alive && attempt === accountsGeneration) accountsError.value = (e as Error).message }
  finally { if (alive) creatingAccount.value = false }
}
const pendingRevoke = ref<DeviceShare | null>(null)
// The share form picks from the devices this account owns — no one should need to know an id.
interface OwnedDevice { id: string; name: string; display_name?: string | null; status: string; os?: 'linux' | 'macos' | 'windows' | 'android' | 'ios' }
const owned = ref<OwnedDevice[]>([]), ownedLoading = ref(false), panel = ref<string | undefined>(startSharing ? 'share' : undefined)
const ownedChoices = computed(() => owned.value.map(d => ({ title: `${deviceLabel(d) || d.id} (${deviceStatusLabel(d.status)})`, value: d.id })))
const OBJECT_ID = /^[a-f\d]{24}$/i
const authorizeRecipient = ref(false), trustedShare = ref(false), unconfirmed = ref(false)
const authorizationHintId = useId()
function selectSshOnly() {
  desktopView.value = desktopControl.value = files.value = false
  ssh.value = true
}
const authorizationBlock = computed(() => {
  if (!ssh.value || desktopView.value || desktopControl.value || files.value) return t('mh.shares.needSshOnly')
  if (unit.value === 'permanent' || !shareLifetime(amount.value, unit.value)) return t('mh.shares.needTimeLimit')
  const recipient = recipientId.value.trim()
  if (!auth.isAuthenticated || !auth.user?.id || !unixDevice.value || !owned.value.some(d => d.id === deviceId.value) ||
      !recipient || recipient.length > 320 || !SHARE_ACCOUNT.test(sshAccount.value.trim())) return t('mh.shares.needDetails')
  return ''
})
watch([deviceId, recipientId, sshAccount, amount, unit, ssh, desktopView, desktopControl, files,
  panel, direction, () => auth.user?.id, () => auth.isAuthenticated], () => { authorizeRecipient.value = false; trustedShare.value = false }, { flush: 'sync' })
async function loadOwned() {
  const user = auth.user?.id; if (!user) return
  const identity = identityGeneration; ownedLoading.value = true
  try {
    if (isSuperAdmin.value) {
      try {
        const agentStore = useAgentStore()
        if (agentStore.agents.length > 0) {
          owned.value = agentStore.agents.map((a) => ({
            id: a.id,
            name: a.name,
            display_name: a.display_name,
            status: a.status,
            os: a.os as OwnedDevice['os'],
          }))
          return
        }
      } catch {
        /* Pinia may be mocked out in unit tests */
      }
    }
    const all: OwnedDevice[] = []
    // The directory pages by 25; four pages is far beyond a personal fleet.
    for (let p = 1; p <= 4; p++) {
      const r = await api.get<{ items: OwnedDevice[]; total: number }>(`/account/devices?page=${p}&per_page=25`)
      all.push(...r.items)
      if (all.length >= r.total || r.items.length === 0) break
    }
    if (alive && identity === identityGeneration && auth.user?.id === user) owned.value = all
  } catch (e) { if (alive && identity === identityGeneration) error.value = (e as Error).message }
  finally { if (alive && identity === identityGeneration) ownedLoading.value = false }
}
function preselect() {
  const wanted = route.query.share_device
  if (typeof wanted === 'string' && OBJECT_ID.test(wanted)) { deviceId.value = wanted; panel.value = 'share' }
}
interface SharedSshDevice { id: string; name: string; host_pubkey: string; account?: string }
const sshShare = ref<DeviceShare | null>(null), sshDevice = ref<SharedSshDevice | null>(null), sshLoading = ref(false), sshError = ref('')
let sshGeneration = 0
function closeSsh() { sshGeneration++; sshShare.value = null; sshDevice.value = null; sshError.value = ''; sshLoading.value = false }
async function openSsh(share: DeviceShare) {
  closeSsh()
  if (direction.value !== 'received' || !share.permissions.ssh || !shareLive(share)) return
  const user = auth.user?.id; if (!user) return
  sshShare.value = share; sshLoading.value = true
  const attempt = sshGeneration, identity = identityGeneration
  try {
    const device = await api.get<SharedSshDevice>(`/device-shares/${encodeURIComponent(share.id)}/ssh`)
    if (!alive || attempt !== sshGeneration || identity !== identityGeneration || auth.user?.id !== user) return
    if (device.id !== share.device_id) throw new Error(t('mh.shares.ssh.identityChanged'))
    sshDevice.value = device
  } catch (e) { if (alive && attempt === sshGeneration && identity === identityGeneration && auth.user?.id === user) sshError.value = (e as Error).message || t('mh.shares.ssh.checkFailed') }
  finally { if (alive && attempt === sshGeneration && identity === identityGeneration && auth.user?.id === user) sshLoading.value = false }
}
let generation = 0, identityGeneration = 0, alive = true
function clearIdentity() { closeSsh(); ssh.value = false; sshAccount.value = ''; trustedShare.value = false; identityGeneration++; generation++; items.value = []; total.value = 0; error.value = ''; pendingRevoke.value = null; deviceId.value = ''; recipientId.value = ''; saving.value = false; loading.value = false }
async function load() {
  const attempt = ++generation; const user = auth.user?.id
  if (!user) { clearIdentity(); return }
  loading.value = true; error.value = ''; items.value = []
  try {
    let url = `/device-shares?direction=${direction.value}&page=${page.value}&per_page=20`
    if (isSuperAdmin.value) {
      const qs = new URLSearchParams({
        direction: direction.value,
        page: String(page.value),
        per_page: '20',
      })
      if (scopeUserId.value) qs.set('user_id', scopeUserId.value)
      if (scopeAgentId.value) qs.set('agent_id', scopeAgentId.value)
      url = `/platform/shares?${qs.toString()}`
    }
    const result = await api.get<{ items: DeviceShare[]; total: number }>(url)
    if (!alive || attempt !== generation || auth.user?.id !== user) return
    items.value = result.items; total.value = result.total
  } catch (e) { if (attempt === generation && alive) error.value = (e as Error).message }
  finally { if (attempt === generation && alive) loading.value = false }
}
function serviceLabel(s: DeviceShare) { const p = s.permissions ?? ({} as DeviceShare['permissions']); return [p.desktop_view ? t('mh.shares.svc.desktop') : '', p.desktop_control ? t('mh.shares.svc.control') : '', p.files_read && p.files_write ? t('mh.shares.svc.filesRw') : p.files_read ? t('mh.shares.svc.filesRo') : '', p.ssh ? (s.ssh_account ? t('mh.shares.svc.sshAs', { account: s.ssh_account }) : 'SSH') : '', ...(Array.isArray(s.tcp_ports) ? s.tcp_ports : []).map(port => `TCP ${port}`)].filter(Boolean).join(' · ') }
const RECORD_STATE_KEYS = { 'Revoked': 'mh.shares.record.revoked', 'Expired': 'mh.shares.record.expired', 'Unrevoked / unexpired': 'mh.shares.record.live' } as const
function recordStateLabel(state: keyof typeof RECORD_STATE_KEYS) { return t(RECORD_STATE_KEYS[state]) }
async function create() {
  if (!alive || !auth.isAuthenticated || !auth.user?.id || saving.value || panel.value !== 'share') return
  const recipient = recipientId.value.trim()
  const lifetime = shareLifetime(amount.value, unit.value)
  if (!OBJECT_ID.test(deviceId.value ?? '') || !recipient || recipient.length > 320 || lifetime === null || (!desktopView.value && !files.value && !ssh.value)) { error.value = t('mh.shares.invalid'); return }
  const account = sshAccount.value.trim()
  const withAccount = needsAccount.value
  if (withAccount && !SHARE_ACCOUNT.test(account)) { error.value = t(ssh.value ? 'mh.shares.sshAccountInvalid' : 'mh.shares.filesAccountInvalid'); return }
  if (authorizeRecipient.value && authorizationBlock.value) { error.value = authorizationBlock.value; return }
  const user = auth.user.id, identity = identityGeneration, attempt = generation, requested = authorizeRecipient.value, trusted = trustedShare.value
  saving.value = true; error.value = ''; unconfirmed.value = false
  try {
    const createEndpoint = isSuperAdmin.value ? '/platform/shares' : '/device-shares'
    const created = await api.post<DeviceShare>(createEndpoint, {
      device_id: deviceId.value, recipient,
      permissions: { ssh: ssh.value, desktop_view: desktopView.value, desktop_control: desktopView.value && desktopControl.value, files_read: files.value, files_write: files.value },
      tcp_ports: [], ...lifetime, ...(withAccount ? { ssh_account: account } : {}),
      ...(requested ? { authorize_ssh_recipient: true } : {}),
      ...(trusted ? { trusted_share: true } : {}),
    })
    if (!alive || identity !== identityGeneration || auth.user?.id !== user) return
    authorizeRecipient.value = false
    trustedShare.value = false
    unconfirmed.value = requested && created?.ssh_recipient_authorized !== true
    if (attempt !== generation) return
    panel.value = undefined
    direction.value = 'sent'; page.value = 1; await load()
  } catch (e) { if (alive && identity === identityGeneration && attempt === generation && auth.user?.id === user) error.value = (e as Error).message }
  finally { if (alive && identity === identityGeneration && auth.user?.id === user) saving.value = false }
}
async function revoke() {
  const share = pendingRevoke.value; if (!share || saving.value) return
  const user = auth.user?.id; const identity = identityGeneration; const attempt = generation; saving.value = true; error.value = ''
  try { await api.post(`/device-shares/${share.id}/revoke`, { expected_revision: share.revision })
    if (!alive || attempt !== generation || identity !== identityGeneration || auth.user?.id !== user) return
    pendingRevoke.value = null; await load()
  } catch (e) { if (alive && identity === identityGeneration && attempt === generation && auth.user?.id === user) { error.value = (e as Error).message; if ((e as { status?: number }).status === 409) { pendingRevoke.value = null; await load() } } }
  finally { if (alive && identity === identityGeneration && auth.user?.id === user) saving.value = false }
}
let dirtyWhileInactive = false

function syncDirectionFromRoute() {
  const dir = route.query.direction
  const invite = route.query.invite
  const shareDevice = route.query.share_device
  if (dir === 'received' || dir === 'sent') {
    direction.value = dir
    return
  }
  const openingAccountShare = invite === 'account' && !shareDevice
  direction.value = openingAccountShare ? 'sent' : 'received'
  if (openingAccountShare) panel.value = 'share'
}

watch(
  [() => route.query.direction, () => route.query.invite, () => route.query.share_device],
  () => {
    if (!isActive.value) return
    syncDirectionFromRoute()
  },
  { flush: 'sync' },
)
watch(direction, () => {
  closeSsh(); page.value = 1
  if (!isActive.value) {
    dirtyWhileInactive = true
    return
  }
  void load()
})
watch(page, () => {
  if (!isActive.value) {
    dirtyWhileInactive = true
    return
  }
  void load()
})
watch([needsAccount, deviceId], () => { void loadAccounts() })
// Discard the previous owner's form before even a same-tick submit can use it.
watch(() => auth.user?.id, () => {
  clearIdentity(); owned.value = []; unconfirmed.value = false
  if (!isActive.value) {
    dirtyWhileInactive = true
    return
  }
  dirtyWhileInactive = false
  void load(); void loadOwned(); preselect()
}, { immediate: true, flush: 'sync' })
watch([scopeUserId, scopeAgentId, isSuperAdmin], () => {
  if (!isActive.value) {
    dirtyWhileInactive = true
    return
  }
  page.value = 1
  void load()
  if (isSuperAdmin.value) void loadOwned()
})
watch(() => route.query.share_device, () => {
  if (!isActive.value) return
  preselect()
})
onActivate(() => {
  const dir = route.query.direction
  const invite = route.query.invite
  const shareDevice = route.query.share_device
  if (dir === 'received' || dir === 'sent' || (invite === 'account' && !shareDevice)) {
    syncDirectionFromRoute()
  }
  preselect()
  if (dirtyWhileInactive) {
    dirtyWhileInactive = false
    page.value = 1
    void load()
    void loadOwned()
  }
})
onBeforeUnmount(() => { alive = false; clearIdentity() })
</script>

<style scoped>
.shares-tabs {
  border-bottom: 1px solid var(--mh-hairline);
}

.shares-table-surface {
  border-radius: var(--mh-radius-lg, 14px);
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
  overflow: hidden;
}
</style>
