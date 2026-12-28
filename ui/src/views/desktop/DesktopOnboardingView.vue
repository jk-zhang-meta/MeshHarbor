<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5 donb-root" data-testid="desktop-onboarding-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-3 mb-4">
      <div class="min-width-0">
        <div class="d-flex align-center flex-wrap ga-2">
          <span class="donb-header-icon" aria-hidden="true">
            <SfIcon name="accounts" :size="17" />
          </span>
          <h1 class="text-h5 font-weight-semibold mb-0">
            {{ isWelcome ? tr('欢迎使用 MeshHarbor', 'Welcome to MeshHarbor') : tr('账号与临时邀请', 'Account & Invitations') }}
          </h1>
        </div>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('本机绑定单一主账号登录，同时支持接受多次临时邀请码协助与设备分享。', 'This device binds one primary account and supports multiple temporary invitations and device shares.') }}
        </p>
      </div>
      <v-btn v-if="isWelcome" size="small" color="primary" variant="flat" @click="finishWelcome">
        {{ tr('进入概览', 'Finish Setup') }}
      </v-btn>
    </div>

    <v-alert v-if="notice" type="success" variant="tonal" density="compact" closable class="mb-3" @click:close="notice = ''">
      {{ notice }}
    </v-alert>
    <v-alert v-if="error" type="error" variant="tonal" density="compact" closable class="mb-3" @click:close="error = ''">
      {{ error }}
    </v-alert>

    <v-row class="donb-grid">
      <!-- Single Primary Account Sign-In & Sign-Out -->
      <v-col cols="12" lg="6">
        <v-card variant="outlined" class="pa-4 pa-md-5 h-100 donb-card" data-testid="desktop-primary-account-card">
          <div class="d-flex align-center justify-space-between ga-2 mb-3">
            <span class="text-subtitle-2 font-weight-semibold">{{ tr('本机主账号', 'Primary Account') }}</span>
            <v-chip size="x-small" variant="tonal" :color="isSignedIn ? 'success' : 'default'">
              {{ isSignedIn ? tr('已登录', 'Signed In') : tr('未登录', 'Signed Out') }}
            </v-chip>
          </div>

          <div v-if="isSignedIn" class="d-flex flex-column ga-3">
            <div class="donb-account-box d-flex align-center justify-space-between flex-wrap ga-3">
              <div class="d-flex align-center ga-3 min-width-0">
                <span class="donb-account-avatar" aria-hidden="true">
                  <SfIcon name="accounts" :size="18" />
                </span>
                <div class="min-width-0">
                  <div class="text-body-2 font-weight-semibold text-truncate">{{ accountEmail || deviceName }}</div>
                  <div class="text-caption text-medium-emphasis mh-mono text-truncate">{{ status?.server_url || defaultServer }}</div>
                </div>
              </div>
              <v-btn size="small" color="error" variant="tonal" :loading="busy" data-testid="desktop-sign-out-btn" @click="signOut">
                {{ t('auth.logout') }}
              </v-btn>
            </div>
            <div class="text-caption text-medium-emphasis">
              {{ tr('每台设备仅绑定一个主账号；如需更换账号，请先退出当前登录。', 'Each device binds one primary account. Sign out first to use a different account.') }}
            </div>
          </div>

          <div v-else class="d-flex flex-column ga-3">
            <v-text-field
              v-model="serverUrl"
              density="compact"
              variant="outlined"
              hide-details
              :label="tr('服务器地址', 'Server URL')"
            />
            <v-text-field
              v-model="draftDeviceName"
              density="compact"
              variant="outlined"
              hide-details
              :label="tr('本机设备名称', 'Device Name')"
            />
            <v-alert v-if="pendingCode" type="info" variant="tonal" density="compact">
              {{ tr('请在浏览器中确认设备登录码', 'Confirm this device code in your browser') }}:
              <strong class="mh-mono ml-1">{{ pendingCode }}</strong>
            </v-alert>
            <div class="d-flex ga-2">
              <v-btn color="primary" variant="flat" size="small" :loading="loggingIn" data-testid="desktop-sign-in-btn" @click="startLogin">
                {{ tr('在浏览器中登录', 'Sign In via Browser') }}
              </v-btn>
              <v-btn v-if="loggingIn" variant="text" size="small" @click="cancelLogin">
                {{ t('common.cancel') }}
              </v-btn>
            </div>
          </div>
        </v-card>
      </v-col>

      <!-- Multiple Temporary Invitations (Join + Active List) -->
      <v-col cols="12" lg="6" class="d-flex flex-column ga-4">
        <v-card variant="outlined" class="pa-4 pa-md-5 donb-card" data-testid="desktop-join-invite-card">
          <div class="text-subtitle-2 font-weight-semibold mb-2">
            {{ tr('通过临时邀请码加入协助', 'Join via Temporary Invitation Code') }}
          </div>
          <p class="text-caption text-medium-emphasis mb-3">
            {{ tr('无论是否已登录主账号，都可输入对方提供的一次性邀请码临时开放协助权限；同一台设备支持同时接受多个邀请。', 'Accept one-time invitation codes with or without a primary account; multiple active invitations are supported on this device.') }}
          </p>
          <v-text-field
            v-model="inviteCode"
            density="compact"
            variant="outlined"
            hide-details
            :label="tr('邀请码', 'Invitation Code')"
            placeholder="MH-XXXX-XXXX"
            class="mb-3"
            data-testid="desktop-invite-code-input"
          />
          <v-btn
            color="primary"
            variant="tonal"
            size="small"
            :loading="joining"
            :disabled="!inviteCode.trim()"
            data-testid="desktop-invite-join-btn"
            @click="joinInvite"
          >
            {{ tr('接受并加入', 'Accept & Join') }}
          </v-btn>
        </v-card>

        <v-card variant="outlined" class="pa-4 pa-md-5 donb-card" data-testid="desktop-active-invitations-card">
          <div class="d-flex align-center justify-space-between ga-2 mb-3">
            <span class="text-subtitle-2 font-weight-semibold">
              {{ tr('本机当前生效的临时邀请', 'Active Temporary Invitations') }} ({{ invitations.length }})
            </span>
            <v-btn size="x-small" variant="text" to="/sharing">
              {{ tr('管理分享', 'Manage Sharing') }}
            </v-btn>
          </div>
          <v-list
            v-if="invitations.length > 0"
            density="compact"
            class="donb-list pa-0"
            data-testid="desktop-active-invitations-list"
          >
            <v-list-item
              v-for="inv in invitations"
              :key="inv.id"
              class="donb-list-item"
              :data-testid="`desktop-invitation-${inv.id}`"
            >
              <v-list-item-title class="text-body-2 font-weight-medium">
                {{ inv.org_name || inv.id }}
              </v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ inv.features || '—' }}
              </v-list-item-subtitle>
              <template #append>
                <v-btn
                  size="x-small"
                  color="error"
                  variant="text"
                  :loading="leavingInviteId === inv.id"
                  :data-testid="`desktop-invitation-leave-${inv.id}`"
                  @click="leaveInvite(inv.id)"
                >
                  {{ tr('退出授权', 'Leave') }}
                </v-btn>
              </template>
            </v-list-item>
          </v-list>
          <div v-else class="text-caption text-medium-emphasis py-2">
            {{ tr('本机当前暂无生效的临时邀请。', 'No active temporary invitations on this device.') }}
          </div>
        </v-card>
      </v-col>
    </v-row>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import { invalidateSwrPrefix } from '@/composables/useAsyncResource'
import {
  clearDesktopAccountCaches,
  invokeDesktop,
  refreshDesktopDevices,
  refreshDesktopStatus,
  useDesktopContext,
} from '@/composables/useDesktopContext'
import {
  normalizeDesktopInvitations,
  type NormalizedDesktopInvitation,
  type RawDesktopInvitationsPayload,
} from '@/utils/desktopInvitations'
import SfIcon from '@/components/common/SfIcon.vue'

const { t, locale } = useI18n()
const tr = (zh: string, en: string) => (String(locale.value).startsWith('zh') ? zh : en)
const route = useRoute()
const router = useRouter()
const { status, contextEpoch, deviceName, accountEmail, isSignedIn } = useDesktopContext()

const isWelcome = computed(() => route.path === '/welcome')
const defaultServer = ref('https://www.itachi.fans/meshharbor')
const serverUrl = ref('https://www.itachi.fans/meshharbor')
const draftDeviceName = ref('')
const pendingCode = ref('')
const loggingIn = ref(false)
const busy = ref(false)
const joining = ref(false)
const leavingInviteId = ref<string | null>(null)
const inviteCode = ref('')
const notice = ref('')
const error = ref('')
const invitations = ref<NormalizedDesktopInvitation[]>([])
let loadSeq = 0
let loginSeq = 0

async function load() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loadSeq
  const [srv, defName, inv] = await Promise.allSettled([
    invokeDesktop<string>('cmd_default_server_get'),
    invokeDesktop<string>('cmd_default_device_name'),
    invokeDesktop<RawDesktopInvitationsPayload | null>('cmd_invitations'),
  ])
  if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
  if (srv.status === 'fulfilled' && typeof srv.value === 'string' && srv.value.trim()) {
    defaultServer.value = srv.value.trim()
    serverUrl.value = srv.value.trim()
  }
  if (defName.status === 'fulfilled' && typeof defName.value === 'string' && defName.value.trim()) {
    draftDeviceName.value = defName.value.trim()
  }
  invitations.value = inv.status === 'fulfilled' ? normalizeDesktopInvitations(inv.value) : []
}

async function startLogin() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loginSeq
  loggingIn.value = true
  error.value = ''
  pendingCode.value = ''
  try {
    const start = await invokeDesktop<{ user_code?: string; op_id?: number }>('cmd_login_start', {
      server: serverUrl.value.trim(),
      deviceName: draftDeviceName.value.trim() || 'MeshHarbor',
    })
    if (contextEpoch.value !== startEpoch || reqSeq !== loginSeq) return
    pendingCode.value = start?.user_code || ''
    await invokeDesktop('cmd_login_wait', {
      deviceName: draftDeviceName.value.trim() || 'MeshHarbor',
      opId: start?.op_id ?? null,
    })
    if (contextEpoch.value !== startEpoch || reqSeq !== loginSeq) return
    notice.value = tr('账号登录成功', 'Signed in successfully')
    pendingCode.value = ''
    await refreshDesktopStatus()
    await refreshDesktopDevices()
    await load()
  } catch (e) {
    if (contextEpoch.value === startEpoch && reqSeq === loginSeq) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (contextEpoch.value === startEpoch && reqSeq === loginSeq) {
      loggingIn.value = false
    }
  }
}

async function cancelLogin() {
  await invokeDesktop('cmd_login_cancel', { opId: null }).catch(() => {})
  loggingIn.value = false
  pendingCode.value = ''
}

async function signOut() {
  busy.value = true
  error.value = ''
  try {
    await invokeDesktop('cmd_sign_out')
    clearDesktopAccountCaches()
    notice.value = tr('已退出登录', 'Signed out')
    await refreshDesktopStatus()
    await refreshDesktopDevices()
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = false
  }
}

async function joinInvite() {
  joining.value = true
  error.value = ''
  try {
    await invokeDesktop('cmd_join', {
      code: inviteCode.value.trim(),
      deviceName: draftDeviceName.value.trim() || deviceName.value,
      features: 'remote,files',
      server: serverUrl.value.trim() || null,
    })
    inviteCode.value = ''
    notice.value = tr('已成功加入临时协助', 'Joined temporary invitation')
    invalidateSwrPrefix('desktop:sharing:')
    await refreshDesktopStatus()
    await load()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    joining.value = false
  }
}

async function leaveInvite(inviteId: string) {
  const cleanId = inviteId.trim()
  if (!cleanId) return
  const startEpoch = contextEpoch.value
  leavingInviteId.value = cleanId
  error.value = ''
  try {
    await invokeDesktop('cmd_leave', { inviteId: cleanId })
    if (contextEpoch.value !== startEpoch) return
    notice.value = tr('已退出临时协助授权', 'Left temporary invitation')
    invalidateSwrPrefix('desktop:sharing:')
    await load()
  } catch (e) {
    if (contextEpoch.value === startEpoch) {
      error.value = e instanceof Error ? e.message : String(e)
    }
  } finally {
    if (leavingInviteId.value === cleanId) {
      leavingInviteId.value = null
    }
  }
}

async function finishWelcome() {
  await invokeDesktop('cmd_first_run_done').catch(() => {})
  await router.push('/overview')
}

watch(contextEpoch, () => {
  loadSeq += 1
  loginSeq += 1
  loggingIn.value = false
  pendingCode.value = ''
  invitations.value = []
  notice.value = ''
  error.value = ''
  void load()
})

onMounted(() => {
  void load()
})
</script>

<style scoped>
.donb-root {
  max-width: 1120px;
}

.donb-header-icon {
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

.donb-card {
  border-radius: 14px;
  background: var(--mh-surface);
  border: 1px solid var(--mh-hairline);
  box-shadow: var(--mh-card-shadow);
}

.donb-account-box {
  padding: 14px 16px;
  border-radius: 12px;
  background: var(--mh-surface-subtle);
  border: 1px solid var(--mh-hairline);
}

.donb-account-avatar {
  width: 36px;
  height: 36px;
  border-radius: 10px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  background: var(--mh-tonal-primary-bg);
  color: var(--mh-primary-ink);
  border: 1px solid rgba(var(--v-theme-primary), 0.22);
}

.donb-list {
  background: transparent !important;
  border: 1px solid var(--mh-hairline);
  border-radius: 11px;
  overflow: hidden;
}

.donb-list-item {
  border-bottom: 1px solid var(--mh-hairline-subtle);
  padding-block: 8px !important;
  transition: background-color 120ms ease;
}

.donb-list-item:last-child {
  border-bottom: none;
}

.donb-list-item:hover {
  background: var(--mh-tile-hover);
}
</style>
