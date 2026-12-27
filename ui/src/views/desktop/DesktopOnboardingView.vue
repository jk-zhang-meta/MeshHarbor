<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 G ROX EOOD -->
<template>
  <v-container fluid class="pa-3 pa-md-5" data-testid="desktop-onboarding-view">
    <div class="d-flex align-center justify-space-between flex-wrap ga-2 mb-4">
      <div>
        <h1 class="text-h5 font-weight-semibold mb-0">
          {{ isWelcome ? tr('欢迎使用 MeshHarbor', 'Welcome to MeshHarbor') : tr('账号与设备加入', 'Account & Onboarding') }}
        </h1>
        <p class="text-caption text-medium-emphasis mt-1 mb-0">
          {{ tr('管理本机登录账号、切换已保存档案，或通过一次性邀请码临时接入协助。', 'Manage account sign-in, switch saved profiles, or join a temporary invitation.') }}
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

    <v-row dense>
      <!-- Account Sign-In & Device Name -->
      <v-col cols="12" lg="6">
        <v-card variant="outlined" class="pa-4 mb-4">
          <div class="d-flex align-center justify-space-between mb-3">
            <span class="text-subtitle-2 font-weight-semibold">{{ tr('当前账号', 'Current Account') }}</span>
            <v-chip size="x-small" variant="tonal" :color="isSignedIn ? 'success' : 'default'">
              {{ isSignedIn ? tr('已登录', 'Signed In') : tr('未登录', 'Signed Out') }}
            </v-chip>
          </div>

          <div v-if="isSignedIn" class="d-flex align-center justify-space-between flex-wrap ga-2 mb-3">
            <div>
              <div class="text-body-2 font-weight-medium">{{ accountEmail || deviceName }}</div>
              <div class="text-caption text-medium-emphasis">{{ status?.server_url || defaultServer }}</div>
            </div>
            <v-btn size="small" color="error" variant="tonal" :loading="busy" @click="signOut">
              {{ t('auth.logout') }}
            </v-btn>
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
              <v-btn color="primary" variant="flat" size="small" :loading="loggingIn" @click="startLogin">
                {{ tr('在浏览器中登录', 'Sign In via Browser') }}
              </v-btn>
              <v-btn v-if="loggingIn" variant="text" size="small" @click="cancelLogin">
                {{ t('common.cancel') }}
              </v-btn>
            </div>
          </div>
        </v-card>

        <!-- Saved Profiles -->
        <v-card variant="outlined" class="pa-4">
          <div class="text-subtitle-2 font-weight-semibold mb-2">
            {{ tr('已保存账号档案', 'Saved Profiles') }} ({{ profiles.length }})
          </div>
          <v-list v-if="profiles.length > 0" density="compact">
            <v-list-item v-for="p in profiles" :key="p.profile_id" class="border-b">
              <v-list-item-title class="text-body-2 font-weight-medium">
                {{ p.email || p.label }}
                <v-chip v-if="p.active" size="x-small" color="primary" variant="tonal" class="ml-1">
                  {{ tr('当前', 'Active') }}
                </v-chip>
              </v-list-item-title>
              <v-list-item-subtitle class="text-caption">
                {{ [p.server_host, p.device_name].filter(Boolean).join(' · ') || '—' }}
              </v-list-item-subtitle>
              <template #append>
                <v-btn
                  v-if="!p.active"
                  size="x-small"
                  color="primary"
                  variant="tonal"
                  @click="switchProfile(p.profile_id)"
                >
                  {{ tr('切换', 'Switch') }}
                </v-btn>
              </template>
            </v-list-item>
          </v-list>
          <div v-else class="text-caption text-medium-emphasis py-3">
            {{ tr('暂无其他已保存账号', 'No saved profiles yet.') }}
          </div>
        </v-card>
      </v-col>

      <!-- Join Temporary Invitation -->
      <v-col cols="12" lg="6">
        <v-card variant="outlined" class="pa-4">
          <div class="text-subtitle-2 font-weight-semibold mb-2">
            {{ tr('通过临时邀请码加入协助', 'Join via Temporary Invitation Code') }}
          </div>
          <p class="text-caption text-medium-emphasis mb-3">
            {{ tr('无需登录个人账号，输入对方提供的一次性邀请码即可临时开放本机协助权限。', 'Join a temporary support session with an invitation code without signing in.') }}
          </p>
          <v-text-field
            v-model="inviteCode"
            density="compact"
            variant="outlined"
            hide-details
            :label="tr('邀请码', 'Invitation Code')"
            placeholder="MH-XXXX-XXXX"
            class="mb-3"
          />
          <v-btn
            color="primary"
            variant="tonal"
            size="small"
            :loading="joining"
            :disabled="!inviteCode.trim()"
            @click="joinInvite"
          >
            {{ tr('接受并加入', 'Accept & Join') }}
          </v-btn>
        </v-card>
      </v-col>
    </v-row>
  </v-container>
</template>

<script setup lang="ts">
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useI18n } from 'vue-i18n'
import {
  clearDesktopAccountCaches,
  invokeDesktop,
  refreshDesktopDevices,
  refreshDesktopStatus,
  useDesktopContext,
} from '@/composables/useDesktopContext'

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
const inviteCode = ref('')
const notice = ref('')
const error = ref('')
const profiles = ref<Array<{ profile_id: string; label: string; email?: string; server_host: string; device_name?: string; active: boolean }>>([])
let loadSeq = 0
let loginSeq = 0

async function load() {
  const startEpoch = contextEpoch.value
  const reqSeq = ++loadSeq
  const [srv, defName, profs] = await Promise.allSettled([
    invokeDesktop<string>('cmd_default_server_get'),
    invokeDesktop<string>('cmd_default_device_name'),
    invokeDesktop<typeof profiles.value>('cmd_profiles_list'),
  ])
  if (contextEpoch.value !== startEpoch || reqSeq !== loadSeq) return
  if (srv.status === 'fulfilled' && srv.value) {
    defaultServer.value = srv.value
    serverUrl.value = srv.value
  }
  if (defName.status === 'fulfilled' && defName.value) {
    draftDeviceName.value = defName.value
  }
  profiles.value = profs.status === 'fulfilled' && Array.isArray(profs.value) ? profs.value : []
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

async function switchProfile(profileId: string) {
  busy.value = true
  error.value = ''
  try {
    await invokeDesktop('cmd_profile_switch', { profileId })
    clearDesktopAccountCaches()
    notice.value = tr('已切换账号档案', 'Switched profile')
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
    await refreshDesktopStatus()
  } catch (e) {
    error.value = e instanceof Error ? e.message : String(e)
  } finally {
    joining.value = false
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
  profiles.value = []
  notice.value = ''
  error.value = ''
  void load()
})

onMounted(() => {
  void load()
})
</script>
