// SPDX-License-Identifier: AGPL-3.0-only
import { onScopeDispose, ref, type Ref } from 'vue'
import { api } from '@/api/client'
import {
  currentPlatformView,
  renewPlatformViewExpiry,
  selectPlatformView,
  type PlatformView,
} from '@/api/platformView'
import { useAccountApprovalStore } from '@/stores/accountApproval'
import { useTenantStore } from '@/stores/tenant'
import { useWsStore } from '@/stores/ws'
import { appPath } from '@/utils/deployment'
import { resetKeepAliveViews } from '@/composables/useKeepAliveState'
import type { User } from './auth'

export interface PlatformAccess {
  eligible: boolean
  tenant_id: string | null
  paired: boolean
  active: boolean
  expires_at: number | null
  trusted_workspace?: boolean
}

export function hasActiveAccess(access: PlatformAccess | null) {
  return access?.eligible === true && access.paired === true && access.active === true &&
    Boolean(access.tenant_id) && Number.isFinite(access.expires_at) &&
    (access.expires_at ?? 0) * 1000 > Date.now()
}

const endpoint = '/platform/access'

/** Part of the auth store. An active cookie alone never changes the selected
 *  workspace. Only explicit entry or restoring the same history entry does. */
export function usePlatformAccess(user: Ref<User | null>) {
  const platformAccess = ref<PlatformAccess | null>(null)
  const platformActive = ref(false)
  const leavingPlatform = ref(false)
  let generation = 0
  let expiry: ReturnType<typeof setTimeout> | undefined
  let recheck: ReturnType<typeof setInterval> | undefined
  let checking = false
  let refreshInFlight: { promise: Promise<PlatformAccess | null>; userId: string; active: boolean } | null = null

  function resetPlatform() {
    generation++
    refreshInFlight = null
    platformAccess.value = null
    clearTimeout(expiry)
    clearInterval(recheck)
    window.removeEventListener('mh:session-ended', sessionEnded)
    window.removeEventListener('mh:platform-recheck', checkAccess)
    window.removeEventListener('focus', checkAccess)
    window.removeEventListener('pageshow', checkAccess)
    document.removeEventListener('visibilitychange', checkAccess)
    if (!platformActive.value) return false
    leavingPlatform.value = true
    platformActive.value = false
    selectPlatformView(null)
    if (user.value) user.value.is_platform_admin = false
    useAccountApprovalStore().reset()
    useTenantStore().reset()
    resetKeepAliveViews()
    useWsStore().disconnect()
    return true
  }

  function sessionEnded() {
    if (resetPlatform()) window.location.replace(appPath('/login'))
  }

  // A fresh document discards cached inventories, search results and pending
  // requests across all feature stores before personal pages become visible.
  function platformRevoked() {
    if (resetPlatform()) window.location.replace(appPath('/my-devices'))
  }

  async function exitPlatform(target = '/my-devices') {
    if (!resetPlatform()) return
    try {
      await api.delete(endpoint)
    } catch {
      window.location.replace(appPath('/my-devices?platformExit=unconfirmed'))
      return
    }
    window.location.replace(appPath(target))
  }

  function scheduleExpiry(expiresAt: number) {
    clearTimeout(expiry)
    const delay = Math.min(Math.max(0, expiresAt * 1000 - Date.now()), 2_147_483_647)
    expiry = setTimeout(platformRevoked, delay)
  }

  async function refreshPlatformAccess() {
    const id = user.value?.id
    if (!id || leavingPlatform.value) return null
    if (
      refreshInFlight &&
      refreshInFlight.userId === id &&
      refreshInFlight.active === platformActive.value
    ) {
      return refreshInFlight.promise
    }
    const attempt = ++generation
    const activeAtStart = platformActive.value
    const run = (async (): Promise<PlatformAccess | null> => {
      try {
        const access = await api.get<PlatformAccess>(endpoint)
        if (attempt !== generation || id !== user.value?.id) return null
        const view = currentPlatformView()
        if (platformActive.value) {
          const validBase =
            hasActiveAccess(access) &&
            view?.userId === id &&
            view.tenantId === access.tenant_id &&
            Boolean(access.tenant_id) &&
            Boolean(access.expires_at)
          const rollingTrusted = validBase && access.trusted_workspace === true && view?.trusted === true
          if (!validBase || (!rollingTrusted && view!.expiresAt !== access.expires_at)) {
            platformRevoked()
            return null
          }
          if (rollingTrusted && view!.expiresAt !== access.expires_at) {
            if (!renewPlatformViewExpiry(access.expires_at!)) {
              platformRevoked()
              return null
            }
            scheduleExpiry(access.expires_at!)
          }
          platformAccess.value = access
          return access
        }
        platformAccess.value = access
        if (
          access.trusted_workspace === true &&
          hasActiveAccess(access) &&
          !platformActive.value &&
          !leavingPlatform.value
        ) {
          await activate(access)
        }
        return access
      } catch {
        if (attempt === generation) {
          platformAccess.value = null
          if (platformActive.value) platformRevoked()
        }
        return null
      }
    })()
    refreshInFlight = { promise: run, userId: id, active: activeAtStart }
    try {
      return await run
    } finally {
      if (refreshInFlight?.promise === run) refreshInFlight = null
    }
  }

  async function checkAccess() {
    if (checking || !platformActive.value) return
    if (!currentPlatformView()) return platformRevoked()
    checking = true
    try {
      await refreshPlatformAccess()
    } finally {
      checking = false
    }
  }

  async function activate(access: PlatformAccess) {
    const id = user.value?.id
    const attempt = generation
    if (!id || !hasActiveAccess(access) || !access.tenant_id || !access.expires_at) return false
    const effective = await api.platformProfile<User>().catch(() => null)
    if (generation !== attempt || user.value?.id !== id || effective?.id !== id ||
      effective.is_platform_admin !== true || !hasActiveAccess(access)) return false
    selectPlatformView({
      userId: id,
      tenantId: access.tenant_id,
      expiresAt: access.expires_at,
      ...(access.trusted_workspace === true ? { trusted: true } : {}),
    })
    platformAccess.value = access
    user.value = effective
    platformActive.value = true
    useAccountApprovalStore().reset()
    useTenantStore().reset()
    resetKeepAliveViews()
    const ws = useWsStore()
    ws.setTenantAffinity(access.tenant_id)
    ws.forceRedial()
    scheduleExpiry(access.expires_at)
    clearInterval(recheck)
    recheck = setInterval(checkAccess, 30_000)
    window.addEventListener('mh:session-ended', sessionEnded)
    window.addEventListener('mh:platform-recheck', checkAccess)
    window.addEventListener('focus', checkAccess)
    window.addEventListener('pageshow', checkAccess)
    document.addEventListener('visibilitychange', checkAccess)
    return true
  }

  async function restorePlatform(hint: PlatformView) {
    if (hint.userId !== user.value?.id || platformActive.value) return false
    const access = await refreshPlatformAccess()
    if (platformActive.value && access?.trusted_workspace === true && access.tenant_id === hint.tenantId) {
      return true
    }
    return access?.tenant_id === hint.tenantId && access.expires_at === hint.expiresAt && activate(access)
  }

  async function enterPlatform(code?: string) {
    const previous = platformAccess.value
    const id = user.value?.id
    if (!id || platformActive.value || !previous?.eligible || !previous.tenant_id || !previous.paired) return false
    if (!code && !hasActiveAccess(previous)) return false
    const attempt = ++generation
    const access = code
      ? await api.post<PlatformAccess>(endpoint, { code })
      : await api.get<PlatformAccess>(endpoint)
    if (attempt !== generation || user.value?.id !== id || access.tenant_id !== previous.tenant_id) return false
    platformAccess.value = access
    return activate(access)
  }

  onScopeDispose(resetPlatform)
  return {
    platformAccess, platformActive, leavingPlatform, refreshPlatformAccess,
    enterPlatform, exitPlatform, restorePlatform, resetPlatform, platformRevoked,
  }
}
