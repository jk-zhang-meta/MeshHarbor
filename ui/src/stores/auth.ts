// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { defineStore } from 'pinia'
import { ref, computed } from 'vue'
import { api } from '@/api/client'
import { currentPlatformView } from '@/api/platformView'
import { useAccountApprovalStore } from '@/stores/accountApproval'
import { usePlatformAccess } from '@/stores/platformAccess'
import { usePlatformStore } from '@/stores/platform'
import { useTenantStore } from '@/stores/tenant'
import { appPath } from '@/utils/deployment'
import router from '@/plugins/router'
import i18n from '@/plugins/i18n'
import { subscribePush, unsubscribePush } from '@/composables/usePush'
import { useSnackbar } from '@/composables/useSnackbar'
import { markSignedIn, clearSignedIn, looksSignedIn } from '@/api/session'
import { resetKeepAliveViews } from '@/composables/useKeepAliveState'

export interface User {
  id: string
  email: string
  email_verified?: boolean
  username: string
  display_name: string
  avatar?: string
  /** Effective operator rights for the selected view, rechecked by the server. */
  is_platform_admin?: boolean
}

export const useAuthStore = defineStore('auth', () => {
  const user = ref<User | null>(null)
  const platform = usePlatformAccess(user)
  let sessionGeneration = 0

  function adoptSession(u: User, fresh = false) {
    if (fresh || user.value?.id !== u.id) {
      sessionGeneration++
      useAccountApprovalStore().reset()
      usePlatformStore().clearCloudCacheOnAccountChange()
      useTenantStore().reset()
      resetKeepAliveViews()
      if (platform.platformActive.value) platform.platformRevoked()
      else platform.resetPlatform()
    } else if (platform.platformActive.value && !u.is_platform_admin) {
      platform.platformRevoked()
    }
    user.value = u
    usePlatformStore().cloudSession = 'signed_in'
  }

  const loading = ref(false)
  const error = ref<string | null>(null)

  /**
   * Does this browser believe it is signed in?
   *
   * Seeded from the local hint so a hard refresh can render the app shell
   * without waiting for `/auth/me`, then corrected by the server: `fetchMe`
   * logs out if the session is not real. The credential itself is an HttpOnly
   * cookie this code cannot see — see `@/api/session`.
   */
  const signedIn = ref(looksSignedIn())
  const isAuthenticated = computed(() => signedIn.value)
  const isPlatformAdmin = computed(() => Boolean(user.value?.is_platform_admin))
  /** True ONLY inside the PersonalWeb Super-Admin trusted workspace (`:57006`).
   *  Direct `:443` browser access and Desktop are ALWAYS strictly personal account mode. */
  const isSuperAdminWorkspace = computed(
    () =>
      platform.platformActive.value &&
      isPlatformAdmin.value &&
      platform.platformAccess.value?.trusted_workspace === true,
  )

  async function login(email: string, password: string) {
    loading.value = true
    error.value = null
    try {
      // The response still carries tokens; we deliberately ignore them. The
      // session arrived as Set-Cookie on this same response.
      const data = await api.post<{ user: User }>('/auth/login', {
        email: email.trim().toLowerCase(),
        password,
      })
      adoptSession(data.user, true)
      signedIn.value = true
      markSignedIn()
      subscribePush().catch(() => {})
    } catch (e) {
      error.value = (e as Error).message
      throw e
    } finally {
      loading.value = false
    }
  }

  async function register(
    email: string,
    password: string,
    displayName?: string,
    inviteCode?: string,
  ) {
    loading.value = true
    error.value = null
    try {
      const body: Record<string, unknown> = {
        email: email.trim().toLowerCase(),
        password,
        ...(displayName?.trim() ? { display_name: displayName.trim() } : {}),
      }
      if (inviteCode) body.invite_code = inviteCode

      const data = await api.post<{
        access_token?: string
        user?: User
        invite_tenant?: { tenant_id: string; tenant_name: string; tenant_slug: string }
      }>('/auth/register', body)
      // Production registration returns no tokens and no user — the account
      // needs email activation first, so this is NOT a session yet. Only the
      // auto-verified path (e2e overlay) signs in, and it sets cookies.
      if (data.user) {
        adoptSession(data.user, true)
        signedIn.value = true
        markSignedIn()
        subscribePush().catch(() => {})
      }
      return data
    } catch (e) {
      error.value = (e as Error).message
      throw e
    } finally {
      loading.value = false
    }
  }

  /**
   * A session that arrived as a cookie outside `login()`: the OAuth callback,
   * whose redirect carried the Set-Cookie. The flag flips HERE, before
   * `fetchMe()`, which returns early while it is false. The callback used to
   * write only the local hint, which left this flag at the value it was
   * seeded with when the page loaded (`false` after a logout): `user` stayed
   * null and the app bar's user menu (`v-if="isAuthenticated"`) stayed hidden
   * until a reload re-seeded the flag from the hint.
   */
  async function adoptCookieSession() {
    if (platform.platformActive.value) platform.platformRevoked()
    signedIn.value = true
    markSignedIn()
    await fetchMe()
  }

  function completeNativeHandoff(u: User) {
    cancelMeRetry()
    adoptSession(u, true)
    signedIn.value = true
    markSignedIn()
    subscribePush().catch(() => {})
  }

  /**
   * Forget the session locally, without asking the server to expire it: for a
   * callback whose session the server just refused, so there is nothing to
   * expire, and whose error must stay on screen (`logout()` would navigate
   * away from it). The flag and the hint move together, as everywhere else in
   * this store.
   */
  function forgetLocalSession() {
    cancelMeRetry()
    sessionGeneration++
    if (platform.resetPlatform()) window.location.replace(appPath('/login'))
    useAccountApprovalStore().reset()
    usePlatformStore().clearCloudCacheOnAccountChange()
    useTenantStore().reset()
    resetKeepAliveViews()
    user.value = null
    signedIn.value = false
    clearSignedIn()
  }

  /**
   * A failure that is NOT a refusal (429, 5xx, unreachable) keeps the session
   * but leaves `user` unknown — and every view keyed on `user.id` then sits on
   * an empty list with nothing to ask again. Measured on the desktop
   * companion's account window (`/my-devices?desktop=1`) with the rate limit
   * spent: counts "—" and "No shares in this view." for an account holding
   * eight, no error, no retry. So retry on a short, bounded backoff; a
   * success, a refusal or a sign-out stops it.
   */
  const ME_RETRY_MS = [2000, 5000, 15000, 30000]
  let meRetry: ReturnType<typeof setTimeout> | null = null
  let meAttempt = 0
  let meInFlight: { promise: Promise<void>; session: number; view: ReturnType<typeof currentPlatformView> } | null = null
  function cancelMeRetry() {
    if (meRetry !== null) clearTimeout(meRetry)
    meRetry = null
    meAttempt = 0
    meInFlight = null
  }

  async function loadMe(isRetry: boolean) {
    if (!signedIn.value) return
    const session = sessionGeneration
    const view = currentPlatformView()
    if (!isRetry && meInFlight && meInFlight.session === session && meInFlight.view === view) {
      return meInFlight.promise
    }
    if (meRetry !== null) clearTimeout(meRetry)
    meRetry = null
    if (!isRetry) meAttempt = 0
    const run = (async () => {
      try {
        const me = await api.get<User>('/auth/me')
        if (session !== sessionGeneration || view !== currentPlatformView()) return
        adoptSession(me)
        meAttempt = 0
        subscribePush().catch(() => {})
      } catch {
        if (session !== sessionGeneration || view !== currentPlatformView()) return
        // Sign out only if the server REFUSED the session (#1788). The api
        // client makes that call, and clears the signed-in hint when it does:
        // a 401 whose refresh was refused. A 429, a 5xx or a network error
        // leaves the hint alone, because it says nothing about the session.
        // Logging out on one would ask the server to expire a perfectly valid
        // session: measured with a spent rate limit, `/auth/me` answered 429
        // and this line signed the user out for real.
        if (!looksSignedIn()) {
          await logout()
          return
        }
        if (meAttempt < ME_RETRY_MS.length) {
          const delay = ME_RETRY_MS[meAttempt++]
          meRetry = setTimeout(() => {
            meRetry = null
            void loadMe(true)
          }, delay)
        }
      }
    })()
    meInFlight = { promise: run, session, view }
    try {
      await run
    } finally {
      if (meInFlight?.promise === run) meInFlight = null
    }
  }

  function fetchMe() {
    return loadMe(false)
  }

  /**
   * Sign out.
   *
   * ⚠️ The `POST /auth/logout` call is the load-bearing part and it was
   * MISSING: this used to clear `localStorage` and navigate, which looked like
   * a logout only because the SPA then had no token to send. The session
   * COOKIE survived — and the server has always accepted it — so the session
   * was still live for its full 7 days. Now that the cookie IS the credential,
   * a logout that does not ask the server to expire it does not log anyone out.
   *
   * Best-effort: if the request fails (offline, server down) we still clear
   * locally rather than trapping the user in a session they asked to leave.
   */
  async function logout() {
    cancelMeRetry()
    sessionGeneration++
    const wasPlatform = platform.resetPlatform()
    useAccountApprovalStore().reset()
    usePlatformStore().clearCloudCacheOnAccountChange()
    useTenantStore().reset()
    resetKeepAliveViews()
    unsubscribePush().catch(() => {})
    error.value = null
    let unconfirmed: string | null = null
    try {
      await api.post('/auth/logout', {})
    } catch (e) {
      const detail = (e as Error).message
      unconfirmed = detail
        ? i18n.global.t('auth.signOutUnconfirmedDetail', { detail })
        : i18n.global.t('auth.signOutUnconfirmed')
    }
    user.value = null
    signedIn.value = false
    clearSignedIn()
    if (unconfirmed) {
      error.value = unconfirmed
      useSnackbar().showError(unconfirmed)
    }
    if (wasPlatform) window.location.replace(appPath('/login'))
    else router.push({ name: 'login' })
  }

  return {
    user,
    loading,
    error,
    isAuthenticated,
    isPlatformAdmin,
    isSuperAdminWorkspace,
    platformAccess: platform.platformAccess,
    platformActive: platform.platformActive,
    leavingPlatform: platform.leavingPlatform,
    refreshPlatformAccess: platform.refreshPlatformAccess,
    enterPlatform: platform.enterPlatform,
    exitPlatform: platform.exitPlatform,
    restorePlatform: platform.restorePlatform,
    login,
    register,
    adoptCookieSession,
    completeNativeHandoff,
    forgetLocalSession,
    fetchMe,
    logout,
  }
})
