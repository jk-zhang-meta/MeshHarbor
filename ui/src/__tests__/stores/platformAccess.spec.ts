// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { useAuthStore } from '@/stores/auth'
import { useAccountApprovalStore } from '@/stores/accountApproval'
import { api } from '@/api/client'
import { currentPlatformView, platformHistoryHint, selectPlatformView } from '@/api/platformView'
import { appPath } from '@/utils/deployment'

const ws = vi.hoisted(() => ({ forceRedial: vi.fn(), disconnect: vi.fn(), setTenantAffinity: vi.fn() }))
vi.mock('@/stores/ws', () => ({ useWsStore: () => ws }))
vi.mock('@/api/client', () => ({ api: { platformProfile: vi.fn(), get: vi.fn(), post: vi.fn(), delete: vi.fn() } }))
vi.mock('@/plugins/router', () => ({ default: { push: vi.fn() } }))
vi.mock('@/utils/deployment', () => ({ appPath: vi.fn((path: string) => '#' + path) }))
vi.mock('@/composables/usePush', () => ({
  subscribePush: vi.fn(async () => {}), unsubscribePush: vi.fn(async () => {}),
}))

const account = { id: 'operator', email: 'operator@example.test', username: 'operator', display_name: 'Operator' }
const inactive = { eligible: true, paired: true, active: false, tenant_id: 'org', expires_at: null }
const now = 1800000000
const active = { ...inactive, active: true, expires_at: now + 900 }
const code = '0123456789ABCDEF0123'
let auth: ReturnType<typeof useAuthStore>

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(now * 1000)
  vi.clearAllMocks()
  setActivePinia(createPinia())
  auth = useAuthStore()
  auth.completeNativeHandoff({ ...account })
  vi.mocked(api.get).mockResolvedValue(inactive)
  vi.mocked(api.post).mockResolvedValue(active)
  vi.mocked(api.platformProfile).mockResolvedValue({ ...account, is_platform_admin: true })
})

afterEach(() => {
  auth.$dispose()
  selectPlatformView(null)
  localStorage.clear()
  sessionStorage.clear()
  vi.useRealTimers()
})

async function enter() {
  await auth.refreshPlatformAccess()
  expect(await auth.enterPlatform(code)).toBe(true)
}

describe('managed platform access', () => {
  it('requires both approved pairing and an explicit step-up, using no persisted credential', async () => {
    vi.mocked(api.get).mockResolvedValueOnce({ ...inactive, paired: false })
    await auth.refreshPlatformAccess()
    expect(await auth.enterPlatform(code)).toBe(false)
    expect(api.post).not.toHaveBeenCalled()
    await auth.refreshPlatformAccess()
    expect(await auth.enterPlatform()).toBe(false)
    expect(await auth.enterPlatform(code)).toBe(true)
    expect(api.post).toHaveBeenCalledExactlyOnceWith('/platform/access', { code })
    expect(auth.isPlatformAdmin).toBe(true)
    expect(currentPlatformView()).toEqual({ tenantId: 'org', userId: 'operator', expiresAt: active.expires_at })
    expect(ws.setTenantAffinity).toHaveBeenCalledWith('org')
    expect(ws.forceRedial).toHaveBeenCalledTimes(1)
    expect(JSON.stringify([history.state, localStorage, sessionStorage])).not.toContain(code)
    expect(localStorage.length).toBe(1)
    expect(sessionStorage.length).toBe(0)
  })

  it('does not opt in when another tab has a valid cookie, and accepts only matching history', async () => {
    vi.mocked(api.get).mockResolvedValue(active)
    await auth.refreshPlatformAccess()
    expect(auth.isPlatformAdmin).toBe(false)
    expect(currentPlatformView()).toBeNull()
    const hint = { tenantId: 'org', userId: 'operator', expiresAt: active.expires_at }
    expect(await auth.restorePlatform({ ...hint, userId: 'other' })).toBe(false)
    expect(await auth.restorePlatform({ ...hint, tenantId: 'other' })).toBe(false)
    expect(await auth.restorePlatform({ ...hint, expiresAt: hint.expiresAt + 1 })).toBe(false)
    expect(await auth.restorePlatform(hint)).toBe(true)
    expect(platformHistoryHint()).toEqual(hint)
    expect(api.post).not.toHaveBeenCalled()
  })

  it('clears operator controls, approval data and the socket before waiting for DELETE', async () => {
    await enter()
    const approvals = useAccountApprovalStore()
    approvals.access = { is_owner: true, enabled: true }
    const pending = auth.exitPlatform()
    expect(api.delete).toHaveBeenCalledExactlyOnceWith('/platform/access')
    expect(auth.isPlatformAdmin).toBe(false)
    expect(auth.leavingPlatform).toBe(true)
    expect(approvals.isOwner).toBe(false)
    expect(ws.disconnect).toHaveBeenCalled()
    expect(currentPlatformView()).toBeNull()
    expect(platformHistoryHint()).toBeNull()
    await pending
    expect(appPath).toHaveBeenCalledWith('/my-devices')
  })

  it('expires even without another API request or visibility event', async () => {
    vi.mocked(api.post).mockResolvedValueOnce({ ...active, expires_at: now + 3 })
    await enter()
    await vi.advanceTimersByTimeAsync(3000)
    expect(auth.platformActive).toBe(false)
    expect(currentPlatformView()).toBeNull()
    expect(ws.disconnect).toHaveBeenCalled()
  })

  it('rechecks on a denial and leaves when the server revokes access', async () => {
    await enter()
    window.dispatchEvent(new Event('mh:platform-recheck'))
    await vi.advanceTimersByTimeAsync(0)
    expect(currentPlatformView()).toBeNull()
    expect(auth.isPlatformAdmin).toBe(false)
    expect(auth.isAuthenticated).toBe(true)
  })

  it('discards a response to a previous account’s pending step-up', async () => {
    await auth.refreshPlatformAccess()
    const pending = auth.enterPlatform(code)
    auth.completeNativeHandoff({ ...account, id: 'someone-else' })
    expect(await pending).toBe(false)
    expect(auth.platformAccess).toBeNull()
    expect(currentPlatformView()).toBeNull()
  })

  it.each([
    { ...account, is_platform_admin: false },
    { ...account, id: 'other', is_platform_admin: true },
  ])('keeps all other requests personal if the effective account or role differs', async effective => {
    await auth.refreshPlatformAccess()
    vi.mocked(api.platformProfile).mockImplementationOnce(async () => {
      expect(currentPlatformView()).toBeNull()
      return effective
    })
    expect(await auth.enterPlatform(code)).toBe(false)
    expect(auth.isPlatformAdmin).toBe(false)
    expect(currentPlatformView()).toBeNull()
    expect(ws.forceRedial).not.toHaveBeenCalled()
  })

  it('drops the view immediately on logout', async () => {
    await enter()
    const pending = auth.logout()
    expect(auth.platformActive).toBe(false)
    expect(platformHistoryHint()).toBeNull()
    await pending
    expect(auth.user).toBeNull()
    expect(appPath).toHaveBeenCalledWith('/login')
  })

  it('keeps the server’s legacy operator role when management is disabled', async () => {
    auth.completeNativeHandoff({ ...account, is_platform_admin: true })
    vi.mocked(api.get).mockResolvedValueOnce({ ...inactive, tenant_id: null, eligible: false })
    await auth.refreshPlatformAccess()
    expect(auth.isPlatformAdmin).toBe(true)
    expect(auth.platformActive).toBe(false)
    expect(currentPlatformView()).toBeNull()
  })

  it('auto-activates platform mode for trusted_workspace and refreshes rolling expires_at in place without revoking or breaking object identity', async () => {
    const initialExp = now + 86_400
    const rolledExp = initialExp + 30
    vi.mocked(api.get).mockResolvedValueOnce({
      ...active,
      expires_at: initialExp,
      trusted_workspace: true,
    })

    await auth.refreshPlatformAccess()
    const initialView = currentPlatformView()
    expect(auth.platformActive).toBe(true)
    expect(auth.isPlatformAdmin).toBe(true)
    expect(auth.platformAccess?.trusted_workspace).toBe(true)
    expect(initialView).toEqual({ tenantId: 'org', userId: 'operator', expiresAt: initialExp, trusted: true })
    expect(api.post).not.toHaveBeenCalled()

    // 30s rolling recheck returns a newer expires_at -> stays active, mutates expiresAt IN PLACE (same === identity), never calls platformRevoked.
    vi.mocked(api.get).mockResolvedValueOnce({
      ...active,
      expires_at: rolledExp,
      trusted_workspace: true,
    })
    await vi.advanceTimersByTimeAsync(30_000)
    expect(auth.platformActive).toBe(true)
    expect(auth.isPlatformAdmin).toBe(true)
    expect(auth.platformAccess?.expires_at).toBe(rolledExp)
    expect(currentPlatformView()).toBe(initialView)
    expect(currentPlatformView()).toEqual({ tenantId: 'org', userId: 'operator', expiresAt: rolledExp, trusted: true })
    expect(platformHistoryHint()).toEqual({ tenantId: 'org', userId: 'operator', expiresAt: rolledExp, trusted: true })
    expect(ws.disconnect).not.toHaveBeenCalled()
    expect(appPath).not.toHaveBeenCalled()
  })

  it('revokes non-trusted platform access when expires_at changes on recheck', async () => {
    await enter()
    vi.mocked(api.get).mockResolvedValueOnce({
      ...active,
      expires_at: active.expires_at + 60,
      trusted_workspace: false,
    })
    window.dispatchEvent(new Event('mh:platform-recheck'))
    await vi.advanceTimersByTimeAsync(0)
    expect(auth.platformActive).toBe(false)
    expect(currentPlatformView()).toBeNull()
    expect(ws.disconnect).toHaveBeenCalled()
  })

  it('restores a trusted_workspace history hint smoothly even when expires_at has rolled forward', async () => {
    const rolledExp = now + 86_430
    vi.mocked(api.get).mockResolvedValueOnce({
      ...active,
      expires_at: rolledExp,
      trusted_workspace: true,
    })
    const ok = await auth.restorePlatform({
      tenantId: 'org',
      userId: 'operator',
      expiresAt: now + 86_400,
    })
    expect(ok).toBe(true)
    expect(auth.platformActive).toBe(true)
    expect(currentPlatformView()?.expiresAt).toBe(rolledExp)
  })
})
