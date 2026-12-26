// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { api } from '@/api/client'
import { renewPlatformViewExpiry, selectPlatformView } from '@/api/platformView'
import { setLocale } from '@/plugins/i18n'
import { useAuthStore } from '@/stores/auth'
import DevicesView from '@/views/devices/DevicesView.vue'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(), post: vi.fn() }, ApiError: class extends Error {} }))
vi.mock('@/stores/auth', async () => {
  const { reactive } = await import('vue')
  const state = reactive({
    user: null as { id: string } | null,
    isPlatformAdmin: false,
    isAuthenticated: false,
    platformActive: false,
    leavingPlatform: false,
    platformAccess: null as {
      eligible: boolean
      paired: boolean
      active: boolean
      tenant_id: string
      expires_at: number
      trusted_workspace?: boolean
    } | null,
    get isSuperAdminWorkspace() {
      return Boolean(
        this.isPlatformAdmin &&
          this.platformActive &&
          this.platformAccess?.trusted_workspace === true &&
          this.platformAccess?.paired,
      )
    },
  })
  return { useAuthStore: () => state }
})
vi.mock('@/components/admin/AgentsSection.vue', () => ({ default: { template: '<div data-testid="fleet" />' } }))
vi.mock('@/views/devices/DeviceInvitations.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/api/platformAccounts', () => ({ platformAccountsApi: { list: vi.fn(async () => ({ items: [] })) } }))

const auth = useAuthStore()
const vuetify = createVuetify({ components, directives })
const endpoint = '/platform/managed-devices'
const requestId = '1'.repeat(24)
const cleanup = { agent_id: '2'.repeat(24), invite_id: '3'.repeat(24), expected_revision: 31 }
const empty = { requests: [], cleanup: [] }
let wrapper: VueWrapper | undefined
function snapshot() {
  return {
    requests: [{
      request_id: requestId, device_name: 'Office Mac', device_os: 'macOS',
      created_at: new Date(Date.now() - 1000).toISOString(),
      expires_at: new Date(Date.now() + 60_000).toISOString(),
    }],
    cleanup: [{ ...cleanup, device_name: 'Studio PC', online: true }],
  }
}

async function open(tab = 'managed', tenant = 'org') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/tenant/:tenantId/devices', component: DevicesView },
      { path: '/tenant/:tenantId/quickdrop', component: { template: '<div />' } },
    ],
  })
  await router.push(`/tenant/${tenant}/devices?tab=${tab}`)
  await router.isReady()
  wrapper = mount(DevicesView, {
    global: {
      plugins: [vuetify, router, createPinia()],
      stubs: { VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' } },
    },
  })
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  vi.resetAllMocks()
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.spyOn(document, 'hidden', 'get').mockReturnValue(false)
  const expiresAt = Math.floor(Date.now() / 1000) + 900
  selectPlatformView({ userId: 'operator', tenantId: 'org', expiresAt, trusted: true })
  Object.assign(auth, {
    user: { id: 'operator' }, isPlatformAdmin: true, isAuthenticated: true, platformActive: true,
    platformAccess: { eligible: true, paired: true, active: true, tenant_id: 'org', expires_at: expiresAt, trusted_workspace: true },
  })
  vi.mocked(api.get).mockResolvedValue(snapshot())
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  selectPlatformView(null)
  setLocale('en', { persist: false })
  vi.useRealTimers()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
})

describe('platform device requests', () => {
  it.each(['personal', 'unpaired', 'wrong tenant', 'no selection', 'ordinary account'])(
    'keeps even a direct link closed for %s', async state => {
      if (state === 'personal') auth.platformActive = false
      if (state === 'unpaired') auth.platformAccess!.paired = false
      if (state === 'no selection') selectPlatformView(null)
      if (state === 'ordinary account') Object.assign(auth, { isPlatformAdmin: false })
      const w = await open('managed', state === 'wrong tenant' ? 'other' : 'org')
      expect(w.find('[data-testid="devices-tab-managed"]').exists()).toBe(false)
      expect(w.find('[data-testid="fleet"]').exists()).toBe(true)
      expect(api.get).not.toHaveBeenCalled()
    },
  )

  it.each(['approve', 'reject'])('reviews and sends one %s decision, then reloads', async action => {
    setLocale('zh-CN', { persist: false })
    const w = await open('fleet')
    expect(api.get).not.toHaveBeenCalled()
    await w.get('[data-testid="devices-tab-managed"]').trigger('click')
    await vi.waitFor(() => {
      expect(api.get).toHaveBeenCalledWith(endpoint, { signal: expect.any(AbortSignal) })
    })
    await flushPromises()
    expect(w.text()).toContain('待接入')
    expect(w.text()).toContain('Office Mac · macOS')
    expect(w.text()).toContain('到期')
    expect(w.html()).not.toContain(requestId)
    await w.get(`[data-testid="managed-${action}"]`).trigger('click')
    expect(api.post).not.toHaveBeenCalled()
    vi.mocked(api.get).mockResolvedValue(empty)
    vi.mocked(api.post).mockResolvedValue({ state: action === 'approve' ? 'approved' : 'rejected' })
    await w.get('[data-testid="managed-confirm"]').trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledExactlyOnceWith(`${endpoint}/${requestId}/decision`,
      { approve: action === 'approve' }, { signal: expect.any(AbortSignal) })
    expect(w.text()).toContain(action === 'approve' ? '请等待设备完成注册' : '已拒绝本次接入申请')
    expect(w.text()).not.toContain('Office Mac')
  })

  it('clears a stale list on failure and accepts only fresh requests after a manual refresh', async () => {
    const w = await open()
    vi.mocked(api.get).mockRejectedValueOnce(new Error('sensitive fixture'))
    await w.get('[data-testid="managed-refresh"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('Could not load pending devices')
    expect(w.text()).not.toContain('sensitive fixture')
    expect(w.find('[data-testid="managed-retry"]').exists()).toBe(false)
    const stale = snapshot()
    stale.requests[0].expires_at = new Date(Date.now() - 500).toISOString()
    vi.mocked(api.get).mockResolvedValueOnce(stale)
    await w.get('[data-testid="managed-refresh"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('No pending requests')
    expect(w.text()).not.toContain('Office Mac')
    expect(w.find('[data-testid="managed-retry"]').exists()).toBe(true)
  })

  it('blocks confirmation when a request expires while the dialog is open', async () => {
    vi.useFakeTimers()
    const w = await open()
    await w.get('[data-testid="managed-approve"]').trigger('click')
    await vi.advanceTimersByTimeAsync(62_000)
    expect(w.get('[data-testid="managed-confirm"]').attributes('disabled')).toBeDefined()
    expect(w.text()).toContain('request expired')
    expect(w.find('[data-testid="managed-approve"]').exists()).toBe(false)
    expect(api.post).not.toHaveBeenCalled()
  })

  it('warns, allows cancel, then requests exactly the displayed cleanup revision without clearing it', async () => {
    const w = await open()
    await w.get('[data-testid="managed-retry"]').trigger('click')
    expect(w.text()).toContain('MeshHarbor connections and foreground sessions')
    await w.get('[data-testid="managed-cancel"]').trigger('click')
    await flushPromises()
    expect(api.post).not.toHaveBeenCalled()
    vi.mocked(api.post).mockResolvedValue({ requested: true })
    await w.get('[data-testid="managed-retry"]').trigger('click')
    await w.get('[data-testid="managed-confirm"]').trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledExactlyOnceWith('/platform/invite-cleanup-retry',
      cleanup, { signal: expect.any(AbortSignal) })
    expect(w.text()).toContain('Only the device can confirm cleanup')
    expect(w.text()).toContain('Studio PC')
  })

  it('keeps identical names distinct after reordering and confirms the exact request or host', async () => {
    const duplicate = snapshot()
    const otherRequest = 'abcdef012345' + requestId.slice(12)
    const otherHost = 'fedcba987654' + cleanup.agent_id.slice(12)
    duplicate.requests.push({ ...duplicate.requests[0], request_id: otherRequest })
    duplicate.cleanup.push({ ...duplicate.cleanup[0], agent_id: otherHost })
    vi.mocked(api.get).mockResolvedValueOnce(duplicate)
    const w = await open()
    vi.mocked(api.get).mockResolvedValue({
      requests: [...duplicate.requests].reverse(),
      cleanup: [...duplicate.cleanup].reverse(),
    })
    await w.get('[data-testid="managed-refresh"]').trigger('click')
    await flushPromises()
    for (const [action, reference] of [
      ['approve', 'abcdef-012345-111111-111111'],
      ['retry', 'fedcba-987654-222222-222222'],
    ]) {
      const buttons = w.findAll(`[data-testid="managed-${action}"]`)
      expect(buttons).toHaveLength(2)
      expect(buttons[0].attributes('aria-label')).toContain(reference)
      expect(buttons[1].attributes('aria-label')).not.toContain(reference)
      await buttons[0].trigger('click')
      expect(w.get('[data-testid="managed-review-id"]').text()).toContain(reference)
      vi.mocked(api.post).mockResolvedValueOnce(action === 'approve' ? { state: 'approved' } : { requested: true })
      await w.get('[data-testid="managed-confirm"]').trigger('click')
      await flushPromises()
    }
    expect(api.post).toHaveBeenNthCalledWith(1, `${endpoint}/${otherRequest}/decision`,
      { approve: true }, { signal: expect.any(AbortSignal) })
    expect(api.post).toHaveBeenNthCalledWith(2, '/platform/invite-cleanup-retry',
      { ...cleanup, agent_id: otherHost }, { signal: expect.any(AbortSignal) })
  })

  it('reports revision conflicts and disables retries while offline', async () => {
    const w = await open()
    await w.get('[data-testid="managed-retry"]').trigger('click')
    const updated = snapshot()
    updated.cleanup[0].online = false
    vi.mocked(api.get).mockResolvedValue(updated)
    vi.mocked(api.post).mockRejectedValue({ status: 409, message: 'sensitive fixture' })
    await w.get('[data-testid="managed-confirm"]').trigger('click')
    await flushPromises()
    expect(w.text()).toContain('status changed')
    expect(w.text()).not.toContain('sensitive fixture')
    expect(w.get('[data-testid="managed-retry"]').attributes('disabled')).toBeDefined()
  })

  it('discards an old load after an account switch even when the response ignores abort', async () => {
    let resolve!: (value: unknown) => void
    vi.mocked(api.get).mockReturnValueOnce(new Promise(done => { resolve = done }))
    const w = await open()
    const signal = vi.mocked(api.get).mock.calls[0][1]?.signal
    auth.user!.id = 'another-user'
    await flushPromises()
    expect(signal?.aborted).toBe(true)
    resolve(snapshot())
    await flushPromises()
    expect(w.text()).not.toContain('Office Mac')
    expect(w.find('[data-testid="managed-devices"]').exists()).toBe(false)
  })

  it('closes pending controls and ignores late write errors after a session change in another tab', async () => {
    let reject!: (reason: unknown) => void
    vi.mocked(api.post).mockReturnValueOnce(new Promise((_, fail) => { reject = fail }))
    const w = await open()
    await w.get('[data-testid="managed-approve"]').trigger('click')
    await w.get('[data-testid="managed-confirm"]').trigger('click')
    window.dispatchEvent(new StorageEvent('storage', { key: 'meshharbor-signed-in' }))
    expect(vi.mocked(api.post).mock.calls[0][2]?.signal?.aborted).toBe(true)
    reject({ status: 409 })
    await flushPromises()
    expect(w.text()).toContain('session changed')
    expect(w.text()).not.toContain('Office Mac')
    expect(w.text()).not.toContain('status changed')
    expect(api.get).toHaveBeenCalledTimes(1)
  })

  it('does not remount ManagedDevicesSection or drop an open confirmation dialog across trusted-workspace rolling expiry renewals (P1 #1)', async () => {
    const initialExp = Math.floor(Date.now() / 1000) + 86_400
    const rolledExp = initialExp + 30
    selectPlatformView({ userId: 'operator', tenantId: 'org', expiresAt: initialExp, trusted: true })
    Object.assign(auth, {
      user: { id: 'operator' }, isPlatformAdmin: true, isAuthenticated: true, platformActive: true,
      platformAccess: { eligible: true, paired: true, active: true, tenant_id: 'org', expires_at: initialExp, trusted_workspace: true },
    })

    const w = await open('managed')
    expect(api.get).toHaveBeenCalledTimes(1)
    await w.get('[data-testid="managed-approve"]').trigger('click')
    expect(w.find('[data-testid="managed-confirm"]').exists()).toBe(true)

    // Rolling expiry renewal updates both PlatformView (in place) and platformAccess.expires_at without remounting!
    expect(renewPlatformViewExpiry(rolledExp)).toBe(true)
    auth.platformAccess = { ...auth.platformAccess!, expires_at: rolledExp }
    await flushPromises()

    expect(api.get).toHaveBeenCalledTimes(1)
    expect(w.find('[data-testid="managed-confirm"]').exists()).toBe(true)
  })
})
