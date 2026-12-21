// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import AppLayout from '@/components/layout/AppLayout.vue'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { currentPlatformView } from '@/api/platformView'
import { pairing } from '@/composables/useBrowserPairing'
import router from '@/plugins/router'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(), post: vi.fn(), platformProfile: vi.fn() } }))
vi.mock('@/stores/ws', () => ({ useWsStore: () => ({
  status: 'connected', forceRedial: vi.fn(), disconnect: vi.fn(), connect: vi.fn(), setTenantAffinity: vi.fn(),
}) }))
vi.mock('@/composables/usePush', () => ({ subscribePush: async () => {}, unsubscribePush: async () => {} }))
vi.mock('@/stores/agents', () => ({ useAgentStore: () => ({ fetchAgents: async () => {} }) }))
vi.mock('@/stores/notification', () => ({ useNotificationStore: () => ({ unreadCount: 0, fetchUnreadCount: vi.fn() }) }))
vi.mock('@/stores/orgBadges', () => ({ useOrgBadgesStore: () => ({
  anyForeignActivity: () => false, badgeCount: () => 0, hasDeviceEvents: () => false, fetchSummary: vi.fn(),
}) }))
vi.mock('@/views/account/PersonalDevicesView.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/views/devices/DevicesView.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/views/observability/ObservabilityView.vue', () => ({ default: { template: '<div />' } }))
vi.mock('@/views/account/AccountApprovalView.vue', () => ({ default: { template: '<div />' } }))

const vuetify = createVuetify({ components, directives })
const piniaUser = { id: 'operator', email: 'operator@example.test', username: 'op', display_name: 'Operator' }
const managedOrg = '111111111111111111111111'
const otherOrg = '222222222222222222222222'
const pairPath = `/tenant/${managedOrg}/grants/pair`
let wrapper: VueWrapper | undefined
let paired: boolean
let verified: boolean

function access() {
  return {
    eligible: true, tenant_id: managedOrg, paired, active: verified,
    expires_at: verified ? Math.floor(Date.now() / 1000) + 900 : null,
  }
}

async function open(path: string) {
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().completeNativeHandoff({ ...piniaUser })
  await router.push(path)
  await router.isReady()
  wrapper = mount(AppLayout, {
    global: {
      plugins: [pinia, vuetify, router],
      stubs: {
        NotificationPanel: true, KeyedRouterView: true, SearchDialog: true,
        VDialog: { props: ['modelValue'], template: '<div v-if="modelValue"><slot /></div>' },
      },
    },
  })
  await flushPromises()
  return wrapper
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  paired = false
  verified = false
  vi.mocked(api.platformProfile).mockImplementation(async () => ({ ...piniaUser, is_platform_admin: verified }))
  vi.mocked(api.get).mockImplementation(async path => {
    if (path === '/auth/me') return { ...piniaUser, is_platform_admin: Boolean(currentPlatformView()) }
    if (path === '/platform/access') return access()
    if (path === '/auth/approval/access') return { enabled: true, is_owner: true }
    if (path === '/capabilities') return { modules: ['fleet', 'network', 'remote'] }
    if (path === '/tenant') return [
      { id: otherOrg, name: 'Current', slug: 'current' },
      { id: managedOrg, name: 'Managed', slug: 'managed' },
    ]
    if (path === pairPath) return { paired }
    return { permissions: 0, is_owner: false }
  })
  vi.mocked(api.post).mockImplementation(async path => {
    if (path === pairPath) {
      paired = true
      return { paired, paired_device_id: 'device', paired_until: Date.now() / 1000 + 3600 }
    }
    if (path === '/platform/access') verified = true
    return access()
  })
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  useAuthStore().$dispose()
  pairing.open = false
  localStorage.clear()
  vi.unstubAllGlobals()
})

describe('platform workspace entry through the real router and layout', () => {
  it('opens personal devices first and uses the managed organization for both pairing and step-up', async () => {
    const page = await open('/?platform=1&desktop=1')
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/my-devices?desktop=1'))
    expect(page.find('[data-testid="personal-devices-nav"]').exists()).toBe(true)
    expect(page.find('[data-testid="account-approval-nav"]').exists()).toBe(false)
    expect(api.post).not.toHaveBeenCalled()
    expect(api.get).not.toHaveBeenCalledWith('/auth/approval/access')
    await page.get('[data-testid="platform-pair"]').trigger('click')
    await flushPromises()
    expect(page.get('[data-testid="browser-pairing"]').text()).toContain(`mh grants pair --tenant ${managedOrg}`)
    await page.get('[data-testid="pair-code"] input').setValue('aaaaa-bbbbb-ccccc-ddddd')
    await page.get('[data-testid="pair"]').trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledExactlyOnceWith(pairPath, { code: 'AAAAABBBBBCCCCCDDDDD' })
    pairing.open = false
    await flushPromises()
    const field = page.get('[data-testid="platform-code"] input')
    expect(field.attributes('type')).toBe('password')
    expect((field.element as HTMLInputElement).value).toBe('')
    expect(page.get('[data-testid="platform-confirm"]').attributes('disabled')).toBeDefined()
    await field.setValue('00000-11111-22222-33333')
    await page.get('[data-testid="platform-confirm"]').trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/platform/access', { code: '00000111112222233333' })
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe(`/tenant/${managedOrg}/devices`))
    expect(page.find('[data-testid="personal-devices-nav"]').exists()).toBe(false)
    expect(page.get('[data-testid="nav-devices"]').text()).toContain('All devices')
    expect(page.find('[data-testid="account-approval-nav"]').exists()).toBe(true)
    expect(page.find('[data-testid="platform-exit"]').exists()).toBe(true)
    await router.push('/observability')
    expect(router.currentRoute.value.name).toBe('observability')
    await router.push('/account-approval')
    expect(router.currentRoute.value.name).toBe('account-approval')
  })

  it('requires a deliberate menu choice even when the browser is already verified', async () => {
    paired = verified = true
    const page = await open('/my-devices')
    expect(page.find('[data-testid="platform-access"]').exists()).toBe(false)
    expect(currentPlatformView()).toBeNull()
    await router.push('/observability')
    expect(router.currentRoute.value.name).toBe('my-devices')
    await router.push('/account-approval')
    expect(router.currentRoute.value.name).toBe('my-devices')
    expect(api.get).not.toHaveBeenCalledWith('/auth/approval/access')
    await page.get('[data-testid="platform-enter"]').trigger('click')
    await flushPromises()
    expect(currentPlatformView()).toBeNull()
    await page.get('[data-testid="platform-confirm"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.name).toBe('devices'))
    expect(currentPlatformView()?.tenantId).toBe(managedOrg)
    expect(api.post).not.toHaveBeenCalled()
  })

  it('does not turn ordinary pairing or a device link into platform entry', async () => {
    paired = verified = true
    const page = await open('/my-devices')
    pairing.open = true
    await flushPromises()
    expect(page.find('[data-testid="browser-pairing"]').exists()).toBe(true)
    pairing.open = false
    await router.push(`/tenant/${otherOrg}/devices`)
    expect(router.currentRoute.value.name).toBe('devices')
    expect(page.find('[data-testid="platform-active"]').exists()).toBe(false)
    expect(api.platformProfile).not.toHaveBeenCalled()
    expect(currentPlatformView()).toBeNull()
  })

  it('keeps ineligible workspace links in the personal view with no way to submit a code', async () => {
    vi.mocked(api.get).mockImplementation(async path => {
      if (path === '/auth/me') return piniaUser
      if (path === '/tenant') return []
      if (path === '/platform/access') return { ...access(), eligible: false, tenant_id: null }
      return { enabled: true, is_owner: false }
    })
    const page = await open('/?platform=1')
    await vi.waitFor(() => expect(router.currentRoute.value.fullPath).toBe('/my-devices'))
    expect(page.get('[data-testid="platform-access"]').text()).toContain('does not have platform access')
    for (const id of ['platform-code', 'platform-confirm', 'platform-enter', 'account-approval-nav']) {
      expect(page.find(`[data-testid="${id}"]`).exists()).toBe(false)
    }
    expect(api.post).not.toHaveBeenCalled()
    expect(api.platformProfile).not.toHaveBeenCalled()
    expect(currentPlatformView()).toBeNull()
  })

  it('auto-activates trusted_workspace on /?platform=1 with zero dialogs and hides exit/pairing chrome', async () => {
    paired = verified = true
    const trustedExp = Math.floor(Date.now() / 1000) + 86_400
    const origGet = vi.mocked(api.get).getMockImplementation()!
    vi.mocked(api.get).mockImplementation(async (path) => {
      if (path === '/platform/access') {
        return {
          eligible: true,
          tenant_id: managedOrg,
          paired: true,
          active: true,
          expires_at: trustedExp,
          trusted_workspace: true,
        }
      }
      return origGet(path)
    })

    const page = await open('/?platform=1')
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe(`/tenant/${managedOrg}/devices`))
    expect(useAuthStore().platformActive).toBe(true)
    expect(currentPlatformView()?.tenantId).toBe(managedOrg)
    expect(page.find('[data-testid="platform-access"]').exists()).toBe(false)
    expect(page.find('[data-testid="browser-pairing"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-exit"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-active"]').exists()).toBe(false)
    expect(page.find('[data-testid="pair-browser-menu"]').exists()).toBe(false)
    expect(page.get('[data-testid="nav-devices"]').text()).toContain('All devices')
    expect(page.find('[data-testid="account-approval-nav"]').exists()).toBe(true)
    expect(api.post).not.toHaveBeenCalled()
  })

  it('auto-activates trusted_workspace on bare / without ?platform=1 and allows /observability directly', async () => {
    paired = verified = true
    const trustedExp = Math.floor(Date.now() / 1000) + 86_400
    const origGet = vi.mocked(api.get).getMockImplementation()!
    vi.mocked(api.get).mockImplementation(async (path) => {
      if (path === '/platform/access') {
        return {
          eligible: true,
          tenant_id: managedOrg,
          paired: true,
          active: true,
          expires_at: trustedExp,
          trusted_workspace: true,
        }
      }
      return origGet(path)
    })

    const page = await open('/')
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe(`/tenant/${managedOrg}/devices`))
    expect(useAuthStore().platformActive).toBe(true)
    expect(page.find('[data-testid="platform-access"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-exit"]').exists()).toBe(false)

    await router.push('/observability')
    expect(router.currentRoute.value.name).toBe('observability')
    // Navigating to /my-devices inside trusted_workspace redirects back to all devices rather than exiting.
    await router.push('/my-devices')
    expect(router.currentRoute.value.path).toBe(`/tenant/${managedOrg}/devices`)
  })
})
