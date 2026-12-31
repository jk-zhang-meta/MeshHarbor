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
vi.mock('@/views/admin/PlatformAccountsView.vue', () => ({ default: { template: '<div />' } }))

const vuetify = createVuetify({ components, directives })
const piniaUser = { id: 'operator', email: 'operator@example.test', username: 'op', display_name: 'Operator' }
const managedOrg = '111111111111111111111111'
const otherOrg = '222222222222222222222222'
let wrapper: VueWrapper | undefined
let trustedWorkspace: boolean

function access() {
  return {
    eligible: true,
    tenant_id: managedOrg,
    paired: trustedWorkspace,
    active: trustedWorkspace,
    expires_at: trustedWorkspace ? Math.floor(Date.now() / 1000) + 86_400 : null,
    trusted_workspace: trustedWorkspace,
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
  trustedWorkspace = false
  vi.mocked(api.platformProfile).mockImplementation(async () => ({ ...piniaUser, is_platform_admin: trustedWorkspace }))
  vi.mocked(api.get).mockImplementation(async path => {
    if (path === '/auth/me') return { ...piniaUser, is_platform_admin: true }
    if (path === '/platform/access') return access()
    if (path === '/auth/approval/access') return { enabled: true, is_owner: true }
    if (path === '/capabilities') return { modules: ['fleet', 'network', 'remote'] }
    if (path === '/tenant') return [
      { id: otherOrg, name: 'Personal', slug: 'personal' },
      { id: managedOrg, name: 'Managed', slug: 'managed' },
    ]
    return { permissions: 0, is_owner: true }
  })
  vi.mocked(api.post).mockImplementation(async () => access())
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  useAuthStore().$dispose()
  pairing.open = false
  localStorage.clear()
  vi.unstubAllGlobals()
})

describe('strict PersonalWeb trusted_workspace vs non-PersonalWeb personal separation', () => {
  it('keeps direct :443 browser logins strictly personal with no platform-enter, no organization nav, and no operator routes', async () => {
    trustedWorkspace = false
    const page = await open(`/tenant/${otherOrg}/devices`)

    expect(useAuthStore().isSuperAdminWorkspace).toBe(false)
    expect(currentPlatformView()).toBeNull()
    expect(page.find('[data-testid="nav-devices"]').exists()).toBe(true)
    expect(page.find('[data-testid="nav-vpn"]').exists()).toBe(true)
    expect(page.find('[data-testid="nav-public-ingress"]').exists()).toBe(true)

    // Strictly hidden on :443 personal web (even for super-admin accounts)
    expect(page.find('[data-testid="platform-enter"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-exit"]').exists()).toBe(false)
    expect(page.find('[data-testid="personal-devices-nav"]').exists()).toBe(false)
    expect(page.find('[data-testid="nav-organization"]').exists()).toBe(false)
    expect(page.find('[data-testid="nav-platform-accounts"]').exists()).toBe(false)
    expect(page.find('[data-testid="nav-observability"]').exists()).toBe(false)
    expect(page.find('[data-testid="account-approval-nav"]').exists()).toBe(false)

    // Personal browser pairing remains available independently of platform administration
    pairing.open = true
    await page.vm.$nextTick()
    expect(page.findComponent({ name: 'BrowserPairingDialog' }).exists()).toBe(true)
    pairing.open = false
    await page.vm.$nextTick()

    // Operator routes & tenant org-admin routes redirect back to personal Devices
    await router.push('/observability')
    expect(router.currentRoute.value.name).toBe('devices')
    await router.push('/accounts')
    expect(router.currentRoute.value.name).toBe('devices')
    await router.push('/account-approval')
    expect(router.currentRoute.value.name).toBe('devices')
    await router.push(`/tenant/${otherOrg}/admin/members`)
    expect(router.currentRoute.value.name).toBe('devices')
    expect(api.post).not.toHaveBeenCalled()
  })

  it('redirects /device-shares to unified Sharing & Invitations and preserves ?desktop=1 for /my-devices', async () => {
    trustedWorkspace = false
    await open('/device-shares')
    expect(router.currentRoute.value.name).toBe('sharing')

    await router.push('/my-devices?desktop=1')
    expect(router.currentRoute.value.name).toBe('my-devices')
    expect(router.currentRoute.value.query.desktop).toBe('1')

    // Activation confirmation email link `/auth/login` redirects cleanly to `login` (never 404)
    expect(router.resolve('/auth/login').matched[0]?.redirect).toEqual({ name: 'login' })
  })

  it('auto-activates trusted_workspace (PersonalWeb Super-Admin) with flat Accounts + Observability and zero org/exit chrome', async () => {
    trustedWorkspace = true
    const page = await open('/')
    await vi.waitFor(() => expect(router.currentRoute.value.path).toBe(`/tenant/${managedOrg}/devices`))

    expect(useAuthStore().isSuperAdminWorkspace).toBe(true)
    expect(currentPlatformView()?.tenantId).toBe(managedOrg)
    // Default Devices nav stays calm ("Devices", never renamed to platform inventory);
    // cross-account & Guest browsing lives in the dedicated Superadmin console.
    expect(page.get('[data-testid="nav-devices"]').text()).toContain('Devices')
    expect(page.find('[data-testid="nav-superadmin"]').exists()).toBe(true)
    expect(page.find('[data-testid="nav-platform-accounts"]').exists()).toBe(true)
    expect(page.find('[data-testid="nav-observability"]').exists()).toBe(true)

    // Replaced/hidden chrome in Super-Admin workspace
    expect(page.find('[data-testid="nav-organization"]').exists()).toBe(false)
    expect(page.find('[data-testid="personal-devices-nav"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-enter"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-exit"]').exists()).toBe(false)
    expect(page.find('[data-testid="platform-active"]').exists()).toBe(false)
    expect(page.find('[data-testid="account-approval-nav"]').exists()).toBe(false)

    // Flat Accounts & Observability routes work, and legacy /account-approval redirects to /accounts?status=pending
    await router.push('/accounts')
    expect(router.currentRoute.value.name).toBe('platform-accounts')
    await router.push('/observability')
    expect(router.currentRoute.value.name).toBe('observability')
    await router.push('/account-approval')
    expect(router.currentRoute.value.name).toBe('platform-accounts')
    expect(router.currentRoute.value.query.status).toBe('pending')
    expect(api.post).not.toHaveBeenCalled()
  })
})
