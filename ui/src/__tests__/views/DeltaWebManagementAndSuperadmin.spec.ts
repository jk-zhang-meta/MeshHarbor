// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import i18n, { setLocale } from '@/plugins/i18n'
import { ApiError, api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useAgentStore } from '@/stores/agents'
import { useDeviceStore, type DeviceRow } from '@/stores/devices'
import { useTenantStore } from '@/stores/tenant'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { ADMINISTRATOR } from '@/utils/permissions'
import AgentsSection from '@/components/admin/AgentsSection.vue'
import ManagementDevicesPanel from '@/components/devices/ManagementDevicesPanel.vue'
import DevicesView from '@/views/devices/DevicesView.vue'
import SuperadminView from '@/views/admin/SuperadminView.vue'
import AppLayout from '@/components/layout/AppLayout.vue'
import appRouter from '@/plugins/router'

vi.mock('@/api/client', () => ({
  ApiError: class ApiError extends Error {
    status: number
    data: unknown
    constructor(status: number, data: unknown) {
      super(typeof data === 'string' ? data : (data as { message?: string } | null)?.message || `API error ${status}`)
      this.status = status
      this.data = data
    }
  },
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    platformProfile: vi.fn(),
  },
}))
vi.mock('@/stores/ws', () => ({
  useWsStore: () => ({
    status: 'connected',
    forceRedial: vi.fn(),
    disconnect: vi.fn(),
    connect: vi.fn(),
    setTenantAffinity: vi.fn(),
  }),
}))
vi.mock('@/composables/usePush', () => ({
  subscribePush: async () => {},
  unsubscribePush: async () => {},
}))
vi.mock('@/stores/notification', () => ({
  useNotificationStore: () => ({ unreadCount: 0, fetchUnreadCount: vi.fn() }),
}))
vi.mock('@/stores/orgBadges', () => ({
  useOrgBadgesStore: () => ({
    anyForeignActivity: () => false,
    badgeCount: () => 0,
    hasDeviceEvents: () => false,
    fetchSummary: vi.fn(),
  }),
}))

const vuetify = createVuetify({ components, directives })
const TID = '65f0000000000000000000aa'
const OTHER_TID = '65f0000000000000000000bb'

let wrapper: VueWrapper | undefined

beforeAll(() => {
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
})

beforeEach(async () => {
  vi.clearAllMocks()
  await setLocale('en', { persist: false })
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  document.body.innerHTML = ''
  localStorage.clear()
})

function makeDeviceRow(over: Partial<DeviceRow> = {}): DeviceRow {
  return {
    kind: 'agent',
    id: 'dev-1',
    tenant_id: TID,
    owner_user_id: 'u-admin',
    owner_email: 'admin@example.com',
    owner_display_name: 'Admin',
    name: 'macbook-pro',
    display_name: 'MacBook Pro',
    machine_id: 'mach-1',
    os: 'macos',
    version: '9.6.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-12-31T08:00:00Z',
    created_at: '2026-12-01T08:00:00Z',
    overlay_ip: '100.64.0.10',
    ...over,
  }
}

describe('Delta Track D2 — Management Devices for Every Account Owner', () => {
  it('displays 3-tier badges & one-way rule, toggles standard device via PUT, preserves pinned IDs, locks invited/pinned switches, and fails closed when unauthenticated', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: false,
    })
    const deviceStore = useDeviceStore()
    deviceStore.items = [
      makeDeviceRow({ id: 'd-pin', name: 'pinned-mac', is_management_device: true, device_tier: 'management' }),
      makeDeviceRow({ id: 'd-std', name: 'work-win', is_management_device: false, device_tier: 'standard' }),
      makeDeviceRow({ id: 'd-inv', name: 'friend-linux', is_management_device: false, device_tier: 'invited' }),
    ]

    const preToggleSnapshot = {
      management_device_ids: ['d-pin'],
      pinned_device_ids: ['d-pin'],
      revision: 2,
      devices: [
        {
          id: 'd-pin',
          name: 'pinned-mac',
          display_name: 'Pinned Mac',
          os: 'macos',
          is_online: true,
          is_management_device: true,
          is_pinned: true,
          tier: 'management',
        },
        {
          id: 'd-std',
          name: 'work-win',
          display_name: 'Work PC',
          os: 'windows',
          is_online: true,
          is_management_device: false,
          is_pinned: false,
          tier: 'standard',
        },
        {
          id: 'd-inv',
          name: 'friend-linux',
          display_name: 'Friend Box',
          os: 'linux',
          is_online: false,
          is_management_device: false,
          is_pinned: false,
          tier: 'invited',
        },
      ],
    }
    vi.mocked(api.get).mockResolvedValue(preToggleSnapshot)

    vi.mocked(api.put).mockResolvedValueOnce({
      management_device_ids: ['d-pin', 'd-std'],
      pinned_device_ids: ['d-pin'],
      revision: 3,
      devices: [
        {
          id: 'd-pin',
          name: 'pinned-mac',
          display_name: 'Pinned Mac',
          os: 'macos',
          is_online: true,
          is_management_device: true,
          is_pinned: true,
          tier: 'management',
        },
        {
          id: 'd-std',
          name: 'work-win',
          display_name: 'Work PC',
          os: 'windows',
          is_online: true,
          is_management_device: true,
          is_pinned: false,
          tier: 'management',
        },
        {
          id: 'd-inv',
          name: 'friend-linux',
          display_name: 'Friend Box',
          os: 'linux',
          is_online: false,
          is_management_device: false,
          is_pinned: false,
          tier: 'invited',
        },
      ],
    })

    wrapper = mount(ManagementDevicesPanel, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n] },
    })
    await flushPromises()

    expect(api.get).toHaveBeenCalledWith(`/tenant/${TID}/management-devices`)
    expect(wrapper.find('[data-testid="mgmt-tiers-explainer"]').exists()).toBe(true)
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-pin"]').text()).toContain('Management')
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-std"]').text()).toContain('Standard')
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-inv"]').text()).toContain('Invited · Shared')

    // Zero internal protocol tags or v1/v2 labels
    expect(wrapper.text()).not.toMatch(/\bv[12]\b/i)

    // Pinned & invited switches are disabled; standard switch is enabled
    const pinInput = wrapper.get<HTMLInputElement>('[data-testid="mgmt-device-toggle-d-pin"] input')
    const stdInput = wrapper.get<HTMLInputElement>('[data-testid="mgmt-device-toggle-d-std"] input')
    const invInput = wrapper.get<HTMLInputElement>('[data-testid="mgmt-device-toggle-d-inv"] input')
    expect(pinInput.attributes('disabled')).toBeDefined()
    expect(invInput.attributes('disabled')).toBeDefined()
    expect(stdInput.attributes('disabled')).toBeUndefined()

    // Toggle standard device ON -> always re-reads fresh GET inside lock & sends PUT preserving pinned ID
    await stdInput.setValue(true)
    await flushPromises()

    expect(vi.mocked(api.get)).toHaveBeenCalledTimes(2)
    expect(api.put).toHaveBeenCalledWith(`/tenant/${TID}/management-devices`, {
      device_ids: ['d-pin', 'd-std'],
    })
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-std"]').text()).toContain('Management')
    expect(deviceStore.items.find((r) => r.id === 'd-std')?.is_management_device).toBe(true)
    expect(deviceStore.items.find((r) => r.id === 'd-std')?.device_tier).toBe('management')

    // Unauthenticated fail-closed: clearing auth.user prevents any PUT /management-devices
    vi.mocked(api.put).mockClear()
    auth.user = null
    await flushPromises()
    const stdInputAfterLogout = wrapper.get<HTMLInputElement>('[data-testid="mgmt-device-toggle-d-std"] input')
    await stdInputAfterLogout.setValue(false)
    await flushPromises()
    expect(api.put).not.toHaveBeenCalled()
  })

  it('renders crisp zh-CN 3-tier badges (管理 / 普通 / 邀请·分享)', async () => {
    await setLocale('zh-CN', { persist: false })
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.mocked(api.get).mockResolvedValueOnce({
      management_device_ids: ['d-m'],
      pinned_device_ids: [],
      revision: 1,
      devices: [
        { id: 'd-m', name: 'm1', is_management_device: true, tier: 'management' },
        { id: 'd-s', name: 's1', is_management_device: false, tier: 'standard' },
        { id: 'd-i', name: 'i1', is_management_device: false, tier: 'invited' },
      ],
    })

    wrapper = mount(ManagementDevicesPanel, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n] },
    })
    await flushPromises()

    expect(wrapper.get('[data-testid="mgmt-device-tier-d-m"]').text()).toContain('管理')
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-s"]').text()).toContain('普通')
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-i"]').text()).toContain('邀请·分享')
  })
})

describe('Delta Track D2 — Default Own View + Dedicated Superadmin Sidebar & Routing', () => {
  it('defaults agentStore.fetchAgents to scope=own even for superadmin accounts', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    }
    vi.mocked(api.get).mockResolvedValueOnce({ items: [], total: 0, page: 1, per_page: 100, total_pages: 1 })

    const agentStore = useAgentStore()
    await agentStore.fetchAgents(TID)
    expect(api.get).toHaveBeenCalledWith(`/tenant/${TID}/agent?per_page=100&scope=own`)
  })

  it('keeps DevicesView strictly own-only with zero SuperAdminScopeBar and exposes Management Devices button', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    }
    auth.platformActive = true
    auth.platformAccess = {
      eligible: true,
      tenant_id: TID,
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 86_400,
      trusted_workspace: true,
    }

    const deviceStore = useDeviceStore()
    deviceStore.items = [
      makeDeviceRow({ id: 'own-1', name: 'My Mac', owner_user_id: 'u-admin', tenant_id: TID }),
      makeDeviceRow({ id: 'other-1', name: 'Alice PC', owner_user_id: 'u-alice', tenant_id: OTHER_TID }),
      makeDeviceRow({ id: 'guest-1', name: 'Guest Laptop', is_guest: true, owner_user_id: 'u-admin', tenant_id: TID }),
    ]

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: DevicesView },
        { path: '/tenant/:tenantId/quickdrop', name: 'quickdrop', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/devices`)
    await router.isReady()

    wrapper = mount(DevicesView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          AgentsSection: { template: '<div data-testid="stub-agents" />' },
          ManagedDevicesSection: true,
          ManagementDevicesPanel: { template: '<div data-testid="stub-mgmt-panel" />' },
        },
      },
    })
    await flushPromises()

    // No SuperAdminScopeBar on default Devices view!
    expect(wrapper.find('[data-testid="superadmin-scope-bar"]').exists()).toBe(false)
    // Management Devices trigger button is visible and opens the drawer
    expect(wrapper.find('[data-testid="devices-management-btn"]').exists()).toBe(true)
    // Class count reflects ONLY own non-guest device (1, not 3!)
    expect(wrapper.get('[data-testid="devices-class-pill-all"]').text()).toContain('(1)')
  })

  it('shows Superadmin sidebar item & unlocks /admin/grants and /superadmin on normal :443 login for superadmin, while blocking /superadmin for ordinary users', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network', 'remote'] as never
    caps.loaded = true

    const tenantStore = useTenantStore()
    tenantStore.current = { id: TID, name: 'Personal', slug: 'personal' } as never
    tenantStore.tenants = [{ id: TID, name: 'Personal', slug: 'personal' }] as never
    tenantStore.isOwner = true
    tenantStore.myPermissions = ADMINISTRATOR
    tenantStore.myPermissionsTenantId = TID

    // 1. Superadmin on normal :443 browser (NO trusted_workspace!)
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    })
    auth.platformAccess = {
      eligible: true,
      tenant_id: TID,
      paired: false,
      active: false,
      expires_at: null,
      trusted_workspace: false,
    }
    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path === '/tenant') return [{ id: TID, name: 'Personal', slug: 'personal' }]
      if (path === '/platform/access') return auth.platformAccess
      if (path.startsWith('/tenant/') && path.includes('/agent')) {
        return { items: [], total: 0, page: 1, per_page: 100, total_pages: 1 }
      }
      return { permissions: ADMINISTRATOR, is_owner: true }
    })

    await appRouter.push(`/tenant/${TID}/devices`)
    await appRouter.isReady()

    wrapper = mount(AppLayout, {
      global: {
        plugins: [pinia, vuetify, i18n, appRouter],
        stubs: {
          NotificationPanel: true,
          KeyedRouterView: true,
          SearchDialog: true,
          BrowserPairingDialog: true,
        },
      },
    })
    await flushPromises()

    // Devices nav keeps calm label ("Devices", never renamed to "All devices")
    expect(wrapper.get('[data-testid="nav-devices"]').text()).toContain('Devices')
    expect(wrapper.get('[data-testid="nav-devices"]').text()).not.toContain('All devices')
    // Dedicated Superadmin nav item IS visible on normal :443 login!
    expect(wrapper.find('[data-testid="nav-superadmin"]').exists()).toBe(true)

    // Navigating to /tenant/:tid/superadmin & /superadmin works WITHOUT trusted_workspace!
    await appRouter.push(`/tenant/${TID}/superadmin`)
    expect(appRouter.currentRoute.value.name).toBe('superadmin')
    await appRouter.push('/superadmin')
    expect(appRouter.currentRoute.value.name).toBe('superadmin')
    expect(appRouter.currentRoute.value.params.tenantId).toBe(TID)

    // Navigating to /tenant/:tid/admin/grants & /tenant/:tid/management-devices is NOT redirected away!
    await appRouter.push(`/tenant/${TID}/admin/grants`)
    expect(appRouter.currentRoute.value.name).toBe('admin-grants')
    await appRouter.push(`/tenant/${TID}/management-devices`)
    expect(appRouter.currentRoute.value.name).toBe('management-devices')

    // 2. Ordinary account owner (`is_platform_admin: false`)
    auth.user = {
      id: 'u-bob',
      email: 'bob@example.com',
      username: 'bob',
      display_name: 'Bob',
      is_platform_admin: false,
    }
    await flushPromises()

    // Superadmin nav item hidden for ordinary users
    expect(wrapper.find('[data-testid="nav-superadmin"]').exists()).toBe(false)
    // Ordinary user CANNOT enter /superadmin (redirected cleanly to devices)
    await appRouter.push(`/tenant/${TID}/superadmin`)
    expect(appRouter.currentRoute.value.name).toBe('devices')
    // Ordinary user CAN open /admin/grants and /management-devices!
    await appRouter.push(`/tenant/${TID}/admin/grants`)
    expect(appRouter.currentRoute.value.name).toBe('admin-grants')
    await appRouter.push(`/tenant/${TID}/management-devices`)
    expect(appRouter.currentRoute.value.name).toBe('management-devices')
  })
})

describe('Delta Track D2 — Dedicated SuperadminView Console', () => {
  it('queries scope=all|others|guests & owner filter, displays all accounts + unlogged-in guests, and wires 1-click RC/SSH/Exec/Manage', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    })

    const ownRow = makeDeviceRow({
      id: 'a-own',
      name: 'admin-mac',
      display_name: 'Admin Mac',
      owner_user_id: 'u-admin',
      owner_email: 'admin@example.com',
      owner_display_name: 'Admin',
      is_management_device: true,
      device_tier: 'management',
    })
    const aliceRow = makeDeviceRow({
      id: 'a-alice',
      tenant_id: OTHER_TID,
      tenant_name: 'Alice Space',
      name: 'alice-workstation',
      display_name: 'Alice Workstation',
      owner_user_id: 'u-alice',
      owner_email: 'alice@example.com',
      owner_display_name: 'Alice',
      os: 'windows',
      device_tier: 'standard',
    })
    const guestRow = makeDeviceRow({
      id: 'a-guest',
      name: 'guest-kiosk',
      display_name: 'Guest Kiosk',
      is_guest: true,
      os: 'linux',
      owner_user_id: '',
      owner_email: null,
      owner_display_name: null,
    })

    const owners = [
      { user_id: 'u-admin', email: 'admin@example.com', display_name: 'Admin', count: 1 },
      { user_id: 'u-alice', email: 'alice@example.com', display_name: 'Alice', count: 1 },
    ]

    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url.includes('/device?')) {
        if (url.includes('scope=guests')) {
          return { items: [guestRow], total: 1, page: 1, per_page: 50, total_pages: 1, owners: [] }
        }
        if (url.includes('scope=others')) {
          return { items: [aliceRow], total: 1, page: 1, per_page: 50, total_pages: 1, owners }
        }
        if (url.includes('owner=u-alice')) {
          return { items: [aliceRow], total: 1, page: 1, per_page: 50, total_pages: 1, owners }
        }
        return {
          items: [ownRow, aliceRow, guestRow],
          total: 3,
          page: 1,
          per_page: 50,
          total_pages: 1,
          owners,
          facets: {
            total: 3,
            online: 3,
            stale: 0,
            offline: 0,
            owned: 2,
            guest: 1,
            invited: 0,
            ephemeral: 0,
            vpn_nodes: 0,
            vpn_exits: 0,
            vpn_entries: 0,
            relay_nodes: 0,
            gpu_servers: 0,
            outdated: 0,
            with_overlay: 3,
            without_overlay: 0,
            os_counts: [],
            country_counts: [],
            zone_counts: [],
            tag_counts: [],
          },
        }
      }
      if (url === `/tenant/${OTHER_TID}/agent/a-alice`) {
        return {
          id: 'a-alice',
          tenant_id: OTHER_TID,
          owner_user_id: 'u-alice',
          name: 'alice-workstation',
          display_name: 'Alice Workstation',
          machine_id: 'mach-alice',
          os: 'windows',
          agent_version: '9.6.0',
          status: 'online',
          presence: 'online',
          is_online: true,
          last_seen_at: '2026-12-31T08:00:00Z',
          access_policy: {
            consent_mode: 'prompt',
            allowed_role_ids: [],
            allowed_user_ids: [],
            auto_terminate_idle_minutes: null,
          },
        }
      }
      return {}
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/superadmin', name: 'superadmin', component: SuperadminView },
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/superadmin`)
    await router.isReady()

    wrapper = mount(SuperadminView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          SshTerminalDrawer: {
            props: ['modelValue', 'tenantId', 'batchTargetIds'],
            template: '<div v-if="modelValue" data-testid="stub-ssh-drawer" :data-tenant-id="tenantId">{{ batchTargetIds.join(",") }}</div>',
          },
          DeviceConsoleDialog: {
            props: ['modelValue', 'tenantId', 'agent'],
            template: '<div v-if="modelValue" data-testid="stub-exec-dialog" :data-tenant-id="tenantId">{{ agent.id }}</div>',
          },
          DeviceHubDrawer: {
            props: ['modelValue', 'tenantId', 'device'],
            emits: ['update:modelValue', 'openSsh', 'upgrade'],
            template: '<div v-if="modelValue" data-testid="stub-manage-drawer" :data-tenant-id="tenantId">{{ device?.id }}</div>',
          },
        },
      },
    })
    await flushPromises()

    // Initial "All" tab renders own + foreign + unlogged-in Guest
    expect(wrapper.find('[data-testid="sa-device-row-a-own"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sa-device-row-a-alice"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sa-device-row-a-guest"]').exists()).toBe(true)

    // Switch to "Other Accounts" tab -> calls scope=others
    vi.mocked(api.get).mockClear()
    await wrapper.get('[data-testid="superadmin-tab-others"]').trigger('click')
    await flushPromises()
    expect(
      vi.mocked(api.get).mock.calls.some(([u]) => String(u).includes('scope=others')),
    ).toBe(true)
    expect(wrapper.find('[data-testid="sa-device-row-a-alice"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sa-device-row-a-guest"]').exists()).toBe(false)

    // Switch to "Unlogged-in Guest" tab -> calls scope=guests
    vi.mocked(api.get).mockClear()
    await wrapper.get('[data-testid="superadmin-tab-guests"]').trigger('click')
    await flushPromises()
    expect(
      vi.mocked(api.get).mock.calls.some(([u]) => String(u).includes('scope=guests')),
    ).toBe(true)
    expect(wrapper.find('[data-testid="sa-device-row-a-guest"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sa-device-row-a-alice"]').exists()).toBe(false)

    // Back to "All" tab and verify 1-click SSH / Exec / Manage actions on Alice's device
    await wrapper.get('[data-testid="superadmin-tab-all"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="sa-action-rc-a-alice"]').exists()).toBe(true)

    await wrapper.get('[data-testid="sa-action-ssh-a-alice"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="stub-ssh-drawer"]').text()).toBe('a-alice')
    expect(wrapper.get('[data-testid="stub-ssh-drawer"]').attributes('data-tenant-id')).toBe(OTHER_TID)

    await wrapper.get('[data-testid="sa-action-exec-a-alice"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="stub-exec-dialog"]').text()).toBe('a-alice')
    expect(wrapper.get('[data-testid="stub-exec-dialog"]').attributes('data-tenant-id')).toBe(OTHER_TID)

    await wrapper.get('[data-testid="sa-action-manage-a-alice"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="stub-manage-drawer"]').text()).toBe('a-alice')
  })
})

describe('Delta Track D2 — P1-01..P1-07 & P2-01..P2-05 Regression Suite', () => {
  function deferred<T>() {
    let resolve!: (val: T) => void
    let reject!: (err: unknown) => void
    const promise = new Promise<T>((res, rej) => {
      resolve = res
      reject = rej
    })
    return { promise, resolve, reject }
  }

  it('P1-01 & P2-03: defaults agentStore to scope=own for ordinary users, strictly excludes foreign-owner/ownerless rows even with owners.length > 1, gates canPowerControl, and preserves server-wide pagination total', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.user = {
      id: 'u-ordinary',
      email: 'user@example.com',
      username: 'user',
      display_name: 'Ordinary User',
      is_platform_admin: false,
    }
    const tenantStore = useTenantStore()
    tenantStore.current = { id: TID, name: 'Personal', slug: 'personal' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network', 'remote'] as never

    // 1. Ordinary user agentStore.fetchAgents unconditionally sends scope=own
    vi.mocked(api.get).mockResolvedValueOnce({ items: [], total: 0, page: 1, per_page: 100, total_pages: 1 })
    const agentStore = useAgentStore()
    await agentStore.fetchAgents(TID)
    expect(api.get).toHaveBeenCalledWith(`/tenant/${TID}/agent?per_page=100&scope=own`)

    // Seed a stale cached agent matching the ownerless row ID with u-ordinary to prove
    // isVerifiedOwnedRow does NOT accept ownerless rows via stale agentStore cache!
    agentStore.agents = [
      {
        id: 'd-ownerless',
        tenant_id: TID,
        owner_user_id: 'u-ordinary',
        name: 'orphan-box',
        machine_id: 'mach-orphan',
        os: 'linux',
        agent_version: '9.6.0',
        status: 'online',
        is_online: true,
        last_seen_at: '2026-12-31T08:00:00Z',
        access_policy: {
          consent_mode: 'prompt',
          allowed_role_ids: [],
          allowed_user_ids: [],
          auto_terminate_idle_minutes: null,
        },
      } as never,
    ]

    // 2. Mixed-owner response with owners.length > 1, foreign-owner, ownerless (no is_guest flag), and guest rows
    const ownRow = makeDeviceRow({ id: 'd-own', name: 'my-mac', display_name: 'my-mac', owner_user_id: 'u-ordinary', tenant_id: TID })
    const foreignRow = makeDeviceRow({ id: 'd-foreign', name: 'bob-pc', display_name: 'bob-pc', owner_user_id: 'u-bob', tenant_id: TID })
    const ownerlessRow = makeDeviceRow({
      id: 'd-ownerless',
      name: 'orphan-box',
      display_name: 'orphan-box',
      owner_user_id: '',
      is_guest: false,
      tenant_id: TID,
    })
    const guestRow = makeDeviceRow({ id: 'd-guest', name: 'guest-kiosk', display_name: 'guest-kiosk', owner_user_id: 'u-ordinary', is_guest: true, tenant_id: TID })

    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url.startsWith(`/tenant/${TID}/device?`)) {
        return {
          items: [ownRow, foreignRow, ownerlessRow, guestRow],
          total: 120,
          page: 1,
          per_page: 50,
          total_pages: 3,
          owners: [
            { user_id: 'u-ordinary', email: 'user@example.com', count: 1 },
            { user_id: 'u-bob', email: 'bob@example.com', count: 1 },
          ],
        }
      }
      return { items: [], total: 0 }
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/quickdrop', name: 'quickdrop', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/devices`)
    await router.isReady()

    wrapper = mount(AgentsSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n, router] },
    })
    await flushPromises()

    // Only ownRow survives in AgentsSection even when owners.length > 1
    expect(wrapper.text()).toContain('my-mac')
    expect(wrapper.text()).not.toContain('bob-pc')
    expect(wrapper.text()).not.toContain('orphan-box')
    expect(wrapper.text()).not.toContain('guest-kiosk')
    // P2-03: Server-wide total stays consistent across pages (120, NEVER collapsed to 1 or page-dependent!)
    expect(wrapper.text()).toContain('120')
    wrapper.unmount()

    // 3. DevicesView excludes ownerless & foreign-owner rows and gates canPowerControl strictly on verified ownership
    const deviceStore = useDeviceStore()
    deviceStore.items = [ownRow, foreignRow, ownerlessRow, guestRow]
    agentStore.agents = []
    wrapper = mount(DevicesView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          AgentsSection: { template: '<div />' },
          ManagedDevicesSection: true,
          ManagementDevicesPanel: true,
          DeviceHubDrawer: {
            props: ['modelValue', 'device'],
            template: '<div v-if="modelValue" data-testid="stub-hub" :data-can-power="String(device?.canPowerControl)">{{ device?.id }}</div>',
          },
        },
      },
    })
    await flushPromises()
    expect(wrapper.get('[data-testid="devices-class-pill-all"]').text()).toContain('(1)')
    // Open hub menu -> only ownRow exists (ownerlessRow & foreignRow excluded)
    const vm = wrapper.vm as unknown as {
      allTargets: Array<{ id: string; canPowerControl?: boolean }>
    }
    expect(vm.allTargets.map((t) => t.id)).toEqual(['d-own'])
    expect(vm.allTargets[0]?.canPowerControl).toBe(true)
  })

  it('P1-02: aborts management-device PUT cleanly when tenantId switches while GET /management-devices is in flight', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: false,
    }
    const tenantStore = useTenantStore()
    tenantStore.isOwner = true
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network', 'remote'] as never

    const ownRow = makeDeviceRow({ id: 'd-tenant-a', name: 'tenant-a-mac', owner_user_id: 'u-admin', tenant_id: TID })
    const getMgmtDeferred = deferred<{
      management_device_ids: string[]
      pinned_device_ids: string[]
      revision: number
      devices: Array<{ id: string; name: string; is_management_device: boolean; tier: 'standard' | 'management' }>
    }>()

    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url === `/tenant/${TID}/management-devices`) return getMgmtDeferred.promise
      if (url.includes('/device?')) {
        return Promise.resolve({ items: [ownRow], total: 1, page: 1, per_page: 50, total_pages: 1 })
      }
      return Promise.resolve({ items: [], total: 0 })
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/devices`)
    await router.isReady()

    wrapper = mount(AgentsSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n, router] },
    })
    await flushPromises()

    const vm = wrapper.vm as unknown as {
      toggleManagementDevice: (row: DeviceRow) => Promise<void>
    }
    const togglePromise = vm.toggleManagementDevice(ownRow)
    await flushPromises()

    // Switch tenant from A (TID) to B (OTHER_TID) while GET /management-devices is still pending!
    await wrapper.setProps({ tenantId: OTHER_TID })
    await flushPromises()

    // Resolve Tenant A's GET -> PUT MUST NEVER BE CALLED (neither for Tenant A nor Tenant B)!
    getMgmtDeferred.resolve({
      management_device_ids: ['d-existing-in-a'],
      pinned_device_ids: [],
      revision: 1,
      devices: [{ id: 'd-tenant-a', name: 'tenant-a-mac', is_management_device: false, tier: 'standard' }],
    })
    await togglePromise
    await flushPromises()

    expect(api.put).not.toHaveBeenCalled()
  })

  it('P1-03, P2-01, P2-02 & P2-05: serializes concurrent management toggles, discards stale pre-save reads, handles null clearable search, and localizes errors', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.user = {
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: false,
    }
    const tenantStore = useTenantStore()
    tenantStore.isOwner = true
    tenantStore.myPermissions = ADMINISTRATOR
    vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network', 'remote'] as never

    // Part A: ManagementDevicesPanel — stale GET started before OR during PUT must NOT overwrite PUT's newer snapshot!
    const initialLoad = {
      management_device_ids: [],
      pinned_device_ids: [],
      revision: 1,
      devices: [
        { id: 'd-1', name: 'mac-1', os: 'macos', is_online: true, is_management_device: false, tier: 'standard' as const },
      ],
    }
    const postPutSnapshot = {
      management_device_ids: ['d-1'],
      pinned_device_ids: [],
      revision: 2,
      devices: [
        { id: 'd-1', name: 'mac-1', os: 'macos', is_online: true, is_management_device: true, tier: 'management' as const },
      ],
    }
    const staleRefresh = deferred<typeof initialLoad>()
    const midPutRefresh = deferred<typeof initialLoad>()
    const togglePutDeferred = deferred<typeof postPutSnapshot>()
    let mgmtGetCalls = 0
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url === `/tenant/${TID}/management-devices`) {
        mgmtGetCalls += 1
        if (mgmtGetCalls === 1) return Promise.resolve(initialLoad)
        if (mgmtGetCalls === 2) return staleRefresh.promise
        if (mgmtGetCalls === 3) return Promise.resolve(initialLoad)
        if (mgmtGetCalls === 4) return midPutRefresh.promise
        return Promise.resolve(postPutSnapshot)
      }
      return Promise.resolve({})
    })
    vi.mocked(api.put).mockReturnValueOnce(togglePutDeferred.promise)

    wrapper = mount(ManagementDevicesPanel, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n] },
    })
    await flushPromises()

    // P2-01: Clearable v-text-field emitting null must NOT throw
    const searchComp = wrapper.findComponent(components.VTextField)
    searchComp.vm.$emit('update:modelValue', null)
    await flushPromises()
    expect(wrapper.find('[data-testid="mgmt-device-row-d-1"]').exists()).toBe(true)

    // Start a pre-PUT refresh (GET #2), then toggle ON (fresh GET #3 + deferred PUT), then start a mid-PUT load (GET #4)
    const panelVm = wrapper.vm as unknown as { load: () => Promise<void> }
    const refreshPromise = panelVm.load()
    await flushPromises()
    const toggleInput = wrapper.get<HTMLInputElement>('[data-testid="mgmt-device-toggle-d-1"] input')
    await toggleInput.setValue(true)
    await flushPromises()

    // PUT is now in flight -> start a mid-PUT load (GET #4), then resolve PUT (bumps global epoch AFTER resolve too!)
    const midPutPromise = panelVm.load()
    await flushPromises()
    togglePutDeferred.resolve(postPutSnapshot)
    await flushPromises()
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-1"]').text()).toContain('Management')

    // Late pre-PUT GET (#2) AND late mid-PUT GET (#4) both resolve with stale rev 1 -> BOTH MUST BE DISCARDED!
    staleRefresh.resolve(initialLoad)
    midPutRefresh.resolve(initialLoad)
    await Promise.all([refreshPromise, midPutPromise])
    await flushPromises()
    expect(wrapper.get('[data-testid="mgmt-device-tier-d-1"]').text()).toContain('Management')

    // P2-05: Raw internal API exception string is mapped to localized message, not leaked verbatim
    vi.mocked(api.get).mockResolvedValue(postPutSnapshot)
    vi.mocked(api.put).mockRejectedValueOnce(new ApiError(403, { error: 'forbidden', message: 'internal_rbac_token_xyz' }))
    await toggleInput.setValue(false)
    await flushPromises()
    const errAlert = wrapper.get('[data-testid="mgmt-devices-error"]').text()
    expect(errAlert).toContain('permission')
    expect(errAlert).not.toContain('internal_rbac_token_xyz')
    wrapper.unmount()

    // Part B: AgentsSection — two concurrent toggles serialize so BOTH devices persist (zero lost updates!)
    vi.clearAllMocks()
    const row1 = makeDeviceRow({ id: 'd-a', name: 'box-a', owner_user_id: 'u-admin', tenant_id: TID })
    const row2 = makeDeviceRow({ id: 'd-b', name: 'box-b', owner_user_id: 'u-admin', tenant_id: TID })
    const firstPut = deferred<{
      management_device_ids: string[]
      pinned_device_ids: string[]
      revision: number
      devices: Array<{ id: string; name: string; is_management_device: boolean; tier: 'management' | 'standard' }>
    }>()
    let serverIds: string[] = []
    let putCallCount = 0

    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url === `/tenant/${TID}/management-devices`) {
        return {
          management_device_ids: [...serverIds],
          pinned_device_ids: [],
          revision: putCallCount + 1,
          devices: [
            { id: 'd-a', name: 'box-a', is_management_device: serverIds.includes('d-a'), tier: serverIds.includes('d-a') ? 'management' : 'standard' },
            { id: 'd-b', name: 'box-b', is_management_device: serverIds.includes('d-b'), tier: serverIds.includes('d-b') ? 'management' : 'standard' },
          ],
        }
      }
      if (url.startsWith(`/tenant/${TID}/device?`)) {
        return { items: [row1, row2], total: 2, page: 1, per_page: 50, total_pages: 1 }
      }
      return { items: [], total: 0 }
    })
    vi.mocked(api.put).mockImplementation((_url: string, body: unknown) => {
      putCallCount += 1
      const ids = (body as { device_ids: string[] }).device_ids
      serverIds = [...ids]
      const payload = {
        management_device_ids: [...ids],
        pinned_device_ids: [],
        revision: putCallCount + 1,
        devices: [
          { id: 'd-a', name: 'box-a', is_management_device: ids.includes('d-a'), tier: (ids.includes('d-a') ? 'management' : 'standard') as 'management' | 'standard' },
          { id: 'd-b', name: 'box-b', is_management_device: ids.includes('d-b'), tier: (ids.includes('d-b') ? 'management' : 'standard') as 'management' | 'standard' },
        ],
      }
      if (putCallCount === 1) return firstPut.promise
      return Promise.resolve(payload)
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/devices`)
    await router.isReady()

    wrapper = mount(AgentsSection, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n, router] },
    })
    await flushPromises()

    const agentsVm = wrapper.vm as unknown as {
      toggleManagementDevice: (row: DeviceRow) => Promise<void>
    }
    const p1 = agentsVm.toggleManagementDevice(row1)
    const p2 = agentsVm.toggleManagementDevice(row2)
    await flushPromises()

    // While PUT #1 is still in flight, PUT #2 MUST NOT have started yet!
    expect(putCallCount).toBe(1)
    firstPut.resolve({
      management_device_ids: ['d-a'],
      pinned_device_ids: [],
      revision: 2,
      devices: [
        { id: 'd-a', name: 'box-a', is_management_device: true, tier: 'management' },
        { id: 'd-b', name: 'box-b', is_management_device: false, tier: 'standard' },
      ],
    })
    await Promise.all([p1, p2])
    await flushPromises()

    expect(putCallCount).toBe(2)
    // Second PUT includes BOTH d-a and d-b (no lost update!)
    expect(vi.mocked(api.put).mock.calls[1]?.[1]).toEqual({ device_ids: ['d-a', 'd-b'] })

    // Part C (P2-02): Pinned device cannot be removed via menu toggle
    vi.mocked(api.put).mockClear()
    const pinnedRow = makeDeviceRow({
      id: 'd-pin',
      name: 'pinned-host',
      owner_user_id: 'u-admin',
      tenant_id: TID,
      is_management_device: true,
    })
    vi.mocked(api.get).mockImplementationOnce(async () => ({
      management_device_ids: ['d-pin'],
      pinned_device_ids: ['d-pin'],
      revision: 9,
      devices: [
        { id: 'd-pin', name: 'pinned-host', is_management_device: true, is_pinned: true, tier: 'management' },
      ],
    }))
    await agentsVm.toggleManagementDevice(pinnedRow)
    await flushPromises()
    expect(api.put).not.toHaveBeenCalled()

    // Part D (Cross-component P1-03): Concurrent mutation from AgentsSection + ManagementDevicesPanel
    // shares ONE per-tenant queue and refreshes state before PUT so neither overwrites the other!
    // Reset server state to empty BEFORE mounting panel so both d-a and d-b start OFF.
    serverIds = []
    const panelWrapper = mount(ManagementDevicesPanel, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, i18n] },
    })
    await flushPromises()
    vi.mocked(api.put).mockClear()
    putCallCount = 0
    const crossPut1 = deferred<{
      management_device_ids: string[]
      pinned_device_ids: string[]
      revision: number
      devices: Array<{ id: string; name: string; is_management_device: boolean; tier: 'management' | 'standard' }>
    }>()
    vi.mocked(api.put).mockImplementation((_url: string, body: unknown) => {
      putCallCount += 1
      const ids = (body as { device_ids: string[] }).device_ids
      serverIds = [...ids]
      const payload = {
        management_device_ids: [...ids],
        pinned_device_ids: [],
        revision: putCallCount + 10,
        devices: [
          { id: 'd-a', name: 'box-a', is_management_device: ids.includes('d-a'), tier: (ids.includes('d-a') ? 'management' : 'standard') as 'management' | 'standard' },
          { id: 'd-b', name: 'box-b', is_management_device: ids.includes('d-b'), tier: (ids.includes('d-b') ? 'management' : 'standard') as 'management' | 'standard' },
        ],
      }
      if (putCallCount === 1) return crossPut1.promise
      return Promise.resolve(payload)
    })

    const crossP1 = agentsVm.toggleManagementDevice(row1)
    const panelToggleB = panelWrapper.get<HTMLInputElement>('[data-testid="mgmt-device-toggle-d-b"] input')
    await panelToggleB.setValue(true)
    await flushPromises()
    // ManagementDevicesPanel PUT must wait for AgentsSection's in-flight PUT!
    expect(putCallCount).toBe(1)

    crossPut1.resolve({
      management_device_ids: ['d-a'],
      pinned_device_ids: [],
      revision: 11,
      devices: [
        { id: 'd-a', name: 'box-a', is_management_device: true, tier: 'management' },
        { id: 'd-b', name: 'box-b', is_management_device: false, tier: 'standard' },
      ],
    })
    await crossP1
    await flushPromises()
    expect(putCallCount).toBe(2)
    // ManagementDevicesPanel re-read fresh state and preserved d-a alongside d-b!
    expect(vi.mocked(api.put).mock.calls[1]?.[1]).toEqual({ device_ids: ['d-a', 'd-b'] })
    panelWrapper.unmount()
  })

  it('P1-04 & P2-04: clears stale Account A rows/actions while loading Account B and on failed fetch, invalidates pending Exec & closes dialogs on filter change, guards hub actions during load, clears self-owner on Others, and avoids duplicate page-2 filter fetches', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    })

    const aliceRow = makeDeviceRow({
      id: 'a-alice',
      tenant_id: OTHER_TID,
      name: 'alice-box',
      owner_user_id: 'u-alice',
      owner_display_name: 'Alice',
    })
    const bobDeferred = deferred<unknown>()
    const execAliceDeferred = deferred<unknown>()

    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url === `/tenant/${OTHER_TID}/agent/a-alice`) return execAliceDeferred.promise
      if (url.includes('owner=u-bob')) return bobDeferred.promise
      if (url.includes('/device?')) {
        return Promise.resolve({
          items: [aliceRow],
          total: 100,
          page: url.includes('page=2') ? 2 : 1,
          per_page: 50,
          total_pages: 2,
          owners: [
            { user_id: 'u-admin', display_name: 'Admin', count: 1 },
            { user_id: 'u-alice', display_name: 'Alice', count: 1 },
            { user_id: 'u-bob', display_name: 'Bob', count: 1 },
          ],
        })
      }
      return Promise.resolve({})
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/superadmin', name: 'superadmin', component: SuperadminView },
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/superadmin`)
    await router.isReady()

    wrapper = mount(SuperadminView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          SshTerminalDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="stub-ssh-p104" />',
          },
          DeviceConsoleDialog: {
            props: ['modelValue', 'agent'],
            template: '<div v-if="modelValue" data-testid="stub-exec-p104">{{ agent?.id }}</div>',
          },
          DeviceHubDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="stub-hub-p104" />',
          },
        },
      },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="sa-device-row-a-alice"]').exists()).toBe(true)

    // Open Manage hub dialog AND kick off a pending Exec fetch for Account A
    await wrapper.get('[data-testid="sa-action-manage-a-alice"]').trigger('click')
    await wrapper.get('[data-testid="sa-action-exec-a-alice"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-hub-p104"]').exists()).toBe(true)

    // P2-04: Move to page 2, then change owner filter -> must issue ONLY 1 GET (no duplicate page reset fetch!)
    const vm = wrapper.vm as unknown as {
      page: number
      selectedOwner: string | null
      openSshFromHub: (id: string) => void
    }
    vm.page = 2
    await flushPromises()
    // Page change closes stale hub dialog and invalidates pending Exec
    expect(wrapper.find('[data-testid="stub-hub-p104"]').exists()).toBe(false)
    vi.mocked(api.get).mockClear()

    vm.selectedOwner = 'u-bob'
    await flushPromises()
    const bobCalls = vi.mocked(api.get).mock.calls.filter(([u]) => String(u).includes('owner=u-bob'))
    expect(bobCalls).toHaveLength(1)
    expect(String(bobCalls[0]?.[0])).toContain('page=1')

    // Resolve stale Exec fetch for Account A while Account B is loading -> MUST BE DISCARDED!
    execAliceDeferred.resolve({
      id: 'a-alice',
      tenant_id: OTHER_TID,
      owner_user_id: 'u-alice',
      name: 'alice-box',
      machine_id: 'm-alice',
      os: 'linux',
      agent_version: '9.6.0',
      status: 'online',
      is_online: true,
      last_seen_at: '2026-12-31T08:00:00Z',
      access_policy: { consent_mode: 'prompt', allowed_role_ids: [], allowed_user_ids: [], auto_terminate_idle_minutes: null },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-exec-p104"]').exists()).toBe(false)

    // openSshFromHub is blocked while loading is true
    vm.openSshFromHub('a-alice')
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-ssh-p104"]').exists()).toBe(false)

    // P1-04: While Account B is loading, Account A's row & actions MUST NOT remain rendered/actionable
    expect(wrapper.find('[data-testid="sa-device-row-a-alice"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="sa-action-rc-a-alice"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="superadmin-open-ssh-btn"]').attributes('disabled')).toBeDefined()

    // P1-04 + P2-05: Reject Account B fetch -> rows stay empty and error is localized (no raw internal text)
    bobDeferred.reject(new ApiError(500, { message: 'raw_internal_pg_stack' }))
    await flushPromises()
    expect(wrapper.find('[data-testid="sa-device-row-a-alice"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="superadmin-error"]').text()).not.toContain('raw_internal_pg_stack')

    // P2-04: Switching to "others" clears a previously selected self-owner
    vm.selectedOwner = 'u-admin'
    await flushPromises()
    await wrapper.get('[data-testid="superadmin-tab-others"]').trigger('click')
    await flushPromises()
    expect(vm.selectedOwner).toBeNull()
  })

  it('P1-05: binds Exec (tenantId, agent) atomically across out-of-order responses and fails closed on 403/errors without synthesizing consent_mode=auto', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    })

    const TENANT_A = '65f0000000000000000000a1'
    const TENANT_B = '65f0000000000000000000b2'
    const rowA = makeDeviceRow({ id: 'ag-a', tenant_id: TENANT_A, name: 'box-a', owner_user_id: 'u-a' })
    const rowB = makeDeviceRow({ id: 'ag-b', tenant_id: TENANT_B, name: 'box-b', owner_user_id: 'u-b' })
    const fetchADeferred = deferred<unknown>()
    let failA = false

    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/device?')) {
        return Promise.resolve({ items: [rowA, rowB], total: 2, page: 1, per_page: 50, total_pages: 1, owners: [] })
      }
      if (url === `/tenant/${TENANT_A}/agent/ag-a`) {
        if (failA) return Promise.reject(new ApiError(403, { error: 'forbidden', message: 'internal_exec_denied' }))
        return fetchADeferred.promise
      }
      if (url === `/tenant/${TENANT_B}/agent/ag-b`) {
        return Promise.resolve({
          id: 'ag-b',
          tenant_id: TENANT_B,
          owner_user_id: 'u-b',
          name: 'box-b',
          machine_id: 'm-b',
          os: 'linux',
          agent_version: '9.6.0',
          status: 'online',
          is_online: true,
          last_seen_at: '2026-12-31T08:00:00Z',
          access_policy: { consent_mode: 'prompt', allowed_role_ids: [], allowed_user_ids: [], auto_terminate_idle_minutes: null },
        })
      }
      return Promise.resolve({})
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/superadmin', name: 'superadmin', component: SuperadminView },
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/superadmin`)
    await router.isReady()

    wrapper = mount(SuperadminView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          SshTerminalDrawer: true,
          DeviceHubDrawer: true,
          DeviceConsoleDialog: {
            props: ['modelValue', 'tenantId', 'agent'],
            template: '<div v-if="modelValue" data-testid="stub-exec" :data-tid="tenantId" :data-aid="agent.id" :data-consent="agent.access_policy?.consent_mode" />',
          },
        },
      },
    })
    await flushPromises()

    // 1. Rapidly open A then B; B resolves immediately, A resolves late -> MUST keep (TENANT_B, ag-b)!
    await wrapper.get('[data-testid="sa-action-exec-ag-a"]').trigger('click')
    await wrapper.get('[data-testid="sa-action-exec-ag-b"]').trigger('click')
    await flushPromises()

    expect(wrapper.get('[data-testid="stub-exec"]').attributes('data-tid')).toBe(TENANT_B)
    expect(wrapper.get('[data-testid="stub-exec"]').attributes('data-aid')).toBe('ag-b')

    fetchADeferred.resolve({
      id: 'ag-a',
      tenant_id: TENANT_A,
      owner_user_id: 'u-a',
      name: 'box-a',
      machine_id: 'm-a',
      os: 'linux',
      agent_version: '9.6.0',
      status: 'online',
      is_online: true,
      last_seen_at: '2026-12-31T08:00:00Z',
      access_policy: { consent_mode: 'prompt', allowed_role_ids: [], allowed_user_ids: [], auto_terminate_idle_minutes: null },
    })
    await flushPromises()
    // Late A response MUST be discarded!
    expect(wrapper.get('[data-testid="stub-exec"]').attributes('data-tid')).toBe(TENANT_B)
    expect(wrapper.get('[data-testid="stub-exec"]').attributes('data-aid')).toBe('ag-b')

    // 2. Fail-closed on 403 error: dialog MUST NOT open, NEVER synthesize consent_mode='auto'
    failA = true
    await wrapper.get('[data-testid="sa-action-exec-ag-a"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-exec"]').exists()).toBe(false)
    expect(wrapper.get('[data-testid="superadmin-error"]').text()).toContain('permission')
    expect(wrapper.get('[data-testid="superadmin-error"]').text()).not.toContain('internal_exec_denied')
  })

  it('P1-06: passes device tenant_id consistently across direct row SSH, header SSH shortcut, and Manage -> SSH', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    })

    const foreignRow = makeDeviceRow({
      id: 'a-foreign-ssh',
      tenant_id: OTHER_TID,
      name: 'foreign-linux',
      owner_user_id: 'u-alice',
      is_online: true,
    })

    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url.includes('/device?')) {
        return { items: [foreignRow], total: 1, page: 1, per_page: 50, total_pages: 1, owners: [] }
      }
      return {}
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/superadmin', name: 'superadmin', component: SuperadminView },
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/superadmin`)
    await router.isReady()

    wrapper = mount(SuperadminView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          SshTerminalDrawer: {
            props: ['modelValue', 'tenantId', 'batchTargetIds', 'initialHostId'],
            template: '<div v-if="modelValue" data-testid="stub-ssh" :data-tid="tenantId" :data-ids="batchTargetIds.join(\',\')" :data-init="initialHostId" />',
          },
          DeviceConsoleDialog: true,
          DeviceHubDrawer: {
            props: ['modelValue', 'tenantId', 'device'],
            emits: ['update:modelValue', 'openSsh', 'upgrade'],
            template: '<div v-if="modelValue" data-testid="stub-hub"><button data-testid="hub-ssh-trigger" @click="$emit(\'openSsh\', device.id)" /></div>',
          },
        },
      },
    })
    await flushPromises()

    // 1. Header shortcut SSH -> uses OTHER_TID (NOT route tenant TID!)
    await wrapper.get('[data-testid="superadmin-open-ssh-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="stub-ssh"]').attributes('data-tid')).toBe(OTHER_TID)
    expect(wrapper.get('[data-testid="stub-ssh"]').attributes('data-ids')).toBe('a-foreign-ssh')

    // Close drawer
    ;(wrapper.vm as unknown as { sshDrawerOpen: boolean }).sshDrawerOpen = false
    await flushPromises()

    // 2. Direct row SSH -> uses OTHER_TID
    await wrapper.get('[data-testid="sa-action-ssh-a-foreign-ssh"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="stub-ssh"]').attributes('data-tid')).toBe(OTHER_TID)
    expect(wrapper.get('[data-testid="stub-ssh"]').attributes('data-ids')).toBe('a-foreign-ssh')

    // Close drawer
    ;(wrapper.vm as unknown as { sshDrawerOpen: boolean }).sshDrawerOpen = false
    await flushPromises()

    // 3. Manage -> SSH -> uses OTHER_TID (NOT route tenant TID!)
    await wrapper.get('[data-testid="sa-action-manage-a-foreign-ssh"]').trigger('click')
    await flushPromises()
    await wrapper.get('[data-testid="hub-ssh-trigger"]').trigger('click')
    await flushPromises()
    expect(wrapper.get('[data-testid="stub-ssh"]').attributes('data-tid')).toBe(OTHER_TID)
    expect(wrapper.get('[data-testid="stub-ssh"]').attributes('data-ids')).toBe('a-foreign-ssh')
  })

  it('P1-07: immediately invalidates in-flight requests, clears privileged rows/dialogs, and redirects on same-tenant demotion, logout, or account replacement; auth.isPlatformAdmin works without trusted_workspace', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    // Normal :443 login (NO trusted_workspace)
    auth.completeNativeHandoff({
      id: 'u-admin',
      email: 'admin@example.com',
      username: 'admin',
      display_name: 'Admin',
      is_platform_admin: true,
    })
    auth.platformActive = false
    auth.platformAccess = {
      eligible: true,
      tenant_id: TID,
      paired: false,
      active: false,
      expires_at: null,
      trusted_workspace: false,
    }
    expect(auth.isAuthenticated).toBe(true)
    expect(auth.isPlatformAdmin).toBe(true)
    expect(auth.isSuperAdminWorkspace).toBe(false)

    const aliceRow = makeDeviceRow({
      id: 'a-priv',
      tenant_id: OTHER_TID,
      name: 'secret-box',
      owner_user_id: 'u-alice',
    })
    const lateDevicesDeferred = deferred<unknown>()
    let deviceReqCount = 0
    vi.mocked(api.get).mockImplementation((url: string) => {
      if (url.includes('/device?')) {
        deviceReqCount += 1
        // Summary (3 calls) + initial fetch (1 call) resolve immediately; subsequent refresh is deferred
        if (deviceReqCount <= 4) {
          return Promise.resolve({ items: [aliceRow], total: 1, page: 1, per_page: 50, total_pages: 1, owners: [] })
        }
        return lateDevicesDeferred.promise
      }
      return Promise.resolve({})
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/superadmin', name: 'superadmin', component: SuperadminView },
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/my-devices', name: 'my-devices', component: { template: '<div />' } },
        { path: '/login', name: 'login', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/superadmin`)
    await router.isReady()

    wrapper = mount(SuperadminView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          SshTerminalDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="stub-ssh" />',
          },
          DeviceConsoleDialog: true,
          DeviceHubDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="stub-hub" />',
          },
        },
      },
    })
    await flushPromises()

    // Open privileged Manage & SSH drawers + kick off an in-flight refresh
    await wrapper.get('[data-testid="sa-action-manage-a-priv"]').trigger('click')
    await wrapper.get('[data-testid="sa-action-ssh-a-priv"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-hub"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="stub-ssh"]').exists()).toBe(true)

    await wrapper.get('[data-testid="superadmin-refresh-btn"]').trigger('click')
    await flushPromises()

    // Same-tenant demotion (is_platform_admin flips false WITHOUT changing tenantId!)
    auth.user = { ...auth.user!, is_platform_admin: false }
    await flushPromises()

    // Privileged rows & dialogs cleared immediately AND redirected away from superadmin!
    expect(wrapper.find('[data-testid="sa-device-row-a-priv"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="stub-hub"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="stub-ssh"]').exists()).toBe(false)
    expect(router.currentRoute.value.name).toBe('devices')

    // Late resolution of in-flight refresh MUST be discarded!
    lateDevicesDeferred.resolve({ items: [aliceRow], total: 1, page: 1, per_page: 50, total_pages: 1, owners: [] })
    await flushPromises()
    expect(wrapper.find('[data-testid="sa-device-row-a-priv"]').exists()).toBe(false)

    // Same-tenant account replacement (Superadmin A -> Superadmin B): clears A's state & dialogs and reloads for B
    wrapper.unmount()
    vi.clearAllMocks()
    auth.user = {
      id: 'u-admin-1',
      email: 'admin1@example.com',
      username: 'admin1',
      display_name: 'Admin 1',
      is_platform_admin: true,
    }
    const admin2Row = makeDeviceRow({
      id: 'a-admin2',
      tenant_id: OTHER_TID,
      name: 'admin2-box',
      owner_user_id: 'u-charlie',
    })
    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url.includes('/device?')) {
        const isSecondAdmin = auth.user?.id === 'u-admin-2'
        return {
          items: [isSecondAdmin ? admin2Row : aliceRow],
          total: 1,
          page: 1,
          per_page: 50,
          total_pages: 1,
          owners: isSecondAdmin
            ? [{ user_id: 'u-charlie', display_name: 'Charlie', count: 1 }]
            : [{ user_id: 'u-alice', display_name: 'Alice', count: 1 }],
        }
      }
      return {}
    })
    await router.push(`/tenant/${TID}/superadmin`)
    wrapper = mount(SuperadminView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          SshTerminalDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="stub-ssh" />',
          },
          DeviceConsoleDialog: true,
          DeviceHubDrawer: {
            props: ['modelValue'],
            template: '<div v-if="modelValue" data-testid="stub-hub" />',
          },
        },
      },
    })
    await flushPromises()
    await wrapper.get('[data-testid="sa-action-ssh-a-priv"]').trigger('click')
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-ssh"]').exists()).toBe(true)

    // Replace active user on SAME tenant -> closes A's SSH drawer, replaces stale owner facets, loads B's rows
    auth.user = {
      id: 'u-admin-2',
      email: 'admin2@example.com',
      username: 'admin2',
      display_name: 'Admin 2',
      is_platform_admin: true,
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-ssh"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="sa-device-row-a-priv"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="sa-device-row-a-admin2"]').exists()).toBe(true)

    // Logout (`auth.isAuthenticated` flips false) -> immediately clears rows and redirects to login!
    auth.forgetLocalSession()
    await flushPromises()
    await flushPromises()
    expect(wrapper.find('[data-testid="sa-device-row-a-admin2"]').exists()).toBe(false)
    expect(router.currentRoute.value.name).toBe('login')
  })

  it('P2: resets DevicesView managementOverrideCount cleanly on quick-menu deviceStore updates and same-tenant user switches', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const auth = useAuthStore()
    auth.completeNativeHandoff({
      id: 'u-alice',
      email: 'alice@example.com',
      username: 'alice',
      display_name: 'Alice',
      is_platform_admin: false,
    })
    const deviceStore = useDeviceStore()
    deviceStore.items = [
      makeDeviceRow({
        id: 'd-alice-1',
        name: 'alice-mac',
        owner_user_id: 'u-alice',
        tenant_id: TID,
        is_management_device: true,
      }),
      makeDeviceRow({
        id: 'd-alice-2',
        name: 'alice-win',
        owner_user_id: 'u-alice',
        tenant_id: TID,
        is_management_device: false,
      }),
    ]

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: DevicesView },
        { path: '/tenant/:tenantId/quickdrop', name: 'quickdrop', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TID}/devices`)
    await router.isReady()

    wrapper = mount(DevicesView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          AgentsSection: { template: '<div data-testid="stub-agents" />' },
          ManagedDevicesSection: true,
          ManagementDevicesPanel: {
            emits: ['updated', 'close'],
            template: '<div data-testid="stub-mgmt-panel" />',
          },
        },
      },
    })
    await flushPromises()
    expect(wrapper.get('[data-testid="devices-management-count"]').text()).toContain('(1)')

    // Simulate stale override count set by ManagementDevicesPanel drawer update
    const vm = wrapper.vm as unknown as {
      onManagementDevicesUpdated: (res: { management_device_ids: string[]; revision: number; devices: [] }) => void
    }
    vm.onManagementDevicesUpdated({
      management_device_ids: ['d-alice-1', 'd-alice-2', 'd-alice-3', 'd-alice-4', 'd-alice-5'],
      revision: 2,
      devices: [],
    })
    await flushPromises()
    expect(wrapper.get('[data-testid="devices-management-count"]').text()).toContain('(5)')

    // Quick-menu toggle patches existing deviceStore row in place -> override resets cleanly so badge reflects live store (2, not stale 5)
    deviceStore.patchRow({ id: 'd-alice-2', is_management_device: true })
    await flushPromises()
    expect(wrapper.get('[data-testid="devices-management-count"]').text()).toContain('(2)')

    // Set override again, then switch user on the SAME tenant -> override resets cleanly for Bob (0 management devices)
    vm.onManagementDevicesUpdated({ management_device_ids: ['d-alice-1', 'd-alice-2'], revision: 3, devices: [] })
    await flushPromises()
    expect(wrapper.get('[data-testid="devices-management-count"]').text()).toContain('(2)')

    auth.user = {
      id: 'u-bob',
      email: 'bob@example.com',
      username: 'bob',
      display_name: 'Bob',
      is_platform_admin: false,
    }
    await flushPromises()
    expect(wrapper.find('[data-testid="devices-management-count"]').exists()).toBe(false)
  })
})
