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
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import VpnView from '@/views/vpn/VpnView.vue'
import DeviceVpnPanelView from '@/views/vpn/DeviceVpnPanelView.vue'
import PlatformAccountsView from '@/views/admin/PlatformAccountsView.vue'
import NetworkPanel from '@/views/network/NetworkPanel.vue'
import DevicesView from '@/views/devices/DevicesView.vue'
import SharingInvitationsView from '@/views/sharing/SharingInvitationsView.vue'
import { useCapabilitiesStore } from '@/stores/capabilities'

vi.mock('@/api/client', () => ({
  ApiError: class ApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  },
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
  },
}))

const vuetify = createVuetify({ components, directives })
const TENANT_ID = '65f00000000000000000000a'
const AGENT_ID = '65f00000000000000000001b'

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

let wrapper: VueWrapper | undefined

beforeEach(async () => {
  vi.clearAllMocks()
  await setLocale('en')
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
})

function setWorkspaceMode(isSuperAdmin: boolean) {
  const auth = useAuthStore()
  auth.user = {
    id: 'u-admin',
    email: 'jk.zhang.meta@gmail.com',
    username: 'jk',
    display_name: 'JK',
    is_platform_admin: true,
  } as never
  auth.platformActive = isSuperAdmin
  auth.platformAccess = isSuperAdmin
    ? {
        eligible: true,
        tenant_id: TENANT_ID,
        paired: true,
        active: true,
        expires_at: Math.floor(Date.now() / 1000) + 86_400,
        trusted_workspace: true,
      }
    : {
        eligible: true,
        tenant_id: TENANT_ID,
        paired: false,
        active: false,
        expires_at: null,
        trusted_workspace: false,
      }
}

describe('VpnView strict role separation (PersonalWeb Super-Admin vs :443 Personal)', () => {
  it('renders PersonalWeb Super-Admin directly as 4-tab Global VPN Console with ZERO personal client tabs', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    setWorkspaceMode(true)

    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/topology')) {
        return {
          tenant_id: TENANT_ID,
          user_id: 'u-admin',
          is_admin: true,
          can_manage_admin: true,
          allow_direct_exit: true,
          exits: [],
          entries: [],
          regions: [],
          transit_policies: [],
          user_vpn_token: 'tok',
          credential_rev: 1,
          expires_at_ms: Date.now() + 3600_000,
          profile: null,
          manageable_gateways: [],
          available_templates: [],
        }
      }
      if (path.endsWith('/vpn/devices')) return { is_super_admin: true, devices: [] }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) {
        return { id: 'xboard', name: 'Xboard', description: '', sha256: 'abc', groups: [], rules: [] }
      }
      if (path.endsWith('/vpn/admin/nodes')) return { nodes: [] }
      if (path.endsWith('/vpn/admin/grants')) return { members: [] }
      if (path.endsWith('/vpn/admin/transit-policies')) return { policies: [] }
      if (path.endsWith('/vpn/admin/matrix')) return { lines: [], exits: [], cells: [], revision: 1 }
      if (path.endsWith('/vpn/admin/groups')) return { groups: [] }
      if (path.endsWith('/vpn/admin/subscriptions')) return { subscriptions: [] }
      if (path.endsWith('/vpn/admin/usage-summary')) return { by_user: [], by_node: [] }
      return {}
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/vpn', name: 'vpn', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/vpn`)
    await router.isReady()

    wrapper = mount(VpnView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          VpnAdminMatrixTab: { template: '<div data-testid="stub-matrix-tab" />' },
          VpnAdminNodesTab: { template: '<div data-testid="stub-nodes-tab" />' },
          VpnAdminTransitTab: { template: '<div data-testid="stub-transit-tab" />' },
          VpnDevicePanelsTab: { template: '<div data-testid="stub-device-panels" />' },
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="vpn-superadmin-console"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="vpn-personal-console"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="vpn-sa-tab-matrix"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="vpn-sa-tab-subscriptions"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="vpn-sa-tab-policies"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="vpn-sa-tab-devices"]').exists()).toBe(true)
    // ZERO personal client tabs
    expect(wrapper.find('[data-testid="vpn-tab-home"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="vpn-tab-proxies"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="vpn-tab-settings"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="vpn-device-switcher"]').exists()).toBe(false)

    // Deep-link ?admin=devices switches cleanly to Device VPN Panels tab
    await router.push(`/tenant/${TENANT_ID}/vpn?admin=devices`)
    await flushPromises()
    expect(wrapper.find('[data-testid="vpn-sa-panel-devices"]').exists()).toBe(true)
  })

  it('keeps :443 personal mode strictly personal with ZERO Admin tabs and ZERO /vpn/admin/* calls even for super-admin account', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    setWorkspaceMode(false)

    vi.mocked(api.get).mockImplementation(async (path: string) => {
      if (path.endsWith('/vpn/topology')) {
        return {
          tenant_id: TENANT_ID,
          user_id: 'u-admin',
          is_admin: true,
          can_manage_admin: false,
          allow_direct_exit: true,
          exits: [],
          entries: [],
          regions: [],
          transit_policies: [],
          user_vpn_token: 'tok',
          credential_rev: 1,
          expires_at_ms: Date.now() + 3600_000,
          profile: null,
          manageable_gateways: [],
          available_templates: [],
        }
      }
      if (path.endsWith('/vpn/devices')) return { is_super_admin: false, devices: [] }
      if (path.endsWith('/vpn/templates')) return { templates: [] }
      if (path.includes('/vpn/templates/')) {
        return { id: 'xboard', name: 'Xboard', description: '', sha256: 'abc', groups: [], rules: [] }
      }
      return {}
    })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/vpn', name: 'vpn', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/vpn`)
    await router.isReady()

    wrapper = mount(VpnView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          VpnSubscriptionsCard: { template: '<div data-testid="stub-personal-subs" />' },
          VpnDevicePanelsTab: { template: '<div data-testid="stub-personal-device-panels" />' },
          VpnGatewayTab: true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="vpn-personal-console"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="vpn-superadmin-console"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="vpn-tab-admin"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="vpn-admin-panel"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="stub-personal-subs"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="stub-personal-device-panels"]').exists()).toBe(true)

    const calledPaths = vi.mocked(api.get).mock.calls.map((c) => String(c[0]))
    expect(calledPaths.some((p) => p.includes('/vpn/admin/'))).toBe(false)
  })
})

describe('DeviceVpnPanelView (inline, ?embed=1, offline, upgrade-required)', () => {
  async function mountDevicePanel(query = '', metaResp: Record<string, unknown>, isSuperAdmin = false) {
    const pinia = createPinia()
    setActivePinia(pinia)
    setWorkspaceMode(isSuperAdmin)

    vi.mocked(api.get).mockResolvedValue(metaResp)
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: DeviceVpnPanelView },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/devices/${AGENT_ID}/vpn${query}`)
    await router.isReady()

    wrapper = mount(DeviceVpnPanelView, {
      global: { plugins: [pinia, vuetify, i18n, router] },
    })
    await flushPromises()
    return wrapper
  }

  it('renders topbar + proxied panel iframe in normal mode and hides topbar in ?embed=1 standalone mode', async () => {
    const meta = {
      agent_id: AGENT_ID,
      tenant_id: TENANT_ID,
      agent_name: 'MacBook Pro',
      os: 'macos',
      version: '8.0.0',
      online: true,
      supports_local_panel: true,
      is_super_admin: false,
      can_update: true,
      allowed_exit_node_ids: [],
      grant_exit_node_ids: [],
    }
    const w1 = await mountDevicePanel('', meta)
    expect(w1.find('[data-testid="device-vpn-topbar"]').exists()).toBe(true)
    const iframe = w1.find('[data-testid="device-vpn-iframe"]')
    expect(iframe.exists()).toBe(true)
    expect(iframe.attributes('src')).toContain(`/api/tenant/${TENANT_ID}/vpn/device/${AGENT_ID}/panel`)
    w1.unmount()

    const w2 = await mountDevicePanel('?embed=1', meta)
    expect(w2.find('[data-testid="device-vpn-topbar"]').exists()).toBe(false)
    expect(w2.find('[data-testid="device-vpn-iframe"]').exists()).toBe(true)
  })

  it('renders offline state and agent upgrade-required state cleanly', async () => {
    const wOff = await mountDevicePanel('', {
      agent_id: AGENT_ID,
      tenant_id: TENANT_ID,
      agent_name: 'Router',
      os: 'linux',
      version: '8.0.0',
      online: false,
      supports_local_panel: true,
      is_super_admin: false,
      can_update: true,
      allowed_exit_node_ids: [],
      grant_exit_node_ids: [],
    })
    expect(wOff.find('[data-testid="device-vpn-offline-state"]').exists()).toBe(true)
    expect(wOff.find('[data-testid="device-vpn-iframe"]').exists()).toBe(false)
    wOff.unmount()

    const wOld = await mountDevicePanel(
      '',
      {
        agent_id: AGENT_ID,
        tenant_id: TENANT_ID,
        agent_name: 'Old Mac',
        os: 'macos',
        version: '7.26.0',
        online: true,
        supports_local_panel: false,
        panel_block_reason: 'agent_upgrade_required',
        is_super_admin: true,
        can_update: true,
        allowed_exit_node_ids: [],
        grant_exit_node_ids: [],
      },
      true,
    )
    expect(wOld.find('[data-testid="device-vpn-upgrade-state"]').exists()).toBe(true)
    expect(wOld.find('[data-testid="device-vpn-trigger-update-btn"]').exists()).toBe(true)
    expect(wOld.text()).toContain('7.26')
    expect(wOld.text()).not.toContain('7.26.0')
    expect(wOld.text()).toContain('v8')
    expect(wOld.text()).not.toContain('8.0.0')
    wOld.unmount()

    const wSecondary = await mountDevicePanel(
      '',
      {
        agent_id: AGENT_ID,
        tenant_id: TENANT_ID,
        agent_name: 'Secondary Mac',
        os: 'macos',
        version: '8.0.0',
        online: true,
        supports_local_panel: false,
        panel_block_reason: 'primary_org_required',
        is_super_admin: true,
        can_update: false,
        allowed_exit_node_ids: [],
        grant_exit_node_ids: [],
      },
      true,
    )
    expect(wSecondary.find('[data-testid="device-vpn-upgrade-state"]').exists()).toBe(true)
    expect(wSecondary.find('[data-testid="device-vpn-trigger-update-btn"]').exists()).toBe(false)
    expect(wSecondary.text()).toContain('Primary organization required')
  })

  it('activates newly created platform accounts via /auth/activate?userId=...&token=...', async () => {
    const ActivateView = (await import('@/views/auth/ActivateView.vue')).default
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/auth/activate', name: 'activate', component: ActivateView },
        { path: '/login', name: 'login', component: { template: '<div />' } },
      ],
    })
    vi.mocked(api.post).mockResolvedValueOnce({ message: 'Account activated successfully. You can now sign in.' })
    await router.push('/auth/activate?userId=65f000000000000000000099&token=abc1234')
    await router.isReady()

    const w = mount(ActivateView, {
      global: { plugins: [createPinia(), router, vuetify, i18n] },
    })
    await flushPromises()
    expect(vi.mocked(api.post)).toHaveBeenCalledWith('/auth/activate', {
      user_id: '65f000000000000000000099',
      token: 'abc1234',
    })
    expect(w.find('[data-testid="auth-activate-success"]').exists()).toBe(true)
    expect(w.find('[data-testid="auth-activate-login-btn"]').exists()).toBe(true)
    w.unmount()
  })
})

describe('PlatformAccountsView flat super-admin accounts management', () => {
  it('lists all accounts across tenants, filters by status, approves pending users, and links to unique VPN subscription', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    setWorkspaceMode(true)

    vi.mocked(api.get).mockResolvedValue({
      items: [
        {
          user_id: 'u-admin',
          email: 'jk.zhang.meta@gmail.com',
          username: 'jk',
          display_name: 'JK',
          is_platform_admin: true,
          approval_state: 'approved',
          approval_revision: 1,
          email_verified: true,
          device_count: 14,
          online_device_count: 12,
          vpn_subscription: { has_subscription: true, suspended: false, group_ids: [], traffic_used_bytes: 1024, traffic_quota_bytes: null },
          created_at: '2026-01-01T00:00:00Z',
        },
        {
          user_id: 'u-mush',
          email: 'mushroom@itachi.fans',
          username: 'mushroom',
          display_name: 'Mushroom',
          is_platform_admin: false,
          approval_state: 'pending',
          approval_revision: 0,
          email_verified: true,
          device_count: 1,
          online_device_count: 1,
          vpn_subscription: { has_subscription: false, suspended: false, group_ids: [], traffic_used_bytes: 0, traffic_quota_bytes: null },
          created_at: '2026-12-20T00:00:00Z',
        },
      ],
      total: 2,
      counts: { all: 2, pending: 1, approved: 1, suspended: 0, rejected: 0 },
    })
    vi.mocked(api.post).mockResolvedValue({ user_id: 'u-mush', approval_state: 'approved', approval_revision: 1 })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/accounts', name: 'platform-accounts', component: PlatformAccountsView },
        { path: '/tenant/:tenantId/vpn', name: 'vpn', component: { template: '<div />' } },
      ],
    })
    await router.push('/accounts')
    await router.isReady()

    wrapper = mount(PlatformAccountsView, {
      global: { plugins: [pinia, vuetify, i18n, router] },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="account-row-u-admin"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="account-row-u-mush"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="account-menu-u-admin"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="account-menu-u-mush"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="account-vpn-link-u-mush"]').exists()).toBe(true)

    await wrapper.get('[data-testid="account-approve-u-mush"]').trigger('click')
    await flushPromises()
    expect(api.post).toHaveBeenCalledWith('/platform/accounts/u-mush/review', {
      state: 'approved',
      expected_revision: 0,
    })
  })
})

describe('NetworkPanel platform-infra sub-tab gating', () => {
  it('hides Network Zones and Peer Relays for non-Super-Admin personal accounts and shows them in PersonalWeb Super-Admin', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    const tenantStore = useTenantStore()
    tenantStore.current = { id: TENANT_ID, name: 'Personal', slug: 'personal' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissionsTenantId = TENANT_ID
    setWorkspaceMode(false)

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/network/servers', name: 'network-servers', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/network/routing', name: 'network-routing', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/network/acl', name: 'network-acl', component: { template: '<div />' } },
        { path: '/tenant/:tenantId/network/advanced', name: 'network-advanced', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/network/servers`)
    await router.isReady()

    wrapper = mount(NetworkPanel, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          ServersView: { template: '<div data-testid="stub-servers" />' },
          ZonesSection: true,
          PeerRelaysSection: true,
          SubnetRoutesSection: true,
          MagicDnsSection: true,
          OverlayAclSection: true,
          TunnelPoliciesSection: true,
          ForwardsView: true,
          MeshInventoryView: true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="network-sub-zones"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="network-sub-relays"]').exists()).toBe(false)

    setWorkspaceMode(true)
    await flushPromises()
    expect(wrapper.find('[data-testid="network-sub-zones"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="network-sub-relays"]').exists()).toBe(true)
  })
})

describe('Unified standalone Sharing & Invitations module separated from Devices', () => {
  it('DevicesView renders strictly devices without shares or temporary invitation tabs', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    setWorkspaceMode(false)
    const tenantStore = useTenantStore()
    tenantStore.current = { id: TENANT_ID, name: 'Personal', slug: 'personal' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissionsTenantId = TENANT_ID

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/devices', name: 'devices', component: DevicesView },
        { path: '/tenant/:tenantId/sharing', name: 'sharing', component: { template: '<div />' } },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/devices`)
    await router.isReady()

    wrapper = mount(DevicesView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          AgentsSection: { template: '<div data-testid="stub-agents" />' },
          ManagedDevicesSection: true,
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="stub-agents"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="devices-tab-shares"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="devices-tabs"]').exists()).toBe(false)
  })

  it('SharingInvitationsView unifies Device Shares and Temporary Invitations in one standalone view', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    setWorkspaceMode(false)
    const tenantStore = useTenantStore()
    tenantStore.current = { id: TENANT_ID, name: 'Personal', slug: 'personal' } as never
    tenantStore.isOwner = true
    tenantStore.myPermissionsTenantId = TENANT_ID
    const caps = useCapabilitiesStore()
    caps.modules = ['fleet', 'network'] as never

    vi.mocked(api.get).mockResolvedValue({ items: [{ state: 'active' }, { state: 'active' }], active_count: 2 })

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/tenant/:tenantId/sharing', name: 'sharing', component: SharingInvitationsView },
      ],
    })
    await router.push(`/tenant/${TENANT_ID}/sharing`)
    await router.isReady()

    wrapper = mount(SharingInvitationsView, {
      global: {
        plugins: [pinia, vuetify, i18n, router],
        stubs: {
          DeviceSharesView: { template: '<div data-testid="stub-device-shares" />' },
          TemporaryDevicesSection: { template: '<div data-testid="stub-temp-devices" />' },
        },
      },
    })
    await flushPromises()

    expect(wrapper.find('[data-testid="sharing-invitations-view"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sharing-tab-shares"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sharing-tab-invitations"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="sharing-temp-count"]').text()).toBe('2')
    expect(wrapper.find('[data-testid="stub-device-shares"]').exists()).toBe(true)

    await router.push(`/tenant/${TENANT_ID}/sharing?tab=invitations`)
    await flushPromises()
    expect(wrapper.find('[data-testid="stub-temp-devices"]').exists()).toBe(true)
  })
})
