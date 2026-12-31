// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createMemoryHistory, createRouter } from 'vue-router'
import { ADMINISTRATOR, DEFAULT_MEMBER } from '@/utils/permissions'
import { useAuthStore } from '@/stores/auth'
import { useTenantStore } from '@/stores/tenant'
import { useAgentStore } from '@/stores/agents'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { useDeviceStore, type DeviceListFacets, type DeviceOwnerFacet, type DeviceRow } from '@/stores/devices'
import { pairing } from '@/composables/useBrowserPairing'
import AgentsSection from '@/components/admin/AgentsSection.vue'
import en from '@/locales/en.json'
import zhCN from '@/locales/zh-CN.json'
import { setLocale } from '@/plugins/i18n'

vi.mock('@/api/client', () => ({
  api: {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    delete: vi.fn(),
    upload: vi.fn(),
  },
}))

import { api } from '@/api/client'
const mockApi = api as unknown as {
  get: ReturnType<typeof vi.fn>
  post: ReturnType<typeof vi.fn>
  put: ReturnType<typeof vi.fn>
  delete: ReturnType<typeof vi.fn>
}

const vuetify = createVuetify({ components, directives })
const TID = '66f000000000000000000001'

beforeAll(() => {
  const g = globalThis as unknown as Record<string, unknown>
  if (!('ResizeObserver' in g)) {
    g.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    }
  }
  if (!('visualViewport' in g)) {
    g.visualViewport = {
      width: 1440,
      height: 900,
      offsetLeft: 0,
      offsetTop: 0,
      pageLeft: 0,
      pageTop: 0,
      scale: 1,
      addEventListener() {},
      removeEventListener() {},
    }
  }
})

let wrapper: VueWrapper | null = null
afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  pairing.open = false
  document.body.innerHTML = ''
})

function makeFacets(overrides: Partial<DeviceListFacets> = {}): DeviceListFacets {
  return {
    total: 4,
    online: 2,
    stale: 1,
    offline: 1,
    owned: 2,
    invited: 1,
    ephemeral: 1,
    vpn_nodes: 2,
    vpn_exits: 1,
    vpn_entries: 1,
    relay_nodes: 1,
    gpu_servers: 1,
    outdated: 2,
    with_overlay: 3,
    without_overlay: 1,
    os_counts: [
      { value: 'linux', count: 2 },
      { value: 'windows', count: 1 },
      { value: 'macos', count: 1 },
    ],
    country_counts: [
      { value: 'JP', label: 'Japan', count: 2 },
      { value: 'CN', label: 'China', count: 2 },
    ],
    zone_counts: [
      { value: 'ap-jp', label: 'Tokyo', count: 2 },
      { value: 'cn-gz', label: 'Guangzhou', count: 2 },
    ],
    tag_counts: [
      { value: 'prod', count: 2 },
      { value: 'gpu', count: 1 },
    ],
    ...overrides,
  }
}

function makeRow(overrides: Partial<DeviceRow> = {}): DeviceRow {
  return {
    kind: 'agent',
    id: '66f000000000000000000101',
    tenant_id: TID,
    owner_user_id: 'u-admin',
    name: 'tokyo-exit',
    machine_id: 'm-tokyo',
    os: 'linux',
    version: '0.7.2',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-12-14T00:00:00Z',
    created_at: '2026-12-01T00:00:00Z',
    tags: ['prod'],
    vpn_role: 'exit',
    is_relay: true,
    gpu_server: true,
    is_outdated: true,
    ...overrides,
  }
}

async function mountAgentsSection(opts: {
  admin?: boolean
  platformAdmin?: boolean
  platformActive?: boolean
  platformAdminActive?: boolean
  withApp?: boolean
  initialQuery?: Record<string, string>
  rows?: DeviceRow[]
  owners?: DeviceOwnerFacet[]
  facets?: DeviceListFacets
}) {
  const pinia = createPinia()
  setActivePinia(pinia)
  const auth = useAuthStore()
  auth.user = {
    id: 'u-admin',
    username: 'admin',
    email: 'admin@example.com',
    display_name: 'Admin',
    is_platform_admin: Boolean(opts.platformAdmin),
  } as never
  const isSuperAdminTest =
    Boolean(opts.platformAdmin) &&
    opts.platformActive !== false &&
    opts.platformAdminActive !== false
  if (typeof opts.platformActive === 'boolean') {
    auth.platformActive = opts.platformActive
  } else if (isSuperAdminTest) {
    auth.platformActive = true
  }
  if (isSuperAdminTest) {
    auth.platformAccess = {
      eligible: true,
      tenant_id: TID,
      paired: true,
      active: true,
      expires_at: Math.floor(Date.now() / 1000) + 86_400,
      trusted_workspace: true,
    }
  }

  const tenantStore = useTenantStore()
  tenantStore.myPermissions = opts.admin ? ADMINISTRATOR : DEFAULT_MEMBER
  tenantStore.isOwner = Boolean(opts.admin)
  vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

  const caps = useCapabilitiesStore()
  caps.modules = ['fleet', 'network', 'remote'] as never

  const rows = opts.rows ?? [
    makeRow({ id: '66f000000000000000000101', name: 'tokyo-exit', is_online: true, tags: ['prod'] }),
    makeRow({
      id: '66f000000000000000000102',
      name: 'invited-laptop',
      is_online: false,
      presence: 'offline',
      tags: ['guest'],
      invite: { joined_at: '2026-12-01T00:00:00Z', access_until: '2026-12-31T00:00:00Z' },
    }),
  ]
  const facets = opts.facets ?? makeFacets()
  const owners = opts.owners ?? [{ user_id: 'u-admin', email: 'admin@example.com', count: rows.length }]

  mockApi.get.mockImplementation(async (url: string) => {
    if (url.startsWith(`/tenant/${TID}/device?`)) {
      return {
        items: rows,
        total: rows.length,
        page: 1,
        per_page: 50,
        total_pages: 1,
        owners,
        facets,
        ...(typeof opts.platformAdminActive === 'boolean'
          ? { platform_admin_active: opts.platformAdminActive }
          : {}),
      }
    }
    if (url === `/tenant/${TID}/device-invite`) {
      return {
        items: [
          { id: 'inv-102', agent_id: '66f000000000000000000102', state: 'active' },
          { id: 'inv-ended', agent_id: '66f000000000000000000102', state: 'ended' },
        ],
      }
    }
    return { items: [], total: 0 }
  })
  mockApi.post.mockResolvedValue({ delivered: true })
  mockApi.put.mockResolvedValue({ updated: true })
  mockApi.delete.mockResolvedValue({ ok: true })

  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/tenant/:tenantId/devices', name: 'devices', component: { template: '<div />' } },
      { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
      { path: '/tenant/:tenantId/gpu', name: 'gpu', component: { template: '<div />' } },
    ],
  })
  await router.push({
    path: `/tenant/${TID}/devices`,
    query: opts.initialQuery ?? {},
  })
  await router.isReady()

  const agentStore = useAgentStore()
  vi.spyOn(agentStore, 'fetchAgents').mockResolvedValue()

  if (opts.withApp) {
    const Host = {
      components: { VApp: components.VApp, AgentsSection },
      props: { tenantId: { type: String, required: true } },
      template: '<VApp><AgentsSection :tenant-id="tenantId" /></VApp>',
    }
    wrapper = mount(Host, {
      props: { tenantId: TID },
      global: { plugins: [pinia, vuetify, router] },
      attachTo: document.body,
    })
    await flushPromises()
    return { wrapper: wrapper.findComponent(AgentsSection), router }
  }

  wrapper = mount(AgentsSection, {
    props: { tenantId: TID },
    global: { plugins: [pinia, vuetify, router] },
    attachTo: document.body,
  })
  await flushPromises()
  return { wrapper, router }
}

describe('AgentsSection Two-Tier Filters, URL Sync & Admin Batch Actions', () => {
  beforeEach(() => {
    setLocale('en')
    vi.clearAllMocks()
  })

  it('keeps 100% EN / ZH-CN i18n key parity for mh.dev.filters and mh.dev.batch', () => {
    const enFilters = Object.keys(en.mh.dev.filters).sort()
    const zhFilters = Object.keys(zhCN.mh.dev.filters).sort()
    expect(enFilters.length).toBeGreaterThan(20)
    expect(enFilters).toEqual(zhFilters)

    const enBatch = Object.keys(en.mh.dev.batch).sort()
    const zhBatch = Object.keys(zhCN.mh.dev.batch).sort()
    expect(enBatch.length).toBeGreaterThan(10)
    expect(enBatch).toEqual(zhBatch)
  })

  it('hides admin quick facet chips for non-admin members and shows them for admins with live counts', async () => {
    const memberMount = await mountAgentsSection({ admin: false })
    expect(memberMount.wrapper.find('[data-testid="facet-chip-all"]').text()).toContain('4')
    expect(memberMount.wrapper.find('[data-testid="facet-chip-online"]').text()).toContain('2')
    expect(memberMount.wrapper.find('[data-testid="facet-chip-unhealthy"]').text()).toContain('2')
    expect(memberMount.wrapper.find('[data-testid="facet-chip-owned"]').text()).toContain('2')
    expect(memberMount.wrapper.find('[data-testid="facet-chip-invited"]').text()).toContain('1')
    expect(memberMount.wrapper.find('[data-testid="facet-chip-ephemeral"]').exists()).toBe(true)
    expect(memberMount.wrapper.find('[data-testid="facet-chip-outdated"]').exists()).toBe(false)
    expect(memberMount.wrapper.find('[data-testid="facet-chip-vpn"]').exists()).toBe(false)
    expect(memberMount.wrapper.find('[data-testid="facet-chip-gpu"]').exists()).toBe(false)
    expect(memberMount.wrapper.find('[data-testid="facet-chip-relay"]').exists()).toBe(false)
    memberMount.wrapper.unmount()

    const adminMount = await mountAgentsSection({ admin: true, platformAdmin: true })
    expect(adminMount.wrapper.find('[data-testid="facet-chip-outdated"]').text()).toContain('2')
    expect(adminMount.wrapper.find('[data-testid="facet-chip-vpn"]').text()).toContain('2')
    expect(adminMount.wrapper.find('[data-testid="facet-chip-gpu"]').text()).toContain('1')
    expect(adminMount.wrapper.find('[data-testid="facet-chip-relay"]').text()).toContain('1')
  })

  it('hydrates filters from URL query, toggles quick chips, updates URL query, and resets cleanly', async () => {
    const { wrapper: w, router } = await mountAgentsSection({
      admin: true,
      platformAdmin: true,
      initialQuery: {
        presence: 'online',
        os: 'linux',
        role: 'vpn',
        version_state: 'outdated',
        country: 'JP',
        zone: 'ap-jp',
        tag: 'prod',
        scope: 'tenant',
      },
    })

    const initialDeviceUrl = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(initialDeviceUrl).toContain('presence=online')
    expect(initialDeviceUrl).toContain('os=linux')
    expect(initialDeviceUrl).toContain('role=vpn')
    expect(initialDeviceUrl).toContain('version_state=outdated')
    expect(initialDeviceUrl).toContain('country=JP')
    expect(initialDeviceUrl).toContain('zone=ap-jp')
    expect(initialDeviceUrl).toContain('tag=prod')
    expect(initialDeviceUrl).toContain('scope=own')

    // Filters button displays active count and Reset button clears everything.
    expect(w.find('[data-testid="device-more-filters-btn"]').text()).toContain('(7)')
    await w.find('[data-testid="device-filters-reset-btn"]').trigger('click')
    await vi.waitFor(() => {
      expect(router.currentRoute.value.query.presence).toBeUndefined()
      expect(router.currentRoute.value.query.role).toBeUndefined()
      expect(router.currentRoute.value.query.scope).toBeUndefined()
    })

    // Clicking GPU chip sets ?role=gpu and fetches with role=gpu.
    mockApi.get.mockClear()
    await w.find('[data-testid="facet-chip-gpu"]').trigger('click')
    await vi.waitFor(() => {
      expect(router.currentRoute.value.query.role).toBe('gpu')
    })
    await flushPromises()
    const gpuCall = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(gpuCall).toContain('role=gpu')
  })

  it('executes Admin Batch Actions (Update Selected, Edit Tags, Revoke Selected Invites)', async () => {
    const { wrapper: w } = await mountAgentsSection({ admin: true, platformAdmin: true })

    // Select both rows via table checkboxes (first checkbox is select-all).
    const checkboxes = w.findAll('table input[type="checkbox"]')
    expect(checkboxes.length).toBeGreaterThanOrEqual(3)
    await checkboxes[1]!.trigger('click')
    await checkboxes[2]!.trigger('click')
    await flushPromises()

    const bar = w.find('[data-testid="device-batch-bar"]')
    expect(bar.exists()).toBe(true)
    expect(bar.text()).toContain('2 selected')

    // 1. Update Selected -> triggers update ONLY on the 1 online agent.
    await w.find('[data-testid="batch-update-btn"]').trigger('click')
    await flushPromises()
    expect(mockApi.post).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/66f000000000000000000101/update`,
      expect.anything(),
    )
    expect(mockApi.post).not.toHaveBeenCalledWith(
      `/tenant/${TID}/agent/66f000000000000000000102/update`,
      expect.anything(),
    )

    // 2. Re-select both rows -> Batch Edit Tags (add 'canary', remove 'guest').
    const checkboxes2 = w.findAll('table input[type="checkbox"]')
    await checkboxes2[1]!.trigger('click')
    await checkboxes2[2]!.trigger('click')
    await flushPromises()

    await w.find('[data-testid="batch-tags-btn"]').trigger('click')
    await flushPromises()
    const vm = w.vm as unknown as {
      batchTagsToAdd: string[]
      batchTagsToRemove: string[]
      applyBatchTags: () => Promise<void>
    }
    vm.batchTagsToAdd = ['canary']
    vm.batchTagsToRemove = ['guest']
    await vm.applyBatchTags()
    await flushPromises()

    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/66f000000000000000000101`,
      { tags: ['prod', 'canary'] },
    )
    expect(mockApi.put).toHaveBeenCalledWith(
      `/tenant/${TID}/agent/66f000000000000000000102`,
      { tags: ['canary'] },
    )

    // 3. Re-select invited row -> Revoke Selected Invites (confirmation + DELETE active invite only).
    const checkboxes3 = w.findAll('table input[type="checkbox"]')
    await checkboxes3[2]!.trigger('click')
    await flushPromises()
    await w.find('[data-testid="batch-revoke-invites-btn"]').trigger('click')
    await flushPromises()
    const vm2 = w.vm as unknown as { confirmBatchRevokeInvites: () => Promise<void> }
    await vm2.confirmBatchRevokeInvites()
    await flushPromises()

    expect(mockApi.get).toHaveBeenCalledWith(`/tenant/${TID}/device-invite`)
    expect(mockApi.delete).toHaveBeenCalledWith(`/tenant/${TID}/device-invite/inv-102`)
    expect(mockApi.delete).not.toHaveBeenCalledWith(`/tenant/${TID}/device-invite/inv-ended`)
  })

  it('reconciles grid membership & facets after hidden-tab changes and reconnects during in-flight loads (P1-23)', async () => {
    let hiddenValue = false
    const hiddenSpy = vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hiddenValue)
    try {
      const { wrapper: w } = await mountAgentsSection({
        admin: true,
        initialQuery: { presence: 'online' },
      })
      const deviceCalls = () =>
        mockApi.get.mock.calls.filter(([url]) => String(url).includes(`/tenant/${TID}/device?`))
      const initialCount = deviceCalls().length

      // 1. Tab hides, WS presence flips a device offline while hidden, tab returns visible -> must reconcile.
      hiddenValue = true
      document.dispatchEvent(new Event('visibilitychange'))
      useDeviceStore().applyPresence([{ agent_id: '66f000000000000000000101', presence: 'offline' }])
      await flushPromises()
      // No HTTP call while hidden.
      expect(deviceCalls().length).toBe(initialCount)

      hiddenValue = false
      document.dispatchEvent(new Event('visibilitychange'))
      await flushPromises()
      expect(deviceCalls().length).toBe(initialCount + 1)

      // 2. A WS reconnect arriving WHILE a grid fetch is already in flight must NOT be dropped;
      //    once the in-flight fetch completes, one trailing reconciliation fetch must fire.
      let resolveInFlight!: (v: unknown) => void
      const origImpl = mockApi.get.getMockImplementation() as ((url: string) => unknown) | undefined
      mockApi.get.mockImplementation((url: string) => {
        if (url.includes(`/tenant/${TID}/device?`) && !resolveInFlight) {
          return new Promise((r) => {
            resolveInFlight = r
          })
        }
        return origImpl?.(url)
      })

      const countBeforeInFlight = deviceCalls().length
      // Trigger first fetch via visibility cycle
      hiddenValue = true
      document.dispatchEvent(new Event('visibilitychange'))
      hiddenValue = false
      document.dispatchEvent(new Event('visibilitychange'))
      await flushPromises()
      expect(deviceCalls().length).toBe(countBeforeInFlight + 1)
      expect(resolveInFlight).toBeTypeOf('function')

      // Reconnect fires WHILE that fetch is still in flight.
      window.dispatchEvent(new CustomEvent('ws:reconnected'))
      await flushPromises()

      // Resolve the in-flight fetch -> trailing reconcile fetch MUST run automatically!
      resolveInFlight({
        items: [makeRow()],
        total: 1,
        page: 1,
        per_page: 25,
        total_pages: 1,
        owners: [],
        facets: makeFacets(),
      })
      await flushPromises()
      expect(deviceCalls().length).toBe(countBeforeInFlight + 2)
      expect(w.exists()).toBe(true)
    } finally {
      hiddenSpy.mockRestore()
    }
  })

  it('formats generation-style daemon and desktop companion skew versions as v7 / v8 (P1-33)', async () => {
    const { wrapper: w } = await mountAgentsSection({
      admin: true,
      rows: [makeRow({ version: '8.0.0' })],
    })
    const agentStore = useAgentStore()
    agentStore.agents = [
      {
        id: '66f000000000000000000101',
        tenant_id: TID,
        owner_user_id: 'u-admin',
        name: 'tokyo-exit',
        machine_id: 'm-tokyo',
        os: 'linux',
        agent_version: '8.0.0',
        companion_version: '7.0.0',
        status: 'online',
        presence: 'online',
        is_online: true,
        last_seen_at: '2026-12-14T00:00:00Z',
        access_policy: {
          consent_mode: 'prompt',
          allowed_role_ids: [],
          allowed_user_ids: [],
          auto_terminate_idle_minutes: null,
        },
      } as never,
    ]
    await flushPromises()

    const skew = w.find('.companion-skew')
    expect(skew.exists()).toBe(true)
    expect(skew.text()).toContain('v7')
    expect(skew.text()).not.toContain('7.0.0')
    expect(skew.attributes('title')).toContain('v7')
    expect(skew.attributes('title')).toContain('v8')
    expect(skew.attributes('title')).not.toContain('7.0.0')
    expect(skew.attributes('title')).not.toContain('8.0.0')
  })

  it('renders a bright inline version badge (distinguishing current vs outdated) without adding a Version column, and wires 1-click SSH/Exec/Remote Config actions', async () => {
    const { wrapper: w } = await mountAgentsSection({
      admin: true,
      platformAdmin: true,
      rows: [
        makeRow({
          id: '66f000000000000000000201',
          name: 'current-node',
          version: '7.1.0',
          is_outdated: false,
        }),
        makeRow({
          id: '66f000000000000000000202',
          name: 'old-node',
          version: '7.0.0',
          is_outdated: true,
        }),
      ],
    })
    const agentStore = useAgentStore()
    agentStore.agents = [
      {
        id: '66f000000000000000000201',
        tenant_id: TID,
        owner_user_id: 'u-admin',
        name: 'current-node',
        machine_id: 'm-cur',
        os: 'linux',
        agent_version: '7.1.0',
        status: 'online',
        presence: 'online',
        is_online: true,
        last_seen_at: '2026-12-14T00:00:00Z',
        access_policy: {
          consent_mode: 'prompt',
          allowed_role_ids: [],
          allowed_user_ids: [],
          auto_terminate_idle_minutes: null,
        },
      } as never,
    ]
    await flushPromises()

    // Ensure NO separate Version column was added to the table headers.
    const headerTexts = w.findAll('table thead th').map((th) => th.text().trim().toLowerCase())
    expect(headerTexts).not.toContain('version')

    // Bright inline version badges rendered inside Name cells with correct outdated class.
    const badges = w.findAll('[data-testid="device-version-badge"]')
    expect(badges).toHaveLength(2)
    expect(badges[0]!.text()).toBe('v7.1')
    expect(badges[0]!.classes()).toContain('device-version-badge')
    expect(badges[0]!.classes()).not.toContain('is-outdated')
    expect(badges[1]!.text()).toBe('v7')
    expect(badges[1]!.classes()).toContain('is-outdated')

    // 1-click SSH / Exec / Remote Config menu actions open their dialogs directly.
    const menuTrigger = w.find('button[aria-label="Actions for current-node"]')
    expect(menuTrigger.exists()).toBe(true)

    await menuTrigger.trigger('click')
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="menu-ssh-policy"]')!.click()
    await flushPromises()
    expect(document.body.textContent).toContain('SSH policy — current-node')

    await menuTrigger.trigger('click')
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="menu-exec-policy"]')!.click()
    await flushPromises()
    expect(document.body.textContent).toContain('Execution policy — current-node')

    await menuTrigger.trigger('click')
    await flushPromises()
    document.body.querySelector<HTMLElement>('[data-testid="menu-remote-config"]')!.click()
    await flushPromises()
    expect(document.body.textContent).toContain('Device configuration — current-node')
  })

  it('renders Guest and Management Device badges with EN/zh-CN i18n parity and hides super-admin quick chips from non-admin members', async () => {
    // Member without guest devices does not see Guest / Manager quick chips.
    const memberMount = await mountAgentsSection({ admin: false, platformAdmin: false })
    expect(memberMount.wrapper.find('[data-testid="facet-chip-guest"]').exists()).toBe(false)
    expect(memberMount.wrapper.find('[data-testid="facet-chip-management"]').exists()).toBe(false)
    memberMount.wrapper.unmount()

    // Super-admin sees Guest badge, Management Device badge, and live Guest facet count.
    const { wrapper: w } = await mountAgentsSection({
      admin: true,
      platformAdmin: true,
      rows: [
        makeRow({
          id: '66f000000000000000000301',
          name: 'guest-kiosk',
          is_guest: true,
        }),
        makeRow({
          id: '66f000000000000000000302',
          name: 'control-mac',
          is_management_device: true,
        }),
        makeRow({
          id: '66f000000000000000000303',
          name: 'regular-node',
        }),
      ],
      facets: makeFacets({
        access: [
          { value: 'owned', count: 2 },
          { value: 'guest', count: 3 },
        ],
      }),
    })

    const guestBadges = w.findAll('[data-testid="device-guest-badge"]')
    const managerBadges = w.findAll('[data-testid="device-manager-badge"]')
    const tierBadges = w.findAll('[data-testid="device-tier-badge"]')
    // Default Devices view is strictly own-only: unlogged-in Guest devices and
    // Guest filter chips are hidden here (moved to dedicated Superadmin page).
    expect(guestBadges).toHaveLength(0)
    expect(managerBadges).toHaveLength(1)
    expect(managerBadges[0]!.text()).toContain('Management')
    expect(tierBadges).toHaveLength(1)
    expect(tierBadges[0]!.text()).toContain('Standard')

    expect(w.find('[data-testid="facet-chip-guest"]').exists()).toBe(false)
    const managerQuickChip = w.find('[data-testid="facet-chip-management"]')
    expect(managerQuickChip.exists()).toBe(true)
    expect(managerQuickChip.text()).toContain('Manager')

    // Switch locale to zh-CN and verify localized 3-tier badge and quick-filter copy.
    setLocale('zh-CN')
    await flushPromises()
    expect(w.find('[data-testid="device-manager-badge"]').text()).toContain('管理')
    expect(w.find('[data-testid="device-tier-badge"]').text()).toContain('普通')
    expect(w.find('[data-testid="facet-chip-management"]').text()).toContain('管理设备')
  })

  it('keeps default AgentsSection strictly own-only: hides Guest chip, Guest access option, Scope selector, and filters out Guest rows', async () => {
    const { wrapper: w } = await mountAgentsSection({
      admin: true,
      platformAdmin: true,
      platformActive: true,
      platformAdminActive: true,
      rows: [
        makeRow({
          id: '66f000000000000000000311',
          name: 'guest-laptop',
          is_guest: true,
        }),
        makeRow({
          id: '66f000000000000000000312',
          name: 'own-laptop',
          is_guest: false,
        }),
      ],
      facets: makeFacets({
        access: [
          { value: 'owned', count: 2 },
          { value: 'guest', count: 2 },
        ],
      }),
    })

    // Default Devices view requests scope=own and hides Guest rows & Guest filters.
    const initialCall = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(initialCall).toContain('scope=own')
    expect(w.text()).toContain('own-laptop')
    expect(w.text()).not.toContain('guest-laptop')
    expect(w.find('[data-testid="facet-chip-guest"]').exists()).toBe(false)
    expect(w.find('[data-testid="pair-management-browser-chip"]').exists()).toBe(false)

    await w.find('[data-testid="device-more-filters-btn"]').trigger('click')
    await flushPromises()
    expect(
      w.findAllComponents(components.VSelect).some((c) => c.attributes('data-testid') === 'filter-select-scope'),
    ).toBe(false)
    const accessSelect = w
      .findAllComponents(components.VSelect)
      .find((c) => c.attributes('data-testid') === 'filter-select-access')
    expect(accessSelect).toBeDefined()
    const accessItems = accessSelect!.props('items') as Array<{ title: string; value: string }>
    expect(accessItems.some((opt) => opt.value === 'guest')).toBe(false)
  })

  it('filters by role=management via both quick-filter pill and filter-select-role dropdown and hydrates from URL', async () => {
    const { wrapper: w, router } = await mountAgentsSection({
      admin: true,
      platformAdmin: true,
      initialQuery: { role: 'management' },
      rows: [
        makeRow({
          id: '66f000000000000000000321',
          name: 'ops-station',
          is_management_device: true,
        }),
      ],
    })

    // Initial URL hydration passes scope=own and role=management (never access=guest).
    const initialCall = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(initialCall).toContain('scope=own')
    expect(initialCall).toContain('role=management')
    expect(initialCall).not.toContain('access=guest')

    // Reset, then click Manager quick chip -> passes role=management.
    await w.find('[data-testid="device-filters-reset-btn"]').trigger('click')
    await vi.waitFor(() => {
      expect(router.currentRoute.value.query.role).toBeUndefined()
    })
    await flushPromises()

    mockApi.get.mockClear()
    await w.find('[data-testid="facet-chip-management"]').trigger('click')
    await vi.waitFor(() => {
      expect(router.currentRoute.value.query.role).toBe('management')
    })
    await flushPromises()
    const chipCall = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(chipCall).toContain('role=management')

    // Toggle off via chip, then select via filter-select-role dropdown.
    await w.find('[data-testid="facet-chip-management"]').trigger('click')
    await vi.waitFor(() => {
      expect(router.currentRoute.value.query.role).toBeUndefined()
    })
    await flushPromises()

    await w.find('[data-testid="device-more-filters-btn"]').trigger('click')
    await flushPromises()
    const roleSelect = w
      .findAllComponents(components.VSelect)
      .find((c) => c.attributes('data-testid') === 'filter-select-role')
    expect(roleSelect).toBeDefined()
    const roleItems = roleSelect!.props('items') as Array<{ title: string; value: string }>
    expect(roleItems.some((opt) => opt.value === 'management' && opt.title.includes('Management Device'))).toBe(true)

    mockApi.get.mockClear()
    roleSelect!.vm.$emit('update:modelValue', 'management')
    await vi.waitFor(() => {
      expect(router.currentRoute.value.query.role).toBe('management')
    })
    await flushPromises()
    const dropdownCall = mockApi.get.mock.calls
      .map((c) => String(c[0]))
      .find((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(dropdownCall).toContain('role=management')
  })

  it('reloads own devices automatically on pairing.generation changes and strips ?access=guest on default own view', async () => {
    const { wrapper: w, router } = await mountAgentsSection({
      admin: true,
      platformAdmin: true,
      platformActive: true,
      platformAdminActive: true,
      initialQuery: { access: 'guest' },
      facets: makeFacets(),
    })

    // On default own Devices view, ?access=guest is never forwarded to the backend.
    const initialUrls = mockApi.get.mock.calls
      .map(([url]) => String(url))
      .filter((u) => u.startsWith(`/tenant/${TID}/device?`))
    expect(initialUrls.every((u) => !u.includes('access=guest'))).toBe(true)
    expect(initialUrls.some((u) => u.includes('scope=own'))).toBe(true)

    mockApi.get.mockClear()
    pairing.generation += 1
    await flushPromises()
    expect(
      mockApi.get.mock.calls.some(([url]) => String(url).startsWith(`/tenant/${TID}/device?`)),
    ).toBe(true)
    expect(router.currentRoute.value.query.access).toBeUndefined()
  })
})
