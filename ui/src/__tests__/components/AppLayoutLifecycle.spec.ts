// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import i18n from '@/plugins/i18n'

const mockFetchTenants = vi.fn<() => Promise<void>>()
const mockFetchUnreadCount = vi.fn()
const mockFetchSummary = vi.fn()
const mockFetchAgents = vi.fn(() => Promise.resolve())

vi.mock('@/stores/tenant', () => ({
  useTenantStore: () => ({
    tenants: [{ id: 'ten-1', name: 'Acme', slug: 'acme' }],
    current: { id: 'ten-1', name: 'Acme', slug: 'acme' },
    myPermissions: null,
    isOwner: true,
    fetchTenants: mockFetchTenants,
    fetchMyMembership: vi.fn(() => Promise.resolve()),
    setCurrent: vi.fn(),
    createTenant: vi.fn(),
  }),
}))

vi.mock('@/stores/notification', () => ({
  useNotificationStore: () => ({
    unreadCount: 0,
    fetchUnreadCount: mockFetchUnreadCount,
  }),
}))

vi.mock('@/stores/orgBadges', () => ({
  useOrgBadgesStore: () => ({
    byTenant: {},
    fetchSummary: mockFetchSummary,
    clearForTenant: vi.fn(),
    anyForeignActivity: () => false,
    badgeCount: () => 0,
    hasDeviceEvents: () => false,
  }),
}))

vi.mock('@/stores/agents', () => ({
  useAgentStore: () => ({
    agents: [],
    fetchAgents: mockFetchAgents,
  }),
}))

vi.mock('@/stores/ws', () => ({
  useWsStore: () => ({
    status: 'connected',
    setTenantAffinity: vi.fn(),
  }),
}))

vi.mock('@/stores/capabilities', () => ({
  useCapabilitiesStore: () => ({
    has: () => true,
  }),
}))

vi.mock('@/stores/accountApproval', () => ({
  useAccountApprovalStore: () => ({
    reset: vi.fn(),
    loadAccess: vi.fn(() => Promise.resolve()),
    pending: false,
    canApprove: false,
    pendingCount: 0,
  }),
}))

vi.mock('@/composables/useAuth', () => ({
  useAuth: () => ({
    auth: {
      user: {
        id: 'u-1',
        username: 'alice',
        display_name: 'Alice',
        is_platform_admin: false,
      },
    },
    logout: vi.fn(),
  }),
}))

import AppLayout from '@/components/layout/AppLayout.vue'

describe('AppLayout lifecycle cleanup (P1-26)', () => {
  let hiddenValue = false
  let hiddenSpy: ReturnType<typeof vi.spyOn>

  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    hiddenValue = false
    hiddenSpy = vi.spyOn(document, 'hidden', 'get').mockImplementation(() => hiddenValue)
    vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  })

  afterEach(() => {
    hiddenSpy.mockRestore()
    vi.unstubAllGlobals()
  })

  it('does not install global listeners or fire badge refreshes if unmounted while fetchTenants() is pending', async () => {
    let resolveTenants!: () => void
    mockFetchTenants.mockReturnValueOnce(
      new Promise<void>((r) => {
        resolveTenants = r
      }),
    )

    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        {
          path: '/tenant/:tenantId',
          component: AppLayout,
          children: [
            { path: '', name: 'tenant-home', component: { template: '<div />' } },
            { path: ':rest(.*)*', component: { template: '<div />' } },
          ],
        },
        { path: '/:rest(.*)*', component: { template: '<div />' } },
      ],
    })
    await router.push('/tenant/ten-1')
    await router.isReady()

    const vuetify = createVuetify({ components, directives })
    const wrapper = mount(AppLayout, {
      global: {
        plugins: [vuetify, router, createPinia(), i18n],
        stubs: {
          NotificationPanel: true,
          KeyedRouterView: true,
          SearchDialog: true,
        },
      },
    })

    // Unmount BEFORE tenantStore.fetchTenants() resolves.
    wrapper.unmount()
    mockFetchSummary.mockClear()
    mockFetchUnreadCount.mockClear()
    mockFetchAgents.mockClear()

    // Now the original fetchTenants() resolves.
    resolveTenants()
    await flushPromises()

    // Post-await mount work must NOT run after unmount.
    expect(mockFetchUnreadCount).not.toHaveBeenCalled()
    expect(mockFetchSummary).not.toHaveBeenCalled()

    // Subsequent global events must NOT trigger detached layout listeners.
    hiddenValue = true
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    hiddenValue = false
    document.dispatchEvent(new Event('visibilitychange'))
    window.dispatchEvent(new CustomEvent('ws:reconnected'))
    const keyEv = new KeyboardEvent('keydown', { key: 'k', ctrlKey: true, cancelable: true })
    window.dispatchEvent(keyEv)
    await flushPromises()

    expect(mockFetchSummary).not.toHaveBeenCalled()
    expect(mockFetchAgents).not.toHaveBeenCalled()
    expect(keyEv.defaultPrevented).toBe(false)
  })
})
