// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { api } from '@/api/client'
import { setLocale } from '@/plugins/i18n'
import { useCapabilitiesStore } from '@/stores/capabilities'
import { useTenantStore } from '@/stores/tenant'
import DevicesView from '@/views/devices/DevicesView.vue'
import DeviceInvitations from '@/views/devices/DeviceInvitations.vue'

vi.mock('@/api/client', () => ({ api: { get: vi.fn(), post: vi.fn() }, ApiError: class extends Error {} }))
vi.mock('@/stores/auth', () => ({ useAuthStore: () => ({ user: { id: 'a'.repeat(24) }, isAuthenticated: true }) }))
vi.mock('@/stores/role', () => ({ useRoleStore: () => ({ roles: [], fetchRoles: vi.fn() }) }))
vi.mock('@/stores/agents', () => ({ useAgentStore: () => ({ agents: [] }) }))
vi.mock('@/components/admin/AgentsSection.vue', () => ({ default: { template: '<div data-testid="fleet" />' } }))

const vuetify = createVuetify({ components, directives })
const device = '222222222222222222222222'
let wrapper: VueWrapper | undefined

async function open(path: string, isOwner = true) {
  const pinia = createPinia()
  const tenants = useTenantStore(pinia)
  tenants.current = { id: 'org', name: 'Studio', slug: 'studio' }
  tenants.myPermissionsTenantId = 'org'
  tenants.isOwner = isOwner
  tenants.myPermissions = 0
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/tenant/:tenantId/devices', component: DevicesView },
      { path: '/device-shares', component: DeviceInvitations },
    ],
  })
  await router.push(path)
  await router.isReady()
  const w = mount(path.startsWith('/tenant') ? DevicesView : DeviceInvitations, {
    global: { plugins: [vuetify, router, pinia], stubs: { VDialog: true } },
  })
  wrapper = w
  await flushPromises()
  return { w, router, tenants, caps: useCapabilitiesStore(pinia) }
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.mocked(api.get).mockImplementation(async path => {
    if (String(path).endsWith('/device-invite')) return { items: [], active_count: 2 }
    if (String(path).startsWith('/account/devices')) {
      return { items: [{ id: device, name: 'Office PC', status: 'online' }], total: 1 }
    }
    return { items: [], total: 0 }
  })
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  setLocale('en', { persist: false })
  vi.unstubAllGlobals()
})

describe('device invitations and one-device account sharing', () => {
  it('links directly from temporary invitations to personal SSH return access with a persistent 3-column top bar', async () => {
    const { w, router } = await open('/tenant/org/devices?tab=temporary')
    vi.mocked(api.get).mockResolvedValue({ actor_id: 'a'.repeat(24), sources: [], targets: [], rules: [] })
    expect(w.get('[data-testid="invite-device"]').attributes('aria-pressed')).toBe('true')
    expect(w.get('[data-testid="invite-account"]').attributes('aria-pressed')).toBe('false')
    expect(w.get('[data-testid="invite-return"]').attributes('aria-pressed')).toBe('false')

    await w.get('[data-testid="invite-return"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({ tab: 'temporary', invite: 'account', direction: 'return' }))
    await flushPromises()
    expect(w.find('[data-testid="invite-return"]').exists()).toBe(true)
    expect(w.get('[data-testid="invite-return"]').attributes('aria-pressed')).toBe('true')
    expect(w.get('[data-testid="invite-account"]').attributes('aria-pressed')).toBe('false')
    expect(w.get('[data-testid="invite-device"]').attributes('aria-pressed')).toBe('false')
    expect(w.find('[data-testid="share-return-tab"]').exists()).toBe(false)
    expect(w.find('[data-testid="share-received-tab"]').exists()).toBe(false)
    expect(w.find('[data-testid="ssh-return-access"]').exists()).toBe(true)
    expect(api.get).toHaveBeenCalledWith('/return-access', {
      signal: expect.any(AbortSignal), headers: { 'X-MeshHarbor-Return-Actor': 'a'.repeat(24) },
    })
    expect(api.post).not.toHaveBeenCalled()

    // Switching from SSH return to Account sharing highlights invite-account, keeps invite-return visible, re-opens the share form (P2 #8), and avoids duplicate sub-tab.
    vi.mocked(api.get).mockResolvedValue({ items: [], total: 0 })
    await w.get('[data-testid="invite-account"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({ tab: 'temporary', invite: 'account' }))
    await flushPromises()
    expect(w.get('[data-testid="invite-account"]').attributes('aria-pressed')).toBe('true')
    expect(w.get('[data-testid="invite-return"]').attributes('aria-pressed')).toBe('false')
    expect(w.find('[data-testid="ssh-return-access"]').exists()).toBe(false)
    expect(w.find('[data-testid="share-received-tab"]').exists()).toBe(true)
    expect(w.find('[data-testid="share-return-tab"]').exists()).toBe(false)
    expect(w.find('[data-testid="share-recipient-id"]').exists()).toBe(true)
    expect(api.get).toHaveBeenCalledWith('/device-shares?direction=sent&page=1&per_page=20')

    // Switching back to device invites works cleanly without jumping.
    await w.get('[data-testid="invite-device"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({ tab: 'temporary', invite: 'device' }))
    await flushPromises()
    expect(w.get('[data-testid="invite-device"]').attributes('aria-pressed')).toBe('true')
    expect(w.find('[data-testid="invite-return"]').exists()).toBe(true)

    await w.get('[data-testid="devices-tab-fleet"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({}))
    expect(w.find('[data-testid="ssh-return-access"]').exists()).toBe(false)
  })

  it('opens the legacy organization link with the right tenant, then changes direction without creating anything', async () => {
    const { w, router } = await open('/tenant/org/devices?tab=temporary')
    expect(w.get('[data-testid="invite-device"]').text()).toContain('Invite a device to Studio')
    expect(w.get('[data-testid="invite-device"]').attributes('aria-pressed')).toBe('true')
    expect(w.get('[data-testid="devices-temp-count"]').text()).toBe('2')
    expect(w.find('[data-testid="temp-invite"]').exists()).toBe(true)
    expect(api.get).toHaveBeenCalledWith('/tenant/org/device-invite')
    expect(api.get).not.toHaveBeenCalledWith(expect.stringContaining('/device-shares'))

    await w.get('[data-testid="invite-account"]').trigger('click')
    await flushPromises()
    expect(router.currentRoute.value.query).toEqual({ tab: 'temporary', invite: 'account' })
    expect(w.get('[data-testid="invite-account"]').attributes('aria-pressed')).toBe('true')
    expect(w.find('[data-testid="temp-invite"]').exists()).toBe(false)
    expect(w.get('[data-testid="share-one-way"]').text()).toContain('owner and the recipient')
    expect(w.find('[data-testid="share-recipient-id"]').exists()).toBe(true)
    expect(api.get).toHaveBeenCalledWith('/device-shares?direction=sent&page=1&per_page=20')
    expect(api.post).not.toHaveBeenCalled()

    await w.get('[data-testid="devices-tab-fleet"]').trigger('click')
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({}))
    expect(w.find('[data-testid="fleet"]').exists()).toBe(true)
  })

  it('preserves the native shortcut and device selection, and drops stale organization permissions', async () => {
    setLocale('zh-CN', { persist: false })
    const { w, router, tenants } = await open(`/device-shares?desktop=1&direction=sent&share_device=${device}`)
    expect(w.get('[data-testid="invite-account"]').text()).toContain('邀请其他账号使用我的设备')
    expect(w.get('[data-testid="share-device-id"]').text()).toContain('Office PC')
    expect(api.get).toHaveBeenCalledWith('/device-shares?direction=sent&page=1&per_page=20')
    expect(w.get('[data-testid="invite-device"]').attributes('aria-pressed')).toBe('false')
    await w.get('[data-testid="invite-device"]').trigger('click')
    // Preselection opens the full form. Wait for its router transition to finish.
    await vi.waitFor(() => expect(router.currentRoute.value.query).toEqual({ desktop: '1', invite: 'device' }))
    expect(w.get('[data-testid="invite-device"]').text()).toContain('邀请设备加入「Studio」')
    expect(w.find('[data-testid="temp-invite"]').exists()).toBe(true)

    tenants.current = { id: 'other', name: 'Other', slug: 'other' }
    await flushPromises()
    expect(w.find('[data-testid="temp-invite"]').exists()).toBe(false)
    expect(api.get).not.toHaveBeenCalledWith('/tenant/other/device-invite')
    expect(w.find('[data-testid="share-one-way"]').exists()).toBe(true)
  })

  it('keeps account records available when organization management is denied or fleet is disabled', async () => {
    const { w, tenants, caps } = await open('/device-shares?invite=device', false)
    expect(w.find('[data-testid="invite-device"]').exists()).toBe(false)
    expect(w.find('[data-testid="share-one-way"]').exists()).toBe(true)
    expect(api.get).toHaveBeenCalledWith('/device-shares?direction=received&page=1&per_page=20')
    caps.modules = []
    tenants.isOwner = true
    await flushPromises()
    expect(w.find('[data-testid="invite-device"]').exists()).toBe(false)
    expect(api.get).not.toHaveBeenCalledWith('/tenant/org/device-invite')
  })
})
