// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { mount, flushPromises, type VueWrapper } from '@vue/test-utils'
import { createPinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { createRouter, createMemoryHistory } from 'vue-router'
import { api } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import PersonalDevicesView from '@/views/account/PersonalDevicesView.vue'
vi.mock('@/api/client', () => ({ api: { get: vi.fn() } }))
vi.mock('@/stores/auth', async () => { const { reactive } = await import('vue'); const state = reactive<{ user: { id: string } | null }>({ user: { id: 'account-a' } }); return { useAuthStore: () => state } })
const auth = useAuthStore() as unknown as { user: { id: string } | null }
const vuetify = createVuetify({ components, directives })
const tenant = '111111111111111111111111', id = '222222222222222222222222'
const empty = { active_devices: 0, active_grants: 0, total_records: 0, expired_records: 0, revoked_records: 0 }
const counts = () => ({ own_devices: 1, received: { active_devices: 1, active_grants: 2, total_records: 4, expired_records: 1, revoked_records: 1 }, sent: { ...empty } })
const page = () => ({ items: [{ id, tenant_id: tenant, name: 'My registered box', machine_name: 'registry-name-not-hostname', os: 'linux', status: 'online' }], page: 1, total: 1 })
let wrapper: VueWrapper | undefined
async function open(path = '/my-devices') {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/my-devices', name: 'my-devices', component: { template: '<div />' } },
      { path: '/device-shares', name: 'device-shares', component: { template: '<div />' } },
      { path: '/tenant/:tenantId/agent/:agentId/remote', name: 'agent-remote', component: { template: '<div />' } },
      { path: '/tenant/:tenantId/devices/:agentId/vpn', name: 'device-vpn', component: { template: '<div />' } },
    ],
  })
  await router.push(path); await router.isReady()
  wrapper = mount(PersonalDevicesView, { global: { plugins: [vuetify, router, createPinia()], stubs: { DeviceSharesView: { template: '<div data-testid="sharing-records-child" />' } } } })
  await flushPromises(); return wrapper
}
beforeEach(() => { vi.clearAllMocks(); auth.user = { id: 'account-a' }; vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} }); vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/summary') ? counts() : page()) })
afterEach(() => { wrapper?.unmount(); wrapper = undefined; vi.restoreAllMocks(); vi.unstubAllGlobals() })
describe('personal devices and authoritative sharing record counts', () => {
  it('shows actual personal totals, localized status chip, and switches cleanly to the Shares tab', async () => {
    const w = await open()
    expect(api.get).toHaveBeenCalledWith('/account/devices?page=1&per_page=25')
    expect(w.get('[data-testid="owned-device-count"]').text()).toBe('1')
    expect(w.get('[data-testid="received-device-count"]').text()).toBe('1')
    expect(w.get('[data-testid="received-record-count"]').text()).toContain('2 current grants · 4 retained records')
    expect(w.get('[data-testid="owned-device-status"]').text()).toBe('Online')
    expect(w.text()).toContain('registry-name-not-hostname')
    expect(w.text()).toContain('not proof that a device is online')
    expect(w.find('[data-testid="sharing-records-child"]').exists()).toBe(false)

    await w.get('[data-testid="personal-tab-shares"]').trigger('click')
    await flushPromises()
    expect(w.find('[data-testid="sharing-records-child"]').exists()).toBe(true)
  })
  it('defaults to the Device Shares tab when opened on the device-shares route', async () => {
    const w = await open('/device-shares')
    expect(w.find('[data-testid="sharing-records-child"]').exists()).toBe(true)
    expect(w.find('[data-testid="owned-devices-table"]').exists()).toBe(false)
    expect(w.find('[data-testid="invite-device"]').exists()).toBe(false)
  })
  it('does not invent zero counts when the server is missing the new API', async () => {
    vi.mocked(api.get).mockRejectedValue(new Error('404 missing endpoint'))
    const w = await open(); expect(w.get('[data-testid="owned-device-count"]').text()).toBe('—'); expect(w.find('[data-testid="personal-devices-error"]').exists()).toBe(true)
  })
  it('clears old account data and discards late responses after an identity change', async () => {
    let resolvePage!: (value: ReturnType<typeof page>) => void, resolveCounts!: (value: ReturnType<typeof counts>) => void
    vi.mocked(api.get).mockImplementation(path => new Promise(resolve => { if (String(path).endsWith('/summary')) resolveCounts = resolve; else resolvePage = resolve }))
    const w = await open(); auth.user = null; await flushPromises(); resolvePage(page()); resolveCounts(counts()); await flushPromises()
    expect(w.text()).not.toContain('My registered box'); expect(w.get('[data-testid="owned-device-count"]').text()).toBe('—')
  })
  it('retains last same-account data with an explicit stale warning when refresh fails', async () => {
    const w = await open(); vi.mocked(api.get).mockRejectedValue(new Error('offline')); await w.get('[data-testid="personal-refresh"]').trigger('click'); await flushPromises()
    expect(w.get('[data-testid="owned-device-count"]').text()).toBe('1'); expect(w.get('[data-testid="personal-devices-error"]').text()).toContain('may be stale')
  })
  it('rejects inconsistent sharing counts instead of presenting them as real inventory', async () => {
    vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/summary') ? { ...counts(), received: { ...empty, active_devices: 9 } } : page())
    const w = await open(); expect(w.get('[data-testid="received-device-count"]').text()).toBe('—'); expect(w.find('[data-testid="personal-devices-error"]').exists()).toBe(true)
  })
  it('uses an external viewer link only for the embedded desktop account context', async () => {
    const w = await open('/my-devices?desktop=1'); const link = w.findAll('a').find(a => a.text() === 'Open desktop')!
    expect(link.attributes('target')).toBe('_blank'); expect(link.attributes('rel')).toContain('noopener'); expect(link.attributes('href')).toContain(`/tenant/${tenant}/agent/${id}/remote`)
  })
  it('renders public IP, 国家 · 省 · 市 location, and logical zone badge when returned by /account/devices', async () => {
    vi.mocked(api.get).mockImplementation(async path => String(path).endsWith('/summary') ? counts() : ({
      items: [{
        id,
        tenant_id: tenant,
        name: 'siat45',
        machine_name: 'siat45',
        os: 'linux',
        status: 'online',
        public_ip: '203.0.113.45',
        country_code: 'CN',
        country: '中国',
        region: '广东省',
        city: '深圳市',
        pinned_zone_id: 'cn',
        effective_zone_id: 'cn',
        effective_zone_name: 'CN 区',
      }],
      page: 1,
      total: 1,
    }))
    const w = await open()
    const locCell = w.get('[data-testid="owned-device-location-cell"]')
    expect(locCell.find('.geo-code-pill').text()).toBe('CN')
    expect(locCell.text()).toContain('中国 · 广东省 · 深圳市')
    expect(locCell.text()).toContain('203.0.113.45')
    const zoneBadge = w.get('[data-testid="owned-device-zone-badge"]')
    expect(zoneBadge.text()).toBe('CN 区')
  })
  it('copies the technical machine_name for SSH from the device name copy button', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(navigator, 'clipboard', {
      configurable: true,
      value: { writeText },
    })
    const w = await open()
    const btn = w.get('[data-testid="owned-device-copy-name-btn"]')
    await btn.trigger('click')
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith('registry-name-not-hostname')
    expect(btn.find('.mdi-check').exists()).toBe(true)
  })
})
