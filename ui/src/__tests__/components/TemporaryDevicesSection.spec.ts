// SPDX-License-Identifier: AGPL-3.0-only
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { api, ApiError } from '@/api/client'
import TemporaryDevicesSection from '@/components/admin/TemporaryDevicesSection.vue'

vi.mock('@/api/client', () => {
  class MockApiError extends Error {
    status: number
    constructor(status: number, message: string) {
      super(message)
      this.status = status
    }
  }
  return {
    api: {
      get: vi.fn(),
      post: vi.fn(),
      delete: vi.fn(),
    },
    ApiError: MockApiError,
  }
})

const mockFetchAgents = vi.fn().mockResolvedValue(undefined)

vi.mock('@/stores/agents', () => ({
  useAgentStore: () => ({
    agents: [
      { id: 'ag-perm-1', name: 'build-box', display_name: 'Build Box' },
    ],
    fetchAgents: mockFetchAgents,
  }),
}))

vi.mock('@/stores/role', () => ({
  useRoleStore: () => ({
    roles: [{ id: 'role-1', name: 'Ops' }],
    fetchRoles: vi.fn().mockResolvedValue(undefined),
  }),
}))

const vuetify = createVuetify({ components, directives })
let wrapper: VueWrapper | undefined

function baseRow(overrides: Record<string, unknown> = {}) {
  const now = Date.now()
  return {
    id: 'inv-1',
    inviter_user_id: 'u-1',
    label: 'Guest laptop',
    allow_role_ids: [],
    state: 'enrolled',
    access_until_ms: now + 3 * 3600_000,
    created_at_ms: now - 600_000,
    redeemed_at_ms: now - 500_000,
    agent_id: 'ag-1',
    device_name: 'friend-macbook',
    device_os: 'macos',
    ended_at_ms: null,
    end_reason: null,
    ended_by: null,
    converted: false,
    renewals: [],
    features: { desktop_view: true, desktop_control: false, clipboard: false, files: false, ssh: false, exec: false, network: false },
    features_revision: 1,
    revocation_pending: false,
    gpu_server: false,
    connection_phase: 'online',
    agent_status: 'online',
    agent_last_seen_ms: now - 5_000,
    agent_ever_connected: true,
    overlay_joined: true,
    can_make_permanent: false,
    removal_pending: false,
    ...overrides,
  }
}

beforeEach(() => {
  vi.mocked(api.get).mockReset()
  vi.mocked(api.post).mockReset()
  vi.mocked(api.delete).mockReset()
  vi.clearAllMocks()
  vi.useFakeTimers()
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} })
  vi.stubGlobal('visualViewport', {
    width: 1280,
    height: 800,
    offsetLeft: 0,
    offsetTop: 0,
    pageLeft: 0,
    pageTop: 0,
    scale: 1,
    addEventListener() {},
    removeEventListener() {},
  })
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: vi.fn().mockResolvedValue(undefined) },
  })
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = undefined
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

describe('TemporaryDevicesSection', () => {
  it('renders live connection phases, expiring-soon chip, copy-name, and gates Make ordinary by can_make_permanent', async () => {
    const now = Date.now()
    vi.mocked(api.get).mockResolvedValueOnce({
      items: [
        baseRow({
          id: 'inv-stuck',
          device_name: 'macbook-stuck',
          connection_phase: 'registered_never_connected',
          agent_ever_connected: false,
          overlay_joined: false,
          access_until_ms: now + 20 * 60_000, // < 1h -> expiring soon
          can_make_permanent: false,
        }),
        baseRow({
          id: 'inv-conv',
          device_name: 'lab-server',
          converted: true,
          connection_phase: 'online',
          can_make_permanent: true,
        }),
      ],
      active_count: 2,
      server_now_ms: now,
    })

    wrapper = mount(TemporaryDevicesSection, {
      props: { tenantId: 't-1' },
      global: { plugins: [vuetify] },
    })
    await flushPromises()

    expect(wrapper.emitted('updated')?.[0]).toEqual([2])
    expect(wrapper.get('[data-testid="temp-state-inv-stuck"]').text()).toContain('Registered')
    expect(wrapper.find('[data-testid="temp-expiring-inv-stuck"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('background service')
    expect(wrapper.find('[data-testid="temp-permanent-inv-stuck"]').exists()).toBe(false)
    expect(wrapper.find('[data-testid="temp-host-scoped-inv-stuck"]').exists()).toBe(true)
    expect(wrapper.find('[data-testid="temp-permanent-inv-conv"]').exists()).toBe(true)

    // Copy device name button copies device_name (not raw invite/agent ID).
    const copyBtns = wrapper.findAll('[data-testid="temp-copy-name-btn"]')
    expect(copyBtns.length).toBe(2)
    await copyBtns[0].trigger('click')
    await flushPromises()
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith('macbook-stuck')
  })

  it('distinguishes 503 feature disabled from transient 503 storage error', async () => {
    // Transient 503 keeps card visible and shows error + retry.
    vi.mocked(api.get).mockRejectedValueOnce(new ApiError(503, 'database timeout'))
    wrapper = mount(TemporaryDevicesSection, {
      props: { tenantId: 't-1' },
      global: { plugins: [vuetify] },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="temp-devices"]').exists()).toBe(true)
    expect(wrapper.text()).toContain('database timeout')
    wrapper.unmount()

    // Explicit feature-disabled 503 hides card cleanly.
    vi.mocked(api.get).mockRejectedValueOnce(
      new ApiError(503, 'Temporary device invitations are disabled on this server'),
    )
    wrapper = mount(TemporaryDevicesSection, {
      props: { tenantId: 't-1' },
      global: { plugins: [vuetify] },
    })
    await flushPromises()
    expect(wrapper.find('[data-testid="temp-devices"]').exists()).toBe(false)
    expect(wrapper.text()).toContain('Temporary device invitations are unavailable')
  })

  it('polls live connection progress in code dialog and stops once online', async () => {
    const now = Date.now()
    vi.mocked(api.get)
      // Initial mount refresh
      .mockResolvedValueOnce({ items: [], active_count: 0 })
      // Refresh right after create
      .mockResolvedValueOnce({
        items: [baseRow({ id: 'inv-new', state: 'open', agent_id: null, device_name: null, connection_phase: 'waiting_accept' })],
        active_count: 1,
      })
      // 1st live poll: registered_never_connected
      .mockResolvedValueOnce({
        items: [baseRow({ id: 'inv-new', state: 'enrolled', device_name: 'friend-mac', connection_phase: 'registered_never_connected', overlay_joined: false })],
        active_count: 1,
      })
      // 2nd live poll: online
      .mockResolvedValueOnce({
        items: [baseRow({ id: 'inv-new', state: 'enrolled', device_name: 'friend-mac', connection_phase: 'online', overlay_joined: true })],
        active_count: 1,
      })
      // Final list refresh after online
      .mockResolvedValueOnce({
        items: [baseRow({ id: 'inv-new', state: 'enrolled', device_name: 'friend-mac', connection_phase: 'online', overlay_joined: true })],
        active_count: 1,
      })

    vi.mocked(api.post).mockResolvedValueOnce({
      ...baseRow({ id: 'inv-new', state: 'open', agent_id: null, device_name: null, connection_phase: 'waiting_accept', access_until_ms: now + 86_400_000 }),
      code: '0012-3456',
      join_command: 'mh join 0012-3456 --server https://mesh.example',
    })

    wrapper = mount(TemporaryDevicesSection, {
      props: { tenantId: 't-1' },
      global: { plugins: [vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    await wrapper.get('[data-testid="temp-invite"]').trigger('click')
    await flushPromises()

    // Select 24h preset and create.
    const preset24h = document.body.querySelector('[data-testid="temp-preset-24h"]') as HTMLElement
    expect(preset24h).toBeTruthy()
    preset24h.click()
    await flushPromises()

    const submit = document.body.querySelector('[data-testid="temp-create-submit"]') as HTMLElement
    submit.click()
    await flushPromises()

    expect(api.post).toHaveBeenCalledWith(
      '/tenant/t-1/device-invite',
      expect.objectContaining({ duration_secs: 86_400 }),
    )
    expect(document.body.querySelector('[data-testid="temp-code"]')?.textContent?.trim()).toBe('0012-3456')

    // Copy full instructions includes the 8-digit code and CLI command.
    const copyInstr = document.body.querySelector('[data-testid="temp-copy-instructions"]') as HTMLElement
    copyInstr.click()
    await flushPromises()
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(expect.stringContaining('0012-3456'))
    expect(navigator.clipboard.writeText).toHaveBeenCalledWith(expect.stringContaining('mh join 0012-3456'))

    // Advance 3s -> 1st poll hits ?id=inv-new and shows stuck hint.
    await vi.advanceTimersByTimeAsync(3000)
    await flushPromises()
    expect(api.get).toHaveBeenCalledWith('/tenant/t-1/device-invite?id=inv-new')
    expect(document.body.querySelector('[data-testid="temp-live-stuck"]')).toBeTruthy()

    // Advance another 3s -> 2nd poll transitions to online & shows ready alert.
    await vi.advanceTimersByTimeAsync(3000)
    await flushPromises()
    expect(document.body.querySelector('[data-testid="temp-live-ready"]')?.textContent).toContain('friend-mac')

    // Further timer ticks must NOT poll again once online.
    const getCountAfterOnline = vi.mocked(api.get).mock.calls.length
    await vi.advanceTimersByTimeAsync(9000)
    await flushPromises()
    expect(vi.mocked(api.get).mock.calls.length).toBe(getCountAfterOnline)
  })

  it('uses ConfirmDialog instead of window.confirm for revoke', async () => {
    const confirmSpy = vi.spyOn(window, 'confirm')
    vi.mocked(api.get)
      .mockResolvedValueOnce({ items: [baseRow({ id: 'inv-del' })], active_count: 1 })
      .mockResolvedValueOnce({ items: [], active_count: 0 })
    vi.mocked(api.delete).mockResolvedValueOnce({})

    wrapper = mount(TemporaryDevicesSection, {
      props: { tenantId: 't-1' },
      global: { plugins: [vuetify] },
      attachTo: document.body,
    })
    await flushPromises()

    await wrapper.get('[data-testid="temp-revoke-inv-del"]').trigger('click')
    await flushPromises()
    expect(confirmSpy).not.toHaveBeenCalled()
    expect(api.delete).not.toHaveBeenCalled()

    // Click confirm button inside ConfirmDialog.
    const buttons = Array.from(document.body.querySelectorAll('button'))
    const confirmBtn = buttons.find((b) => b.textContent?.trim() === 'Confirm')
    expect(confirmBtn).toBeTruthy()
    confirmBtn!.click()
    await flushPromises()

    expect(api.delete).toHaveBeenCalledWith('/tenant/t-1/device-invite/inv-del')
  })

  it('drops detached revoke continuation after unmount so old tenant never calls fetchAgents (P1-24)', async () => {
    let resolveDelete!: (v: unknown) => void
    vi.mocked(api.get).mockResolvedValueOnce({ items: [baseRow({ id: 'inv-del' })], active_count: 1 })
    vi.mocked(api.delete).mockReturnValueOnce(
      new Promise((r) => {
        resolveDelete = r
      }),
    )

    wrapper = mount(TemporaryDevicesSection, {
      props: { tenantId: 'ten-a' },
      global: { plugins: [vuetify] },
      attachTo: document.body,
    })
    await flushPromises()
    mockFetchAgents.mockClear()

    await wrapper.get('[data-testid="temp-revoke-inv-del"]').trigger('click')
    await flushPromises()
    const confirmBtn = Array.from(document.body.querySelectorAll('button')).find(
      (b) => b.textContent?.trim() === 'Confirm',
    )
    confirmBtn!.click()
    await flushPromises()

    // Unmount (as happens when switching orgs) while DELETE is still in flight.
    wrapper.unmount()
    wrapper = undefined

    resolveDelete({})
    await flushPromises()

    // Detached continuation must NOT call fetchAgents('ten-a') or refresh().
    expect(mockFetchAgents).not.toHaveBeenCalled()
    expect(api.get).toHaveBeenCalledTimes(1)
  })
})
