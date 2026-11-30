// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import { ADMINISTRATOR } from '@/utils/permissions'
import { useAgentStore, type Agent } from '@/stores/agents'
import { useTenantStore } from '@/stores/tenant'
import type { RelayDeviceView } from '@/stores/peerRelays'
import PeerRelaysSection from '@/components/admin/PeerRelaysSection.vue'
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
      width: 1280,
      height: 800,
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
  document.body.innerHTML = ''
  setLocale('en', { persist: false })
})

function makeRelayAgent(id: string, name: string): Agent {
  return {
    id,
    tenant_id: TID,
    owner_user_id: 'u1',
    name,
    machine_id: `machine-${name}`,
    os: 'linux',
    agent_version: '0.4.180',
    status: 'online',
    presence: 'online',
    is_online: true,
    last_seen_at: '2026-11-30T07:00:00Z',
    access_policy: {
      consent_mode: 'prompt',
      allowed_role_ids: [],
      allowed_user_ids: [],
      auto_terminate_idle_minutes: null,
    },
  }
}

async function mountSectionWithRelays(relays: RelayDeviceView[]) {
  const pinia = createPinia()
  setActivePinia(pinia)

  const tenantStore = useTenantStore()
  tenantStore.myPermissions = ADMINISTRATOR
  vi.spyOn(tenantStore, 'ensureMyMembership').mockResolvedValue()

  const agentStore = useAgentStore()
  agentStore.agents = relays.map((r) => makeRelayAgent(r.id, r.name))

  mockApi.get.mockImplementation(async (url: string) => {
    if (url === `/tenant/${TID}/peer-relay`) {
      return { mode: 'on', relays }
    }
    return { items: [] }
  })

  wrapper = mount(PeerRelaysSection, {
    props: { tenantId: TID },
    global: { plugins: [pinia, vuetify] },
    attachTo: document.body,
  })
  await flushPromises()
  return wrapper
}

describe('PeerRelaysSection Ingress Quality Observability', () => {
  beforeEach(() => {
    setActivePinia(createPinia())
    vi.clearAllMocks()
    setLocale('en', { persist: false })
  })

  it('renders a muted fallback when a relay has no ingress_quality or zero observed buckets', async () => {
    const relays: RelayDeviceView[] = [
      {
        id: '66f000000000000000000201',
        name: 'relay-alpha',
        status: 'online',
        serving: true,
        static_endpoints: [],
      },
      {
        id: '66f000000000000000000202',
        name: 'relay-beta',
        status: 'online',
        serving: true,
        static_endpoints: [],
        ingress_quality: {
          max_penalty_ms: 0,
          worst_loss_permille: 0,
          total_escapes: 0,
          penalized_buckets: 0,
          buckets: [],
        },
      },
    ]

    const w = await mountSectionWithRelays(relays)

    const emptyAlpha = w.find('[data-testid="relay-ingress-quality-empty-66f000000000000000000201"]')
    const emptyBeta = w.find('[data-testid="relay-ingress-quality-empty-66f000000000000000000202"]')
    expect(emptyAlpha.exists()).toBe(true)
    expect(emptyAlpha.text()).toBe('—')
    expect(emptyBeta.exists()).toBe(true)
    expect(emptyBeta.text()).toBe('—')
    expect(w.find('[data-testid="relay-ingress-quality-badge-66f000000000000000000201"]').exists()).toBe(
      false,
    )
  })

  it('renders a healthy badge for zero-penalty observations and opens the detail dialog on click', async () => {
    const relayId = '66f000000000000000000203'
    const relays: RelayDeviceView[] = [
      {
        id: relayId,
        name: 'relay-alpha',
        status: 'online',
        serving: true,
        static_endpoints: [],
        ingress_quality: {
          max_penalty_ms: 0,
          worst_loss_permille: 2,
          total_escapes: 0,
          penalized_buckets: 0,
          buckets: [
            {
              bucket: '198.51.100.0/24',
              country_code: null,
              ewma_loss_permille: 2,
              confidence_permille: 900,
              distinct_reporters: 3,
              escape_count: 0,
              penalty_ms: 0,
              age_secs: 18,
            },
          ],
        },
      },
    ]

    const w = await mountSectionWithRelays(relays)

    const badge = w.find(`[data-testid="relay-ingress-quality-badge-${relayId}"]`)
    expect(badge.exists()).toBe(true)
    expect(badge.text()).toContain('Healthy')
    expect(badge.classes().some((c) => c.includes('success'))).toBe(true)
    expect(w.find(`[data-testid="relay-ingress-quality-escapes-${relayId}"]`).exists()).toBe(false)

    await badge.trigger('click')
    await flushPromises()

    const dialog = document.body.querySelector('[data-testid="relay-ingress-quality-dialog"]')
    expect(dialog).not.toBeNull()
    expect(dialog?.textContent).toContain('relay-alpha')
    expect(dialog?.textContent).toContain('198.51.100.0/24')
    expect(dialog?.textContent).toContain('0.2%')
    expect(dialog?.textContent).toContain('90% (3 reporters)')
    expect(dialog?.textContent).toContain('+0 ms')
    expect(dialog?.textContent).toContain('18s')
  })

  it('renders dynamic penalty, loss, and escape count and inspects per-bucket isolation in the dialog', async () => {
    const relayWarnId = '66f000000000000000000204'
    const relayErrId = '66f000000000000000000205'
    const relays: RelayDeviceView[] = [
      {
        id: relayWarnId,
        name: 'relay-beta',
        status: 'online',
        serving: true,
        static_endpoints: [],
        ingress_quality: {
          max_penalty_ms: 240,
          worst_loss_permille: 125,
          total_escapes: 3,
          penalized_buckets: 1,
          buckets: [
            {
              bucket: '198.51.100.0/24',
              country_code: null,
              ewma_loss_permille: 125,
              confidence_permille: 850,
              distinct_reporters: 4,
              escape_count: 3,
              penalty_ms: 240,
              age_secs: 42,
            },
            {
              bucket: '2001:db8:1::/48',
              country_code: null,
              ewma_loss_permille: 0,
              confidence_permille: 1000,
              distinct_reporters: 5,
              escape_count: 0,
              penalty_ms: 0,
              age_secs: 300,
            },
          ],
        },
      },
      {
        id: relayErrId,
        name: 'relay-gamma',
        status: 'online',
        serving: true,
        static_endpoints: [],
        ingress_quality: {
          max_penalty_ms: 450,
          worst_loss_permille: 280,
          total_escapes: 7,
          penalized_buckets: 1,
          buckets: [
            {
              bucket: '203.0.113.0/24',
              country_code: null,
              ewma_loss_permille: 280,
              confidence_permille: 920,
              distinct_reporters: 6,
              escape_count: 7,
              penalty_ms: 450,
              age_secs: 7200,
            },
          ],
        },
      },
    ]

    const w = await mountSectionWithRelays(relays)

    const warnBadge = w.find(`[data-testid="relay-ingress-quality-badge-${relayWarnId}"]`)
    expect(warnBadge.exists()).toBe(true)
    expect(warnBadge.classes().some((c) => c.includes('warning'))).toBe(true)
    expect(warnBadge.text()).toContain('+240 ms')
    expect(warnBadge.text()).toContain('12.5%')
    const warnEscapes = w.find(`[data-testid="relay-ingress-quality-escapes-${relayWarnId}"]`)
    expect(warnEscapes.exists()).toBe(true)
    expect(warnEscapes.text()).toContain('3 escapes')

    const errBadge = w.find(`[data-testid="relay-ingress-quality-badge-${relayErrId}"]`)
    expect(errBadge.exists()).toBe(true)
    expect(errBadge.classes().some((c) => c.includes('error'))).toBe(true)
    expect(errBadge.text()).toContain('+450 ms')
    expect(errBadge.text()).toContain('28.0%')

    // Open per-bucket dialog for relay-beta
    await warnBadge.trigger('click')
    await flushPromises()

    const dialog = document.body.querySelector('[data-testid="relay-ingress-quality-dialog"]')
    expect(dialog).not.toBeNull()
    expect(dialog?.textContent).toContain('relay-beta')

    const summaryText =
      dialog?.querySelector('[data-testid="relay-ingress-quality-summary"]')?.textContent ?? ''
    expect(summaryText).toContain('+240 ms')
    expect(summaryText).toContain('12.5%')
    expect(summaryText).toContain('3')
    expect(summaryText).toContain('1')

    const rows = dialog?.querySelectorAll('[data-testid="relay-ingress-quality-table"] tbody tr')
    expect(rows?.length).toBe(2)

    const degradedRow = rows?.[0]
    expect(degradedRow?.textContent).toContain('198.51.100.0/24')
    expect(degradedRow?.textContent).toContain('12.5%')
    expect(degradedRow?.textContent).toContain('85% (4 reporters)')
    expect(degradedRow?.textContent).toContain('3')
    expect(degradedRow?.textContent).toContain('+240 ms')
    expect(degradedRow?.textContent).toContain('42s')
    expect(degradedRow?.querySelector('.v-chip')?.className).toContain('warning')

    const healthyRow = rows?.[1]
    expect(healthyRow?.textContent).toContain('2001:db8:1::/48')
    expect(healthyRow?.textContent).toContain('0.0%')
    expect(healthyRow?.textContent).toContain('100% (5 reporters)')
    expect(healthyRow?.textContent).toContain('0')
    expect(healthyRow?.textContent).toContain('+0 ms')
    expect(healthyRow?.textContent).toContain('5m')
    expect(healthyRow?.querySelector('.v-chip')?.className).toContain('success')

    // Switch to zh-CN and verify localized rendering + hour formatting on relay-gamma
    setLocale('zh-CN', { persist: false })
    await flushPromises()
    expect(warnBadge.text()).toContain('丢包 12.5%')
    expect(warnEscapes.text()).toContain('3 次切路')

    await errBadge.trigger('click')
    await flushPromises()
    const zhDialogText =
      document.body.querySelector('[data-testid="relay-ingress-quality-dialog"]')?.textContent ?? ''
    expect(zhDialogText).toContain('relay-gamma')
    expect(zhDialogText).toContain('203.0.113.0/24')
    expect(zhDialogText).toContain('2 小时')
  })
})
