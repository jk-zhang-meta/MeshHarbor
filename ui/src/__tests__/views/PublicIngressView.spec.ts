// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { reactive } from 'vue'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { createVuetify } from 'vuetify'
import * as components from 'vuetify/components'
import * as directives from 'vuetify/directives'
import i18n, { setLocale } from '@/plugins/i18n'
import {
  INGRESS_SLUG_MAX_LEN,
  RESERVED_INGRESS_SLUGS,
  formatIngressBytes,
  formatIngressCount,
  generateStrongPassphrase,
  publicIngressApi,
  sanitizeIngressSlug,
  validateIngressSlug,
  type PublicIngressEdgesResponse,
  type PublicIngressRoute,
} from '@/api/publicIngress'
import { ApiError } from '@/api/client'
import { usePublicIngressStore } from '@/stores/publicIngress'

const hoisted = vi.hoisted(() => ({
  auth: null as unknown as { isPlatformAdmin: boolean; isSuperAdminWorkspace: boolean },
  tenant: null as unknown as { current: { id: string; name: string; slug: string } | null },
  snackbarSuccess: vi.fn(),
  snackbarError: vi.fn(),
}))

vi.mock('@/stores/auth', () => ({
  useAuthStore: () => hoisted.auth,
}))

vi.mock('@/stores/tenant', () => ({
  useTenantStore: () => hoisted.tenant,
}))

vi.mock('@/composables/useSnackbar', () => ({
  useSnackbar: () => ({
    showSuccess: hoisted.snackbarSuccess,
    showError: hoisted.snackbarError,
    showSnackbar: vi.fn(),
    hideSnackbar: vi.fn(),
    state: { show: false, text: '', color: 'error', timeout: 5000 },
  }),
}))

import PublicIngressView from '@/views/ingress/PublicIngressView.vue'

const vuetify = createVuetify({ components, directives })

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

const EDGE_ID = 'edge-isvoro-hk'
const DEVICE_SIAT = 'agent-siat63'
const DEVICE_MAC = 'agent-macmini'
const TENANT_ID = 'tenant-main-01'

function makeEdgesResponse(): PublicIngressEdgesResponse {
  return {
    base_public_url: 'https://www.itachi.fans/meshharbor',
    default_edge_agent_id: EDGE_ID,
    edges: [
      {
        agent_id: EDGE_ID,
        node_id: 'node-isvoro',
        name: 'isvoro-hk',
        display_name: 'Isvoro(HK)',
        overlay_ip: '100.65.72.2',
        public_ip: '38.76.210.186',
        online: true,
        is_default: true,
      },
      {
        agent_id: 'edge-jp',
        node_id: 'node-jp',
        name: 'tokyo-01',
        display_name: 'Tokyo(JP)',
        overlay_ip: '100.65.72.3',
        public_ip: '45.10.10.2',
        online: false,
        is_default: false,
      },
    ],
    devices: [
      {
        agent_id: DEVICE_SIAT,
        node_id: 'node-siat63',
        tenant_id: TENANT_ID,
        name: 'siat63',
        display_name: 'SIAT63 GPU',
        os: 'linux',
        overlay_ip: '100.65.72.13',
        online: true,
        supports_service_gateway: true,
      },
      {
        agent_id: DEVICE_MAC,
        node_id: 'node-macmini',
        tenant_id: 'tenant-other-02',
        name: 'mac-mini',
        display_name: 'Studio Mac',
        os: 'macos',
        overlay_ip: '100.65.72.19',
        online: false,
        supports_service_gateway: true,
      },
    ],
  }
}

function makeRoute(over: Partial<PublicIngressRoute> = {}): PublicIngressRoute {
  return {
    id: 'route-1',
    tenant_id: TENANT_ID,
    service_id: 'svc-1',
    service_name: 'siat63-jupyter',
    display_name: 'SIAT63 JupyterLab',
    slug: 'siat63-jupyter',
    public_url: 'https://www.itachi.fans/meshharbor/s/siat63-jupyter/',
    custom_domain: 'jupyter.itachi.fans',
    custom_domain_url: 'https://jupyter.itachi.fans/',
    target_agent_id: DEVICE_SIAT,
    target_node_id: 'node-siat63',
    target_device_name: 'siat63',
    target_device_display_name: 'SIAT63 GPU',
    target_device_online: true,
    target_summary: '127.0.0.1:8888',
    target: { kind: 'loopback', port: 8888 },
    vip_v4: '100.65.72.41',
    listen_port: 8888,
    edge_agent_id: EDGE_ID,
    edge_node_id: 'node-isvoro',
    edge_name: 'isvoro-hk',
    edge_display_name: 'Isvoro(HK)',
    edge_public_ip: '38.76.210.186',
    edge_online: true,
    upstream_scheme: 'http',
    strip_prefix: true,
    access_mode: 'password',
    has_password: true,
    ip_allowlist: ['203.0.113.0/24'],
    rate_limit_rpm: 600,
    enabled: true,
    expired: false,
    expires_at: null,
    requests_total: 42,
    bytes_in: 1024 * 100,
    bytes_out: 1024 * 1024 * 5,
    active_connections: 2,
    last_access_at: '2026-12-17T04:50:00Z',
    revision: 1,
    created_at: '2026-12-17T04:45:00Z',
    updated_at: '2026-12-17T04:50:00Z',
    ...over,
  }
}

let wrapper: VueWrapper | null = null
let activePinia: ReturnType<typeof createPinia> | null = null

function defer<T>() {
  let resolve!: (v: T) => void
  let reject!: (e: unknown) => void
  const promise = new Promise<T>((res, rej) => {
    resolve = res
    reject = rej
  })
  return { promise, resolve, reject }
}

function mockClipboard(writeText?: ReturnType<typeof vi.fn>) {
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: writeText ? { writeText } : undefined,
  })
}

async function mountView(initialPath = `/tenant/${TENANT_ID}/public-ingress`) {
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      {
        path: '/tenant/:tenantId/public-ingress',
        name: 'public-ingress',
        component: PublicIngressView,
      },
    ],
  })
  await router.push(initialPath)
  await router.isReady()

  activePinia = createPinia()
  setActivePinia(activePinia)

  const Host = {
    components: { VApp: components.VApp, PublicIngressView },
    template: '<VApp><PublicIngressView /></VApp>',
  }

  wrapper = mount(Host, {
    global: {
      plugins: [vuetify, i18n, router, activePinia],
    },
    attachTo: document.body,
  })
  await flushPromises()
  await flushPromises()
  return { wrapper, router, store: usePublicIngressStore(activePinia) }
}

beforeEach(async () => {
  activePinia = createPinia()
  setActivePinia(activePinia)
  vi.restoreAllMocks()
  mockClipboard(vi.fn().mockResolvedValue(undefined))
  hoisted.snackbarSuccess.mockClear()
  hoisted.snackbarError.mockClear()
  hoisted.auth = reactive({ isPlatformAdmin: true, isSuperAdminWorkspace: true })
  hoisted.tenant = reactive({ current: { id: TENANT_ID, name: 'Lab', slug: 'lab' } })
  await setLocale('en')
})

afterEach(() => {
  wrapper?.unmount()
  wrapper = null
  activePinia = null
  document.body.innerHTML = ''
})

describe('publicIngress pure helpers', () => {
  it('formats bytes, counts, slugs (2–48 chars + reserved rules), and strong passphrases cleanly', () => {
    expect(formatIngressBytes(0)).toBe('0 B')
    expect(formatIngressBytes(512)).toBe('512 B')
    expect(formatIngressBytes(1536)).toBe('1.50 KiB')
    expect(formatIngressBytes(5 * 1024 * 1024)).toBe('5.00 MiB')
    expect(formatIngressBytes(2.5 * 1024 * 1024 * 1024)).toBe('2.50 GiB')

    expect(formatIngressCount(42)).toBe('42')
    expect(formatIngressCount(12_500)).toBe('12.5K')
    expect(formatIngressCount(2_500_000)).toBe('2.50M')

    expect(sanitizeIngressSlug(' SIAT63_Jupyter!! ')).toBe('siat63-jupyter')
    expect(sanitizeIngressSlug(`${'a'.repeat(47)}-tail`).length).toBeLessThanOrEqual(
      INGRESS_SLUG_MAX_LEN,
    )
    expect(sanitizeIngressSlug(`${'a'.repeat(47)}-tail`)).not.toMatch(/-$/)

    // Exact backend 2–48 char & reserved-slug contract
    expect(validateIngressSlug('ab')).toBeNull()
    expect(validateIngressSlug('my--app')).toBeNull()
    expect(validateIngressSlug('a'.repeat(48))).toBeNull()
    expect(validateIngressSlug('')).toBe('empty')
    expect(validateIngressSlug('a')).toBe('length')
    expect(validateIngressSlug('a'.repeat(49))).toBe('length')
    expect(validateIngressSlug('-app')).toBe('format')
    expect(validateIngressSlug('app-')).toBe('format')
    expect(validateIngressSlug('MyApp')).toBe('format')
    for (const reserved of [
      'api',
      'ws',
      'admin',
      'well-known',
      'meshharbor',
      'health',
      // v7.21 multi-tenant global nearest-edge reserved labels (synced with crates/db/src/models/public_ingress.rs)
      'www',
      'mail',
      'ns1',
      'ns2',
      'cn',
      'hk',
      'sg',
      'jp',
      'us',
      'au',
      'eu',
      'edge',
      'relay',
      'status',
      'app',
      'berth',
      'vpn',
      'proxy',
      'cdn',
      'ingress',
      'platform',
      'portal',
      'dashboard',
      'console',
    ]) {
      expect(RESERVED_INGRESS_SLUGS).toContain(reserved)
      expect(validateIngressSlug(reserved)).toBe('reserved')
    }
    expect(RESERVED_INGRESS_SLUGS.length).toBe(45)

    // Optional dynamic regionSubdomains validation (backwards-compatible)
    expect(validateIngressSlug('fra')).toBeNull()
    expect(validateIngressSlug('fra', ['cn', 'FRA', 'syd'])).toBe('reserved')
    expect(validateIngressSlug('my-fra-app', ['cn', 'fra', 'syd'])).toBeNull()

    const pwd = generateStrongPassphrase()
    expect(pwd).toMatch(/^[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}-[A-Za-z0-9]{4}$/)
  })
})

describe('PublicIngressView', () => {
  it('renders 4 KPI tiles, 3-hop forwarding chain cards, zero raw checkboxes, and passes scope=all for platform admin', async () => {
    const listEdgesSpy = vi
      .spyOn(publicIngressApi, 'listEdges')
      .mockResolvedValue(makeEdgesResponse())
    const listRoutesSpy = vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [
        makeRoute(),
        makeRoute({
          id: 'route-2',
          display_name: 'Studio ComfyUI',
          slug: 'studio-comfyui',
          public_url: 'https://www.itachi.fans/meshharbor/s/studio-comfyui/',
          custom_domain: null,
          custom_domain_url: null,
          target_agent_id: DEVICE_MAC,
          target_device_name: 'mac-mini',
          target_device_display_name: 'Studio Mac',
          target_device_online: false,
          target_summary: '127.0.0.1:8188',
          access_mode: 'account',
          has_password: false,
          ip_allowlist: [],
          enabled: false,
          requests_total: 8,
          bytes_in: 1024,
          bytes_out: 2048,
          active_connections: 0,
        }),
      ],
    })

    await mountView()

    // Platform Admin queries with scope=all
    expect(listEdgesSpy).toHaveBeenCalledWith({ tenantId: TENANT_ID, scope: 'all' })
    expect(listRoutesSpy).toHaveBeenCalledWith({ tenantId: TENANT_ID, scope: 'all' })

    // Zero raw HTML checkboxes anywhere
    expect(document.body.querySelectorAll('input[type="checkbox"]').length).toBe(0)

    // 4-Card KPI Strip values
    expect(wrapper!.find('[data-testid="kpi-active"]').text()).toContain('1 / 2')
    expect(wrapper!.find('[data-testid="kpi-edges"]').text()).toContain('1 / 2')
    expect(wrapper!.find('[data-testid="kpi-edges"]').text()).toContain('Isvoro(HK)')
    expect(wrapper!.find('[data-testid="kpi-requests"]').text()).toContain('50')
    expect(wrapper!.find('[data-testid="kpi-traffic"]').text()).toContain('5.10 MiB')

    // 3-Hop Forwarding Chain & Badges
    const chain = wrapper!.find('[data-testid="ingress-chain-route-1"]').text()
    expect(chain).toContain('Public HTTPS')
    expect(chain).toContain('Isvoro(HK)')
    expect(chain).toContain('38.76.210.186')
    expect(chain).toContain('SIAT63 GPU')
    expect(chain).toContain('127.0.0.1:8888')

    expect(wrapper!.find('[data-testid="ingress-gate-badge-route-1"]').text()).toContain('Passphrase')
    expect(wrapper!.find('[data-testid="ingress-gate-badge-route-2"]').text()).toContain('Account Login')
    expect(wrapper!.find('[data-testid="ingress-custom-domain-route-1"]').text()).toContain(
      'https://jupyter.itachi.fans/',
    )
    expect(wrapper!.find('[data-testid="ingress-dns-helper-route-1"]').text()).toContain(
      '38.76.210.186',
    )

    // Filter chips work cleanly
    await wrapper!.find('[data-testid="ingress-filter-custom_domain"]').trigger('click')
    expect(wrapper!.find('[data-testid="ingress-route-card-route-1"]').exists()).toBe(true)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-2"]').exists()).toBe(false)

    await wrapper!.find('[data-testid="ingress-filter-paused"]').trigger('click')
    expect(wrapper!.find('[data-testid="ingress-route-card-route-1"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-2"]').exists()).toBe(true)

    // 1-click Copy feedback (only after clipboard write resolves)
    await wrapper!.find('[data-testid="ingress-filter-all"]').trigger('click')
    await wrapper!.find('[data-testid="ingress-copy-url-route-1"]').trigger('click')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-copy-url-route-1"]').text()).toContain('Copied')
  })

  it('toggles route enabled state via tactile iOS switch and deletes via confirmation dialog', async () => {
    const initial = makeRoute()
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [initial],
    })
    const updateSpy = vi
      .spyOn(publicIngressApi, 'updateRoute')
      .mockResolvedValue({ ...initial, enabled: false })
    const deleteSpy = vi.spyOn(publicIngressApi, 'deleteRoute').mockResolvedValue(undefined)

    await mountView()

    const toggle = wrapper!.find('[data-testid="ingress-toggle-route-1"]')
    expect(toggle.attributes('role')).toBe('switch')
    expect(toggle.attributes('aria-checked')).toBe('true')

    await toggle.trigger('click')
    await flushPromises()
    expect(updateSpy).toHaveBeenCalledWith('route-1', { enabled: false, expected_revision: 1 })
    expect(wrapper!.find('[data-testid="ingress-toggle-route-1"]').attributes('aria-checked')).toBe(
      'false',
    )

    // Delete flow
    await wrapper!.find('[data-testid="ingress-delete-route-1"]').trigger('click')
    await flushPromises()
    const confirmBtn = document.body.querySelector<HTMLElement>('[data-testid="ingress-delete-confirm"]')
    expect(confirmBtn).not.toBeNull()
    confirmBtn!.click()
    await flushPromises()
    expect(deleteSpy).toHaveBeenCalledWith('route-1')
    expect(wrapper!.find('[data-testid="ingress-empty-state"]').exists()).toBe(true)
  })

  it('shows empty state with quick-start buttons and opens drawer pre-selected from ?device=<id>&new=1', async () => {
    hoisted.auth.isPlatformAdmin = false
    hoisted.auth.isSuperAdminWorkspace = false
    const listRoutesSpy = vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [],
    })
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())

    const createdRoute = makeRoute({
      id: 'route-created',
      display_name: 'SIAT63 GPU Jupyter',
      slug: 'siat63-gpu-jupyter',
      public_url: 'https://www.itachi.fans/meshharbor/s/siat63-gpu-jupyter/',
      custom_domain: 'nb.itachi.fans',
      custom_domain_url: 'https://nb.itachi.fans/',
    })
    const createSpy = vi.spyOn(publicIngressApi, 'createRoute').mockResolvedValue(createdRoute)

    const { router } = await mountView(
      `/tenant/${TENANT_ID}/public-ingress?device=${DEVICE_SIAT}&new=1`,
    )

    // Non-admin queries with scope=tenant
    expect(listRoutesSpy).toHaveBeenCalledWith({ tenantId: TENANT_ID, scope: 'tenant' })
    // Query params cleared after auto-opening drawer
    expect(router.currentRoute.value.query.new).toBeUndefined()
    expect(router.currentRoute.value.query.device).toBeUndefined()

    // Live preview auto-populated from pre-selected device + default Jupyter preset
    const preview = wrapper!.find('[data-testid="ingress-url-preview"]').text()
    expect(preview).toContain('https://www.itachi.fans/meshharbor/s/siat63-gpu-jupyter/')

    // Enter custom domain -> shows live DNS instruction with edge public IP
    const domainInput = wrapper!.find('[data-testid="ingress-custom-domain-input"] input')
    await domainInput.setValue('nb.itachi.fans')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-dns-live-box"]').text()).toContain('38.76.210.186')

    // Zero raw HTML checkboxes inside drawer too
    expect(document.body.querySelectorAll('input[type="checkbox"]').length).toBe(0)

    // Submit drawer -> posts exact contract payload
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()

    expect(createSpy).toHaveBeenCalledTimes(1)
    const sent = createSpy.mock.calls[0][0]
    expect(sent.target_agent_id).toBe(DEVICE_SIAT)
    expect(sent.edge_agent_id).toBe(EDGE_ID)
    expect(sent.target).toEqual({ kind: 'loopback', port: 8888 })
    expect(sent.listen_port).toBe(8888)
    expect(sent.upstream_scheme).toBe('http')
    expect(sent.strip_prefix).toBe(true)
    expect(sent.access_mode).toBe('password')
    expect(sent.password).toBeTruthy()
    expect(sent.custom_domain).toBe('nb.itachi.fans')
    expect(wrapper!.find('[data-testid="ingress-route-card-route-created"]').exists()).toBe(true)
  })

  it('opens drawer pre-filled with ComfyUI :8188 from empty-state quick button and preserves password on edit when left blank', async () => {
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [],
    })

    await mountView()

    expect(wrapper!.find('[data-testid="ingress-empty-state"]').exists()).toBe(true)
    await wrapper!.find('[data-testid="ingress-quick-comfyui"]').trigger('click')
    await flushPromises()

    const portInput = wrapper!.find('[data-testid="ingress-port-input"] input').element as HTMLInputElement
    expect(portInput.value).toBe('8188')
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).toContain('comfyui')
  })

  it('edits an existing password-protected route without overwriting passphrase when password field is left empty', async () => {
    const existing = makeRoute()
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [existing],
    })
    const updateSpy = vi.spyOn(publicIngressApi, 'updateRoute').mockResolvedValue({
      ...existing,
      display_name: 'SIAT63 JupyterLab Pro',
    })

    await mountView()
    await wrapper!.find('[data-testid="ingress-edit-route-1"]').trigger('click')
    await flushPromises()

    // Password input starts empty and hints "Leave blank to keep existing passphrase"
    const pwdInput = wrapper!.find('[data-testid="ingress-password-input"] input').element as HTMLInputElement
    expect(pwdInput.value).toBe('')
    expect(wrapper!.find('[data-testid="ingress-password-input"]').text()).toContain(
      'Leave blank to keep the existing passphrase unchanged',
    )

    const nameInput = wrapper!.find('[data-testid="ingress-display-name-input"] input')
    await nameInput.setValue('SIAT63 JupyterLab Pro')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()

    expect(updateSpy).toHaveBeenCalledTimes(1)
    expect(updateSpy.mock.calls[0][0]).toBe('route-1')
    expect(updateSpy.mock.calls[0][1]).toEqual({
      expected_revision: 1,
      display_name: 'SIAT63 JupyterLab Pro',
    })
  })

  it('handles 409 stale-revision conflicts on toggle and edit by surfacing a friendly message and refreshing the list', async () => {
    const initial = makeRoute({ revision: 3, enabled: true })
    const remoteLatest = makeRoute({
      revision: 4,
      enabled: false,
      display_name: 'Remotely Updated Jupyter',
    })
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    const listRoutesSpy = vi
      .spyOn(publicIngressApi, 'listRoutes')
      .mockResolvedValueOnce({
        base_public_url: 'https://www.itachi.fans/meshharbor',
        routes: [initial],
      })
      .mockResolvedValueOnce({
        base_public_url: 'https://www.itachi.fans/meshharbor',
        routes: [remoteLatest],
      })
      .mockResolvedValueOnce({
        base_public_url: 'https://www.itachi.fans/meshharbor',
        routes: [{ ...remoteLatest, revision: 5, display_name: 'Even Newer Name' }],
      })

    const updateSpy = vi
      .spyOn(publicIngressApi, 'updateRoute')
      .mockRejectedValueOnce(new ApiError(409, { message: 'Route revision mismatch' }))
      .mockRejectedValueOnce(new ApiError(409, { message: 'Route revision mismatch' }))

    await mountView()

    // 1) Toggle hits 409 -> shows conflict alert + toast and refreshes to revision 4
    await wrapper!.find('[data-testid="ingress-toggle-route-1"]').trigger('click')
    await flushPromises()
    await flushPromises()

    expect(updateSpy).toHaveBeenNthCalledWith(1, 'route-1', {
      enabled: false,
      expected_revision: 3,
    })
    expect(listRoutesSpy).toHaveBeenCalledTimes(2)
    expect(wrapper!.find('[data-testid="ingress-error-alert"]').text()).toContain(
      'modified elsewhere',
    )
    expect(hoisted.snackbarError).toHaveBeenCalledWith(expect.stringContaining('modified elsewhere'))
    expect(wrapper!.find('[data-testid="ingress-route-card-route-1"]').text()).toContain(
      'Remotely Updated Jupyter',
    )

    // 2) Edit hits 409 -> sends revision 4, refreshes to revision 5, surfaces friendly conflict message
    await wrapper!.find('[data-testid="ingress-edit-route-1"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-display-name-input"] input').setValue('My Edit')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    await flushPromises()

    expect(updateSpy).toHaveBeenNthCalledWith(2, 'route-1', {
      expected_revision: 4,
      display_name: 'My Edit',
    })
    expect(listRoutesSpy).toHaveBeenCalledTimes(3)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-1"]').text()).toContain(
      'Even Newer Name',
    )
  })

  it('preserves custom listen_port, rate_limit_rpm=0 (unlimited), and PATCHes only changed fields on edit', async () => {
    const customRoute = makeRoute({
      revision: 7,
      target: { kind: 'loopback', port: 8888 },
      listen_port: 443,
      rate_limit_rpm: 0,
    })
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [customRoute],
    })
    const updateSpy = vi
      .spyOn(publicIngressApi, 'updateRoute')
      .mockResolvedValueOnce({ ...customRoute, revision: 8, display_name: 'Renamed Custom Port' })
      .mockResolvedValueOnce({
        ...customRoute,
        revision: 9,
        display_name: 'Renamed Custom Port',
        target: { kind: 'loopback', port: 9000 },
      })

    await mountView()
    await wrapper!.find('[data-testid="ingress-edit-route-1"]').trigger('click')
    await flushPromises()

    // rate_limit_rpm=0 and listen_port=443 are preserved in form controls
    const rpmInput = wrapper!.find('[data-testid="ingress-rate-limit-input"] input')
      .element as HTMLInputElement
    expect(rpmInput.value).toBe('0')
    const listenPortInput = wrapper!.find('[data-testid="ingress-listen-port-input"] input')
      .element as HTMLInputElement
    expect(listenPortInput.value).toBe('443')

    // 1) Rename only -> PATCH contains ONLY expected_revision + display_name (no listen_port / target / rate_limit_rpm)
    await wrapper!
      .find('[data-testid="ingress-display-name-input"] input')
      .setValue('Renamed Custom Port')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()

    expect(updateSpy).toHaveBeenNthCalledWith(1, 'route-1', {
      expected_revision: 7,
      display_name: 'Renamed Custom Port',
    })

    // 2) Re-open edit and change target backend port from 8888 -> 9000:
    // custom listen_port (443) must NOT be overwritten with 9000!
    await wrapper!.find('[data-testid="ingress-edit-route-1"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-port-input"] input').setValue('9000')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()

    expect(updateSpy).toHaveBeenNthCalledWith(2, 'route-1', {
      expected_revision: 8,
      target: { kind: 'loopback', port: 9000 },
    })
  })

  it('clears state immediately on organization switch, resets drawer, discards stale responses, and blocks premature mutations', async () => {
    hoisted.auth.isPlatformAdmin = false
    hoisted.auth.isSuperAdminWorkspace = false
    const TENANT_B = 'tenant-second-02'
    const DEVICE_B = 'agent-org-b'
    const edgesA: PublicIngressEdgesResponse = {
      base_public_url: 'https://www.itachi.fans/meshharbor',
      default_edge_agent_id: EDGE_ID,
      edges: makeEdgesResponse().edges,
      devices: [
        {
          agent_id: DEVICE_SIAT,
          node_id: 'node-siat63',
          tenant_id: TENANT_ID,
          name: 'siat63',
          display_name: 'Org A Node',
          os: 'linux',
          overlay_ip: '100.65.72.13',
          online: true,
          supports_service_gateway: true,
        },
      ],
    }
    const edgesB: PublicIngressEdgesResponse = {
      base_public_url: 'https://www.itachi.fans/meshharbor',
      default_edge_agent_id: EDGE_ID,
      edges: makeEdgesResponse().edges,
      devices: [
        {
          agent_id: DEVICE_B,
          node_id: 'node-org-b',
          tenant_id: TENANT_B,
          name: 'org-b-box',
          display_name: 'Org B Node',
          os: 'linux',
          overlay_ip: '100.65.72.88',
          online: true,
          supports_service_gateway: true,
        },
      ],
    }
    const routeA = makeRoute({ id: 'route-a', tenant_id: TENANT_ID, display_name: 'Org A Service' })
    const routeB = makeRoute({
      id: 'route-b',
      tenant_id: TENANT_B,
      display_name: 'Org B Service',
      target_agent_id: DEVICE_B,
    })

    const deferredEdgesB = defer<PublicIngressEdgesResponse>()
    const deferredRoutesB = defer<{ base_public_url: string; routes: PublicIngressRoute[] }>()

    vi.spyOn(publicIngressApi, 'listEdges')
      .mockResolvedValueOnce(edgesA)
      .mockReturnValueOnce(deferredEdgesB.promise)
    vi.spyOn(publicIngressApi, 'listRoutes')
      .mockResolvedValueOnce({
        base_public_url: 'https://www.itachi.fans/meshharbor',
        routes: [routeA],
      })
      .mockReturnValueOnce(deferredRoutesB.promise)

    const deferredCreateA = defer<PublicIngressRoute>()
    vi.spyOn(publicIngressApi, 'createRoute').mockReturnValueOnce(deferredCreateA.promise)

    const { router, store } = await mountView(`/tenant/${TENANT_ID}/public-ingress`)
    expect(store.scopeReady).toBe(true)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-a"]').exists()).toBe(true)

    // Start an in-flight create in Org A and open the drawer
    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()
    const inFlightCreateA = store.createRoute({
      tenant_id: TENANT_ID,
      target_agent_id: DEVICE_SIAT,
      display_name: 'Late Org A Route',
      slug: 'late-org-a',
      target: { kind: 'loopback', port: 3000 },
      listen_port: 3000,
      upstream_scheme: 'http',
      strip_prefix: true,
      access_mode: 'public',
    })

    // Switch organization to Org B while Org B is still loading
    hoisted.tenant.current = { id: TENANT_B, name: 'Org B', slug: 'org-b' }
    await router.push(`/tenant/${TENANT_B}/public-ingress`)
    await flushPromises()

    // Previous org's state is cleared immediately and mutations are blocked until Org B loads
    expect(store.activeScopeKey).toBe(`${TENANT_B}:tenant`)
    expect(store.loadedScopeKey).toBeNull()
    expect(store.scopeReady).toBe(false)
    expect(store.routes).toEqual([])
    expect(store.devices).toEqual([])
    expect(wrapper!.find('[data-testid="ingress-route-card-route-a"]').exists()).toBe(false)
    expect(
      wrapper!.find('[data-testid="ingress-create-btn"]').attributes('disabled'),
    ).toBeDefined()
    await expect(store.deleteRoute('route-a')).rejects.toThrow()

    // Late-arriving create from Org A must NOT leak into Org B's route list
    deferredCreateA.resolve(makeRoute({ id: 'route-late-a', tenant_id: TENANT_ID }))
    await inFlightCreateA
    await flushPromises()
    expect(store.routes).toEqual([])

    // Resolve Org B fetch -> Org B loads cleanly and create drawer defaults to Org B's device
    deferredEdgesB.resolve(edgesB)
    deferredRoutesB.resolve({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [routeB],
    })
    await flushPromises()
    await flushPromises()

    expect(store.scopeReady).toBe(true)
    expect(store.loadedScopeKey).toBe(`${TENANT_B}:tenant`)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-b"]').exists()).toBe(true)

    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).toContain('org-b-node')
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).not.toContain('org-a')
  })

  it('enforces 2–48 char & reserved slug rules and previews exact submitted slug without collapsing double hyphens', async () => {
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [],
    })
    const createSpy = vi
      .spyOn(publicIngressApi, 'createRoute')
      .mockResolvedValue(makeRoute({ id: 'route-dh', slug: 'my--app' }))

    await mountView()
    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()

    const slugInput = wrapper!.find('[data-testid="ingress-slug-input"] input')

    // 1) Reserved slug rejected
    await slugInput.setValue('admin')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(createSpy).not.toHaveBeenCalled()
    expect(wrapper!.find('[data-testid="ingress-validation-alert"]').text()).toContain('reserved')

    // 2) 49-char slug rejected (backend max is 48)
    await slugInput.setValue('a'.repeat(49))
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(createSpy).not.toHaveBeenCalled()
    expect(wrapper!.find('[data-testid="ingress-validation-alert"]').text()).toContain('2–48')

    // 3) Double-hyphen slug previews verbatim and submits verbatim
    await slugInput.setValue('my--app')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).toContain(
      'https://www.itachi.fans/meshharbor/s/my--app/',
    )
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(createSpy).toHaveBeenCalledTimes(1)
    expect(createSpy.mock.calls[0][0].slug).toBe('my--app')
  })

  it('marks copy button as Copied ONLY after clipboard write resolves, and shows error on clipboard failure', async () => {
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [makeRoute()],
    })

    // 1) Deferred clipboard write: must NOT show Copied until Promise resolves
    const pendingCopy = defer<void>()
    const writeTextSpy = vi.fn().mockReturnValueOnce(pendingCopy.promise)
    mockClipboard(writeTextSpy)

    await mountView()
    const copyBtn = wrapper!.find('[data-testid="ingress-copy-url-route-1"]')
    await copyBtn.trigger('click')
    expect(copyBtn.text()).not.toContain('Copied')

    pendingCopy.resolve(undefined)
    await flushPromises()
    expect(copyBtn.text()).toContain('Copied')

    // 2) Rejected clipboard write (with no execCommand fallback): must NOT show Copied and must show error
    const execCmdOrig = document.execCommand
    ;(document as unknown as { execCommand?: unknown }).execCommand = undefined
    try {
      mockClipboard(vi.fn().mockRejectedValue(new Error('Clipboard denied')))
      await wrapper!.find('[data-testid="ingress-copy-url-route-1"]').trigger('click')
      await flushPromises()
      expect(wrapper!.find('[data-testid="ingress-copy-url-route-1"]').text()).not.toContain(
        'Copied',
      )
      expect(hoisted.snackbarError).toHaveBeenCalledWith(
        expect.stringContaining('Could not copy to clipboard'),
      )
    } finally {
      ;(document as unknown as { execCommand?: unknown }).execCommand = execCmdOrig
    }
  })

  it('uses explicit "Keep current expiry" pill when editing an expiring route and only mutates expiry when changed', async () => {
    const expiring = makeRoute({
      revision: 2,
      expires_at: '2026-12-24T04:45:00Z',
    })
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [expiring],
    })
    const updateSpy = vi
      .spyOn(publicIngressApi, 'updateRoute')
      .mockResolvedValueOnce({ ...expiring, revision: 3, display_name: 'Still Expiring' })
      .mockResolvedValueOnce({ ...expiring, revision: 4, expires_at: null })

    await mountView()
    await wrapper!.find('[data-testid="ingress-edit-route-1"]').trigger('click')
    await flushPromises()

    // "Keep current expiry" pill is active; "7 days" is NOT falsely pressed!
    const keepPill = wrapper!.find('[data-testid="ingress-expiry-keep"]')
    expect(keepPill.exists()).toBe(true)
    expect(keepPill.attributes('aria-pressed')).toBe('true')
    expect(keepPill.text()).toContain('Keep current expiry')
    expect(wrapper!.find('[data-testid="ingress-expiry-7d"]').attributes('aria-pressed')).toBe(
      'false',
    )

    // Saving a rename with 'keep' selected sends neither clear_expiry nor expires_in_secs
    await wrapper!.find('[data-testid="ingress-display-name-input"] input').setValue('Still Expiring')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(updateSpy).toHaveBeenNthCalledWith(1, 'route-1', {
      expected_revision: 2,
      display_name: 'Still Expiring',
    })

    // Explicitly switching to Permanent sends clear_expiry: true
    await wrapper!.find('[data-testid="ingress-edit-route-1"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-expiry-permanent"]').trigger('click')
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(updateSpy).toHaveBeenNthCalledWith(2, 'route-1', {
      expected_revision: 3,
      clear_expiry: true,
    })
  })

  it('renders localized zh-CN labels cleanly (公网服务 / 口令门禁 / 新建公网暴露)', async () => {
    await setLocale('zh-CN')
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [makeRoute()],
    })

    await mountView()
    expect(wrapper!.text()).toContain('公网服务')
    expect(wrapper!.text()).toContain('新建公网暴露')
    expect(wrapper!.find('[data-testid="ingress-gate-badge-route-1"]').text()).toContain('口令门禁')
  })

  it('does NOT count enabled routes with offline target or offline edge as running', async () => {
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [
        makeRoute({ id: 'route-live', enabled: true, target_device_online: true, edge_online: true }),
        makeRoute({
          id: 'route-target-off',
          slug: 'target-off',
          enabled: true,
          target_device_online: false,
          edge_online: true,
        }),
        makeRoute({
          id: 'route-edge-off',
          slug: 'edge-off',
          enabled: true,
          target_device_online: true,
          edge_online: false,
        }),
      ],
    })

    await mountView()

    // Only 1 of 3 is truly running (enabled && !expired && target_device_online && edge_online)
    expect(wrapper!.find('[data-testid="kpi-active"]').text()).toContain('1 / 3')
    expect(wrapper!.find('[data-testid="ingress-filter-active"]').text()).toContain('1')
    expect(wrapper!.find('[data-testid="ingress-filter-paused"]').text()).toContain('2')

    await wrapper!.find('[data-testid="ingress-filter-active"]').trigger('click')
    expect(wrapper!.find('[data-testid="ingress-route-card-route-live"]').exists()).toBe(true)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-target-off"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-edge-off"]').exists()).toBe(false)

    await wrapper!.find('[data-testid="ingress-filter-paused"]').trigger('click')
    expect(wrapper!.find('[data-testid="ingress-route-card-route-live"]').exists()).toBe(false)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-target-off"]').exists()).toBe(true)
    expect(wrapper!.find('[data-testid="ingress-route-card-route-edge-off"]').exists()).toBe(true)
  })

  it('previews isolated subdomain URL with base_domain & public_port (omitting :443) and prioritizes custom_domain', async () => {
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue({
      ...makeEdgesResponse(),
      base_domain: 's.itachi.fans',
      public_port: 2083,
      region_subdomains: ['cn', 'hk', 'sg', 'jp', 'us', 'au', 'eu'],
    })
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [],
    })

    const { store } = await mountView()
    expect(store.baseDomain).toBe('s.itachi.fans')
    expect(store.publicPort).toBe(2083)
    expect(store.regionSubdomains).toEqual(['cn', 'hk', 'sg', 'jp', 'us', 'au', 'eu'])

    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()

    await wrapper!.find('[data-testid="ingress-slug-input"] input').setValue('demo')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).toContain(
      'https://demo.s.itachi.fans:2083/',
    )

    // Custom domain takes precedence over base_domain preview
    await wrapper!.find('[data-testid="ingress-custom-domain-input"] input').setValue('demo.example.com')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).toContain(
      'https://demo.example.com/',
    )

    // Clearing custom_domain with public_port=443 omits :443
    await wrapper!.find('[data-testid="ingress-custom-domain-input"] input').setValue('')
    store.publicPort = 443
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).toContain(
      'https://demo.s.itachi.fans/',
    )
    expect(wrapper!.find('[data-testid="ingress-url-preview"]').text()).not.toContain(':443')
  })

  it('renders localized platform global forwarding label without leaking overlay/public IP in both en and zh-CN', async () => {
    const platformEdges: PublicIngressEdgesResponse = {
      ...makeEdgesResponse(),
      base_domain: 's.itachi.fans',
      public_port: 2083,
      default_edge_agent_id: 'platform',
      edges: [
        {
          agent_id: 'platform',
          name: 'platform',
          display_name: null,
          online: true,
          overlay_ip: '100.65.99.99',
          public_ip: '198.51.100.77',
          is_default: true,
          is_platform_pool: true,
          edge_count: 7,
        },
      ],
    }
    const platformRoute = makeRoute({
      id: 'route-platform',
      slug: 'demo',
      public_url: 'https://demo.s.itachi.fans:2083/',
      custom_domain: null,
      custom_domain_url: null,
      edge_agent_id: 'platform',
      edge_name: 'internal-admin-edge',
      edge_display_name: 'Internal Admin Edge',
      edge_public_ip: '198.51.100.77',
      edge_online: true,
      is_platform_pool: true,
    })

    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(platformEdges)
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [platformRoute],
    })
    const createSpy = vi.spyOn(publicIngressApi, 'createRoute').mockResolvedValue(platformRoute)

    await mountView()

    // KPI default edge shows localized global forwarding label with node count, no admin/overlay IP
    const kpiEdges = wrapper!.find('[data-testid="kpi-edges"]').text()
    expect(kpiEdges).toContain('Platform Global Forwarding (7 nodes online)')
    expect(kpiEdges).not.toContain('100.65.99.99')
    expect(kpiEdges).not.toContain('198.51.100.77')

    // Route card chain shows localized platform forwarding badge instead of raw internal hostname/IP
    const edgeBadge = wrapper!.find('[data-testid="ingress-edge-badge-route-platform"]').text()
    expect(edgeBadge).toContain('Platform Global Forwarding')
    expect(edgeBadge).not.toContain('internal-admin-edge')
    expect(edgeBadge).not.toContain('Internal Admin Edge')
    expect(edgeBadge).not.toContain('198.51.100.77')

    // Create drawer edge selector shows localized platform label without leaking overlay/public IP
    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()
    const edgeSelectText = wrapper!.find('[data-testid="ingress-edge-select"]').text()
    expect(edgeSelectText).toContain('Platform Global Forwarding (7 nodes online)')
    expect(edgeSelectText).not.toContain('100.65.99.99')
    expect(edgeSelectText).not.toContain('198.51.100.77')

    // Submits edge_agent_id = "platform"
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(createSpy).toHaveBeenCalledTimes(1)
    expect(createSpy.mock.calls[0][0].edge_agent_id).toBe('platform')

    // zh-CN localization check
    await setLocale('zh-CN')
    await flushPromises()
    expect(wrapper!.find('[data-testid="kpi-edges"]').text()).toContain(
      '平台全球就近转发（7 节点在线）',
    )
    expect(wrapper!.find('[data-testid="ingress-edge-badge-route-platform"]').text()).toContain(
      '平台全球就近转发',
    )
  })

  it('renders regional nearest-edge pills and copies the regional URL on click', async () => {
    const writeTextSpy = vi.fn().mockResolvedValue(undefined)
    mockClipboard(writeTextSpy)

    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue({
      ...makeEdgesResponse(),
      base_domain: 's.itachi.fans',
      public_port: 2083,
      region_subdomains: ['cn', 'hk', 'sg'],
    })
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [
        makeRoute({
          id: 'route-reg',
          slug: 'demo',
          public_url: 'https://demo.s.itachi.fans:2083/',
          is_platform_pool: true,
          edge_agent_id: 'platform',
          regional_urls: [
            { region: 'cn', url: 'https://demo.cn.s.itachi.fans:2083/' },
            { region: 'hk', url: 'https://demo.hk.s.itachi.fans:2083/' },
            { region: 'sg', url: 'https://demo.sg.s.itachi.fans:2083/' },
          ],
        }),
      ],
    })

    await mountView()

    const regionalRow = wrapper!.find('[data-testid="ingress-regional-urls-route-reg"]')
    expect(regionalRow.exists()).toBe(true)

    const cnPill = wrapper!.find('[data-testid="ingress-region-pill-route-reg-cn"]')
    const hkPill = wrapper!.find('[data-testid="ingress-region-pill-route-reg-hk"]')
    const sgPill = wrapper!.find('[data-testid="ingress-region-pill-route-reg-sg"]')
    expect(cnPill.text()).toBe('CN')
    expect(cnPill.attributes('title')).toBe('https://demo.cn.s.itachi.fans:2083/')
    expect(hkPill.text()).toBe('HK')
    expect(hkPill.attributes('title')).toBe('https://demo.hk.s.itachi.fans:2083/')
    expect(sgPill.text()).toBe('SG')

    await cnPill.trigger('click')
    await flushPromises()
    expect(writeTextSpy).toHaveBeenCalledWith('https://demo.cn.s.itachi.fans:2083/')
    expect(cnPill.classes()).toContain('ingress-region-pill--done')
    expect(wrapper!.find('[data-testid="ingress-region-copied-route-reg"]').text()).toContain(
      'Copied CN',
    )
  })

  it('keeps :443 personal sessions strictly tenant-scoped even when user isPlatformAdmin is true', async () => {
    hoisted.auth.isPlatformAdmin = true
    hoisted.auth.isSuperAdminWorkspace = false
    const listRoutesSpy = vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [],
    })
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())

    await mountView(`/tenant/${TENANT_ID}/public-ingress`)
    expect(listRoutesSpy).toHaveBeenCalledWith({ tenantId: TENANT_ID, scope: 'tenant' })
  })

  it('supports Account-mode designated external allowed_accounts on create, edit hydration, and removal while omitting for non-account modes', async () => {
    const existing = makeRoute({
      id: 'route-acct',
      access_mode: 'account',
      has_password: false,
      allowed_user_ids: ['u-alice', 'u-bob'],
      allowed_accounts: [
        { user_id: 'u-alice', username: 'alice', email_hint: 'a***@example.com' },
        { user_id: 'u-bob', username: 'bob', email_hint: 'b***@example.com' },
      ],
    })
    vi.spyOn(publicIngressApi, 'listEdges').mockResolvedValue(makeEdgesResponse())
    vi.spyOn(publicIngressApi, 'listRoutes').mockResolvedValue({
      base_public_url: 'https://www.itachi.fans/meshharbor',
      routes: [existing],
    })
    const createSpy = vi.spyOn(publicIngressApi, 'createRoute').mockResolvedValue(
      makeRoute({ id: 'route-created', access_mode: 'account', has_password: false }),
    )
    const updateSpy = vi.spyOn(publicIngressApi, 'updateRoute').mockResolvedValue({
      ...existing,
      revision: 2,
      allowed_user_ids: ['u-bob'],
      allowed_accounts: [{ user_id: 'u-bob', username: 'bob', email_hint: 'b***@example.com' }],
    })

    await mountView()

    // Route card shows +2 accounts badge
    expect(wrapper!.find('[data-testid="ingress-allowed-accounts-badge-route-acct"]').text()).toContain('+2')

    // 1. Create flow: Account mode submits allowed_accounts; switching to public hides & omits it
    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-allowed-accounts-box"]').exists()).toBe(false)

    await wrapper!.find('[data-testid="ingress-access-account"]').trigger('click')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-allowed-accounts-box"]').exists()).toBe(true)

    const acctInput = wrapper!.find('[data-testid="ingress-allowed-account-input"] input')
    await acctInput.setValue('alice, carol@example.com')
    await wrapper!.find('[data-testid="ingress-allowed-account-add"]').trigger('click')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-allowed-account-chip-0"]').text()).toContain('alice')
    expect(wrapper!.find('[data-testid="ingress-allowed-account-chip-1"]').text()).toContain(
      'carol@example.com',
    )

    // Switch briefly to public -> hides box and does NOT send allowed_accounts if submitted,
    // then switch back to account and verify create payload contains allowed_accounts
    await wrapper!.find('[data-testid="ingress-access-public"]').trigger('click')
    await flushPromises()
    expect(wrapper!.find('[data-testid="ingress-allowed-accounts-box"]').exists()).toBe(false)

    await wrapper!.find('[data-testid="ingress-access-account"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()

    expect(createSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        access_mode: 'account',
        allowed_accounts: ['alice', 'carol@example.com'],
      }),
    )

    // 2. Create in public mode omits allowed_accounts completely
    createSpy.mockClear()
    await wrapper!.find('[data-testid="ingress-create-btn"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-access-account"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-allowed-account-input"] input').setValue('alice')
    await wrapper!.find('[data-testid="ingress-allowed-account-add"]').trigger('click')
    await wrapper!.find('[data-testid="ingress-access-public"]').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()
    expect(createSpy).toHaveBeenCalledTimes(1)
    expect('allowed_accounts' in createSpy.mock.calls[0][0]).toBe(false)

    // 3. Edit flow: hydrates username + email_hint chips and submits updated array on removal
    await wrapper!.find('[data-testid="ingress-edit-route-acct"]').trigger('click')
    await flushPromises()
    const chip0 = wrapper!.find('[data-testid="ingress-allowed-account-chip-0"]')
    expect(chip0.text()).toContain('alice')
    expect(chip0.text()).toContain('a***@example.com')

    await chip0.find('.v-chip__close').trigger('click')
    await flushPromises()
    await wrapper!.find('[data-testid="ingress-drawer-submit"]').trigger('click')
    await flushPromises()

    expect(updateSpy).toHaveBeenCalledWith(
      'route-acct',
      expect.objectContaining({
        expected_revision: 1,
        allowed_accounts: ['bob'],
      }),
    )
  })
})
