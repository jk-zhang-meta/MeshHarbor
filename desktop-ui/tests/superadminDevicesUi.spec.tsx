// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ToastProvider } from '@/design-system'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { RouterProvider } from '@/app/RouterContext'
import { AppShell } from '@/app/AppShell'
import { CommandPalette } from '@/app/CommandPalette'
import { Sidebar } from '@/app/Sidebar'
import { DevicesPage } from '@/features/devices/DevicesPage'
import {
  buildGlobeTopology,
  createPeerLookup,
  DeviceInspectorDrawer,
} from '@/features/devices/DeviceInspectorDrawer'
import { OverviewPage } from '@/features/overview/OverviewPage'
import { QuickDropPage } from '@/features/quickdrop/QuickDropPage'
import { SuperadminPage } from '@/features/superadmin/SuperadminPage'
import { TerminalPage } from '@/features/terminal/TerminalPage'
import { NewSessionDialog } from '@/features/terminal/TerminalModals'
import {
  bumpAccountEpoch,
  desktopApi,
  type DesktopDeviceItem,
  type DesktopDevicesPage,
} from '@/platform'
import { mockDesktopApi } from '@/platform/mockAdapter'

const OWN_TENANT_ID = '6af73601241993a1ecbaa1f9'
const FOREIGN_TENANT_A = '6b2124830000000000000001'
const FOREIGN_TENANT_B = '6b2124830000000000000002'
const GUEST_TENANT_ID = '6b21248300000000000000f1'

const SELF_ID = '6af7703852bb8c8c18ba45af'
const OWN_PEER_ID = '6af7725652bb8c8c18ba462e'
const CROSS_MAC_ID = '6b2127850c89c89734166727'
const CROSS_WIN_ID = '6b2127850c89c89734166728'
const GUEST_KIOSK_ID = '6b2127850c89c89734166901'

const SAMPLE_DEVICES: DesktopDeviceItem[] = [
  {
    id: SELF_ID,
    name: 'Algorithm',
    display_name: 'Algorithm',
    os: 'Windows 11 Pro 24H2',
    version: '9.6.0',
    agent_version: '9.6.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    reachable: true,
    is_self: true,
    overlay_ip: '100.64.0.11',
    overlay_node_id: 'node-algorithm',
    magic_dns_name: 'algorithm.mesh.internal',
    city: 'Shenzhen',
    country_code: 'CN',
    country: 'China',
    tenant_id: OWN_TENANT_ID,
    is_management_device: true,
    device_tier: 'management',
    is_guest: false,
    is_cross_tenant: false,
  },
  {
    id: OWN_PEER_ID,
    name: 'MacBook-Pro.local',
    display_name: 'MacBook Pro M4',
    os: 'macOS 15.4 (darwin arm64)',
    version: '9.6.0',
    agent_version: '9.6.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    reachable: true,
    is_self: false,
    overlay_ip: '100.64.0.10',
    overlay_node_id: 'node-macbook',
    magic_dns_name: 'macbook.mesh.internal',
    city: 'Shenzhen',
    country_code: 'CN',
    country: 'China',
    tenant_id: OWN_TENANT_ID,
    device_tier: 'invited',
    is_guest: false,
    is_cross_tenant: false,
  },
  {
    id: CROSS_MAC_ID,
    name: 'Chentaos-Mac-mini.local',
    display_name: 'Chentao Mac mini',
    os: 'macOS 15.4 (darwin arm64)',
    version: '9.5.0',
    agent_version: '9.5.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    reachable: false,
    is_self: false,
    overlay_ip: null,
    overlay_node_id: null,
    magic_dns_name: null,
    city: 'Guangzhou',
    country_code: 'CN',
    country: 'China',
    is_guest: false,
    is_cross_tenant: true,
    tenant_id: FOREIGN_TENANT_A,
    tenant_name: 'Chentao Lab',
    owner_username: 'chentaocao',
    owner_display_name: 'Chentao Cao',
  },
  {
    id: CROSS_WIN_ID,
    name: 'Elena-Studio-PC',
    display_name: 'Elena Studio PC',
    os: 'Windows 11 Pro 24H2',
    version: '9.6.0',
    agent_version: '9.6.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    reachable: false,
    is_self: false,
    overlay_ip: null,
    overlay_node_id: null,
    magic_dns_name: null,
    city: 'Shanghai',
    country_code: 'CN',
    country: 'China',
    is_guest: false,
    is_cross_tenant: true,
    tenant_id: FOREIGN_TENANT_B,
    tenant_name: 'Design Studio',
    owner_username: 'elena',
    owner_display_name: 'Elena Lin',
  },
  {
    id: GUEST_KIOSK_ID,
    name: 'kiosk-lobby-win11',
    display_name: 'Kiosk Lobby Win11',
    os: 'Windows 11 Enterprise 24H2',
    version: '9.6.0',
    agent_version: '9.6.0',
    status: 'online',
    presence: 'online',
    is_online: true,
    reachable: false,
    is_self: false,
    overlay_ip: null,
    overlay_node_id: null,
    magic_dns_name: null,
    city: 'Shenzhen',
    country_code: 'CN',
    country: 'China',
    is_guest: true,
    is_cross_tenant: true,
    tenant_id: GUEST_TENANT_ID,
    tenant_name: null,
    owner_username: null,
    owner_display_name: null,
  },
]

const OWN_DEVICES = SAMPLE_DEVICES.filter((d) => !d.is_cross_tenant && !d.is_guest)

function renderWithAppProviders(ui: React.ReactElement, locale: 'zh-CN' | 'en' = 'zh-CN') {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return {
    qc,
    ...render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <I18nProvider initialLocale={locale}>
            <ToastProvider>
              <RouterProvider>{ui}</RouterProvider>
            </ToastProvider>
          </I18nProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    ),
  }
}

function makeDevicesPage(
  items: DesktopDeviceItem[] = OWN_DEVICES,
  superadminDevice = true,
): DesktopDevicesPage {
  return {
    org: 'primary',
    items,
    total: items.length,
    page: 1,
    per_page: 100,
    total_pages: 1,
    overlay: 'ok',
    acl_mode: 'off',
    superadmin_device: superadminDevice,
  }
}

describe('Delta Track D3: Default Own Views + Dedicated Superadmin Page', () => {
  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
    delete (window as unknown as { __TAURI__?: unknown }).__TAURI__
    window.history.replaceState(null, '', '#/')
  })

  it('normalizes additive tier/guest fields, blanks overlay fields on foreign & guest rows, and passes camelCase tenantId to cmd_open_remote', async () => {
    const invoke = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_devices') {
        return {
          org: 'primary',
          superadmin_device: true,
          total: 3,
          page: 1,
          per_page: 100,
          total_pages: 1,
          items: [
            {
              id: SELF_ID,
              name: 'Algorithm',
              display_name: 'Algorithm',
              os: 'windows',
              presence: 'online',
              is_online: true,
              is_self: true,
              is_management_device: true,
              device_tier: 'management',
              overlay_ip: '100.64.0.11',
              tenant_id: OWN_TENANT_ID,
            },
            {
              id: CROSS_MAC_ID,
              name: 'Chentaos-Mac-mini.local',
              display_name: 'Chentao Mac mini',
              os: 'macos',
              version: '9.5.0',
              presence: 'online',
              is_online: true,
              reachable: true,
              overlay_ip: '100.64.99.9',
              overlay_node_id: 'foreign-node',
              magic_dns_name: 'foreign.mesh.internal',
              is_cross_tenant: true,
              tenant_id: FOREIGN_TENANT_A,
              tenant_name: 'Chentao Lab',
              owner_username: 'chentaocao',
              owner_display_name: 'Chentao Cao',
            },
            {
              id: GUEST_KIOSK_ID,
              name: 'kiosk-lobby-win11',
              display_name: 'Kiosk Lobby Win11',
              os: 'windows',
              presence: 'online',
              is_online: true,
              reachable: true,
              overlay_ip: '100.64.77.7',
              overlay_node_id: 'guest-node',
              magic_dns_name: 'guest.mesh.internal',
              is_guest: true,
              is_cross_tenant: false,
              tenant_id: GUEST_TENANT_ID,
            },
          ],
        }
      }
      if (cmd === 'cmd_open_remote') {
        return { surface: 'browser' }
      }
      return {}
    })

    ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = {
      core: { invoke },
    }

    const page = await desktopApi.daemon.getDevicesPage(1, 100, 'all')
    expect(invoke).toHaveBeenCalledWith('cmd_devices', {
      page: 1,
      perPage: 100,
      scope: 'all',
    })
    expect(page.superadmin_device).toBe(true)
    expect(page.items).toHaveLength(3)

    const selfRow = page.items[0]!
    expect(selfRow.is_management_device).toBe(true)
    expect(selfRow.device_tier).toBe('management')
    expect(selfRow.overlay_ip).toBe('100.64.0.11')

    const crossRow = page.items[1]!
    expect(crossRow.is_cross_tenant).toBe(true)
    expect(crossRow.overlay_ip).toBeNull()
    expect(crossRow.overlay_node_id).toBeNull()
    expect(crossRow.magic_dns_name).toBeNull()
    expect(crossRow.reachable).toBe(false)

    const guestRow = page.items[2]!
    expect(guestRow.is_guest).toBe(true)
    expect(guestRow.overlay_ip).toBeNull()
    expect(guestRow.overlay_node_id).toBeNull()
    expect(guestRow.magic_dns_name).toBeNull()
    expect(guestRow.reachable).toBe(false)

    await desktopApi.daemon.openRemote(CROSS_MAC_ID, undefined, FOREIGN_TENANT_A)
    expect(invoke).toHaveBeenCalledWith('cmd_open_remote', {
      agentId: CROSS_MAC_ID,
      org: null,
      tenantId: FOREIGN_TENANT_A,
    })
  })

  it('preserves valid empty paginated device responses without falling back to unpaginated peers', async () => {
    const invoke = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_devices') {
        return {
          org: 'primary',
          items: [],
          total: 1,
          page: 2,
          per_page: 100,
          total_pages: 1,
          overlay: 'ok',
          superadmin_device: false,
        }
      }
      if (cmd === 'cmd_owned_account_devices') {
        return [{ id: OWN_PEER_ID, name: 'should-not-appear' }]
      }
      return {}
    })
    ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = { core: { invoke } }

    const page2 = await desktopApi.daemon.getDevicesPage(2, 100, 'own')
    expect(page2.items).toEqual([])
    expect(page2.page).toBe(2)
    expect(page2.superadmin_device).toBe(false)
    expect(invoke).toHaveBeenCalledTimes(1)
  })

  it('never aliases cross-tenant or Guest devices onto same-named local WireGuard peers or overlay arcs', () => {
    const collidingForeign: DesktopDeviceItem = {
      ...SAMPLE_DEVICES[2]!,
      name: 'MacBook-Pro.local',
      lat: 23.1291,
      lon: 113.2644,
    }
    const collidingGuest: DesktopDeviceItem = {
      ...SAMPLE_DEVICES[4]!,
      name: 'MacBook-Pro.local',
      is_cross_tenant: false,
      is_guest: true,
    }
    const lookup = createPeerLookup([
      {
        node_id: 'node-macbook',
        agent_id: OWN_PEER_ID,
        name: 'MacBook-Pro.local',
        overlay_ip: '100.64.0.10',
        online: true,
        connection: 'direct',
        rtt_ms: 8.4,
      },
    ])
    expect(lookup.get(SAMPLE_DEVICES[1]!)).not.toBeNull()
    expect(lookup.get(collidingForeign)).toBeNull()
    expect(lookup.get(collidingGuest)).toBeNull()

    const topo = buildGlobeTopology({
      devices: [SAMPLE_DEVICES[0]!, SAMPLE_DEVICES[1]!, collidingForeign, collidingGuest],
      deviceView: {
        available: true,
        status: { connected: true, overlay_ip: '100.64.0.11', node_id: 'node-algorithm' },
        peers: [
          {
            node_id: 'node-macbook',
            agent_id: OWN_PEER_ID,
            name: 'MacBook-Pro.local',
            overlay_ip: '100.64.0.10',
            online: true,
            connection: 'direct',
            rtt_ms: 8.4,
          },
        ],
      },
      mesh: {
        org: 'home',
        enabled: true,
        nodes: [
          { id: 'node-algorithm', agent_id_hex: SELF_ID, overlay_ip: '100.64.0.11' },
          { id: 'node-macbook', agent_id_hex: OWN_PEER_ID, overlay_ip: '100.64.0.10' },
        ],
        agents: [],
        edges: [
          { from: 'node-algorithm', to: 'node-macbook', carrier: 'direct', rtt_ms: 8 },
          { from: 'node-algorithm', to: CROSS_MAC_ID, carrier: 'direct', rtt_ms: 12 },
          { from: 'node-algorithm', to: GUEST_KIOSK_ID, carrier: 'direct', rtt_ms: 15 },
        ],
      },
      daemonConnected: true,
    })
    expect(topo.arcs).toHaveLength(1)
    expect(topo.arcs[0]!.targetId).toBe(OWN_PEER_ID)
    expect(
      topo.arcs.some(
        (a) =>
          a.sourceId === CROSS_MAC_ID ||
          a.targetId === CROSS_MAC_ID ||
          a.sourceId === GUEST_KIOSK_ID ||
          a.targetId === GUEST_KIOSK_ID,
      ),
    ).toBe(false)
  })

  it('DevicesPage defaults to own-only, removes inline scope toggle, defensively filters foreign & guest rows, and shows subtle tier badges', async () => {
    // Even if backend/mock erroneously leaks foreign & guest rows in an 'own' response,
    // DevicesPage must defensively exclude them!
    const getPageSpy = vi
      .spyOn(mockDesktopApi.daemon, 'getDevicesPage')
      .mockResolvedValue(makeDevicesPage(SAMPLE_DEVICES, true))
    const pingSpy = vi.spyOn(mockDesktopApi.daemon, 'ping').mockResolvedValue({
      overlay_ip: '100.64.0.10',
      rtt_ms: 9.2,
    })

    renderWithAppProviders(<DevicesPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`device-row-${OWN_PEER_ID}`)).toBeInTheDocument()
    })

    expect(getPageSpy).toHaveBeenCalledWith(1, 100, 'own')
    // Inline All/My Account toggle MUST NOT exist on DevicesPage
    expect(screen.queryByTestId('devices-scope-filter')).toBeNull()
    expect(screen.queryByTestId('devices-scope-all')).toBeNull()
    expect(screen.queryByTestId('devices-scope-own')).toBeNull()

    // Foreign & Guest devices MUST NEVER pollute DevicesPage
    expect(screen.queryByTestId(`device-row-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.queryByTestId(`device-row-${CROSS_WIN_ID}`)).toBeNull()
    expect(screen.queryByTestId(`device-row-${GUEST_KIOSK_ID}`)).toBeNull()

    // Subtle Apple-Native tier indicators shown on management & invited own rows
    expect(screen.getByTestId(`device-tier-badge-${SELF_ID}`)).toHaveTextContent('管理')
    expect(screen.getByTestId(`device-tier-badge-${OWN_PEER_ID}`)).toHaveTextContent('受邀')

    // Ping All pings ONLY own online non-self peer
    fireEvent.click(screen.getByTestId('devices-ping-all-btn'))
    await waitFor(() => {
      expect(pingSpy).toHaveBeenCalledTimes(1)
    })
    expect(pingSpy).toHaveBeenCalledWith('100.64.0.10', 4000)
  })

  it('OverviewPage, QuickDropPage, CommandPalette, and TerminalPage strictly exclude foreign & guest devices on default views', async () => {
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(
      makeDevicesPage(SAMPLE_DEVICES, true),
    )

    // 1. OverviewPage
    renderWithAppProviders(<OverviewPage />)
    await waitFor(() => {
      expect(screen.getByTestId(`overview-device-row-${OWN_PEER_ID}`)).toBeInTheDocument()
    })
    expect(screen.queryByTestId(`overview-device-row-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.queryByTestId(`overview-device-row-${GUEST_KIOSK_ID}`)).toBeNull()
    expect(screen.getByTestId(`overview-device-tier-${SELF_ID}`)).toHaveTextContent('管理')
    cleanup()

    // 2. QuickDropPage
    renderWithAppProviders(<QuickDropPage />)
    await waitFor(() => {
      expect(screen.getByTestId(`quickdrop-own-device-${OWN_PEER_ID}`)).toBeInTheDocument()
    })
    expect(screen.queryByTestId(`quickdrop-own-device-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.queryByTestId(`quickdrop-own-device-${GUEST_KIOSK_ID}`)).toBeNull()
    cleanup()

    // 3. CommandPalette (excludes foreign/guest devices, exposes Superadmin route when superadmin_device === true)
    renderWithAppProviders(<CommandPalette open onOpenChange={() => {}} />)
    const input = await screen.findByTestId('command-palette-input')
    await waitFor(() => {
      expect(screen.getByTestId('palette-item-route:superadmin')).toBeInTheDocument()
    })
    fireEvent.change(input, { target: { value: 'chentaocao' } })
    expect(screen.queryByTestId(`palette-item-device:${CROSS_MAC_ID}`)).toBeNull()
    fireEvent.change(input, { target: { value: 'kiosk' } })
    expect(screen.queryByTestId(`palette-item-device:${GUEST_KIOSK_ID}`)).toBeNull()
    fireEvent.change(input, { target: { value: 'MacBook Pro' } })
    expect(await screen.findByTestId(`palette-item-device:${OWN_PEER_ID}`)).toBeInTheDocument()
    cleanup()

    // 4. TerminalPage (New Session modal contains ONLY own non-guest devices)
    renderWithAppProviders(<TerminalPage />)
    const newSessionBtn = await screen.findByTestId('btn-new-session')
    fireEvent.click(newSessionBtn)
    const select = await screen.findByTestId('new-session-device-select')
    expect(select.textContent).toContain('MacBook Pro M4')
    expect(select.textContent).not.toContain('Chentao Mac mini')
    expect(select.textContent).not.toContain('Kiosk Lobby Win11')
  })

  it('Sidebar renders Superadmin nav item ONLY when superadmin_device === true', async () => {
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(
      makeDevicesPage(OWN_DEVICES, false),
    )

    renderWithAppProviders(<Sidebar onOpenPalette={() => {}} />)
    await waitFor(() => {
      expect(screen.getByTestId('nav-devices')).toBeInTheDocument()
    })
    expect(screen.queryByTestId('nav-superadmin')).toBeNull()
    cleanup()

    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(
      makeDevicesPage(OWN_DEVICES, true),
    )
    renderWithAppProviders(<Sidebar onOpenPalette={() => {}} />)
    expect(await screen.findByTestId('nav-superadmin')).toBeInTheDocument()
  })

  it('SuperadminPage shows All / Other Accounts / Guests tabs, owner filter, launches native RC with tenantId on foreign & guest rows, and opens Inspector Drawer cleanly', async () => {
    const getPageSpy = vi
      .spyOn(mockDesktopApi.daemon, 'getDevicesPage')
      .mockImplementation(async (_p, _pp, scope) => {
        if (scope === 'all') return makeDevicesPage(SAMPLE_DEVICES, true)
        return makeDevicesPage(OWN_DEVICES, true)
      })
    const launchNativeSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValue({
        session_key: `${FOREIGN_TENANT_A}:${CROSS_MAC_ID}`,
        launch_gen: 1,
        viewer_path: 'mock://meshharbor-viewer',
      })
    const openRemoteSpy = vi
      .spyOn(mockDesktopApi.daemon, 'openRemote')
      .mockResolvedValue({ surface: 'browser' })

    renderWithAppProviders(<SuperadminPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`superadmin-row-${CROSS_MAC_ID}`)).toBeInTheDocument()
      expect(screen.getByTestId(`superadmin-row-${GUEST_KIOSK_ID}`)).toBeInTheDocument()
    })
    expect(getPageSpy).toHaveBeenCalledWith(1, 100, 'all')

    // Switch to Other Accounts tab: shows ONLY foreign signed-in accounts, excludes Guest & Own
    fireEvent.click(screen.getByTestId('superadmin-cat-foreign'))
    expect(screen.getByTestId(`superadmin-row-${CROSS_MAC_ID}`)).toBeInTheDocument()
    expect(screen.getByTestId(`superadmin-row-${CROSS_WIN_ID}`)).toBeInTheDocument()
    expect(screen.queryByTestId(`superadmin-row-${GUEST_KIOSK_ID}`)).toBeNull()
    expect(screen.queryByTestId(`superadmin-row-${OWN_PEER_ID}`)).toBeNull()

    // Per-account owner filter narrows to Elena's tenant only
    const ownerSelect = screen.getByTestId('superadmin-owner-filter')
    fireEvent.change(ownerSelect, { target: { value: `tenant:${FOREIGN_TENANT_B}` } })
    expect(screen.getByTestId(`superadmin-row-${CROSS_WIN_ID}`)).toBeInTheDocument()
    expect(screen.queryByTestId(`superadmin-row-${CROSS_MAC_ID}`)).toBeNull()

    // Reset owner filter and launch Native RC on cross-account device with tenantId
    fireEvent.change(ownerSelect, { target: { value: '__all__' } })
    fireEvent.click(screen.getByTestId(`superadmin-remote-${CROSS_MAC_ID}`))
    await waitFor(() => {
      expect(launchNativeSpy).toHaveBeenCalledWith({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_A,
        audioEnabled: true,
      })
    })

    // Switch to Guests tab: shows ONLY unlogged-in Guest devices, hides owner select
    fireEvent.click(screen.getByTestId('superadmin-cat-guest'))
    expect(screen.getByTestId(`superadmin-row-${GUEST_KIOSK_ID}`)).toBeInTheDocument()
    expect(screen.queryByTestId(`superadmin-row-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.queryByTestId('superadmin-owner-filter')).toBeNull()

    // Launch Native RC on Guest device with its tenantId
    launchNativeSpy.mockClear()
    fireEvent.click(screen.getByTestId(`superadmin-remote-${GUEST_KIOSK_ID}`))
    await waitFor(() => {
      expect(launchNativeSpy).toHaveBeenCalledWith({
        agentId: GUEST_KIOSK_ID,
        agentName: 'Kiosk Lobby Win11',
        tenantId: GUEST_TENANT_ID,
        audioEnabled: true,
      })
    })

    // Inspect Guest device: opens DeviceInspectorDrawer with Guest badge, hidden Ping, and Open in Browser escape hatch
    fireEvent.click(screen.getByTestId(`superadmin-details-${GUEST_KIOSK_ID}`))
    await waitFor(() => {
      expect(screen.getByTestId('inspector-guest-badge')).toBeInTheDocument()
    })
    expect(screen.queryByTestId('inspector-ping-btn')).toBeNull()
    expect(screen.getByTestId('inspector-latency-na')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('inspector-remote-browser-btn'))
    await waitFor(() => {
      expect(openRemoteSpy).toHaveBeenCalledWith(GUEST_KIOSK_ID, undefined, GUEST_TENANT_ID)
    })
  })

  it('redirects away from /superadmin to /devices and cancels/clears global queries when superadmin_device downgrades to false', async () => {
    window.history.replaceState(null, '', '#/superadmin')
    let isSuper = true
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockImplementation(async (_p, _pp, scope) => {
      if (!isSuper) return makeDevicesPage(OWN_DEVICES, false)
      return makeDevicesPage(scope === 'all' ? SAMPLE_DEVICES : OWN_DEVICES, true)
    })

    const { qc } = renderWithAppProviders(<AppShell />)

    await waitFor(() => {
      expect(screen.getByTestId('superadmin-page')).toBeInTheDocument()
      expect(screen.getByTestId('nav-superadmin')).toBeInTheDocument()
    })

    // Downgrade capability and click Refresh inside SuperadminPage
    isSuper = false
    fireEvent.click(screen.getByTestId('superadmin-refresh-btn'))

    await waitFor(() => {
      expect(screen.getByTestId('screen-devices')).toBeInTheDocument()
      expect(screen.queryByTestId('superadmin-page')).toBeNull()
      expect(screen.queryByTestId('nav-superadmin')).toBeNull()
    })

    // Verify all scope='all' queries were purged from queryClient cache
    const remainingAllQueries = qc
      .getQueryCache()
      .getAll()
      .filter((q) => q.queryKey[0] === 'daemon' && q.queryKey[6] === 'all')
    expect(remainingAllQueries).toHaveLength(0)
  })

  it('redirects away from /superadmin to /devices on account switch (bumpAccountEpoch)', async () => {
    window.history.replaceState(null, '', '#/superadmin')
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockImplementation(async (_p, _pp, scope) =>
      makeDevicesPage(scope === 'all' ? SAMPLE_DEVICES : OWN_DEVICES, true),
    )

    renderWithAppProviders(<AppShell />)
    await waitFor(() => {
      expect(screen.getByTestId('superadmin-page')).toBeInTheDocument()
    })

    act(() => {
      bumpAccountEpoch()
    })

    await waitFor(() => {
      expect(screen.getByTestId('screen-devices')).toBeInTheDocument()
      expect(screen.queryByTestId('superadmin-page')).toBeNull()
    })
  })

  it('DeviceInspectorDrawer shows owner details, hides overlay Ping, launches native viewer on primary RC, and offers Open in Browser escape hatch', async () => {
    const launchNativeSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValue({
        session_key: `${FOREIGN_TENANT_A}:${CROSS_MAC_ID}`,
        launch_gen: 2,
        viewer_path: 'mock://meshharbor-viewer',
      })
    const openRemoteSpy = vi
      .spyOn(mockDesktopApi.daemon, 'openRemote')
      .mockResolvedValue({ surface: 'browser' })
    const onPing = vi.fn()

    renderWithAppProviders(
      <DeviceInspectorDrawer
        device={SAMPLE_DEVICES[2]!}
        peer={null}
        tenantId={OWN_TENANT_ID}
        onPing={onPing}
        open
        onOpenChange={() => {}}
      />,
    )

    expect(screen.getByTestId('inspector-owner-badge')).toHaveTextContent('@chentaocao')
    expect(screen.getByTestId('inspector-owner-row')).toHaveTextContent('Chentao Cao')
    expect(screen.getByTestId('inspector-owner-row')).toHaveTextContent('Chentao Lab')
    expect(screen.queryByTestId('inspector-ping-btn')).toBeNull()
    expect(screen.getByTestId('inspector-latency-na')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('inspector-remote-btn'))
    await waitFor(() => {
      expect(launchNativeSpy).toHaveBeenCalledWith({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_A,
        audioEnabled: true,
      })
    })
    expect(openRemoteSpy).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('inspector-remote-browser-btn'))
    await waitFor(() => {
      expect(openRemoteSpy).toHaveBeenCalledWith(CROSS_MAC_ID, undefined, FOREIGN_TENANT_A)
    })
  })

  it('DevicesPage aborts in-flight Ping All updates when account epoch advances mid-flight', async () => {
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(
      makeDevicesPage(OWN_DEVICES, true),
    )
    let resolvePing!: (v: { overlay_ip: string; rtt_ms: number }) => void
    const pingPromise = new Promise<{ overlay_ip: string; rtt_ms: number }>((resolve) => {
      resolvePing = resolve
    })
    vi.spyOn(mockDesktopApi.daemon, 'ping').mockReturnValue(pingPromise)

    renderWithAppProviders(<DevicesPage />)
    await waitFor(() => {
      expect(screen.getByTestId(`device-row-${OWN_PEER_ID}`)).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId('devices-ping-all-btn'))
    act(() => {
      bumpAccountEpoch()
    })
    resolvePing({ overlay_ip: '100.64.0.10', rtt_ms: 99 })

    await waitFor(() => {
      expect(screen.getByTestId(`device-latency-${OWN_PEER_ID}`)).not.toHaveTextContent('99 ms')
    })
  })

  it('QuickDropPage honors deep-link targetDevice for a non-first own peer without overwriting with onlineOwnDevices[0]', async () => {
    const secondOwnPeer: DesktopDeviceItem = {
      ...SAMPLE_DEVICES[1]!,
      id: '6af7725652bb8c8c18ba4699',
      name: 'Zebra-Studio',
      display_name: 'Zebra Studio',
      overlay_ip: '100.64.0.99',
    }
    window.history.replaceState(null, '', `#/quickdrop?targetDevice=${secondOwnPeer.id}`)
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(
      makeDevicesPage([SAMPLE_DEVICES[0]!, SAMPLE_DEVICES[1]!, secondOwnPeer], true),
    )

    renderWithAppProviders(<QuickDropPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`quickdrop-own-device-${secondOwnPeer.id}`)).toHaveAttribute(
        'aria-pressed',
        'true',
      )
    })
    expect(screen.getByTestId(`quickdrop-own-device-${OWN_PEER_ID}`)).toHaveAttribute(
      'aria-pressed',
      'false',
    )
  })

  it('SuperadminPage aggregates multi-page fleets (page 2+) into counts, category filters, and search', async () => {
    const getPageSpy = vi
      .spyOn(mockDesktopApi.daemon, 'getDevicesPage')
      .mockImplementation(async (page, _pp, scope) => {
        if (scope !== 'all') return makeDevicesPage(OWN_DEVICES, true)
        if (page === 1) {
          return {
            ...makeDevicesPage([SAMPLE_DEVICES[0]!, SAMPLE_DEVICES[2]!], true),
            page: 1,
            total: 3,
            total_pages: 2,
          }
        }
        return {
          ...makeDevicesPage([SAMPLE_DEVICES[4]!], true),
          page: 2,
          total: 3,
          total_pages: 2,
        }
      })

    renderWithAppProviders(<SuperadminPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`superadmin-row-${CROSS_MAC_ID}`)).toBeInTheDocument()
      expect(screen.getByTestId(`superadmin-row-${GUEST_KIOSK_ID}`)).toBeInTheDocument()
    })
    expect(getPageSpy).toHaveBeenCalledWith(1, 100, 'all')
    expect(getPageSpy).toHaveBeenCalledWith(2, 100, 'all')
    expect(screen.getByTestId('superadmin-cat-guest')).toHaveTextContent('1')
  })

  it('NewSessionDialog allows changing target device and fails closed if the selected device disappears', () => {
    const { rerender } = renderWithAppProviders(
      <NewSessionDialog
        open
        onOpenChange={() => {}}
        devices={OWN_DEVICES}
        extraTargetDevice={SAMPLE_DEVICES[2]!}
        defaultAgentId={CROSS_MAC_ID}
        onSubmit={async () => {}}
      />,
    )

    const select = screen.getByTestId('new-session-device-select') as HTMLSelectElement
    expect(select.value).toBe(CROSS_MAC_ID)

    fireEvent.change(select, { target: { value: OWN_PEER_ID } })
    expect(select.value).toBe(OWN_PEER_ID)

    // Selected device disappears on background refresh -> MUST clear selection instead of silently retargeting!
    rerender(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })}
      >
        <ThemeProvider>
          <I18nProvider initialLocale="zh-CN">
            <ToastProvider>
              <RouterProvider>
                <NewSessionDialog
                  open
                  onOpenChange={() => {}}
                  devices={[SAMPLE_DEVICES[0]!]}
                  extraTargetDevice={SAMPLE_DEVICES[2]!}
                  defaultAgentId={CROSS_MAC_ID}
                  onSubmit={async () => {}}
                />
              </RouterProvider>
            </ToastProvider>
          </I18nProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    expect((screen.getByTestId('new-session-device-select') as HTMLSelectElement).value).toBe('')
    expect(screen.getByTestId('modal-new-session-submit')).toBeDisabled()
  })
})
