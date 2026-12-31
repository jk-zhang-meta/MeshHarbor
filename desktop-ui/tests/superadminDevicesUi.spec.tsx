// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ToastProvider } from '@/design-system'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { RouterProvider } from '@/app/RouterContext'
import { CommandPalette } from '@/app/CommandPalette'
import { DevicesPage } from '@/features/devices/DevicesPage'
import {
  buildGlobeTopology,
  createPeerLookup,
  DeviceInspectorDrawer,
} from '@/features/devices/DeviceInspectorDrawer'
import { OverviewPage } from '@/features/overview/OverviewPage'
import { QuickDropPage } from '@/features/quickdrop/QuickDropPage'
import {
  bumpAccountEpoch,
  desktopApi,
  type DesktopDeviceItem,
  type DesktopDevicesPage,
} from '@/platform'
import { mockDesktopApi } from '@/platform/mockAdapter'

const OWN_TENANT_ID = '6af73601241993a1ecbaa1f9'
const FOREIGN_TENANT_ID = '6b2124830000000000000001'
const SELF_ID = '6af7703852bb8c8c18ba45af'
const OWN_PEER_ID = '6af7725652bb8c8c18ba462e'
const CROSS_MAC_ID = '6b2127850c89c89734166727'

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
    is_cross_tenant: true,
    tenant_id: FOREIGN_TENANT_ID,
    tenant_name: 'Chentao Lab',
    owner_username: 'chentaocao',
    owner_display_name: 'Chentao Cao',
  },
]

function renderWithAppProviders(ui: React.ReactElement, locale: 'zh-CN' | 'en' = 'zh-CN') {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <I18nProvider initialLocale={locale}>
          <ToastProvider>
            <RouterProvider>{ui}</RouterProvider>
          </ToastProvider>
        </I18nProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

function makeSuperadminPage(
  items: DesktopDeviceItem[] = SAMPLE_DEVICES,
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

describe('Superadmin Management Device Desktop UI (Track 1B)', () => {
  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
    delete (window as unknown as { __TAURI__?: unknown }).__TAURI__
  })

  it('normalizes cross-tenant wire fields, blanks foreign overlay fields, and passes camelCase tenantId to cmd_open_remote', async () => {
    const invoke = vi.fn(async (cmd: string, _args?: Record<string, unknown>) => {
      if (cmd === 'cmd_devices') {
        return {
          org: 'primary',
          superadmin_device: true,
          total: 1,
          page: 1,
          per_page: 100,
          total_pages: 1,
          items: [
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
              tenant_id: FOREIGN_TENANT_ID,
              tenant_name: 'Chentao Lab',
              owner_username: 'chentaocao',
              owner_display_name: 'Chentao Cao',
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

    const page = await desktopApi.daemon.getDevicesPage(1, 100, 'own')
    expect(invoke).toHaveBeenCalledWith('cmd_devices', {
      page: 1,
      perPage: 100,
      scope: 'own',
    })
    expect(page.superadmin_device).toBe(true)
    expect(page.items).toHaveLength(1)
    const row = page.items[0]!
    expect(row.is_cross_tenant).toBe(true)
    expect(row.tenant_id).toBe(FOREIGN_TENANT_ID)
    expect(row.tenant_name).toBe('Chentao Lab')
    expect(row.owner_username).toBe('chentaocao')
    expect(row.owner_display_name).toBe('Chentao Cao')
    // Zero IPAM collision guarantee: foreign overlay fields are strictly blanked
    expect(row.overlay_ip).toBeNull()
    expect(row.overlay_node_id).toBeNull()
    expect(row.magic_dns_name).toBeNull()
    expect(row.reachable).toBe(false)

    await desktopApi.daemon.openRemote(CROSS_MAC_ID, undefined, FOREIGN_TENANT_ID)
    expect(invoke).toHaveBeenCalledWith('cmd_open_remote', {
      agentId: CROSS_MAC_ID,
      org: null,
      tenantId: FOREIGN_TENANT_ID,
    })

    await desktopApi.daemon.openRemote(OWN_PEER_ID)
    expect(invoke).toHaveBeenCalledWith('cmd_open_remote', {
      agentId: OWN_PEER_ID,
      org: null,
      tenantId: null,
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

    const page2 = await desktopApi.daemon.getDevicesPage(2, 100)
    expect(page2.items).toEqual([])
    expect(page2.page).toBe(2)
    expect(page2.superadmin_device).toBe(false)
    expect(invoke).toHaveBeenCalledTimes(1)
  })

  it('never aliases a cross-tenant device onto a same-named local WireGuard peer or synthesizes/accepts explicit overlay arcs', () => {
    const collidingForeign: DesktopDeviceItem = {
      ...SAMPLE_DEVICES[2]!,
      name: 'MacBook-Pro.local',
      lat: 23.1291,
      lon: 113.2644,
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

    const topo = buildGlobeTopology({
      devices: [SAMPLE_DEVICES[0]!, SAMPLE_DEVICES[1]!, collidingForeign],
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
          { id: 'node-foreign-alias', agent_id_hex: CROSS_MAC_ID, overlay_ip: '100.64.99.9' },
        ],
        agents: [],
        edges: [
          { from: 'node-algorithm', to: 'node-macbook', carrier: 'direct', rtt_ms: 8 },
          // Explicit foreign edge by raw ID and by aliased mesh node must both be rejected
          { from: 'node-algorithm', to: CROSS_MAC_ID, carrier: 'direct', rtt_ms: 12 },
          { from: 'node-algorithm', to: 'node-foreign-alias', carrier: 'direct', rtt_ms: 14 },
        ],
      },
      daemonConnected: true,
    })
    const foreignNode = topo.nodes.find((n) => n.id === CROSS_MAC_ID)
    expect(foreignNode?.carrier).toBeNull()
    expect(foreignNode?.ip).toBeNull()
    expect(foreignNode?.latencyMs).toBeNull()
    expect(topo.arcs).toHaveLength(1)
    expect(topo.arcs[0]!.targetId).toBe(OWN_PEER_ID)
    expect(topo.arcs.some((a) => a.sourceId === CROSS_MAC_ID || a.targetId === CROSS_MAC_ID)).toBe(
      false,
    )
  })

  it('DevicesPage shows superadmin scope toggle, owner pill, hides overlay Ping on cross-tenant rows, skips them in Ping All, and passes tenantId on Remote Control', async () => {
    const getPageSpy = vi
      .spyOn(mockDesktopApi.daemon, 'getDevicesPage')
      .mockImplementation(async (_page, _perPage, scope) => {
        const items =
          scope === 'own'
            ? SAMPLE_DEVICES.filter((d) => !d.is_cross_tenant)
            : SAMPLE_DEVICES
        return makeSuperadminPage(items, true)
      })
    const pingSpy = vi.spyOn(mockDesktopApi.daemon, 'ping').mockResolvedValue({
      overlay_ip: '100.64.0.10',
      rtt_ms: 9.2,
    })
    const launchNativeSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValue({
        session_key: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
        launch_gen: 1,
        viewer_path: 'mock://meshharbor-viewer',
      })

    renderWithAppProviders(<DevicesPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`device-row-${CROSS_MAC_ID}`)).toBeInTheDocument()
    })

    // Scope toggle rendered for superadmin device
    expect(screen.getByTestId('devices-scope-filter')).toBeInTheDocument()

    // Owner badge rendered, empty IP rendered cleanly as —, Ping hidden on cross-account row
    expect(screen.getByTestId(`device-owner-badge-${CROSS_MAC_ID}`)).toHaveTextContent('@chentaocao')
    expect(screen.getByTestId(`device-ip-empty-${CROSS_MAC_ID}`)).toHaveTextContent('—')
    expect(screen.queryByTestId(`device-latency-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.getByTestId(`device-cross-account-conn-${CROSS_MAC_ID}`)).toBeInTheDocument()
    expect(screen.getByTestId(`device-latency-${OWN_PEER_ID}`)).toBeInTheDocument()

    // Ping All pings ONLY own online non-self peer, NEVER the cross-tenant device
    fireEvent.click(screen.getByTestId('devices-ping-all-btn'))
    await waitFor(() => {
      expect(pingSpy).toHaveBeenCalledTimes(1)
    })
    expect(pingSpy).toHaveBeenCalledWith('100.64.0.10', 4000)

    // Remote Control launches native viewer first with tenantId cleanly
    fireEvent.click(screen.getByTestId(`device-remote-${CROSS_MAC_ID}`))
    await waitFor(() => {
      expect(launchNativeSpy).toHaveBeenCalledWith({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      })
    })

    // Scope toggle switches to own-account devices only and back
    fireEvent.click(screen.getByTestId('devices-scope-own'))
    await waitFor(() => {
      expect(screen.queryByTestId(`device-row-${CROSS_MAC_ID}`)).toBeNull()
    })
    expect(getPageSpy).toHaveBeenCalledWith(1, 100, 'own')
    expect(screen.getByTestId(`device-row-${OWN_PEER_ID}`)).toBeInTheDocument()
  })

  it('DevicesPage hides scope toggle and discards late-resolving in-flight all-scope requests after downgrade from own scope', async () => {
    let isSuper = true
    let resolveStaleAll: ((p: DesktopDevicesPage) => void) | null = null
    let allCallCount = 0

    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockImplementation((_p, _pp, scope) => {
      if (scope === undefined) {
        allCallCount += 1
        if (allCallCount === 2) {
          // Simulate an in-flight refresh on `all` that resolves late with stale superadmin data
          return new Promise<DesktopDevicesPage>((resolve) => {
            resolveStaleAll = resolve
          })
        }
      }
      const items =
        !isSuper || scope === 'own'
          ? SAMPLE_DEVICES.filter((d) => !d.is_cross_tenant)
          : SAMPLE_DEVICES
      return Promise.resolve(makeSuperadminPage(items, isSuper))
    })

    renderWithAppProviders(<DevicesPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`device-row-${CROSS_MAC_ID}`)).toBeInTheDocument()
      expect(screen.getByTestId('devices-scope-filter')).toBeInTheDocument()
    })

    // Trigger a refresh on `all` so a second default-scope request is in flight
    fireEvent.click(screen.getByTestId('devices-refresh-btn'))
    await waitFor(() => {
      expect(resolveStaleAll).not.toBeNull()
    })

    // Switch to `own` scope and receive authoritative downgrade (`superadmin_device: false`)
    isSuper = false
    fireEvent.click(screen.getByTestId('devices-scope-own'))
    await waitFor(() => {
      expect(screen.queryByTestId('devices-scope-filter')).toBeNull()
      expect(screen.queryByTestId(`device-row-${CROSS_MAC_ID}`)).toBeNull()
    })

    // Now resolve the stale in-flight `all` request with old superadmin data; it must be discarded
    resolveStaleAll!(makeSuperadminPage(SAMPLE_DEVICES, true))
    await new Promise((r) => setTimeout(r, 25))

    expect(screen.queryByTestId('devices-scope-filter')).toBeNull()
    expect(screen.queryByTestId(`device-row-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.getByTestId(`device-row-${OWN_PEER_ID}`)).toBeInTheDocument()
  })

  it('DevicesPage aborts in-flight Ping All updates when account epoch advances mid-flight', async () => {
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(
      makeSuperadminPage(SAMPLE_DEVICES, true),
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
    // Switch account mid-flight
    bumpAccountEpoch()
    resolvePing({ overlay_ip: '100.64.0.10', rtt_ms: 99 })

    await waitFor(() => {
      expect(screen.getByTestId(`device-latency-${OWN_PEER_ID}`)).not.toHaveTextContent('99 ms')
    })
  })

  it('DeviceInspectorDrawer shows owner details, hides overlay Ping, launches native viewer on primary RC, and offers Open in Browser escape hatch', async () => {
    const launchNativeSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValue({
        session_key: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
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
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      })
    })
    expect(openRemoteSpy).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('inspector-remote-browser-btn'))
    await waitFor(() => {
      expect(openRemoteSpy).toHaveBeenCalledWith(CROSS_MAC_ID, undefined, FOREIGN_TENANT_ID)
    })
  })

  it('OverviewPage shows owner badge, hides overlay Ping on cross-tenant rows, and launches native viewer with tenantId on Remote Control', async () => {
    vi.spyOn(mockDesktopApi.daemon, 'getDevices').mockResolvedValue(SAMPLE_DEVICES)
    const launchNativeSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValue({
        session_key: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
        launch_gen: 3,
        viewer_path: 'mock://meshharbor-viewer',
      })

    renderWithAppProviders(<OverviewPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`overview-device-row-${CROSS_MAC_ID}`)).toBeInTheDocument()
    })

    expect(screen.getByTestId(`overview-device-owner-${CROSS_MAC_ID}`)).toHaveTextContent(
      '@chentaocao',
    )
    expect(screen.queryByTestId(`overview-latency-${CROSS_MAC_ID}`)).toBeNull()
    expect(screen.getByTestId(`overview-latency-${OWN_PEER_ID}`)).toBeInTheDocument()

    fireEvent.click(screen.getByTestId(`overview-remote-btn-${CROSS_MAC_ID}`))
    await waitFor(() => {
      expect(launchNativeSpy).toHaveBeenCalledWith({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      })
    })
  })

  it('CommandPalette finds cross-tenant devices beyond index 16 by owner handle and launches native viewer with tenantId on Remote Control', async () => {
    const manyOwnDevices: DesktopDeviceItem[] = Array.from({ length: 18 }, (_, i) => ({
      id: `6af73601241993a1ecba00${String(i).padStart(2, '0')}`,
      name: `own-node-${i}`,
      display_name: `Own Node ${i}`,
      os: 'Ubuntu 24.04',
      status: 'online',
      presence: 'online',
      is_online: true,
      overlay_ip: `100.64.1.${i + 1}`,
      tenant_id: OWN_TENANT_ID,
      is_cross_tenant: false,
    }))
    vi.spyOn(mockDesktopApi.daemon, 'getDevices').mockResolvedValue([
      ...manyOwnDevices,
      SAMPLE_DEVICES[2]!,
    ])
    const launchNativeSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValue({
        session_key: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
        launch_gen: 4,
        viewer_path: 'mock://meshharbor-viewer',
      })

    renderWithAppProviders(<CommandPalette open onOpenChange={() => {}} />)

    const input = await screen.findByTestId('command-palette-input')
    fireEvent.change(input, { target: { value: 'chentaocao' } })

    const remoteItem = await screen.findByTestId(`palette-item-remote:${CROSS_MAC_ID}`)
    expect(screen.getByTestId(`palette-owner-badge-remote:${CROSS_MAC_ID}`)).toHaveTextContent(
      '@chentaocao',
    )

    fireEvent.click(remoteItem)
    await waitFor(() => {
      expect(launchNativeSpy).toHaveBeenCalledWith({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      })
    })
  })

  it('QuickDropPage displays owner badge and NEVER auto-selects a cross-tenant device when no own peers are online', async () => {
    const foreignOnlyOnline = SAMPLE_DEVICES.filter((d) => d.is_self || d.is_cross_tenant)
    vi.spyOn(mockDesktopApi.daemon, 'getDevices').mockResolvedValue(foreignOnlyOnline)

    renderWithAppProviders(<QuickDropPage />)

    await waitFor(() => {
      expect(screen.getByTestId(`quickdrop-own-device-${CROSS_MAC_ID}`)).toBeInTheDocument()
    })
    expect(screen.getByTestId(`quickdrop-own-owner-${CROSS_MAC_ID}`)).toHaveTextContent(
      '@chentaocao',
    )
    // Foreign recipient MUST NOT be auto-selected; send stays disabled until explicit click
    expect(screen.getByTestId(`quickdrop-own-device-${CROSS_MAC_ID}`)).toHaveAttribute(
      'aria-pressed',
      'false',
    )
    expect(screen.getByTestId('quickdrop-send-btn')).toBeDisabled()
  })
})
