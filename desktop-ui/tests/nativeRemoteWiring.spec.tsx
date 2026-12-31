// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { ToastProvider } from '@/design-system'
import { I18nProvider } from '@/lib/i18n'
import { ThemeProvider } from '@/lib/theme'
import { RouterProvider } from '@/app/RouterContext'
import { useDesktopBridge } from '@/app/useDesktopBridge'
import { DevicesPage } from '@/features/devices/DevicesPage'
import { DeviceInspectorDrawer } from '@/features/devices/DeviceInspectorDrawer'
import { SuperadminPage } from '@/features/superadmin/SuperadminPage'
import {
  bumpAccountEpoch,
  desktopApi,
  isNativeViewerUnavailableError,
  launchRemoteControlSession,
  type DesktopDeviceItem,
  type DesktopDevicesPage,
  type EventHubTopic,
} from '@/platform'
import { mockDesktopApi } from '@/platform/mockAdapter'

const OWN_TENANT_ID = '6af73601241993a1ecbaa1f9'
const FOREIGN_TENANT_ID = '6b2124830000000000000001'
const OWN_PEER_ID = '6af7725652bb8c8c18ba462e'
const CROSS_MAC_ID = '6b2127850c89c89734166727'

const ONLINE_PEER: DesktopDeviceItem = {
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
  tenant_id: OWN_TENANT_ID,
  is_cross_tenant: false,
}

const CROSS_PEER: DesktopDeviceItem = {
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
  tenant_id: FOREIGN_TENANT_ID,
  is_cross_tenant: true,
  owner_username: 'chentaocao',
  owner_display_name: 'Chentao Cao',
  tenant_name: 'Chentao Lab',
}

function renderWithProviders(ui: React.ReactElement, locale: 'zh-CN' | 'en' = 'en') {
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

function BridgeHarness() {
  useDesktopBridge()
  return <div data-testid="bridge-mounted" />
}

describe('Native Remote Control Desktop Wiring (Track V4)', () => {
  afterEach(() => {
    cleanup()
    vi.restoreAllMocks()
    delete (window as unknown as { __TAURI__?: unknown }).__TAURI__
  })

  it('invokes cmd_launch_native_viewer with Tauri 2 camelCase req arguments and cmd_stop_native_viewer with sessionKey', async () => {
    const invoke = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_launch_native_viewer') {
        return {
          session_key: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
          launch_gen: 7,
          viewer_path: '/usr/bin/meshharbor-viewer',
        }
      }
      return null
    })
    ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = { core: { invoke } }

    const res = await desktopApi.daemon.launchNativeViewer({
      agentId: CROSS_MAC_ID,
      agentName: 'Chentao Mac mini',
      org: 'primary',
      tenantId: FOREIGN_TENANT_ID,
      audioEnabled: true,
    })

    expect(res.session_key).toBe(`${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`)
    expect(invoke).toHaveBeenCalledWith('cmd_launch_native_viewer', {
      req: {
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        org: 'primary',
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      },
    })

    await desktopApi.daemon.stopNativeViewer(`${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`, 7)
    expect(invoke).toHaveBeenCalledWith('cmd_stop_native_viewer', {
      sessionKey: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
      launchGen: 7,
    })
  })

  it('classifies binary-missing / spawn errors as fallback-eligible and NEVER falls back on post-spawn pipe or auth errors', () => {
    expect(
      isNativeViewerUnavailableError(
        new Error('Native viewer binary not found beside desktop executable: /usr/bin/meshharbor-viewer'),
      ),
    ).toBe(true)
    expect(
      isNativeViewerUnavailableError(new Error('Failed to spawn native viewer: No such file or directory')),
    ).toBe(true)
    expect(
      isNativeViewerUnavailableError(new Error('Command cmd_launch_native_viewer not found')),
    ).toBe(true)

    // P2-02: post-spawn stdin write/flush failures must NOT silently mask viewer crashes
    expect(
      isNativeViewerUnavailableError(new Error('Failed to flush viewer grant: Broken pipe')),
    ).toBe(false)
    expect(
      isNativeViewerUnavailableError(new Error('Failed to write viewer grant to stdin: Broken pipe')),
    ).toBe(false)
    expect(isNativeViewerUnavailableError(new Error('Sign-out is in progress'))).toBe(false)
    expect(
      isNativeViewerUnavailableError(new Error('Account session changed before viewer could launch')),
    ).toBe(false)
    expect(
      isNativeViewerUnavailableError(new Error('Remote handoff confirmation refused (HTTP 403)')),
    ).toBe(false)
    expect(isNativeViewerUnavailableError(new Error('Invalid tenant_id'))).toBe(false)
  })

  it('falls back transparently to cmd_open_remote ONLY when native viewer binary is missing/unspawnable', async () => {
    const invoke = vi.fn(async (cmd: string) => {
      if (cmd === 'cmd_launch_native_viewer') {
        throw new Error(
          'Native viewer binary not found beside desktop executable: /app/meshharbor-viewer',
        )
      }
      if (cmd === 'cmd_open_remote') {
        return { surface: 'browser' }
      }
      return {}
    })
    ;(window as unknown as { __TAURI__?: unknown }).__TAURI__ = { core: { invoke } }

    const outcome = await launchRemoteControlSession({
      agentId: CROSS_MAC_ID,
      agentName: 'Chentao Mac mini',
      org: undefined,
      tenantId: FOREIGN_TENANT_ID,
      audioEnabled: true,
    })

    expect(outcome.surface).toBe('browser')
    expect(invoke).toHaveBeenNthCalledWith(1, 'cmd_launch_native_viewer', {
      req: {
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        org: null,
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      },
    })
    expect(invoke).toHaveBeenNthCalledWith(2, 'cmd_open_remote', {
      agentId: CROSS_MAC_ID,
      org: null,
      tenantId: FOREIGN_TENANT_ID,
    })
  })

  it('does NOT fall back to cmd_open_remote on authorization/handoff errors', async () => {
    const launchSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockRejectedValue(new Error('Remote handoff confirmation refused (HTTP 403)'))
    const openRemoteSpy = vi
      .spyOn(mockDesktopApi.daemon, 'openRemote')
      .mockResolvedValue({ surface: 'browser' })

    await expect(
      launchRemoteControlSession({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      }),
    ).rejects.toThrow('HTTP 403')

    expect(launchSpy).toHaveBeenCalledTimes(1)
    expect(openRemoteSpy).not.toHaveBeenCalled()
  })

  it('fences fallback and stops orphaned viewer when accountEpoch advances mid-launch', async () => {
    // Case A: binary-missing error after epoch bump MUST NOT trigger openRemote
    let rejectLaunch!: (err: Error) => void
    vi.spyOn(mockDesktopApi.daemon, 'launchNativeViewer').mockImplementationOnce(
      () =>
        new Promise((_, reject) => {
          rejectLaunch = reject
        }),
    )
    const openRemoteSpy = vi
      .spyOn(mockDesktopApi.daemon, 'openRemote')
      .mockResolvedValue({ surface: 'browser' })

    const p1 = launchRemoteControlSession({
      agentId: OWN_PEER_ID,
      agentName: 'MacBook Pro M4',
      tenantId: OWN_TENANT_ID,
    })
    bumpAccountEpoch()
    rejectLaunch(new Error('Failed to spawn native viewer: ENOENT'))
    const outcome1 = await p1
    expect(outcome1.stale).toBe(true)
    expect(openRemoteSpy).not.toHaveBeenCalled()

    // Case B: late success after epoch bump immediately calls stopNativeViewer
    let resolveLaunch!: (val: { session_key: string; launch_gen: number; viewer_path: string }) => void
    vi.spyOn(mockDesktopApi.daemon, 'launchNativeViewer').mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          resolveLaunch = resolve
        }),
    )
    const stopSpy = vi
      .spyOn(mockDesktopApi.daemon, 'stopNativeViewer')
      .mockResolvedValue(undefined)

    const p2 = launchRemoteControlSession({
      agentId: OWN_PEER_ID,
      agentName: 'MacBook Pro M4',
      tenantId: OWN_TENANT_ID,
    })
    bumpAccountEpoch()
    resolveLaunch({
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 99,
      viewer_path: 'mock://meshharbor-viewer',
    })
    const outcome2 = await p2
    expect(outcome2.stale).toBe(true)
    // P1-01: must pass exact launch_gen so replacement viewer is NEVER killed!
    expect(stopSpy).toHaveBeenCalledWith(`${OWN_TENANT_ID}:${OWN_PEER_ID}`, 99)
  })

  it('DevicesPage falls back cleanly to browser remote on spawn error and Drawer exposes Open in Browser directly', async () => {
    const page: DesktopDevicesPage = {
      org: 'primary',
      items: [ONLINE_PEER, CROSS_PEER],
      total: 2,
      page: 1,
      per_page: 100,
      total_pages: 1,
      superadmin_device: true,
    }
    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockResolvedValue(page)
    const launchSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockRejectedValue(new Error('Failed to spawn native viewer: permission denied'))
    const openRemoteSpy = vi
      .spyOn(mockDesktopApi.daemon, 'openRemote')
      .mockResolvedValue({ surface: 'browser' })

    renderWithProviders(<DevicesPage />, 'en')
    await waitFor(() => {
      expect(screen.getByTestId(`device-remote-${OWN_PEER_ID}`)).toBeInTheDocument()
    })

    fireEvent.click(screen.getByTestId(`device-remote-${OWN_PEER_ID}`))
    await waitFor(() => {
      expect(launchSpy).toHaveBeenCalledTimes(1)
      expect(openRemoteSpy).toHaveBeenCalledWith(OWN_PEER_ID, undefined, OWN_TENANT_ID)
    })

    cleanup()
    launchSpy.mockClear()
    openRemoteSpy.mockClear()

    renderWithProviders(
      <DeviceInspectorDrawer
        device={CROSS_PEER}
        peer={null}
        tenantId={OWN_TENANT_ID}
        open
        onOpenChange={() => {}}
      />,
      'en',
    )

    const browserBtn = screen.getByTestId('inspector-remote-browser-btn')
    expect(browserBtn).toHaveTextContent('Open in Browser')
    fireEvent.click(browserBtn)
    await waitFor(() => {
      expect(openRemoteSpy).toHaveBeenCalledWith(CROSS_MAC_ID, undefined, FOREIGN_TENANT_ID)
    })
    expect(launchSpy).not.toHaveBeenCalled()
  })

  it('SuperadminPage launches cmd_launch_native_viewer with tenantId on cross-account and Guest rows and falls back to browser only on spawn error', async () => {
    const GUEST_TENANT_ID = '6b21248300000000000000f1'
    const GUEST_ID = '6b2127850c89c89734166901'
    const GUEST_PEER: DesktopDeviceItem = {
      id: GUEST_ID,
      name: 'kiosk-lobby-win11',
      display_name: 'Kiosk Lobby Win11',
      os: 'Windows 11 Enterprise',
      version: '9.6.0',
      agent_version: '9.6.0',
      status: 'online',
      presence: 'online',
      is_online: true,
      reachable: false,
      is_self: false,
      overlay_ip: null,
      tenant_id: GUEST_TENANT_ID,
      is_guest: true,
      is_cross_tenant: true,
    }

    vi.spyOn(mockDesktopApi.daemon, 'getDevicesPage').mockImplementation(async (_p, _pp, scope) => ({
      org: 'primary',
      items: scope === 'all' ? [ONLINE_PEER, CROSS_PEER, GUEST_PEER] : [ONLINE_PEER],
      total: scope === 'all' ? 3 : 1,
      page: 1,
      per_page: 100,
      total_pages: 1,
      superadmin_device: true,
    }))

    const launchSpy = vi
      .spyOn(mockDesktopApi.daemon, 'launchNativeViewer')
      .mockResolvedValueOnce({
        session_key: `${FOREIGN_TENANT_ID}:${CROSS_MAC_ID}`,
        launch_gen: 1,
        viewer_path: 'mock://meshharbor-viewer',
      })
      .mockRejectedValueOnce(new Error('Failed to spawn native viewer: ENOENT'))

    const openRemoteSpy = vi
      .spyOn(mockDesktopApi.daemon, 'openRemote')
      .mockResolvedValue({ surface: 'browser' })

    renderWithProviders(<SuperadminPage />, 'en')
    await waitFor(() => {
      expect(screen.getByTestId(`superadmin-remote-${CROSS_MAC_ID}`)).toBeInTheDocument()
      expect(screen.getByTestId(`superadmin-remote-${GUEST_ID}`)).toBeInTheDocument()
    })

    // Cross-account row launches native viewer cleanly with tenantId
    fireEvent.click(screen.getByTestId(`superadmin-remote-${CROSS_MAC_ID}`))
    await waitFor(() => {
      expect(launchSpy).toHaveBeenCalledWith({
        agentId: CROSS_MAC_ID,
        agentName: 'Chentao Mac mini',
        tenantId: FOREIGN_TENANT_ID,
        audioEnabled: true,
      })
    })
    expect(openRemoteSpy).not.toHaveBeenCalled()

    // Guest row falls back to browser remote with tenantId on spawn error
    fireEvent.click(screen.getByTestId(`superadmin-remote-${GUEST_ID}`))
    await waitFor(() => {
      expect(launchSpy).toHaveBeenCalledWith({
        agentId: GUEST_ID,
        agentName: 'Kiosk Lobby Win11',
        tenantId: GUEST_TENANT_ID,
        audioEnabled: true,
      })
      expect(openRemoteSpy).toHaveBeenCalledWith(GUEST_ID, undefined, GUEST_TENANT_ID)
    })
  })

  it('useDesktopBridge surfaces concise rc-state toasts, drops stale launch_gen, and skips refetch churn on 1 Hz stats', async () => {
    const listeners = new Map<EventHubTopic, (payload: unknown) => void>()
    vi.spyOn(mockDesktopApi.lifecycle, 'subscribeEvent').mockImplementation(
      async (topic, handler) => {
        listeners.set(topic, handler)
        return () => {
          listeners.delete(topic)
        }
      },
    )
    vi.spyOn(mockDesktopApi.lifecycle, 'resyncEventHub').mockResolvedValue({
      generation: 1,
      connected: true,
      recent: [],
    })
    vi.spyOn(mockDesktopApi.lifecycle, 'allocateDocGen').mockResolvedValue(1)
    vi.spyOn(mockDesktopApi.lifecycle, 'reportReady').mockResolvedValue(null)

    const { qc } = renderWithProviders(<BridgeHarness />, 'en')
    const invalidateSpy = vi.spyOn(qc, 'invalidateQueries')

    await waitFor(() => {
      expect(listeners.has('rc-state')).toBe(true)
    })

    // Register active session friendly name via normal launcher
    vi.spyOn(mockDesktopApi.daemon, 'launchNativeViewer').mockResolvedValue({
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 10,
      viewer_path: 'mock://meshharbor-viewer',
    })
    await launchRemoteControlSession({
      agentId: OWN_PEER_ID,
      agentName: 'MacBook Pro M4',
      tenantId: OWN_TENANT_ID,
    })

    const emitRc = (payload: unknown) => {
      act(() => {
        listeners.get('rc-state')?.(payload)
      })
    }

    // P2-01: Stale generation (gen 9 < registered gen 10) MUST be dropped BEFORE gen 10 emits any event!
    emitRc({
      event: 'state',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 9,
      state: 'connected',
      detail: 'stale gen connected',
    })
    expect(screen.queryByText(/Connected to MacBook Pro M4/i)).toBeNull()

    // 1 Hz stats telemetry must NOT invalidate queries or show toasts
    invalidateSpy.mockClear()
    emitRc({
      event: 'stats',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 10,
      fps: 60,
      rtt_ms: 8.2,
    })
    expect(invalidateSpy).not.toHaveBeenCalled()

    // Consent pending shows concise waiting toast with device name
    emitRc({
      event: 'state',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 10,
      state: 'consent_pending',
      detail: 'awaiting approval',
    })
    expect(
      await screen.findByText(/Waiting for MacBook Pro M4 to approve remote access/i),
    ).toBeInTheDocument()

    // Connected shows concise connected toast
    emitRc({
      event: 'state',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 10,
      state: 'connected',
      detail: 'ready',
    })
    expect(await screen.findByText(/Connected to MacBook Pro M4/i)).toBeInTheDocument()

    // P2-03: consent_timeout must report timeout, NOT declined!
    emitRc({
      event: 'error',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 10,
      code: 'consent_timeout',
      message: 'consent prompt timed out',
    })
    expect(await screen.findByText(/Remote connection timed out/i)).toBeInTheDocument()
    expect(screen.queryByText(/declined/i)).toBeNull()

    // Current generation error strips forbidden v1/v2 jargon cleanly
    emitRc({
      event: 'error',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 10,
      code: 'transport_lost',
      message: 'v2 transport channel closed',
    })
    const errToast = await screen.findByText(/Remote session failed/i)
    expect(errToast.textContent).not.toMatch(/\bv[12]\b/i)

    // P2-01: Closed event arriving BEFORE late launch response prevents resurrecting dead gen 11
    emitRc({
      event: 'state',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 11,
      state: 'closed',
      detail: 'early exit',
    })
    vi.spyOn(mockDesktopApi.daemon, 'launchNativeViewer').mockResolvedValueOnce({
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 11,
      viewer_path: 'mock://meshharbor-viewer',
    })
    await launchRemoteControlSession({
      agentId: OWN_PEER_ID,
      agentName: 'Ghost Session',
      tenantId: OWN_TENANT_ID,
    })
    emitRc({
      event: 'state',
      session_key: `${OWN_TENANT_ID}:${OWN_PEER_ID}`,
      launch_gen: 11,
      state: 'connected',
      detail: 'late event for closed gen',
    })
    expect(screen.queryByText(/Connected to Ghost Session/i)).toBeNull()
  })
})
