// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Main Sequoia Split-View Shell hosting all 12 Desktop screens.
 *
 * - Lazy-loaded feature modules with `<Suspense fallback={<LoadingShell />}>`
 *   and per-route + per-account-epoch `<ErrorBoundary>`.
 * - Global keyboard shortcuts: `⌘K` / `Ctrl+K` Command Palette, `⌘1..9` route
 *   switching, `⌘,` Settings.
 */
import { lazy, Suspense, useEffect, useState } from 'react'
import { useAccountEpoch } from '@/platform'
import { useI18n } from '@/lib/i18n'
import { ErrorBoundary, LoadingShell } from '@/design-system'
import { CommandPalette } from './CommandPalette'
import { getVisibleDesktopRoutes, type DesktopRouteId } from './routes'
import { useDesktopRouter } from './RouterContext'
import { Sidebar } from './Sidebar'
import { TopBar } from './TopBar'
import { useDesktopBridge } from './useDesktopBridge'
import { terminalStreamManager } from '@/features/terminal/engine/terminalStreamManager'

const OverviewPage = lazy(() => import('@/features/overview/OverviewPage'))
const DevicesPage = lazy(() => import('@/features/devices/DevicesPage'))
const TerminalPage = lazy(() => import('@/features/terminal/TerminalPage'))
const VpnPage = lazy(() => import('@/features/vpn/VpnPage'))
const GameBoostPage = lazy(() => import('@/features/game-boost/GameBoostPage'))
const SafeBrowserPage = lazy(() => import('@/features/safe-browser/SafeBrowserPage'))
const ForwardsPage = lazy(() => import('@/features/forwards/ForwardsPage'))
const QuickDropPage = lazy(() => import('@/features/quickdrop/QuickDropPage'))
const ClipboardPage = lazy(() => import('@/features/clipboard/ClipboardPage'))
const SharingPage = lazy(() => import('@/features/sharing/SharingPage'))
const GpuPage = lazy(() => import('@/features/gpu/GpuPage'))
const AlertsPage = lazy(() => import('@/features/alerts/AlertsPage'))
const SuperadminPage = lazy(() => import('@/features/superadmin/SuperadminPage'))
const AccountPage = lazy(() => import('@/features/account/AccountPage'))
const SettingsPage = lazy(() => import('@/features/settings/SettingsPage'))

let routesPreloaded = false
function preloadFrequentRoutes() {
  if (routesPreloaded) return
  routesPreloaded = true
  void import('@/features/devices/DevicesPage')
  void import('@/features/terminal/TerminalPage')
  void import('@/features/vpn/VpnPage')
  void import('@/features/gpu/GpuPage')
  void import('@/features/settings/SettingsPage')
}

function renderActiveScreen(
  route: DesktopRouteId,
  superadminDevice: boolean,
  tr: (zh: string, en: string) => string,
) {
  switch (route) {
    case 'overview':
      return <OverviewPage />
    case 'devices':
      return <DevicesPage />
    case 'terminal':
      return <TerminalPage />
    case 'vpn':
      return <VpnPage />
    case 'game-boost':
      return <GameBoostPage />
    case 'safe-browser':
      return <SafeBrowserPage />
    case 'forwards':
      return <ForwardsPage />
    case 'quickdrop':
      return <QuickDropPage />
    case 'clipboard':
      return <ClipboardPage />
    case 'sharing':
      return <SharingPage />
    case 'gpu':
      return <GpuPage />
    case 'alerts':
      return <AlertsPage />
    case 'superadmin':
      return superadminDevice ? (
        <SuperadminPage />
      ) : (
        <LoadingShell label={tr('正在校验设备权限…', 'Verifying device access…')} />
      )
    case 'account':
      return <AccountPage />
    case 'settings':
      return <SettingsPage />
    default:
      return <OverviewPage />
  }
}

export function AppShell() {
  useDesktopBridge()

  const {
    committedRoute,
    gameBoostSupported,
    safeBrowserSupported,
    superadminDevice,
    navigate,
  } = useDesktopRouter()
  const { tr } = useI18n()
  const epoch = useAccountEpoch()
  const [paletteOpen, setPaletteOpen] = useState(false)
  const [narrowNavOpen, setNarrowNavOpen] = useState(false)

  // Route-independent TerminalStreamManager epoch fence: lives OUTSIDE route
  // mount boundaries so navigating Terminal -> Devices -> VPN -> Terminal keeps
  // every stream intact, while account switch / sign-out disposes all streams immediately!
  useEffect(() => {
    terminalStreamManager.disposeForAccountEpoch(epoch, 'account_epoch_fence')
  }, [epoch])

  // Warm-preload top frequent lazy screens during idle time so first clicks commit < 25ms.
  useEffect(() => {
    const win = window as Window & {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number
      cancelIdleCallback?: (id: number) => void
    }
    if (typeof win.requestIdleCallback === 'function') {
      const id = win.requestIdleCallback(() => preloadFrequentRoutes(), { timeout: 600 })
      return () => win.cancelIdleCallback?.(id)
    }
    const timer = window.setTimeout(() => preloadFrequentRoutes(), 120)
    return () => window.clearTimeout(timer)
  }, [])

  // Global macOS / Windows keyboard shortcuts (`⌘K` / `Ctrl+K`, `⌘1..9`, `⌘,`).
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey) || e.altKey) return
      const key = e.key.toLowerCase()
      if (key === 'k') {
        e.preventDefault()
        setPaletteOpen((prev) => !prev)
        return
      }
      // Do not hijack digit / comma shortcuts while typing inside an input.
      const target = e.target as HTMLElement | null
      if (
        target &&
        (target.tagName === 'INPUT' ||
          target.tagName === 'TEXTAREA' ||
          target.tagName === 'SELECT' ||
          target.isContentEditable)
      ) {
        return
      }
      if (key === ',') {
        e.preventDefault()
        navigate('settings')
        return
      }
      if (/^[1-9]$/.test(key)) {
        const match = getVisibleDesktopRoutes(
          gameBoostSupported,
          safeBrowserSupported,
          superadminDevice,
        ).find((r) => r.shortcutDigit === key)
        if (match) {
          e.preventDefault()
          navigate(match.id)
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [gameBoostSupported, safeBrowserSupported, superadminDevice, navigate])

  return (
    <div
      data-testid="desktop-app-shell"
      className="relative flex h-screen w-screen overflow-hidden bg-[var(--mh-canvas)] text-[var(--mh-ink)]"
    >
      {/* Desktop persistent sidebar (>= 900px / lg) */}
      <div className="hidden h-full shrink-0 lg:flex">
        <Sidebar onOpenPalette={() => setPaletteOpen(true)} />
      </div>

      {/* Narrow / high-zoom collapsible sidebar overlay (< 900px) */}
      {narrowNavOpen ? (
        <div className="fixed inset-0 z-40 flex lg:hidden" data-testid="narrow-sidebar-overlay">
          <div
            className="fixed inset-0 bg-black/35 backdrop-blur-[2px]"
            onClick={() => setNarrowNavOpen(false)}
          />
          <div className="relative z-10 flex h-full shadow-[var(--mh-overlay-shadow)]">
            <Sidebar
              onOpenPalette={() => {
                setNarrowNavOpen(false)
                setPaletteOpen(true)
              }}
              onNavigateComplete={() => setNarrowNavOpen(false)}
            />
          </div>
        </div>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <TopBar onToggleNarrowNav={() => setNarrowNavOpen((prev) => !prev)} />

        <main
          data-testid={`screen-${committedRoute}`}
          className="flex min-w-0 flex-1 flex-col overflow-y-auto overflow-x-hidden bg-[var(--mh-canvas)] mh-scroll"
        >
          <div className="flex min-h-full w-full flex-1 flex-col px-4 py-4 sm:px-5 sm:py-5 lg:px-6">
            <ErrorBoundary
              resetKeys={[committedRoute, epoch]}
              title={tr('该页面渲染遇到异常', 'This screen encountered an error')}
              retryLabel={tr('重试加载', 'Reload Screen')}
            >
              <Suspense
                fallback={
                  <LoadingShell
                    label={tr('正在准备页面…', 'Preparing screen…')}
                  />
                }
              >
                <div key={`${committedRoute}:${epoch}`} className="flex min-h-full min-w-0 flex-1 flex-col">
                  {renderActiveScreen(committedRoute, superadminDevice, tr)}
                </div>
              </Suspense>
            </ErrorBoundary>
          </div>
        </main>
      </div>

      <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />
    </div>
  )
}
