// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * macOS Sequoia translucent-feel Source List Sidebar for MeshHarbor 9.0.0.
 *
 * - Tier 1 recessed sidebar ground (`--mh-sidebar`).
 * - Instant Frame-0 active highlight (`selectedRoute`), subtle spinner only when
 *   React 19 concurrent transition is still committing.
 * - Game Boost is strictly omitted on macOS / Linux (`windowsOnly`).
 */
import { useMemo } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Loader2, Search } from 'lucide-react'
import {
  desktopApi,
  isMacDesktop,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
} from '@/platform'
import { formatDisplayVersion } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import {
  getVisibleDesktopRoutes,
  type DesktopRouteId,
  type DesktopRouteMeta,
  type NavSectionId,
} from './routes'
import { useDesktopRouter } from './RouterContext'

export interface SidebarProps {
  onOpenPalette: () => void
  onNavigateComplete?: () => void
}

export function Sidebar({ onOpenPalette, onNavigateComplete }: SidebarProps) {
  const { tr } = useI18n()
  const {
    selectedRoute,
    committedRoute,
    isRoutePending,
    gameBoostSupported,
    safeBrowserSupported,
    superadminDevice,
    navigate,
  } = useDesktopRouter()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const macLike = isMacDesktop()

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    refetchInterval: visible ? 10_000 : false,
    staleTime: 6_000,
  })

  const accountQuery = useQuery({
    queryKey: queryKeys.daemon.accountState(epoch),
    queryFn: () => desktopApi.daemon.getAccountState(),
    refetchInterval: visible ? 15_000 : false,
    staleTime: 8_000,
  })

  const consentsQuery = useQuery({
    queryKey: queryKeys.daemon.pendingConsents(epoch),
    queryFn: () => desktopApi.daemon.getPendingConsents(),
    refetchInterval: visible ? 8_000 : false,
    staleTime: 4_000,
  })

  const routes = useMemo(
    () => getVisibleDesktopRoutes(gameBoostSupported, safeBrowserSupported, superadminDevice),
    [gameBoostSupported, safeBrowserSupported, superadminDevice],
  )

  const sections = useMemo(() => {
    const groups: Array<{ id: Exclude<NavSectionId, 'footer'>; label: string; items: DesktopRouteMeta[] }> = [
      { id: 'network', label: tr('网络与连接', 'Network'), items: [] },
      { id: 'workspace', label: tr('协作与传输', 'Workspace'), items: [] },
      { id: 'operations', label: tr('算力与监控', 'Operations'), items: [] },
    ]
    for (const r of routes) {
      const bucket = groups.find((g) => g.id === r.section)
      if (bucket) bucket.items.push(r)
    }
    return groups.filter((g) => g.items.length > 0)
  }, [routes, tr])

  const footerRoutes = useMemo(() => routes.filter((r) => r.section === 'footer'), [routes])

  const status = statusQuery.data
  const account = accountQuery.data
  const pendingConsentCount = consentsQuery.data?.length ?? 0

  const versionTag = formatDisplayVersion(status?.agent_version || '9.0.0') || '9'
  const signedInEmail =
    account?.account?.email ||
    account?.email ||
    account?.account?.display_name ||
    null
  const isSignedIn = Boolean(account?.signed_in || account?.mode === 'signedIn' || status?.personal_enrolled)
  const isControlOnline = Boolean(
    status?.control_connected || status?.control_plane_state === 'connected' || status?.connected,
  )

  const renderNavItem = (item: DesktopRouteMeta) => {
    const Icon = item.icon
    const isActive = selectedRoute === item.id
    const isSwitching = isRoutePending && isActive && committedRoute !== item.id
    const showBadge = item.id === 'overview' && pendingConsentCount > 0

    return (
      <button
        key={item.id}
        type="button"
        onClick={() => {
          navigate(item.id)
          onNavigateComplete?.()
        }}
        data-testid={`nav-${item.id}`}
        data-active={isActive ? 'true' : 'false'}
        aria-current={isActive ? 'page' : undefined}
        className={cn(
          'group flex w-full items-center gap-2.5 rounded-[8px] px-2.5 py-[7px] text-[13px] leading-[1.2] transition-colors duration-100',
          isActive
            ? 'bg-[var(--mh-tonal-primary)] font-semibold text-[var(--mh-primary-ink)]'
            : 'font-medium text-[var(--mh-ink-secondary)] hover:bg-[var(--mh-tonal-neutral)] hover:text-[var(--mh-ink)]',
        )}
      >
        <Icon
          className={cn(
            'h-[16px] w-[16px] shrink-0 transition-colors',
            isActive
              ? 'text-[var(--mh-primary)]'
              : 'text-[var(--mh-ink-muted)] group-hover:text-[var(--mh-ink)]',
          )}
          strokeWidth={isActive ? 2 : 1.75}
        />
        <span className="min-w-0 flex-1 truncate text-left">
          {tr(item.titleZh, item.titleEn)}
        </span>
        {isSwitching ? (
          <Loader2
            className="h-3.5 w-3.5 shrink-0 text-[var(--mh-primary)] mh-spin"
            aria-hidden="true"
          />
        ) : showBadge ? (
          <span className="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-[var(--mh-warning)] px-1.5 text-[10.5px] font-semibold text-white mh-tabular">
            {pendingConsentCount}
          </span>
        ) : null}
      </button>
    )
  }

  return (
    <aside
      aria-label={tr('主导航', 'Primary navigation')}
      data-testid="desktop-sidebar"
      className={cn(
        'flex h-full w-[208px] xl:w-[224px] shrink-0 flex-col border-r border-[var(--mh-hairline)]',
        'bg-[var(--mh-sidebar)] select-none',
      )}
    >
      {/* Brand Lockup */}
      <div className="flex items-center gap-2.5 px-3.5 pb-2.5 pt-3.5">
        <img
          src="/logo.svg"
          alt="MeshHarbor"
          className="h-7 w-7 shrink-0 rounded-[7px] shadow-[var(--mh-btn-shadow)]"
        />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5">
            <span className="truncate text-[14px] font-semibold tracking-[-0.015em] text-[var(--mh-ink)]">
              MeshHarbor
            </span>
            <span className="rounded-[5px] bg-[var(--mh-tonal-neutral)] px-1.5 py-[1px] text-[10.5px] font-semibold text-[var(--mh-ink-secondary)] mh-tabular">
              {versionTag}
            </span>
          </div>
          <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-[var(--mh-ink-muted)]">
            <span
              className={cn(
                'h-[6px] w-[6px] shrink-0 rounded-full',
                isControlOnline
                  ? 'bg-[var(--mh-success)]'
                  : status?.service_running
                    ? 'bg-[var(--mh-warning)]'
                    : 'bg-[var(--mh-ink-muted)]',
              )}
            />
            <span
              title={
                status?.device_name ||
                (isControlOnline ? tr('已连接', 'Connected') : tr('本机就绪', 'Local Ready'))
              }
              className="truncate"
            >
              {status?.device_name ||
                (isControlOnline ? tr('已连接', 'Connected') : tr('本机就绪', 'Local Ready'))}
            </span>
          </div>
        </div>
      </div>

      {/* Quick Jump Spotlight Trigger */}
      <div className="px-3 pb-2.5">
        <button
          type="button"
          onClick={onOpenPalette}
          data-testid="sidebar-command-trigger"
          className={cn(
            'flex w-full items-center gap-2 rounded-[8px] border border-[var(--mh-hairline)]',
            'bg-[var(--mh-surface)]/80 px-2.5 py-[6px] text-[12.5px] text-[var(--mh-ink-muted)]',
            'shadow-[var(--mh-btn-shadow)] transition-colors hover:border-[var(--mh-border-strong)] hover:text-[var(--mh-ink)]',
          )}
        >
          <Search className="h-3.5 w-3.5 shrink-0" strokeWidth={1.85} />
          <span className="min-w-0 flex-1 truncate text-left">{tr('快速跳转…', 'Quick Jump…')}</span>
          <kbd className="rounded-[4px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-1 py-[1px] text-[10px] font-medium text-[var(--mh-ink-muted)] mh-mono">
            {macLike ? '⌘K' : 'Ctrl K'}
          </kbd>
        </button>
      </div>

      {/* Main Scrollable Navigation Sections */}
      <nav className="flex-1 space-y-4 overflow-y-auto px-2.5 py-1 mh-scroll">
        {sections.map((section) => (
          <div key={section.id}>
            <div className="px-2.5 pb-1 text-[10.5px] font-semibold uppercase tracking-[0.05em] text-[var(--mh-ink-muted)]">
              {section.label}
            </div>
            <div className="space-y-0.5">{section.items.map(renderNavItem)}</div>
          </div>
        ))}
      </nav>

      {/* Bottom Account & Settings Rail */}
      <div className="border-t border-[var(--mh-hairline)] px-2.5 py-2.5">
        <div className="space-y-0.5">
          {footerRoutes.map((item) => {
            if (item.id !== 'account') return renderNavItem(item)
            const isActive = selectedRoute === 'account'
            const Icon = item.icon
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  navigate('account' as DesktopRouteId)
                  onNavigateComplete?.()
                }}
                data-testid="nav-account"
                data-active={isActive ? 'true' : 'false'}
                aria-current={isActive ? 'page' : undefined}
                className={cn(
                  'group flex w-full items-center gap-2.5 rounded-[8px] px-2.5 py-[7px] text-left transition-colors duration-100',
                  isActive
                    ? 'bg-[var(--mh-tonal-primary)] text-[var(--mh-primary-ink)]'
                    : 'text-[var(--mh-ink-secondary)] hover:bg-[var(--mh-tonal-neutral)] hover:text-[var(--mh-ink)]',
                )}
              >
                <Icon
                  className={cn(
                    'h-[17px] w-[17px] shrink-0',
                    isActive ? 'text-[var(--mh-primary)]' : 'text-[var(--mh-ink-muted)]',
                  )}
                  strokeWidth={1.8}
                />
                <div className="min-w-0 flex-1">
                  <div
                    title={
                      isSignedIn
                        ? signedInEmail || tr('已登录账号', 'Signed In')
                        : tr('登录账号', 'Sign In')
                    }
                    className="truncate text-[12.5px] font-semibold leading-[1.2]"
                  >
                    {isSignedIn
                      ? signedInEmail || tr('已登录账号', 'Signed In')
                      : tr('登录账号', 'Sign In')}
                  </div>
                  <div className="truncate text-[10.5px] text-[var(--mh-ink-muted)]">
                    {isSignedIn
                      ? tr('账号与临时邀请', 'Account & Invites')
                      : tr('连接团队与设备', 'Connect devices')}
                  </div>
                </div>
              </button>
            )
          })}
        </div>
      </div>
    </aside>
  )
}
