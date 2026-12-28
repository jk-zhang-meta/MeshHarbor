// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Frosted Sequoia Window Toolbar for MeshHarbor 9.0.0 Desktop.
 *
 * Displays active route title (Frame 0), non-blocking transition spinner,
 * quick Web Console handoff, instant Light/Dark switch, and ZH/EN switcher.
 */
import { ExternalLink, Loader2, Menu, Moon, Sun } from 'lucide-react'
import { desktopApi } from '@/platform'
import { useI18n } from '@/lib/i18n'
import { useTheme } from '@/lib/theme'
import { cn } from '@/lib/cn'
import { useToast } from '@/design-system'
import { getRouteMeta } from './routes'
import { useDesktopRouter } from './RouterContext'

export interface TopBarProps {
  onToggleNarrowNav?: () => void
}

export function TopBar({ onToggleNarrowNav }: TopBarProps) {
  const { tr, locale, setLocale } = useI18n()
  const { isDark, toggleTheme } = useTheme()
  const { selectedRoute, isRoutePending } = useDesktopRouter()
  const toast = useToast()

  const meta = getRouteMeta(selectedRoute)
  const RouteIcon = meta.icon

  return (
    <header
      data-testid="desktop-topbar"
      className={cn(
        'sticky top-0 z-20 flex h-[50px] shrink-0 items-center justify-between gap-3',
        'border-b border-[var(--mh-hairline)] bg-[var(--mh-topbar)] px-5 backdrop-blur-md',
      )}
    >
      {/* Left: Narrow Menu Trigger + Frame-0 Route Title + Non-blocking Transition Indicator */}
      <div className="flex min-w-0 items-center gap-2.5">
        {onToggleNarrowNav ? (
          <button
            type="button"
            onClick={onToggleNarrowNav}
            data-testid="topbar-narrow-nav-toggle"
            aria-label={tr('打开导航菜单', 'Toggle navigation menu')}
            className={cn(
              'inline-flex h-[30px] w-[30px] shrink-0 items-center justify-center rounded-[7px] lg:hidden',
              'border border-[var(--mh-hairline)] bg-[var(--mh-surface)] text-[var(--mh-ink-secondary)]',
              'shadow-[var(--mh-btn-shadow)] hover:bg-[var(--mh-surface-hover)] hover:text-[var(--mh-ink)]',
            )}
          >
            <Menu className="h-4 w-4" strokeWidth={1.9} />
          </button>
        ) : null}
        <RouteIcon
          className="h-[17px] w-[17px] shrink-0 text-[var(--mh-ink-secondary)]"
          strokeWidth={1.85}
        />
        <h1
          data-testid="topbar-route-title"
          className="truncate text-[15px] font-semibold tracking-[-0.015em] text-[var(--mh-ink)]"
        >
          {tr(meta.titleZh, meta.titleEn)}
        </h1>
        {isRoutePending ? (
          <span
            data-testid="route-transition-indicator"
            className="inline-flex items-center gap-1 rounded-full bg-[var(--mh-tonal-primary)] px-2 py-0.5 text-[11px] font-medium text-[var(--mh-primary-ink)]"
          >
            <Loader2 className="h-3 w-3 mh-spin" />
            {tr('加载中…', 'Loading…')}
          </span>
        ) : null}
      </div>

      {/* Right: Clean Sequoia Controls */}
      <div className="flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          onClick={() =>
            void desktopApi.daemon.openWebConsole().catch((err) => {
              toast.error(
                err instanceof Error
                  ? err.message
                  : tr('无法打开 Web 控制台，请先登录主账号', 'Failed to open Web Console'),
              )
            })
          }
          data-testid="topbar-web-console"
          title={tr('打开 Web 控制台', 'Open Web Console')}
          className={cn(
            'inline-flex h-[30px] items-center gap-1.5 rounded-[7px] border border-[var(--mh-hairline)]',
            'bg-[var(--mh-surface)] px-2.5 text-[12px] font-medium text-[var(--mh-ink-secondary)]',
            'shadow-[var(--mh-btn-shadow)] transition-colors hover:border-[var(--mh-border-strong)] hover:bg-[var(--mh-surface-hover)] hover:text-[var(--mh-ink)]',
          )}
        >
          <ExternalLink className="h-3.5 w-3.5" strokeWidth={1.8} />
          <span className="hidden sm:inline">{tr('Web 控制台', 'Web Console')}</span>
        </button>

        <button
          type="button"
          onClick={() => setLocale(locale === 'zh-CN' ? 'en' : 'zh-CN')}
          data-testid="topbar-locale-toggle"
          title={tr('切换语言 (中文 / English)', 'Switch language (中文 / English)')}
          className={cn(
            'inline-flex h-[30px] min-w-[36px] items-center justify-center rounded-[7px] border border-[var(--mh-hairline)]',
            'bg-[var(--mh-surface)] px-2 text-[12px] font-semibold text-[var(--mh-ink-secondary)]',
            'shadow-[var(--mh-btn-shadow)] transition-colors hover:border-[var(--mh-border-strong)] hover:bg-[var(--mh-surface-hover)] hover:text-[var(--mh-ink)]',
          )}
        >
          {locale === 'zh-CN' ? '中' : 'EN'}
        </button>

        <button
          type="button"
          onClick={toggleTheme}
          data-testid="topbar-theme-toggle"
          aria-label={isDark ? tr('切换浅色主题', 'Switch to light theme') : tr('切换深色主题', 'Switch to dark theme')}
          title={isDark ? tr('切换浅色外观', 'Light Appearance') : tr('切换深色外观', 'Dark Appearance')}
          className={cn(
            'inline-flex h-[30px] w-[30px] items-center justify-center rounded-[7px] border border-[var(--mh-hairline)]',
            'bg-[var(--mh-surface)] text-[var(--mh-ink-secondary)]',
            'shadow-[var(--mh-btn-shadow)] transition-colors hover:border-[var(--mh-border-strong)] hover:bg-[var(--mh-surface-hover)] hover:text-[var(--mh-ink)]',
          )}
        >
          {isDark ? (
            <Sun className="h-3.5 w-3.5 text-[var(--mh-warning-ink)]" strokeWidth={1.9} />
          ) : (
            <Moon className="h-3.5 w-3.5" strokeWidth={1.9} />
          )}
        </button>
      </div>
    </header>
  )
}
