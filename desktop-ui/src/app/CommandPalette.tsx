// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Spotlight-style Command Palette (`⌘K` / `Ctrl+K`) for MeshHarbor 9.0.0 Desktop.
 *
 * Provides instant keyboard navigation across all screens, live devices (jump
 * to inspector or launch remote control), and quick system actions.
 */
import { useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import * as RadixDialog from '@radix-ui/react-dialog'
import { useQuery } from '@tanstack/react-query'
import {
  CornerDownLeft,
  ExternalLink,
  Languages,
  Monitor,
  Moon,
  RefreshCw,
  Search,
  Sun,
  TerminalSquare,
  User,
} from 'lucide-react'
import {
  desktopApi,
  getAccountEpoch,
  launchRemoteControlSession,
  queryKeys,
  useAccountEpoch,
  type DesktopDeviceItem,
} from '@/platform'
import { useI18n } from '@/lib/i18n'
import { useTheme } from '@/lib/theme'
import { cn } from '@/lib/cn'
import { Badge, OsIcon, useToast } from '@/design-system'
import {
  formatCrossTenantOwnerLabel,
  formatCrossTenantOwnerTooltip,
} from '@/features/devices/DeviceInspectorDrawer'
import { getVisibleDesktopRoutes } from './routes'
import { useDesktopRouter } from './RouterContext'

export interface CommandPaletteProps {
  open: boolean
  onOpenChange: (open: boolean) => void
}

interface PaletteItem {
  id: string
  group: 'pages' | 'devices' | 'actions'
  label: string
  ownerBadge?: string
  ownerTooltip?: string
  subtitle?: string
  keywords: string
  iconNode: React.ReactNode
  shortcut?: string
  onSelect: () => void
}

export function CommandPalette({ open, onOpenChange }: CommandPaletteProps) {
  const { tr, locale, setLocale } = useI18n()
  const { isDark, toggleTheme } = useTheme()
  const { navigate, gameBoostSupported, safeBrowserSupported } = useDesktopRouter()
  const toast = useToast()
  const epoch = useAccountEpoch()

  const [query, setQuery] = useState('')
  const deferredQuery = useDeferredValue(query)
  const [activeIndex, setActiveIndex] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const openerRef = useRef<HTMLElement | null>(null)
  const wasOpenRef = useRef(false)
  if (open && !wasOpenRef.current) {
    if (typeof document !== 'undefined' && document.activeElement instanceof HTMLElement) {
      openerRef.current = document.activeElement
    }
  }
  wasOpenRef.current = open

  // Read cached devices without forcing extra network traffic when closed.
  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devices(epoch),
    queryFn: () => desktopApi.daemon.getDevices(),
    enabled: open,
    staleTime: 15_000,
  })

  const items = useMemo<PaletteItem[]>(() => {
    const out: PaletteItem[] = []
    const routes = getVisibleDesktopRoutes(gameBoostSupported, safeBrowserSupported)

    for (const r of routes) {
      const Icon = r.icon
      out.push({
        id: `route:${r.id}`,
        group: 'pages',
        label: tr(r.titleZh, r.titleEn),
        subtitle: tr(r.titleEn, r.titleZh),
        keywords: `${r.titleZh} ${r.titleEn} ${r.id} ${r.keywords.join(' ')}`.toLowerCase(),
        iconNode: <Icon className="h-4 w-4 shrink-0 text-[var(--mh-ink-secondary)]" strokeWidth={1.75} />,
        shortcut: r.shortcutDigit ? `⌘${r.shortcutDigit}` : r.id === 'settings' ? '⌘,' : undefined,
        onSelect: () => {
          navigate(r.id)
          onOpenChange(false)
        },
      })
    }

    const devices: DesktopDeviceItem[] = devicesQuery.data ?? []
    for (const dev of devices) {
      const displayName = dev.display_name || dev.name || dev.id
      const isOnline = dev.is_online !== false && dev.status !== 'offline'
      const isCrossTenant = Boolean(dev.is_cross_tenant)
      const ownerLabel = isCrossTenant
        ? (formatCrossTenantOwnerLabel(dev) ?? tr('其他账号', 'Other account'))
        : undefined
      const ownerTooltip = isCrossTenant ? formatCrossTenantOwnerTooltip(dev, tr) : undefined
      const ownerKeywords = [
        dev.owner_username ?? '',
        dev.owner_display_name ?? '',
        dev.tenant_name ?? '',
      ].join(' ')
      const tenantSubtitle =
        isCrossTenant &&
        dev.tenant_name &&
        dev.tenant_name !== ownerLabel &&
        dev.tenant_name !== dev.owner_username
          ? dev.tenant_name
          : null

      out.push({
        id: `device:${dev.id}`,
        group: 'devices',
        label: displayName,
        ownerBadge: ownerLabel,
        ownerTooltip,
        subtitle: [
          !isCrossTenant ? dev.overlay_ip : null,
          tenantSubtitle,
          dev.city || dev.country_code,
          isOnline ? tr('在线', 'Online') : tr('离线', 'Offline'),
        ]
          .filter(Boolean)
          .join(' · '),
        keywords: `${displayName} ${dev.name} ${dev.overlay_ip ?? ''} ${dev.os ?? ''} ${ownerKeywords} ${(dev.tags ?? []).join(' ')}`.toLowerCase(),
        iconNode: <OsIcon os={dev.os} size={16} className="shrink-0 text-[var(--mh-ink-secondary)]" />,
        onSelect: () => {
          navigate('devices', { select: dev.id })
          onOpenChange(false)
        },
      })
      if (isOnline && !dev.is_self) {
        out.push({
          id: `remote:${dev.id}`,
          group: 'devices',
          label: tr(`远程控制 · ${displayName}`, `Remote Control · ${displayName}`),
          ownerBadge: ownerLabel,
          ownerTooltip,
          subtitle: isCrossTenant
            ? [tenantSubtitle, dev.city || dev.country_code, tr('跨账号远控', 'Cross-account remote')]
                .filter(Boolean)
                .join(' · ')
            : (dev.overlay_ip ?? dev.id),
          keywords: `remote control 远程 远控 ${displayName} ${dev.name} ${dev.overlay_ip ?? ''} ${ownerKeywords}`.toLowerCase(),
          iconNode: <Monitor className="h-4 w-4 shrink-0 text-[var(--mh-primary-ink)]" strokeWidth={1.75} />,
          onSelect: () => {
            onOpenChange(false)
            const startEpoch = getAccountEpoch()
            void launchRemoteControlSession({
              agentId: dev.id,
              agentName: displayName,
              tenantId: dev.tenant_id ?? undefined,
              audioEnabled: true,
            })
              .then((outcome) => {
                if (outcome.stale || getAccountEpoch() !== startEpoch) return
                toast.success(
                  outcome.surface === 'browser'
                    ? tr(
                        `已在浏览器中打开 ${displayName} 的远程会话`,
                        `Opened ${displayName} remote session in browser`,
                      )
                    : tr(
                        `正在打开 ${displayName} 的远程桌面…`,
                        `Opening remote desktop for ${displayName}…`,
                      ),
                )
              })
              .catch((err) => {
                if (getAccountEpoch() !== startEpoch) return
                toast.error(
                  err instanceof Error ? err.message : tr('发起远控失败', 'Remote failed'),
                )
              })
          },
        })
      }
    }

    out.push(
      {
        id: 'action:new-terminal',
        group: 'actions',
        label: tr('新建持久化终端会话', 'New Durable Terminal Session'),
        subtitle: tr('终端与任务', 'Terminal'),
        keywords: 'terminal ssh new session shell 新建 终端 会话',
        iconNode: <TerminalSquare className="h-4 w-4 shrink-0 text-[var(--mh-primary-ink)]" strokeWidth={1.75} />,
        onSelect: () => {
          navigate('terminal', { tab: 'sessions', modal: 'new' })
          onOpenChange(false)
        },
      },
      {
        id: 'action:theme',
        group: 'actions',
        label: isDark
          ? tr('切换为浅色外观', 'Switch to Light Appearance')
          : tr('切换为深色外观', 'Switch to Dark Appearance'),
        subtitle: tr('外观主题', 'Appearance'),
        keywords: 'theme dark light appearance 主题 深色 浅色 夜间 白天',
        iconNode: isDark ? (
          <Sun className="h-4 w-4 shrink-0 text-[var(--mh-warning-ink)]" strokeWidth={1.75} />
        ) : (
          <Moon className="h-4 w-4 shrink-0 text-[var(--mh-primary-ink)]" strokeWidth={1.75} />
        ),
        onSelect: () => {
          toggleTheme()
          onOpenChange(false)
        },
      },
      {
        id: 'action:locale',
        group: 'actions',
        label: locale === 'zh-CN' ? 'Switch Language to English' : '切换界面语言为简体中文',
        subtitle: tr('界面语言', 'Language'),
        keywords: 'language locale english chinese 语言 中文 英文',
        iconNode: <Languages className="h-4 w-4 shrink-0 text-[var(--mh-ink-secondary)]" strokeWidth={1.75} />,
        onSelect: () => {
          setLocale(locale === 'zh-CN' ? 'en' : 'zh-CN')
          onOpenChange(false)
        },
      },
      {
        id: 'action:web-console',
        group: 'actions',
        label: tr('打开 Web 控制台（公网服务与管理）', 'Open Web Console (Public Ingress & Admin)'),
        subtitle: tr('外部浏览器', 'Browser'),
        keywords: 'web console ingress public admin 控制台 公网 服务',
        iconNode: <ExternalLink className="h-4 w-4 shrink-0 text-[var(--mh-ink-secondary)]" strokeWidth={1.75} />,
        onSelect: () => {
          onOpenChange(false)
          void desktopApi.daemon.openWebConsole().catch((err) => {
            toast.error(
              err instanceof Error
                ? err.message
                : tr('无法打开 Web 控制台', 'Failed to open Web Console'),
            )
          })
        },
      },
      {
        id: 'action:restart-daemon',
        group: 'actions',
        label: tr('重启本机 MeshHarbor 服务', 'Restart Local MeshHarbor Service'),
        subtitle: tr('本机维护', 'Maintenance'),
        keywords: 'restart daemon service 重启 服务 守护进程',
        iconNode: <RefreshCw className="h-4 w-4 shrink-0 text-[var(--mh-ink-secondary)]" strokeWidth={1.75} />,
        onSelect: () => {
          onOpenChange(false)
          void desktopApi.daemon
            .restartDaemon('command-palette')
            .then(() => toast.success(tr('已触发服务重启', 'Service restart triggered')))
            .catch((err) =>
              toast.error(err instanceof Error ? err.message : tr('重启失败', 'Restart failed')),
            )
        },
      },
    )

    return out
  }, [
    devicesQuery.data,
    gameBoostSupported,
    safeBrowserSupported,
    isDark,
    locale,
    navigate,
    onOpenChange,
    setLocale,
    toast,
    toggleTheme,
    tr,
  ])

  const filtered = useMemo(() => {
    const q = deferredQuery.trim().toLowerCase()
    if (!q) {
      return items.filter((item) => item.group === 'pages' || item.group === 'actions')
    }
    const tokens = q.split(/\s+/).filter(Boolean)
    const matched = items.filter((item) => tokens.every((tok) => item.keywords.includes(tok)))
    let deviceCount = 0
    return matched.filter((item) => {
      if (item.group !== 'devices') return true
      deviceCount += 1
      return deviceCount <= 32
    })
  }, [deferredQuery, items])

  useEffect(() => {
    setQuery('')
    setActiveIndex(0)
  }, [epoch])

  useEffect(() => {
    if (open) {
      setQuery('')
      setActiveIndex(0)
      requestAnimationFrame(() => inputRef.current?.focus())
    }
  }, [open])

  useEffect(() => {
    setActiveIndex(0)
  }, [deferredQuery])

  const grouped = useMemo(() => {
    const order: Array<{ key: PaletteItem['group']; label: string; items: PaletteItem[] }> = [
      { key: 'pages', label: tr('页面导航', 'Navigation'), items: [] },
      { key: 'devices', label: tr('设备与远控', 'Devices & Remote'), items: [] },
      { key: 'actions', label: tr('快捷操作', 'Quick Actions'), items: [] },
    ]
    for (const item of filtered) {
      const bucket = order.find((g) => g.key === item.group)
      if (bucket) bucket.items.push(item)
    }
    return order.filter((g) => g.items.length > 0)
  }, [filtered, tr])

  const flatVisible = useMemo(() => grouped.flatMap((g) => g.items), [grouped])

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIndex((i) => (flatVisible.length ? (i + 1) % flatVisible.length : 0))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIndex((i) =>
        flatVisible.length ? (i - 1 + flatVisible.length) % flatVisible.length : 0,
      )
    } else if (e.key === 'Enter') {
      e.preventDefault()
      flatVisible[activeIndex]?.onSelect()
    }
  }

  let runningIdx = 0

  return (
    <RadixDialog.Root open={open} onOpenChange={onOpenChange}>
      <RadixDialog.Portal>
        <RadixDialog.Overlay className="fixed inset-0 z-50 bg-black/30 backdrop-blur-[2px]" />
        <RadixDialog.Content
          aria-describedby={undefined}
          data-testid="command-palette"
          onCloseAutoFocus={(e) => {
            const target = openerRef.current
            openerRef.current = null
            if (target && target.isConnected) {
              e.preventDefault()
              target.focus()
            }
          }}
          onKeyDown={handleKeyDown}
          className={cn(
            'fixed left-1/2 top-[14%] z-50 w-[min(560px,calc(100vw-32px))] -translate-x-1/2',
            'overflow-hidden rounded-[14px] border border-[var(--mh-border-strong)]',
            'bg-[var(--mh-surface)] text-[var(--mh-ink)] shadow-[var(--mh-overlay-shadow)]',
            'focus:outline-none',
          )}
        >
          <RadixDialog.Title className="sr-only">
            {tr('快捷命令面板', 'Command Palette')}
          </RadixDialog.Title>
          <div className="flex items-center gap-2.5 border-b border-[var(--mh-hairline)] px-4 py-3">
            <Search className="h-4 w-4 shrink-0 text-[var(--mh-ink-muted)]" strokeWidth={1.9} />
            <input
              ref={inputRef}
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder={tr('跳转页面、搜索设备或执行操作…', 'Jump to page, search devices, or run action…')}
              className="w-full bg-transparent text-[14px] text-[var(--mh-ink)] placeholder:text-[var(--mh-ink-muted)] focus:outline-none"
              data-testid="command-palette-input"
            />
            <kbd className="rounded-[5px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-1.5 py-0.5 text-[10.5px] font-medium text-[var(--mh-ink-muted)]">
              ESC
            </kbd>
          </div>

          <div className="max-h-[380px] overflow-y-auto p-2 mh-scroll">
            {grouped.length === 0 ? (
              <div className="px-4 py-10 text-center text-[13px] text-[var(--mh-ink-muted)]">
                {tr('没有找到匹配的页面、设备或操作', 'No matching pages, devices, or actions')}
              </div>
            ) : (
              grouped.map((section) => (
                <div key={section.key} className="mb-2 last:mb-0">
                  <div className="px-2.5 pb-1 pt-1.5 text-[11px] font-semibold uppercase tracking-[0.04em] text-[var(--mh-ink-muted)]">
                    {section.label}
                  </div>
                  <div className="space-y-0.5">
                    {section.items.map((item) => {
                      const idx = runningIdx++
                      const isActive = idx === activeIndex
                      return (
                        <button
                          key={item.id}
                          type="button"
                          data-testid={`palette-item-${item.id}`}
                          onMouseEnter={() => setActiveIndex(idx)}
                          onClick={item.onSelect}
                          data-active={isActive ? 'true' : 'false'}
                          className={cn(
                            'flex w-full items-center gap-3 rounded-[8px] px-2.5 py-2 text-left text-[13px] transition-colors duration-100',
                            isActive
                              ? 'bg-[var(--mh-tonal-primary)] text-[var(--mh-primary-ink)]'
                              : 'text-[var(--mh-ink)] hover:bg-[var(--mh-surface-hover)]',
                          )}
                        >
                          {item.iconNode}
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className="min-w-0 truncate font-medium">{item.label}</span>
                              {item.ownerBadge && (
                                <Badge
                                  tone="warning"
                                  size="xs"
                                  className="max-w-[136px] shrink-0"
                                  title={item.ownerTooltip}
                                  data-testid={`palette-owner-badge-${item.id}`}
                                >
                                  <User className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                                  <span className="min-w-0 truncate">{item.ownerBadge}</span>
                                </Badge>
                              )}
                            </div>
                            {item.subtitle ? (
                              <div className="truncate text-[11.5px] text-[var(--mh-ink-muted)]">
                                {item.subtitle}
                              </div>
                            ) : null}
                          </div>
                          {item.shortcut ? (
                            <kbd className="rounded-[5px] border border-[var(--mh-hairline)] bg-[var(--mh-surface-subtle)] px-1.5 py-0.5 text-[10.5px] text-[var(--mh-ink-muted)] mh-mono">
                              {item.shortcut}
                            </kbd>
                          ) : isActive ? (
                            <CornerDownLeft className="h-3.5 w-3.5 shrink-0 opacity-70" />
                          ) : null}
                        </button>
                      )
                    })}
                  </div>
                </div>
              ))
            )}
          </div>
        </RadixDialog.Content>
      </RadixDialog.Portal>
    </RadixDialog.Root>
  )
}
