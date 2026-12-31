// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Dedicated Apple-Native Sequoia Superadmin Fleet screen (`/superadmin`).
 *
 * Strictly visible and mounted ONLY on superadmin management devices
 * (`superadmin_device === true`). Queries `scope='all'` to inspect and operate
 * all accounts' devices and live unauthenticated Guest devices without ever
 * polluting daily default views.
 */
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  ChevronRight,
  Cpu,
  Layers,
  Monitor,
  Radio,
  RefreshCw,
  Send,
  ShieldCheck,
  Terminal,
  TerminalSquare,
  User,
  UserCheck,
  UserRound,
  Users,
  Zap,
} from 'lucide-react'
import {
  desktopApi,
  getAccountEpoch,
  launchRemoteControlSession,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopDeviceItem,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  Card,
  EmptyState,
  LoadingShell,
  OsIcon,
  PageHeader,
  PresencePill,
  SearchInput,
  SegmentedControl,
  Select,
  useToast,
} from '@/design-system'
import { formatDisplayVersion } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { cn } from '@/lib/cn'
import { useDesktopRouter } from '@/app/RouterContext'
import {
  createPeerLookup,
  DeviceInspectorDrawer,
  formatCrossTenantOwnerLabel,
  formatCrossTenantOwnerTooltip,
  formatDeviceLocation,
  formatPresenceLabel,
  isDeviceOnline,
  isOwnNonGuestDevice,
  resolveDevicePresence,
  resolveDeviceTierBadge,
} from '@/features/devices/DeviceInspectorDrawer'

type SuperadminCategory = 'all' | 'foreign' | 'guest'
type SuperadminStatusFilter = 'all' | 'online' | 'offline'

const OWNER_FILTER_ALL = '__all__'
const OWNER_FILTER_OWN = '__own__'
const SUPERADMIN_PAGE_SIZE = 100
const MAX_SUPERADMIN_PAGES = 10

function isGuestDevice(device: DesktopDeviceItem): boolean {
  return Boolean(device.is_guest)
}

function isForeignAccountDevice(device: DesktopDeviceItem): boolean {
  return Boolean(device.is_cross_tenant) && !Boolean(device.is_guest)
}

function deriveOwnerKey(device: DesktopDeviceItem): string {
  if (isOwnNonGuestDevice(device)) return OWNER_FILTER_OWN
  const tid = device.tenant_id?.trim()
  if (tid) return `tenant:${tid}`
  const handle = device.owner_username?.trim().toLowerCase()
  if (handle) return `user:${handle}`
  const display = device.owner_display_name?.trim().toLowerCase()
  if (display) return `display:${display}`
  return 'foreign:unknown'
}

function formatOwnerSelectLabel(
  device: DesktopDeviceItem,
  count: number,
  tr: (zh: string, en: string) => string,
): string {
  const displayName = device.owner_display_name?.trim()
  const username = device.owner_username?.trim()
  const handle = username ? (username.startsWith('@') ? username : `@${username}`) : ''
  const tenantName = device.tenant_name?.trim()
  let base = ''
  if (displayName && handle && displayName.toLowerCase() !== username?.toLowerCase()) {
    base = `${displayName} (${handle})`
  } else if (handle) {
    base = handle
  } else if (displayName) {
    base = displayName
  } else if (tenantName) {
    base = tenantName
  } else {
    base = tr('其他账号', 'Other account')
  }
  return `${base} (${count})`
}

export function SuperadminPage() {
  const { tr, locale } = useI18n()
  const toast = useToast()
  const { navigate, superadminDevice, revokeSuperadminAccess } = useDesktopRouter()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [category, setCategory] = useState<SuperadminCategory>('all')
  const [ownerFilter, setOwnerFilter] = useState<string>(OWNER_FILTER_ALL)
  const [statusFilter, setStatusFilter] = useState<SuperadminStatusFilter>('all')
  const [searchQuery, setSearchQuery] = useState('')
  const deferredSearch = useDeferredValue(searchQuery)

  const [inspectedDeviceId, setInspectedDeviceId] = useState<string | null>(null)
  const [isRefreshing, setIsRefreshing] = useState(false)
  const [openingRemoteId, setOpeningRemoteId] = useState<string | null>(null)
  const [sendingWolId, setSendingWolId] = useState<string | null>(null)

  const mountedRef = useRef(true)
  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  // Reset transient per-account state cleanly on account switch.
  useEffect(() => {
    setCategory('all')
    setOwnerFilter(OWNER_FILTER_ALL)
    setStatusFilter('all')
    setSearchQuery('')
    setInspectedDeviceId(null)
    setOpeningRemoteId(null)
    setSendingWolId(null)
  }, [epoch])

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    refetchInterval: visible ? 10_000 : false,
  })

  const deviceViewQuery = useQuery({
    queryKey: queryKeys.daemon.deviceView(epoch),
    queryFn: () => desktopApi.daemon.getDeviceView(),
    refetchInterval: visible ? 12_000 : false,
  })

  const globalDevicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, SUPERADMIN_PAGE_SIZE, 'all'),
    queryFn: async ({ signal }) => {
      const startEpoch = getAccountEpoch()
      const first = await desktopApi.daemon.getDevicesPage(1, SUPERADMIN_PAGE_SIZE, 'all')
      if (signal.aborted) {
        throw new DOMException('Aborted', 'AbortError')
      }
      if (first.superadmin_device === false || getAccountEpoch() !== startEpoch) {
        return { ...first, truncated: false }
      }
      const totalPages = Math.max(1, first.total_pages || 1)
      if (totalPages <= 1) {
        return { ...first, truncated: false }
      }

      const maxPagesToFetch = Math.min(totalPages, MAX_SUPERADMIN_PAGES)
      const byId = new Map<string, DesktopDeviceItem>()
      for (const item of first.items) byId.set(item.id, item)

      let downgraded = false
      for (let p = 2; p <= maxPagesToFetch; p += 1) {
        if (signal.aborted) {
          throw new DOMException('Aborted', 'AbortError')
        }
        if (getAccountEpoch() !== startEpoch) break
        const nextPage = await desktopApi.daemon.getDevicesPage(p, SUPERADMIN_PAGE_SIZE, 'all')
        if (signal.aborted) {
          throw new DOMException('Aborted', 'AbortError')
        }
        if (nextPage.superadmin_device === false) {
          downgraded = true
          break
        }
        for (const item of nextPage.items) byId.set(item.id, item)
      }

      if (downgraded) {
        return { ...first, items: [], total: 0, superadmin_device: false, truncated: false }
      }
      return {
        ...first,
        items: Array.from(byId.values()),
        truncated: totalPages > MAX_SUPERADMIN_PAGES,
      }
    },
    enabled: superadminDevice === true,
    refetchInterval: visible && superadminDevice ? 12_000 : false,
  })

  // Authoritative capability downgrade guard: if `scope='all'` ever responds
  // with `superadmin_device === false`, purge global queries and redirect immediately.
  useEffect(() => {
    if (globalDevicesQuery.data?.superadmin_device === false) {
      revokeSuperadminAccess()
    }
  }, [globalDevicesQuery.data?.superadmin_device, revokeSuperadminAccess])

  const status = statusQuery.data ?? null
  const deviceView = deviceViewQuery.data ?? null
  const allDevices = globalDevicesQuery.data?.items ?? []
  const isTruncated = Boolean(globalDevicesQuery.data?.truncated)
  const reportedTotal = globalDevicesQuery.data?.total ?? allDevices.length

  const peerLookup = useMemo(
    () => createPeerLookup(deviceView?.peers),
    [deviceView?.peers],
  )

  const daemonConnected = Boolean(
    status?.connected ||
      status?.control_connected ||
      status?.control_plane_state === 'connected' ||
      deviceView?.status?.connected,
  )

  // Summary metrics across All / Other Accounts / Unauthenticated Guests
  const summary = useMemo(() => {
    let onlineTotal = 0
    let foreignTotal = 0
    let foreignOnline = 0
    let guestTotal = 0
    let guestOnline = 0
    const foreignAccountKeys = new Set<string>()

    for (const dev of allDevices) {
      const online = isDeviceOnline(dev, peerLookup.get(dev))
      if (online) onlineTotal += 1
      if (isGuestDevice(dev)) {
        guestTotal += 1
        if (online) guestOnline += 1
      } else if (isForeignAccountDevice(dev)) {
        foreignTotal += 1
        if (online) foreignOnline += 1
        foreignAccountKeys.add(deriveOwnerKey(dev))
      }
    }

    return {
      allTotal: allDevices.length,
      onlineTotal,
      foreignTotal,
      foreignOnline,
      foreignAccountsCount: foreignAccountKeys.size,
      guestTotal,
      guestOnline,
    }
  }, [allDevices, peerLookup])

  // Build per-account filter options (own + each distinct foreign account).
  const ownerOptions = useMemo(() => {
    let ownCount = 0
    const foreignGroups = new Map<string, { sample: DesktopDeviceItem; count: number }>()

    for (const dev of allDevices) {
      if (isGuestDevice(dev)) continue
      if (isOwnNonGuestDevice(dev)) {
        ownCount += 1
      } else {
        const key = deriveOwnerKey(dev)
        const existing = foreignGroups.get(key)
        if (existing) {
          existing.count += 1
        } else {
          foreignGroups.set(key, { sample: dev, count: 1 })
        }
      }
    }

    const opts: Array<{ value: string; label: string }> = [
      {
        value: OWNER_FILTER_ALL,
        label:
          category === 'foreign'
            ? tr('全部其他账号', 'All Other Accounts')
            : tr('全部账号', 'All Accounts'),
      },
    ]

    if (category !== 'foreign' && ownCount > 0) {
      opts.push({
        value: OWNER_FILTER_OWN,
        label: tr(`本账号 (${ownCount})`, `My Account (${ownCount})`),
      })
    }

    const sortedForeign = Array.from(foreignGroups.entries())
      .map(([key, entry]) => ({
        value: key,
        label: formatOwnerSelectLabel(entry.sample, entry.count, tr),
      }))
      .sort((a, b) => a.label.localeCompare(b.label))

    opts.push(...sortedForeign)
    return opts
  }, [allDevices, category, tr])

  // Reset ownerFilter cleanly when switching to Guest tab or if selected account vanishes.
  useEffect(() => {
    if (category === 'guest') {
      if (ownerFilter !== OWNER_FILTER_ALL) setOwnerFilter(OWNER_FILTER_ALL)
      return
    }
    if (
      ownerFilter !== OWNER_FILTER_ALL &&
      !ownerOptions.some((opt) => opt.value === ownerFilter)
    ) {
      setOwnerFilter(OWNER_FILTER_ALL)
    }
  }, [category, ownerFilter, ownerOptions])

  // Category- and account-scoped list (used for online/offline segmented counts).
  const categoryScopedDevices = useMemo(() => {
    return allDevices.filter((dev) => {
      if (category === 'foreign' && !isForeignAccountDevice(dev)) return false
      if (category === 'guest' && !isGuestDevice(dev)) return false
      if (category !== 'guest' && ownerFilter !== OWNER_FILTER_ALL) {
        if (isGuestDevice(dev)) return false
        if (deriveOwnerKey(dev) !== ownerFilter) return false
      }
      return true
    })
  }, [allDevices, category, ownerFilter])

  const statusCounts = useMemo(() => {
    let online = 0
    let offline = 0
    for (const dev of categoryScopedDevices) {
      if (isDeviceOnline(dev, peerLookup.get(dev))) online += 1
      else offline += 1
    }
    return { all: categoryScopedDevices.length, online, offline }
  }, [categoryScopedDevices, peerLookup])

  const filteredDevices = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase()
    return categoryScopedDevices
      .filter((dev) => {
        const online = isDeviceOnline(dev, peerLookup.get(dev))
        if (statusFilter === 'online' && !online) return false
        if (statusFilter === 'offline' && online) return false
        if (!q) return true
        const haystack = [
          dev.id,
          dev.name,
          dev.display_name,
          dev.os,
          dev.city,
          dev.region,
          dev.country,
          dev.country_code,
          dev.owner_username,
          dev.owner_display_name,
          dev.tenant_name,
          dev.is_guest ? 'guest 访客 未登录' : '',
          ...(dev.tags ?? []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        return haystack.includes(q)
      })
      .sort((a, b) => {
        const onA = isDeviceOnline(a, peerLookup.get(a))
        const onB = isDeviceOnline(b, peerLookup.get(b))
        if (onA !== onB) return onA ? -1 : 1
        // Group foreign accounts & guests ahead of own devices on global console
        const bucketA = isGuestDevice(a) ? 1 : isForeignAccountDevice(a) ? 0 : 2
        const bucketB = isGuestDevice(b) ? 1 : isForeignAccountDevice(b) ? 0 : 2
        if (bucketA !== bucketB) return bucketA - bucketB
        return (a.display_name || a.name).localeCompare(b.display_name || b.name)
      })
  }, [categoryScopedDevices, deferredSearch, peerLookup, statusFilter])

  const inspectedDevice = useMemo(
    () => allDevices.find((d) => d.id === inspectedDeviceId) ?? null,
    [allDevices, inspectedDeviceId],
  )
  const inspectedPeer = useMemo(
    () => (inspectedDevice ? peerLookup.get(inspectedDevice) : null),
    [inspectedDevice, peerLookup],
  )

  const handleRefresh = useCallback(async () => {
    setIsRefreshing(true)
    try {
      await Promise.allSettled([
        globalDevicesQuery.refetch(),
        statusQuery.refetch(),
        deviceViewQuery.refetch(),
      ])
    } finally {
      if (mountedRef.current) setIsRefreshing(false)
    }
  }, [deviceViewQuery, globalDevicesQuery, statusQuery])

  const handleOpenRemote = useCallback(
    async (device: DesktopDeviceItem) => {
      const startEpoch = getAccountEpoch()
      const displayName = device.display_name?.trim() || device.name
      setOpeningRemoteId(device.id)
      try {
        const outcome = await launchRemoteControlSession({
          agentId: device.id,
          agentName: displayName,
          tenantId: device.tenant_id ?? undefined,
          audioEnabled: true,
        })
        if (!mountedRef.current || outcome.stale || getAccountEpoch() !== startEpoch) return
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
      } catch (err) {
        if (!mountedRef.current || getAccountEpoch() !== startEpoch) return
        const msg = err instanceof Error ? err.message : String(err)
        toast.error(tr(`打开远程控制失败：${msg}`, `Failed to open remote session: ${msg}`))
      } finally {
        if (mountedRef.current && getAccountEpoch() === startEpoch) {
          setOpeningRemoteId(null)
        }
      }
    },
    [toast, tr],
  )

  const handleOpenTerminal = useCallback(
    (device: DesktopDeviceItem) => {
      const displayName = device.display_name?.trim() || device.name
      navigate('terminal', {
        tab: 'sessions',
        openDevice: device.id,
        targetName: displayName,
        targetTenant: device.tenant_id ?? undefined,
        targetOs: device.os ?? undefined,
      })
    },
    [navigate],
  )

  const handleOpenExec = useCallback(
    (device: DesktopDeviceItem) => {
      const displayName = device.display_name?.trim() || device.name
      navigate('terminal', {
        tab: 'exec',
        target: device.id,
        targetName: displayName,
        targetTenant: device.tenant_id ?? undefined,
        targetOs: device.os ?? undefined,
      })
    },
    [navigate],
  )

  const handleOpenQuickDrop = useCallback(
    (device: DesktopDeviceItem) => {
      const displayName = device.display_name?.trim() || device.name
      const ownerLabel = formatCrossTenantOwnerLabel(device)
      navigate('quickdrop', {
        targetDevice: device.id,
        targetName: displayName,
        targetOs: device.os ?? undefined,
        targetOwner: ownerLabel ?? undefined,
        targetGuest: device.is_guest ? '1' : undefined,
      })
    },
    [navigate],
  )

  const handleQuickWol = useCallback(
    async (device: DesktopDeviceItem) => {
      setSendingWolId(device.id)
      try {
        const tenantId = device.tenant_id ?? status?.tenant_id ?? ''
        const res = await desktopApi.daemon.sendWol(tenantId, device.id)
        if (res.ok) {
          toast.success(
            tr(
              `已向 ${device.display_name || device.name} 发送网络唤醒`,
              `Wake-on-LAN sent to ${device.display_name || device.name}`,
            ),
          )
        } else {
          toast.error(res.error || tr('网络唤醒发送失败', 'Failed to send Wake-on-LAN'))
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        toast.error(tr(`网络唤醒失败：${msg}`, `Wake-on-LAN failed: ${msg}`))
      } finally {
        if (mountedRef.current) setSendingWolId(null)
      }
    },
    [status?.tenant_id, toast, tr],
  )

  const categoryOptions = useMemo(
    () => [
      {
        value: 'all' as const,
        label: tr('全部', 'All'),
        badge: <span className="mh-mono text-[10.5px] opacity-75">{summary.allTotal}</span>,
        testId: 'superadmin-cat-all',
      },
      {
        value: 'foreign' as const,
        label: tr('其他账号', 'Other Accounts'),
        badge: <span className="mh-mono text-[10.5px] opacity-75">{summary.foreignTotal}</span>,
        testId: 'superadmin-cat-foreign',
      },
      {
        value: 'guest' as const,
        label: tr('未登录访客', 'Guests'),
        badge: <span className="mh-mono text-[10.5px] opacity-75">{summary.guestTotal}</span>,
        testId: 'superadmin-cat-guest',
      },
    ],
    [summary.allTotal, summary.foreignTotal, summary.guestTotal, tr],
  )

  const statusOptions = useMemo(
    () => [
      {
        value: 'all' as const,
        label: tr('全部', 'All'),
        badge: <span className="mh-mono text-[10.5px] opacity-75">{statusCounts.all}</span>,
        testId: 'superadmin-status-all',
      },
      {
        value: 'online' as const,
        label: tr('在线', 'Online'),
        badge: <span className="mh-mono text-[10.5px] opacity-75">{statusCounts.online}</span>,
        testId: 'superadmin-status-online',
      },
      {
        value: 'offline' as const,
        label: tr('离线', 'Offline'),
        badge: <span className="mh-mono text-[10.5px] opacity-75">{statusCounts.offline}</span>,
        testId: 'superadmin-status-offline',
      },
    ],
    [statusCounts.all, statusCounts.offline, statusCounts.online, tr],
  )

  const hasActiveFilters =
    searchQuery.trim().length > 0 ||
    category !== 'all' ||
    ownerFilter !== OWNER_FILTER_ALL ||
    statusFilter !== 'all'

  return (
    <div className="flex min-h-full flex-1 flex-col gap-4" data-testid="superadmin-page">
      <PageHeader
        className="mb-0"
        icon={<Layers className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('超管', 'Superadmin')}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <PresencePill
              status={summary.onlineTotal > 0 ? 'online' : 'offline'}
              label={tr(
                `${summary.onlineTotal}/${summary.allTotal} 在线`,
                `${summary.onlineTotal}/${summary.allTotal} Online`,
              )}
            />
            <Badge tone="primary" size="xs">
              <ShieldCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
              <span>{tr('超管管理设备', 'Management Device')}</span>
            </Badge>
          </div>
        }
        subtitle={tr(
          '统一管理所有账号设备与未登录访客设备，支持一键原生远控、终端与快传直达。',
          'Inspect and operate devices across all accounts and live unauthenticated guests with direct access.',
        )}
        actions={
          <Button
            variant="secondary"
            size="sm"
            loading={isRefreshing}
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => void handleRefresh()}
            data-testid="superadmin-refresh-btn"
          >
            {tr('刷新', 'Refresh')}
          </Button>
        }
      />

      {/* 3 Interactive Sequoia Fleet Summary Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <Card
          interactive
          padding="sm"
          active={category === 'all'}
          activeTone="primary"
          role="button"
          tabIndex={0}
          onClick={() => setCategory('all')}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              setCategory('all')
            }
          }}
          data-testid="superadmin-kpi-all"
          className="flex min-w-0 items-center justify-between gap-3 text-left"
        >
          <div className="min-w-0">
            <div className="text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('全部设备', 'All Devices')}
            </div>
            <div className="mt-1 flex items-baseline gap-1.5 mh-tabular">
              <span className="text-[20px] font-semibold leading-none tracking-[-0.02em] [color:var(--mh-ink)]">
                {summary.allTotal}
              </span>
              <span className="text-[12px] [color:var(--mh-ink-muted)]">
                {tr(`${summary.onlineTotal} 在线`, `${summary.onlineTotal} online`)}
              </span>
            </div>
          </div>
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
            <Layers className="h-4 w-4" aria-hidden="true" />
          </span>
        </Card>

        <Card
          interactive
          padding="sm"
          active={category === 'foreign'}
          activeTone="primary"
          role="button"
          tabIndex={0}
          onClick={() => setCategory('foreign')}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              setCategory('foreign')
            }
          }}
          data-testid="superadmin-kpi-foreign"
          className="flex min-w-0 items-center justify-between gap-3 text-left"
        >
          <div className="min-w-0">
            <div className="text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('其他账号', 'Other Accounts')}
            </div>
            <div className="mt-1 flex items-baseline gap-1.5 mh-tabular">
              <span className="text-[20px] font-semibold leading-none tracking-[-0.02em] [color:var(--mh-ink)]">
                {summary.foreignTotal}
              </span>
              <span className="text-[12px] [color:var(--mh-ink-muted)]">
                {tr(
                  `${summary.foreignAccountsCount} 个账号 · ${summary.foreignOnline} 在线`,
                  `${summary.foreignAccountsCount} accounts · ${summary.foreignOnline} online`,
                )}
              </span>
            </div>
          </div>
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] [background:var(--mh-tonal-warning)] [color:var(--mh-warning-ink)]">
            <Users className="h-4 w-4" aria-hidden="true" />
          </span>
        </Card>

        <Card
          interactive
          padding="sm"
          active={category === 'guest'}
          activeTone="primary"
          role="button"
          tabIndex={0}
          onClick={() => setCategory('guest')}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              setCategory('guest')
            }
          }}
          data-testid="superadmin-kpi-guest"
          className="flex min-w-0 items-center justify-between gap-3 text-left"
        >
          <div className="min-w-0">
            <div className="text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('未登录访客 (Guest)', 'Unauthenticated Guests')}
            </div>
            <div className="mt-1 flex items-baseline gap-1.5 mh-tabular">
              <span className="text-[20px] font-semibold leading-none tracking-[-0.02em] [color:var(--mh-ink)]">
                {summary.guestTotal}
              </span>
              <span className="text-[12px] [color:var(--mh-ink-muted)]">
                {tr(`${summary.guestOnline} 在线`, `${summary.guestOnline} online`)}
              </span>
            </div>
          </div>
          <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]">
            <UserRound className="h-4 w-4" aria-hidden="true" />
          </span>
        </Card>
      </div>

      {/* Category, Account Owner, Online/Offline & Search Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <SegmentedControl
            value={category}
            onChange={setCategory}
            options={categoryOptions}
            size="sm"
            ariaLabel={tr('按设备来源分类筛选', 'Filter by device category')}
            testId="superadmin-category-filter"
          />

          {category !== 'guest' && ownerOptions.length > 1 && (
            <div className="w-[186px] max-w-full">
              <Select
                size="sm"
                value={ownerFilter}
                onChange={(e) => setOwnerFilter(e.target.value)}
                options={ownerOptions}
                aria-label={tr('按所属账号筛选', 'Filter by owner account')}
                data-testid="superadmin-owner-filter"
              />
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <SearchInput
            value={searchQuery}
            onChange={setSearchQuery}
            placeholder={tr(
              '搜索设备名、账号、访客、地区或标签…',
              'Search device, account, guest, region, or tag…',
            )}
            clearLabel={tr('清除搜索', 'Clear search')}
            size="sm"
            className="w-full sm:w-[230px] xl:w-[260px]"
            testId="superadmin-search-input"
          />
          <SegmentedControl
            value={statusFilter}
            onChange={setStatusFilter}
            options={statusOptions}
            size="sm"
            ariaLabel={tr('按在线状态筛选', 'Filter by online status')}
            testId="superadmin-status-filter"
          />
        </div>
      </div>

      {/* Global Fleet List */}
      {isTruncated && (
        <AlertBanner tone="info" testId="superadmin-truncated-banner">
          {tr(
            `已加载前 ${allDevices.length} 台设备（共 ${reportedTotal} 台），可通过搜索与筛选缩小范围。`,
            `Showing the first ${allDevices.length} of ${reportedTotal} devices. Narrow results with search or filters.`,
          )}
        </AlertBanner>
      )}
      {globalDevicesQuery.isError ? (
        <Card padding="md" data-testid="superadmin-error-card">
          <AlertBanner
            tone="error"
            title={tr('加载全局设备列表失败', 'Unable to load global devices')}
            action={
              <Button variant="secondary" size="xs" onClick={() => void handleRefresh()}>
                {tr('重试', 'Retry')}
              </Button>
            }
          >
            {globalDevicesQuery.error instanceof Error
              ? globalDevicesQuery.error.message
              : tr('请稍后重试或检查与控制服务器的连接。', 'Please retry or check control server connectivity.')}
          </AlertBanner>
        </Card>
      ) : globalDevicesQuery.isPending && allDevices.length === 0 ? (
        <Card padding="none">
          <LoadingShell label={tr('正在加载全局设备列表…', 'Loading global devices…')} />
        </Card>
      ) : filteredDevices.length === 0 ? (
        <Card padding="none">
          <EmptyState
            icon={<Layers className="h-5 w-5" aria-hidden="true" />}
            title={
              category === 'guest'
                ? tr('当前没有匹配的未登录访客设备', 'No matching guest devices')
                : category === 'foreign'
                  ? tr('当前没有匹配的其他账号设备', 'No matching cross-account devices')
                  : tr('没有匹配的设备', 'No matching devices')
            }
            description={tr(
              '尝试清空关键词或调整分类、账号与在线状态筛选条件。',
              'Try clearing your search or adjusting the category, account, and status filters.',
            )}
            action={
              hasActiveFilters ? (
                <Button
                  variant="secondary"
                  size="sm"
                  data-testid="superadmin-reset-filters-btn"
                  onClick={() => {
                    setCategory('all')
                    setOwnerFilter(OWNER_FILTER_ALL)
                    setStatusFilter('all')
                    setSearchQuery('')
                  }}
                >
                  {tr('重置筛选', 'Reset Filters')}
                </Button>
              ) : undefined
            }
          />
        </Card>
      ) : (
        <Card padding="none" className="overflow-hidden" data-testid="superadmin-list-card">
          {/* Desktop Column Header */}
          <div className="hidden items-center gap-2 border-b [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-4 py-2 text-[11.5px] font-semibold [color:var(--mh-ink-muted)] md:grid md:grid-cols-[minmax(0,1.3fr)_128px_78px_256px] xl:grid-cols-[minmax(0,1.55fr)_172px_88px_72px_292px] xl:gap-3">
            <span>{tr('设备', 'Device')}</span>
            <span>{tr('归属', 'Account')}</span>
            <span>{tr('状态', 'Status')}</span>
            <span className="hidden xl:inline">{tr('版本', 'Version')}</span>
            <span className="text-right">{tr('操作', 'Actions')}</span>
          </div>

          <div className="divide-y divide-[var(--mh-hairline-subtle)]">
            {filteredDevices.map((dev) => {
              const peer = peerLookup.get(dev)
              const online = isDeviceOnline(dev, peer)
              const presence = resolveDevicePresence(dev, peer, daemonConnected)
              const isSelf = Boolean(dev.is_self && !dev.is_cross_tenant && !dev.is_guest)
              const isGuest = isGuestDevice(dev)
              const isForeign = isForeignAccountDevice(dev)
              const tierInfo = resolveDeviceTierBadge(dev)
              const ownerLabel = formatCrossTenantOwnerLabel(dev)
              const ownerTooltip = formatCrossTenantOwnerTooltip(dev, tr)
              const versionText = formatDisplayVersion(dev.agent_version || dev.version)
              const locationText = formatDeviceLocation(dev, locale)
              const tags = dev.tags ?? []
              const visibleTags = tags.slice(0, 2)
              const extraTagsCount = Math.max(0, tags.length - visibleTags.length)
              const displayName = dev.display_name?.trim() || dev.name

              return (
                <div
                  key={dev.id}
                  data-testid={`superadmin-row-${dev.id}`}
                  onClick={() => setInspectedDeviceId(dev.id)}
                  className={cn(
                    'grid cursor-pointer grid-cols-1 items-center gap-2 px-4 py-3 transition-colors duration-100',
                    'md:grid-cols-[minmax(0,1.3fr)_128px_78px_256px] md:gap-2',
                    'xl:grid-cols-[minmax(0,1.55fr)_172px_88px_72px_292px] xl:gap-3',
                    inspectedDeviceId === dev.id
                      ? '[background:var(--mh-tonal-primary)]'
                      : 'hover:[background:var(--mh-surface-hover)]',
                  )}
                >
                  {/* Col 1: Device Identity + Tier/Capability Pills + Location */}
                  <div className="flex min-w-0 items-start gap-2.5">
                    <div
                      className={cn(
                        'mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px]',
                        online
                          ? '[background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]'
                          : '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-muted)]',
                      )}
                    >
                      <OsIcon os={dev.os} size={17} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          title={displayName}
                          className="truncate text-[13.5px] font-medium [color:var(--mh-ink)]"
                        >
                          {displayName}
                        </span>
                        {isSelf && (
                          <Badge tone="primary" size="xs">
                            {tr('本机', 'This device')}
                          </Badge>
                        )}
                        {tierInfo && (
                          <Badge
                            tone={tierInfo.kind === 'management' ? 'primary' : 'neutral'}
                            size="xs"
                            data-testid={`superadmin-tier-badge-${dev.id}`}
                          >
                            {tierInfo.kind === 'management' ? (
                              <ShieldCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            ) : (
                              <UserCheck className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            )}
                            <span>{tr(tierInfo.labelZh, tierInfo.labelEn)}</span>
                          </Badge>
                        )}
                        {dev.is_relay && (
                          <Badge tone="warning" size="xs">
                            <Radio className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>{tr('中继', 'Relay')}</span>
                          </Badge>
                        )}
                        {(dev.has_gpu || dev.gpu_server) && (
                          <Badge tone="success" size="xs">
                            <Cpu className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                            <span>{dev.gpu_count ? `${dev.gpu_count}×GPU` : 'GPU'}</span>
                          </Badge>
                        )}
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] [color:var(--mh-ink-muted)]">
                        {locationText && <span className="truncate">{locationText}</span>}
                        {!locationText && dev.os && <span className="truncate">{dev.os}</span>}
                        {versionText && (
                          <span className="mh-mono xl:hidden">{`· ${versionText}`}</span>
                        )}
                        {visibleTags.length > 0 && (
                          <div className="flex flex-wrap items-center gap-1">
                            {visibleTags.map((tag) => (
                              <span
                                key={tag}
                                className="rounded-full [background:var(--mh-tonal-neutral)] px-1.5 py-[1px] text-[10.5px] [color:var(--mh-ink-secondary)]"
                              >
                                {tag}
                              </span>
                            ))}
                            {extraTagsCount > 0 && (
                              <span className="text-[10.5px] [color:var(--mh-ink-muted)]">
                                +{extraTagsCount}
                              </span>
                            )}
                          </div>
                        )}
                      </div>
                    </div>
                  </div>

                  {/* Col 2: Account / Guest Identity */}
                  <div className="flex min-w-0 flex-col items-start gap-0.5">
                    {isGuest ? (
                      <Badge
                        tone="warning"
                        size="xs"
                        className="max-w-full"
                        title={tr('未登录账号的访客设备', 'Unauthenticated guest device')}
                        data-testid={`superadmin-guest-badge-${dev.id}`}
                      >
                        <UserRound className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                        <span className="min-w-0 truncate">{tr('未登录访客', 'Guest')}</span>
                      </Badge>
                    ) : isForeign ? (
                      <>
                        <Badge
                          tone="warning"
                          size="xs"
                          className="max-w-full"
                          title={ownerTooltip}
                          data-testid={`superadmin-owner-badge-${dev.id}`}
                        >
                          <User className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                          <span className="min-w-0 truncate">
                            {ownerLabel ?? tr('其他账号', 'Other account')}
                          </span>
                        </Badge>
                        {dev.tenant_name &&
                          dev.tenant_name !== ownerLabel &&
                          dev.tenant_name !== dev.owner_username && (
                            <span
                              title={dev.tenant_name}
                              className="max-w-full truncate text-[11px] [color:var(--mh-ink-muted)]"
                            >
                              {dev.tenant_name}
                            </span>
                          )}
                      </>
                    ) : (
                      <Badge
                        tone="neutral"
                        size="xs"
                        data-testid={`superadmin-own-badge-${dev.id}`}
                      >
                        <span>{tr('本账号', 'My Account')}</span>
                      </Badge>
                    )}
                  </div>

                  {/* Col 3: Presence */}
                  <div className="flex items-center">
                    <PresencePill
                      status={presence}
                      label={formatPresenceLabel(presence, tr)}
                    />
                  </div>

                  {/* Col 4: Version (xl+) */}
                  <div className="hidden items-center xl:flex">
                    {versionText ? (
                      <Badge tone={dev.is_outdated ? 'warning' : 'neutral'} size="xs" mono>
                        {versionText}
                      </Badge>
                    ) : (
                      <span className="text-[12px] [color:var(--mh-ink-muted)]">—</span>
                    )}
                  </div>

                  {/* Col 5: One-Click Actions */}
                  <div
                    className="flex flex-wrap items-center justify-end gap-1"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {!isSelf && online && (
                      <Button
                        variant="tonal"
                        size="xs"
                        loading={openingRemoteId === dev.id}
                        icon={<Monitor className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => void handleOpenRemote(dev)}
                        title={tr('原生 GPU 远程控制', 'Native GPU Remote Control')}
                        data-testid={`superadmin-remote-${dev.id}`}
                      >
                        {tr('远控', 'RC')}
                      </Button>
                    )}
                    {online && (
                      <Button
                        variant="secondary"
                        size="xs"
                        icon={<TerminalSquare className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => handleOpenTerminal(dev)}
                        title={tr('打开持久化终端', 'Open Terminal')}
                        data-testid={`superadmin-terminal-${dev.id}`}
                      >
                        {tr('终端', 'SSH')}
                      </Button>
                    )}
                    {isSelf && online && (
                      <Button
                        variant="secondary"
                        size="xs"
                        icon={<Terminal className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => handleOpenExec(dev)}
                        title={tr('快速执行命令', 'Quick Exec')}
                        data-testid={`superadmin-exec-${dev.id}`}
                      >
                        {tr('执行', 'Exec')}
                      </Button>
                    )}
                    {!isSelf && online && (
                      <Button
                        variant="ghost"
                        size="xs"
                        icon={<Send className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => handleOpenQuickDrop(dev)}
                        title={tr('快传文件或文本（超管自动接收）', 'Quick Drop (auto-accept via superadmin)')}
                        data-testid={`superadmin-quickdrop-${dev.id}`}
                      >
                        {tr('快传', 'Drop')}
                      </Button>
                    )}
                    {!isSelf && !online && (
                      <Button
                        variant="secondary"
                        size="xs"
                        loading={sendingWolId === dev.id}
                        icon={<Zap className="h-3 w-3" aria-hidden="true" />}
                        onClick={() => void handleQuickWol(dev)}
                        data-testid={`superadmin-wol-${dev.id}`}
                      >
                        {tr('唤醒', 'Wake')}
                      </Button>
                    )}
                    <Button
                      variant="ghost"
                      size="xs"
                      iconRight={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
                      onClick={() => setInspectedDeviceId(dev.id)}
                      data-testid={`superadmin-details-${dev.id}`}
                      aria-label={tr('详情与管理', 'Inspect & Manage')}
                    />
                  </div>
                </div>
              )
            })}
          </div>
        </Card>
      )}

      <DeviceInspectorDrawer
        device={inspectedDevice}
        peer={inspectedPeer}
        tenantId={status?.tenant_id}
        open={Boolean(inspectedDevice)}
        onOpenChange={(next) => {
          if (!next) setInspectedDeviceId(null)
        }}
      />
    </div>
  )
}

export default SuperadminPage
