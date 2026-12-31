// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * MeshHarbor 9.0.0 Desktop Devices screen.
 *
 * Supports instant List / Global Map view switching via React 19 `startTransition`,
 * deferred search filtering (`useDeferredValue`), concurrent bounded Ping All,
 * zero-overflow Sequoia grouped device list at 1024×700, and the slide-over
 * DeviceInspectorDrawer.
 */
import {
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
  useTransition,
} from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Check,
  ChevronRight,
  Copy,
  Cpu,
  Globe2,
  Laptop,
  List,
  Monitor,
  Radio,
  RefreshCw,
  Terminal,
  TerminalSquare,
  User,
  Zap,
} from 'lucide-react'
import {
  desktopApi,
  getAccountEpoch,
  isTauriRuntime,
  launchRemoteControlSession,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopDeviceItem,
  type DesktopDevicePeer,
} from '@/platform'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  LatencyPill,
  LoadingShell,
  OsIcon,
  PageHeader,
  PresencePill,
  SearchInput,
  SegmentedControl,
  useToast,
} from '@/design-system'
import { GlobeStage } from '@/map/GlobeStage'
import { formatDisplayVersion } from '@/lib/format'
import { useI18n } from '@/lib/i18n'
import { useTheme } from '@/lib/theme'
import { cn } from '@/lib/cn'
import { useDesktopRouter } from '@/app/RouterContext'
import {
  buildGlobeTopology,
  copyTextToClipboard,
  createPeerLookup,
  desktopPmTilesFetcher,
  DeviceInspectorDrawer,
  extractDevicePingTarget,
  formatCarrierLabel,
  formatCrossTenantOwnerLabel,
  formatCrossTenantOwnerTooltip,
  formatDeviceLocation,
  formatPresenceLabel,
  isDeviceOnline,
  normalizeCarrierKind,
  resolveDevicePresence,
  type LivePingSample,
} from './DeviceInspectorDrawer'

type DevicesStatusFilter = 'all' | 'online' | 'offline'
type DevicesScopeFilter = 'all' | 'own'
type DevicesViewMode = 'list' | 'map'

const PING_CONCURRENCY = 4

export function DevicesPage() {
  const { tr, locale, isZh } = useI18n()
  const { theme } = useTheme()
  const toast = useToast()
  const queryClient = useQueryClient()
  const { params, setRouteParams, navigate } = useDesktopRouter()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [searchQuery, setSearchQuery] = useState('')
  const deferredSearch = useDeferredValue(searchQuery)
  const [statusFilter, setStatusFilter] = useState<DevicesStatusFilter>('all')
  const [scopeFilter, setScopeFilter] = useState<DevicesScopeFilter>('all')
  const [knownSuperadminDevice, setKnownSuperadminDevice] = useState<boolean | null>(null)
  const [viewMode, setViewMode] = useState<DevicesViewMode>(
    params.view === 'map' ? 'map' : 'list',
  )
  const [isViewPending, startViewTransition] = useTransition()

  const [inspectedDeviceId, setInspectedDeviceId] = useState<string | null>(null)
  const [livePings, setLivePings] = useState<Record<string, LivePingSample>>({})
  const [pingAllRunning, setPingAllRunning] = useState(false)
  const [isRefreshing, setIsRefreshing] = useState(false)
  const [copiedDeviceId, setCopiedDeviceId] = useState<string | null>(null)
  const [openingRemoteId, setOpeningRemoteId] = useState<string | null>(null)
  const [sendingWolId, setSendingWolId] = useState<string | null>(null)

  const mountedRef = useRef(true)
  const handledSelectParamRef = useRef<string | null>(null)
  const prevParamViewRef = useRef<string | undefined>(params.view)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  // Reset transient per-account state on epoch change.
  useEffect(() => {
    setLivePings({})
    setPingAllRunning(false)
    setInspectedDeviceId(null)
    setSearchQuery('')
    setStatusFilter('all')
    setScopeFilter('all')
    setKnownSuperadminDevice(null)
    setOpeningRemoteId(null)
    handledSelectParamRef.current = null
  }, [epoch])

  // Sync external URL `?view=map|list` changes (e.g. deep-links like `#/network`).
  useEffect(() => {
    if (prevParamViewRef.current === params.view) return
    prevParamViewRef.current = params.view
    const paramView: DevicesViewMode = params.view === 'map' ? 'map' : 'list'
    startViewTransition(() => {
      setViewMode(paramView)
    })
  }, [params.view])

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    refetchInterval: visible ? 10_000 : false,
  })

  const deviceViewQuery = useQuery({
    queryKey: queryKeys.daemon.deviceView(epoch),
    queryFn: () => desktopApi.daemon.getDeviceView(),
    refetchInterval: visible ? 8_000 : false,
  })

  const requestedScope = scopeFilter === 'own' ? 'own' : undefined

  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devicesPage(epoch, 1, 100, requestedScope),
    queryFn: async ({ signal }) => {
      const res = await desktopApi.daemon.getDevicesPage(1, 100, requestedScope)
      if (signal.aborted) {
        throw new DOMException('Aborted', 'AbortError')
      }
      return res
    },
    placeholderData: (prev, prevQuery) =>
      prevQuery?.queryKey?.[1] === epoch ? prev : undefined,
    refetchInterval: visible ? 12_000 : false,
  })

  const meshQuery = useQuery({
    queryKey: queryKeys.daemon.mesh(epoch),
    queryFn: () => desktopApi.daemon.getMesh(),
    refetchInterval: visible ? 15_000 : false,
  })

  const terminalSessionsQuery = useQuery({
    queryKey: queryKeys.terminal.sessions(epoch),
    queryFn: () => desktopApi.terminal.listSessions(statusQuery.data?.tenant_id ?? undefined),
    staleTime: 10_000,
    refetchInterval: visible ? 15_000 : false,
  })

  const liveSessionsByDevice = useMemo(() => {
    const counts = new Map<string, number>()
    for (const s of terminalSessionsQuery.data ?? []) {
      if (s.process_state === 'running') {
        counts.set(s.agent_id, (counts.get(s.agent_id) ?? 0) + 1)
      }
    }
    return counts
  }, [terminalSessionsQuery.data])

  const status = statusQuery.data ?? null
  const deviceView = deviceViewQuery.data ?? null
  const devicesPage = devicesQuery.data ?? null
  const rawDevices = devicesPage?.items ?? []

  useEffect(() => {
    if (!devicesPage) return
    if (typeof devicesPage.superadmin_device === 'boolean') {
      setKnownSuperadminDevice(devicesPage.superadmin_device)
      if (!devicesPage.superadmin_device) {
        const defaultKey = queryKeys.daemon.devicesPage(epoch, 1, 100, undefined)
        if (scopeFilter !== 'all') {
          // Cancel any in-flight default-scope request first, then overwrite stale cached
          // superadmin page before resetting scope so downgrading from `own` scope can
          // never resurrect stale foreign rows even if an older `all` request resolves later.
          void queryClient.cancelQueries({ queryKey: defaultKey }).then(() => {
            if (getAccountEpoch() !== epoch) return
            queryClient.setQueryData(defaultKey, {
              ...devicesPage,
              items: devicesPage.items.filter((d) => !d.is_cross_tenant),
              superadmin_device: false,
            })
            void queryClient.invalidateQueries({ queryKey: defaultKey })
          })
          queryClient.setQueryData(defaultKey, {
            ...devicesPage,
            items: devicesPage.items.filter((d) => !d.is_cross_tenant),
            superadmin_device: false,
          })
          setScopeFilter('all')
        }
      }
    } else if (rawDevices.some((d) => Boolean(d.is_cross_tenant))) {
      setKnownSuperadminDevice(true)
    }
  }, [devicesPage, epoch, queryClient, rawDevices, scopeFilter])

  const isSuperadminDevice =
    typeof devicesPage?.superadmin_device === 'boolean'
      ? devicesPage.superadmin_device
      : knownSuperadminDevice !== null
        ? knownSuperadminDevice
        : rawDevices.some((d) => Boolean(d.is_cross_tenant))

  const devices = useMemo(() => {
    if (scopeFilter === 'own' || !isSuperadminDevice) {
      return rawDevices.filter((d) => !d.is_cross_tenant)
    }
    return rawDevices
  }, [isSuperadminDevice, rawDevices, scopeFilter])

  const mesh = meshQuery.data ?? null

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

  // Deep-link `?select=<id|name>` opens DeviceInspectorDrawer once data arrives.
  useEffect(() => {
    const target = params.select?.trim()
    if (!target || devices.length === 0) return
    if (handledSelectParamRef.current === target) return
    const match = devices.find(
      (d) =>
        d.id === target ||
        d.name.toLowerCase() === target.toLowerCase() ||
        d.overlay_ip === target,
    )
    if (match) {
      handledSelectParamRef.current = target
      setInspectedDeviceId(match.id)
    }
  }, [params.select, devices])

  const counts = useMemo(() => {
    let online = 0
    let offline = 0
    let pingableOnline = 0
    for (const d of devices) {
      if (isDeviceOnline(d, peerLookup.get(d))) {
        online += 1
        if (!d.is_self && !d.is_cross_tenant) pingableOnline += 1
      } else {
        offline += 1
      }
    }
    return { all: devices.length, online, offline, pingableOnline }
  }, [devices, peerLookup])

  const filteredDevices = useMemo(() => {
    const q = deferredSearch.trim().toLowerCase()
    return devices
      .filter((dev) => {
        const peer = peerLookup.get(dev)
        const online = isDeviceOnline(dev, peer)
        if (statusFilter === 'online' && !online) return false
        if (statusFilter === 'offline' && online) return false
        if (!q) return true
        const haystack = [
          dev.name,
          dev.display_name,
          dev.overlay_ip,
          dev.magic_dns_name,
          dev.os,
          dev.city,
          dev.region,
          dev.country,
          dev.country_code,
          dev.owner_username,
          dev.owner_display_name,
          dev.tenant_name,
          ...(dev.tags ?? []),
        ]
          .filter(Boolean)
          .join(' ')
          .toLowerCase()
        return haystack.includes(q)
      })
      .sort((a, b) => {
        if (a.is_self !== b.is_self) return a.is_self ? -1 : 1
        const onA = isDeviceOnline(a, peerLookup.get(a))
        const onB = isDeviceOnline(b, peerLookup.get(b))
        if (onA !== onB) return onA ? -1 : 1
        const crossA = Boolean(a.is_cross_tenant)
        const crossB = Boolean(b.is_cross_tenant)
        if (crossA !== crossB) return crossA ? 1 : -1
        return (a.display_name || a.name).localeCompare(b.display_name || b.name)
      })
  }, [devices, deferredSearch, statusFilter, peerLookup])

  const mapTopology = useMemo(
    () =>
      buildGlobeTopology({
        devices: filteredDevices,
        deviceView,
        mesh,
        livePings,
        daemonConnected,
      }),
    [filteredDevices, deviceView, mesh, livePings, daemonConnected],
  )

  const inspectedDevice = useMemo(
    () => devices.find((d) => d.id === inspectedDeviceId) ?? null,
    [devices, inspectedDeviceId],
  )
  const inspectedPeer = useMemo(
    () => (inspectedDevice ? peerLookup.get(inspectedDevice) : null),
    [inspectedDevice, peerLookup],
  )

  const handleSwitchView = useCallback(
    (next: DevicesViewMode) => {
      const nextParam = next === 'list' ? undefined : next
      prevParamViewRef.current = nextParam
      setViewMode(next)
      setRouteParams({ view: nextParam })
    },
    [setRouteParams],
  )

  const handleRefresh = useCallback(async () => {
    setIsRefreshing(true)
    try {
      await Promise.allSettled([
        statusQuery.refetch(),
        deviceViewQuery.refetch(),
        devicesQuery.refetch(),
        meshQuery.refetch(),
      ])
    } finally {
      if (mountedRef.current) setIsRefreshing(false)
    }
  }, [statusQuery, deviceViewQuery, devicesQuery, meshQuery])

  const pingSingle = useCallback(
    async (
      device: DesktopDeviceItem,
      peer?: DesktopDevicePeer | null,
      expectedEpoch?: number,
    ): Promise<boolean> => {
      if (device.is_self || device.is_cross_tenant) return false
      const startEpoch = expectedEpoch ?? getAccountEpoch()
      if (getAccountEpoch() !== startEpoch) return false
      const target = extractDevicePingTarget(device, peer)
      setLivePings((prev) => ({
        ...prev,
        [device.id]: {
          rttMs: prev[device.id]?.rttMs ?? peer?.rtt_ms ?? null,
          failed: false,
          probing: true,
        },
      }))
      try {
        const res = await desktopApi.daemon.ping(target, 4000)
        if (!mountedRef.current || getAccountEpoch() !== startEpoch) return false
        setLivePings((prev) => ({
          ...prev,
          [device.id]: {
            rttMs: res.rtt_ms,
            failed: false,
            probing: false,
            updatedAtMs: Date.now(),
          },
        }))
        return true
      } catch (err) {
        if (!mountedRef.current || getAccountEpoch() !== startEpoch) return false
        const msg = err instanceof Error ? err.message : String(err)
        setLivePings((prev) => ({
          ...prev,
          [device.id]: {
            rttMs: null,
            failed: true,
            error: msg,
            probing: false,
            updatedAtMs: Date.now(),
          },
        }))
        return false
      }
    },
    [],
  )

  const handlePingAll = useCallback(async () => {
    const startEpoch = getAccountEpoch()
    const targets = devices.filter(
      (d) => !d.is_self && !d.is_cross_tenant && isDeviceOnline(d, peerLookup.get(d)),
    )
    if (targets.length === 0) {
      toast.info(tr('当前没有可测速的在线远端设备', 'No online remote devices to ping'))
      return
    }
    setPingAllRunning(true)
    let okCount = 0
    let cursor = 0

    const worker = async () => {
      while (mountedRef.current && getAccountEpoch() === startEpoch && cursor < targets.length) {
        const idx = cursor++
        const dev = targets[idx]
        if (!dev) break
        const ok = await pingSingle(dev, peerLookup.get(dev), startEpoch)
        if (getAccountEpoch() !== startEpoch) break
        if (ok) okCount += 1
      }
    }

    try {
      const workerCount = Math.min(PING_CONCURRENCY, targets.length)
      await Promise.all(Array.from({ length: workerCount }, () => worker()))
      if (mountedRef.current && getAccountEpoch() === startEpoch) {
        toast.success(
          tr(
            `测速完成：${okCount}/${targets.length} 台设备响应`,
            `Ping complete: ${okCount}/${targets.length} devices responded`,
          ),
        )
      }
    } finally {
      if (mountedRef.current && getAccountEpoch() === startEpoch) setPingAllRunning(false)
    }
  }, [devices, peerLookup, pingSingle, toast, tr])

  const handleCopyIp = useCallback(
    async (deviceId: string, ip: string) => {
      const ok = await copyTextToClipboard(ip)
      if (ok) {
        setCopiedDeviceId(deviceId)
        toast.success(tr(`已复制：${ip}`, `Copied: ${ip}`))
        window.setTimeout(() => {
          if (mountedRef.current) {
            setCopiedDeviceId((prev) => (prev === deviceId ? null : prev))
          }
        }, 1600)
      } else {
        toast.error(tr('复制失败', 'Failed to copy'))
      }
    },
    [toast, tr],
  )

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
        if (mountedRef.current && getAccountEpoch() === startEpoch) setOpeningRemoteId(null)
      }
    },
    [toast, tr],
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

  const statusOptions = useMemo(
    () => [
      {
        value: 'all' as const,
        label: tr('全部', 'All'),
        badge: (
          <span className="mh-mono text-[10.5px] opacity-75">{counts.all}</span>
        ),
      },
      {
        value: 'online' as const,
        label: tr('在线', 'Online'),
        badge: (
          <span className="mh-mono text-[10.5px] opacity-75">{counts.online}</span>
        ),
      },
      {
        value: 'offline' as const,
        label: tr('离线', 'Offline'),
        badge: (
          <span className="mh-mono text-[10.5px] opacity-75">{counts.offline}</span>
        ),
      },
    ],
    [counts.all, counts.offline, counts.online, tr],
  )

  const scopeOptions = useMemo(
    () => [
      {
        value: 'all' as const,
        label: tr('全部设备', 'All Devices'),
        testId: 'devices-scope-all',
      },
      {
        value: 'own' as const,
        label: tr('本账号设备', 'My Account'),
        testId: 'devices-scope-own',
      },
    ],
    [tr],
  )

  const viewOptions = useMemo(
    () => [
      {
        value: 'list' as const,
        label: tr('列表', 'List'),
        icon: <List className="h-[13px] w-[13px]" aria-hidden="true" />,
        testId: 'devices-view-list',
      },
      {
        value: 'map' as const,
        label: tr('拓扑图', 'Map'),
        icon: <Globe2 className="h-[13px] w-[13px]" aria-hidden="true" />,
        testId: 'devices-view-map',
      },
    ],
    [tr],
  )

  const handleCloseDrawer = useCallback(() => {
    setInspectedDeviceId(null)
    if (params.select) {
      setRouteParams({ select: undefined })
    }
  }, [params.select, setRouteParams])

  return (
    <div className="flex min-h-full flex-1 flex-col gap-4">
      <PageHeader
        className="mb-0"
        icon={<Laptop className="h-[18px] w-[18px]" aria-hidden="true" />}
        title={tr('设备', 'Devices')}
        badge={
          <div className="flex items-center gap-1.5">
            <PresencePill
              status={counts.online > 0 ? 'online' : 'offline'}
              label={tr(
                `${counts.online}/${counts.all} 在线`,
                `${counts.online}/${counts.all} Online`,
              )}
            />
            {mesh?.overlay && (
              <Badge tone="neutral" mono>
                {mesh.overlay}
              </Badge>
            )}
          </div>
        }
        subtitle={
          mesh?.org ||
          tr(
            '统一查看所有组网节点、实时延迟、远程桌面与电源控制。',
            'Manage mesh devices, live reachability, remote control, and wake actions.',
          )
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={pingAllRunning}
              disabled={counts.pingableOnline === 0}
              icon={<Activity className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handlePingAll()}
              data-testid="devices-ping-all-btn"
            >
              {tr('全部测速', 'Ping All')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              loading={isRefreshing}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleRefresh()}
              data-testid="devices-refresh-btn"
            >
              {tr('刷新', 'Refresh')}
            </Button>
          </>
        }
      />

      {/* Filter & View Switcher Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <SearchInput
          value={searchQuery}
          onChange={setSearchQuery}
          placeholder={
            isSuperadminDevice
              ? tr(
                  '搜索设备名、账号、IP、标签或地区…',
                  'Search name, account, IP, tag, or region…',
                )
              : tr(
                  '搜索设备名、IP、标签、系统或地区…',
                  'Search name, IP, tag, OS, or region…',
                )
          }
          clearLabel={tr('清除搜索', 'Clear search')}
          size="sm"
          className="w-full sm:w-[270px] md:w-[310px]"
          testId="devices-search-input"
        />

        <div className="flex flex-wrap items-center gap-2">
          {isSuperadminDevice && (
            <SegmentedControl
              value={scopeFilter}
              onChange={setScopeFilter}
              options={scopeOptions}
              size="sm"
              ariaLabel={tr('按账号范围筛选', 'Filter by account scope')}
              testId="devices-scope-filter"
            />
          )}
          <SegmentedControl
            value={statusFilter}
            onChange={setStatusFilter}
            options={statusOptions}
            size="sm"
            ariaLabel={tr('按在线状态筛选', 'Filter by online status')}
            testId="devices-status-filter"
          />
          <SegmentedControl
            value={viewMode}
            onChange={handleSwitchView}
            options={viewOptions}
            size="sm"
            ariaLabel={tr('切换列表或拓扑图视图', 'Switch between list and map view')}
            testId="devices-view-toggle"
          />
        </div>
      </div>

      {/* Main Content Area */}
      <div className={cn(isViewPending && 'opacity-75 transition-opacity duration-100')}>
        {viewMode === 'map' ? (
          <GlobeStage
            nodes={mapTopology.nodes}
            arcs={mapTopology.arcs}
            centerLabel={mesh?.center?.name ?? undefined}
            title={tr('设备全球拓扑', 'Device Global Topology')}
            subtitle={tr(
              `当前显示 ${filteredDevices.length} 台设备 · 点击任意节点查看详情`,
              `Showing ${filteredDevices.length} devices · Click any node to inspect`,
            )}
            theme={theme}
            locale={locale}
            isZh={isZh}
            loading={devicesQuery.isPending && devices.length === 0}
            pmtilesFetcher={isTauriRuntime() ? desktopPmTilesFetcher : undefined}
            selectedNodeId={inspectedDeviceId}
            onRefresh={() => void handleRefresh()}
            onSelectDevice={(id) => setInspectedDeviceId(id)}
            className="h-[max(520px,calc(100vh-235px))]"
            testId="devices-globe-stage"
          />
        ) : devicesQuery.isPending && devices.length === 0 ? (
          <Card padding="none">
            <LoadingShell label={tr('正在加载设备列表…', 'Loading devices…')} />
          </Card>
        ) : filteredDevices.length === 0 ? (
          <Card padding="none">
            <EmptyState
              icon={<Laptop className="h-5 w-5" aria-hidden="true" />}
              title={
                devices.length === 0
                  ? tr('暂无已接入设备', 'No devices enrolled')
                  : tr('没有匹配的设备', 'No matching devices')
              }
              description={
                devices.length === 0
                  ? tr(
                      '在目标主机安装 MeshHarbor 并登录同一账号后，设备会自动出现在此处。',
                      'Install MeshHarbor and sign in on your devices to see them here.',
                    )
                  : tr(
                      '尝试清空关键词或切换在线状态筛选条件。',
                      'Try clearing your search query or switching the status filter.',
                    )
              }
              action={
                devices.length > 0 || scopeFilter !== 'all' ? (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => {
                      setSearchQuery('')
                      setStatusFilter('all')
                      setScopeFilter('all')
                    }}
                  >
                    {tr('重置筛选', 'Reset Filters')}
                  </Button>
                ) : undefined
              }
            />
          </Card>
        ) : (
          <Card padding="none" className="overflow-hidden" data-testid="devices-list-card">
            {/* Desktop Column Header */}
            <div className="hidden items-center gap-2 border-b [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-4 py-2 text-[11.5px] font-semibold [color:var(--mh-ink-muted)] md:grid md:grid-cols-[minmax(0,1.25fr)_80px_114px_114px_198px] xl:grid-cols-[minmax(0,1.45fr)_98px_138px_126px_72px_228px] xl:gap-3">
              <span>{tr('设备', 'Device')}</span>
              <span>{tr('状态', 'Status')}</span>
              <span>{tr('组网 IP', 'Mesh IP')}</span>
              <span>{tr('延迟', 'Latency')}</span>
              <span className="hidden xl:inline">{tr('版本', 'Version')}</span>
              <span className="text-right">{tr('操作', 'Actions')}</span>
            </div>

            <div className="divide-y divide-[var(--mh-hairline-subtle)]">
              {filteredDevices.map((dev) => {
                const peer = peerLookup.get(dev)
                const online = isDeviceOnline(dev, peer)
                const presence = resolveDevicePresence(dev, peer, daemonConnected)
                const isSelf = Boolean(dev.is_self)
                const isCrossTenant = Boolean(dev.is_cross_tenant)
                const ownerLabel = formatCrossTenantOwnerLabel(dev)
                const ownerTooltip = formatCrossTenantOwnerTooltip(dev, tr)
                const ping = isCrossTenant ? undefined : livePings[dev.id]
                const effectiveRtt =
                  !isCrossTenant && ping && !ping.failed && typeof ping.rttMs === 'number'
                    ? ping.rttMs
                    : !isCrossTenant
                      ? (peer?.rtt_ms ?? null)
                      : null
                const carrier =
                  isSelf || isCrossTenant
                    ? null
                    : normalizeCarrierKind(peer?.connection, peer?.relay_kind, online)
                const carrierLabel = formatCarrierLabel(carrier, tr)
                const versionText = formatDisplayVersion(dev.agent_version || dev.version)
                const locationText = formatDeviceLocation(dev, locale)
                const tags = dev.tags ?? []
                const visibleTags = tags.slice(0, 3)
                const extraTagsCount = Math.max(0, tags.length - visibleTags.length)
                const displayName = dev.display_name?.trim() || dev.name

                return (
                  <div
                    key={dev.id}
                    data-testid={`device-row-${dev.id}`}
                    onClick={() => setInspectedDeviceId(dev.id)}
                    className={cn(
                      'grid cursor-pointer grid-cols-1 items-center gap-2 px-4 py-3 transition-colors duration-100',
                      'md:grid-cols-[minmax(0,1.25fr)_80px_114px_114px_198px] md:gap-2',
                      'xl:grid-cols-[minmax(0,1.45fr)_98px_138px_126px_72px_228px] xl:gap-3',
                      inspectedDeviceId === dev.id
                        ? '[background:var(--mh-tonal-primary)]'
                        : 'hover:[background:var(--mh-surface-hover)]',
                    )}
                  >
                    {/* Col 1: Device Identity + Badges + Tags */}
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
                          {isCrossTenant && (
                            <Badge
                              tone="warning"
                              size="xs"
                              className="max-w-[160px]"
                              title={ownerTooltip}
                              data-testid={`device-owner-badge-${dev.id}`}
                            >
                              <User className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                              <span className="min-w-0 truncate">
                                {ownerLabel ?? tr('其他账号', 'Other account')}
                              </span>
                            </Badge>
                          )}
                          {dev.is_relay && (
                            <Badge tone="warning" size="xs">
                              <Radio className="h-2.5 w-2.5" aria-hidden="true" />
                              {tr('中继', 'Relay')}
                            </Badge>
                          )}
                          {(dev.has_gpu || dev.gpu_server) && (
                            <Badge tone="success" size="xs">
                              <Cpu className="h-2.5 w-2.5" aria-hidden="true" />
                              {dev.gpu_count ? `${dev.gpu_count}×GPU` : 'GPU'}
                            </Badge>
                          )}
                          {(liveSessionsByDevice.get(dev.id) ?? 0) > 0 && (
                            <button
                              type="button"
                              data-testid={`device-sessions-badge-${dev.id}`}
                              onClick={(e) => {
                                e.stopPropagation()
                                navigate('terminal', { tab: 'sessions', openDevice: dev.id })
                              }}
                              title={tr('查看该主机活跃终端会话', 'View live terminal sessions on this host')}
                            >
                              <Badge tone="primary" size="xs" mono>
                                <TerminalSquare className="h-2.5 w-2.5" aria-hidden="true" />
                                {tr(
                                  `${liveSessionsByDevice.get(dev.id)} 会话`,
                                  `${liveSessionsByDevice.get(dev.id)} live`,
                                )}
                              </Badge>
                            </button>
                          )}
                        </div>
                        <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-1 text-[11.5px] [color:var(--mh-ink-muted)]">
                          {locationText && <span className="truncate">{locationText}</span>}
                          {!locationText && dev.os && <span className="truncate">{dev.os}</span>}
                          {versionText && (
                            <span className="mh-mono xl:hidden">
                              {`· ${versionText}`}
                            </span>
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

                    {/* Col 2: Presence Status */}
                    <div className="flex items-center">
                      <PresencePill
                        status={presence}
                        label={formatPresenceLabel(presence, tr)}
                      />
                    </div>

                    {/* Col 3: Mesh IP + Copy */}
                    <div className="flex min-w-0 items-center gap-1">
                      {!isCrossTenant && dev.overlay_ip ? (
                        <>
                          <span
                            title={dev.overlay_ip}
                            className="truncate mh-mono text-[12px] [color:var(--mh-ink-secondary)]"
                          >
                            {dev.overlay_ip}
                          </span>
                          <button
                            type="button"
                            aria-label={tr(`复制 ${dev.overlay_ip}`, `Copy ${dev.overlay_ip}`)}
                            title={tr('复制组网 IP', 'Copy Mesh IP')}
                            onClick={(e) => {
                              e.stopPropagation()
                              void handleCopyIp(dev.id, dev.overlay_ip!)
                            }}
                            className="flex h-6 w-6 shrink-0 items-center justify-center rounded-[6px] [color:var(--mh-ink-muted)] transition-colors hover:[background:var(--mh-tonal-neutral)] hover:[color:var(--mh-ink)]"
                          >
                            {copiedDeviceId === dev.id ? (
                              <Check className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
                            ) : (
                              <Copy className="h-3 w-3" aria-hidden="true" />
                            )}
                          </button>
                        </>
                      ) : (
                        <span
                          className="mh-mono text-[12px] [color:var(--mh-ink-muted)]"
                          data-testid={`device-ip-empty-${dev.id}`}
                        >
                          —
                        </span>
                      )}
                    </div>

                    {/* Col 4: Click-to-Ping Latency */}
                    <div
                      className="flex items-center"
                      onClick={!isSelf && !isCrossTenant && online ? (e) => e.stopPropagation() : undefined}
                    >
                      {isSelf ? (
                        <Badge tone="neutral" size="xs">
                          {tr('本机', 'Local')}
                        </Badge>
                      ) : isCrossTenant ? (
                        <Badge
                          tone="neutral"
                          size="xs"
                          title={tr(
                            '不同账号设备不支持本机组网测速',
                            'Overlay ping is only available for same-account devices',
                          )}
                          data-testid={`device-cross-account-conn-${dev.id}`}
                        >
                          {tr('跨账号', 'Cross-account')}
                        </Badge>
                      ) : (
                        <LatencyPill
                          mode="mesh"
                          ms={online ? effectiveRtt : null}
                          failed={Boolean(ping?.failed)}
                          stalled={Boolean(peer?.stalled)}
                          probing={Boolean(ping?.probing)}
                          pathLabel={online ? carrierLabel : undefined}
                          statusText={ping?.failed ? tr('超时', 'Timeout') : undefined}
                          onClick={online ? () => void pingSingle(dev, peer) : undefined}
                          title={
                            online
                              ? tr('点击重新测速', 'Click to ping device')
                              : tr('设备离线', 'Device offline')
                          }
                          testId={`device-latency-${dev.id}`}
                        />
                      )}
                    </div>

                    {/* Col 5: Version (dedicated column at xl+) */}
                    <div className="hidden items-center xl:flex">
                      {versionText ? (
                        <Badge
                          tone={dev.is_outdated ? 'warning' : 'neutral'}
                          size="xs"
                          mono
                        >
                          {versionText}
                        </Badge>
                      ) : (
                        <span className="text-[12px] [color:var(--mh-ink-muted)]">—</span>
                      )}
                    </div>

                    {/* Col 6: Actions */}
                    <div
                      className="flex items-center justify-end gap-1"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {online && (
                        <>
                          <Button
                            variant="tonal"
                            size="xs"
                            icon={<TerminalSquare className="h-3 w-3" aria-hidden="true" />}
                            onClick={() => navigate('terminal', { tab: 'sessions', openDevice: dev.id })}
                            title={tr('打开持久化终端', 'Open Terminal')}
                            data-testid={`device-open-terminal-${dev.id}`}
                          >
                            {tr('终端', 'SSH')}
                          </Button>
                          <Button
                            variant="secondary"
                            size="xs"
                            icon={<Terminal className="h-3 w-3" aria-hidden="true" />}
                            onClick={() => navigate('terminal', { tab: 'exec', target: dev.id })}
                            title={tr('在此主机快速执行命令', 'Quick Exec on host')}
                            data-testid={`device-quick-exec-${dev.id}`}
                          >
                            {tr('执行', 'Exec')}
                          </Button>
                        </>
                      )}
                      {!isSelf && online && (
                        <Button
                          variant="ghost"
                          size="xs"
                          loading={openingRemoteId === dev.id}
                          icon={<Monitor className="h-3 w-3" aria-hidden="true" />}
                          onClick={() => void handleOpenRemote(dev)}
                          title={tr('远程桌面', 'Remote Desktop')}
                          data-testid={`device-remote-${dev.id}`}
                        >
                          {tr('远控', 'RC')}
                        </Button>
                      )}
                      {!isSelf && !online && (
                        <Button
                          variant="secondary"
                          size="xs"
                          loading={sendingWolId === dev.id}
                          icon={<Zap className="h-3 w-3" aria-hidden="true" />}
                          onClick={() => void handleQuickWol(dev)}
                          data-testid={`device-wol-${dev.id}`}
                        >
                          {tr('唤醒', 'Wake')}
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="xs"
                        iconRight={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
                        onClick={() => setInspectedDeviceId(dev.id)}
                        data-testid={`device-details-${dev.id}`}
                        aria-label={tr('详情', 'Details')}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          </Card>
        )}
      </div>

      <DeviceInspectorDrawer
        device={inspectedDevice}
        peer={inspectedPeer}
        tenantId={status?.tenant_id}
        pingSample={inspectedDevice ? livePings[inspectedDevice.id] ?? null : null}
        onPing={pingSingle}
        open={Boolean(inspectedDevice)}
        onOpenChange={(next) => {
          if (!next) handleCloseDrawer()
        }}
      />
    </div>
  )
}

export default DevicesPage
