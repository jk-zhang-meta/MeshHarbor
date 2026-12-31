// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * MeshHarbor 9.0.0 Desktop Overview screen.
 *
 * Displays local identity & health hero, pending remote consent approvals,
 * 4 macOS Sequoia KPI cards, interactive 3D/2D Global Mesh Topology alongside
 * frequent online devices, local background service & update strip, and the
 * slide-over DeviceInspectorDrawer.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Check,
  ChevronRight,
  Copy,
  Download,
  Laptop,
  Monitor,
  Network,
  RefreshCw,
  RotateCw,
  Server,
  Shield,
  ShieldAlert,
  User,
} from 'lucide-react'
import {
  desktopApi,
  detectRuntimeOs,
  getAccountEpoch,
  isTauriRuntime,
  launchRemoteControlSession,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type DesktopDeviceItem,
  type DesktopDevicePeer,
  type LocalVpnSnapshot,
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
  useToast,
  type PresenceStatus,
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
  isDeviceOnline,
  normalizeCarrierKind,
  type LivePingSample,
} from '@/features/devices/DeviceInspectorDrawer'

function extractServerHost(serverUrl: string | null | undefined): string {
  const raw = (serverUrl ?? '').trim()
  if (!raw) return ''
  try {
    return new URL(raw).host
  } catch {
    return raw.replace(/^https?:\/\//i, '').replace(/\/.*$/, '')
  }
}

function resolveActiveVpnExit(vpn: LocalVpnSnapshot | null | undefined): string {
  if (!vpn) return ''
  const selector =
    vpn.groups.find((g) => g.editable && g.now) ??
    vpn.groups.find((g) => g.type === 'Selector' && g.now) ??
    vpn.groups[0]
  if (selector?.now) return selector.now
  if (vpn.exit_region) return vpn.exit_region
  if (vpn.exit_ip) return vpn.exit_ip
  if (vpn.active_profile_name) return vpn.active_profile_name
  return ''
}

function formatVpnModeSummary(
  vpn: LocalVpnSnapshot | null | undefined,
  tr: (zh: string, en: string) => string,
): string {
  if (!vpn) return tr('未连接', 'Idle')
  const routeLabel =
    vpn.route_mode === 'global'
      ? tr('全局', 'Global')
      : vpn.route_mode === 'direct'
        ? tr('直连', 'Direct')
        : tr('规则', 'Rule')
  const gwLabel =
    vpn.gateway_mode === 'tun'
      ? 'TUN'
      : vpn.gateway_mode === 'router_mix'
        ? tr('路由网关', 'Router')
        : vpn.gateway_mode === 'proxy'
          ? tr('系统代理', 'Proxy')
          : ''
  return gwLabel ? `${routeLabel} · ${gwLabel}` : routeLabel
}

export function OverviewPage() {
  const { tr, locale, isZh } = useI18n()
  const { theme } = useTheme()
  const toast = useToast()
  const queryClient = useQueryClient()
  const { navigate } = useDesktopRouter()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()

  const [inspectedDeviceId, setInspectedDeviceId] = useState<string | null>(null)
  const [livePings, setLivePings] = useState<Record<string, LivePingSample>>({})
  const [isRefreshing, setIsRefreshing] = useState(false)
  const [copiedIp, setCopiedIp] = useState(false)
  const [decidingSessionId, setDecidingSessionId] = useState<string | null>(null)
  const [openingRemoteId, setOpeningRemoteId] = useState<string | null>(null)
  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [applyingUpdate, setApplyingUpdate] = useState(false)
  const [restartingDaemon, setRestartingDaemon] = useState(false)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  // Clear local transient ping cache & selection when account epoch transitions.
  useEffect(() => {
    setLivePings({})
    setInspectedDeviceId(null)
    setOpeningRemoteId(null)
  }, [epoch])

  const statusQuery = useQuery({
    queryKey: queryKeys.daemon.status(epoch),
    queryFn: () => desktopApi.daemon.getStatus(),
    refetchInterval: visible ? 8_000 : false,
  })

  const deviceViewQuery = useQuery({
    queryKey: queryKeys.daemon.deviceView(epoch),
    queryFn: () => desktopApi.daemon.getDeviceView(),
    refetchInterval: visible ? 8_000 : false,
  })

  const devicesQuery = useQuery({
    queryKey: queryKeys.daemon.devices(epoch),
    queryFn: () => desktopApi.daemon.getDevices(1, 100),
    refetchInterval: visible ? 15_000 : false,
  })

  const meshQuery = useQuery({
    queryKey: queryKeys.daemon.mesh(epoch),
    queryFn: () => desktopApi.daemon.getMesh(),
    refetchInterval: visible ? 15_000 : false,
  })

  const vpnQuery = useQuery({
    queryKey: queryKeys.vpn.snapshot(epoch),
    queryFn: () => desktopApi.vpn.getSnapshot(),
    refetchInterval: visible ? 8_000 : false,
  })

  const updateQuery = useQuery({
    queryKey: queryKeys.daemon.updateStatus(epoch),
    queryFn: () => desktopApi.daemon.getUpdateStatus(),
    refetchInterval: visible ? 60_000 : false,
  })

  const consentsQuery = useQuery({
    queryKey: queryKeys.daemon.pendingConsents(epoch),
    queryFn: () => desktopApi.daemon.getPendingConsents(),
    refetchInterval: visible ? 5_000 : false,
  })

  const status = statusQuery.data ?? null
  const deviceView = deviceViewQuery.data ?? null
  const devices = devicesQuery.data ?? []
  const mesh = meshQuery.data ?? null
  const vpn = vpnQuery.data ?? null
  const updateInfo = updateQuery.data ?? null
  const pendingConsents = consentsQuery.data ?? []

  const peerLookup = useMemo(
    () => createPeerLookup(deviceView?.peers),
    [deviceView?.peers],
  )

  const selfDevice = useMemo(() => {
    return (
      devices.find((d) => d.is_self) ??
      devices.find(
        (d) => Boolean(status?.agent_id) && d.id === status?.agent_id,
      ) ??
      devices.find(
        (d) =>
          Boolean(deviceView?.status?.overlay_ip) &&
          d.overlay_ip === deviceView?.status?.overlay_ip,
      ) ??
      null
    )
  }, [devices, status?.agent_id, deviceView?.status?.overlay_ip])

  const localDeviceName =
    selfDevice?.display_name?.trim() ||
    status?.device_name?.trim() ||
    deviceView?.status?.name?.trim() ||
    tr('本机设备', 'This Device')

  const localOverlayIp =
    status?.overlay_ip ||
    deviceView?.status?.overlay_ip ||
    selfDevice?.overlay_ip ||
    null

  const serverHost = extractServerHost(status?.server_url)
  const displayVersion = formatDisplayVersion(
    status?.agent_version || deviceView?.status?.version || updateInfo?.current || '9.0.0',
  )

  // Strict zero-false-disconnected state resolution for Control Server.
  const controlConnected = Boolean(
    status?.connected ||
      status?.control_connected ||
      status?.control_plane_state === 'connected' ||
      deviceView?.status?.connected,
  )
  const serviceRunning = Boolean(status?.service_running ?? status?.running ?? deviceView?.available)
  const controlSyncing =
    !controlConnected &&
    (statusQuery.isPending ||
      deviceViewQuery.isPending ||
      status?.control_plane_state === 'connecting' ||
      (serviceRunning && status?.enrolled !== false))

  const controlPresence: PresenceStatus = controlConnected
    ? 'online'
    : controlSyncing
      ? 'reconnecting'
      : 'offline'

  const controlStatusLabel = controlConnected
    ? tr('已连接', 'Connected')
    : controlSyncing
      ? tr('正在同步…', 'Syncing…')
      : status && !status.enrolled && !status.has_invitations
        ? tr('未登录', 'Not Signed In')
        : tr('待重连', 'Waiting to Reconnect')

  const { onlineCount, directPeersCount, relayPeersCount } = useMemo(() => {
    let online = 0
    for (const d of devices) {
      if (isDeviceOnline(d, peerLookup.get(d))) online += 1
    }

    let direct = 0
    let relay = 0
    if (deviceView?.peers?.length) {
      for (const p of deviceView.peers) {
        if (!p.online) continue
        const carrier = normalizeCarrierKind(p.connection, p.relay_kind, true)
        if (carrier === 'relay' || carrier === 'derp') relay += 1
        else direct += 1
      }
    } else {
      direct = status?.direct_peers ?? 0
      relay = status?.relay_peers ?? 0
    }
    return { onlineCount: online, directPeersCount: direct, relayPeersCount: relay }
  }, [devices, peerLookup, deviceView?.peers, status?.direct_peers, status?.relay_peers])

  const topology = useMemo(
    () =>
      buildGlobeTopology({
        devices,
        deviceView,
        mesh,
        livePings,
        daemonConnected: controlConnected,
      }),
    [devices, deviceView, mesh, livePings, controlConnected],
  )

  const frequentDevices = useMemo(() => {
    return [...devices]
      .sort((a, b) => {
        if (a.is_self !== b.is_self) return a.is_self ? -1 : 1
        const peerA = peerLookup.get(a)
        const peerB = peerLookup.get(b)
        const onA = isDeviceOnline(a, peerA)
        const onB = isDeviceOnline(b, peerB)
        if (onA !== onB) return onA ? -1 : 1
        const crossA = Boolean(a.is_cross_tenant)
        const crossB = Boolean(b.is_cross_tenant)
        if (crossA !== crossB) return crossA ? 1 : -1
        const rttA = livePings[a.id]?.rttMs ?? peerA?.rtt_ms ?? Number.POSITIVE_INFINITY
        const rttB = livePings[b.id]?.rttMs ?? peerB?.rtt_ms ?? Number.POSITIVE_INFINITY
        if (rttA !== rttB) return rttA - rttB
        return (a.display_name || a.name).localeCompare(b.display_name || b.name)
      })
  }, [devices, peerLookup, livePings])

  const inspectedDevice = useMemo(
    () => devices.find((d) => d.id === inspectedDeviceId) ?? null,
    [devices, inspectedDeviceId],
  )
  const inspectedPeer = useMemo(
    () => (inspectedDevice ? peerLookup.get(inspectedDevice) : null),
    [inspectedDevice, peerLookup],
  )

  const handleRefreshAll = useCallback(async () => {
    setIsRefreshing(true)
    try {
      await Promise.allSettled([
        statusQuery.refetch(),
        deviceViewQuery.refetch(),
        devicesQuery.refetch(),
        meshQuery.refetch(),
        vpnQuery.refetch(),
        updateQuery.refetch(),
        consentsQuery.refetch(),
      ])
    } finally {
      if (mountedRef.current) setIsRefreshing(false)
    }
  }, [
    statusQuery,
    deviceViewQuery,
    devicesQuery,
    meshQuery,
    vpnQuery,
    updateQuery,
    consentsQuery,
  ])

  const handleCopyLocalIp = useCallback(async () => {
    if (!localOverlayIp) return
    const ok = await copyTextToClipboard(localOverlayIp)
    if (ok) {
      setCopiedIp(true)
      toast.success(tr(`已复制组网 IP：${localOverlayIp}`, `Copied Mesh IP: ${localOverlayIp}`))
      window.setTimeout(() => {
        if (mountedRef.current) setCopiedIp(false)
      }, 1600)
    } else {
      toast.error(tr('复制失败', 'Failed to copy'))
    }
  }, [localOverlayIp, toast, tr])

  const pingSingle = useCallback(
    async (device: DesktopDeviceItem, peer?: DesktopDevicePeer | null) => {
      if (device.is_self || device.is_cross_tenant) return
      const startEpoch = getAccountEpoch()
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
        if (!mountedRef.current || getAccountEpoch() !== startEpoch) return
        setLivePings((prev) => ({
          ...prev,
          [device.id]: {
            rttMs: res.rtt_ms,
            failed: false,
            probing: false,
            updatedAtMs: Date.now(),
          },
        }))
      } catch (err) {
        if (!mountedRef.current || getAccountEpoch() !== startEpoch) return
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
      }
    },
    [],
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

  const handleDecideConsent = useCallback(
    async (sessionId: string, approve: boolean) => {
      setDecidingSessionId(sessionId)
      try {
        await desktopApi.daemon.decideConsent(sessionId, approve)
        await queryClient.invalidateQueries({
          queryKey: queryKeys.daemon.pendingConsents(epoch),
        })
        toast.success(
          approve
            ? tr('已允许该远程连接请求', 'Remote access request approved')
            : tr('已拒绝该远程连接请求', 'Remote access request denied'),
        )
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err)
        toast.error(tr(`操作失败：${msg}`, `Action failed: ${msg}`))
      } finally {
        if (mountedRef.current) setDecidingSessionId(null)
      }
    },
    [epoch, queryClient, toast, tr],
  )

  const handleCheckUpdate = useCallback(async () => {
    setCheckingUpdate(true)
    try {
      const res = await desktopApi.daemon.checkUpdate()
      queryClient.setQueryData(queryKeys.daemon.updateStatus(epoch), res)
      if (res.update_available || res.staged_ready) {
        const nextVer = formatDisplayVersion(res.latest)
        toast.info(
          tr(
            `发现新版本 ${nextVer || res.latest || ''}`,
            `New version ${nextVer || res.latest || ''} available`,
          ),
        )
      } else {
        toast.success(tr('当前已是最新版本', 'MeshHarbor is up to date'))
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`检查更新失败：${msg}`, `Update check failed: ${msg}`))
    } finally {
      if (mountedRef.current) setCheckingUpdate(false)
    }
  }, [epoch, queryClient, toast, tr])

  const handleApplyUpdate = useCallback(async () => {
    setApplyingUpdate(true)
    try {
      const res = await desktopApi.daemon.applyUpdate()
      queryClient.setQueryData(queryKeys.daemon.updateStatus(epoch), res)
      toast.success(tr('已开始安装更新', 'Update installation started'))
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`安装更新失败：${msg}`, `Failed to install update: ${msg}`))
    } finally {
      if (mountedRef.current) setApplyingUpdate(false)
    }
  }, [epoch, queryClient, toast, tr])

  const handleRestartDaemon = useCallback(async () => {
    setRestartingDaemon(true)
    try {
      const res = await desktopApi.daemon.restartDaemon('overview-strip')
      if (res.refusal) {
        toast.warning(res.refusal)
      } else {
        toast.success(tr('后台服务正在重启…', 'Background service restarting…'))
      }
      await Promise.allSettled([
        queryClient.invalidateQueries({ queryKey: queryKeys.daemon.status(epoch) }),
        queryClient.invalidateQueries({ queryKey: queryKeys.daemon.deviceView(epoch) }),
      ])
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err)
      toast.error(tr(`重启服务失败：${msg}`, `Failed to restart service: ${msg}`))
    } finally {
      if (mountedRef.current) setRestartingDaemon(false)
    }
  }, [epoch, queryClient, toast, tr])

  const activeVpnExit = useMemo(() => resolveActiveVpnExit(vpn), [vpn])
  const vpnModeSummary = useMemo(() => formatVpnModeSummary(vpn, tr), [vpn, tr])

  const updateSummaryText = useMemo(() => {
    if (!updateInfo) return tr('版本状态同步中…', 'Checking version…')
    if (updateInfo.update_available || updateInfo.staged_ready) {
      const latestVer = formatDisplayVersion(updateInfo.latest) || updateInfo.latest || ''
      return tr(`可升级至 ${latestVer}`, `Update ${latestVer} ready`)
    }
    switch (updateInfo.stage) {
      case 'checking':
        return tr('正在检查更新…', 'Checking for updates…')
      case 'downloading':
        return tr('正在下载更新…', 'Downloading update…')
      case 'verifying':
        return tr('正在校验安装包…', 'Verifying update…')
      case 'installing':
      case 'restarting':
        return tr('正在应用更新…', 'Applying update…')
      case 'failed':
        return updateInfo.message || tr('上次检查更新失败', 'Last update check failed')
      case 'disabled':
        return tr('自动更新已关闭', 'Auto-update disabled')
      default:
        return tr('已是最新版本', 'Up to date')
    }
  }, [updateInfo, tr])

  return (
    <div className="flex min-h-full flex-1 flex-col gap-4" data-testid="overview-page">
      {/* Top Hero Header */}
      <PageHeader
        className="mb-0"
        icon={<OsIcon os={selfDevice?.os || detectRuntimeOs()} size={19} />}
        title={localDeviceName}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <PresencePill
              status={controlPresence}
              label={controlStatusLabel}
              testId="overview-presence-pill"
            />
            {displayVersion && (
              <Badge tone="neutral" mono>
                {`MeshHarbor ${displayVersion}`}
              </Badge>
            )}
          </div>
        }
        subtitle={
          [
            serverHost || null,
            localOverlayIp || null,
            mesh?.org || null,
          ]
            .filter(Boolean)
            .join(' · ') ||
          tr('全球加密组网与远程桌面控制中心', 'Encrypted global mesh and remote desktop control center')
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              loading={isRefreshing}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleRefreshAll()}
              data-testid="overview-refresh-btn"
            >
              {tr('刷新', 'Refresh')}
            </Button>
            <Button
              variant="secondary"
              size="sm"
              icon={<Laptop className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => navigate('devices')}
              data-testid="overview-open-devices-btn"
            >
              {tr('设备', 'Devices')}
            </Button>
            <Button
              variant="tonal"
              size="sm"
              icon={<Shield className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => navigate('vpn')}
              data-testid="overview-open-vpn-btn"
            >
              {tr('VPN 代理', 'VPN Proxy')}
            </Button>
          </>
        }
      />

      {/* Pending Remote Consents Card (conditional) */}
      {pendingConsents.length > 0 && (
        <Card
          padding="none"
          data-testid="overview-pending-consents"
          className="overflow-hidden [border-color:var(--mh-warning)]"
        >
          <div className="flex items-center justify-between gap-2 border-b [border-color:var(--mh-hairline)] [background:var(--mh-tonal-warning)] px-4 py-2.5 [color:var(--mh-warning-ink)]">
            <div className="flex items-center gap-2 text-[13px] font-semibold">
              <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>
                {tr(
                  `待处理的远程连接请求 (${pendingConsents.length})`,
                  `Pending Remote Access Requests (${pendingConsents.length})`,
                )}
              </span>
            </div>
            <Badge tone="warning" size="xs">
              {tr('需要确认', 'Action Required')}
            </Badge>
          </div>
          <div className="divide-y divide-[var(--mh-hairline-subtle)]">
            {pendingConsents.map((consent) => {
              const busy = decidingSessionId === consent.session_id
              return (
                <div
                  key={consent.session_id}
                  data-testid={`consent-item-${consent.session_id}`}
                  className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2 text-[13px]">
                      <span className="font-semibold [color:var(--mh-ink)]">
                        {consent.controller_name}
                      </span>
                      <span className="[color:var(--mh-ink-muted)]">→</span>
                      <span className="font-medium [color:var(--mh-ink-secondary)]">
                        {localDeviceName}
                      </span>
                      {consent.org && (
                        <Badge tone="neutral" size="xs">
                          {consent.org}
                        </Badge>
                      )}
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-[12px] [color:var(--mh-ink-muted)]">
                      <span>
                        {tr('请求权限：', 'Requested: ')}
                        <span className="font-medium [color:var(--mh-ink-secondary)]">
                          {consent.permissions || tr('远程控制', 'Remote access')}
                        </span>
                      </span>
                      {consent.detail && <span>· {consent.detail}</span>}
                      {consent.timeout_secs > 0 && (
                        <span className="mh-tabular">
                          · {tr(`${consent.timeout_secs} 秒内有效`, `Expires in ${consent.timeout_secs}s`)}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Button
                      variant="danger-tonal"
                      size="sm"
                      loading={busy}
                      disabled={Boolean(decidingSessionId)}
                      onClick={() => void handleDecideConsent(consent.session_id, false)}
                      data-testid={`consent-deny-${consent.session_id}`}
                    >
                      {tr('拒绝', 'Deny')}
                    </Button>
                    <Button
                      variant="primary"
                      size="sm"
                      loading={busy}
                      disabled={Boolean(decidingSessionId)}
                      onClick={() => void handleDecideConsent(consent.session_id, true)}
                      data-testid={`consent-approve-${consent.session_id}`}
                    >
                      {tr('允许连接', 'Approve')}
                    </Button>
                  </div>
                </div>
              )
            })}
          </div>
        </Card>
      )}

      {/* 4 Sequoia KPI Cards */}
      <div className="grid grid-cols-2 gap-3.5 lg:grid-cols-4">
        {/* KPI 1: Control Server */}
        <Card
          padding="md"
          data-testid="kpi-control-server"
          className="flex min-w-0 flex-col justify-between gap-2.5"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('控制服务器', 'Control Server')}
            </span>
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
              <Server className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
          </div>
          <div className="min-w-0">
            <PresencePill status={controlPresence} label={controlStatusLabel} />
            <p
              title={serverHost || undefined}
              className="mt-1.5 truncate mh-mono text-[11.5px] [color:var(--mh-ink-muted)]"
            >
              {serverHost || tr('等待配置服务器', 'No server configured')}
            </p>
          </div>
        </Card>

        {/* KPI 2: Mesh Network */}
        <Card
          padding="md"
          data-testid="kpi-mesh-network"
          className="flex min-w-0 flex-col justify-between gap-2.5"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('组网地址', 'Mesh Network')}
            </span>
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]">
              <Network className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
          </div>
          <div className="min-w-0">
            {localOverlayIp ? (
              <button
                type="button"
                onClick={() => void handleCopyLocalIp()}
                title={tr('点击复制本机组网 IP', 'Click to copy local Mesh IP')}
                data-testid="kpi-copy-overlay-ip"
                className="group inline-flex max-w-full items-center gap-1.5 rounded-[7px] px-1 -mx-1 py-0.5 text-left transition-colors hover:[background:var(--mh-tonal-neutral)]"
              >
                <span className="truncate mh-mono text-[16px] font-semibold tracking-[-0.02em] [color:var(--mh-ink)]">
                  {localOverlayIp}
                </span>
                {copiedIp ? (
                  <Check className="h-3.5 w-3.5 shrink-0 [color:var(--mh-success)]" aria-hidden="true" />
                ) : (
                  <Copy
                    className="h-3 w-3 shrink-0 [color:var(--mh-ink-muted)] opacity-70 transition-opacity group-hover:opacity-100"
                    aria-hidden="true"
                  />
                )}
              </button>
            ) : (
              <div className="mh-mono text-[16px] font-semibold [color:var(--mh-ink-muted)]">—</div>
            )}
            <p className="mt-1 truncate text-[11.5px] mh-tabular [color:var(--mh-ink-muted)]">
              {tr(
                `${directPeersCount} 直连 · ${relayPeersCount} 中继`,
                `${directPeersCount} direct · ${relayPeersCount} relay`,
              )}
            </p>
          </div>
        </Card>

        {/* KPI 3: VPN Proxy */}
        <Card
          interactive
          padding="md"
          data-testid="kpi-vpn-proxy"
          role="button"
          tabIndex={0}
          onClick={() => navigate('vpn')}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              navigate('vpn')
            }
          }}
          className="flex min-w-0 flex-col justify-between gap-2.5 text-left"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('VPN 代理', 'VPN Proxy')}
            </span>
            <span
              className={cn(
                'flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px]',
                vpn?.running
                  ? '[background:var(--mh-tonal-success)] [color:var(--mh-success-ink)]'
                  : '[background:var(--mh-tonal-neutral)] [color:var(--mh-ink-muted)]',
              )}
            >
              <Shield className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              <PresencePill
                status={vpn?.running ? 'online' : vpnQuery.isPending ? 'reconnecting' : 'offline'}
                label={
                  vpn?.running
                    ? tr('运行中', 'Running')
                    : vpnQuery.isPending
                      ? tr('读取中…', 'Loading…')
                      : tr('已停止', 'Stopped')
                }
              />
              {vpn?.running && (
                <Badge tone="neutral" size="xs">
                  {vpnModeSummary}
                </Badge>
              )}
            </div>
            <p
              title={activeVpnExit || undefined}
              className="mt-1.5 flex items-center justify-between gap-1 text-[11.5px] [color:var(--mh-ink-muted)]"
            >
              <span className="truncate">
                {activeVpnExit || tr('点击管理代理与规则', 'Manage proxies & rules')}
              </span>
              <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-65" aria-hidden="true" />
            </p>
          </div>
        </Card>

        {/* KPI 4: Online Devices */}
        <Card
          interactive
          padding="md"
          data-testid="kpi-online-devices"
          role="button"
          tabIndex={0}
          onClick={() => navigate('devices')}
          onKeyDown={(e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault()
              navigate('devices')
            }
          }}
          className="flex min-w-0 flex-col justify-between gap-2.5 text-left"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="truncate text-[12px] font-medium [color:var(--mh-ink-muted)]">
              {tr('在线设备', 'Online Devices')}
            </span>
            <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-primary)] [color:var(--mh-primary-ink)]">
              <Laptop className="h-3.5 w-3.5" aria-hidden="true" />
            </span>
          </div>
          <div className="min-w-0">
            <div className="flex items-baseline gap-1 mh-tabular">
              <span className="text-[20px] font-semibold leading-none tracking-[-0.02em] [color:var(--mh-ink)]">
                {onlineCount}
              </span>
              <span className="text-[13px] font-medium [color:var(--mh-ink-muted)]">
                / {devices.length}
              </span>
            </div>
            <p className="mt-1.5 flex items-center justify-between gap-1 text-[11.5px] [color:var(--mh-ink-muted)]">
              <span className="truncate">
                {tr('查看全部设备与拓扑', 'View all devices & map')}
              </span>
              <ChevronRight className="h-3.5 w-3.5 shrink-0 opacity-65" aria-hidden="true" />
            </p>
          </div>
        </Card>
      </div>

      {/* Main Split Stage: Globe + Frequent Online Devices (stretches to fill full screen height) */}
      <div className="grid flex-1 grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1.55fr)_minmax(380px,1fr)]">
        <GlobeStage
          nodes={topology.nodes}
          arcs={topology.arcs}
          centerLabel={mesh?.center?.name ?? undefined}
          title={tr('全球互联拓扑', 'Global Mesh Topology')}
          subtitle={mesh?.org || serverHost || undefined}
          theme={theme}
          locale={locale}
          isZh={isZh}
          loading={devicesQuery.isPending && devices.length === 0}
          pmtilesFetcher={isTauriRuntime() ? desktopPmTilesFetcher : undefined}
          selectedNodeId={inspectedDeviceId}
          onRefresh={() => void handleRefreshAll()}
          onSelectDevice={(id) => setInspectedDeviceId(id)}
          className="h-[460px] xl:h-[max(460px,calc(100vh-348px))]"
          testId="overview-globe-stage"
        />

        {/* Online & Frequently Used Devices Card */}
        <Card
          padding="none"
          data-testid="overview-devices-card"
          className="flex min-w-0 flex-col overflow-hidden xl:h-[max(460px,calc(100vh-348px))]"
        >
          <header className="flex items-center justify-between gap-2 border-b [border-color:var(--mh-hairline)] px-4 py-3">
            <div className="flex min-w-0 items-center gap-2">
              <h2 className="truncate text-[14.5px] font-semibold tracking-[-0.01em] [color:var(--mh-ink)]">
                {tr('在线与常用设备', 'Online & Frequent Devices')}
              </h2>
              <Badge tone="success" size="xs" mono>
                {`${onlineCount}/${devices.length}`}
              </Badge>
            </div>
            <Button
              variant="ghost"
              size="xs"
              iconRight={<ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => navigate('devices')}
              data-testid="overview-view-all-devices-btn"
            >
              {tr('查看全部', 'View All')}
            </Button>
          </header>

          {devicesQuery.isPending && devices.length === 0 ? (
            <LoadingShell
              compact
              label={tr('正在加载设备列表…', 'Loading devices…')}
              className="flex-1"
            />
          ) : frequentDevices.length === 0 ? (
            <EmptyState
              compact
              icon={<Laptop className="h-5 w-5" aria-hidden="true" />}
              title={tr('暂无已接入设备', 'No devices connected')}
              description={tr(
                '登录账号或在另一台设备安装 MeshHarbor 后即可自动组网。',
                'Sign in or install MeshHarbor on another device to build your mesh.',
              )}
              action={
                <Button variant="secondary" size="sm" onClick={() => navigate('account')}>
                  {tr('账号与邀请', 'Account & Invites')}
                </Button>
              }
            />
          ) : (
            <div className="flex-1 divide-y divide-[var(--mh-hairline-subtle)] overflow-y-auto mh-scroll">
              {frequentDevices.map((dev) => {
                const peer = peerLookup.get(dev)
                const online = isDeviceOnline(dev, peer)
                const isCrossTenant = Boolean(dev.is_cross_tenant)
                const isSelf = Boolean(!isCrossTenant && (dev.is_self || (selfDevice && dev.id === selfDevice.id)))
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
                const loc = formatDeviceLocation(dev, locale)

                return (
                  <div
                    key={dev.id}
                    data-testid={`overview-device-row-${dev.id}`}
                    onClick={() => setInspectedDeviceId(dev.id)}
                    className={cn(
                      'flex cursor-pointer items-center justify-between gap-2.5 px-3.5 py-2.5 transition-colors duration-100',
                      inspectedDeviceId === dev.id
                        ? '[background:var(--mh-tonal-primary)]'
                        : 'hover:[background:var(--mh-surface-hover)]',
                    )}
                  >
                    <div className="flex min-w-0 flex-1 items-center gap-2.5">
                      <div className="relative flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] [background:var(--mh-tonal-neutral)] [color:var(--mh-ink-secondary)]">
                        <OsIcon os={isSelf ? (dev.os || detectRuntimeOs()) : dev.os} size={16} />
                        <span
                          aria-hidden="true"
                          className={cn(
                            'absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 [border-color:var(--mh-surface)]',
                            online
                              ? '[background:var(--mh-success)]'
                              : '[background:var(--mh-ink-muted)] opacity-60',
                          )}
                        />
                      </div>
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-1.5">
                          <span
                            title={dev.display_name?.trim() || dev.name}
                            className="truncate text-[13px] font-medium [color:var(--mh-ink)]"
                          >
                            {dev.display_name?.trim() || dev.name}
                          </span>
                          {isSelf && (
                            <Badge tone="primary" size="xs" className="shrink-0">
                              {tr('本机', 'This device')}
                            </Badge>
                          )}
                          {isCrossTenant && (
                            <Badge
                              tone="warning"
                              size="xs"
                              className="max-w-[128px] shrink-0"
                              title={ownerTooltip}
                              data-testid={`overview-device-owner-${dev.id}`}
                            >
                              <User className="h-2.5 w-2.5 shrink-0" aria-hidden="true" />
                              <span className="min-w-0 truncate">
                                {ownerLabel ?? tr('其他账号', 'Other account')}
                              </span>
                            </Badge>
                          )}
                        </div>
                        <div className="mt-0.5 flex min-w-0 items-center gap-1.5 text-[11.5px] [color:var(--mh-ink-muted)]">
                          <span className="shrink-0 mh-mono">
                            {!isCrossTenant && dev.overlay_ip ? dev.overlay_ip : '—'}
                          </span>
                          {loc && (
                            <span title={loc} className="min-w-0 truncate">
                              · {loc}
                            </span>
                          )}
                        </div>
                      </div>
                    </div>

                    <div
                      className="flex shrink-0 items-center gap-1.5"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {!isSelf && !isCrossTenant && (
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
                              ? tr('点击重新测速', 'Click to probe latency')
                              : tr('设备离线', 'Device offline')
                          }
                          testId={`overview-latency-${dev.id}`}
                        />
                      )}
                      {online && !isSelf && (
                        <Button
                          variant="tonal"
                          size="xs"
                          loading={openingRemoteId === dev.id}
                          icon={<Monitor className="h-3 w-3" aria-hidden="true" />}
                          onClick={() => void handleOpenRemote(dev)}
                          data-testid={`overview-remote-btn-${dev.id}`}
                        >
                          {tr('远控', 'Remote')}
                        </Button>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      </div>

      {/* Bottom Local Service & Update Strip */}
      <Card
        padding="md"
        data-testid="overview-service-strip"
        className="flex flex-wrap items-center justify-between gap-3"
      >
        <div className="flex min-w-0 flex-wrap items-center gap-3">
          <PresencePill
            status={serviceRunning ? 'online' : statusQuery.isPending ? 'reconnecting' : 'offline'}
            label={
              serviceRunning
                ? tr('本地服务运行中', 'Local Service Running')
                : statusQuery.isPending
                  ? tr('正在检测服务…', 'Checking Service…')
                  : tr('本地服务未启动', 'Local Service Stopped')
            }
          />
          {displayVersion && (
            <span className="mh-mono text-[12px] font-medium [color:var(--mh-ink-secondary)]">
              {`MeshHarbor ${displayVersion}`}
            </span>
          )}
          <span className="text-[12.5px] [color:var(--mh-ink-muted)]">
            {updateSummaryText}
          </span>
        </div>

        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            variant="secondary"
            size="sm"
            loading={checkingUpdate}
            icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => void handleCheckUpdate()}
            data-testid="overview-check-update-btn"
          >
            {tr('检查更新', 'Check Updates')}
          </Button>

          {(updateInfo?.update_available || updateInfo?.staged_ready) && (
            <Button
              variant="primary"
              size="sm"
              loading={applyingUpdate}
              icon={<Download className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() => void handleApplyUpdate()}
              data-testid="overview-apply-update-btn"
            >
              {tr('立即更新', 'Install Update')}
            </Button>
          )}

          <Button
            variant="secondary"
            size="sm"
            loading={restartingDaemon}
            icon={<RotateCw className="h-3.5 w-3.5" aria-hidden="true" />}
            onClick={() => void handleRestartDaemon()}
            data-testid="overview-restart-daemon-btn"
          >
            {tr('重启服务', 'Restart Service')}
          </Button>
        </div>
      </Card>

      <DeviceInspectorDrawer
        device={inspectedDevice}
        peer={inspectedPeer}
        tenantId={status?.tenant_id}
        pingSample={inspectedDevice ? livePings[inspectedDevice.id] ?? null : null}
        onPing={pingSingle}
        open={Boolean(inspectedDevice)}
        onOpenChange={(next) => {
          if (!next) setInspectedDeviceId(null)
        }}
      />
    </div>
  )
}

export default OverviewPage
