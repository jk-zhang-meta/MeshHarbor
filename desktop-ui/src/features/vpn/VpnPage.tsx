// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Complete VPN Proxy Workspace (`VpnPage`) for MeshHarbor 9.0.0 Desktop UI.
 *
 * - Top-level Clash Verge-aligned tabs:
 *   Overview | Proxies | Subscriptions | Rules | Connections | Logs | Settings
 *   (with backwards-compatible URL aliases `routing -> rules` and `activity -> connections`).
 * - Zero-freeze instant tab switching: synchronous `selectedTab` highlight on Frame 0
 *   paired with React 19 `useTransition` (`committedTab`).
 * - Clean human-friendly terminology throughout (zero internal engine jargon).
 * - Persistent 48-sample live throughput ring buffer across tab changes.
 */
import { useCallback, useEffect, useMemo, useRef, useState, useTransition } from 'react'
import * as Popover from '@radix-ui/react-popover'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  Activity,
  Database,
  Eraser,
  Globe,
  LayoutDashboard,
  Power,
  Radio,
  RefreshCw,
  RotateCcw,
  Rss,
  Route,
  ScrollText,
  Settings,
  Shield,
  SlidersHorizontal,
  Sparkles,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type LocalVpnApplyPatch,
  type LocalVpnMaintenanceAction,
  type LocalVpnSnapshot,
} from '@/platform'
import {
  AlertBanner,
  Badge,
  Button,
  LoadingShell,
  PageHeader,
  PresencePill,
  TabBar,
  useToast,
  type PresenceStatus,
  type TabBarItem,
} from '@/design-system'
import { useI18n } from '@/lib/i18n'
import { useDesktopRouter } from '@/app/RouterContext'
import { VpnOverviewTab } from './VpnOverviewTab'
import { ProxyVirtualGrid } from './ProxyVirtualGrid'
import { VpnSubscriptionsPanel } from './VpnSubscriptionsPanel'
import { VpnRoutingTab } from './VpnRoutingTab'
import { VpnConnectionsTab, VpnLogsTab } from './VpnActivityTab'
import { VpnSettingsTab } from './VpnSettingsTab'

export type VpnTabId =
  | 'overview'
  | 'proxies'
  | 'subscriptions'
  | 'rules'
  | 'connections'
  | 'logs'
  | 'settings'

const VALID_TABS: ReadonlySet<string> = new Set<VpnTabId>([
  'overview',
  'proxies',
  'subscriptions',
  'rules',
  'connections',
  'logs',
  'settings',
])

const MAX_SPARKLINE_SAMPLES = 48

function normalizeVpnTab(raw: string | undefined): VpnTabId {
  if (!raw) return 'overview'
  if (raw === 'routing') return 'rules'
  if (raw === 'activity') return 'connections'
  if (raw === 'profiles') return 'subscriptions'
  if (VALID_TABS.has(raw)) return raw as VpnTabId
  return 'overview'
}

export function VpnPage() {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()
  const { params, setRouteParams } = useDesktopRouter()

  // Instant Frame-0 tab highlight + React 19 concurrent transition commit
  const initialTab = normalizeVpnTab(params.tab)
  const [selectedTab, setSelectedTab] = useState<VpnTabId>(initialTab)
  const [committedTab, setCommittedTab] = useState<VpnTabId>(initialTab)
  const [isTabPending, startTabTransition] = useTransition()

  const [maintenanceOpen, setMaintenanceOpen] = useState(false)
  const [maintenanceBusy, setMaintenanceBusy] = useState<string | null>(null)
  const [probingGroups, setProbingGroups] = useState<Set<string>>(() => new Set())
  const [probingAll, setProbingAll] = useState(false)

  // Rolling 48-sample upload/download throughput history for Overview sparkline
  const [rxHistory, setRxHistory] = useState<number[]>([])
  const [txHistory, setTxHistory] = useState<number[]>([])
  const lastSampleTsRef = useRef<number>(0)

  // Sync external URL / tray `?tab=` updates without blocking Frame 0
  const lastParamTabRef = useRef<VpnTabId>(initialTab)
  useEffect(() => {
    const urlTab = normalizeVpnTab(params.tab)
    if (urlTab !== lastParamTabRef.current) {
      lastParamTabRef.current = urlTab
      setSelectedTab(urlTab)
      startTabTransition(() => {
        setCommittedTab(urlTab)
      })
    }
  }, [params.tab])

  const handleTabChange = useCallback(
    (next: VpnTabId) => {
      lastParamTabRef.current = next
      setSelectedTab(next)
      setRouteParams({ tab: next })
      startTabTransition(() => {
        setCommittedTab(next)
      })
    },
    [setRouteParams],
  )

  const snapshotQuery = useQuery({
    queryKey: queryKeys.vpn.snapshot(epoch),
    queryFn: () => desktopApi.vpn.getSnapshot(),
    refetchInterval: visible
      ? committedTab === 'overview' || committedTab === 'connections' || committedTab === 'logs'
        ? 2_000
        : 5_000
      : false,
    staleTime: 1_500,
  })

  const snapshot = snapshotQuery.data

  // Record throughput samples on each fresh snapshot update
  useEffect(() => {
    if (!snapshot || snapshotQuery.dataUpdatedAt <= lastSampleTsRef.current) return
    lastSampleTsRef.current = snapshotQuery.dataUpdatedAt
    const rx = snapshot.running ? Math.max(0, snapshot.down_bps ?? 0) : 0
    const tx = snapshot.running ? Math.max(0, snapshot.up_bps ?? 0) : 0
    setRxHistory((prev) => [...prev.slice(-(MAX_SPARKLINE_SAMPLES - 1)), rx])
    setTxHistory((prev) => [...prev.slice(-(MAX_SPARKLINE_SAMPLES - 1)), tx])
  }, [snapshot, snapshotQuery.dataUpdatedAt])

  // Reset sparkline buffers cleanly across account epoch transitions
  useEffect(() => {
    setRxHistory([])
    setTxHistory([])
    lastSampleTsRef.current = 0
  }, [epoch])

  const applyMutation = useMutation({
    mutationFn: async (vars: { patch: LocalVpnApplyPatch; successMsg?: string }) =>
      desktopApi.vpn.apply(vars.patch),
    onSuccess: (nextSnapshot, vars) => {
      queryClient.setQueryData(queryKeys.vpn.snapshot(epoch), nextSnapshot)
      void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) })
      if (vars.successMsg) {
        toast.success(vars.successMsg)
      }
    },
    onError: (err) => {
      toast.error(
        tr(
          `代理配置应用失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to apply proxy settings: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const modeMutation = useMutation({
    mutationFn: (mode: 'rule' | 'global' | 'direct') => desktopApi.vpn.setMode(mode),
    onMutate: (mode) => {
      queryClient.setQueryData<LocalVpnSnapshot>(queryKeys.vpn.snapshot(epoch), (prev) =>
        prev ? { ...prev, route_mode: mode } : prev,
      )
    },
    onSuccess: (_data, mode) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) })
      const label =
        mode === 'rule'
          ? tr('规则分流', 'Rule Mode')
          : mode === 'global'
            ? tr('全局代理', 'Global Mode')
            : tr('直连模式', 'Direct Mode')
      toast.success(tr(`已切换至${label}`, `Switched to ${label}`))
    },
    onError: (err) => {
      void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) })
      toast.error(
        tr(
          `切换模式失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to switch mode: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const handleApply = useCallback(
    (patch: LocalVpnApplyPatch, successMsg?: string) => {
      applyMutation.mutate({ patch, successMsg })
    },
    [applyMutation],
  )

  const handleModeChange = useCallback(
    (mode: 'rule' | 'global' | 'direct') => {
      modeMutation.mutate(mode)
    },
    [modeMutation],
  )

  const handleSelectMember = useCallback(
    async (group: string, member: string) => {
      try {
        await desktopApi.vpn.selectMember(group, member)
        queryClient.setQueryData<LocalVpnSnapshot>(queryKeys.vpn.snapshot(epoch), (prev) => {
          if (!prev) return prev
          const selectedNode = prev.nodes[member]
          const nextGroups = prev.groups.map((g) =>
            g.name === group
              ? {
                  ...g,
                  now: member,
                  exit_ip: selectedNode?.exit_ip ?? g.exit_ip,
                  exit_region: selectedNode?.region ?? g.exit_region,
                }
              : g,
          )
          return {
            ...prev,
            groups: nextGroups,
            ...(prev.groups[0]?.name === group && selectedNode
              ? {
                  exit_ip: selectedNode.exit_ip ?? prev.exit_ip,
                  exit_region: selectedNode.region ?? prev.exit_region,
                }
              : {}),
          }
        })
        void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) })
        toast.success(tr(`已切换至 ${member}`, `Switched to ${member}`))
      } catch (err) {
        toast.error(
          tr(
            `切换节点失败：${err instanceof Error ? err.message : String(err)}`,
            `Failed to switch node: ${err instanceof Error ? err.message : String(err)}`,
          ),
        )
        throw err
      }
    },
    [epoch, queryClient, toast, tr],
  )

  const handleProbeGroup = useCallback(
    async (group: string) => {
      setProbingGroups((prev) => {
        const next = new Set(prev)
        next.add(group)
        return next
      })
      try {
        const delays = await desktopApi.vpn.probeGroup(group)
        queryClient.setQueryData<LocalVpnSnapshot>(queryKeys.vpn.snapshot(epoch), (prev) => {
          if (!prev) return prev
          const nextNodes = { ...prev.nodes }
          for (const [name, delayMs] of Object.entries(delays)) {
            const existing = nextNodes[name]
            nextNodes[name] = {
              ...(existing ?? { name }),
              name,
              delay_ms: delayMs,
              alive: typeof delayMs === 'number' && delayMs > 0,
            }
          }
          return { ...prev, nodes: nextNodes }
        })
        toast.success(tr(`${group} 测速完成`, `Latency test completed for ${group}`))
      } catch (err) {
        toast.error(
          tr(
            `测速失败：${err instanceof Error ? err.message : String(err)}`,
            `Latency probe failed: ${err instanceof Error ? err.message : String(err)}`,
          ),
        )
      } finally {
        setProbingGroups((prev) => {
          const next = new Set(prev)
          next.delete(group)
          return next
        })
      }
    },
    [epoch, queryClient, toast, tr],
  )

  const handleProbeAllGroups = useCallback(async () => {
    const groups = snapshot?.groups ?? []
    if (groups.length === 0 || probingAll) return
    setProbingAll(true)
    try {
      await Promise.allSettled(groups.map((g) => handleProbeGroup(g.name)))
    } finally {
      setProbingAll(false)
    }
  }, [handleProbeGroup, probingAll, snapshot?.groups])

  const handleRefreshAll = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.all(epoch) })
  }, [epoch, queryClient])

  const handleClearSystemProxy = useCallback(async () => {
    setMaintenanceBusy('clear_proxy')
    setMaintenanceOpen(false)
    try {
      const next = await desktopApi.vpn.apply({ system_proxy: false })
      queryClient.setQueryData(queryKeys.vpn.snapshot(epoch), next)
      toast.success(tr('已清理系统残留代理配置', 'Cleared OS system proxy settings'))
    } catch (err) {
      toast.error(
        tr(
          `清理系统代理失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to clear system proxy: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    } finally {
      setMaintenanceBusy(null)
    }
  }, [epoch, queryClient, toast, tr])

  const handleMaintenance = useCallback(
    async (action: LocalVpnMaintenanceAction, labelZh: string, labelEn: string) => {
      setMaintenanceBusy(action)
      setMaintenanceOpen(false)
      try {
        await desktopApi.vpn.maintenance(action)
        await queryClient.invalidateQueries({ queryKey: queryKeys.vpn.snapshot(epoch) })
        toast.success(tr(`${labelZh}已完成`, `${labelEn} completed`))
      } catch (err) {
        toast.error(
          tr(
            `${labelZh}失败：${err instanceof Error ? err.message : String(err)}`,
            `${labelEn} failed: ${err instanceof Error ? err.message : String(err)}`,
          ),
        )
      } finally {
        setMaintenanceBusy(null)
      }
    },
    [epoch, queryClient, toast, tr],
  )

  const isRunning = Boolean(snapshot?.running)
  const hasCoreError = Boolean(snapshot?.error || snapshot?.apply_error)

  const presenceStatus: PresenceStatus = applyMutation.isPending
    ? 'reconnecting'
    : isRunning
      ? hasCoreError
        ? 'stale'
        : 'online'
      : 'offline'

  const presenceLabel = applyMutation.isPending
    ? tr('应用中…', 'Applying…')
    : isRunning
      ? hasCoreError
        ? tr('部分异常', 'Degraded')
        : tr('代理运行中', 'Running')
      : tr('已停止', 'Stopped')

  const headerSubtitle = useMemo(() => {
    if (!snapshot) return tr('本地智能流量分流与节点管理', 'Local traffic routing and proxy node control')
    const modeLabel =
      snapshot.route_mode === 'rule'
        ? tr('规则分流', 'Rule Mode')
        : snapshot.route_mode === 'global'
          ? tr('全局代理', 'Global Mode')
          : tr('直连模式', 'Direct Mode')
    const takeoverLabel = snapshot.tun_enabled
      ? tr('TUN 虚拟网卡', 'TUN Active')
      : snapshot.system_proxy
        ? tr('系统代理', 'System Proxy')
        : tr('仅本地端口', 'Local Port Only')
    const activeExit = snapshot.groups[0]?.now
    const portPart = `:${snapshot.mixed_port ?? 7897}`
    return [modeLabel, takeoverLabel, activeExit, portPart].filter(Boolean).join(' · ')
  }, [snapshot, tr])

  const nodeCount = snapshot
    ? Math.max(snapshot.subscription_node_count ?? 0, Object.keys(snapshot.nodes ?? {}).length)
    : 0
  const subscriptionCount = snapshot?.subscriptions?.length ?? 0
  const flowCount = (snapshot?.active_flows_tcp ?? 0) + (snapshot?.active_flows_udp ?? 0)

  const tabItems = useMemo<ReadonlyArray<TabBarItem<VpnTabId>>>(
    () => [
      {
        value: 'overview',
        label: tr('概览', 'Overview'),
        icon: <LayoutDashboard className="h-3.5 w-3.5" aria-hidden="true" />,
        testId: 'vpn-tab-overview',
      },
      {
        value: 'proxies',
        label: tr('代理节点', 'Proxies'),
        icon: <Radio className="h-3.5 w-3.5" aria-hidden="true" />,
        badge:
          nodeCount > 0 ? (
            <Badge tone="neutral" size="xs" mono>
              {nodeCount}
            </Badge>
          ) : undefined,
        testId: 'vpn-tab-proxies',
      },
      {
        value: 'subscriptions',
        label: tr('订阅配置', 'Subscriptions'),
        icon: <Rss className="h-3.5 w-3.5" aria-hidden="true" />,
        badge:
          subscriptionCount > 0 ? (
            <Badge tone="neutral" size="xs" mono>
              {subscriptionCount}
            </Badge>
          ) : undefined,
        testId: 'vpn-tab-subscriptions',
      },
      {
        value: 'rules',
        label: tr('分流规则', 'Rules'),
        icon: <Route className="h-3.5 w-3.5" aria-hidden="true" />,
        testId: 'vpn-tab-rules',
      },
      {
        value: 'connections',
        label: tr('实时连接', 'Connections'),
        icon: <Activity className="h-3.5 w-3.5" aria-hidden="true" />,
        badge:
          isRunning && flowCount > 0 ? (
            <Badge tone="primary" size="xs" mono>
              {flowCount}
            </Badge>
          ) : undefined,
        testId: 'vpn-tab-connections',
      },
      {
        value: 'logs',
        label: tr('运行日志', 'Logs'),
        icon: <ScrollText className="h-3.5 w-3.5" aria-hidden="true" />,
        testId: 'vpn-tab-logs',
      },
      {
        value: 'settings',
        label: tr('代理设置', 'Settings'),
        icon: <Settings className="h-3.5 w-3.5" aria-hidden="true" />,
        testId: 'vpn-tab-settings',
      },
    ],
    [flowCount, isRunning, nodeCount, subscriptionCount, tr],
  )

  return (
    <div className="flex min-h-full flex-1 flex-col gap-4" data-testid="vpn-page">
      {/* Page Header */}
      <PageHeader
        icon={<Shield className="h-5 w-5" aria-hidden="true" />}
        title={tr('VPN 代理', 'VPN Proxy')}
        badge={
          <div className="flex flex-wrap items-center gap-1.5">
            <PresencePill
              status={presenceStatus}
              label={presenceLabel}
              testId="vpn-status-pill"
            />
            {(snapshot?.exit_region || snapshot?.exit_ip) && (
              <Badge tone="primary" size="sm" data-testid="vpn-exit-geo-pill">
                <Globe className="h-3 w-3" aria-hidden="true" />
                <span>{snapshot.exit_region || tr('出口', 'Exit')}</span>
                {snapshot.exit_ip && (
                  <span className="mh-mono opacity-85">{snapshot.exit_ip}</span>
                )}
              </Badge>
            )}
          </div>
        }
        subtitle={headerSubtitle}
        actions={
          <>
            <Button
              variant={isRunning ? 'secondary' : 'primary'}
              size="sm"
              loading={applyMutation.isPending}
              data-testid="vpn-power-toggle"
              icon={<Power className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={() =>
                handleApply(
                  { enabled: !isRunning },
                  !isRunning
                    ? tr('已启动代理核心', 'Proxy Core started')
                    : tr('已停止代理核心', 'Proxy Core stopped'),
                )
              }
            >
              {isRunning ? tr('停止代理', 'Stop Proxy') : tr('启动代理', 'Start Proxy')}
            </Button>

            <Button
              variant="secondary"
              size="sm"
              loading={snapshotQuery.isFetching && !snapshotQuery.isLoading}
              data-testid="vpn-refresh-btn"
              aria-label={tr('刷新状态', 'Refresh status')}
              icon={<RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />}
              onClick={handleRefreshAll}
            >
              {tr('刷新', 'Refresh')}
            </Button>

            {/* Maintenance Popover Menu */}
            <Popover.Root open={maintenanceOpen} onOpenChange={setMaintenanceOpen}>
              <Popover.Trigger asChild>
                <Button
                  variant="secondary"
                  size="sm"
                  loading={maintenanceBusy !== null}
                  data-testid="vpn-maintenance-trigger"
                  icon={<SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />}
                >
                  {tr('维护工具', 'Maintenance')}
                </Button>
              </Popover.Trigger>
              <Popover.Portal>
                <Popover.Content
                  align="end"
                  sideOffset={6}
                  data-testid="vpn-maintenance-menu"
                  className="z-50 w-[236px] rounded-[12px] border [border-color:var(--mh-border-strong)] [background:var(--mh-surface)] p-1.5 [box-shadow:var(--mh-overlay-shadow)] focus:outline-none"
                >
                  <button
                    type="button"
                    data-testid="vpn-maint-clear-proxy"
                    onClick={() => void handleClearSystemProxy()}
                    className="flex w-full items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-left text-[12.5px] font-medium [color:var(--mh-ink)] transition-colors hover:[background:var(--mh-tonal-neutral)]"
                  >
                    <Eraser className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]" aria-hidden="true" />
                    <span>{tr('清理残留系统代理', 'Clear System Proxy')}</span>
                  </button>

                  <button
                    type="button"
                    data-testid="vpn-maint-flush-fakeip"
                    onClick={() =>
                      void handleMaintenance('flush_fake_ip', '刷新 Fake-IP 缓存', 'Flush Fake-IP')
                    }
                    className="flex w-full items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-left text-[12.5px] font-medium [color:var(--mh-ink)] transition-colors hover:[background:var(--mh-tonal-neutral)]"
                  >
                    <Sparkles className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]" aria-hidden="true" />
                    <span>{tr('刷新 Fake-IP 缓存', 'Flush Fake-IP')}</span>
                  </button>

                  <button
                    type="button"
                    data-testid="vpn-maint-update-geodata"
                    onClick={() =>
                      void handleMaintenance('update_geodata', '更新 GeoData 数据库', 'Update GeoData')
                    }
                    className="flex w-full items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-left text-[12.5px] font-medium [color:var(--mh-ink)] transition-colors hover:[background:var(--mh-tonal-neutral)]"
                  >
                    <Database className="h-3.5 w-3.5 shrink-0 [color:var(--mh-ink-muted)]" aria-hidden="true" />
                    <span>{tr('更新 GeoData 规则库', 'Update GeoData')}</span>
                  </button>

                  <div className="my-1 border-t [border-color:var(--mh-hairline-subtle)]" />

                  <button
                    type="button"
                    data-testid="vpn-maint-restart-core"
                    onClick={() =>
                      void handleMaintenance('restart_core', '重启代理核心', 'Restart Proxy Core')
                    }
                    className="flex w-full items-center gap-2.5 rounded-[8px] px-2.5 py-2 text-left text-[12.5px] font-medium [color:var(--mh-warning-ink)] transition-colors hover:[background:var(--mh-tonal-warning)]"
                  >
                    <RotateCcw className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span>{tr('重启代理核心', 'Restart Proxy Core')}</span>
                  </button>
                </Popover.Content>
              </Popover.Portal>
            </Popover.Root>
          </>
        }
      />

      {/* Primary Workspace Tab Bar (Instant Frame-0 Highlight + Pending Bar) */}
      <TabBar
        value={selectedTab}
        onChange={handleTabChange}
        items={tabItems}
        pending={isTabPending}
        ariaLabel={tr('VPN 代理工作区导航', 'VPN Proxy workspace tabs')}
        testId="vpn-tab-bar"
      />

      {/* Error / Degraded Banners */}
      {snapshotQuery.isError && (
        <AlertBanner
          tone="error"
          title={tr('无法读取代理核心状态', 'Unable to reach Proxy Core')}
          action={
            <Button variant="secondary" size="xs" onClick={handleRefreshAll}>
              {tr('重试', 'Retry')}
            </Button>
          }
        >
          {snapshotQuery.error instanceof Error
            ? snapshotQuery.error.message
            : tr('本地服务暂时无响应，请稍后重试。', 'Local service did not respond.')}
        </AlertBanner>
      )}

      {snapshot && hasCoreError && (
        <AlertBanner tone="warning" title={tr('代理核心提示异常', 'Proxy Core Warning')}>
          {snapshot.apply_error || snapshot.error}
        </AlertBanner>
      )}

      {/* Active Tab Content */}
      {!snapshot ? (
        <LoadingShell label={tr('正在连接代理核心…', 'Connecting to Proxy Core…')} />
      ) : (
        <div className="flex min-h-0 flex-1 flex-col pt-0.5">
          {committedTab === 'overview' && (
            <VpnOverviewTab
              snapshot={snapshot}
              rxHistory={rxHistory}
              txHistory={txHistory}
              applying={applyMutation.isPending}
              onApply={handleApply}
              onModeChange={handleModeChange}
              onSelectMember={handleSelectMember}
              onProbeGroup={handleProbeGroup}
              probingGroups={probingGroups}
              onNavigateTab={(tab) => handleTabChange(tab)}
            />
          )}

          {committedTab === 'proxies' && (
            <div className="space-y-3.5" data-testid="vpn-proxies-tab">
              {snapshot.active_profile_name && (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-1.5 text-[12px] [color:var(--mh-ink-muted)]">
                    <span>{tr('当前订阅：', 'Active profile:')}</span>
                    <Badge tone="neutral" size="sm">
                      {snapshot.active_profile_name}
                    </Badge>
                  </div>
                  <Button
                    variant="ghost"
                    size="xs"
                    icon={<Rss className="h-3.5 w-3.5" aria-hidden="true" />}
                    onClick={() => handleTabChange('subscriptions')}
                  >
                    {tr('管理订阅', 'Manage Subscriptions')}
                  </Button>
                </div>
              )}

              <ProxyVirtualGrid
                snapshot={snapshot}
                onSelectMember={handleSelectMember}
                onProbeGroup={handleProbeGroup}
                onProbeAllGroups={handleProbeAllGroups}
                probingGroups={probingGroups}
                probingAll={probingAll}
                onOpenSubscriptions={() => handleTabChange('subscriptions')}
              />
            </div>
          )}

          {committedTab === 'subscriptions' && <VpnSubscriptionsPanel snapshot={snapshot} />}

          {committedTab === 'rules' && (
            <VpnRoutingTab
              snapshot={snapshot}
              applying={applyMutation.isPending}
              onApply={handleApply}
            />
          )}

          {committedTab === 'connections' && <VpnConnectionsTab snapshot={snapshot} />}

          {committedTab === 'logs' && <VpnLogsTab snapshot={snapshot} />}

          {committedTab === 'settings' && (
            <VpnSettingsTab
              snapshot={snapshot}
              applying={applyMutation.isPending}
              onApply={handleApply}
            />
          )}
        </div>
      )}
    </div>
  )
}

export default VpnPage
