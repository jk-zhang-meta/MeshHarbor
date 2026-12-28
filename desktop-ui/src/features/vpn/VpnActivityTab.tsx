// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * VPN Activity & Diagnostics Tab:
 * - Segmented switcher between Live Connections and Runtime Logs.
 * - Live Connections: deferred search, Pause/Resume polling, Close All,
 *   virtualized `@tanstack/react-virtual` rows with Host/Destination, Rule,
 *   Proxy Chain, Upload/Download counters, and per-connection close button.
 * - Runtime Logs: level filter (`all`/`info`/`warning`/`error`), deferred search,
 *   Pause/Resume, Clear Logs, and virtualized monospace log viewer (`mh-mono`)
 *   with semantic colored level pills.
 */
import { useCallback, useDeferredValue, useMemo, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useVirtualizer } from '@tanstack/react-virtual'
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Pause,
  Play,
  ScrollText,
  Trash2,
  X,
  XCircle,
} from 'lucide-react'
import {
  desktopApi,
  queryKeys,
  useAccountEpoch,
  useDocumentVisible,
  type LocalVpnConnectionRow,
  type LocalVpnLogRow,
  type LocalVpnSnapshot,
} from '@/platform'
import {
  Badge,
  Button,
  Card,
  EmptyState,
  LoadingShell,
  SearchInput,
  SegmentedControl,
  useToast,
  type BadgeTone,
} from '@/design-system'
import { formatBytes } from '@/lib/format'
import { useI18n } from '@/lib/i18n'

export interface VpnActivityTabProps {
  snapshot: LocalVpnSnapshot
}

type ActivitySubView = 'connections' | 'logs'
type LogLevelFilter = 'all' | 'info' | 'warning' | 'error'

function formatLogTimestamp(tsMs: number): string {
  if (!Number.isFinite(tsMs) || tsMs <= 0) return '--:--:--'
  const d = new Date(tsMs)
  const hh = String(d.getHours()).padStart(2, '0')
  const mm = String(d.getMinutes()).padStart(2, '0')
  const ss = String(d.getSeconds()).padStart(2, '0')
  return `${hh}:${mm}:${ss}`
}

function logLevelTone(level: string): BadgeTone {
  const l = level.toLowerCase()
  if (l === 'error' || l === 'fatal') return 'error'
  if (l === 'warning' || l === 'warn') return 'warning'
  if (l === 'info') return 'primary'
  return 'neutral'
}

export function VpnActivityTab({ snapshot }: VpnActivityTabProps) {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const [subView, setSubView] = useState<ActivitySubView>('connections')

  // Connections State
  const [connSearch, setConnSearch] = useState('')
  const deferredConnSearch = useDeferredValue(connSearch)
  const [connPaused, setConnPaused] = useState(false)

  // Logs State
  const [logLevel, setLogLevel] = useState<LogLevelFilter>('all')
  const [logSearch, setLogSearch] = useState('')
  const deferredLogSearch = useDeferredValue(logSearch)
  const [logsPaused, setLogsPaused] = useState(false)

  const connectionsQuery = useQuery({
    queryKey: queryKeys.vpn.connections(epoch),
    queryFn: () => desktopApi.vpn.getConnections(),
    enabled: subView === 'connections',
    refetchInterval: visible && subView === 'connections' && !connPaused ? 2_000 : false,
    staleTime: 1_000,
  })

  const logsQuery = useQuery({
    queryKey: queryKeys.vpn.logs(epoch, logLevel),
    queryFn: () => desktopApi.vpn.getLogs(logLevel),
    enabled: subView === 'logs',
    refetchInterval: visible && subView === 'logs' && !logsPaused ? 2_500 : false,
    staleTime: 1_500,
  })

  const closeConnectionMutation = useMutation({
    mutationFn: (id?: string) => desktopApi.vpn.closeConnections(id),
    onSuccess: (_data, id) => {
      queryClient.setQueryData<LocalVpnConnectionRow[]>(
        queryKeys.vpn.connections(epoch),
        (prev) => (id ? (prev ?? []).filter((c) => c.id !== id) : []),
      )
      void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.connections(epoch) })
      toast.success(
        id ? tr('已断开该连接', 'Connection closed') : tr('已断开全部活跃连接', 'Closed all connections'),
      )
    },
    onError: (err) => {
      toast.error(
        tr(
          `断开连接失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to close connections: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const clearLogsMutation = useMutation({
    mutationFn: () => desktopApi.vpn.clearLogs(),
    onSuccess: () => {
      queryClient.setQueryData<LocalVpnLogRow[]>(queryKeys.vpn.logs(epoch, logLevel), [])
      void queryClient.invalidateQueries({ queryKey: queryKeys.vpn.logs(epoch, logLevel) })
      toast.success(tr('已清空运行日志', 'Runtime logs cleared'))
    },
    onError: (err) => {
      toast.error(
        tr(
          `清空日志失败：${err instanceof Error ? err.message : String(err)}`,
          `Failed to clear logs: ${err instanceof Error ? err.message : String(err)}`,
        ),
      )
    },
  })

  const rawConnections = connectionsQuery.data ?? []
  const filteredConnections = useMemo(() => {
    const q = deferredConnSearch.trim().toLowerCase()
    if (!q) return rawConnections
    return rawConnections.filter((row) => {
      return (
        row.host.toLowerCase().includes(q) ||
        (row.dst_ip ?? '').toLowerCase().includes(q) ||
        row.rule.toLowerCase().includes(q) ||
        (row.process ?? '').toLowerCase().includes(q) ||
        row.chains.some((c) => c.toLowerCase().includes(q))
      )
    })
  }, [rawConnections, deferredConnSearch])

  const rawLogs = logsQuery.data ?? []
  const filteredLogs = useMemo(() => {
    const q = deferredLogSearch.trim().toLowerCase()
    if (!q) return rawLogs
    return rawLogs.filter(
      (entry) =>
        entry.message.toLowerCase().includes(q) || entry.level.toLowerCase().includes(q),
    )
  }, [rawLogs, deferredLogSearch])

  const connScrollRef = useRef<HTMLDivElement>(null)
  const connVirtualizer = useVirtualizer({
    count: subView === 'connections' ? filteredConnections.length : 0,
    getScrollElement: () => connScrollRef.current,
    estimateSize: () => 62,
    overscan: 6,
    initialRect: { width: 960, height: 460 },
  })

  const logScrollRef = useRef<HTMLDivElement>(null)
  const logVirtualizer = useVirtualizer({
    count: subView === 'logs' ? filteredLogs.length : 0,
    getScrollElement: () => logScrollRef.current,
    estimateSize: () => 34,
    overscan: 10,
    initialRect: { width: 960, height: 460 },
  })

  const handleCloseSingle = useCallback(
    (id: string) => {
      closeConnectionMutation.mutate(id)
    },
    [closeConnectionMutation],
  )

  const liveFlowCount =
    rawConnections.length > 0
      ? rawConnections.length
      : (snapshot.active_flows_tcp ?? 0) + (snapshot.active_flows_udp ?? 0)

  return (
    <div className="space-y-4" data-testid="vpn-activity-tab">
      {/* Sub-view Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <SegmentedControl
          value={subView}
          onChange={setSubView}
          ariaLabel={tr('连接与日志视图切换', 'Connections and logs view')}
          testId="vpn-activity-subtabs"
          options={[
            {
              value: 'connections',
              label: tr('实时连接', 'Connections'),
              icon: <Activity className="h-3.5 w-3.5" aria-hidden="true" />,
              badge: (
                <Badge tone="neutral" size="xs" mono>
                  {liveFlowCount}
                </Badge>
              ),
              testId: 'vpn-activity-tab-connections',
            },
            {
              value: 'logs',
              label: tr('运行日志', 'Logs'),
              icon: <ScrollText className="h-3.5 w-3.5" aria-hidden="true" />,
              testId: 'vpn-activity-tab-logs',
            },
          ]}
        />

        <div className="flex items-center gap-3 text-[12px] mh-mono [color:var(--mh-ink-muted)]">
          <span className="inline-flex items-center gap-1">
            <ArrowDown className="h-3 w-3 [color:var(--mh-primary)]" aria-hidden="true" />
            {formatBytes(snapshot.download_total)}
          </span>
          <span className="inline-flex items-center gap-1">
            <ArrowUp className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
            {formatBytes(snapshot.upload_total)}
          </span>
        </div>
      </div>

      {/* Connections View */}
      {subView === 'connections' && (
        <Card padding="none" className="overflow-hidden" data-testid="vpn-connections-panel">
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b [border-color:var(--mh-hairline)] px-4 py-3">
            <div className="min-w-[200px] flex-1 sm:max-w-[320px]">
              <SearchInput
                size="sm"
                value={connSearch}
                onChange={setConnSearch}
                placeholder={tr('搜索域名、IP、规则、链路或进程…', 'Search host, IP, rule, chain, or process…')}
                clearLabel={tr('清空搜索', 'Clear search')}
                testId="vpn-conn-search"
              />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                data-testid="vpn-conn-pause-btn"
                icon={
                  connPaused ? (
                    <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                  )
                }
                onClick={() => setConnPaused((prev) => !prev)}
              >
                {connPaused ? tr('恢复刷新', 'Resume') : tr('暂停刷新', 'Pause')}
              </Button>
              <Button
                variant="danger-tonal"
                size="sm"
                loading={closeConnectionMutation.isPending}
                disabled={rawConnections.length === 0}
                data-testid="vpn-conn-close-all-btn"
                icon={<XCircle className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => closeConnectionMutation.mutate(undefined)}
              >
                {tr('断开全部', 'Close All')}
              </Button>
            </div>
          </div>

          {connectionsQuery.isLoading && rawConnections.length === 0 ? (
            <LoadingShell label={tr('正在获取活跃连接…', 'Loading active connections…')} />
          ) : filteredConnections.length === 0 ? (
            <EmptyState
              icon={<Activity className="h-5 w-5" aria-hidden="true" />}
              title={
                rawConnections.length === 0
                  ? tr('当前无活跃连接', 'No Active Connections')
                  : tr('没有匹配的连接记录', 'No Matching Connections')
              }
              description={
                rawConnections.length === 0
                  ? tr('当流量经过代理核心时，实时连接会在此展示。', 'Active sessions routed through Proxy Core will appear here.')
                  : tr('尝试调整或清空筛选关键字。', 'Try adjusting or clearing your search filter.')
              }
            />
          ) : (
            <div
              ref={connScrollRef}
              data-testid="vpn-connections-virtual-list"
              className="h-[460px] overflow-y-auto overflow-x-hidden bg-[var(--mh-canvas)] mh-scroll"
            >
              <div
                style={{
                  height: connVirtualizer.getTotalSize(),
                  position: 'relative',
                  width: '100%',
                }}
              >
                {connVirtualizer.getVirtualItems().map((vRow) => {
                  const row = filteredConnections[vRow.index]
                  if (!row) return null
                  const hostDisplay = row.host || row.dst_ip || '—'
                  const portSuffix = row.dst_port ? `:${row.dst_port}` : ''
                  const chainText = row.chains.length > 0 ? row.chains.join(' → ') : 'DIRECT'

                  return (
                    <div
                      key={vRow.key}
                      style={{
                        position: 'absolute',
                        top: 0,
                        left: 0,
                        width: '100%',
                        height: 62,
                        transform: `translateY(${vRow.start}px)`,
                      }}
                      className="flex items-center justify-between gap-3 border-b [border-color:var(--mh-hairline-subtle)] bg-[var(--mh-surface)] px-4 transition-colors hover:bg-[var(--mh-surface-hover)]"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center gap-2">
                          <Badge
                            tone={row.network.toLowerCase() === 'udp' ? 'warning' : 'primary'}
                            size="xs"
                            mono
                            className="shrink-0 uppercase"
                          >
                            {row.network}
                          </Badge>
                          <span
                            className="min-w-0 truncate text-[13px] font-medium mh-mono [color:var(--mh-ink)]"
                            title={`${hostDisplay}${portSuffix}`}
                          >
                            {hostDisplay}
                            {portSuffix}
                          </span>
                          {row.process && (
                            <Badge tone="neutral" size="xs" className="hidden shrink-0 sm:inline-flex">
                              {row.process}
                            </Badge>
                          )}
                        </div>
                        <div className="flex flex-wrap items-center gap-2 text-[11.5px] [color:var(--mh-ink-muted)]">
                          <span className="truncate mh-mono">{row.rule}</span>
                          <span aria-hidden="true">·</span>
                          <span className="truncate font-medium [color:var(--mh-ink-secondary)]">
                            {chainText}
                          </span>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-3">
                        <div className="text-right text-[11.5px] leading-tight mh-mono">
                          <div className="[color:var(--mh-primary-ink)]">
                            ↓ {formatBytes(row.download)}
                          </div>
                          <div className="mt-0.5 [color:var(--mh-success-ink)]">
                            ↑ {formatBytes(row.upload)}
                          </div>
                        </div>
                        <Button
                          variant="ghost"
                          size="xs"
                          aria-label={tr(`断开 ${hostDisplay}`, `Close ${hostDisplay}`)}
                          onClick={() => handleCloseSingle(row.id)}
                          icon={<X className="h-3.5 w-3.5" aria-hidden="true" />}
                        />
                      </div>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </Card>
      )}

      {/* Runtime Logs View */}
      {subView === 'logs' && (
        <Card padding="none" className="overflow-hidden" data-testid="vpn-logs-panel">
          <div className="flex flex-wrap items-center justify-between gap-2.5 border-b [border-color:var(--mh-hairline)] px-4 py-3">
            <div className="flex min-w-[200px] flex-1 flex-wrap items-center gap-2.5">
              <SegmentedControl
                size="sm"
                value={logLevel}
                onChange={setLogLevel}
                ariaLabel={tr('日志级别筛选', 'Log level filter')}
                testId="vpn-log-level-filter"
                options={[
                  { value: 'all', label: tr('全部', 'All'), testId: 'vpn-log-level-all' },
                  { value: 'info', label: tr('信息', 'Info'), testId: 'vpn-log-level-info' },
                  { value: 'warning', label: tr('警告', 'Warning'), testId: 'vpn-log-level-warning' },
                  { value: 'error', label: tr('错误', 'Error'), testId: 'vpn-log-level-error' },
                ]}
              />
              <SearchInput
                size="sm"
                value={logSearch}
                onChange={setLogSearch}
                placeholder={tr('搜索日志内容…', 'Filter log messages…')}
                clearLabel={tr('清空搜索', 'Clear search')}
                testId="vpn-log-search"
                className="w-full sm:w-[220px]"
              />
            </div>

            <div className="flex shrink-0 items-center gap-2">
              <Button
                variant="secondary"
                size="sm"
                data-testid="vpn-log-pause-btn"
                icon={
                  logsPaused ? (
                    <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  ) : (
                    <Pause className="h-3.5 w-3.5" aria-hidden="true" />
                  )
                }
                onClick={() => setLogsPaused((prev) => !prev)}
              >
                {logsPaused ? tr('恢复', 'Resume') : tr('暂停', 'Pause')}
              </Button>
              <Button
                variant="secondary"
                size="sm"
                loading={clearLogsMutation.isPending}
                disabled={rawLogs.length === 0}
                data-testid="vpn-log-clear-btn"
                icon={<Trash2 className="h-3.5 w-3.5" aria-hidden="true" />}
                onClick={() => clearLogsMutation.mutate()}
              >
                {tr('清空', 'Clear')}
              </Button>
            </div>
          </div>

          {logsQuery.isLoading && rawLogs.length === 0 ? (
            <LoadingShell label={tr('正在加载运行日志…', 'Loading runtime logs…')} />
          ) : filteredLogs.length === 0 ? (
            <EmptyState
              icon={<ScrollText className="h-5 w-5" aria-hidden="true" />}
              title={tr('暂无匹配日志', 'No Matching Log Entries')}
              description={tr(
                '代理核心产生的最新运行记录会按时间顺序显示于此。',
                'Recent Proxy Core runtime events will stream here.',
              )}
            />
          ) : (
            <div
              ref={logScrollRef}
              data-testid="vpn-logs-viewport"
              className="h-[460px] overflow-y-auto overflow-x-hidden bg-[var(--mh-canvas)] p-2 mh-mono mh-scroll"
            >
              <div
                style={{
                  height: logVirtualizer.getTotalSize(),
                  position: 'relative',
                  width: '100%',
                }}
              >
                {logVirtualizer.getVirtualItems().map((vRow) => {
                  const entry = filteredLogs[vRow.index]
                  if (!entry) return null
                  return (
                    <div
                      key={vRow.key}
                      style={{
                        position: 'absolute',
                        top: 0,
                        left: 0,
                        width: '100%',
                        height: 34,
                        transform: `translateY(${vRow.start}px)`,
                      }}
                      className="flex items-center gap-2.5 rounded-[6px] px-2.5 text-[11.5px] leading-snug hover:bg-[var(--mh-surface)]"
                    >
                      <span className="shrink-0 [color:var(--mh-ink-muted)]">
                        {formatLogTimestamp(entry.ts_ms)}
                      </span>
                      <Badge
                        tone={logLevelTone(entry.level)}
                        size="xs"
                        mono
                        className="w-[62px] shrink-0 justify-center uppercase"
                      >
                        {entry.level}
                      </Badge>
                      <span
                        className="min-w-0 flex-1 truncate [color:var(--mh-ink)]"
                        title={entry.message}
                      >
                        {entry.message}
                      </span>
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
