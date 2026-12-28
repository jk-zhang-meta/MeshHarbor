// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 G ROX EOOD
/**
 * Clash Verge-aligned Live Connections (`VpnConnectionsTab`) and Runtime Logs (`VpnLogsTab`)
 * for MeshHarbor 9.0.0 Desktop UI.
 *
 * - Full-viewport adaptive virtualized tables (`h-[max(460px,calc(100vh-286px))]`)
 *   that expand edge-to-edge and bottom-to-bottom on every desktop screen resolution.
 * - Live Connections uses a crisp multi-column Sequoia table on `lg+` screens
 *   (`Host`, `Rule`, `Proxy Chain`, `Process`, `Traffic`, `Close`) and collapses cleanly
 *   into compact two-line rows on narrow windows.
 * - Runtime Logs renders a full-height virtualized monospace log stream with level filter.
 */
import { useCallback, useDeferredValue, useMemo, useState } from 'react'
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

export function VpnConnectionsTab({ snapshot }: VpnActivityTabProps) {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const [connSearch, setConnSearch] = useState('')
  const deferredConnSearch = useDeferredValue(connSearch)
  const [connPaused, setConnPaused] = useState(false)
  const [connScrollEl, setConnScrollEl] = useState<HTMLDivElement | null>(null)

  const connectionsQuery = useQuery({
    queryKey: queryKeys.vpn.connections(epoch),
    queryFn: () => desktopApi.vpn.getConnections(),
    refetchInterval: visible && !connPaused ? 2_000 : false,
    staleTime: 1_000,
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

  const connVirtualizer = useVirtualizer({
    count: filteredConnections.length,
    getScrollElement: () => connScrollEl,
    estimateSize: () => 56,
    overscan: 8,
    initialRect: { width: 1200, height: 640 },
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
    <Card
      padding="none"
      className="flex flex-1 flex-col overflow-hidden"
      data-testid="vpn-connections-panel"
    >
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 border-b [border-color:var(--mh-hairline)] px-4 py-3">
        <div className="flex min-w-[200px] flex-1 flex-wrap items-center gap-2.5">
          <SearchInput
            size="sm"
            value={connSearch}
            onChange={setConnSearch}
            placeholder={tr('搜索域名、IP、规则、链路或进程…', 'Search host, IP, rule, chain, or process…')}
            clearLabel={tr('清空搜索', 'Clear search')}
            testId="vpn-conn-search"
            className="w-full sm:max-w-[340px]"
          />
          <Badge tone="neutral" size="xs" mono>
            {filteredConnections.length === rawConnections.length
              ? tr(`${liveFlowCount} 条连接`, `${liveFlowCount} active`)
              : `${filteredConnections.length} / ${rawConnections.length}`}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="hidden items-center gap-3 text-[12px] mh-mono [color:var(--mh-ink-muted)] sm:flex">
            <span className="inline-flex items-center gap-1">
              <ArrowDown className="h-3 w-3 [color:var(--mh-primary)]" aria-hidden="true" />
              {formatBytes(snapshot.download_total)}
            </span>
            <span className="inline-flex items-center gap-1">
              <ArrowUp className="h-3 w-3 [color:var(--mh-success)]" aria-hidden="true" />
              {formatBytes(snapshot.upload_total)}
            </span>
          </div>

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

      {/* Desktop Adaptive Table Column Header */}
      {filteredConnections.length > 0 && (
        <div className="hidden items-center gap-3 border-b [border-color:var(--mh-hairline)] [background:var(--mh-surface-subtle)] px-4 py-2 text-[11.5px] font-semibold [color:var(--mh-ink-muted)] lg:grid lg:grid-cols-[minmax(0,1.9fr)_minmax(0,1.1fr)_minmax(0,1.25fr)_minmax(0,0.85fr)_116px_40px]">
          <span>{tr('主机与端口', 'Host')}</span>
          <span>{tr('命中规则', 'Rule')}</span>
          <span>{tr('代理链路', 'Chains')}</span>
          <span>{tr('进程', 'Process')}</span>
          <span className="text-right">{tr('流量', 'Traffic')}</span>
          <span className="text-right">{tr('操作', 'Close')}</span>
        </div>
      )}

      {connectionsQuery.isLoading && rawConnections.length === 0 ? (
        <LoadingShell
          label={tr('正在获取活跃连接…', 'Loading active connections…')}
          className="h-[max(460px,calc(100vh-300px))]"
        />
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
          className="h-[max(460px,calc(100vh-300px))]"
        />
      ) : (
        <div
          ref={setConnScrollEl}
          data-testid="vpn-connections-virtual-list"
          className="h-[max(460px,calc(100vh-300px))] overflow-y-auto overflow-x-hidden bg-[var(--mh-canvas)] mh-scroll"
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
                    height: 56,
                    transform: `translateY(${vRow.start}px)`,
                  }}
                  className="flex items-center justify-between gap-3 border-b [border-color:var(--mh-hairline-subtle)] bg-[var(--mh-surface)] px-4 transition-colors hover:bg-[var(--mh-surface-hover)] lg:grid lg:grid-cols-[minmax(0,1.9fr)_minmax(0,1.1fr)_minmax(0,1.25fr)_minmax(0,0.85fr)_116px_40px]"
                >
                  {/* Col 1: Protocol + Host:Port (plus mobile meta line) */}
                  <div className="min-w-0 flex-1">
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
                    </div>
                    <div className="mt-0.5 flex items-center gap-2 text-[11px] [color:var(--mh-ink-muted)] lg:hidden">
                      <span className="truncate mh-mono">{row.rule || '—'}</span>
                      <span aria-hidden="true">·</span>
                      <span className="truncate font-medium [color:var(--mh-ink-secondary)]">
                        {chainText}
                      </span>
                    </div>
                  </div>

                  {/* Col 2: Rule (lg+) */}
                  <div
                    className="hidden min-w-0 truncate text-[12px] mh-mono [color:var(--mh-ink-secondary)] lg:block"
                    title={row.rule || '—'}
                  >
                    {row.rule || '—'}
                  </div>

                  {/* Col 3: Proxy Chains (lg+) */}
                  <div
                    className="hidden min-w-0 truncate text-[12px] font-medium [color:var(--mh-ink)] lg:block"
                    title={chainText}
                  >
                    {chainText}
                  </div>

                  {/* Col 4: Process (lg+) */}
                  <div className="hidden min-w-0 lg:flex">
                    {row.process ? (
                      <Badge
                        tone="neutral"
                        size="xs"
                        truncate
                        title={row.process}
                        className="max-w-full"
                      >
                        {row.process}
                      </Badge>
                    ) : (
                      <span className="text-[12px] [color:var(--mh-ink-muted)]">—</span>
                    )}
                  </div>

                  {/* Col 5: Down / Up Traffic */}
                  <div className="shrink-0 text-right text-[11.5px] leading-tight mh-mono">
                    <div className="[color:var(--mh-primary-ink)]">
                      ↓ {formatBytes(row.download)}
                    </div>
                    <div className="mt-0.5 [color:var(--mh-success-ink)]">
                      ↑ {formatBytes(row.upload)}
                    </div>
                  </div>

                  {/* Col 6: Close Button */}
                  <div className="flex shrink-0 justify-end">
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
  )
}

export function VpnLogsTab({ snapshot: _snapshot }: VpnActivityTabProps) {
  const { tr } = useI18n()
  const toast = useToast()
  const epoch = useAccountEpoch()
  const visible = useDocumentVisible()
  const queryClient = useQueryClient()

  const [logLevel, setLogLevel] = useState<LogLevelFilter>('all')
  const [logSearch, setLogSearch] = useState('')
  const deferredLogSearch = useDeferredValue(logSearch)
  const [logsPaused, setLogsPaused] = useState(false)
  const [logScrollEl, setLogScrollEl] = useState<HTMLDivElement | null>(null)

  const logsQuery = useQuery({
    queryKey: queryKeys.vpn.logs(epoch, logLevel),
    queryFn: () => desktopApi.vpn.getLogs(logLevel),
    refetchInterval: visible && !logsPaused ? 2_500 : false,
    staleTime: 1_500,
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

  const rawLogs = logsQuery.data ?? []
  const filteredLogs = useMemo(() => {
    const q = deferredLogSearch.trim().toLowerCase()
    if (!q) return rawLogs
    return rawLogs.filter(
      (entry) =>
        entry.message.toLowerCase().includes(q) || entry.level.toLowerCase().includes(q),
    )
  }, [rawLogs, deferredLogSearch])

  const logVirtualizer = useVirtualizer({
    count: filteredLogs.length,
    getScrollElement: () => logScrollEl,
    estimateSize: () => 34,
    overscan: 12,
    initialRect: { width: 1200, height: 640 },
  })

  return (
    <Card
      padding="none"
      className="flex flex-1 flex-col overflow-hidden"
      data-testid="vpn-logs-panel"
    >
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
            className="w-full sm:w-[260px]"
          />
          <Badge tone="neutral" size="xs" mono>
            {filteredLogs.length}
          </Badge>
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
        <LoadingShell
          label={tr('正在加载运行日志…', 'Loading runtime logs…')}
          className="h-[max(460px,calc(100vh-286px))]"
        />
      ) : filteredLogs.length === 0 ? (
        <EmptyState
          icon={<ScrollText className="h-5 w-5" aria-hidden="true" />}
          title={tr('暂无匹配日志', 'No Matching Log Entries')}
          description={tr(
            '代理核心产生的最新运行记录会按时间顺序显示于此。',
            'Recent Proxy Core runtime events will stream here.',
          )}
          className="h-[max(460px,calc(100vh-286px))]"
        />
      ) : (
        <div
          ref={setLogScrollEl}
          data-testid="vpn-logs-viewport"
          className="h-[max(460px,calc(100vh-286px))] overflow-y-auto overflow-x-hidden bg-[var(--mh-canvas)] p-2 mh-mono mh-scroll"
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
                    className="min-w-[66px] shrink-0 justify-center uppercase"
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
  )
}

/** Backwards-compatible default export alias. */
export function VpnActivityTab({ snapshot }: VpnActivityTabProps) {
  return <VpnConnectionsTab snapshot={snapshot} />
}
